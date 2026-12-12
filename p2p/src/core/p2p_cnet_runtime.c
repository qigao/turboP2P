#include "p2p_cnet_runtime.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <core/fmt.h>
#include <memory/buffer.h>
#include <threads/threads.h>

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

enum {
    P2P_CNET_POST_QUEUE_CAPACITY = 1024,
    P2P_CNET_ACCEPT_BATCH_MAX = 32,
};

typedef struct {
    p2p_post_cb cb;
    void *arg1;
    void *arg2;
} p2p_post_item_t;

struct p2p_cnet_listener_s {
    p2p_cnet_context_t *ctx;
    cnet_listener listener;
    int open;
    p2p_listener_accept_cb accept_cb;
    void *user_data;
};

struct p2p_cnet_timer_s {
    p2p_cnet_context_t *ctx;
    p2p_timer_cb cb;
    void *data;
    uint64_t repeat_ms;
    uint64_t next_fire_ms;
    int active;
};

struct p2p_cnet_stream_s {
    p2p_cnet_context_t *ctx;
    cnet_connection conn;
    int conn_open;
    int conn_connected;
    int cnet_active;
    int defer_connect_cb;
    int deferred_connect_pending;
    int deferred_connect_status;
    int destroyed;
    int in_callback;
    int recv_active;
    int recv_demand_inflight;
    uint8_t *pending_recv_bytes;
    size_t pending_recv_len;
    size_t send_hwm;
    size_t inflight_send_bytes;
    cnet_stream_peer remote_peer;
    int has_remote_peer;
    void *user_data;
    p2p_stream_connect_cb on_connect;
    p2p_stream_recv_cb on_recv;
    p2p_stream_close_cb on_close;
};

struct p2p_loop_s {
    cnet_client client;
    int client_initialized;
    p2p_cnet_listener_t *listener;
    p2p_cnet_timer_t *timer;
    sync_mutex_t post_mutex;
    int post_mutex_initialized;
    p2p_post_item_t post_queue[P2P_CNET_POST_QUEUE_CAPACITY];
    size_t post_head;
    size_t post_count;
    atomic_int stopped;
};

static native_io_backend_kind p2p_default_io_backend(void) {
#ifdef _WIN32
    return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
    return NATIVE_IO_BACKEND_KQUEUE;
#else
    return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void p2p_stream_maybe_free(p2p_cnet_stream_t *stream) {
    if (!stream) {
        return;
    }
    if (stream->destroyed && !stream->cnet_active &&
        !stream->deferred_connect_pending && stream->in_callback == 0) {
        free(stream->pending_recv_bytes);
        stream->pending_recv_bytes = NULL;
        stream->pending_recv_len = 0u;
        free(stream);
    }
}

static void p2p_stream_deliver_deferred_connect(void *arg1, void *arg2) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)arg1;
    (void)arg2;

    if (!stream) {
        return;
    }
    stream->deferred_connect_pending = 0;
    if (stream->destroyed) {
        p2p_stream_maybe_free(stream);
        return;
    }

    stream->in_callback++;
    if (stream->deferred_connect_status == 0) {
        if (stream->on_connect) {
            p2p_stream_connect_cb cb = stream->on_connect;
            stream->on_connect = NULL;
            cb(stream, 0, NULL);
        }
        if (!stream->destroyed && stream->conn_open && stream->conn_connected &&
            stream->recv_active && !stream->recv_demand_inflight && stream->ctx &&
            stream->ctx->client_initialized) {
            if (cnet_receive(&stream->ctx->client, stream->conn, 1u) == SALTS_OK) {
                stream->recv_demand_inflight = 1;
            }
        }
    } else {
        if (stream->on_connect) {
            p2p_stream_connect_cb cb = stream->on_connect;
            stream->on_connect = NULL;
            cb(stream, -1, NULL);
        } else if (stream->on_close) {
            p2p_stream_close_cb cb = stream->on_close;
            stream->on_close = NULL;
            cb(stream);
        }
    }
    stream->in_callback--;
    p2p_stream_maybe_free(stream);
}

static int p2p_cnet_peer_to_sockaddr(const cnet_stream_peer *peer,
                                     struct sockaddr_storage *out) {
    if (!peer || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (peer->family == CNET_DATAGRAM_ADDRESS_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)out;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(peer->port);
        memcpy(&sin->sin_addr, peer->address, 4u);
        return 0;
    }
    if (peer->family == CNET_DATAGRAM_ADDRESS_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(peer->port);
        sin6->sin6_scope_id = peer->scope_id;
        memcpy(&sin6->sin6_addr, peer->address, 16u);
        return 0;
    }
    return -1;
}

static void p2p_stream_on_state(void *user, cnet_connection connection,
                                cnet_connection_state state,
                                const cnet_error *error) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)user;
    (void)error;

    if (!stream) {
        return;
    }

    if (stream->destroyed) {
        if (state == CNET_CONNECTION_CLOSED || state == CNET_CONNECTION_FAILED) {
            stream->conn_open = 0;
            stream->conn_connected = 0;
            stream->cnet_active = 0;
            p2p_stream_maybe_free(stream);
        }
        return;
    }

    if (stream->defer_connect_cb &&
        (state == CNET_CONNECTION_CONNECTED || state == CNET_CONNECTION_FAILED ||
         state == CNET_CONNECTION_CLOSED)) {
        if (state == CNET_CONNECTION_CONNECTED) {
            stream->conn = connection;
            stream->conn_open = 1;
            stream->conn_connected = 1;
            stream->deferred_connect_status = 0;
        } else {
            stream->conn_open = 0;
            stream->conn_connected = 0;
            stream->cnet_active = 0;
            stream->deferred_connect_status = -1;
        }
        if (!stream->deferred_connect_pending && stream->ctx) {
            stream->deferred_connect_pending = 1;
            if (p2p_cnet_post(stream->ctx, p2p_stream_deliver_deferred_connect,
                              stream, NULL) != 0) {
                stream->deferred_connect_pending = 0;
            }
        }
        return;
    }

    stream->in_callback++;
    if (state == CNET_CONNECTION_CONNECTED) {
        stream->conn = connection;
        stream->conn_open = 1;
        stream->conn_connected = 1;
        if (stream->on_connect) {
            p2p_stream_connect_cb cb = stream->on_connect;
            stream->on_connect = NULL;
            cb(stream, 0, NULL);
        }
        if (!stream->destroyed && stream->conn_open && stream->recv_active &&
            !stream->recv_demand_inflight && stream->ctx &&
            stream->ctx->client_initialized) {
            if (cnet_receive(&stream->ctx->client, connection, 1u) == SALTS_OK) {
                stream->recv_demand_inflight = 1;
            }
        }
    } else if (state == CNET_CONNECTION_FAILED || state == CNET_CONNECTION_CLOSED) {
        stream->conn_open = 0;
        stream->conn_connected = 0;
        stream->cnet_active = 0;
        if (stream->on_connect) {
            p2p_stream_connect_cb cb = stream->on_connect;
            stream->on_connect = NULL;
            cb(stream, -1, NULL);
        } else if (stream->on_close) {
            p2p_stream_close_cb cb = stream->on_close;
            stream->on_close = NULL;
            cb(stream);
        } else if (stream->recv_active && stream->on_recv) {
            p2p_stream_slice_t empty_slice = {NULL, 0u};
            p2p_stream_recv_cb cb = stream->on_recv;
            stream->recv_active = 0;
            stream->on_recv = NULL;
            (void)cb(stream, &empty_slice, NULL);
        }
    }
    stream->in_callback--;
    p2p_stream_maybe_free(stream);
}

static void p2p_stream_on_receive(void *user, cnet_connection connection,
                                  const cnet_receive_view *view) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)user;

    if (!stream) {
        return;
    }
    stream->recv_demand_inflight = 0;

    if (stream->destroyed || !view) {
        return;
    }

    if (!stream->recv_active || !stream->on_recv) {
        if (view->data && view->size > 0u) {
            size_t new_len = stream->pending_recv_len + view->size;
            uint8_t *grown = (uint8_t *)realloc(stream->pending_recv_bytes, new_len);
            if (grown) {
                memcpy(grown + stream->pending_recv_len, view->data, view->size);
                stream->pending_recv_bytes = grown;
                stream->pending_recv_len = new_len;
            }
        }
        return;
    }

    stream->in_callback++;
    {
        p2p_stream_slice_t slice;
        p2p_stream_recv_cb cb = stream->on_recv;
        int rc;

        slice.data = view->data;
        slice.length = view->size;
        rc = cb(stream, &slice, NULL);
        if (rc != 0 && !stream->destroyed && stream->conn_open) {
            p2p_cnet_stream_close(stream);
        }
    }
    stream->in_callback--;

    if (stream->destroyed) {
        p2p_stream_maybe_free(stream);
        return;
    }

    if (stream->conn_open && stream->recv_active && !stream->recv_demand_inflight &&
        stream->ctx && stream->ctx->client_initialized) {
        if (cnet_receive(&stream->ctx->client, connection, 1u) == SALTS_OK) {
            stream->recv_demand_inflight = 1;
        }
    }
}

static void p2p_stream_on_send(void *user, cnet_connection connection, size_t size) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)user;
    (void)connection;
    if (!stream) {
        return;
    }
    if (size >= stream->inflight_send_bytes) {
        stream->inflight_send_bytes = 0u;
    } else {
        stream->inflight_send_bytes -= size;
    }
}

static cnet_observer p2p_stream_make_observer(p2p_cnet_stream_t *stream) {
    cnet_observer obs;
    memset(&obs, 0, sizeof(obs));
    obs.on_state = p2p_stream_on_state;
    obs.on_receive = p2p_stream_on_receive;
    obs.on_send = p2p_stream_on_send;
    obs.user = stream;
    return obs;
}

static int p2p_cnet_drain_posts(p2p_cnet_context_t *ctx) {
    int processed = 0;

    if (!ctx || !ctx->post_mutex_initialized) {
        return 0;
    }

    for (;;) {
        p2p_post_item_t item;
        int has_item = 0;

        sync_mutex_lock(&ctx->post_mutex);
        if (ctx->post_count > 0u) {
            item = ctx->post_queue[ctx->post_head];
            ctx->post_head = (ctx->post_head + 1u) % P2P_CNET_POST_QUEUE_CAPACITY;
            ctx->post_count--;
            has_item = 1;
        }
        sync_mutex_unlock(&ctx->post_mutex);

        if (!has_item) {
            break;
        }
        if (item.cb) {
            item.cb(item.arg1, item.arg2);
        }
        processed++;
    }

    return processed;
}

static int p2p_cnet_poll_listener(p2p_cnet_context_t *ctx) {
    p2p_cnet_listener_t *listener;
    int accepted = 0;

    if (!ctx || !ctx->listener || !ctx->listener->open || !ctx->client_initialized) {
        return 0;
    }
    listener = ctx->listener;

    while (accepted < P2P_CNET_ACCEPT_BATCH_MAX && listener->open) {
        p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)calloc(1, sizeof(*stream));
        cnet_observer obs;
        cnet_connection conn;
        cnet_stream_peer peer;
        int rc;

        if (!stream) {
            break;
        }
        memset(&conn, 0, sizeof(conn));
        memset(&peer, 0, sizeof(peer));
        stream->ctx = ctx;
        stream->conn_open = 1;
        stream->cnet_active = 1;
        obs = p2p_stream_make_observer(stream);

        rc = cnet_listener_accept_peer(&listener->listener, &ctx->client, &obs,
                                       &conn, &peer);
        if (rc != SALTS_OK) {
            free(stream);
            break;
        }

        stream->conn = conn;
        stream->remote_peer = peer;
        stream->has_remote_peer = 1;
        accepted++;

        if (listener->accept_cb) {
            struct sockaddr_storage sa;
            void *peer_ptr = (p2p_cnet_peer_to_sockaddr(&peer, &sa) == 0) ? (void *)&sa : NULL;
            listener->accept_cb(listener, stream, peer_ptr);
        } else {
            p2p_cnet_stream_destroy(stream);
        }
    }

    return accepted;
}

static int p2p_cnet_poll_timer(p2p_cnet_context_t *ctx) {
    p2p_cnet_timer_t *timer;
    uint64_t now_ms;

    if (!ctx || !ctx->timer || !ctx->timer->active || !ctx->timer->cb) {
        return 0;
    }
    timer = ctx->timer;
    now_ms = monotonic_ms();
    if (now_ms < timer->next_fire_ms) {
        return 0;
    }

    if (timer->repeat_ms > 0u) {
        timer->next_fire_ms = now_ms + timer->repeat_ms;
    } else {
        timer->active = 0;
    }
    timer->cb(timer);
    return 1;
}

p2p_cnet_context_t *p2p_cnet_context_create(void) {
    p2p_cnet_context_t *ctx = (p2p_cnet_context_t *)calloc(1, sizeof(*ctx));
    cnet_client_config cfg;

    if (!ctx) {
        return NULL;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = p2p_default_io_backend();
    cfg.connection_capacity = 256u;
    cfg.command_capacity = 512u;
    cfg.request_capacity = 512u;
    cfg.completion_batch_capacity = 64u;
    cfg.event_capacity = 512u;
    cfg.max_send_bytes = 256u * 1024u;
    cfg.receive_buffer_bytes = 65536u;
    cfg.connect_timeout_ms = 10000u;

    if (cnet_client_init(&ctx->client, &cfg) != SALTS_OK) {
        free(ctx);
        return NULL;
    }
    ctx->client_initialized = 1;
    sync_mutex_init(&ctx->post_mutex);
    ctx->post_mutex_initialized = 1;
    atomic_init(&ctx->stopped, 0);
    return ctx;
}

void p2p_cnet_context_stop(p2p_cnet_context_t *ctx) {
    if (!ctx) {
        return;
    }
    atomic_store_explicit(&ctx->stopped, 1, memory_order_release);
}

int p2p_cnet_context_alive(const p2p_cnet_context_t *ctx) {
    if (!ctx || !ctx->client_initialized) {
        return 0;
    }
    return atomic_load_explicit(&ctx->stopped, memory_order_acquire) == 0;
}

void p2p_cnet_context_destroy(p2p_cnet_context_t *ctx) {
    if (!ctx) {
        return;
    }

    atomic_store_explicit(&ctx->stopped, 1, memory_order_release);
    if (ctx->listener) {
        p2p_cnet_listener_close(ctx->listener);
    }
    if (ctx->timer) {
        p2p_cnet_timer_destroy(ctx->timer);
    }
    (void)p2p_cnet_drain_posts(ctx);
    if (ctx->client_initialized) {
        (void)cnet_client_stop(&ctx->client, 1000u);
        cnet_client_destroy(&ctx->client);
        ctx->client_initialized = 0;
    }
    (void)p2p_cnet_drain_posts(ctx);
    if (ctx->post_mutex_initialized) {
        sync_mutex_destroy(&ctx->post_mutex);
        ctx->post_mutex_initialized = 0;
    }
    free(ctx);
}

int p2p_cnet_context_poll_ms(p2p_cnet_context_t *ctx, uint32_t timeout_ms) {
    size_t io_events = 0u;
    int total = 0;

    if (!ctx || !ctx->client_initialized) {
        return 0;
    }

    total += p2p_cnet_drain_posts(ctx);
    total += p2p_cnet_poll_listener(ctx);
    (void)cnet_client_poll(&ctx->client, timeout_ms, &io_events);
    total += (int)io_events;
    total += p2p_cnet_poll_listener(ctx);
    total += p2p_cnet_poll_timer(ctx);
    total += p2p_cnet_drain_posts(ctx);
    return total;
}

int p2p_cnet_context_run(p2p_cnet_context_t *ctx, int blocking) {
    if (!ctx || !ctx->client_initialized) {
        return 0;
    }
    if (!blocking) {
        return p2p_cnet_context_poll_ms(ctx, 0u);
    }
    while (atomic_load_explicit(&ctx->stopped, memory_order_acquire) == 0) {
        int active = p2p_cnet_context_poll_ms(ctx, 5u);
        if (active == 0) {
            sleep_ms(1u);
        }
    }
    return 0;
}

int p2p_cnet_post(p2p_cnet_context_t *ctx, p2p_post_cb cb, void *arg1, void *arg2) {
    size_t tail;

    if (!ctx || !cb || !ctx->post_mutex_initialized) {
        return SALTS_EINVAL;
    }

    sync_mutex_lock(&ctx->post_mutex);
    if (ctx->post_count >= P2P_CNET_POST_QUEUE_CAPACITY) {
        sync_mutex_unlock(&ctx->post_mutex);
        return SALTS_ENOMEM;
    }
    tail = (ctx->post_head + ctx->post_count) % P2P_CNET_POST_QUEUE_CAPACITY;
    ctx->post_queue[tail].cb = cb;
    ctx->post_queue[tail].arg1 = arg1;
    ctx->post_queue[tail].arg2 = arg2;
    ctx->post_count++;
    sync_mutex_unlock(&ctx->post_mutex);
    return 0;
}

p2p_cnet_stream_t *p2p_cnet_stream_create(p2p_cnet_context_t *ctx) {
    p2p_cnet_stream_t *stream;

    if (!ctx || !ctx->client_initialized) {
        return NULL;
    }
    stream = (p2p_cnet_stream_t *)calloc(1, sizeof(*stream));
    if (!stream) {
        return NULL;
    }
    stream->ctx = ctx;
    return stream;
}

void p2p_cnet_stream_close(p2p_cnet_stream_t *stream) {
    if (!stream) {
        return;
    }
    stream->recv_active = 0;
    if (stream->conn_open && stream->ctx && stream->ctx->client_initialized) {
        (void)cnet_close(&stream->ctx->client, stream->conn);
        stream->conn_open = 0;
        stream->conn_connected = 0;
    }
}

void p2p_cnet_stream_destroy(p2p_cnet_stream_t *stream) {
    if (!stream) {
        return;
    }
    stream->user_data = NULL;
    stream->on_connect = NULL;
    stream->on_recv = NULL;
    stream->on_close = NULL;
    stream->recv_active = 0;
    p2p_cnet_stream_close(stream);
    stream->destroyed = 1;
    p2p_stream_maybe_free(stream);
}

int p2p_cnet_stream_set_send_hwm(p2p_cnet_stream_t *stream, size_t hwm_bytes) {
    if (!stream || hwm_bytes == 0u) {
        return -1;
    }
    stream->send_hwm = hwm_bytes;
    return 0;
}

void p2p_cnet_stream_set_user_data(p2p_cnet_stream_t *stream, void *user_data) {
    if (stream) {
        stream->user_data = user_data;
    }
}

void *p2p_cnet_stream_get_user_data(const p2p_cnet_stream_t *stream) {
    return stream ? stream->user_data : NULL;
}

void p2p_cnet_stream_set_close_cb(p2p_cnet_stream_t *stream, p2p_stream_close_cb on_close) {
    if (stream) {
        stream->on_close = on_close;
    }
}

int p2p_cnet_stream_connect(p2p_cnet_stream_t *stream,
                            const char *host,
                            uint16_t port,
                            p2p_stream_connect_cb on_connect,
                            p2p_stream_close_cb on_close) {
    char uri[320];
    cnet_connect_options opts;
    cnet_observer obs;
    cnet_stream_peer remote_peer;
    struct in_addr v4;
    struct in6_addr v6;
    size_t io_events = 0u;
    int written;
    int rc;

    if (!stream || !stream->ctx || !stream->ctx->client_initialized || !host ||
        host[0] == '\0' || port == 0u) {
        return -1;
    }

    stream->on_connect = on_connect;
    stream->on_close = on_close;
    obs = p2p_stream_make_observer(stream);

    memset(&remote_peer, 0, sizeof(remote_peer));
    if (inet_pton(AF_INET, host, &v4) == 1) {
        remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV4;
        remote_peer.port = port;
        memcpy(remote_peer.address, &v4, 4u);
        rc = cnet_connect_peer(&stream->ctx->client, &remote_peer, NULL, &obs,
                               &stream->conn);
    } else if (inet_pton(AF_INET6, host, &v6) == 1) {
        remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV6;
        remote_peer.port = port;
        memcpy(remote_peer.address, &v6, 16u);
        rc = cnet_connect_peer(&stream->ctx->client, &remote_peer, NULL, &obs,
                               &stream->conn);
    } else {
        if (strchr(host, ':') && host[0] != '[') {
            written = fmt(uri, sizeof(uri), "tcp://[{}]:{}", host, (unsigned)port);
        } else {
            written = fmt(uri, sizeof(uri), "tcp://{}:{}", host, (unsigned)port);
        }
        if (written <= 0 || (size_t)written >= sizeof(uri)) {
            stream->on_connect = NULL;
            stream->on_close = NULL;
            return -1;
        }
        memset(&opts, 0, sizeof(opts));
        opts.uri = uri;
        opts.observer = obs;
        rc = cnet_connect(&stream->ctx->client, &opts, &stream->conn);
    }

    if (rc != SALTS_OK) {
        stream->on_connect = NULL;
        stream->on_close = NULL;
        return -1;
    }
    stream->conn_open = 1;
    stream->conn_connected = 0;
    stream->cnet_active = 1;

    /* Submit the nonblocking OS connect immediately while deferring any
     * synchronous completion callback to the caller's next event-loop poll. */
    stream->defer_connect_cb = 1;
    (void)cnet_client_poll(&stream->ctx->client, 0u, &io_events);
    stream->defer_connect_cb = 0;
    return 0;
}

int p2p_cnet_stream_recv_start(p2p_cnet_stream_t *stream, p2p_stream_recv_cb on_recv) {
    if (!stream || stream->destroyed || !stream->conn_open || !on_recv ||
        !stream->ctx || !stream->ctx->client_initialized) {
        return -1;
    }

    stream->on_recv = on_recv;
    stream->recv_active = 1;

    if (stream->pending_recv_bytes && stream->pending_recv_len > 0u) {
        uint8_t *buf = stream->pending_recv_bytes;
        size_t len = stream->pending_recv_len;
        p2p_stream_slice_t slice;
        int rc;

        stream->pending_recv_bytes = NULL;
        stream->pending_recv_len = 0u;
        slice.data = buf;
        slice.length = len;

        stream->in_callback++;
        rc = on_recv(stream, &slice, NULL);
        stream->in_callback--;
        free(buf);

        if (rc != 0 && !stream->destroyed && stream->conn_open) {
            p2p_cnet_stream_close(stream);
        }
        if (stream->destroyed) {
            p2p_stream_maybe_free(stream);
            return 0;
        }
    }

    if (stream->conn_open && stream->conn_connected && stream->recv_active &&
        !stream->recv_demand_inflight) {
        if (cnet_receive(&stream->ctx->client, stream->conn, 1u) != SALTS_OK) {
            return -1;
        }
        stream->recv_demand_inflight = 1;
    }

    return 0;
}

void p2p_cnet_stream_recv_stop(p2p_cnet_stream_t *stream) {
    if (!stream) {
        return;
    }
    stream->recv_active = 0;
}

int p2p_cnet_stream_send(p2p_cnet_stream_t *stream, const void *data, size_t len) {
    mem_buffer_t *buffer;
    int rc;

    if (!stream || stream->destroyed || !stream->conn_open || !stream->ctx ||
        !stream->ctx->client_initialized) {
        return -1;
    }
    if (len == 0u) {
        return 0;
    }
    if (!data) {
        return -1;
    }
    if (stream->send_hwm > 0u &&
        (len > stream->send_hwm ||
         stream->inflight_send_bytes > stream->send_hwm - len)) {
        return SALTS_ENOBUFS;
    }

    buffer = mem_get_buffer(mem_global(), len);
    if (!buffer) {
        return SALTS_ENOMEM;
    }
    memcpy(buffer->data, data, len);
    buffer->used = len;
    rc = cnet_send_buffer(&stream->ctx->client, stream->conn, buffer);
    mem_buffer_release(buffer);
    if (rc == SALTS_OK) {
        stream->inflight_send_bytes += len;
        return 0;
    }
    return rc == SALTS_ENOBUFS ? SALTS_ENOBUFS : -1;
}

int p2p_cnet_stream_get_peer_addr(const p2p_cnet_stream_t *stream,
                                  struct sockaddr_storage *out_addr) {
    cnet_stream_peer peer;

    if (!stream || !out_addr) {
        return -1;
    }
    if (stream->has_remote_peer) {
        return p2p_cnet_peer_to_sockaddr(&stream->remote_peer, out_addr);
    }
    if (stream->conn_open && stream->ctx && stream->ctx->client_initialized) {
        memset(&peer, 0, sizeof(peer));
        if (cnet_connection_remote_peer(&stream->ctx->client, stream->conn, &peer) == SALTS_OK) {
            return p2p_cnet_peer_to_sockaddr(&peer, out_addr);
        }
    }
    return -1;
}

p2p_cnet_listener_t *p2p_cnet_listener_start(p2p_cnet_context_t *ctx,
                                             const char *host,
                                             uint16_t port,
                                             size_t backlog,
                                             p2p_listener_accept_cb accept_cb) {
    p2p_cnet_listener_t *listener;
    cnet_listener_config cfg;

    if (!ctx || !ctx->client_initialized || ctx->listener) {
        return NULL;
    }

    listener = (p2p_cnet_listener_t *)calloc(1, sizeof(*listener));
    if (!listener) {
        return NULL;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = p2p_default_io_backend();
    cfg.host = (host && host[0] != '\0') ? host : "0.0.0.0";
    cfg.port = port;
    cfg.backlog = backlog > 0u ? backlog : 128u;

    if (cnet_listener_init(&listener->listener, &cfg) != SALTS_OK) {
        free(listener);
        return NULL;
    }

    listener->ctx = ctx;
    listener->open = 1;
    listener->accept_cb = accept_cb;
    ctx->listener = listener;
    return listener;
}

void p2p_cnet_listener_set_user_data(p2p_cnet_listener_t *listener, void *user_data) {
    if (listener) {
        listener->user_data = user_data;
    }
}

void *p2p_cnet_listener_get_user_data(const p2p_cnet_listener_t *listener) {
    return listener ? listener->user_data : NULL;
}

void p2p_cnet_listener_close(p2p_cnet_listener_t *listener) {
    if (!listener) {
        return;
    }
    if (listener->open) {
        (void)cnet_listener_close(&listener->listener);
        listener->open = 0;
    }
    if (listener->ctx && listener->ctx->listener == listener) {
        listener->ctx->listener = NULL;
    }
    free(listener);
}

p2p_cnet_timer_t *p2p_cnet_timer_create(p2p_cnet_context_t *ctx) {
    p2p_cnet_timer_t *timer;

    if (!ctx) {
        return NULL;
    }
    timer = (p2p_cnet_timer_t *)calloc(1, sizeof(*timer));
    if (!timer) {
        return NULL;
    }
    timer->ctx = ctx;
    ctx->timer = timer;
    return timer;
}

void p2p_cnet_timer_set_data(p2p_cnet_timer_t *timer, void *data) {
    if (timer) {
        timer->data = data;
    }
}

void *p2p_cnet_timer_get_data(const p2p_cnet_timer_t *timer) {
    return timer ? timer->data : NULL;
}

void p2p_cnet_timer_start(p2p_cnet_timer_t *timer,
                          p2p_timer_cb cb,
                          uint64_t timeout_ms,
                          uint64_t repeat_ms) {
    if (!timer || !cb) {
        return;
    }
    timer->cb = cb;
    timer->repeat_ms = repeat_ms;
    timer->next_fire_ms = monotonic_ms() + timeout_ms;
    timer->active = 1;
}

void p2p_cnet_timer_stop(p2p_cnet_timer_t *timer) {
    if (timer) {
        timer->active = 0;
    }
}

void p2p_cnet_timer_destroy(p2p_cnet_timer_t *timer) {
    if (!timer) {
        return;
    }
    timer->active = 0;
    if (timer->ctx && timer->ctx->timer == timer) {
        timer->ctx->timer = NULL;
    }
    free(timer);
}
