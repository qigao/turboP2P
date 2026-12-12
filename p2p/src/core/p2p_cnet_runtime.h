#ifndef P2P_CNET_RUNTIME_H
#define P2P_CNET_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct p2p_loop_s p2p_cnet_context_t;
typedef struct p2p_cnet_stream_s p2p_cnet_stream_t;
typedef struct p2p_cnet_listener_s p2p_cnet_listener_t;
typedef struct p2p_cnet_timer_s p2p_cnet_timer_t;

typedef struct {
    const void *data;
    size_t length;
} p2p_stream_slice_t;

typedef void (*p2p_stream_connect_cb)(void *handle, int status, void *peer);
typedef int (*p2p_stream_recv_cb)(void *handle, const p2p_stream_slice_t *slice, void *peer);
typedef void (*p2p_stream_close_cb)(void *handle);
typedef void (*p2p_listener_accept_cb)(void *server_handle, void *client_handle, void *peer);
typedef void (*p2p_timer_cb)(p2p_cnet_timer_t *timer);
typedef void (*p2p_post_cb)(void *arg1, void *arg2);

/* Context (event loop owner) */
p2p_cnet_context_t *p2p_cnet_context_create(void);
void p2p_cnet_context_destroy(p2p_cnet_context_t *ctx);
void p2p_cnet_context_stop(p2p_cnet_context_t *ctx);
int p2p_cnet_context_alive(const p2p_cnet_context_t *ctx);
int p2p_cnet_context_run(p2p_cnet_context_t *ctx, int blocking);
int p2p_cnet_context_poll_ms(p2p_cnet_context_t *ctx, uint32_t timeout_ms);
int p2p_cnet_post(p2p_cnet_context_t *ctx, p2p_post_cb cb, void *arg1, void *arg2);

/* Stream */
p2p_cnet_stream_t *p2p_cnet_stream_create(p2p_cnet_context_t *ctx);
void p2p_cnet_stream_destroy(p2p_cnet_stream_t *stream);
void p2p_cnet_stream_close(p2p_cnet_stream_t *stream);
int p2p_cnet_stream_set_send_hwm(p2p_cnet_stream_t *stream, size_t hwm_bytes);
void p2p_cnet_stream_set_user_data(p2p_cnet_stream_t *stream, void *user_data);
void *p2p_cnet_stream_get_user_data(const p2p_cnet_stream_t *stream);
void p2p_cnet_stream_set_close_cb(p2p_cnet_stream_t *stream, p2p_stream_close_cb on_close);
int p2p_cnet_stream_connect(p2p_cnet_stream_t *stream,
                            const char *host,
                            uint16_t port,
                            p2p_stream_connect_cb on_connect,
                            p2p_stream_close_cb on_close);
int p2p_cnet_stream_recv_start(p2p_cnet_stream_t *stream, p2p_stream_recv_cb on_recv);
void p2p_cnet_stream_recv_stop(p2p_cnet_stream_t *stream);
int p2p_cnet_stream_send(p2p_cnet_stream_t *stream, const void *data, size_t len);
int p2p_cnet_stream_get_peer_addr(const p2p_cnet_stream_t *stream,
                                  struct sockaddr_storage *out_addr);

/* Listener */
p2p_cnet_listener_t *p2p_cnet_listener_start(p2p_cnet_context_t *ctx,
                                             const char *host,
                                             uint16_t port,
                                             size_t backlog,
                                             p2p_listener_accept_cb accept_cb);
void p2p_cnet_listener_set_user_data(p2p_cnet_listener_t *listener, void *user_data);
void *p2p_cnet_listener_get_user_data(const p2p_cnet_listener_t *listener);
void p2p_cnet_listener_close(p2p_cnet_listener_t *listener);

/* Timer */
p2p_cnet_timer_t *p2p_cnet_timer_create(p2p_cnet_context_t *ctx);
void p2p_cnet_timer_set_data(p2p_cnet_timer_t *timer, void *data);
void *p2p_cnet_timer_get_data(const p2p_cnet_timer_t *timer);
void p2p_cnet_timer_start(p2p_cnet_timer_t *timer,
                          p2p_timer_cb cb,
                          uint64_t timeout_ms,
                          uint64_t repeat_ms);
void p2p_cnet_timer_stop(p2p_cnet_timer_t *timer);
void p2p_cnet_timer_destroy(p2p_cnet_timer_t *timer);

#ifdef __cplusplus
}
#endif

#endif /* P2P_CNET_RUNTIME_H */
