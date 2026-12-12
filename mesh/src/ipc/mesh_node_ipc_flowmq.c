#include "mesh_node_ipc_flowmq.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MESH_NODE_IPC_CERTIFICATE_SHA256_PREFIX "sha256:"
#define MESH_NODE_IPC_CERTIFICATE_SHA256_HEX_SIZE 64u
#define MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE \
  ((sizeof(MESH_NODE_IPC_CERTIFICATE_SHA256_PREFIX) - 1u) + \
   MESH_NODE_IPC_CERTIFICATE_SHA256_HEX_SIZE)

struct mesh_node_ipc_flowmq_worker_v1_s {
  mesh_node_ipc_flowmq_v1_t *adapter;
  sync_mutex_t lock;
  sync_cond_t start_cond;
  sync_cond_t tx_cond;
  sync_thread_t thread;
  int thread_started;
  int start_done;
  int start_status;
  int stop_requested;

  /* Copied immutable endpoint config. */
  char host[128];
  int port;
  char ca_file[512];
  char cert_file[512];
  char key_file[512];
  char key_password[256];
  char server_name[128];
  char expected_cert_sha256[MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE + 1u];
  char expected_cert_sha256_next[MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE + 1u];
  uint64_t identity_policy_generation;
  uint64_t heartbeat_interval_ms;
  uint64_t heartbeat_timeout_ms;
  uint64_t reconnect_initial_ms;
  uint64_t reconnect_max_ms;
  uint64_t send_timeout_ms;

  /* Bounded single-slot fenced send lane. */
  uint8_t tx_buf[MESH_NODE_IPC_MAX_FRAME_SIZE_V1];
  size_t tx_len;
  uint64_t tx_deadline_ms;
  int tx_pending;
  int tx_done;
  int tx_status;
  int tx_in_flight;

  /* Admission stats protected by lock. */
  size_t send_pending;
  size_t send_pending_bytes;
  size_t send_high_water;
  size_t send_high_water_bytes;
  uint64_t send_rejected_full;
  uint64_t send_completed;
  uint64_t send_admission_failed;
};

static int nonempty(const char *value) { return value && value[0] != '\0'; }

static int copy_str(char *dst, size_t cap, const char *src) {
  size_t len;
  if (!dst || cap == 0u) return -1;
  if (!src) {
    dst[0] = '\0';
    return 0;
  }
  len = strlen(src);
  if (len >= cap) return -1;
  memcpy(dst, src, len + 1u);
  return 0;
}

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int certificate_sha256_valid(const char *value) {
  size_t index;
  if (!value || strlen(value) != MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE ||
      memcmp(value, MESH_NODE_IPC_CERTIFICATE_SHA256_PREFIX,
             sizeof(MESH_NODE_IPC_CERTIFICATE_SHA256_PREFIX) - 1u) != 0)
    return 0;
  for (index = sizeof(MESH_NODE_IPC_CERTIFICATE_SHA256_PREFIX) - 1u;
       index < MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE; ++index) {
    if (!((value[index] >= '0' && value[index] <= '9') ||
          (value[index] >= 'a' && value[index] <= 'f')))
      return 0;
  }
  return 1;
}

static int loopback_host(const char *host) {
  return host && (strcmp(host, "127.0.0.1") == 0 ||
                  strcmp(host, "::1") == 0 ||
                  strcmp(host, "localhost") == 0);
}

static int finite_timeout(uint64_t value) { return value != 0u; }

static int mesh_identity_valid(const char *identity) {
  size_t size;
  if (!nonempty(identity)) return 0;
  size = strlen(identity);
  if (size > FLOWMQ_PROTOCOL_MAX_IDENTITY_SIZE || identity[0] == ' ' ||
      identity[size - 1u] == ' ')
    return 0;
  for (size_t i = 0u; i < size; ++i) {
    unsigned char value = (unsigned char)identity[i];
    if (value < 0x20u || value > 0x7eu) return 0;
  }
  return 1;
}

static mesh_control_result_t map_flow_status(int status) {
  switch (status) {
    case SALTS_OK: return MESH_CONTROL_OK;
    case SALTS_EINVAL:
    case SALTS_ERANGE:
    case SALTS_EPROTO:
    case SALTS_EMSGSIZE: return MESH_CONTROL_INVALID_ARG;
    case SALTS_ENOMEM:
    case SALTS_ENOSPC:
    case SALTS_ENOBUFS:
    case SALTS_EBUSY: return MESH_CONTROL_RESOURCE_EXHAUSTED;
    case SALTS_ENOENT:
    case SALTS_ENOTCONN: return MESH_CONTROL_PROVIDER_UNAVAILABLE;
    case SALTS_ETIMEDOUT: return MESH_CONTROL_TIMEOUT;
    case SALTS_EPERM: return MESH_CONTROL_UNAUTHORIZED;
    case SALTS_ECANCELED:
    case SALTS_ESHUTDOWN: return MESH_CONTROL_CLOSED;
    default: return MESH_CONTROL_INVALID_STATE;
  }
}

static int format_tls_uri(const char *host, int port, char *out, size_t cap) {
  int written;
  if (!host || port <= 0 || port > 65535 || !out || cap == 0u) return -1;
  if (strcmp(host, "::1") == 0) {
    written = snprintf(out, cap, "tls://[::1]:%d", port);
  } else {
    const char *dial_host = strcmp(host, "localhost") == 0 ? "127.0.0.1" : host;
    written = snprintf(out, cap, "tls://%s:%d", dial_host, port);
  }
  return (written > 0 && (size_t)written < cap) ? 0 : -1;
}

static int set_string_opt(flowmq_socket_t *sock, int opt, const char *val) {
  if (!nonempty(val)) return SALTS_OK;
  return flowmq_setsockopt(sock, opt, val, strlen(val));
}

/* ============================================================================
 * Client-side CNet TLS 1.3 leaf-certificate SHA-256 pin verification
 * ============================================================================ */

typedef struct {
  int connected;
  int closed;
  int error_status;
} tls_pin_probe_state_t;

static void tls_pin_probe_on_state(void *user, cnet_connection conn,
                                   cnet_connection_state state,
                                   const cnet_error *error) {
  tls_pin_probe_state_t *st = (tls_pin_probe_state_t *)user;
  (void)conn;
  if (!st) return;
  if (state == CNET_CONNECTION_CONNECTED) {
    st->connected = 1;
  } else if (state == CNET_CONNECTION_CLOSED ||
             state == CNET_CONNECTION_FAILED) {
    st->closed = 1;
    if (error && error->status != SALTS_OK && st->error_status == SALTS_OK) {
      st->error_status = error->status;
    }
  }
}

static int verify_server_tls_pin_once(const mesh_node_ipc_flowmq_worker_v1_t *w,
                                      const char *uri,
                                      uint32_t budget_ms) {
  cnet_client_config client_cfg;
  cnet_client client = {0};
  cnet_tls_client_config tls_cfg;
  cnet_tls_client tls = {0};
  cnet_connect_options conn_opts;
  cnet_connection conn = {0};
  tls_pin_probe_state_t st = {0};
  char hex_buf[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
  char sha256_text[MESH_NODE_IPC_CERTIFICATE_SHA256_SIZE + 1u];
  uint64_t deadline;
  int rc;

  memset(&client_cfg, 0, sizeof(client_cfg));
  client_cfg.backend = default_io_backend();
  client_cfg.connection_capacity = 2u;
  client_cfg.command_capacity = 16u;
  client_cfg.request_capacity = 16u;
  client_cfg.completion_batch_capacity = 16u;
  client_cfg.event_capacity = 32u;
  client_cfg.receive_buffer_bytes = 16384u;
  client_cfg.tls_io_buffer_bytes = 32768u;
  client_cfg.max_send_bytes = 16384u;
  client_cfg.connect_timeout_ms = budget_ms;
  client_cfg.read_timeout_ms = budget_ms;
  client_cfg.write_timeout_ms = budget_ms;
  client_cfg.tls_handshake_timeout_ms = budget_ms;

  rc = cnet_client_init(&client, &client_cfg);
  if (rc != SALTS_OK) return rc;

  memset(&tls_cfg, 0, sizeof(tls_cfg));
  tls_cfg.size = sizeof(tls_cfg);
  tls_cfg.ca_file = w->ca_file;
  tls_cfg.cert_file = w->cert_file;
  tls_cfg.key_file = w->key_file;
  tls_cfg.key_password = nonempty(w->key_password) ? w->key_password : NULL;
  tls_cfg.server_name = w->server_name;
  tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  tls_cfg.minimum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  tls_cfg.maximum_version = CNET_TLS_PROTOCOL_VERSION_1_3;

  rc = cnet_tls_client_init(&tls, &tls_cfg);
  if (rc != SALTS_OK) {
    (void)cnet_client_destroy(&client);
    return rc;
  }

  memset(&conn_opts, 0, sizeof(conn_opts));
  conn_opts.uri = uri;
  conn_opts.tls_client = &tls;
  conn_opts.observer.on_state = tls_pin_probe_on_state;
  conn_opts.observer.user = &st;

  rc = cnet_connect(&client, &conn_opts, &conn);
  if (rc == SALTS_OK) {
    deadline = monotonic_ms() + budget_ms;
    while (!st.connected && !st.closed) {
      size_t events = 0u;
      if (monotonic_ms() >= deadline) {
        rc = SALTS_ETIMEDOUT;
        break;
      }
      (void)cnet_client_poll(&client, 5u, &events);
    }
    if (st.connected && !st.closed) {
      memset(hex_buf, 0, sizeof(hex_buf));
      rc = cnet_tls_peer_certificate_sha256(&client, conn, hex_buf);
      if (rc == SALTS_OK) {
        vstr expected_id = {
            (char *)w->adapter->expected_peer_identity,
            strlen(w->adapter->expected_peer_identity)
        };
        snprintf(sha256_text, sizeof(sha256_text), "sha256:%s", hex_buf);
        rc = flowmq_tls_identity_map_verify(w->adapter->identity_map,
                                            sha256_text, expected_id);
      }
    } else if (rc == SALTS_OK) {
      rc = st.error_status != SALTS_OK ? st.error_status : SALTS_EPERM;
    }
    (void)cnet_close(&client, conn);
    {
      uint64_t close_deadline = monotonic_ms() + 200u;
      while (!st.closed && monotonic_ms() < close_deadline) {
        size_t events = 0u;
        (void)cnet_client_poll(&client, 5u, &events);
      }
    }
  }

  (void)cnet_client_destroy(&client);
  cnet_tls_client_destroy(&tls);
  return rc;
}

static int verify_server_tls_pin_until(mesh_node_ipc_flowmq_worker_v1_t *w,
                                       const char *uri,
                                       uint64_t deadline_ms) {
  int last_rc = SALTS_ETIMEDOUT;
  for (;;) {
    uint64_t now = monotonic_ms();
    uint32_t remain;
    int stopped;

    sync_mutex_lock(&w->lock);
    stopped = w->stop_requested;
    sync_mutex_unlock(&w->lock);
    if (stopped) return SALTS_ECANCELED;
    if (now >= deadline_ms) return SALTS_ETIMEDOUT;

    remain = (uint32_t)((deadline_ms - now) > 250u ? 250u : (deadline_ms - now));
    if (remain == 0u) remain = 1u;
    last_rc = verify_server_tls_pin_once(w, uri, remain);
    if (last_rc == SALTS_OK) return SALTS_OK;
    if (monotonic_ms() >= deadline_ms) return SALTS_ETIMEDOUT;
    sleep_ms(15u);
  }
}

/* ============================================================================
 * Dedicated FlowMQ single-owner progress worker
 * ============================================================================ */

static int configure_common_socket_opts(flowmq_socket_t *sock,
                                        const mesh_node_ipc_flowmq_worker_v1_t *w) {
  int hb_ivl = (int)w->heartbeat_interval_ms;
  int hb_timeout = (int)w->heartbeat_timeout_ms;
  int hwm = 32;
  int rc;

  rc = set_string_opt(sock, FLOWMQ_IDENTITY, w->adapter->own_identity);
  if (rc != SALTS_OK) return rc;
  rc = flowmq_setsockopt(sock, FLOWMQ_SNDHWM, &hwm, sizeof(hwm));
  if (rc != SALTS_OK) return rc;
  rc = flowmq_setsockopt(sock, FLOWMQ_RCVHWM, &hwm, sizeof(hwm));
  if (rc != SALTS_OK) return rc;
  rc = flowmq_setsockopt(sock, FLOWMQ_HEARTBEAT_IVL, &hb_ivl, sizeof(hb_ivl));
  if (rc != SALTS_OK) return rc;
  rc = flowmq_setsockopt(sock, FLOWMQ_HEARTBEAT_TIMEOUT, &hb_timeout, sizeof(hb_timeout));
  if (rc != SALTS_OK) return rc;
  rc = set_string_opt(sock, FLOWMQ_TLS_CA_FILE, w->ca_file);
  if (rc != SALTS_OK) return rc;
  rc = set_string_opt(sock, FLOWMQ_TLS_CERT_FILE, w->cert_file);
  if (rc != SALTS_OK) return rc;
  rc = set_string_opt(sock, FLOWMQ_TLS_KEY_FILE, w->key_file);
  if (rc != SALTS_OK) return rc;
  if (nonempty(w->key_password)) {
    rc = set_string_opt(sock, FLOWMQ_TLS_KEY_PASSWORD, w->key_password);
    if (rc != SALTS_OK) return rc;
  }
  return SALTS_OK;
}

static void drain_inbound_messages(mesh_node_ipc_flowmq_worker_v1_t *w,
                                   flowmq_socket_t *sock,
                                   uint8_t *recv_buf,
                                   size_t recv_cap) {
  mesh_node_ipc_flowmq_v1_t *adapter = w->adapter;
  for (int iter = 0; iter < 16; ++iter) {
    if (adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
      char peer_id[FLOWMQ_PROTOCOL_MAX_IDENTITY_SIZE + 1u];
      size_t id_len = 0u;
      int more = 0;
      size_t more_size = sizeof(more);
      size_t payload_len = 0u;
      int rc = flowmq_recv(sock, peer_id, sizeof(peer_id) - 1u, &id_len,
                           FLOWMQ_DONTWAIT);
      if (rc != SALTS_OK) break;
      peer_id[id_len] = '\0';
      if (flowmq_getsockopt(sock, FLOWMQ_RCVMORE, &more, &more_size) != SALTS_OK ||
          !more) {
        atomic_fetch_add_explicit(&adapter->receive_rejected, 1u,
                                  memory_order_relaxed);
        continue;
      }
      rc = flowmq_recv(sock, recv_buf, recv_cap, &payload_len, FLOWMQ_DONTWAIT);
      if (rc != SALTS_OK) {
        atomic_fetch_add_explicit(&adapter->receive_rejected, 1u,
                                  memory_order_relaxed);
        break;
      }
      /* Drain any unexpected extra multipart parts. */
      for (;;) {
        more = 0;
        more_size = sizeof(more);
        if (flowmq_getsockopt(sock, FLOWMQ_RCVMORE, &more, &more_size) != SALTS_OK ||
            !more)
          break;
        size_t discard_len = 0u;
        if (flowmq_recv(sock, recv_buf, recv_cap, &discard_len, FLOWMQ_DONTWAIT) != SALTS_OK)
          break;
      }
      if (strcmp(peer_id, adapter->expected_peer_identity) != 0) {
        atomic_fetch_add_explicit(&adapter->receive_rejected, 1u,
                                  memory_order_relaxed);
        continue;
      }
      if (mesh_node_ipc_channel_try_push_v1(adapter->inbound, recv_buf,
                                            payload_len) == MESH_CONTROL_OK) {
        atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
      } else {
        atomic_fetch_add_explicit(&adapter->receive_rejected, 1u,
                                  memory_order_relaxed);
      }
    } else {
      size_t payload_len = 0u;
      int rc = flowmq_recv(sock, recv_buf, recv_cap, &payload_len,
                           FLOWMQ_DONTWAIT);
      if (rc != SALTS_OK) break;
      if (mesh_node_ipc_channel_try_push_v1(adapter->inbound, recv_buf,
                                            payload_len) == MESH_CONTROL_OK) {
        atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
      } else {
        atomic_fetch_add_explicit(&adapter->receive_rejected, 1u,
                                  memory_order_relaxed);
      }
    }
  }
}

static void finish_worker_tx(mesh_node_ipc_flowmq_worker_v1_t *w, int status) {
  sync_mutex_lock(&w->lock);
  w->tx_pending = 0;
  w->tx_done = 1;
  w->tx_status = status;
  w->send_pending = 0u;
  w->send_pending_bytes = 0u;
  if (status == SALTS_OK) {
    w->send_completed++;
  } else {
    w->send_admission_failed++;
  }
  sync_cond_broadcast(&w->tx_cond);
  sync_mutex_unlock(&w->lock);
}

static void flowmq_worker_entry(void *arg) {
  mesh_node_ipc_flowmq_worker_v1_t *w =
      (mesh_node_ipc_flowmq_worker_v1_t *)arg;
  mesh_node_ipc_flowmq_v1_t *adapter = w->adapter;
  flowmq_ctx_t *ctx = NULL;
  flowmq_socket_t *sock = NULL;
  char uri[256];
  uint8_t *recv_buf = NULL;
  int rc = SALTS_OK;
  uint64_t start_deadline = monotonic_ms() + w->send_timeout_ms;

  if (format_tls_uri(w->host, w->port, uri, sizeof(uri)) != 0) {
    rc = SALTS_EINVAL;
    goto signal_start_fail;
  }

  recv_buf = (uint8_t *)malloc(MESH_NODE_IPC_MAX_FRAME_SIZE_V1);
  if (!recv_buf) {
    rc = SALTS_ENOMEM;
    goto signal_start_fail;
  }

  /* On CONNECT (DEALER), verify server's TLS 1.3 leaf certificate SHA-256 pin
   * against identity_map before establishing the FlowMQ session. */
  if (adapter->mode == MESH_NODE_IPC_FLOWMQ_CONNECT_V1) {
    rc = verify_server_tls_pin_until(w, uri, start_deadline);
    if (rc != SALTS_OK) {
      goto signal_start_fail;
    }
  }

  ctx = flowmq_ctx_new();
  if (!ctx) {
    rc = SALTS_ENOMEM;
    goto signal_start_fail;
  }

  sock = flowmq_socket(ctx, adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1
                                ? FLOWMQ_ROUTER
                                : FLOWMQ_DEALER);
  if (!sock) {
    rc = SALTS_ENOMEM;
    goto signal_start_fail;
  }

  rc = configure_common_socket_opts(sock, w);
  if (rc != SALTS_OK) goto signal_start_fail;

  if (adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
    int require_client = 1;
    flowmq_tls_identity_binding_t bindings[2];
    flowmq_tls_identity_map_config_t policy = FLOWMQ_TLS_IDENTITY_MAP_CONFIG_INIT;
    size_t binding_count = 1u;

    rc = flowmq_socket_set_peer_capacity(sock, 1u);
    if (rc != SALTS_OK) goto signal_start_fail;
    rc = flowmq_setsockopt(sock, FLOWMQ_TLS_REQUIRE_CLIENT_CERTIFICATE,
                           &require_client, sizeof(require_client));
    if (rc != SALTS_OK) goto signal_start_fail;

    memset(bindings, 0, sizeof(bindings));
    bindings[0].size = sizeof(bindings[0]);
    bindings[0].certificate_sha256 = w->expected_cert_sha256;
    bindings[0].hello_identity = adapter->expected_peer_identity;
    if (nonempty(w->expected_cert_sha256_next)) {
      bindings[1].size = sizeof(bindings[1]);
      bindings[1].certificate_sha256 = w->expected_cert_sha256_next;
      bindings[1].hello_identity = adapter->expected_peer_identity;
      binding_count = 2u;
    }
    policy.bindings = bindings;
    policy.binding_count = binding_count;
    policy.policy_generation = w->identity_policy_generation;
    rc = flowmq_setsockopt(sock, FLOWMQ_TLS_IDENTITY_POLICY,
                           &policy, sizeof(policy));
    if (rc != SALTS_OK) goto signal_start_fail;

    rc = flowmq_bind(sock, uri);
    if (rc != SALTS_OK) goto signal_start_fail;
  } else {
    flowmq_reconnect_config_t reconnect;
    rc = set_string_opt(sock, FLOWMQ_TLS_SERVER_NAME, w->server_name);
    if (rc != SALTS_OK) goto signal_start_fail;
    reconnect.max_attempts = 1000u;
    reconnect.episode_timeout_ms = 30000u;
    reconnect.initial_backoff_ms = (uint32_t)(w->reconnect_initial_ms > UINT32_MAX
                                                  ? UINT32_MAX
                                                  : w->reconnect_initial_ms);
    reconnect.max_backoff_ms = (uint32_t)(w->reconnect_max_ms > UINT32_MAX
                                              ? UINT32_MAX
                                              : w->reconnect_max_ms);
    rc = flowmq_setsockopt(sock, FLOWMQ_RECONNECT, &reconnect, sizeof(reconnect));
    if (rc != SALTS_OK) goto signal_start_fail;

    rc = flowmq_connect(sock, uri);
    if (rc != SALTS_OK) goto signal_start_fail;

    /* Wait until mTLS + FMQ HELLO/SETTINGS reaches READY within start_deadline. */
    for (;;) {
      flowmq_pollitem_t item = {sock, FLOWMQ_POLLIN | FLOWMQ_POLLOUT, 0};
      size_t ready = 0u;
      int stopped;
      uint64_t now = monotonic_ms();

      sync_mutex_lock(&w->lock);
      stopped = w->stop_requested;
      sync_mutex_unlock(&w->lock);
      if (stopped) {
        rc = SALTS_ECANCELED;
        goto signal_start_fail;
      }
      if (now >= start_deadline) {
        rc = SALTS_ETIMEDOUT;
        goto signal_start_fail;
      }
      rc = flowmq_poll(&item, 1u, 5u, &ready);
      if (rc != SALTS_OK) {
        rc = SALTS_ETIMEDOUT;
        goto signal_start_fail;
      }
      if ((item.revents & FLOWMQ_POLLOUT) != 0) {
        rc = SALTS_OK;
        break;
      }
      if ((item.revents & FLOWMQ_POLLERR) != 0) {
        /* Peer rejected our cert/identity or EKU mismatch: keep waiting until
         * start_deadline so start_v1 reports MESH_CONTROL_TIMEOUT. */
        sleep_ms(5u);
      }
    }
  }

  /* Signal successful startup. */
  sync_mutex_lock(&w->lock);
  w->start_status = SALTS_OK;
  w->start_done = 1;
  sync_cond_broadcast(&w->start_cond);
  sync_mutex_unlock(&w->lock);

  /* Main FlowMQ progress loop. */
  for (;;) {
    int stopped;
    int has_tx;
    flowmq_pollitem_t item;
    size_t ready = 0u;

    sync_mutex_lock(&w->lock);
    stopped = w->stop_requested;
    has_tx = w->tx_pending;
    sync_mutex_unlock(&w->lock);
    if (stopped) break;

    item.socket = sock;
    item.events = (short)(FLOWMQ_POLLIN | (has_tx ? FLOWMQ_POLLOUT : 0));
    item.revents = 0;
    (void)flowmq_poll(&item, 1u, has_tx ? 0u : 1u, &ready);

    /* Update ROUTER peer route_generation mirror. */
    if (adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
      flowmq_router_peer_status_t peer_status = FLOWMQ_ROUTER_PEER_STATUS_INIT;
      int st_rc = flowmq_router_peer_status(
          sock, adapter->expected_peer_identity,
          strlen(adapter->expected_peer_identity), &peer_status);
      if (st_rc == SALTS_OK && peer_status.ready) {
        if (atomic_load_explicit(&adapter->route_generation,
                                 memory_order_acquire) == 0u) {
          atomic_store_explicit(&adapter->route_generation, 1u,
                                memory_order_release);
        }
      } else {
        atomic_store_explicit(&adapter->route_generation, 0u,
                              memory_order_release);
      }
    }

    if ((item.revents & FLOWMQ_POLLIN) != 0) {
      drain_inbound_messages(w, sock, recv_buf, MESH_NODE_IPC_MAX_FRAME_SIZE_V1);
    }

    {
      int send_rc;
      uint64_t tx_deadline;
      size_t tx_len;
      uint8_t tx_copy[MESH_NODE_IPC_MAX_FRAME_SIZE_V1];

      sync_mutex_lock(&w->lock);
      has_tx = w->tx_pending;
      tx_len = w->tx_len;
      tx_deadline = w->tx_deadline_ms;
      if (has_tx && tx_len <= sizeof(tx_copy)) {
        memcpy(tx_copy, w->tx_buf, tx_len);
      }
      sync_mutex_unlock(&w->lock);

      if (has_tx) {
        if (adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
          send_rc = flowmq_router_try_send(
              sock, adapter->expected_peer_identity,
              strlen(adapter->expected_peer_identity), tx_copy, tx_len);
          if (send_rc == SALTS_OK) {
            finish_worker_tx(w, SALTS_OK);
          } else if (send_rc == SALTS_ENOENT || send_rc == SALTS_ENOTCONN) {
            finish_worker_tx(w, SALTS_ENOTCONN);
          } else if (send_rc == SALTS_EBUSY || send_rc == SALTS_ENOBUFS) {
            if (monotonic_ms() >= tx_deadline) {
              finish_worker_tx(w, SALTS_ETIMEDOUT);
            }
          } else {
            finish_worker_tx(w, send_rc);
          }
        } else {
          send_rc = flowmq_send(sock, tx_copy, tx_len, FLOWMQ_DONTWAIT);
          if (send_rc == SALTS_OK) {
            finish_worker_tx(w, SALTS_OK);
          } else if (send_rc == SALTS_EBUSY || send_rc == SALTS_ENOBUFS ||
                     send_rc == SALTS_ENOTCONN) {
            if (monotonic_ms() >= tx_deadline) {
              finish_worker_tx(w, SALTS_ETIMEDOUT);
            }
          } else {
            finish_worker_tx(w, send_rc);
          }
        }
      }
    }
  }

  if (sock) (void)flowmq_close(sock);
  if (ctx) (void)flowmq_ctx_term(ctx);
  free(recv_buf);
  return;

signal_start_fail:
  if (sock) (void)flowmq_close(sock);
  if (ctx) (void)flowmq_ctx_term(ctx);
  free(recv_buf);
  sync_mutex_lock(&w->lock);
  w->start_status = rc;
  w->start_done = 1;
  sync_cond_broadcast(&w->start_cond);
  sync_mutex_unlock(&w->lock);
}

/* ============================================================================
 * Public API
 * ============================================================================ */

static int endpoint_profile_common(flowmq_transport_t transport,
                                   const char *host, int port, const char *path,
                                   const char *topic,
                                   size_t max_frame_size,
                                   const flowmq_timeout_config_t *timeouts,
                                   uint64_t heartbeat_interval_ms,
                                   uint64_t heartbeat_timeout_ms) {
  return transport == FLOWMQ_TRANSPORT_TLS && loopback_host(host) && port > 0 &&
         port <= 65535 && nonempty(path) && nonempty(topic) &&
         max_frame_size == MESH_NODE_IPC_FLOWMQ_MAX_FRAME_SIZE_V1 &&
         timeouts && finite_timeout(timeouts->timeout_ms) &&
         finite_timeout(timeouts->connect_timeout_ms) &&
         finite_timeout(timeouts->send_timeout_ms) &&
         finite_timeout(timeouts->recv_timeout_ms) &&
         finite_timeout(timeouts->handshake_timeout_ms) &&
         heartbeat_interval_ms != 0u &&
         heartbeat_timeout_ms > heartbeat_interval_ms;
}

mesh_control_result_t mesh_node_ipc_flowmq_profile_validate_v1(
    const mesh_node_ipc_flowmq_config_v1_t *config) {
  if (!config || !config->inbound || !config->outbound ||
      !mesh_identity_valid(config->expected_peer_identity) ||
      !certificate_sha256_valid(
          config->expected_peer_certificate_sha256) ||
      (nonempty(config->expected_peer_certificate_sha256_next) &&
       !certificate_sha256_valid(
           config->expected_peer_certificate_sha256_next)) ||
      config->identity_policy_generation == 0u)
    return MESH_CONTROL_INVALID_ARG;
  if (config->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
    const mesh_node_ipc_flowmq_bind_config_v1_t *endpoint =
        config->bind_endpoint;
    const flowmq_tls_server_config_t *tls;
    if (!endpoint || config->connect_endpoint ||
        endpoint->size != sizeof(*endpoint) ||
        !endpoint_profile_common(endpoint->transport, endpoint->host,
                                 endpoint->port, endpoint->path, endpoint->topic,
                                 endpoint->max_frame_size,
                                 &endpoint->timeouts,
                                 endpoint->heartbeat_interval_ms,
                                 endpoint->heartbeat_timeout_ms) ||
        endpoint->max_connections != 1u || !nonempty(endpoint->identity) ||
        !(tls = endpoint->tls) || !nonempty(tls->ca_file) ||
        !nonempty(tls->cert_file) || !nonempty(tls->key_file) ||
        tls->require_client_certificate != 1)
      return MESH_CONTROL_INVALID_ARG;
  } else if (config->mode == MESH_NODE_IPC_FLOWMQ_CONNECT_V1) {
    const mesh_node_ipc_flowmq_connect_config_v1_t *endpoint =
        config->connect_endpoint;
    const flowmq_tls_client_config_t *tls;
    if (!endpoint || config->bind_endpoint ||
        endpoint->size != sizeof(*endpoint) ||
        endpoint->pattern != FLOWMQ_PROTOCOL_DEALER ||
        !endpoint_profile_common(endpoint->transport, endpoint->host,
                                 endpoint->port, endpoint->path, endpoint->topic,
                                 endpoint->max_frame_size,
                                 &endpoint->timeouts,
                                 endpoint->heartbeat_interval_ms,
                                 endpoint->heartbeat_timeout_ms) ||
        !nonempty(endpoint->identity) || !(tls = endpoint->tls) ||
        !nonempty(tls->ca_file) || !nonempty(tls->cert_file) ||
        !nonempty(tls->key_file) || !nonempty(tls->server_name) ||
        endpoint->verify_peer != 1 || endpoint->reconnect_initial_ms == 0u ||
        endpoint->reconnect_max_ms < endpoint->reconnect_initial_ms)
      return MESH_CONTROL_INVALID_ARG;
  } else {
    return MESH_CONTROL_INVALID_ARG;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_node_ipc_flowmq_init_v1(
    mesh_node_ipc_flowmq_v1_t *adapter,
    const mesh_node_ipc_flowmq_config_v1_t *config) {
  flowmq_tls_identity_binding_t bindings[2];
  flowmq_tls_identity_map_config_t map_config =
      FLOWMQ_TLS_IDENTITY_MAP_CONFIG_INIT;
  mesh_node_ipc_flowmq_worker_v1_t *w = NULL;
  size_t binding_count = 1u;
  int status;

  if (!adapter || adapter->initialized != 0u ||
      mesh_node_ipc_flowmq_profile_validate_v1(config) != MESH_CONTROL_OK)
    return MESH_CONTROL_INVALID_ARG;

  memset(adapter, 0, sizeof(*adapter));
  adapter->mode = (uint8_t)config->mode;
  adapter->inbound = config->inbound;
  adapter->outbound = config->outbound;
  {
    const char *own_identity =
        config->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1
            ? config->bind_endpoint->identity
            : config->connect_endpoint->identity;
    if (copy_str(adapter->own_identity, sizeof(adapter->own_identity),
                 own_identity) != 0)
      return MESH_CONTROL_INVALID_ARG;
  }
  if (copy_str(adapter->expected_peer_identity,
               sizeof(adapter->expected_peer_identity),
               config->expected_peer_identity) != 0)
    return MESH_CONTROL_INVALID_ARG;

  memset(bindings, 0, sizeof(bindings));
  bindings[0].size = sizeof(bindings[0]);
  bindings[0].certificate_sha256 = config->expected_peer_certificate_sha256;
  bindings[0].hello_identity = config->expected_peer_identity;
  if (nonempty(config->expected_peer_certificate_sha256_next)) {
    bindings[1].size = sizeof(bindings[1]);
    bindings[1].certificate_sha256 =
        config->expected_peer_certificate_sha256_next;
    bindings[1].hello_identity = config->expected_peer_identity;
    binding_count = 2u;
  }
  map_config.bindings = bindings;
  map_config.binding_count = binding_count;
  map_config.policy_generation = config->identity_policy_generation;
  status = flowmq_tls_identity_map_create(&map_config, &adapter->identity_map);
  if (status != SALTS_OK) {
    mesh_node_ipc_flowmq_destroy_v1(adapter);
    return map_flow_status(status);
  }

  w = (mesh_node_ipc_flowmq_worker_v1_t *)calloc(1u, sizeof(*w));
  if (!w) {
    mesh_node_ipc_flowmq_destroy_v1(adapter);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  w->adapter = adapter;
  sync_mutex_init(&w->lock);
  sync_cond_init(&w->start_cond);
  sync_cond_init(&w->tx_cond);
  w->identity_policy_generation = config->identity_policy_generation;
  if (copy_str(w->expected_cert_sha256, sizeof(w->expected_cert_sha256),
               config->expected_peer_certificate_sha256) != 0 ||
      copy_str(w->expected_cert_sha256_next,
               sizeof(w->expected_cert_sha256_next),
               config->expected_peer_certificate_sha256_next) != 0) {
    adapter->worker = w;
    mesh_node_ipc_flowmq_destroy_v1(adapter);
    return MESH_CONTROL_INVALID_ARG;
  }

  if (config->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1) {
    const mesh_node_ipc_flowmq_bind_config_v1_t *ep = config->bind_endpoint;
    if (copy_str(w->host, sizeof(w->host), ep->host) != 0 ||
        copy_str(w->ca_file, sizeof(w->ca_file), ep->tls->ca_file) != 0 ||
        copy_str(w->cert_file, sizeof(w->cert_file), ep->tls->cert_file) != 0 ||
        copy_str(w->key_file, sizeof(w->key_file), ep->tls->key_file) != 0 ||
        copy_str(w->key_password, sizeof(w->key_password),
                 ep->tls->key_password) != 0) {
      adapter->worker = w;
      mesh_node_ipc_flowmq_destroy_v1(adapter);
      return MESH_CONTROL_INVALID_ARG;
    }
    w->port = ep->port;
    w->heartbeat_interval_ms = ep->heartbeat_interval_ms;
    w->heartbeat_timeout_ms = ep->heartbeat_timeout_ms;
    w->send_timeout_ms = ep->timeouts.send_timeout_ms;
  } else {
    const mesh_node_ipc_flowmq_connect_config_v1_t *ep =
        config->connect_endpoint;
    if (copy_str(w->host, sizeof(w->host), ep->host) != 0 ||
        copy_str(w->ca_file, sizeof(w->ca_file), ep->tls->ca_file) != 0 ||
        copy_str(w->cert_file, sizeof(w->cert_file), ep->tls->cert_file) != 0 ||
        copy_str(w->key_file, sizeof(w->key_file), ep->tls->key_file) != 0 ||
        copy_str(w->key_password, sizeof(w->key_password),
                 ep->tls->key_password) != 0 ||
        copy_str(w->server_name, sizeof(w->server_name),
                 ep->tls->server_name) != 0) {
      adapter->worker = w;
      mesh_node_ipc_flowmq_destroy_v1(adapter);
      return MESH_CONTROL_INVALID_ARG;
    }
    w->port = ep->port;
    w->heartbeat_interval_ms = ep->heartbeat_interval_ms;
    w->heartbeat_timeout_ms = ep->heartbeat_timeout_ms;
    w->reconnect_initial_ms = ep->reconnect_initial_ms;
    w->reconnect_max_ms = ep->reconnect_max_ms;
    w->send_timeout_ms = ep->timeouts.send_timeout_ms;
  }

  adapter->worker = w;
  adapter->send_timeout_ms = w->send_timeout_ms;
  atomic_init(&adapter->route_generation, 0u);
  atomic_init(&adapter->received, 0u);
  atomic_init(&adapter->receive_rejected, 0u);
  adapter->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_node_ipc_flowmq_start_v1(
    mesh_node_ipc_flowmq_v1_t *adapter) {
  mesh_node_ipc_flowmq_worker_v1_t *w;
  int status;

  if (!adapter || !adapter->worker || adapter->initialized == 0u ||
      adapter->started || adapter->stopped)
    return MESH_CONTROL_INVALID_ARG;

  w = adapter->worker;
  w->start_done = 0;
  w->start_status = SALTS_EBUSY;
  w->stop_requested = 0;
  w->thread_started = 1;
  if (sync_thread_create(&w->thread, flowmq_worker_entry, w) != 0) {
    w->thread_started = 0;
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }

  sync_mutex_lock(&w->lock);
  while (!w->start_done) {
    sync_cond_wait(&w->start_cond, &w->lock);
  }
  status = w->start_status;
  sync_mutex_unlock(&w->lock);

  adapter->last_flow_status = status;
  if (status != SALTS_OK) {
    (void)sync_thread_join(&w->thread);
    w->thread_started = 0;
    return map_flow_status(status);
  }
  adapter->started = 1u;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t finish_send(mesh_node_ipc_flowmq_v1_t *adapter,
                                         size_t *sent) {
  mesh_node_ipc_flowmq_worker_v1_t *w = adapter->worker;
  int done;
  int status;
  mesh_control_result_t result;

  sync_mutex_lock(&w->lock);
  done = w->tx_done;
  status = w->tx_status;
  if (done) {
    w->tx_done = 0;
    w->tx_in_flight = 0;
  }
  sync_mutex_unlock(&w->lock);

  if (!done) return MESH_CONTROL_TIMEOUT;
  adapter->last_flow_status = status;
  if (status != SALTS_OK) {
    adapter->send_failed++;
    return map_flow_status(status);
  }
  result = mesh_node_ipc_channel_consume_v1(adapter->outbound);
  if (result != MESH_CONTROL_OK) return MESH_CONTROL_INVALID_STATE;
  adapter->sent++;
  (*sent)++;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_node_ipc_flowmq_pump_send_v1(
    mesh_node_ipc_flowmq_v1_t *adapter, size_t budget, size_t *out_sent) {
  mesh_node_ipc_flowmq_worker_v1_t *w;
  mesh_node_ipc_frame_view_v1_t view;
  mesh_control_result_t result;
  size_t sent = 0u;

  if (!adapter || !adapter->worker || !out_sent || adapter->initialized == 0u ||
      !adapter->started || adapter->stopped || budget == 0u)
    return MESH_CONTROL_INVALID_ARG;

  w = adapter->worker;
  *out_sent = 0u;

  while (sent < budget) {
    int in_flight;
    sync_mutex_lock(&w->lock);
    in_flight = w->tx_in_flight;
    sync_mutex_unlock(&w->lock);

    if (in_flight) {
      result = finish_send(adapter, &sent);
      if (result != MESH_CONTROL_OK) {
        *out_sent = sent;
        return result;
      }
      continue;
    }

    result = mesh_node_ipc_channel_peek_v1(adapter->outbound, &view);
    if (result == MESH_CONTROL_EMPTY) break;
    if (result != MESH_CONTROL_OK) return result;
    if (view.frame_size > sizeof(w->tx_buf)) return MESH_CONTROL_INVALID_ARG;

    if (adapter->mode == MESH_NODE_IPC_FLOWMQ_BIND_V1 &&
        atomic_load_explicit(&adapter->route_generation,
                             memory_order_acquire) == 0u) {
      *out_sent = sent;
      return MESH_CONTROL_PROVIDER_UNAVAILABLE;
    }

    sync_mutex_lock(&w->lock);
    memcpy(w->tx_buf, view.frame, view.frame_size);
    w->tx_len = view.frame_size;
    w->tx_deadline_ms = monotonic_ms() + adapter->send_timeout_ms;
    w->tx_pending = 1;
    w->tx_done = 0;
    w->tx_status = SALTS_EBUSY;
    w->tx_in_flight = 1;
    w->send_pending = 1u;
    w->send_pending_bytes = view.frame_size;
    if (w->send_high_water < 1u) w->send_high_water = 1u;
    if (w->send_high_water_bytes < view.frame_size) {
      w->send_high_water_bytes = view.frame_size;
    }
    /* Wait briefly for immediate local admission on the FlowMQ owner lane. */
    if (!w->tx_done) {
      uint64_t wait_ms = adapter->send_timeout_ms < 50u ? adapter->send_timeout_ms : 50u;
      (void)sync_cond_timedwait(&w->tx_cond, &w->lock, wait_ms * 1000ULL * 1000ULL);
    }
    sync_mutex_unlock(&w->lock);

    result = finish_send(adapter, &sent);
    if (result != MESH_CONTROL_OK) {
      *out_sent = sent;
      return result;
    }
  }

  *out_sent = sent;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_node_ipc_flowmq_stop_v1(
    mesh_node_ipc_flowmq_v1_t *adapter) {
  mesh_node_ipc_channel_stats_v1_t outbound;
  mesh_node_ipc_flowmq_worker_v1_t *w;
  int in_flight;

  if (!adapter || !adapter->worker || adapter->initialized == 0u)
    return MESH_CONTROL_INVALID_ARG;
  if (adapter->stopped) return MESH_CONTROL_OK;

  w = adapter->worker;
  sync_mutex_lock(&w->lock);
  in_flight = w->tx_in_flight;
  sync_mutex_unlock(&w->lock);

  if (in_flight ||
      mesh_node_ipc_channel_get_stats_v1(adapter->outbound, &outbound) !=
          MESH_CONTROL_OK)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  if (outbound.pending != 0u) return MESH_CONTROL_RESOURCE_EXHAUSTED;

  if (w->thread_started) {
    sync_mutex_lock(&w->lock);
    w->stop_requested = 1;
    sync_mutex_unlock(&w->lock);
    (void)sync_thread_join(&w->thread);
    w->thread_started = 0;
  }

  atomic_store_explicit(&adapter->route_generation, 0u, memory_order_release);
  adapter->stopped = 1u;
  (void)mesh_node_ipc_channel_close_v1(adapter->inbound);
  (void)mesh_node_ipc_channel_close_v1(adapter->outbound);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_node_ipc_flowmq_get_stats_v1(
    const mesh_node_ipc_flowmq_v1_t *adapter,
    mesh_node_ipc_flowmq_stats_v1_t *out_stats) {
  mesh_node_ipc_flowmq_worker_v1_t *w;
  if (!adapter || !adapter->worker || !out_stats || adapter->initialized == 0u)
    return MESH_CONTROL_INVALID_ARG;
  w = adapter->worker;
  memset(out_stats, 0, sizeof(*out_stats));
  sync_mutex_lock(&w->lock);
  out_stats->send_pending = w->send_pending;
  out_stats->send_pending_bytes = w->send_pending_bytes;
  out_stats->send_high_water = w->send_high_water;
  out_stats->send_high_water_bytes = w->send_high_water_bytes;
  out_stats->send_rejected_full = w->send_rejected_full;
  out_stats->send_completed = w->send_completed;
  out_stats->send_admission_failed = w->send_admission_failed;
  sync_mutex_unlock(&w->lock);
  out_stats->started = adapter->started;
  out_stats->stopped = adapter->stopped;
  out_stats->received = atomic_load_explicit(&adapter->received,
                                             memory_order_relaxed);
  out_stats->receive_rejected = atomic_load_explicit(
      &adapter->receive_rejected, memory_order_relaxed);
  out_stats->sent = adapter->sent;
  out_stats->send_failed = adapter->send_failed;
  out_stats->route_generation = atomic_load_explicit(
      &adapter->route_generation, memory_order_acquire);
  out_stats->last_flow_status = adapter->last_flow_status;
  return MESH_CONTROL_OK;
}

void mesh_node_ipc_flowmq_destroy_v1(mesh_node_ipc_flowmq_v1_t *adapter) {
  mesh_node_ipc_flowmq_worker_v1_t *w;
  if (!adapter) return;
  w = adapter->worker;
  if (w) {
    if (w->thread_started) {
      sync_mutex_lock(&w->lock);
      w->stop_requested = 1;
      sync_mutex_unlock(&w->lock);
      (void)sync_thread_join(&w->thread);
      w->thread_started = 0;
    }
    sync_cond_destroy(&w->tx_cond);
    sync_cond_destroy(&w->start_cond);
    sync_mutex_destroy(&w->lock);
    memset(w, 0, sizeof(*w));
    free(w);
    adapter->worker = NULL;
  }
  if (adapter->identity_map) {
    flowmq_tls_identity_map_destroy(adapter->identity_map);
    adapter->identity_map = NULL;
  }
  memset(adapter, 0, sizeof(*adapter));
}
