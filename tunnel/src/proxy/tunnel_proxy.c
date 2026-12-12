/**
 * @file tunnel_proxy.c
 * @brief Proxy client implementation using CNet connections.
 */
#if defined(_MSC_VER) && !defined(__clang__)
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#endif

#include "tunnel_proxy.h"
#include "../core/tunnel_types.h"
#include <cnet/cnet.h>
#include <core/fmt.h>
#include <memory/buffer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =============================================================================
 * Forward Declarations
 * ============================================================================= */

static void proxy_conn_on_state(void *user, cnet_connection connection,
                                cnet_connection_state state, const cnet_error *error);
static void proxy_conn_on_receive(void *user, cnet_connection connection,
                                  const cnet_receive_view *view);
static void proxy_conn_on_close_internal(tunnel_proxy_conn_t *conn);
static void proxy_conn_process_handshake(tunnel_proxy_conn_t *conn, const uint8_t *data,
                                         size_t len);
static void proxy_conn_send_greeting(tunnel_proxy_conn_t *conn);
static void proxy_conn_send_auth(tunnel_proxy_conn_t *conn);
static void proxy_conn_send_connect(tunnel_proxy_conn_t *conn);

/* =============================================================================
 * Helpers
 * ============================================================================= */

static int proxy_conn_format_uri(char *buf, size_t cap, int use_tls, const char *host, int port) {
  const char *scheme = use_tls ? "tls" : "tcp";
  int written;

  if (!buf || cap == 0u || !host || host[0] == '\0' || port <= 0 || port > 65535) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  if (strchr(host, ':') && host[0] != '[') {
    written = fmt(buf, cap, "{}://[{}]:{}", scheme, host, port);
  } else {
    written = fmt(buf, cap, "{}://{}:{}", scheme, host, port);
  }

  if (written <= 0 || (size_t)written >= cap) {
    return TUNNEL_ERR_INVALID_ARG;
  }
  return TUNNEL_OK;
}

static void proxy_conn_notify_connect(tunnel_proxy_conn_t *conn, int status) {
  if (!conn || conn->connect_notified || !conn->connect_cb) {
    return;
  }
  conn->connect_notified = 1;
  conn->connect_cb(conn, status, conn->user_data);
}

static void proxy_conn_notify_close(tunnel_proxy_conn_t *conn) {
  if (!conn || conn->close_notified || !conn->close_cb) {
    return;
  }
  conn->close_notified = 1;
  conn->close_cb(conn, conn->user_data);
}

static int proxy_conn_stream_send(tunnel_proxy_conn_t *conn, const uint8_t *data, size_t len) {
  mem_buffer_t *buffer;
  int rc;

  if (!conn || !conn->conn_open || !conn->proxy || !conn->proxy->tunnel ||
      !conn->proxy->tunnel->cnet_initialized) {
    return TUNNEL_ERR_NETWORK;
  }
  if (len == 0u) {
    return TUNNEL_OK;
  }
  if (!data) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  buffer = mem_get_buffer(mem_global(), len);
  if (!buffer) {
    return TUNNEL_ERR_NO_MEMORY;
  }
  memcpy(buffer->data, data, len);
  buffer->used = len;
  rc = cnet_send_buffer(&conn->proxy->tunnel->cnet, conn->conn, buffer);
  mem_buffer_release(buffer);
  return rc == SALTS_OK ? TUNNEL_OK : TUNNEL_ERR_NETWORK;
}

static int proxy_conn_connect_cnet(tunnel_proxy_conn_t *conn, const char *connect_host,
                                   int connect_port, int use_tls) {
  char uri[320];
  cnet_connect_options opts;
  cnet_tls_client_config tls_cfg;
  int rc;

  if (!conn || !conn->proxy || !conn->proxy->tunnel || !conn->proxy->tunnel->cnet_initialized) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  rc = proxy_conn_format_uri(uri, sizeof(uri), use_tls, connect_host, connect_port);
  if (rc != TUNNEL_OK) {
    return rc;
  }

  memset(&opts, 0, sizeof(opts));
  opts.uri = uri;
  opts.observer.on_state = proxy_conn_on_state;
  opts.observer.on_receive = proxy_conn_on_receive;
  opts.observer.user = conn;

  if (use_tls) {
    memset(&tls_cfg, 0, sizeof(tls_cfg));
    tls_cfg.size = sizeof(tls_cfg);
    tls_cfg.server_name = conn->proxy->tls_sni[0] ? conn->proxy->tls_sni : connect_host;
    if (conn->proxy->tls_ca_file[0]) {
      tls_cfg.ca_file = conn->proxy->tls_ca_file;
    }
    opts.tls = &tls_cfg;
  }

  conn->state = TUNNEL_PROXY_STATE_CONNECTING;
  rc = cnet_connect(&conn->proxy->tunnel->cnet, &opts, &conn->conn);
  if (rc != SALTS_OK) {
    return TUNNEL_ERR_NETWORK;
  }
  conn->conn_open = 1;
  conn->cnet_active = 1;
  return TUNNEL_OK;
}

/* =============================================================================
 * Proxy Client Lifecycle
 * ============================================================================= */

tunnel_proxy_t *tunnel_proxy_create(tunnel_t *tunnel, const tunnel_proxy_config_t *config) {
  if (!tunnel || !config) {
    return NULL;
  }

  tunnel_proxy_t *proxy = calloc(1, sizeof(tunnel_proxy_t));
  if (!proxy) {
    return NULL;
  }

  proxy->tunnel = tunnel;
  proxy->type = config->type;

  if (config->host) {
    strncpy(proxy->host, config->host, sizeof(proxy->host) - 1);
  }
  proxy->port = config->port;

  if (config->username) {
    strncpy(proxy->username, config->username, sizeof(proxy->username) - 1);
  }
  if (config->password) {
    strncpy(proxy->password, config->password, sizeof(proxy->password) - 1);
  }

  proxy->use_tls = config->use_tls;
  if (config->tls_sni) {
    strncpy(proxy->tls_sni, config->tls_sni, sizeof(proxy->tls_sni) - 1);
  }
  proxy->tls_verify = config->tls_verify;
  if (config->tls_ca_file) {
    strncpy(proxy->tls_ca_file, config->tls_ca_file, sizeof(proxy->tls_ca_file) - 1);
  }

  switch (config->type) {
  case TUNNEL_PROXY_SHADOWSOCKS:
    if (config->shadowsocks.method) {
      strncpy(proxy->shadowsocks.method, config->shadowsocks.method,
              sizeof(proxy->shadowsocks.method) - 1);
    }
    break;

  case TUNNEL_PROXY_VMESS:
    if (config->vmess.uuid) {
      strncpy(proxy->vmess.uuid, config->vmess.uuid, sizeof(proxy->vmess.uuid) - 1);
    }
    proxy->vmess.alter_id = config->vmess.alter_id;
    if (config->vmess.security) {
      strncpy(proxy->vmess.security, config->vmess.security, sizeof(proxy->vmess.security) - 1);
    }
    break;

  case TUNNEL_PROXY_TROJAN:
    if (config->trojan.password) {
      /* TODO: Hash password with SHA224 */
    }
    break;

  default:
    break;
  }

  return proxy;
}

void tunnel_proxy_destroy(tunnel_proxy_t *proxy) {
  if (!proxy) {
    return;
  }

  if (proxy->tunnel && proxy->tunnel->cnet_initialized) {
    for (int i = 0; i < proxy->pool_count; i++) {
      if (proxy->pool[i].slot != 0u || proxy->pool[i].generation != 0u) {
        (void)cnet_close(&proxy->tunnel->cnet, proxy->pool[i]);
        memset(&proxy->pool[i], 0, sizeof(proxy->pool[i]));
      }
    }
  }

  free(proxy);
}

int tunnel_proxy_set_config(tunnel_proxy_t *proxy, const tunnel_proxy_config_t *config) {
  if (!proxy || !config) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  if (proxy->tunnel && proxy->tunnel->cnet_initialized) {
    for (int i = 0; i < proxy->pool_count; i++) {
      if (proxy->pool[i].slot != 0u || proxy->pool[i].generation != 0u) {
        (void)cnet_close(&proxy->tunnel->cnet, proxy->pool[i]);
        memset(&proxy->pool[i], 0, sizeof(proxy->pool[i]));
      }
    }
  }
  proxy->pool_count = 0;

  proxy->type = config->type;

  if (config->host) {
    strncpy(proxy->host, config->host, sizeof(proxy->host) - 1);
  }
  proxy->port = config->port;

  if (config->username) {
    strncpy(proxy->username, config->username, sizeof(proxy->username) - 1);
  } else {
    proxy->username[0] = '\0';
  }

  if (config->password) {
    strncpy(proxy->password, config->password, sizeof(proxy->password) - 1);
  } else {
    proxy->password[0] = '\0';
  }

  proxy->use_tls = config->use_tls;
  proxy->tls_verify = config->tls_verify;
  if (config->tls_sni) {
    strncpy(proxy->tls_sni, config->tls_sni, sizeof(proxy->tls_sni) - 1);
  } else {
    proxy->tls_sni[0] = '\0';
  }
  if (config->tls_ca_file) {
    strncpy(proxy->tls_ca_file, config->tls_ca_file, sizeof(proxy->tls_ca_file) - 1);
  } else {
    proxy->tls_ca_file[0] = '\0';
  }

  return TUNNEL_OK;
}

/* =============================================================================
 * Proxy Connection Lifecycle
 * ============================================================================= */

static tunnel_proxy_conn_t *proxy_conn_create(tunnel_proxy_t *proxy) {
  tunnel_proxy_conn_t *conn = calloc(1, sizeof(tunnel_proxy_conn_t));
  if (!conn) {
    return NULL;
  }

  conn->proxy = proxy;
  conn->state = TUNNEL_PROXY_STATE_INIT;
  conn->handshake_state = PROXY_HANDSHAKE_INIT;
  return conn;
}

static void proxy_conn_destroy(tunnel_proxy_conn_t *conn) {
  if (!conn) {
    return;
  }

  conn->connect_cb = NULL;
  conn->data_cb = NULL;
  conn->close_cb = NULL;
  conn->user_data = NULL;
  conn->session = NULL;
  conn->state = TUNNEL_PROXY_STATE_CLOSED;

  if (conn->conn_open && conn->proxy && conn->proxy->tunnel &&
      conn->proxy->tunnel->cnet_initialized) {
    (void)cnet_close(&conn->proxy->tunnel->cnet, conn->conn);
    conn->conn_open = 0;
  }

  conn->proxy = NULL;
  if (conn->cnet_active) {
    /* Retain until CNet delivers terminal CLOSED/FAILED observer callback. */
    conn->destroyed = 1;
    return;
  }

  free(conn);
}

/* =============================================================================
 * CNet Callbacks
 * ============================================================================= */

static void proxy_conn_on_connected(tunnel_proxy_conn_t *conn, cnet_connection connection) {
  if (!conn || conn->destroyed || !conn->proxy || !conn->proxy->tunnel ||
      !conn->proxy->tunnel->cnet_initialized) {
    return;
  }

  conn->conn = connection;
  conn->conn_open = 1;

  if (cnet_receive(&conn->proxy->tunnel->cnet, connection, 1u) != SALTS_OK) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
    (void)cnet_close(&conn->proxy->tunnel->cnet, connection);
    conn->conn_open = 0;
    return;
  }

  conn->state = TUNNEL_PROXY_STATE_HANDSHAKING;

  switch (conn->proxy->type) {
  case TUNNEL_PROXY_SOCKS5:
    proxy_conn_send_greeting(conn);
    break;

  case TUNNEL_PROXY_HTTP:
    proxy_conn_send_connect(conn);
    break;

  case TUNNEL_PROXY_NONE:
    conn->state = TUNNEL_PROXY_STATE_ESTABLISHED;
    conn->handshake_state = PROXY_HANDSHAKE_COMPLETE;
    proxy_conn_notify_connect(conn, TUNNEL_OK);
    break;

  default:
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_NOT_SUPPORTED);
    break;
  }
}

static void proxy_conn_on_state(void *user, cnet_connection connection,
                                cnet_connection_state state, const cnet_error *error) {
  tunnel_proxy_conn_t *conn = (tunnel_proxy_conn_t *)user;
  (void)error;

  if (!conn) {
    return;
  }

  if (conn->destroyed) {
    if (state == CNET_CONNECTION_CLOSED || state == CNET_CONNECTION_FAILED) {
      conn->conn_open = 0;
      conn->cnet_active = 0;
      free(conn);
    }
    return;
  }

  if (state == CNET_CONNECTION_CONNECTED) {
    proxy_conn_on_connected(conn, connection);
  } else if (state == CNET_CONNECTION_FAILED) {
    conn->conn_open = 0;
    conn->cnet_active = 0;
    if (!conn->connect_notified) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
    } else {
      conn->state = TUNNEL_PROXY_STATE_CLOSED;
      proxy_conn_notify_close(conn);
    }
  } else if (state == CNET_CONNECTION_CLOSED) {
    conn->conn_open = 0;
    conn->cnet_active = 0;
    proxy_conn_on_close_internal(conn);
  }
}

static void proxy_conn_on_receive(void *user, cnet_connection connection,
                                  const cnet_receive_view *view) {
  tunnel_proxy_conn_t *conn = (tunnel_proxy_conn_t *)user;

  if (!conn || conn->destroyed || !view) {
    return;
  }

  if (view->data && view->size > 0u) {
    if (conn->state == TUNNEL_PROXY_STATE_ESTABLISHED) {
      if (conn->data_cb) {
        conn->data_cb(conn, (const uint8_t *)view->data, view->size, conn->user_data);
      }
    } else {
      proxy_conn_process_handshake(conn, (const uint8_t *)view->data, view->size);
    }
  }

  if (!conn->destroyed && conn->conn_open && conn->state != TUNNEL_PROXY_STATE_CLOSED &&
      conn->state != TUNNEL_PROXY_STATE_ERROR && conn->proxy && conn->proxy->tunnel &&
      conn->proxy->tunnel->cnet_initialized) {
    (void)cnet_receive(&conn->proxy->tunnel->cnet, connection, 1u);
  }
}

static void proxy_conn_on_close_internal(tunnel_proxy_conn_t *conn) {
  if (!conn) {
    return;
  }

  conn->conn_open = 0;

  if (!conn->connect_notified &&
      (conn->state == TUNNEL_PROXY_STATE_CONNECTING ||
       conn->state == TUNNEL_PROXY_STATE_HANDSHAKING ||
       conn->state == TUNNEL_PROXY_STATE_AUTHENTICATING ||
       conn->state == TUNNEL_PROXY_STATE_REQUESTING)) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
    return;
  }

  conn->state = TUNNEL_PROXY_STATE_CLOSED;
  proxy_conn_notify_close(conn);
}

/* =============================================================================
 * SOCKS5 Handshake
 * ============================================================================= */

static void proxy_conn_send_greeting(tunnel_proxy_conn_t *conn) {
  uint8_t buf[4];
  size_t len;

  if (tunnel_socks5_build_greeting(conn, buf, &len) != TUNNEL_OK) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_CONNECT);
    return;
  }

  if (proxy_conn_stream_send(conn, buf, len) != TUNNEL_OK) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
    return;
  }

  conn->handshake_state = PROXY_HANDSHAKE_GREETING_SENT;
}

static void proxy_conn_send_auth(tunnel_proxy_conn_t *conn) {
  uint8_t buf[515];
  size_t len;

  if (tunnel_socks5_build_auth_request(conn->proxy, buf, &len) != TUNNEL_OK) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_AUTH);
    return;
  }

  if (proxy_conn_stream_send(conn, buf, len) != TUNNEL_OK) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
    return;
  }

  conn->handshake_state = PROXY_HANDSHAKE_AUTH_SENT;
}

static void proxy_conn_send_connect(tunnel_proxy_conn_t *conn) {
  if (conn->proxy->type == TUNNEL_PROXY_SOCKS5) {
    uint8_t buf[263];
    size_t len;
    int is_ip = 0;
    unsigned int a, b, c, d;

    if (sscanf(conn->target_host, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
      is_ip = 1;
    }

    if (tunnel_socks5_build_connect_request(conn->target_host, conn->target_port, !is_ip, buf,
                                            &len) != TUNNEL_OK) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_CONNECT);
      return;
    }

    if (proxy_conn_stream_send(conn, buf, len) != TUNNEL_OK) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
      return;
    }

    conn->handshake_state = PROXY_HANDSHAKE_CONNECT_SENT;
  } else if (conn->proxy->type == TUNNEL_PROXY_HTTP) {
    uint8_t buf[2048];
    size_t len;

    if (tunnel_http_build_connect_request(conn->target_host, conn->target_port,
                                          conn->proxy->username, conn->proxy->password, buf, &len,
                                          sizeof(buf)) != TUNNEL_OK) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_CONNECT);
      return;
    }

    if (proxy_conn_stream_send(conn, buf, len) != TUNNEL_OK) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, TUNNEL_ERR_NETWORK);
      return;
    }

    conn->handshake_state = PROXY_HANDSHAKE_CONNECT_SENT;
  }
}

/* =============================================================================
 * Handshake Response Processing
 * ============================================================================= */

static void proxy_conn_process_handshake(tunnel_proxy_conn_t *conn, const uint8_t *data,
                                         size_t len) {
  if (conn->recv_len + len > sizeof(conn->recv_buf)) {
    conn->state = TUNNEL_PROXY_STATE_ERROR;
    proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_CONNECT);
    return;
  }

  memcpy(conn->recv_buf + conn->recv_len, data, len);
  conn->recv_len += len;

  if (conn->proxy->type == TUNNEL_PROXY_SOCKS5) {
    switch (conn->handshake_state) {
    case PROXY_HANDSHAKE_GREETING_SENT: {
      uint8_t method;

      if (conn->recv_len < 2) {
        return;
      }

      if (tunnel_socks5_parse_greeting_response(conn->recv_buf, conn->recv_len, &method) !=
          TUNNEL_OK) {
        conn->state = TUNNEL_PROXY_STATE_ERROR;
        proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_CONNECT);
        return;
      }

      conn->recv_len = 0;

      if (method == 0xFF) {
        conn->state = TUNNEL_PROXY_STATE_ERROR;
        proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_AUTH);
        return;
      }

      if (method == 0x02) {
        proxy_conn_send_auth(conn);
      } else {
        proxy_conn_send_connect(conn);
      }
      break;
    }

    case PROXY_HANDSHAKE_AUTH_SENT:
      if (conn->recv_len < 2) {
        return;
      }

      if (tunnel_socks5_parse_auth_response(conn->recv_buf, conn->recv_len) != TUNNEL_OK) {
        conn->state = TUNNEL_PROXY_STATE_ERROR;
        proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_AUTH);
        return;
      }

      conn->recv_len = 0;
      proxy_conn_send_connect(conn);
      break;

    case PROXY_HANDSHAKE_CONNECT_SENT: {
      uint8_t rep;
      tunnel_endpoint_t bind_addr;

      if (conn->recv_len < 10) {
        return;
      }

      if (tunnel_socks5_parse_connect_response(conn->recv_buf, conn->recv_len, &rep, &bind_addr) !=
          TUNNEL_OK) {
        conn->state = TUNNEL_PROXY_STATE_ERROR;
        proxy_conn_notify_connect(conn, TUNNEL_ERR_PROXY_REFUSED);
        return;
      }

      conn->recv_len = 0;
      conn->state = TUNNEL_PROXY_STATE_ESTABLISHED;
      conn->handshake_state = PROXY_HANDSHAKE_COMPLETE;
      proxy_conn_notify_connect(conn, TUNNEL_OK);
      break;
    }

    default:
      break;
    }
  } else if (conn->proxy->type == TUNNEL_PROXY_HTTP) {
    int ret = tunnel_http_parse_response(conn, conn->recv_buf, conn->recv_len);

    if (ret == TUNNEL_ERR_TIMEOUT) {
      return;
    }

    conn->recv_len = 0;

    if (ret != TUNNEL_OK) {
      conn->state = TUNNEL_PROXY_STATE_ERROR;
      proxy_conn_notify_connect(conn, ret);
      return;
    }

    conn->state = TUNNEL_PROXY_STATE_ESTABLISHED;
    conn->handshake_state = PROXY_HANDSHAKE_COMPLETE;
    proxy_conn_notify_connect(conn, TUNNEL_OK);
  }
}

/* =============================================================================
 * TCP Connection API
 * ============================================================================= */

tunnel_proxy_conn_t *tunnel_proxy_connect_tcp(tunnel_proxy_t *proxy, const char *target_host,
                                              int target_port, tunnel_proxy_connect_cb connect_cb,
                                              tunnel_proxy_data_cb data_cb,
                                              tunnel_proxy_close_cb close_cb, void *user_data) {
  const char *connect_host;
  int connect_port;
  int use_tls;

  if (!proxy || !target_host || !proxy->tunnel || !proxy->tunnel->cnet_initialized) {
    return NULL;
  }

  tunnel_proxy_conn_t *conn = proxy_conn_create(proxy);
  if (!conn) {
    return NULL;
  }

  strncpy(conn->target_host, target_host, sizeof(conn->target_host) - 1);
  conn->target_port = target_port;
  conn->is_udp = 0;
  conn->connect_cb = connect_cb;
  conn->data_cb = data_cb;
  conn->close_cb = close_cb;
  conn->user_data = user_data;

  if (proxy->type == TUNNEL_PROXY_NONE) {
    connect_host = target_host;
    connect_port = target_port;
    use_tls = 0;
  } else {
    connect_host = proxy->host;
    connect_port = proxy->port;
    use_tls = proxy->use_tls;
  }

  if (proxy_conn_connect_cnet(conn, connect_host, connect_port, use_tls) != TUNNEL_OK) {
    proxy_conn_destroy(conn);
    return NULL;
  }

  return conn;
}

/* =============================================================================
 * UDP Connection API
 * ============================================================================= */

tunnel_proxy_conn_t *tunnel_proxy_connect_udp(tunnel_proxy_t *proxy,
                                              tunnel_proxy_connect_cb connect_cb,
                                              tunnel_proxy_data_cb data_cb,
                                              tunnel_proxy_close_cb close_cb, void *user_data) {
  if (!proxy || !proxy->tunnel || !proxy->tunnel->cnet_initialized) {
    return NULL;
  }

  tunnel_proxy_conn_t *conn = proxy_conn_create(proxy);
  if (!conn) {
    return NULL;
  }

  conn->is_udp = 1;
  conn->connect_cb = connect_cb;
  conn->data_cb = data_cb;
  conn->close_cb = close_cb;
  conn->user_data = user_data;

  if (proxy->type != TUNNEL_PROXY_SOCKS5) {
    conn->state = TUNNEL_PROXY_STATE_CONNECTING;
    return conn;
  }

  if (proxy_conn_connect_cnet(conn, proxy->host, proxy->port, proxy->use_tls) != TUNNEL_OK) {
    proxy_conn_destroy(conn);
    return NULL;
  }

  return conn;
}

/* =============================================================================
 * Data Transfer API
 * ============================================================================= */

int tunnel_proxy_send(tunnel_proxy_conn_t *conn, const uint8_t *data, size_t len) {
  if (!conn || !data || conn->state != TUNNEL_PROXY_STATE_ESTABLISHED) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  return proxy_conn_stream_send(conn, data, len);
}

int tunnel_proxy_send_udp(tunnel_proxy_conn_t *conn, const tunnel_endpoint_t *dst,
                          const uint8_t *data, size_t len) {
  if (!conn || !dst || !data) {
    return TUNNEL_ERR_INVALID_ARG;
  }

  if (conn->proxy->type == TUNNEL_PROXY_SOCKS5) {
    uint8_t buf[65536];
    size_t out_len;
    int ret = tunnel_socks5_wrap_udp(conn, dst, data, len, buf, &out_len);

    if (ret != TUNNEL_OK) {
      return ret;
    }

    return tunnel_proxy_send(conn, buf, out_len);
  }

  return tunnel_proxy_send(conn, data, len);
}

/* =============================================================================
 * Connection Control
 * ============================================================================= */

void tunnel_proxy_conn_close(tunnel_proxy_conn_t *conn) {
  if (!conn) {
    return;
  }

  conn->state = TUNNEL_PROXY_STATE_CLOSED;
  if (conn->conn_open && conn->proxy && conn->proxy->tunnel &&
      conn->proxy->tunnel->cnet_initialized) {
    (void)cnet_close(&conn->proxy->tunnel->cnet, conn->conn);
    conn->conn_open = 0;
  }
}

void tunnel_proxy_conn_destroy(tunnel_proxy_conn_t *conn) { proxy_conn_destroy(conn); }

tunnel_proxy_state_t tunnel_proxy_conn_get_state(tunnel_proxy_conn_t *conn) {
  return conn ? conn->state : TUNNEL_PROXY_STATE_CLOSED;
}

void *tunnel_proxy_conn_get_user_data(tunnel_proxy_conn_t *conn) {
  return conn ? conn->user_data : NULL;
}

void tunnel_proxy_conn_set_user_data(tunnel_proxy_conn_t *conn, void *user_data) {
  if (conn) {
    conn->user_data = user_data;
  }
}

void tunnel_proxy_conn_set_session(tunnel_proxy_conn_t *conn, void *session) {
  if (conn) {
    conn->session = session;
  }
}

void *tunnel_proxy_conn_get_session(tunnel_proxy_conn_t *conn) {
  return conn ? conn->session : NULL;
}

/* =============================================================================
 * Shadowsocks (Stub)
 * ============================================================================= */

int tunnel_shadowsocks_init_cipher(tunnel_proxy_t *proxy) {
  (void)proxy;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

int tunnel_shadowsocks_encrypt(tunnel_proxy_conn_t *conn, const uint8_t *plain, size_t plain_len,
                               uint8_t *cipher, size_t *cipher_len) {
  (void)conn;
  (void)plain;
  (void)plain_len;
  (void)cipher;
  (void)cipher_len;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

int tunnel_shadowsocks_decrypt(tunnel_proxy_conn_t *conn, const uint8_t *cipher, size_t cipher_len,
                               uint8_t *plain, size_t *plain_len) {
  (void)conn;
  (void)cipher;
  (void)cipher_len;
  (void)plain;
  (void)plain_len;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

int tunnel_shadowsocks_write_header(tunnel_proxy_conn_t *conn, const char *host, int port,
                                    uint8_t *out, size_t *out_len) {
  (void)conn;
  (void)host;
  (void)port;
  (void)out;
  (void)out_len;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

/* =============================================================================
 * VMess (Stub)
 * ============================================================================= */

int tunnel_vmess_handshake(tunnel_proxy_conn_t *conn, const char *host, int port) {
  (void)conn;
  (void)host;
  (void)port;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

int tunnel_vmess_encrypt(tunnel_proxy_conn_t *conn, const uint8_t *plain, size_t plain_len,
                         uint8_t *cipher, size_t *cipher_len) {
  (void)conn;
  (void)plain;
  (void)plain_len;
  (void)cipher;
  (void)cipher_len;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

int tunnel_vmess_decrypt(tunnel_proxy_conn_t *conn, const uint8_t *cipher, size_t cipher_len,
                         uint8_t *plain, size_t *plain_len) {
  (void)conn;
  (void)cipher;
  (void)cipher_len;
  (void)plain;
  (void)plain_len;
  return TUNNEL_ERR_NOT_SUPPORTED;
}

/* =============================================================================
 * Trojan (Stub)
 * ============================================================================= */

int tunnel_trojan_handshake(tunnel_proxy_conn_t *conn, const char *host, int port) {
  (void)conn;
  (void)host;
  (void)port;
  return TUNNEL_ERR_NOT_SUPPORTED;
}
