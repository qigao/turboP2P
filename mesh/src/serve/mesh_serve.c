#include "mesh_serve.h"

#include "mesh_auth.h"
#include "mesh_certificate_lifecycle.h"
#include "mesh_dns_service.h"
#include "mesh_pki.h"

#include <ctype.h>

#include <core/clock.h>
#include <crypto/tls_stream.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET serve_sock_t;
#define SERVE_INVALID_SOCK INVALID_SOCKET
#define serve_close_sock closesocket
#define serve_poll WSAPoll
#define SERVE_SHUT_WR SD_SEND
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
typedef int serve_sock_t;
#define SERVE_INVALID_SOCK (-1)
#define serve_close_sock close
#define serve_poll poll
#define SERVE_SHUT_WR SHUT_WR
#endif

#define SERVE_BUF_CAP 16384u
#define SERVE_TLS_OUT_CAP 32768u

typedef struct {
  int in_use;
  serve_sock_t client_fd;
  serve_sock_t upstream_fd;
  int upstream_connecting;
  int client_eof;
  int upstream_eof;
  int client_shut_wr;
  int upstream_shut_wr;
  uint64_t last_active_ms;
  uint8_t c2u[SERVE_BUF_CAP];
  size_t c2u_off;
  size_t c2u_len;
  uint8_t u2c[SERVE_BUF_CAP];
  size_t u2c_off;
  size_t u2c_len;
  /* Optional TLS state on client-facing side */
  crypto_tls_stream *tls;
  int tls_handshake_done;
  int tls_shutdown_started;
  uint8_t tls_out[SERVE_TLS_OUT_CAP];
  size_t tls_out_off;
  size_t tls_out_len;
  uint8_t tls_wr_buf[SERVE_BUF_CAP];
  size_t tls_wr_len;
  int tls_wr_pending;
  /* Optional Ed25519 HTTP SSO state */
  char peer_ip[32];
  int sso_checked; /* 0 = pending header, 1 = verified, -1 = rejected */
} serve_conn_t;

struct mesh_serve_proxy {
  sync_mutex_t lock;
  serve_sock_t listen_fd;
  uint16_t bound_port;
  struct sockaddr_in upstream_addr;
  uint32_t max_conns;
  uint32_t idle_timeout_ms;
  serve_conn_t *conns;
  struct pollfd *pfds;
  int *pfd_conn_idx;
  int *pfd_is_upstream;
  volatile int stop;
  sync_thread_t thread;
  int thread_started;

  char dns_api[128];
  char dns_token[129];
  char dns_name[128];
  char dns_ip[32];
  int keep_dns;
  int dns_registered;

  /* TLS termination & lifecycle management */
  int tls_enabled;
  mesh_certificate_lifecycle_v1_t cert_lifecycle;
  crypto_tls_stream_context *tls_ctx;
  char ca_api[128];
  char ca_token[129];
  char tls_common_name[128];
  char tls_san_ip[32];
  char tls_state_dir[SALTS_FS_MAX_PATH];
  char tls_ca_file[SALTS_FS_MAX_PATH];
  uint32_t tls_cert_ttl_seconds;
  uint32_t tls_renew_before_seconds;
  uint64_t tls_policy_generation;
  uint64_t tls_cert_expires_at_ms;
  uint64_t tls_last_renew_check_ms;
  uint64_t tls_last_renew_attempt_ms;
  uint32_t tls_cert_slot;
  int tls_state_dir_owned;

  /* Optional Dashboard service registration */
  char control_api[128];
  char control_token[129];
  char control_service_id[96];
  char upstream_summary[160];
  int control_registered;

  /* Optional Ed25519 HTTP SSO policy */
  int sso_enabled;
  int sso_bind_source_ip;
  char sso_audience[128];
  char sso_trusted_storage[MESH_AUTH_MAX_TRUSTED_NODES][65];
  const char *sso_trusted_ptrs[MESH_AUTH_MAX_TRUSTED_NODES];
  size_t sso_trusted_count;

  mesh_serve_stats_v1_t stats;
};

static int set_nonblocking(serve_sock_t fd) {
#ifdef _WIN32
  u_long mode = 1u;
  return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0) return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
#endif
}

static int sock_would_block(void) {
#ifdef _WIN32
  int err = WSAGetLastError();
  return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
#endif
}

static int resolve_ipv4_addr(const char *host, uint16_t port,
                             struct sockaddr_in *out) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;

  if (!host || !host[0] || !out) return -1;
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_port = htons(port);
  if (inet_pton(AF_INET, host, &out->sin_addr) == 1) return 0;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
  out->sin_addr = ((const struct sockaddr_in *)res->ai_addr)->sin_addr;
  freeaddrinfo(res);
  return 0;
}

static int make_absolute_path(const char *path, char *out, size_t cap) {
  char cwd[SALTS_FS_MAX_PATH];
  size_t len;
  int n;

  if (!path || !path[0] || !out || cap == 0u) return -1;
  len = strlen(path);
  if (path[0] == '/' ||
      (len >= 3u && path[1] == ':' && (path[2] == '/' || path[2] == '\\'))) {
    if (len >= cap) return -1;
    memcpy(out, path, len + 1u);
    return 0;
  }
#ifdef _WIN32
  if (!_getcwd(cwd, (int)sizeof(cwd))) return -1;
#else
  if (!getcwd(cwd, sizeof(cwd))) return -1;
#endif
  n = snprintf(out, cap, "%s/%s", cwd, path);
  if (n < 0 || (size_t)n >= cap) return -1;
  return 0;
}

static int write_pem_file(const char *path, const char *data, size_t len,
                          int private_mode) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return -1;
  if (fwrite(data, 1u, len, fp) != len || fflush(fp) != 0) {
    fclose(fp);
    (void)remove(path);
    return -1;
  }
  fclose(fp);
#ifndef _WIN32
  if (private_mode) (void)chmod(path, 0600);
#else
  (void)private_mode;
#endif
  return 0;
}

static int build_tls_context_from_files(const char *cert_file,
                                        const char *key_file,
                                        crypto_tls_stream_context **out_ctx) {
  static const char *const k_alpn_protocols[] = {"http/1.1"};
  crypto_tls_stream_server_config srv_cfg;
  memset(&srv_cfg, 0, sizeof(srv_cfg));
  srv_cfg.size = sizeof(srv_cfg);
  srv_cfg.cert_file = cert_file;
  srv_cfg.key_file = key_file;
  srv_cfg.client_auth = CRYPTO_TLS_STREAM_CLIENT_AUTH_NONE;
  srv_cfg.alpn_protocols = k_alpn_protocols;
  srv_cfg.alpn_protocol_count = 1u;
  if (crypto_tls_stream_server_context_create(&srv_cfg, out_ctx) !=
          CRYPTO_TLS_STREAM_OK ||
      !*out_ctx) {
    *out_ctx = NULL;
    return -1;
  }
  return 0;
}

static int apply_tls_cert_files(mesh_serve_proxy_t *p, const char *cert_file,
                                const char *key_file, int is_reload) {
  char abs_cert[SALTS_FS_MAX_PATH];
  char abs_key[SALTS_FS_MAX_PATH];
  mesh_certificate_lifecycle_config_v1_t lc_cfg;
  crypto_tls_stream_context *new_ctx = NULL;
  crypto_tls_stream_context *old_ctx = NULL;
  uint64_t now_ms = mesh_pki_wall_clock_ms();
  uint64_t next_gen;

  if (make_absolute_path(cert_file, abs_cert, sizeof(abs_cert)) != 0 ||
      make_absolute_path(key_file, abs_key, sizeof(abs_key)) != 0 ||
      now_ms == 0u) {
    return MESH_SERVE_INVALID_ARG;
  }

  /* Create TLS server context first (fails fast if provider rejects key/cert). */
  if (build_tls_context_from_files(abs_cert, abs_key, &new_ctx) != 0) {
    return MESH_SERVE_TLS;
  }

  sync_mutex_lock(&p->lock);
  next_gen = p->tls_policy_generation + 1u;
  memset(&lc_cfg, 0, sizeof(lc_cfg));
  lc_cfg.ca_file = p->tls_ca_file;
  lc_cfg.role = MESH_CERTIFICATE_ROLE_SERVER_V1;
  lc_cfg.current.certificate_file = abs_cert;
  lc_cfg.current.private_key_file = abs_key;
  lc_cfg.policy_generation = next_gen;
  lc_cfg.now_ms = now_ms;
  lc_cfg.require_private_key_file_security = 0u;
  lc_cfg.certificate_only = 0u;

  {
    mesh_control_result_t lc_rc =
        is_reload ? mesh_certificate_lifecycle_reload_v1(&p->cert_lifecycle,
                                                         &lc_cfg)
                  : mesh_certificate_lifecycle_init_v1(&p->cert_lifecycle,
                                                       &lc_cfg);
    if (lc_rc != MESH_CONTROL_OK) {
      sync_mutex_unlock(&p->lock);
      crypto_tls_stream_context_release(new_ctx);
      return MESH_SERVE_TLS;
    }
  }

  old_ctx = p->tls_ctx;
  p->tls_ctx = new_ctx;
  p->tls_policy_generation = next_gen;
  p->tls_cert_expires_at_ms = p->cert_lifecycle.current.expires_at_ms;
  p->stats.tls_enabled = 1;
  p->stats.tls_cert_serial = p->cert_lifecycle.current.serial;
  p->stats.tls_cert_expires_at_ms = p->cert_lifecycle.current.expires_at_ms;
  p->stats.tls_policy_generation = next_gen;
  if (is_reload) p->stats.tls_rotations++;
  sync_mutex_unlock(&p->lock);

  if (old_ctx) crypto_tls_stream_context_release(old_ctx);
  return MESH_SERVE_OK;
}

static void serve_control_http_send(const char *api, const char *token,
                                    const char *method, const char *path,
                                    const char *body) {
  char host[128] = {0};
  int port = 0;
  struct sockaddr_in addr;
  serve_sock_t fd;
  char req[1536];
  size_t body_len = body ? strlen(body) : 0u;
  int req_len;

  if (!api || !api[0] || !method || !path) return;
  if (strncmp(api, "http://", 7u) == 0) api += 7u;
  if (!mesh_node_parse_bootstrap_endpoint(api, host, sizeof(host), &port) ||
      resolve_ipv4_addr(host, (uint16_t)port, &addr) != 0)
    return;
  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == SERVE_INVALID_SOCK) return;
#ifdef _WIN32
  {
    DWORD tv = 2000u;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
  }
#else
  {
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }
#endif
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    serve_close_sock(fd);
    return;
  }
  req_len = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n"
                     "%s%s%s"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n\r\n%s",
                     method, path, host, port,
                     (token && token[0]) ? "X-Meshd-Token: " : "",
                     (token && token[0]) ? token : "",
                     (token && token[0]) ? "\r\n" : "",
                     body_len, body ? body : "");
  if (req_len > 0 && (size_t)req_len < sizeof(req)) {
    char drain[256];
    (void)send(fd, req, req_len, 0);
    (void)recv(fd, drain, sizeof(drain), 0);
  }
  serve_close_sock(fd);
}

static void serve_register_dashboard(mesh_serve_proxy_t *p) {
  char body[768];
  const char *fqdn;
  const char *name;
  const char *vip;
  uint64_t serial = 0u;
  uint64_t exp = 0u;

  if (!p || !p->control_api[0] || !p->control_service_id[0]) return;
  sync_mutex_lock(&p->lock);
  serial = p->stats.tls_cert_serial;
  exp = p->stats.tls_cert_expires_at_ms;
  sync_mutex_unlock(&p->lock);

  name = p->dns_name[0] ? p->dns_name
                        : (p->tls_common_name[0] ? p->tls_common_name : "serve");
  fqdn = p->tls_common_name[0] ? p->tls_common_name : name;
  vip = p->dns_ip[0] ? p->dns_ip : p->tls_san_ip;
  snprintf(body, sizeof(body),
           "{\"id\":\"%s\",\"kind\":\"serve\",\"name\":\"%s\",\"fqdn\":\"%s\","
           "\"virtual_ip\":\"%s\",\"port\":%u,\"protocol\":\"%s\","
           "\"tls_enabled\":%s,\"tls_cert_serial\":%llu,"
           "\"tls_cert_expires_at_ms\":%llu,\"summary\":\"%s\",\"ttl_ms\":600000}",
           p->control_service_id, name, fqdn, vip ? vip : "",
           (unsigned)p->bound_port, p->tls_enabled ? "https" : "tcp",
           p->tls_enabled ? "true" : "false", (unsigned long long)serial,
           (unsigned long long)exp, p->upstream_summary);
  serve_control_http_send(p->control_api, p->control_token, "POST",
                          "/v1/services", body);
  p->control_registered = 1;
}

static int issue_and_apply_from_ca(mesh_serve_proxy_t *p, int is_reload) {
  mesh_pki_bundle_v1_t leaf;
  char ca_pem[MESH_PKI_PEM_MAX_BYTES];
  size_t ca_pem_len = 0u;
  const char *ip_sans[1];
  size_t ip_san_count = 0u;
  char cert_path[SALTS_FS_MAX_PATH];
  char key_path[SALTS_FS_MAX_PATH];
  uint32_t slot;
  int rc;

  memset(&leaf, 0, sizeof(leaf));
  if (p->tls_san_ip[0]) {
    ip_sans[0] = p->tls_san_ip;
    ip_san_count = 1u;
  }
  rc = mesh_pki_client_issue(p->ca_api, p->ca_token, p->tls_common_name, NULL,
                             0u, ip_san_count ? ip_sans : NULL, ip_san_count,
                             p->tls_cert_ttl_seconds, 5000u, &leaf, ca_pem,
                             sizeof(ca_pem), &ca_pem_len);
  if (rc != MESH_PKI_OK) {
    return MESH_SERVE_TLS;
  }

  if (!is_reload) {
    snprintf(p->tls_ca_file, sizeof(p->tls_ca_file), "%s/ca.pem",
             p->tls_state_dir);
    if (write_pem_file(p->tls_ca_file, ca_pem, ca_pem_len, 0) != 0) {
      mesh_pki_bundle_wipe(&leaf);
      return MESH_SERVE_TLS;
    }
  }

  slot = p->tls_cert_slot & 1u;
  p->tls_cert_slot++;
  snprintf(cert_path, sizeof(cert_path), "%s/cert-%u.pem", p->tls_state_dir,
           (unsigned)slot);
  snprintf(key_path, sizeof(key_path), "%s/key-%u.pem", p->tls_state_dir,
           (unsigned)slot);
  if (write_pem_file(cert_path, leaf.cert_pem, leaf.cert_pem_len, 0) != 0 ||
      write_pem_file(key_path, leaf.key_pem, leaf.key_pem_len, 1) != 0) {
    mesh_pki_bundle_wipe(&leaf);
    return MESH_SERVE_TLS;
  }
  mesh_pki_bundle_wipe(&leaf);
  return apply_tls_cert_files(p, cert_path, key_path, is_reload);
}

static int start_upstream_connect(mesh_serve_proxy_t *p, serve_conn_t *c) {
  serve_sock_t ufd;
  int one = 1;
  int rc;

  if (c->upstream_fd != SERVE_INVALID_SOCK) return 0;
  ufd = socket(AF_INET, SOCK_STREAM, 0);
  if (ufd == SERVE_INVALID_SOCK) {
    sync_mutex_lock(&p->lock);
    p->stats.upstream_errors++;
    sync_mutex_unlock(&p->lock);
    return -1;
  }
  (void)set_nonblocking(ufd);
  (void)setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one,
                   sizeof(one));
  rc = connect(ufd, (const struct sockaddr *)&p->upstream_addr,
               sizeof(p->upstream_addr));
  if (rc != 0 && !sock_would_block()) {
    serve_close_sock(ufd);
    sync_mutex_lock(&p->lock);
    p->stats.upstream_errors++;
    sync_mutex_unlock(&p->lock);
    return -1;
  }
  c->upstream_fd = ufd;
  c->upstream_connecting = (rc != 0);
  return 0;
}

static void conn_close(mesh_serve_proxy_t *p, serve_conn_t *c) {
  if (!c->in_use) return;
  if (c->tls) {
    crypto_tls_stream_destroy(c->tls);
    c->tls = NULL;
  }
  if (c->client_fd != SERVE_INVALID_SOCK) {
    serve_close_sock(c->client_fd);
    c->client_fd = SERVE_INVALID_SOCK;
  }
  if (c->upstream_fd != SERVE_INVALID_SOCK) {
    serve_close_sock(c->upstream_fd);
    c->upstream_fd = SERVE_INVALID_SOCK;
  }
  c->in_use = 0;
  sync_mutex_lock(&p->lock);
  if (p->stats.active_connections > 0u) p->stats.active_connections--;
  sync_mutex_unlock(&p->lock);
}

static void tls_pull_cipher_out(serve_conn_t *c) {
  if (!c->tls) return;
  if (c->tls_out_len == 0u) c->tls_out_off = 0u;
  if (c->tls_out_off > 0u && c->tls_out_off + c->tls_out_len == SERVE_TLS_OUT_CAP) {
    memmove(c->tls_out, c->tls_out + c->tls_out_off, c->tls_out_len);
    c->tls_out_off = 0u;
  }
  while (c->tls_out_off + c->tls_out_len < SERVE_TLS_OUT_CAP) {
    size_t space = SERVE_TLS_OUT_CAP - (c->tls_out_off + c->tls_out_len);
    size_t got = 0u;
    int rc = crypto_tls_stream_take_cipher(
        c->tls, c->tls_out + c->tls_out_off + c->tls_out_len, space, &got);
    if (rc == CRYPTO_TLS_STREAM_OK && got > 0u) {
      c->tls_out_len += got;
      continue;
    }
    break;
  }
}

static int serve_ci_prefix(const char *line, size_t line_len,
                           const char *prefix) {
  size_t plen = strlen(prefix);
  if (line_len < plen) return 0;
  for (size_t i = 0u; i < plen; i++) {
    if (tolower((unsigned char)line[i]) != tolower((unsigned char)prefix[i]))
      return 0;
  }
  return 1;
}

static int serve_process_sso(mesh_serve_proxy_t *p, serve_conn_t *c) {
  const uint8_t *buf;
  size_t len;
  size_t hdr_end = 0u;
  int found = 0;
  char token[MESH_AUTH_TOKEN_MAX_BYTES] = {0};
  mesh_auth_verify_policy_v1_t pol;
  mesh_auth_claims_v1_t claims;
  uint8_t rewritten[SERVE_BUF_CAP];
  size_t rpos = 0u;
  size_t pos = 0u;

  if (!p->sso_enabled || c->sso_checked != 0) return 0;
  if (c->tls && !c->tls_handshake_done) return 0;

  buf = c->c2u + c->c2u_off;
  len = c->c2u_len;
  for (size_t i = 0u; i + 3u < len; i++) {
    if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' &&
        buf[i + 3u] == '\n') {
      hdr_end = i + 4u;
      found = 1;
      break;
    }
  }
  if (!found) {
    if (len < SERVE_BUF_CAP && !c->client_eof) return 0;
    /* Oversized header or premature EOF -> reject */
    goto deny;
  }

  /* Scan HTTP headers for Authorization: Mesh-Ed25519 <tok> or X-Mesh-Auth: <tok> */
  {
    const char *pcur = (const char *)buf;
    const char *pend = (const char *)(buf + hdr_end - 2u);
    /* Skip request line */
    const char *rn = strstr(pcur, "\r\n");
    if (!rn || rn >= pend) goto deny;
    pcur = rn + 2u;
    while (pcur < pend) {
      const char *eol = strstr(pcur, "\r\n");
      size_t llen;
      if (!eol || eol > pend) break;
      llen = (size_t)(eol - pcur);
      if (llen == 0u) break;
      if (serve_ci_prefix(pcur, llen, "authorization:")) {
        const char *v = pcur + 14u;
        size_t vlen = llen - 14u;
        while (vlen > 0u && (*v == ' ' || *v == '\t')) {
          v++;
          vlen--;
        }
        if (serve_ci_prefix(v, vlen, "mesh-ed25519 ")) {
          v += 13u;
          vlen -= 13u;
          while (vlen > 0u && (*v == ' ' || *v == '\t')) {
            v++;
            vlen--;
          }
          if (vlen > 0u && vlen < sizeof(token)) {
            memcpy(token, v, vlen);
            token[vlen] = '\0';
          }
        }
      } else if (!token[0] && serve_ci_prefix(pcur, llen, "x-mesh-auth:")) {
        const char *v = pcur + 12u;
        size_t vlen = llen - 12u;
        while (vlen > 0u && (*v == ' ' || *v == '\t')) {
          v++;
          vlen--;
        }
        if (vlen > 0u && vlen < sizeof(token)) {
          memcpy(token, v, vlen);
          token[vlen] = '\0';
        }
      }
      pcur = eol + 2u;
    }
  }

  if (!token[0]) goto deny;
  memset(&pol, 0, sizeof(pol));
  pol.trusted_node_ids = p->sso_trusted_ptrs;
  pol.trusted_node_id_count = p->sso_trusted_count;
  pol.expected_audience = p->sso_audience[0] ? p->sso_audience : NULL;
  pol.expected_virtual_ip = p->sso_bind_source_ip ? c->peer_ip : NULL;
  if (mesh_auth_verify_token(token, &pol, &claims) != MESH_AUTH_OK) goto deny;

  /* Rewrite request headers: strip client-forged X-Mesh-* and inject verified claims. */
  {
    const char *pcur = (const char *)buf;
    const char *pend = (const char *)(buf + hdr_end - 2u);
    const char *rn = strstr(pcur, "\r\n");
    size_t rline_len = (size_t)(rn - pcur) + 2u;
    if (rline_len >= sizeof(rewritten)) goto deny;
    memcpy(rewritten + rpos, pcur, rline_len);
    rpos += rline_len;
    pcur = rn + 2u;
    while (pcur < pend) {
      const char *eol = strstr(pcur, "\r\n");
      size_t llen;
      if (!eol || eol > pend) break;
      llen = (size_t)(eol - pcur);
      if (llen == 0u) break;
      if (!serve_ci_prefix(pcur, llen, "x-mesh-")) {
        if (rpos + llen + 2u >= sizeof(rewritten)) goto deny;
        memcpy(rewritten + rpos, pcur, llen + 2u);
        rpos += llen + 2u;
      }
      pcur = eol + 2u;
    }
    {
      int n = snprintf((char *)(rewritten + rpos), sizeof(rewritten) - rpos,
                       "X-Mesh-Node: %s\r\n"
                       "X-Mesh-Node-Id: %s\r\n"
                       "X-Mesh-Virtual-IP: %s\r\n\r\n",
                       claims.node_name, claims.node_id_hex, claims.virtual_ip);
      if (n <= 0 || rpos + (size_t)n >= sizeof(rewritten)) goto deny;
      rpos += (size_t)n;
    }
    pos = hdr_end;
    if (len > pos) {
      size_t rem = len - pos;
      if (rpos + rem > sizeof(rewritten)) goto deny;
      memcpy(rewritten + rpos, buf + pos, rem);
      rpos += rem;
    }
  }

  memcpy(c->c2u, rewritten, rpos);
  c->c2u_off = 0u;
  c->c2u_len = rpos;
  c->sso_checked = 1;
  sync_mutex_lock(&p->lock);
  p->stats.sso_auth_ok++;
  sync_mutex_unlock(&p->lock);
  return start_upstream_connect(p, c);

deny:
  {
    static const char k_unauth[] =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: Mesh-Ed25519\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 34\r\n"
        "Connection: close\r\n\r\n"
        "{\"error\":\"mesh_sso_unauthorized\"}\n";
    size_t ulen = sizeof(k_unauth) - 1u;
    memcpy(c->u2c, k_unauth, ulen);
    c->u2c_off = 0u;
    c->u2c_len = ulen;
    c->c2u_off = 0u;
    c->c2u_len = 0u;
    c->client_eof = 1;
    c->upstream_eof = 1;
    c->upstream_shut_wr = 1;
    c->sso_checked = -1;
    sync_mutex_lock(&p->lock);
    p->stats.sso_auth_denied++;
    sync_mutex_unlock(&p->lock);
  }
  return 0;
}

static int tls_pump_state(mesh_serve_proxy_t *p, serve_conn_t *c) {
  if (!c->tls) return 0;

  if (!c->tls_handshake_done) {
    bool complete = false;
    int rc = crypto_tls_stream_handshake(c->tls, &complete);
    tls_pull_cipher_out(c);
    if (rc != CRYPTO_TLS_STREAM_OK) {
      sync_mutex_lock(&p->lock);
      p->stats.tls_handshakes_failed++;
      sync_mutex_unlock(&p->lock);
      return -1;
    }
    if (complete) {
      c->tls_handshake_done = 1;
      sync_mutex_lock(&p->lock);
      p->stats.tls_handshakes_ok++;
      sync_mutex_unlock(&p->lock);
      if (!p->sso_enabled && start_upstream_connect(p, c) != 0) return -1;
    }
    return 0;
  }

  /* 1. Resume or start pending TLS plaintext write (upstream -> client). */
  if (!c->tls_wr_pending && c->u2c_len > 0u && !c->tls_shutdown_started) {
    memcpy(c->tls_wr_buf, c->u2c + c->u2c_off, c->u2c_len);
    c->tls_wr_len = c->u2c_len;
    c->u2c_off = 0u;
    c->u2c_len = 0u;
    c->tls_wr_pending = 1;
  }
  if (c->tls_wr_pending) {
    bool complete = false;
    int rc = crypto_tls_stream_write(c->tls, c->tls_wr_buf, c->tls_wr_len,
                                     &complete);
    tls_pull_cipher_out(c);
    if (rc != CRYPTO_TLS_STREAM_OK) return -1;
    if (complete) {
      c->tls_wr_pending = 0;
      c->tls_wr_len = 0u;
    }
  }

  /* 2. Decrypt any buffered client ciphertext into c2u. */
  if (!c->client_eof) {
    if (c->c2u_len == 0u) c->c2u_off = 0u;
    if (c->c2u_off > 0u && c->c2u_off + c->c2u_len == SERVE_BUF_CAP) {
      memmove(c->c2u, c->c2u + c->c2u_off, c->c2u_len);
      c->c2u_off = 0u;
    }
    while (c->c2u_off + c->c2u_len < SERVE_BUF_CAP) {
      size_t space = SERVE_BUF_CAP - (c->c2u_off + c->c2u_len);
      size_t got = 0u;
      bool peer_closed = false;
      int rc = crypto_tls_stream_read(c->tls, c->c2u + c->c2u_off + c->c2u_len,
                                      space, &got, &peer_closed);
      tls_pull_cipher_out(c);
      if (rc == CRYPTO_TLS_STREAM_EOF) {
        c->client_eof = 1;
        break;
      }
      if (rc != CRYPTO_TLS_STREAM_OK) return -1;
      if (got > 0u) c->c2u_len += got;
      if (peer_closed) {
        c->client_eof = 1;
        break;
      }
      if (got == 0u) break;
    }
  }

  /* 3. Initiate TLS close_notify once upstream finished and all writes drained. */
  if (c->upstream_eof && c->u2c_len == 0u && !c->tls_wr_pending &&
      !c->tls_shutdown_started) {
    bool notify_gen = false;
    bool peer_notify = false;
    int rc = crypto_tls_stream_shutdown(c->tls, &notify_gen, &peer_notify);
    tls_pull_cipher_out(c);
    if (rc == CRYPTO_TLS_STREAM_OK) {
      c->tls_shutdown_started = 1;
    } else if (rc != CRYPTO_TLS_STREAM_EBUSY) {
      c->tls_shutdown_started = 1;
    }
  }

  tls_pull_cipher_out(c);
  return 0;
}

static void accept_new_client(mesh_serve_proxy_t *p, uint64_t now) {
  for (;;) {
    struct sockaddr_in peer;
#ifdef _WIN32
    int peer_len = (int)sizeof(peer);
#else
    socklen_t peer_len = (socklen_t)sizeof(peer);
#endif
    serve_sock_t cfd = accept(p->listen_fd, (struct sockaddr *)&peer, &peer_len);
    serve_conn_t *slot = NULL;
    int one = 1;

    if (cfd == SERVE_INVALID_SOCK) break;
    for (uint32_t i = 0u; i < p->max_conns; i++) {
      if (!p->conns[i].in_use) {
        slot = &p->conns[i];
        break;
      }
    }
    if (!slot) {
      serve_close_sock(cfd);
      sync_mutex_lock(&p->lock);
      p->stats.rejected_connections++;
      sync_mutex_unlock(&p->lock);
      continue;
    }
    (void)set_nonblocking(cfd);
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one,
                     sizeof(one));

    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->client_fd = cfd;
    slot->upstream_fd = SERVE_INVALID_SOCK;
    slot->last_active_ms = now;
    (void)inet_ntop(AF_INET, &peer.sin_addr, slot->peer_ip,
                    sizeof(slot->peer_ip));

    if (p->tls_enabled) {
      crypto_tls_stream_context *ctx = NULL;
      sync_mutex_lock(&p->lock);
      if (p->tls_ctx) {
        ctx = p->tls_ctx;
        crypto_tls_stream_context_retain(ctx);
      }
      sync_mutex_unlock(&p->lock);
      if (!ctx ||
          crypto_tls_stream_create(ctx, true, NULL,
                                   CRYPTO_TLS_STREAM_MIN_IO_BUFFER_BYTES,
                                   &slot->tls) != CRYPTO_TLS_STREAM_OK ||
          !slot->tls) {
        if (ctx) crypto_tls_stream_context_release(ctx);
        serve_close_sock(cfd);
        slot->in_use = 0;
        slot->client_fd = SERVE_INVALID_SOCK;
        sync_mutex_lock(&p->lock);
        p->stats.tls_handshakes_failed++;
        sync_mutex_unlock(&p->lock);
        continue;
      }
      crypto_tls_stream_context_release(ctx);
    } else if (!p->sso_enabled) {
      if (start_upstream_connect(p, slot) != 0) {
        serve_close_sock(cfd);
        slot->in_use = 0;
        slot->client_fd = SERVE_INVALID_SOCK;
        continue;
      }
    }

    sync_mutex_lock(&p->lock);
    p->stats.active_connections++;
    p->stats.total_connections++;
    sync_mutex_unlock(&p->lock);
  }
}

static int drain_buffer(serve_sock_t fd, uint8_t *buf, size_t *off, size_t *len,
                        uint64_t *byte_counter, sync_mutex_t *lock) {
  while (*len > 0u) {
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    int n = (int)send(fd, (const char *)(buf + *off), (int)*len, flags);
    if (n > 0) {
      *off += (size_t)n;
      *len -= (size_t)n;
      if (*len == 0u) *off = 0u;
      if (byte_counter && lock) {
        sync_mutex_lock(lock);
        *byte_counter += (uint64_t)n;
        sync_mutex_unlock(lock);
      }
      continue;
    }
    if (n < 0 && sock_would_block()) return 0;
    return -1;
  }
  return 0;
}

static int fill_buffer(serve_sock_t fd, uint8_t *buf, size_t *off, size_t *len,
                       int *eof_flag) {
  if (*len == 0u) *off = 0u;
  if (*off > 0u && *off + *len == SERVE_BUF_CAP) {
    memmove(buf, buf + *off, *len);
    *off = 0u;
  }
  while (*off + *len < SERVE_BUF_CAP) {
    int space = (int)(SERVE_BUF_CAP - (*off + *len));
    int n = (int)recv(fd, (char *)(buf + *off + *len), space, 0);
    if (n > 0) {
      *len += (size_t)n;
      continue;
    }
    if (n == 0) {
      *eof_flag = 1;
      return 0;
    }
    if (sock_would_block()) return 0;
    return -1;
  }
  return 0;
}

static int tls_feed_from_socket(mesh_serve_proxy_t *p, serve_conn_t *c) {
  uint8_t tmp[4096];
  for (;;) {
    size_t avail = crypto_tls_stream_cipher_input_capacity(c->tls);
    int chunk;
    int n;
    if (avail == 0u) break;
    chunk = (int)(avail < sizeof(tmp) ? avail : sizeof(tmp));
    n = (int)recv(c->client_fd, (char *)tmp, chunk, 0);
    if (n > 0) {
      int rc = crypto_tls_stream_feed_cipher(c->tls, tmp, (size_t)n);
      if (rc != CRYPTO_TLS_STREAM_OK) return -1;
      if (tls_pump_state(p, c) != 0) return -1;
      continue;
    }
    if (n == 0) {
      c->client_eof = 1;
      return 0;
    }
    if (sock_would_block()) return 0;
    return -1;
  }
  return 0;
}

static void maybe_auto_rotate_tls(mesh_serve_proxy_t *p, uint64_t mono_now) {
  uint64_t wall_ms;
  uint64_t expires_ms;
  uint64_t renew_before_ms;

  if (!p->tls_enabled || !p->ca_api[0]) return;
  if (mono_now - p->tls_last_renew_check_ms < 1000u) return;
  p->tls_last_renew_check_ms = mono_now;

  sync_mutex_lock(&p->lock);
  expires_ms = p->tls_cert_expires_at_ms;
  sync_mutex_unlock(&p->lock);

  wall_ms = mesh_pki_wall_clock_ms();
  if (wall_ms == 0u || expires_ms == 0u) return;
  renew_before_ms = (uint64_t)p->tls_renew_before_seconds * 1000u;
  if (wall_ms + renew_before_ms < expires_ms) return;
  if (p->tls_last_renew_attempt_ms != 0u &&
      mono_now - p->tls_last_renew_attempt_ms < 5000u) {
    return;
  }
  p->tls_last_renew_attempt_ms = mono_now;
  if (issue_and_apply_from_ca(p, 1) == MESH_SERVE_OK) {
    serve_register_dashboard(p);
  }
}

static void proxy_thread_main(void *arg) {
  mesh_serve_proxy_t *p = (mesh_serve_proxy_t *)arg;

  while (!p->stop) {
    size_t nfds = 0u;
    uint64_t now = monotonic_ms();

    maybe_auto_rotate_tls(p, now);

    p->pfds[nfds].fd = p->listen_fd;
    p->pfds[nfds].events = POLLIN;
    p->pfds[nfds].revents = 0;
    p->pfd_conn_idx[nfds] = -1;
    p->pfd_is_upstream[nfds] = 0;
    nfds++;

    for (uint32_t i = 0u; i < p->max_conns; i++) {
      serve_conn_t *c = &p->conns[i];
      short cev = 0;
      short uev = 0;
      if (!c->in_use) continue;
      if (now - c->last_active_ms >= p->idle_timeout_ms) {
        conn_close(p, c);
        continue;
      }

      if (c->tls) {
        if (tls_pump_state(p, c) != 0) {
          conn_close(p, c);
          continue;
        }
        if (p->sso_enabled && c->sso_checked == 0 && c->c2u_len > 0u) {
          if (serve_process_sso(p, c) != 0 || tls_pump_state(p, c) != 0) {
            conn_close(p, c);
            continue;
          }
        }
        if (!c->client_eof &&
            crypto_tls_stream_cipher_input_capacity(c->tls) > 0u &&
            (!c->tls_handshake_done || c->c2u_len < SERVE_BUF_CAP)) {
          cev |= POLLIN;
        }
        if (c->tls_out_len > 0u) cev |= POLLOUT;
        if (c->tls_handshake_done && c->upstream_fd != SERVE_INVALID_SOCK) {
          if (c->upstream_connecting) {
            uev |= POLLOUT;
          } else {
            if (!c->upstream_eof && c->u2c_len < SERVE_BUF_CAP &&
                !c->tls_wr_pending) {
              uev |= POLLIN;
            }
            if (c->c2u_len > 0u) uev |= POLLOUT;
          }
        }
      } else {
        if (p->sso_enabled && c->sso_checked == 0 &&
            (c->c2u_len > 0u || c->client_eof)) {
          if (serve_process_sso(p, c) != 0) {
            conn_close(p, c);
            continue;
          }
        }
        if (c->upstream_fd == SERVE_INVALID_SOCK) {
          if (!c->client_eof && c->c2u_len < SERVE_BUF_CAP) cev |= POLLIN;
          if (c->u2c_len > 0u) cev |= POLLOUT;
        } else if (!c->upstream_connecting) {
          if (!c->client_eof && c->c2u_len < SERVE_BUF_CAP) cev |= POLLIN;
          if (c->u2c_len > 0u) cev |= POLLOUT;
          if (!c->upstream_eof && c->u2c_len < SERVE_BUF_CAP) uev |= POLLIN;
          if (c->c2u_len > 0u) uev |= POLLOUT;
        } else {
          uev |= POLLOUT;
        }
      }

      if (cev) {
        p->pfds[nfds].fd = c->client_fd;
        p->pfds[nfds].events = cev;
        p->pfds[nfds].revents = 0;
        p->pfd_conn_idx[nfds] = (int)i;
        p->pfd_is_upstream[nfds] = 0;
        nfds++;
      }
      if (uev && c->upstream_fd != SERVE_INVALID_SOCK) {
        p->pfds[nfds].fd = c->upstream_fd;
        p->pfds[nfds].events = uev;
        p->pfds[nfds].revents = 0;
        p->pfd_conn_idx[nfds] = (int)i;
        p->pfd_is_upstream[nfds] = 1;
        nfds++;
      }
    }

    if (serve_poll(p->pfds, (unsigned int)nfds, 25) <= 0) continue;
    now = monotonic_ms();

    if (p->pfds[0].revents & POLLIN) {
      accept_new_client(p, now);
    }

    for (size_t k = 1u; k < nfds; k++) {
      short rev = p->pfds[k].revents;
      int idx = p->pfd_conn_idx[k];
      int is_up = p->pfd_is_upstream[k];
      serve_conn_t *c;
      int broken = 0;

      if (rev == 0 || idx < 0) continue;
      c = &p->conns[idx];
      if (!c->in_use) continue;

      if (is_up && c->upstream_connecting) {
        int so_err = 0;
#ifdef _WIN32
        int optlen = (int)sizeof(so_err);
#else
        socklen_t optlen = (socklen_t)sizeof(so_err);
#endif
        if ((rev & (POLLERR | POLLHUP)) ||
            getsockopt(c->upstream_fd, SOL_SOCKET, SO_ERROR, (char *)&so_err,
                       &optlen) != 0 ||
            so_err != 0) {
          sync_mutex_lock(&p->lock);
          p->stats.upstream_errors++;
          sync_mutex_unlock(&p->lock);
          conn_close(p, c);
          continue;
        }
        c->upstream_connecting = 0;
        c->last_active_ms = now;
        continue;
      }

      if (rev & (POLLERR | POLLNVAL)) {
        conn_close(p, c);
        continue;
      }

      if (!is_up) {
        if (c->tls) {
          if (rev & (POLLIN | POLLHUP)) {
            if (tls_feed_from_socket(p, c) != 0) {
              broken = 1;
            } else {
              c->last_active_ms = now;
              if (p->sso_enabled && c->sso_checked == 0 &&
                  (c->c2u_len > 0u || c->client_eof)) {
                if (serve_process_sso(p, c) != 0 || tls_pump_state(p, c) != 0)
                  broken = 1;
              }
            }
          }
          if (!broken && (rev & POLLOUT) && c->tls_out_len > 0u) {
            if (drain_buffer(c->client_fd, c->tls_out, &c->tls_out_off,
                             &c->tls_out_len, &p->stats.bytes_out,
                             &p->lock) != 0) {
              broken = 1;
            } else {
              c->last_active_ms = now;
              if (tls_pump_state(p, c) != 0) broken = 1;
            }
          }
        } else {
          if (rev & (POLLIN | POLLHUP)) {
            if (fill_buffer(c->client_fd, c->c2u, &c->c2u_off, &c->c2u_len,
                            &c->client_eof) != 0) {
              broken = 1;
            } else {
              c->last_active_ms = now;
              if (p->sso_enabled && c->sso_checked == 0 &&
                  (c->c2u_len > 0u || c->client_eof)) {
                if (serve_process_sso(p, c) != 0) broken = 1;
              }
            }
          }
          if (!broken && (rev & POLLOUT) && c->u2c_len > 0u) {
            if (drain_buffer(c->client_fd, c->u2c, &c->u2c_off, &c->u2c_len,
                             &p->stats.bytes_out, &p->lock) != 0) {
              broken = 1;
            } else {
              c->last_active_ms = now;
            }
          }
        }
      } else {
        if (rev & (POLLIN | POLLHUP)) {
          if (fill_buffer(c->upstream_fd, c->u2c, &c->u2c_off, &c->u2c_len,
                          &c->upstream_eof) != 0) {
            broken = 1;
          } else {
            c->last_active_ms = now;
            if (c->tls && tls_pump_state(p, c) != 0) broken = 1;
          }
        }
        if (!broken && (rev & POLLOUT) && c->c2u_len > 0u) {
          if (drain_buffer(c->upstream_fd, c->c2u, &c->c2u_off, &c->c2u_len,
                           &p->stats.bytes_in, &p->lock) != 0) {
            broken = 1;
          } else {
            c->last_active_ms = now;
          }
        }
      }

      if (broken) {
        conn_close(p, c);
        continue;
      }

      /* Propagate half-close once buffered bytes finish draining. */
      if (c->client_eof && c->c2u_len == 0u && !c->upstream_shut_wr &&
          c->upstream_fd != SERVE_INVALID_SOCK) {
        (void)shutdown(c->upstream_fd, SERVE_SHUT_WR);
        c->upstream_shut_wr = 1;
      }
      if (c->tls) {
        if (c->tls_shutdown_started && c->tls_out_len == 0u &&
            crypto_tls_stream_cipher_output_empty(c->tls) &&
            !c->client_shut_wr) {
          (void)shutdown(c->client_fd, SERVE_SHUT_WR);
          c->client_shut_wr = 1;
        }
        if (!c->tls_handshake_done && c->client_eof && c->tls_out_len == 0u) {
          conn_close(p, c);
          continue;
        }
      } else {
        if (c->upstream_eof && c->u2c_len == 0u && !c->client_shut_wr) {
          (void)shutdown(c->client_fd, SERVE_SHUT_WR);
          c->client_shut_wr = 1;
        }
      }
      if (c->client_shut_wr && c->upstream_shut_wr) {
        conn_close(p, c);
      }
    }
  }

  for (uint32_t i = 0u; i < p->max_conns; i++) {
    conn_close(p, &p->conns[i]);
  }
}

int mesh_serve_create(const mesh_serve_config_v1_t *config,
                      mesh_serve_proxy_t **out_proxy) {
  mesh_serve_proxy_t *p;
  struct sockaddr_in bind_addr;
  struct sockaddr_in bound_addr;
#ifdef _WIN32
  int bound_len = (int)sizeof(bound_addr);
#else
  socklen_t bound_len = (socklen_t)sizeof(bound_addr);
#endif
  int one = 1;
  uint32_t max_conns;
  size_t max_pfds;

  if (!out_proxy) return MESH_SERVE_INVALID_ARG;
  *out_proxy = NULL;
  if (!config || !config->listen_host || !config->listen_host[0] ||
      !config->upstream_host || !config->upstream_host[0] ||
      config->upstream_port == 0u) {
    return MESH_SERVE_INVALID_ARG;
  }
  max_conns = config->max_conns ? config->max_conns : MESH_SERVE_DEFAULT_MAX_CONNS;
  if (max_conns > MESH_SERVE_MAX_CONNS_LIMIT) {
    return MESH_SERVE_INVALID_ARG;
  }

  p = (mesh_serve_proxy_t *)calloc(1u, sizeof(*p));
  if (!p) return MESH_SERVE_RESOURCE;
  p->listen_fd = SERVE_INVALID_SOCK;
  sync_mutex_init(&p->lock);
  p->max_conns = max_conns;
  p->idle_timeout_ms = config->idle_timeout_ms
                           ? config->idle_timeout_ms
                           : MESH_SERVE_DEFAULT_IDLE_TIMEOUT_MS;

  if (resolve_ipv4_addr(config->listen_host, config->listen_port, &bind_addr) != 0 ||
      resolve_ipv4_addr(config->upstream_host, config->upstream_port,
                        &p->upstream_addr) != 0) {
    mesh_serve_destroy(p);
    return MESH_SERVE_INVALID_ARG;
  }

  /* Configure optional Ed25519 HTTP SSO before opening listener. */
  if (config->sso_enabled) {
    p->sso_enabled = 1;
    p->sso_bind_source_ip = config->sso_bind_source_ip;
    if (config->sso_audience && config->sso_audience[0]) {
      snprintf(p->sso_audience, sizeof(p->sso_audience), "%s",
               config->sso_audience);
    } else if (config->tls_common_name && config->tls_common_name[0]) {
      snprintf(p->sso_audience, sizeof(p->sso_audience), "%s",
               config->tls_common_name);
    }
    for (size_t i = 0u;
         i < config->sso_allowed_node_id_count &&
         p->sso_trusted_count < MESH_AUTH_MAX_TRUSTED_NODES;
         i++) {
      const char *nid =
          config->sso_allowed_node_ids ? config->sso_allowed_node_ids[i] : NULL;
      if (nid && strlen(nid) == 64u) {
        memcpy(p->sso_trusted_storage[p->sso_trusted_count], nid, 65u);
        p->sso_trusted_ptrs[p->sso_trusted_count] =
            p->sso_trusted_storage[p->sso_trusted_count];
        p->sso_trusted_count++;
      }
    }
    if (config->sso_meshd_api && config->sso_meshd_api[0] &&
        p->sso_trusted_count < MESH_AUTH_MAX_TRUSTED_NODES) {
      size_t fetched = 0u;
      if (mesh_auth_fetch_trusted_nodes_http(
              config->sso_meshd_api, config->sso_meshd_token, 5000u,
              p->sso_trusted_storage + p->sso_trusted_count,
              MESH_AUTH_MAX_TRUSTED_NODES - p->sso_trusted_count,
              &fetched) == MESH_AUTH_OK) {
        for (size_t i = 0u; i < fetched; i++) {
          p->sso_trusted_ptrs[p->sso_trusted_count] =
              p->sso_trusted_storage[p->sso_trusted_count];
          p->sso_trusted_count++;
        }
      }
    }
    if (p->sso_trusted_count == 0u) {
      mesh_serve_destroy(p);
      return MESH_SERVE_INVALID_ARG;
    }
    p->stats.sso_enabled = 1;
  }

  /* Configure optional TLS termination before opening listener. */
  if (config->tls_enabled) {
    int rc;
    p->tls_enabled = 1;
    if (config->ca_api && config->ca_api[0]) {
      const char *cn = (config->tls_common_name && config->tls_common_name[0])
                           ? config->tls_common_name
                           : config->dns_name;
      if (!cn || !cn[0] || !config->ca_token || !config->ca_token[0]) {
        mesh_serve_destroy(p);
        return MESH_SERVE_INVALID_ARG;
      }
      snprintf(p->ca_api, sizeof(p->ca_api), "%s", config->ca_api);
      snprintf(p->ca_token, sizeof(p->ca_token), "%s", config->ca_token);
      snprintf(p->tls_common_name, sizeof(p->tls_common_name), "%s", cn);
      if (config->tls_san_ip && config->tls_san_ip[0]) {
        snprintf(p->tls_san_ip, sizeof(p->tls_san_ip), "%s", config->tls_san_ip);
      } else if (config->dns_ip && config->dns_ip[0]) {
        snprintf(p->tls_san_ip, sizeof(p->tls_san_ip), "%s", config->dns_ip);
      }
      p->tls_cert_ttl_seconds = config->tls_cert_ttl_seconds;
      if (config->tls_renew_before_seconds > 0u) {
        p->tls_renew_before_seconds = config->tls_renew_before_seconds;
      } else {
        uint32_t ttl = config->tls_cert_ttl_seconds
                           ? config->tls_cert_ttl_seconds
                           : MESH_PKI_DEFAULT_LEAF_TTL_SECONDS;
        uint32_t auto_rb = ttl / 5u;
        p->tls_renew_before_seconds = auto_rb >= 5u ? auto_rb : 5u;
      }
      if (config->tls_state_dir && config->tls_state_dir[0]) {
        if (make_absolute_path(config->tls_state_dir, p->tls_state_dir,
                               sizeof(p->tls_state_dir)) != 0) {
          mesh_serve_destroy(p);
          return MESH_SERVE_INVALID_ARG;
        }
      } else {
        const char *tmp = NULL;
#ifdef _WIN32
        tmp = getenv("TEMP");
        if (!tmp || !tmp[0]) tmp = "C:/Windows/Temp";
        snprintf(p->tls_state_dir, sizeof(p->tls_state_dir),
                 "%s/mesh-serve-tls-%d-%llu", tmp, (int)_getpid(),
                 (unsigned long long)monotonic_ms());
#else
        tmp = getenv("TMPDIR");
        if (!tmp || !tmp[0]) tmp = "/tmp";
        snprintf(p->tls_state_dir, sizeof(p->tls_state_dir),
                 "%s/mesh-serve-tls-%ld-%llu", tmp, (long)getpid(),
                 (unsigned long long)monotonic_ms());
#endif
        p->tls_state_dir_owned = 1;
      }
      (void)fs_mkdir(p->tls_state_dir, 0755);
      rc = issue_and_apply_from_ca(p, 0);
      if (rc != MESH_SERVE_OK) {
        mesh_serve_destroy(p);
        return rc;
      }
    } else {
      if (!config->tls_cert_file || !config->tls_cert_file[0] ||
          !config->tls_key_file || !config->tls_key_file[0] ||
          !config->tls_ca_file || !config->tls_ca_file[0]) {
        mesh_serve_destroy(p);
        return MESH_SERVE_INVALID_ARG;
      }
      if (make_absolute_path(config->tls_ca_file, p->tls_ca_file,
                             sizeof(p->tls_ca_file)) != 0) {
        mesh_serve_destroy(p);
        return MESH_SERVE_INVALID_ARG;
      }
      rc = apply_tls_cert_files(p, config->tls_cert_file, config->tls_key_file,
                                0);
      if (rc != MESH_SERVE_OK) {
        mesh_serve_destroy(p);
        return rc;
      }
    }
  }

  max_pfds = 1u + (size_t)max_conns * 2u;
  p->conns = (serve_conn_t *)calloc(max_conns, sizeof(*p->conns));
  p->pfds = (struct pollfd *)calloc(max_pfds, sizeof(*p->pfds));
  p->pfd_conn_idx = (int *)calloc(max_pfds, sizeof(*p->pfd_conn_idx));
  p->pfd_is_upstream = (int *)calloc(max_pfds, sizeof(*p->pfd_is_upstream));
  if (!p->conns || !p->pfds || !p->pfd_conn_idx || !p->pfd_is_upstream) {
    mesh_serve_destroy(p);
    return MESH_SERVE_RESOURCE;
  }

  p->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (p->listen_fd == SERVE_INVALID_SOCK) {
    mesh_serve_destroy(p);
    return MESH_SERVE_UNAVAILABLE;
  }
  (void)setsockopt(p->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof(one));
  if (set_nonblocking(p->listen_fd) != 0 ||
      bind(p->listen_fd, (const struct sockaddr *)&bind_addr,
           sizeof(bind_addr)) != 0 ||
      listen(p->listen_fd, 32) != 0 ||
      getsockname(p->listen_fd, (struct sockaddr *)&bound_addr, &bound_len) != 0) {
    mesh_serve_destroy(p);
    return MESH_SERVE_UNAVAILABLE;
  }
  p->bound_port = ntohs(bound_addr.sin_port);
  snprintf(p->upstream_summary, sizeof(p->upstream_summary), "upstream=%s:%u",
           config->upstream_host, (unsigned)config->upstream_port);

  if (config->dns_api && config->dns_api[0] && config->dns_token &&
      config->dns_token[0] && config->dns_name && config->dns_name[0] &&
      config->dns_ip && config->dns_ip[0]) {
    snprintf(p->dns_api, sizeof(p->dns_api), "%s", config->dns_api);
    snprintf(p->dns_token, sizeof(p->dns_token), "%s", config->dns_token);
    snprintf(p->dns_name, sizeof(p->dns_name), "%s", config->dns_name);
    snprintf(p->dns_ip, sizeof(p->dns_ip), "%s", config->dns_ip);
    p->keep_dns = config->keep_dns;
    if (mesh_dns_client_set_record(p->dns_api, p->dns_token, p->dns_name,
                                   p->dns_ip, 5000u) != MESH_DNS_SERVICE_OK) {
      mesh_serve_destroy(p);
      return MESH_SERVE_UNAVAILABLE;
    }
    p->dns_registered = 1;
    p->stats.dns_registered = 1;
  }

  {
    const char *c_api = (config->control_api && config->control_api[0])
                            ? config->control_api
                            : p->ca_api;
    const char *c_tok = (config->control_token && config->control_token[0])
                            ? config->control_token
                            : p->ca_token;
    if (c_api && c_api[0]) {
      const char *tag = p->dns_name[0]
                            ? p->dns_name
                            : (p->tls_common_name[0] ? p->tls_common_name : "svc");
      snprintf(p->control_api, sizeof(p->control_api), "%s", c_api);
      if (c_tok && c_tok[0])
        snprintf(p->control_token, sizeof(p->control_token), "%s", c_tok);
      snprintf(p->control_service_id, sizeof(p->control_service_id),
               "serve-%s-%u", tag, (unsigned)p->bound_port);
      serve_register_dashboard(p);
    }
  }

  if (sync_thread_create(&p->thread, proxy_thread_main, p) != 0) {
    mesh_serve_destroy(p);
    return MESH_SERVE_RESOURCE;
  }
  p->thread_started = 1;
  *out_proxy = p;
  return MESH_SERVE_OK;
}

int mesh_serve_reload_tls(mesh_serve_proxy_t *p, const char *cert_file,
                          const char *key_file) {
  if (!p || !p->tls_enabled) return MESH_SERVE_INVALID_ARG;
  if (cert_file && cert_file[0] && key_file && key_file[0]) {
    return apply_tls_cert_files(p, cert_file, key_file, 1);
  }
  if (!cert_file && !key_file && p->ca_api[0]) {
    return issue_and_apply_from_ca(p, 1);
  }
  return MESH_SERVE_INVALID_ARG;
}

void mesh_serve_destroy(mesh_serve_proxy_t *p) {
  if (!p) return;
  if (p->thread_started) {
    p->stop = 1;
    (void)sync_thread_join(&p->thread);
    sync_thread_destroy(&p->thread);
    p->thread_started = 0;
  }
  if (p->control_registered && p->control_api[0] && p->control_service_id[0]) {
    char del_path[160];
    snprintf(del_path, sizeof(del_path), "/v1/services/%s",
             p->control_service_id);
    serve_control_http_send(p->control_api, p->control_token, "DELETE",
                            del_path, NULL);
    p->control_registered = 0;
  }
  if (p->dns_registered && !p->keep_dns) {
    (void)mesh_dns_client_delete_record(p->dns_api, p->dns_token, p->dns_name,
                                        3000u);
    p->dns_registered = 0;
  }
  if (p->listen_fd != SERVE_INVALID_SOCK) {
    serve_close_sock(p->listen_fd);
    p->listen_fd = SERVE_INVALID_SOCK;
  }
  if (p->tls_ctx) {
    crypto_tls_stream_context_release(p->tls_ctx);
    p->tls_ctx = NULL;
  }
  mesh_certificate_lifecycle_destroy_v1(&p->cert_lifecycle);
  free(p->conns);
  free(p->pfds);
  free(p->pfd_conn_idx);
  free(p->pfd_is_upstream);
  sync_mutex_destroy(&p->lock);
  memset(p->dns_token, 0, sizeof(p->dns_token));
  memset(p->ca_token, 0, sizeof(p->ca_token));
  free(p);
}

int mesh_serve_port(const mesh_serve_proxy_t *p, uint16_t *out_port) {
  if (!p || !out_port || p->listen_fd == SERVE_INVALID_SOCK) {
    return MESH_SERVE_UNAVAILABLE;
  }
  *out_port = p->bound_port;
  return MESH_SERVE_OK;
}

int mesh_serve_stats(mesh_serve_proxy_t *p, mesh_serve_stats_v1_t *out_stats) {
  if (!p || !out_stats) return MESH_SERVE_INVALID_ARG;
  sync_mutex_lock(&p->lock);
  *out_stats = p->stats;
  sync_mutex_unlock(&p->lock);
  return MESH_SERVE_OK;
}
