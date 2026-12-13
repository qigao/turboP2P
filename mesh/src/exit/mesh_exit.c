#include "mesh_exit.h"

#include "mesh_dns_service.h"

#include <core/clock.h>
#include <threads/threads.h>

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET exit_sock_t;
#define EXIT_INVALID_SOCK INVALID_SOCKET
#define exit_close_sock closesocket
#define exit_poll WSAPoll
#define EXIT_SHUT_WR SD_SEND
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int exit_sock_t;
#define EXIT_INVALID_SOCK (-1)
#define exit_close_sock close
#define exit_poll poll
#define EXIT_SHUT_WR SHUT_WR
#endif

#define EXIT_BUF_CAP 16384u
#define EXIT_HTTP_HEADER_MAX 4096u

typedef enum {
  EXIT_STATE_DETECT = 0,
  EXIT_STATE_SOCKS_GREET,
  EXIT_STATE_SOCKS_AUTH,
  EXIT_STATE_SOCKS_REQ,
  EXIT_STATE_HTTP_REQ,
  EXIT_STATE_CONNECTING,
  EXIT_STATE_TUNNEL,
  EXIT_STATE_CLOSING
} exit_conn_state_t;

typedef struct {
  int in_use;
  exit_conn_state_t state;
  int is_socks5;
  int is_http_connect;
  exit_sock_t client_fd;
  exit_sock_t upstream_fd;
  int client_eof;
  int upstream_eof;
  int client_shut_wr;
  int upstream_shut_wr;
  uint64_t last_active_ms;
  uint8_t c2u[EXIT_BUF_CAP];
  size_t c2u_off;
  size_t c2u_len;
  uint8_t u2c[EXIT_BUF_CAP];
  size_t u2c_off;
  size_t u2c_len;
} exit_conn_t;

struct mesh_exit_proxy {
  sync_mutex_t lock;
  exit_sock_t listen_fd;
  uint16_t bound_port;
  int allow_private;
  int require_auth;
  char username[65];
  char password[65];
  char expected_basic[200]; /* base64("user:pass") */
  uint32_t max_conns;
  uint32_t idle_timeout_ms;
  exit_conn_t *conns;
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

  mesh_exit_stats_v1_t stats;
};

/* ---- helpers ------------------------------------------------------------ */

static int set_nonblocking(exit_sock_t fd) {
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

static int ct_str_equal(const char *a, const char *b) {
  size_t la = strlen(a);
  size_t lb = strlen(b);
  unsigned char diff = (unsigned char)(la != lb);
  for (size_t i = 0u; i < la; i++) {
    unsigned char cb = i < lb ? (unsigned char)b[i] : 0u;
    diff |= (unsigned char)((unsigned char)a[i] ^ cb);
  }
  return diff == 0u;
}

static void base64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t j = 0u;
  for (size_t i = 0u; i < len && j + 4u < cap; i += 3u) {
    uint32_t v = ((uint32_t)in[i]) << 16u;
    if (i + 1u < len) v |= ((uint32_t)in[i + 1u]) << 8u;
    if (i + 2u < len) v |= (uint32_t)in[i + 2u];
    out[j++] = tbl[(v >> 18u) & 0x3fu];
    out[j++] = tbl[(v >> 12u) & 0x3fu];
    out[j++] = (i + 1u < len) ? tbl[(v >> 6u) & 0x3fu] : '=';
    out[j++] = (i + 2u < len) ? tbl[v & 0x3fu] : '=';
  }
  out[j] = '\0';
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

static int dest_ip_is_blocked(const mesh_exit_proxy_t *p, uint32_t ipv4_host_order) {
  unsigned first = (ipv4_host_order >> 24u) & 0xffu;
  unsigned second = (ipv4_host_order >> 16u) & 0xffu;
  if (p->allow_private) return 0;
  /* Block 0.0.0.0/8, 127.0.0.0/8 (loopback), 169.254.0.0/16 (cloud metadata). */
  if (first == 0u || first == 127u) return 1;
  if (first == 169u && second == 254u) return 1;
  return 0;
}

static int queue_to_client(exit_conn_t *c, const void *data, size_t len) {
  if (c->u2c_len == 0u) c->u2c_off = 0u;
  if (c->u2c_off + c->u2c_len + len > EXIT_BUF_CAP) return -1;
  memcpy(c->u2c + c->u2c_off + c->u2c_len, data, len);
  c->u2c_len += len;
  return 0;
}

static void consume_c2u(exit_conn_t *c, size_t n) {
  if (n >= c->c2u_len) {
    c->c2u_off = 0u;
    c->c2u_len = 0u;
  } else {
    c->c2u_off += n;
    c->c2u_len -= n;
  }
}

static void conn_close(mesh_exit_proxy_t *p, exit_conn_t *c) {
  if (!c->in_use) return;
  if (c->client_fd != EXIT_INVALID_SOCK) {
    exit_close_sock(c->client_fd);
    c->client_fd = EXIT_INVALID_SOCK;
  }
  if (c->upstream_fd != EXIT_INVALID_SOCK) {
    exit_close_sock(c->upstream_fd);
    c->upstream_fd = EXIT_INVALID_SOCK;
  }
  c->in_use = 0;
  sync_mutex_lock(&p->lock);
  if (p->stats.active_connections > 0u) p->stats.active_connections--;
  sync_mutex_unlock(&p->lock);
}

static int begin_upstream_connect(mesh_exit_proxy_t *p, exit_conn_t *c,
                                  const struct sockaddr_in *dst) {
  exit_sock_t ufd;
  int one = 1;
  int rc;

  ufd = socket(AF_INET, SOCK_STREAM, 0);
  if (ufd == EXIT_INVALID_SOCK) return -1;
  (void)set_nonblocking(ufd);
  (void)setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
  rc = connect(ufd, (const struct sockaddr *)dst, sizeof(*dst));
  if (rc != 0 && !sock_would_block()) {
    exit_close_sock(ufd);
    return -1;
  }
  c->upstream_fd = ufd;
  if (rc == 0) {
    /* Connected synchronously! */
    if (c->is_socks5) {
      static const uint8_t ok[10] = {0x05u, 0x00u, 0x00u, 0x01u, 0, 0, 0, 0, 0, 0};
      (void)queue_to_client(c, ok, sizeof(ok));
    } else if (c->is_http_connect) {
      static const char ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
      (void)queue_to_client(c, ok, sizeof(ok) - 1u);
    }
    c->state = EXIT_STATE_TUNNEL;
  } else {
    c->state = EXIT_STATE_CONNECTING;
  }
  return 0;
}

/* ---- Protocol handshakes ------------------------------------------------ */

static void send_socks5_error_and_close(exit_conn_t *c, uint8_t rep) {
  uint8_t pkt[10] = {0x05u, rep, 0x00u, 0x01u, 0, 0, 0, 0, 0, 0};
  (void)queue_to_client(c, pkt, sizeof(pkt));
  c->state = EXIT_STATE_CLOSING;
}

static void send_http_error_and_close(exit_conn_t *c, const char *resp) {
  (void)queue_to_client(c, resp, strlen(resp));
  c->state = EXIT_STATE_CLOSING;
}

static int check_http_proxy_auth(const mesh_exit_proxy_t *p, const char *hdr,
                                 size_t hdr_len) {
  const char *line = hdr;
  const char *end = hdr + hdr_len;
  if (!p->require_auth) return 1;
  while (line < end) {
    const char *eol = (const char *)memchr(line, '\n', (size_t)(end - line));
    size_t len = eol ? (size_t)(eol - line) : (size_t)(end - line);
    if (len > 26u) {
      const char *prefix = "proxy-authorization:";
      int match = 1;
      for (size_t i = 0u; i < 20u; i++) {
        if (tolower((unsigned char)line[i]) != prefix[i]) {
          match = 0;
          break;
        }
      }
      if (match) {
        const char *v = line + 20u;
        size_t rem = len - 20u;
        while (rem > 0u && (*v == ' ' || *v == '\t')) { v++; rem--; }
        if (rem >= 6u &&
            tolower((unsigned char)v[0]) == 'b' &&
            tolower((unsigned char)v[1]) == 'a' &&
            tolower((unsigned char)v[2]) == 's' &&
            tolower((unsigned char)v[3]) == 'i' &&
            tolower((unsigned char)v[4]) == 'c' &&
            v[5] == ' ') {
          char tok[220];
          size_t tlen;
          v += 6u;
          rem -= 6u;
          while (rem > 0u && (*v == ' ' || *v == '\t')) { v++; rem--; }
          while (rem > 0u && (v[rem - 1u] == '\r' || v[rem - 1u] == '\n' ||
                              v[rem - 1u] == ' ' || v[rem - 1u] == '\t')) {
            rem--;
          }
          tlen = rem < sizeof(tok) - 1u ? rem : sizeof(tok) - 1u;
          memcpy(tok, v, tlen);
          tok[tlen] = '\0';
          return ct_str_equal(tok, p->expected_basic);
        }
      }
    }
    if (!eol) break;
    line = eol + 1;
  }
  return 0;
}

static void advance_handshake(mesh_exit_proxy_t *p, exit_conn_t *c) {
  for (;;) {
    const uint8_t *buf = c->c2u + c->c2u_off;
    size_t len = c->c2u_len;

    if (c->state == EXIT_STATE_DETECT) {
      if (len == 0u) return;
      if (buf[0] == 0x05u) {
        c->is_socks5 = 1;
        c->state = EXIT_STATE_SOCKS_GREET;
      } else {
        c->is_socks5 = 0;
        c->state = EXIT_STATE_HTTP_REQ;
      }
      continue;
    }

    if (c->state == EXIT_STATE_SOCKS_GREET) {
      size_t nmethods;
      uint8_t wanted = p->require_auth ? 0x02u : 0x00u;
      int found = 0;
      if (len < 2u) return;
      nmethods = buf[1];
      if (len < 2u + nmethods) return;
      for (size_t i = 0u; i < nmethods; i++) {
        if (buf[2u + i] == wanted) {
          found = 1;
          break;
        }
      }
      consume_c2u(c, 2u + nmethods);
      if (!found) {
        static const uint8_t no_acc[2] = {0x05u, 0xffu};
        (void)queue_to_client(c, no_acc, sizeof(no_acc));
        c->state = EXIT_STATE_CLOSING;
        sync_mutex_lock(&p->lock);
        p->stats.auth_failures++;
        sync_mutex_unlock(&p->lock);
        return;
      }
      {
        uint8_t reply[2] = {0x05u, wanted};
        (void)queue_to_client(c, reply, sizeof(reply));
      }
      c->state = p->require_auth ? EXIT_STATE_SOCKS_AUTH : EXIT_STATE_SOCKS_REQ;
      continue;
    }

    if (c->state == EXIT_STATE_SOCKS_AUTH) {
      size_t ulen, plen;
      char ubuf[260], pbuf[260];
      if (len < 2u) return;
      if (buf[0] != 0x01u) {
        static const uint8_t fail[2] = {0x01u, 0x01u};
        (void)queue_to_client(c, fail, sizeof(fail));
        c->state = EXIT_STATE_CLOSING;
        return;
      }
      ulen = buf[1];
      if (len < 3u + ulen) return;
      plen = buf[2u + ulen];
      if (len < 3u + ulen + plen) return;
      memcpy(ubuf, buf + 2u, ulen);
      ubuf[ulen] = '\0';
      memcpy(pbuf, buf + 3u + ulen, plen);
      pbuf[plen] = '\0';
      consume_c2u(c, 3u + ulen + plen);
      if (!ct_str_equal(ubuf, p->username) || !ct_str_equal(pbuf, p->password)) {
        static const uint8_t fail[2] = {0x01u, 0x01u};
        (void)queue_to_client(c, fail, sizeof(fail));
        c->state = EXIT_STATE_CLOSING;
        sync_mutex_lock(&p->lock);
        p->stats.auth_failures++;
        sync_mutex_unlock(&p->lock);
        return;
      }
      {
        static const uint8_t ok[2] = {0x01u, 0x00u};
        (void)queue_to_client(c, ok, sizeof(ok));
      }
      c->state = EXIT_STATE_SOCKS_REQ;
      continue;
    }

    if (c->state == EXIT_STATE_SOCKS_REQ) {
      uint8_t atyp;
      char host[256] = {0};
      uint16_t port = 0u;
      size_t req_len = 0u;
      struct sockaddr_in dst;

      if (len < 4u) return;
      if (buf[0] != 0x05u || buf[1] != 0x01u) {
        send_socks5_error_and_close(c, 0x07u); /* command not supported */
        return;
      }
      atyp = buf[3];
      if (atyp == 0x01u) {
        if (len < 10u) return;
        snprintf(host, sizeof(host), "%u.%u.%u.%u", buf[4], buf[5], buf[6], buf[7]);
        port = (uint16_t)(((uint16_t)buf[8] << 8u) | buf[9]);
        req_len = 10u;
      } else if (atyp == 0x03u) {
        size_t dlen;
        if (len < 5u) return;
        dlen = buf[4];
        if (dlen == 0u || len < 7u + dlen) return;
        memcpy(host, buf + 5u, dlen);
        host[dlen] = '\0';
        port = (uint16_t)(((uint16_t)buf[5u + dlen] << 8u) | buf[6u + dlen]);
        req_len = 7u + dlen;
      } else {
        send_socks5_error_and_close(c, 0x08u); /* address type not supported */
        return;
      }
      consume_c2u(c, req_len);
      if (port == 0u || resolve_ipv4_addr(host, port, &dst) != 0) {
        send_socks5_error_and_close(c, 0x04u); /* host unreachable */
        sync_mutex_lock(&p->lock);
        p->stats.upstream_errors++;
        sync_mutex_unlock(&p->lock);
        return;
      }
      if (dest_ip_is_blocked(p, ntohl(dst.sin_addr.s_addr))) {
        send_socks5_error_and_close(c, 0x02u); /* not allowed by ruleset */
        sync_mutex_lock(&p->lock);
        p->stats.blocked_destinations++;
        sync_mutex_unlock(&p->lock);
        return;
      }
      sync_mutex_lock(&p->lock);
      p->stats.socks5_connections++;
      sync_mutex_unlock(&p->lock);
      if (begin_upstream_connect(p, c, &dst) != 0) {
        send_socks5_error_and_close(c, 0x05u); /* connection refused */
        sync_mutex_lock(&p->lock);
        p->stats.upstream_errors++;
        sync_mutex_unlock(&p->lock);
      }
      return;
    }

    if (c->state == EXIT_STATE_HTTP_REQ) {
      const char *hdr = (const char *)buf;
      const char *sep = NULL;
      size_t hdr_len;
      char method[16] = {0};
      char target[512] = {0};
      char version[16] = {0};
      char host[256] = {0};
      uint16_t port = 0u;
      struct sockaddr_in dst;

      for (size_t i = 0u; i + 3u < len; i++) {
        if (hdr[i] == '\r' && hdr[i + 1u] == '\n' &&
            hdr[i + 2u] == '\r' && hdr[i + 3u] == '\n') {
          sep = hdr + i + 4u;
          break;
        }
      }
      if (!sep) {
        if (len >= EXIT_HTTP_HEADER_MAX) {
          send_http_error_and_close(
              c, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        return;
      }
      hdr_len = (size_t)(sep - hdr);
      if (sscanf(hdr, "%15s %511s %15s", method, target, version) != 3) {
        send_http_error_and_close(
            c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
      }
      if (!check_http_proxy_auth(p, hdr, hdr_len)) {
        sync_mutex_lock(&p->lock);
        p->stats.auth_failures++;
        sync_mutex_unlock(&p->lock);
        send_http_error_and_close(
            c, "HTTP/1.1 407 Proxy Authentication Required\r\n"
               "Proxy-Authenticate: Basic realm=\"mesh-exit\"\r\n"
               "Content-Length: 0\r\nConnection: close\r\n\r\n");
        return;
      }

      if (strcmp(method, "CONNECT") == 0) {
        const char *colon = strrchr(target, ':');
        size_t hlen;
        int parsed_port;
        if (!colon || colon == target) {
          send_http_error_and_close(
              c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          return;
        }
        hlen = (size_t)(colon - target);
        parsed_port = atoi(colon + 1);
        if (hlen >= sizeof(host) || parsed_port <= 0 || parsed_port > 65535) {
          send_http_error_and_close(
              c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          return;
        }
        memcpy(host, target, hlen);
        host[hlen] = '\0';
        port = (uint16_t)parsed_port;
        consume_c2u(c, hdr_len);
        c->is_http_connect = 1;
      } else if (strncmp(target, "http://", 7u) == 0) {
        const char *hp = target + 7u;
        const char *slash = strchr(hp, '/');
        const char *path = slash ? slash : "/";
        size_t auth_len = slash ? (size_t)(slash - hp) : strlen(hp);
        char auth[280];
        char *colon;
        char rewritten[EXIT_HTTP_HEADER_MAX];
        size_t rpos = 0u;
        const char *line;
        const char *first_eol;

        if (auth_len == 0u || auth_len >= sizeof(auth)) {
          send_http_error_and_close(
              c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          return;
        }
        memcpy(auth, hp, auth_len);
        auth[auth_len] = '\0';
        colon = strrchr(auth, ':');
        if (colon) {
          int parsed_port = atoi(colon + 1);
          if (parsed_port <= 0 || parsed_port > 65535) {
            send_http_error_and_close(
                c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
          }
          *colon = '\0';
          port = (uint16_t)parsed_port;
        } else {
          port = 80u;
        }
        snprintf(host, sizeof(host), "%s", auth);

        /* Rewrite request line to origin-form and strip Proxy-* headers. */
        rpos = (size_t)snprintf(rewritten, sizeof(rewritten), "%s %s %s\r\n",
                                method, path, version);
        first_eol = strstr(hdr, "\r\n");
        line = first_eol ? first_eol + 2 : sep;
        while (line < sep) {
          const char *eol = strstr(line, "\r\n");
          size_t llen;
          if (!eol || eol >= sep) break;
          llen = (size_t)(eol - line);
          if (llen == 0u) break;
          if (!(llen >= 6u &&
                tolower((unsigned char)line[0]) == 'p' &&
                tolower((unsigned char)line[1]) == 'r' &&
                tolower((unsigned char)line[2]) == 'o' &&
                tolower((unsigned char)line[3]) == 'x' &&
                tolower((unsigned char)line[4]) == 'y' &&
                line[5] == '-')) {
            if (rpos + llen + 4u >= sizeof(rewritten)) {
              send_http_error_and_close(
                  c, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
              return;
            }
            memcpy(rewritten + rpos, line, llen);
            rpos += llen;
            rewritten[rpos++] = '\r';
            rewritten[rpos++] = '\n';
          }
          line = eol + 2;
        }
        rewritten[rpos++] = '\r';
        rewritten[rpos++] = '\n';

        /* Replace header bytes in c2u with rewritten origin-form header. */
        {
          size_t body_rem = len - hdr_len;
          uint8_t tail_copy[EXIT_BUF_CAP];
          if (rpos + body_rem > EXIT_BUF_CAP) {
            send_http_error_and_close(
                c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            return;
          }
          if (body_rem > 0u) memcpy(tail_copy, buf + hdr_len, body_rem);
          memcpy(c->c2u, rewritten, rpos);
          if (body_rem > 0u) memcpy(c->c2u + rpos, tail_copy, body_rem);
          c->c2u_off = 0u;
          c->c2u_len = rpos + body_rem;
        }
        c->is_http_connect = 0;
      } else {
        send_http_error_and_close(
            c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
      }

      if (resolve_ipv4_addr(host, port, &dst) != 0) {
        sync_mutex_lock(&p->lock);
        p->stats.upstream_errors++;
        sync_mutex_unlock(&p->lock);
        send_http_error_and_close(
            c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
      }
      if (dest_ip_is_blocked(p, ntohl(dst.sin_addr.s_addr))) {
        sync_mutex_lock(&p->lock);
        p->stats.blocked_destinations++;
        sync_mutex_unlock(&p->lock);
        send_http_error_and_close(
            c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
      }
      sync_mutex_lock(&p->lock);
      p->stats.http_connections++;
      sync_mutex_unlock(&p->lock);
      if (begin_upstream_connect(p, c, &dst) != 0) {
        sync_mutex_lock(&p->lock);
        p->stats.upstream_errors++;
        sync_mutex_unlock(&p->lock);
        send_http_error_and_close(
            c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      }
      return;
    }

    return;
  }
}

/* ---- Non-blocking poll loop --------------------------------------------- */

static int drain_buffer(exit_sock_t fd, uint8_t *buf, size_t *off, size_t *len,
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

static int fill_buffer(exit_sock_t fd, uint8_t *buf, size_t *off, size_t *len,
                       int *eof_flag) {
  if (*len == 0u) *off = 0u;
  if (*off > 0u && *off + *len == EXIT_BUF_CAP) {
    memmove(buf, buf + *off, *len);
    *off = 0u;
  }
  while (*off + *len < EXIT_BUF_CAP) {
    int space = (int)(EXIT_BUF_CAP - (*off + *len));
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

static void accept_clients(mesh_exit_proxy_t *p, uint64_t now) {
  for (;;) {
    struct sockaddr_in peer;
#ifdef _WIN32
    int peer_len = (int)sizeof(peer);
#else
    socklen_t peer_len = (socklen_t)sizeof(peer);
#endif
    exit_sock_t cfd = accept(p->listen_fd, (struct sockaddr *)&peer, &peer_len);
    exit_conn_t *slot = NULL;
    int one = 1;

    if (cfd == EXIT_INVALID_SOCK) break;
    for (uint32_t i = 0u; i < p->max_conns; i++) {
      if (!p->conns[i].in_use) {
        slot = &p->conns[i];
        break;
      }
    }
    if (!slot) {
      exit_close_sock(cfd);
      continue;
    }
    (void)set_nonblocking(cfd);
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->state = EXIT_STATE_DETECT;
    slot->client_fd = cfd;
    slot->upstream_fd = EXIT_INVALID_SOCK;
    slot->last_active_ms = now;
    sync_mutex_lock(&p->lock);
    p->stats.active_connections++;
    p->stats.total_connections++;
    sync_mutex_unlock(&p->lock);
  }
}

static void exit_thread_main(void *arg) {
  mesh_exit_proxy_t *p = (mesh_exit_proxy_t *)arg;

  while (!p->stop) {
    size_t nfds = 0u;
    uint64_t now = monotonic_ms();

    p->pfds[nfds].fd = p->listen_fd;
    p->pfds[nfds].events = POLLIN;
    p->pfds[nfds].revents = 0;
    p->pfd_conn_idx[nfds] = -1;
    p->pfd_is_upstream[nfds] = 0;
    nfds++;

    for (uint32_t i = 0u; i < p->max_conns; i++) {
      exit_conn_t *c = &p->conns[i];
      short cev = 0;
      short uev = 0;
      if (!c->in_use) continue;
      if (now - c->last_active_ms >= p->idle_timeout_ms) {
        conn_close(p, c);
        continue;
      }
      if (c->state == EXIT_STATE_CLOSING) {
        if (c->u2c_len == 0u) {
          conn_close(p, c);
          continue;
        }
        cev |= POLLOUT;
      } else if (c->state == EXIT_STATE_CONNECTING) {
        uev |= POLLOUT;
        if (c->u2c_len > 0u) cev |= POLLOUT;
      } else if (c->state == EXIT_STATE_TUNNEL) {
        if (!c->client_eof && c->c2u_len < EXIT_BUF_CAP) cev |= POLLIN;
        if (c->u2c_len > 0u) cev |= POLLOUT;
        if (!c->upstream_eof && c->u2c_len < EXIT_BUF_CAP) uev |= POLLIN;
        if (c->c2u_len > 0u) uev |= POLLOUT;
      } else {
        if (!c->client_eof && c->c2u_len < EXIT_BUF_CAP) cev |= POLLIN;
        if (c->u2c_len > 0u) cev |= POLLOUT;
      }
      if (cev) {
        p->pfds[nfds].fd = c->client_fd;
        p->pfds[nfds].events = cev;
        p->pfds[nfds].revents = 0;
        p->pfd_conn_idx[nfds] = (int)i;
        p->pfd_is_upstream[nfds] = 0;
        nfds++;
      }
      if (uev && c->upstream_fd != EXIT_INVALID_SOCK) {
        p->pfds[nfds].fd = c->upstream_fd;
        p->pfds[nfds].events = uev;
        p->pfds[nfds].revents = 0;
        p->pfd_conn_idx[nfds] = (int)i;
        p->pfd_is_upstream[nfds] = 1;
        nfds++;
      }
    }

    if (exit_poll(p->pfds, (unsigned int)nfds, 25) <= 0) continue;
    now = monotonic_ms();

    if (p->pfds[0].revents & POLLIN) accept_clients(p, now);

    for (size_t k = 1u; k < nfds; k++) {
      short rev = p->pfds[k].revents;
      int idx = p->pfd_conn_idx[k];
      int is_up = p->pfd_is_upstream[k];
      exit_conn_t *c;
      int broken = 0;

      if (rev == 0 || idx < 0) continue;
      c = &p->conns[idx];
      if (!c->in_use) continue;

      if (is_up && c->state == EXIT_STATE_CONNECTING) {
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
          exit_close_sock(c->upstream_fd);
          c->upstream_fd = EXIT_INVALID_SOCK;
          sync_mutex_lock(&p->lock);
          p->stats.upstream_errors++;
          sync_mutex_unlock(&p->lock);
          if (c->is_socks5) {
            send_socks5_error_and_close(c, 0x05u);
          } else {
            send_http_error_and_close(
                c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          }
          continue;
        }
        if (c->is_socks5) {
          static const uint8_t ok[10] = {0x05u, 0x00u, 0x00u, 0x01u, 0, 0, 0, 0, 0, 0};
          (void)queue_to_client(c, ok, sizeof(ok));
        } else if (c->is_http_connect) {
          static const char ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
          (void)queue_to_client(c, ok, sizeof(ok) - 1u);
        }
        c->state = EXIT_STATE_TUNNEL;
        c->last_active_ms = now;
        continue;
      }

      if (rev & (POLLERR | POLLNVAL)) {
        conn_close(p, c);
        continue;
      }

      if (!is_up) {
        if (rev & (POLLIN | POLLHUP)) {
          if (fill_buffer(c->client_fd, c->c2u, &c->c2u_off, &c->c2u_len,
                          &c->client_eof) != 0) {
            broken = 1;
          } else {
            c->last_active_ms = now;
            if (c->state != EXIT_STATE_TUNNEL && c->state != EXIT_STATE_CLOSING) {
              advance_handshake(p, c);
              if (c->client_eof && c->state != EXIT_STATE_TUNNEL &&
                  c->state != EXIT_STATE_CONNECTING && c->u2c_len == 0u) {
                broken = 1;
              }
            }
          }
        }
        if (!broken && (rev & POLLOUT) && c->u2c_len > 0u) {
          uint64_t *ctr = (c->state == EXIT_STATE_TUNNEL) ? &p->stats.bytes_out : NULL;
          if (drain_buffer(c->client_fd, c->u2c, &c->u2c_off, &c->u2c_len,
                           ctr, &p->lock) != 0) {
            broken = 1;
          } else {
            c->last_active_ms = now;
            if (c->state == EXIT_STATE_CLOSING && c->u2c_len == 0u) {
              broken = 1;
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

      if (c->state == EXIT_STATE_TUNNEL) {
        if (c->client_eof && c->c2u_len == 0u && !c->upstream_shut_wr) {
          (void)shutdown(c->upstream_fd, EXIT_SHUT_WR);
          c->upstream_shut_wr = 1;
        }
        if (c->upstream_eof && c->u2c_len == 0u && !c->client_shut_wr) {
          (void)shutdown(c->client_fd, EXIT_SHUT_WR);
          c->client_shut_wr = 1;
        }
        if (c->client_shut_wr && c->upstream_shut_wr) {
          conn_close(p, c);
        }
      }
    }
  }

  for (uint32_t i = 0u; i < p->max_conns; i++) {
    conn_close(p, &p->conns[i]);
  }
}

/* ---- Public API --------------------------------------------------------- */

int mesh_exit_create(const mesh_exit_config_v1_t *config,
                     mesh_exit_proxy_t **out_proxy) {
  mesh_exit_proxy_t *p;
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

  if (!out_proxy) return MESH_EXIT_INVALID_ARG;
  *out_proxy = NULL;
  if (!config || !config->listen_host || !config->listen_host[0]) {
    return MESH_EXIT_INVALID_ARG;
  }
  if ((config->username && config->username[0]) !=
      (config->password && config->password[0])) {
    return MESH_EXIT_INVALID_ARG;
  }
  max_conns = config->max_conns ? config->max_conns : MESH_EXIT_DEFAULT_MAX_CONNS;
  if (max_conns > MESH_EXIT_MAX_CONNS_LIMIT) return MESH_EXIT_INVALID_ARG;

  p = (mesh_exit_proxy_t *)calloc(1u, sizeof(*p));
  if (!p) return MESH_EXIT_RESOURCE;
  p->listen_fd = EXIT_INVALID_SOCK;
  sync_mutex_init(&p->lock);
  p->allow_private = config->allow_private ? 1 : 0;
  p->max_conns = max_conns;
  p->idle_timeout_ms = config->idle_timeout_ms
                           ? config->idle_timeout_ms
                           : MESH_EXIT_DEFAULT_IDLE_TIMEOUT_MS;

  if (config->username && config->username[0]) {
    char combined[140];
    if (strlen(config->username) >= sizeof(p->username) ||
        strlen(config->password) >= sizeof(p->password)) {
      mesh_exit_destroy(p);
      return MESH_EXIT_INVALID_ARG;
    }
    snprintf(p->username, sizeof(p->username), "%s", config->username);
    snprintf(p->password, sizeof(p->password), "%s", config->password);
    snprintf(combined, sizeof(combined), "%s:%s", p->username, p->password);
    base64_encode((const uint8_t *)combined, strlen(combined),
                  p->expected_basic, sizeof(p->expected_basic));
    memset(combined, 0, sizeof(combined));
    p->require_auth = 1;
  }

  if (resolve_ipv4_addr(config->listen_host, config->listen_port, &bind_addr) != 0) {
    mesh_exit_destroy(p);
    return MESH_EXIT_INVALID_ARG;
  }

  max_pfds = 1u + (size_t)max_conns * 2u;
  p->conns = (exit_conn_t *)calloc(max_conns, sizeof(*p->conns));
  p->pfds = (struct pollfd *)calloc(max_pfds, sizeof(*p->pfds));
  p->pfd_conn_idx = (int *)calloc(max_pfds, sizeof(*p->pfd_conn_idx));
  p->pfd_is_upstream = (int *)calloc(max_pfds, sizeof(*p->pfd_is_upstream));
  if (!p->conns || !p->pfds || !p->pfd_conn_idx || !p->pfd_is_upstream) {
    mesh_exit_destroy(p);
    return MESH_EXIT_RESOURCE;
  }

  p->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (p->listen_fd == EXIT_INVALID_SOCK) {
    mesh_exit_destroy(p);
    return MESH_EXIT_UNAVAILABLE;
  }
  (void)setsockopt(p->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof(one));
  if (set_nonblocking(p->listen_fd) != 0 ||
      bind(p->listen_fd, (const struct sockaddr *)&bind_addr,
           sizeof(bind_addr)) != 0 ||
      listen(p->listen_fd, 32) != 0 ||
      getsockname(p->listen_fd, (struct sockaddr *)&bound_addr, &bound_len) != 0) {
    mesh_exit_destroy(p);
    return MESH_EXIT_UNAVAILABLE;
  }
  p->bound_port = ntohs(bound_addr.sin_port);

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
      mesh_exit_destroy(p);
      return MESH_EXIT_UNAVAILABLE;
    }
    p->dns_registered = 1;
    p->stats.dns_registered = 1;
  }

  if (sync_thread_create(&p->thread, exit_thread_main, p) != 0) {
    mesh_exit_destroy(p);
    return MESH_EXIT_RESOURCE;
  }
  p->thread_started = 1;
  *out_proxy = p;
  return MESH_EXIT_OK;
}

void mesh_exit_destroy(mesh_exit_proxy_t *p) {
  if (!p) return;
  if (p->thread_started) {
    p->stop = 1;
    (void)sync_thread_join(&p->thread);
    sync_thread_destroy(&p->thread);
    p->thread_started = 0;
  }
  if (p->dns_registered && !p->keep_dns) {
    (void)mesh_dns_client_delete_record(p->dns_api, p->dns_token, p->dns_name,
                                        3000u);
    p->dns_registered = 0;
  }
  if (p->listen_fd != EXIT_INVALID_SOCK) {
    exit_close_sock(p->listen_fd);
    p->listen_fd = EXIT_INVALID_SOCK;
  }
  free(p->conns);
  free(p->pfds);
  free(p->pfd_conn_idx);
  free(p->pfd_is_upstream);
  sync_mutex_destroy(&p->lock);
  memset(p->password, 0, sizeof(p->password));
  memset(p->expected_basic, 0, sizeof(p->expected_basic));
  memset(p->dns_token, 0, sizeof(p->dns_token));
  free(p);
}

int mesh_exit_port(const mesh_exit_proxy_t *p, uint16_t *out_port) {
  if (!p || !out_port || p->listen_fd == EXIT_INVALID_SOCK) {
    return MESH_EXIT_UNAVAILABLE;
  }
  *out_port = p->bound_port;
  return MESH_EXIT_OK;
}

int mesh_exit_stats(mesh_exit_proxy_t *p, mesh_exit_stats_v1_t *out_stats) {
  if (!p || !out_stats) return MESH_EXIT_INVALID_ARG;
  sync_mutex_lock(&p->lock);
  *out_stats = p->stats;
  sync_mutex_unlock(&p->lock);
  return MESH_EXIT_OK;
}
