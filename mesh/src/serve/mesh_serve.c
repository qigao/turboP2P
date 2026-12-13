#include "mesh_serve.h"

#include "mesh_dns_service.h"

#include <core/clock.h>
#include <threads/threads.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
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
#include <unistd.h>
typedef int serve_sock_t;
#define SERVE_INVALID_SOCK (-1)
#define serve_close_sock close
#define serve_poll poll
#define SERVE_SHUT_WR SHUT_WR
#endif

#define SERVE_BUF_CAP 16384u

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

static void conn_close(mesh_serve_proxy_t *p, serve_conn_t *c) {
  if (!c->in_use) return;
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
    serve_sock_t ufd;
    int one = 1;
    int rc;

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
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));

    ufd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd == SERVE_INVALID_SOCK) {
      serve_close_sock(cfd);
      sync_mutex_lock(&p->lock);
      p->stats.upstream_errors++;
      sync_mutex_unlock(&p->lock);
      continue;
    }
    (void)set_nonblocking(ufd);
    (void)setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    rc = connect(ufd, (const struct sockaddr *)&p->upstream_addr,
                 sizeof(p->upstream_addr));
    if (rc != 0 && !sock_would_block()) {
      serve_close_sock(ufd);
      serve_close_sock(cfd);
      sync_mutex_lock(&p->lock);
      p->stats.upstream_errors++;
      sync_mutex_unlock(&p->lock);
      continue;
    }

    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->client_fd = cfd;
    slot->upstream_fd = ufd;
    slot->upstream_connecting = (rc != 0);
    slot->last_active_ms = now;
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

static void proxy_thread_main(void *arg) {
  mesh_serve_proxy_t *p = (mesh_serve_proxy_t *)arg;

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
      serve_conn_t *c = &p->conns[i];
      short cev = 0;
      short uev = 0;
      if (!c->in_use) continue;
      if (now - c->last_active_ms >= p->idle_timeout_ms) {
        conn_close(p, c);
        continue;
      }
      if (!c->upstream_connecting) {
        if (!c->client_eof && c->c2u_len < SERVE_BUF_CAP) cev |= POLLIN;
        if (c->u2c_len > 0u) cev |= POLLOUT;
        if (!c->upstream_eof && c->u2c_len < SERVE_BUF_CAP) uev |= POLLIN;
        if (c->c2u_len > 0u) uev |= POLLOUT;
      } else {
        uev |= POLLOUT;
      }
      if (cev) {
        p->pfds[nfds].fd = c->client_fd;
        p->pfds[nfds].events = cev;
        p->pfds[nfds].revents = 0;
        p->pfd_conn_idx[nfds] = (int)i;
        p->pfd_is_upstream[nfds] = 0;
        nfds++;
      }
      if (uev) {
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
        if (rev & (POLLIN | POLLHUP)) {
          if (fill_buffer(c->client_fd, c->c2u, &c->c2u_off, &c->c2u_len,
                          &c->client_eof) != 0) {
            broken = 1;
          } else {
            c->last_active_ms = now;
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

      /* Propagate half-close once buffered bytes finish draining. */
      if (c->client_eof && c->c2u_len == 0u && !c->upstream_shut_wr) {
        (void)shutdown(c->upstream_fd, SERVE_SHUT_WR);
        c->upstream_shut_wr = 1;
      }
      if (c->upstream_eof && c->u2c_len == 0u && !c->client_shut_wr) {
        (void)shutdown(c->client_fd, SERVE_SHUT_WR);
        c->client_shut_wr = 1;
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

  if (sync_thread_create(&p->thread, proxy_thread_main, p) != 0) {
    mesh_serve_destroy(p);
    return MESH_SERVE_RESOURCE;
  }
  p->thread_started = 1;
  *out_proxy = p;
  return MESH_SERVE_OK;
}

void mesh_serve_destroy(mesh_serve_proxy_t *p) {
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
  if (p->listen_fd != SERVE_INVALID_SOCK) {
    serve_close_sock(p->listen_fd);
    p->listen_fd = SERVE_INVALID_SOCK;
  }
  free(p->conns);
  free(p->pfds);
  free(p->pfd_conn_idx);
  free(p->pfd_is_upstream);
  sync_mutex_destroy(&p->lock);
  memset(p->dns_token, 0, sizeof(p->dns_token));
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
