#ifndef TURBO_P2P_MESH_EXIT_H
#define TURBO_P2P_MESH_EXIT_H

/*
 * Application-level Mesh + MagicDNS exit proxy (SOCKS5 + HTTP CONNECT / HTTP
 * forward proxy on a single port):
 *
 *  - Auto-detects SOCKS5 (RFC 1928/1929, including remote DNS resolution
 *    ATYP=0x03 for `socks5h://`) and HTTP CONNECT / HTTP proxy requests on one
 *    bound Mesh endpoint.
 *  - Blocks loopback (127.0.0.0/8), unspecified (0.0.0.0/8), and link-local /
 *    cloud metadata (169.254.0.0/16) destinations by default unless
 *    `allow_private` is explicitly enabled.
 *  - Supports optional username/password authentication (SOCKS5 RFC 1929 and
 *    HTTP Proxy-Authorization Basic).
 *  - Optionally registers `<dns_name> -> <dns_ip>` with the Primary Managed
 *    MagicDNS API on start and deletes it on clean shutdown (unless `keep_dns`).
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_EXIT_DEFAULT_MAX_CONNS 64u
#define MESH_EXIT_MAX_CONNS_LIMIT 256u
#define MESH_EXIT_DEFAULT_IDLE_TIMEOUT_MS 60000u

typedef enum {
  MESH_EXIT_OK = 0,
  MESH_EXIT_INVALID_ARG = -1,
  MESH_EXIT_RESOURCE = -2,
  MESH_EXIT_UNAVAILABLE = -3
} mesh_exit_result_t;

typedef struct {
  const char *listen_host;     /* IPv4 or MagicDNS hostname */
  uint16_t listen_port;        /* 0 => ephemeral */
  const char *username;        /* optional; if set, password must also be set */
  const char *password;
  int allow_private;           /* 0 (default): block 127/8, 169.254/16, 0/8 */
  uint32_t max_conns;          /* 0 => 64, capped at 256 */
  uint32_t idle_timeout_ms;    /* 0 => 60000 */
  /* Optional Primary Managed DNS auto-registration */
  const char *dns_api;         /* "host:port" */
  const char *dns_token;
  const char *dns_name;
  const char *dns_ip;
  int keep_dns;
} mesh_exit_config_v1_t;

typedef struct {
  uint64_t active_connections;
  uint64_t total_connections;
  uint64_t socks5_connections;
  uint64_t http_connections;
  uint64_t auth_failures;
  uint64_t blocked_destinations;
  uint64_t upstream_errors;
  uint64_t bytes_in;
  uint64_t bytes_out;
  int dns_registered;
} mesh_exit_stats_v1_t;

typedef struct mesh_exit_proxy mesh_exit_proxy_t;

int mesh_exit_create(const mesh_exit_config_v1_t *config,
                     mesh_exit_proxy_t **out_proxy);
void mesh_exit_destroy(mesh_exit_proxy_t *proxy);

int mesh_exit_port(const mesh_exit_proxy_t *proxy, uint16_t *out_port);
int mesh_exit_stats(mesh_exit_proxy_t *proxy, mesh_exit_stats_v1_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif
