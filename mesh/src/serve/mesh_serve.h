#ifndef TURBO_P2P_MESH_SERVE_H
#define TURBO_P2P_MESH_SERVE_H

/*
 * Zero-config Mesh + MagicDNS TCP service exposure proxy (similar to
 * `tailscale serve` / `frp`):
 *
 *  - Binds a Mesh virtual endpoint (`listen_host:listen_port`, resolved via
 *    getaddrinfo so MagicDNS names work directly).
 *  - Forwards every accepted TCP stream to a private local upstream
 *    (`upstream_host:upstream_port`) using a single non-blocking poll loop
 *    with bounded concurrency (`max_conns`), bounded 16 KiB per-direction
 *    buffers with backpressure, half-close propagation, and idle timeouts.
 *  - Optionally registers `<dns_name> -> <dns_ip>` with the Primary Managed
 *    MagicDNS API on startup and removes it on clean shutdown (unless
 *    `keep_dns` is set).
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_SERVE_DEFAULT_MAX_CONNS 64u
#define MESH_SERVE_MAX_CONNS_LIMIT 256u
#define MESH_SERVE_DEFAULT_IDLE_TIMEOUT_MS 60000u

typedef enum {
  MESH_SERVE_OK = 0,
  MESH_SERVE_INVALID_ARG = -1,
  MESH_SERVE_RESOURCE = -2,
  MESH_SERVE_UNAVAILABLE = -3
} mesh_serve_result_t;

typedef struct {
  const char *listen_host;     /* IPv4 or MagicDNS hostname */
  uint16_t listen_port;        /* 0 => ephemeral */
  const char *upstream_host;   /* e.g. "127.0.0.1" or hostname */
  uint16_t upstream_port;
  uint32_t max_conns;          /* 0 => 64, capped at 256 */
  uint32_t idle_timeout_ms;    /* 0 => 60000 */
  /* Optional Primary Managed DNS auto-registration */
  const char *dns_api;         /* "host:port" */
  const char *dns_token;
  const char *dns_name;
  const char *dns_ip;
  int keep_dns;
} mesh_serve_config_v1_t;

typedef struct {
  uint64_t active_connections;
  uint64_t total_connections;
  uint64_t rejected_connections;
  uint64_t upstream_errors;
  uint64_t bytes_in;
  uint64_t bytes_out;
  int dns_registered;
} mesh_serve_stats_v1_t;

typedef struct mesh_serve_proxy mesh_serve_proxy_t;

int mesh_serve_create(const mesh_serve_config_v1_t *config,
                      mesh_serve_proxy_t **out_proxy);
void mesh_serve_destroy(mesh_serve_proxy_t *proxy);

int mesh_serve_port(const mesh_serve_proxy_t *proxy, uint16_t *out_port);
int mesh_serve_stats(mesh_serve_proxy_t *proxy, mesh_serve_stats_v1_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif
