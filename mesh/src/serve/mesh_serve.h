#ifndef TURBO_P2P_MESH_SERVE_H
#define TURBO_P2P_MESH_SERVE_H

/*
 * Zero-config Mesh + MagicDNS TCP & HTTPS (TLS) service exposure proxy
 * (similar to `tailscale serve` / `frp`):
 *
 *  - Binds a Mesh virtual endpoint (`listen_host:listen_port`, resolved via
 *    getaddrinfo so MagicDNS names work directly).
 *  - Forwards every accepted TCP stream to a private local upstream
 *    (`upstream_host:upstream_port`) using a single non-blocking poll loop
 *    with bounded concurrency (`max_conns`), bounded 16 KiB per-direction
 *    buffers with backpressure, half-close propagation, and idle timeouts.
 *  - Optional TLS termination (`tls_enabled`):
 *      * Either static PEM files (`tls_cert_file`, `tls_key_file`, `tls_ca_file`)
 *      * Or zero-touch auto-issuance + automatic hot rotation against meshd's
 *        internal Private CA (`ca_api`, `ca_token`, `tls_common_name`).
 *      * Validated and hot-reloaded via `mesh_certificate_lifecycle_v1_t` so
 *        existing connections finish uninterrupted while new handshakes use
 *        the rotated certificate immediately.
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
  MESH_SERVE_UNAVAILABLE = -3,
  MESH_SERVE_TLS = -4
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
  /* Optional TLS termination (static cert/key/ca OR auto-issued from ca_api) */
  int tls_enabled;
  const char *tls_cert_file;
  const char *tls_key_file;
  const char *tls_ca_file;
  const char *ca_api;          /* "host:port" of meshd CA */
  const char *ca_token;        /* X-Meshd-Token for /v1/ca/issue */
  const char *tls_common_name; /* e.g. "app.my-photo.xyz" */
  const char *tls_san_ip;      /* optional IPv4 SAN (defaults to dns_ip) */
  const char *tls_state_dir;   /* dir for auto-issued PEM files (absolute path) */
  uint32_t tls_cert_ttl_seconds;    /* 0 => CA default */
  uint32_t tls_renew_before_seconds;/* 0 => 20% of TTL (min 5s) */
  /* Optional Dashboard service auto-registration (defaults to ca_api/ca_token) */
  const char *control_api;     /* "host:port" of meshd control API */
  const char *control_token;
  /* Optional Ed25519 HTTP SSO authentication proxy */
  int sso_enabled;
  const char *sso_audience;    /* optional; defaults to tls_common_name/dns_name */
  const char *const *sso_allowed_node_ids;
  size_t sso_allowed_node_id_count;
  const char *sso_meshd_api;   /* optional: fetch trusted node IDs from meshd */
  const char *sso_meshd_token;
  int sso_bind_source_ip;      /* non-zero => require client IP == token virtual_ip */
} mesh_serve_config_v1_t;

typedef struct {
  uint64_t active_connections;
  uint64_t total_connections;
  uint64_t rejected_connections;
  uint64_t upstream_errors;
  uint64_t bytes_in;
  uint64_t bytes_out;
  int dns_registered;
  int tls_enabled;
  uint64_t tls_handshakes_ok;
  uint64_t tls_handshakes_failed;
  uint64_t tls_rotations;
  uint64_t tls_cert_serial;
  uint64_t tls_cert_expires_at_ms;
  uint64_t tls_policy_generation;
  int sso_enabled;
  uint64_t sso_auth_ok;
  uint64_t sso_auth_denied;
} mesh_serve_stats_v1_t;

typedef struct mesh_serve_proxy mesh_serve_proxy_t;

int mesh_serve_create(const mesh_serve_config_v1_t *config,
                      mesh_serve_proxy_t **out_proxy);
void mesh_serve_destroy(mesh_serve_proxy_t *proxy);

int mesh_serve_port(const mesh_serve_proxy_t *proxy, uint16_t *out_port);
int mesh_serve_stats(mesh_serve_proxy_t *proxy, mesh_serve_stats_v1_t *out_stats);

/* Hot-reload TLS credentials:
 *  - If cert_file & key_file are provided, validates via
 *    mesh_certificate_lifecycle_reload_v1 and atomically swaps TLS context.
 *  - If both are NULL and proxy was configured with ca_api, requests a fresh
 *    certificate from meshd CA and rotates atomically. */
int mesh_serve_reload_tls(mesh_serve_proxy_t *proxy,
                          const char *cert_file,
                          const char *key_file);

#ifdef __cplusplus
}
#endif

#endif
