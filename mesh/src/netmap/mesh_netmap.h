#ifndef TURBO_P2P_MESH_NETMAP_H
#define TURBO_P2P_MESH_NETMAP_H

/*
 * Tailscale-style Control Plane Registry & Offline Network Map Cache:
 *
 *  - AuthKeys: time-limited, single-use or reusable enrollment keys stored as
 *    SHA-256 hashes (raw secret `tskey-mesh-<hex>` is returned once at creation).
 *  - IPAM & Node Enrollment: validates AuthKey + Ed25519 proof-of-possession,
 *    allocates a unique virtual IPv4 inside the mesh subnet, registers both
 *    X25519 (Noise transport) and Ed25519 (SSO/SSH/API) public keys, and tracks
 *    direct public/LAN endpoints so peers can connect directly even when the
 *    control plane is offline.
 *  - Least-Privilege Node Authorization: nodes authenticate to the control
 *    plane using their own short-lived Ed25519 tokens (`Authorization:
 *    Mesh-Ed25519 <tok>`) — never the admin `--rpc-token` — and may only issue
 *    TLS certificates or update MagicDNS records for names/IPs they own.
 *  - Offline Network Map Cache: serializes/parses the full cluster netmap JSON
 *    and generates ready-to-run `mesh.yaml` with multi-peer direct bootstrap
 *    endpoints so surviving peers survive control-plane outages & cold boots.
 */

#include "mesh_auth.h"
#include "mesh_pki.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_NETMAP_MAX_NODES 128u
#define MESH_NETMAP_MAX_AUTHKEYS 64u
#define MESH_NETMAP_MAX_ENDPOINTS 4u
#define MESH_NETMAP_AUTHKEY_MAX_LEN 96u

typedef enum {
  MESH_NETMAP_OK = 0,
  MESH_NETMAP_INVALID_ARG = -1,
  MESH_NETMAP_UNAUTHORIZED = -2,
  MESH_NETMAP_FORBIDDEN = -3,
  MESH_NETMAP_CONFLICT = -4,
  MESH_NETMAP_EXHAUSTED = -5,
  MESH_NETMAP_NOT_FOUND = -6,
  MESH_NETMAP_IO = -7,
  MESH_NETMAP_UNAVAILABLE = -8
} mesh_netmap_result_t;

typedef struct {
  char id[24];
  char secret_hash_hex[65];
  int reusable;
  uint32_t used_count;
  uint32_t max_uses;
  uint64_t created_at_sec;
  uint64_t expires_at_sec;
  int revoked;
  char allowed_dns_suffixes[128]; /* optional comma-separated extra names */
} mesh_netmap_authkey_v1_t;

typedef struct {
  int in_use;
  char node_name[64];
  char fqdn[192];
  char virtual_ip[32];
  char ed25519_pubkey_hex[65];
  char x25519_pubkey_hex[65];
  char endpoints[MESH_NETMAP_MAX_ENDPOINTS][96];
  size_t endpoint_count;
  int is_relay;
  int approved;
  int revoked;
  char allowed_dns_suffixes[128];
  uint64_t enrolled_at_sec;
  uint64_t last_seen_sec;
} mesh_netmap_node_v1_t;

typedef struct {
  uint64_t generation;
  char domain[128];
  char network_id[64];
  char subnet_ip[32];
  uint8_t subnet_prefix;
  int ca_enabled;
  mesh_netmap_node_v1_t nodes[MESH_NETMAP_MAX_NODES];
  size_t node_count;
} mesh_netmap_snapshot_v1_t;

typedef struct {
  const char *domain;        /* e.g. "my-photo.xyz" */
  const char *network_id;    /* e.g. "prod-mesh" */
  const char *subnet_ip;     /* e.g. "10.42.0.1" */
  uint8_t subnet_prefix;     /* e.g. 24 */
  const char *state_file;    /* optional JSON persistence path */
  int ca_enabled;
} mesh_netmap_config_v1_t;

typedef struct {
  const char *auth_key;            /* required for new nodes; optional on re-enroll */
  const char *node_name;           /* DNS label, e.g. "bj" or "iphone-1" */
  const char *proof_token;         /* self-signed mesh1 token (aud="mesh-enroll") */
  const char *x25519_pubkey_hex;   /* 64-hex Noise X25519 public key */
  const char *const *endpoints;    /* optional "ip:port" direct endpoints */
  size_t endpoint_count;
  int is_relay;
  const char *requested_virtual_ip; /* optional hint; honored only if free & in subnet */
  uint64_t now_sec;                /* 0 => current UTC epoch */
} mesh_netmap_enroll_request_v1_t;

typedef struct mesh_netmap_registry mesh_netmap_registry_t;

/* Control-plane registry lifecycle. */
int mesh_netmap_registry_create(const mesh_netmap_config_v1_t *cfg,
                                mesh_netmap_registry_t **out_reg);
void mesh_netmap_registry_destroy(mesh_netmap_registry_t *reg);

/* Seed or update a local/control node directly (no auth key needed). */
int mesh_netmap_registry_upsert_local(mesh_netmap_registry_t *reg,
                                      const char *node_name,
                                      const char *virtual_ip,
                                      const char *ed25519_pubkey_hex,
                                      const char *x25519_pubkey_hex,
                                      const char *endpoint,
                                      int is_relay);

/* AuthKey management (admin-only). Returns plaintext `tskey-mesh-...` once. */
int mesh_netmap_registry_create_authkey(mesh_netmap_registry_t *reg,
                                        int reusable,
                                        uint32_t max_uses,
                                        uint32_t ttl_seconds,
                                        const char *allowed_dns_suffixes,
                                        uint64_t now_sec,
                                        char *out_id, size_t id_cap,
                                        char *out_secret, size_t secret_cap);
int mesh_netmap_registry_revoke_authkey(mesh_netmap_registry_t *reg,
                                        const char *key_id);
size_t mesh_netmap_registry_authkeys_json(mesh_netmap_registry_t *reg,
                                          char *out, size_t cap);

/* Node enrollment (IPAM + Ed25519 proof-of-possession + AuthKey consumption). */
int mesh_netmap_registry_enroll(mesh_netmap_registry_t *reg,
                                const mesh_netmap_enroll_request_v1_t *req,
                                mesh_netmap_node_v1_t *out_node);

/* Lookup & revocation. */
int mesh_netmap_registry_find_by_ed25519(mesh_netmap_registry_t *reg,
                                         const char *ed25519_pubkey_hex,
                                         mesh_netmap_node_v1_t *out_node);
int mesh_netmap_registry_revoke_node(mesh_netmap_registry_t *reg,
                                     const char *ed25519_pubkey_hex);
size_t mesh_netmap_registry_list_ed25519(mesh_netmap_registry_t *reg,
                                         char out_ids[][65],
                                         char out_names[][96],
                                         char out_vips[][32],
                                         size_t cap);
size_t mesh_netmap_registry_list_x25519(mesh_netmap_registry_t *reg,
                                        char out_ids[][65],
                                        size_t cap);

/* Least-privilege scope checks for node-authenticated self-service APIs. */
int mesh_netmap_registry_authorize_dns(mesh_netmap_registry_t *reg,
                                       const char *caller_ed25519_hex,
                                       const char *requested_name,
                                       const char *requested_ip,
                                       char *out_normalized_label,
                                       size_t label_cap);
int mesh_netmap_registry_authorize_cert(mesh_netmap_registry_t *reg,
                                        const char *caller_ed25519_hex,
                                        const char *common_name,
                                        const char *const *dns_sans,
                                        size_t dns_count,
                                        const char *const *ip_sans,
                                        size_t ip_count);

/* Export full Network Map JSON. */
int mesh_netmap_registry_export_json(mesh_netmap_registry_t *reg,
                                     char *out, size_t cap,
                                     size_t *out_len);

/* Offline snapshot parse / persistence / YAML config generator. */
int mesh_netmap_snapshot_parse_json(const char *json, size_t len,
                                    mesh_netmap_snapshot_v1_t *out_snap);
int mesh_netmap_snapshot_save_file(const char *path,
                                   const char *json, size_t len);
int mesh_netmap_snapshot_load_file(const char *path,
                                   mesh_netmap_snapshot_v1_t *out_snap);
int mesh_netmap_generate_node_yaml(const mesh_netmap_snapshot_v1_t *snap,
                                   const char *self_ed25519_hex,
                                   const char *key_file_path,
                                   uint16_t listen_port,
                                   const char *advertise_ip,
                                   const char *magic_dns_listen,
                                   const char *dns_zone_cache_path,
                                   char *out_yaml, size_t cap,
                                   size_t *out_len);

/* Derive both 64-hex Ed25519 and X25519 public keys from a 32-byte seed. */
int mesh_netmap_derive_keypair_hex(const uint8_t seed32[32],
                                   char out_ed25519_hex[65],
                                   char out_x25519_hex[65]);

/* Client HTTP helpers (admin AuthKey creation + node-authenticated enroll/netmap/DNS/CA). */
int mesh_netmap_client_create_authkey(const char *control_api,
                                      const char *admin_token,
                                      int reusable,
                                      uint32_t max_uses,
                                      uint32_t ttl_seconds,
                                      const char *allowed_dns_suffixes,
                                      uint32_t timeout_ms,
                                      char *out_id, size_t id_cap,
                                      char *out_secret, size_t secret_cap);

int mesh_netmap_client_enroll(const char *control_api,
                              const char *auth_key,
                              const uint8_t seed32[32],
                              const char *node_name,
                              const char *endpoint,
                              int is_relay,
                              uint32_t timeout_ms,
                              mesh_netmap_node_v1_t *out_node);

int mesh_netmap_client_fetch_netmap(const char *control_api,
                                    const uint8_t *seed32_opt,
                                    const char *node_name_opt,
                                    const char *virtual_ip_opt,
                                    const char *admin_token_opt,
                                    uint32_t timeout_ms,
                                    char *out_json, size_t json_cap,
                                    size_t *out_len);

int mesh_netmap_client_self_dns_set(const char *control_api,
                                    const uint8_t seed32[32],
                                    const char *node_name,
                                    const char *virtual_ip,
                                    const char *record_name,
                                    uint32_t timeout_ms);

int mesh_netmap_client_self_ca_issue(const char *control_api,
                                     const uint8_t seed32[32],
                                     const char *node_name,
                                     const char *virtual_ip,
                                     const char *common_name,
                                     const char *const *dns_sans,
                                     size_t dns_count,
                                     const char *const *ip_sans,
                                     size_t ip_count,
                                     uint32_t ttl_seconds,
                                     uint32_t timeout_ms,
                                     mesh_pki_bundle_v1_t *out_leaf,
                                     char *out_ca_pem, size_t ca_pem_cap);

#ifdef __cplusplus
}
#endif

#endif
