#ifndef TURBO_P2P_MESH_AUTH_H
#define TURBO_P2P_MESH_AUTH_H

/*
 * Passwordless Mesh Node Identity Authentication (Ed25519 HTTP SSO + OpenSSH
 * key/trust export):
 *
 * Reuses every mesh node's existing 32-byte Ed25519 transport identity key:
 *  - HTTP SSO: signs short-lived, nonce-bound Ed25519 identity tokens
 *    (`mesh1.<b64url(payload)>.<b64url(sig64)>`), verified against the mesh
 *    peer allowlist (and optionally bound to the caller's mesh virtual IP).
 *  - OpenSSH Trust: converts any node's Ed25519 public key into standard
 *    RFC 4253 `ssh-ed25519` authorized_keys lines and exports a node's own
 *    Ed25519 seed as a standard `openssh-key-v1` private key so nodes can
 *    SSH across the mesh passwordlessly using their existing mesh identity.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_AUTH_TOKEN_MAX_BYTES 1024u
#define MESH_AUTH_DEFAULT_TTL_SECONDS 300u
#define MESH_AUTH_MAX_TTL_SECONDS 3600u
#define MESH_AUTH_MAX_TRUSTED_NODES 128u

typedef enum {
  MESH_AUTH_OK = 0,
  MESH_AUTH_INVALID_ARG = -1,
  MESH_AUTH_CRYPTO = -2,
  MESH_AUTH_EXPIRED = -3,
  MESH_AUTH_UNAUTHORIZED = -4,
  MESH_AUTH_AUDIENCE = -5,
  MESH_AUTH_IP_MISMATCH = -6,
  MESH_AUTH_IO = -7,
  MESH_AUTH_UNAVAILABLE = -8
} mesh_auth_result_t;

typedef struct {
  const uint8_t *private_key_32; /* 32-byte Ed25519 seed */
  const char *node_name;         /* e.g. "eu" */
  const char *virtual_ip;        /* e.g. "10.42.0.1" */
  const char *audience;          /* e.g. "app.my-photo.xyz" or "*" */
  uint32_t ttl_seconds;          /* 0 => 300s, capped at 3600s */
  uint64_t now_sec;              /* 0 => current UTC epoch seconds */
} mesh_auth_token_issue_v1_t;

typedef struct {
  char node_id_hex[65];
  char node_name[64];
  char virtual_ip[32];
  char audience[128];
  uint64_t issued_sec;
  uint64_t expires_sec;
  char nonce_hex[17];
} mesh_auth_claims_v1_t;

typedef struct {
  const char *const *trusted_node_ids; /* required non-empty hex64 allowlist */
  size_t trusted_node_id_count;
  const char *expected_audience;       /* optional; NULL/empty => any */
  const char *expected_virtual_ip;     /* optional; binds caller mesh IP */
  uint64_t now_sec;                    /* 0 => current UTC epoch seconds */
} mesh_auth_verify_policy_v1_t;

/* Sign & verify short-lived Ed25519 HTTP SSO tokens. */
int mesh_auth_issue_token(const mesh_auth_token_issue_v1_t *req,
                          char *out_token, size_t cap);
int mesh_auth_verify_token(const char *token,
                           const mesh_auth_verify_policy_v1_t *policy,
                           mesh_auth_claims_v1_t *out_claims);
/* Verify a self-signed proof-of-possession token (used ONLY by authenticated
 * identity registration endpoints such as POST /v1/auth/identities). */
int mesh_auth_verify_self_signed_token(const char *token,
                                       const char *expected_audience,
                                       uint64_t now_sec,
                                       mesh_auth_claims_v1_t *out_claims);

/* Load 32-byte Ed25519 seed from a mesh YAML config (identity_private_key_file
 * or identity_secret_hex). Caller must wipe out_seed32 after use. */
int mesh_auth_load_seed_from_config(const char *config_path,
                                    uint8_t out_seed32[32],
                                    char *out_node_name, size_t name_cap,
                                    char *out_virtual_ip, size_t ip_cap);

/* OpenSSH RFC 4253 / openssh-key-v1 key conversion & authorized_keys sync. */
int mesh_auth_format_openssh_pubkey(const uint8_t pubkey32[32],
                                    const char *comment,
                                    char *out_line, size_t cap);
int mesh_auth_format_openssh_pubkey_hex(const char *node_id_hex64,
                                        const char *comment,
                                        char *out_line, size_t cap);
int mesh_auth_export_openssh_privkey(const uint8_t seed32[32],
                                     const char *comment,
                                     char *out_pem, size_t cap,
                                     size_t *out_len);

/* Atomically replaces the `# BEGIN TURBOP2P-MESH-SSH` .. `# END TURBOP2P-MESH-SSH`
 * block inside `authorized_keys_path`, preserving all other lines untouched. */
int mesh_auth_sync_authorized_keys(const char *authorized_keys_path,
                                   const char *const *lines,
                                   size_t line_count);

/* Fetch trusted node IDs from meshd's `GET /v1/auth/identities` endpoint. */
int mesh_auth_fetch_trusted_nodes_http(const char *api_endpoint,
                                       const char *token,
                                       uint32_t timeout_ms,
                                       char out_ids[][65],
                                       size_t max_ids,
                                       size_t *out_count);

/* Fetch OpenSSH authorized_keys text from meshd's `GET /v1/ssh/authorized-keys`. */
int mesh_auth_fetch_ssh_keys_http(const char *api_endpoint,
                                  const char *token,
                                  uint32_t timeout_ms,
                                  char *out_text, size_t cap,
                                  size_t *out_len);

/* Register a node's self-signed Ed25519 identity with meshd via
 * `POST /v1/auth/identities`. */
int mesh_auth_register_identity_http(const char *api_endpoint,
                                     const char *rpc_token,
                                     const uint8_t private_key_32[32],
                                     const char *node_name,
                                     const char *virtual_ip,
                                     uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
