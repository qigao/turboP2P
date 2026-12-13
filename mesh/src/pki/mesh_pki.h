#ifndef TURBO_P2P_MESH_PKI_H
#define TURBO_P2P_MESH_PKI_H

/*
 * Internal Private CA & X.509 v3 certificate issuance for Mesh MagicDNS
 * services (pure C on top of Salts::Crypto ECDSA P-256 + Salts::ASN1).
 *
 *  - Generates a self-signed internal Root CA (X.509 v3, BasicConstraints CA=TRUE,
 *    KeyUsage keyCertSign+cRLSign, SKI) compatible with browsers, curl/OpenSSL,
 *    crypto_tls_stream, and mesh_certificate_lifecycle_v1_t.
 *  - Issues signed leaf certificates for <svc>.<domain> with DNS + IPv4 SANs,
 *    EKU serverAuth (and optional clientAuth), monotonic serial numbers, and
 *    bounded validity windows.
 *  - Provides stateful CA store (mesh_pki_ca_t) with persisted serial counter
 *    and revocation list, plus lightweight HTTP client helpers to talk to
 *    meshd's /v1/ca/root and /v1/ca/issue endpoints.
 */

#include "mesh_certificate_lifecycle.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_PKI_PEM_MAX_BYTES 8192u
#define MESH_PKI_MAX_DNS_SANS 16u
#define MESH_PKI_MAX_IP_SANS 8u
#define MESH_PKI_DEFAULT_CA_VALIDITY_DAYS 3650u
#define MESH_PKI_DEFAULT_LEAF_TTL_SECONDS (7u * 24u * 3600u)
#define MESH_PKI_MIN_LEAF_TTL_SECONDS 10u
#define MESH_PKI_MAX_LEAF_TTL_SECONDS (365u * 24u * 3600u)

typedef enum {
  MESH_PKI_OK = 0,
  MESH_PKI_INVALID_ARG = -1,
  MESH_PKI_CRYPTO = -2,
  MESH_PKI_IO = -3,
  MESH_PKI_RESOURCE = -4,
  MESH_PKI_UNAVAILABLE = -5,
  MESH_PKI_AUTH = -6
} mesh_pki_result_t;

typedef struct {
  const char *common_name;       /* e.g. "TurboP2P Mesh Root CA (my-photo.xyz)" */
  const char *organization;      /* optional; default "TurboP2P Mesh CA" */
  uint32_t validity_days;        /* 0 => MESH_PKI_DEFAULT_CA_VALIDITY_DAYS */
  uint64_t now_ms;               /* 0 => current wall-clock UTC ms */
  const char *ca_cert_file;      /* optional path to write root cert PEM */
  const char *ca_key_file;       /* optional path to write root key PEM */
} mesh_pki_ca_init_config_v1_t;

typedef struct {
  char cert_pem[MESH_PKI_PEM_MAX_BYTES];
  size_t cert_pem_len;
  char key_pem[MESH_PKI_PEM_MAX_BYTES];
  size_t key_pem_len;
  char sha256_hex[65];
  uint64_t serial;
  uint64_t not_before_ms;
  uint64_t expires_at_ms;
} mesh_pki_bundle_v1_t;

typedef struct {
  /* CA material: either PEM strings or file paths. */
  const char *ca_cert_pem;
  size_t ca_cert_pem_len;
  const char *ca_key_pem;
  size_t ca_key_pem_len;
  const char *ca_cert_file;
  const char *ca_key_file;

  const char *common_name;       /* required; e.g. "app.my-photo.xyz" */
  const char *organization;      /* optional; default "TurboP2P Mesh" */
  const char *const *dns_sans;   /* optional additional DNS SANs */
  size_t dns_san_count;
  const char *const *ip_sans;    /* optional IPv4 SANs ("10.42.0.2") */
  size_t ip_san_count;
  int include_client_auth;       /* non-zero => add id-kp-clientAuth EKU */
  uint64_t serial;               /* required non-zero serial */
  uint32_t ttl_seconds;          /* 0 => MESH_PKI_DEFAULT_LEAF_TTL_SECONDS */
  uint64_t now_ms;               /* 0 => current wall-clock UTC ms */

  const char *out_cert_file;     /* optional path to write leaf cert PEM */
  const char *out_key_file;      /* optional path to write leaf key PEM */
} mesh_pki_leaf_issue_config_v1_t;

/* Stateless Root CA & leaf certificate generation. */
int mesh_pki_init_ca(const mesh_pki_ca_init_config_v1_t *config,
                     mesh_pki_bundle_v1_t *out_bundle);
int mesh_pki_issue_leaf(const mesh_pki_leaf_issue_config_v1_t *config,
                        mesh_pki_bundle_v1_t *out_bundle);

/* Stateful CA authority managed by meshd (loads or auto-initializes root CA in
 * ca_dir, tracks monotonic serial and revoked serials across restarts). */
typedef struct {
  const char *ca_dir;            /* directory storing root-ca.pem, root-ca.key, ca-state.txt */
  const char *common_name;       /* default "TurboP2P Mesh Root CA" */
  uint32_t default_ttl_seconds;  /* 0 => MESH_PKI_DEFAULT_LEAF_TTL_SECONDS */
  uint32_t ca_validity_days;     /* 0 => MESH_PKI_DEFAULT_CA_VALIDITY_DAYS */
} mesh_pki_authority_config_v1_t;

typedef struct {
  int initialized;
  char common_name[128];
  char ca_sha256_hex[65];
  uint64_t ca_not_before_ms;
  uint64_t ca_expires_at_ms;
  uint64_t next_serial;
  uint64_t issued_count;
  uint32_t default_ttl_seconds;
  uint64_t revoked_serials[MESH_CERTIFICATE_MAX_REVOKED_SERIALS_V1];
  size_t revoked_serial_count;
} mesh_pki_authority_status_v1_t;

typedef struct mesh_pki_authority mesh_pki_authority_t;

int mesh_pki_authority_create(const mesh_pki_authority_config_v1_t *config,
                              mesh_pki_authority_t **out_auth);
void mesh_pki_authority_destroy(mesh_pki_authority_t *auth);

int mesh_pki_authority_root_pem(mesh_pki_authority_t *auth,
                                char *out_pem, size_t cap, size_t *out_len);
int mesh_pki_authority_status(mesh_pki_authority_t *auth,
                              mesh_pki_authority_status_v1_t *out_status);
int mesh_pki_authority_issue(mesh_pki_authority_t *auth,
                             const char *common_name,
                             const char *const *dns_sans, size_t dns_san_count,
                             const char *const *ip_sans, size_t ip_san_count,
                             int include_client_auth,
                             uint32_t ttl_seconds,
                             mesh_pki_bundle_v1_t *out_bundle);
int mesh_pki_authority_revoke(mesh_pki_authority_t *auth, uint64_t serial);

/* Remote HTTP client helpers for talking to meshd's /v1/ca/root & /v1/ca/issue. */
int mesh_pki_client_fetch_root(const char *api_endpoint, uint32_t timeout_ms,
                               char *out_ca_pem, size_t cap, size_t *out_len);
int mesh_pki_client_issue(const char *api_endpoint, const char *token,
                          const char *common_name,
                          const char *const *dns_sans, size_t dns_san_count,
                          const char *const *ip_sans, size_t ip_san_count,
                          uint32_t ttl_seconds, uint32_t timeout_ms,
                          mesh_pki_bundle_v1_t *out_leaf,
                          char *out_ca_pem, size_t ca_pem_cap,
                          size_t *out_ca_pem_len);

/* Utility: current UTC wall-clock epoch milliseconds. */
uint64_t mesh_pki_wall_clock_ms(void);

/* Utility: securely wipe a bundle's private key memory. */
void mesh_pki_bundle_wipe(mesh_pki_bundle_v1_t *bundle);

#ifdef __cplusplus
}
#endif

#endif
