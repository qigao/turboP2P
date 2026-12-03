#ifndef TURBO_P2P_MESH_STREAM_BIND_H
#define TURBO_P2P_MESH_STREAM_BIND_H

#include "mesh_mgmt_crypto.h"
#include "mesh_stream_codec.h"
#include "mesh_service_authority.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_STREAM_BIND_ID_SIZE 32u
#define MESH_STREAM_BIND_NODE_ID_SIZE 32u
#define MESH_STREAM_BIND_CHANNEL_BINDING_SIZE 32u
#define MESH_STREAM_BIND_NONCE_SIZE 32u
#define MESH_STREAM_BIND_MAX_TICKETS 4096u
#define MESH_STREAM_BIND_MAX_TTL_MS 60000u

#define MESH_STREAM_BIND_INIT_SIZE (368u + MESH_SERVICE_SCOPE_WIRE_SIZE)
#define MESH_STREAM_BIND_ACCEPT_SIZE 232u
#define MESH_STREAM_BIND_CONFIRM_SIZE 200u

typedef enum {
  MESH_STREAM_BIND_OK = 0,
  MESH_STREAM_BIND_INVALID_ARG = -1,
  MESH_STREAM_BIND_INVALID_STATE = -2,
  MESH_STREAM_BIND_RESOURCE_EXHAUSTED = -3,
  MESH_STREAM_BIND_RANDOM_FAILURE = -4,
  MESH_STREAM_BIND_CRYPTO_FAILURE = -5,
  MESH_STREAM_BIND_AUTH_FAILED = -6,
  MESH_STREAM_BIND_NOT_FOUND = -7,
  MESH_STREAM_BIND_EXPIRED = -8,
  MESH_STREAM_BIND_REPLAY = -9,
  MESH_STREAM_BIND_CHANNEL_MISMATCH = -10,
  MESH_STREAM_BIND_INVALID_FRAME = -11,
  MESH_STREAM_BIND_TLS_REQUIRED = -12,
  MESH_STREAM_BIND_CHANNEL_EXPORT_FAILED = -13,
  MESH_STREAM_BIND_IO_FAILED = -14,
} mesh_stream_bind_result_t;

typedef struct {
  uint8_t mesh_id_hash[32];
  uint8_t initiator_node_id[MESH_STREAM_BIND_NODE_ID_SIZE];
  uint8_t initiator_principal_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  uint8_t responder_node_id[MESH_STREAM_BIND_NODE_ID_SIZE];
  uint8_t responder_principal_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  uint8_t stream_id[MESH_STREAM_ID_SIZE];
  uint64_t stream_epoch;
  uint64_t admission_generation;
  mesh_service_scope_v1_t service;
} mesh_stream_bind_claims_v1_t;

/**
 * One-time authorization created by the responder and delivered through the
 * authenticated management channel. The random ID is not a bearer secret:
 * use also requires the expected initiator signature. The ticket issuer
 * must supply a service scope already authorized by local policy; neither
 * negotiated transport features nor caller-requested capabilities grant it.
 */
typedef struct {
  uint8_t ticket_id[MESH_STREAM_BIND_ID_SIZE];
  mesh_stream_bind_claims_v1_t claims;
  /* Responder monotonic clock; initiator treats both values as opaque
   * except for their difference (bounded ticket lifetime). */
  uint64_t issued_at_ms;
  uint64_t expires_at_ms;
} mesh_stream_bind_ticket_v1_t;

/* Owner-local accepted delivery, never serialized. The original request
 * start and authorization generation must be captured before sending it;
 * receiving/replaying a response never extends the request's lifetime. */
typedef struct {
  mesh_stream_bind_ticket_v1_t ticket;
  uint64_t request_started_ms;
  uint64_t deadline_ms;
  uint64_t authorization_generation;
} mesh_stream_bind_requester_ticket_v1_t;

typedef struct {
  size_t capacity;
  uint64_t max_ttl_ms;
  mesh_service_authorizer_v1_t authority;
} mesh_stream_bind_store_config_v1_t;

typedef enum {
  MESH_STREAM_BIND_TICKET_FREE = 0,
  MESH_STREAM_BIND_TICKET_ISSUED = 1,
  MESH_STREAM_BIND_TICKET_CHALLENGE = 2,
  MESH_STREAM_BIND_TICKET_CONSUMED = 3,
} mesh_stream_bind_ticket_state_t;

typedef struct {
  mesh_stream_bind_ticket_v1_t ticket;
  uint64_t authorization_generation;
  uint8_t init_hash[32];
  uint8_t accept_hash[32];
  uint8_t channel_binding[MESH_STREAM_BIND_CHANNEL_BINDING_SIZE];
  mesh_stream_bind_ticket_state_t state;
} mesh_stream_bind_store_entry_v1_t;

/** Single-owner, fixed-capacity responder ticket fact source. */
typedef struct {
  mesh_stream_bind_store_entry_v1_t *entries;
  size_t capacity;
  uint64_t max_ttl_ms;
  mesh_service_authorizer_v1_t authority;
} mesh_stream_bind_store_v1_t;

typedef enum {
  MESH_STREAM_BIND_INITIATOR_UNINITIALIZED = 0,
  MESH_STREAM_BIND_INITIATOR_STARTED = 1,
  MESH_STREAM_BIND_INITIATOR_CONFIRM_READY = 2,
} mesh_stream_bind_initiator_state_t;

typedef struct {
  mesh_stream_bind_ticket_v1_t ticket;
  uint8_t init_hash[32];
  uint8_t channel_binding[MESH_STREAM_BIND_CHANNEL_BINDING_SIZE];
  mesh_stream_bind_initiator_state_t state;
} mesh_stream_bind_initiator_v1_t;

mesh_stream_bind_result_t
mesh_stream_bind_store_init_v1(mesh_stream_bind_store_v1_t *store,
                               const mesh_stream_bind_store_config_v1_t *config);

void mesh_stream_bind_store_destroy_v1(mesh_stream_bind_store_v1_t *store);

mesh_stream_bind_result_t
mesh_stream_bind_ticket_issue_v1(mesh_stream_bind_store_v1_t *store,
                                 const mesh_stream_bind_claims_v1_t *claims, uint64_t now_ms,
                                 uint64_t ttl_ms, mesh_stream_bind_ticket_v1_t *out_ticket);

/* Authority callback is mandatory, returns one stable local grant generation.
 * The responder's consumed ticket remains a tombstone until expiry; verify its
 * original grant before any subsequent TLS channel data operation. */
/* Project the exact canonical service claim from valid ticket claims. */
int mesh_stream_bind_service_claim_v1(const mesh_stream_bind_claims_v1_t *claims,
    mesh_service_claim_v1_t *out);
uint64_t mesh_stream_bind_authorization_v1(
    const mesh_service_authorizer_v1_t *authority,const mesh_stream_bind_claims_v1_t *claims);
/* Called only after matching the authenticated ticket delivery to the exact
 * original request. Uses the requester's local monotonic clock exclusively.
 * The caller supplies the original (not newly observed) grant generation. */
mesh_stream_bind_result_t mesh_stream_bind_requester_ticket_accept_v1(
    const mesh_stream_bind_ticket_v1_t *ticket,
    const mesh_service_authorizer_v1_t *authority,uint64_t original_authorization_generation,
    uint64_t request_started_ms,uint64_t now_ms,
    mesh_stream_bind_requester_ticket_v1_t *out);
/* Verify that a responder-owned ticket is still eligible to be delivered.
 * Revocation zeros the authorization generation even for a consumed ticket. */
int mesh_stream_bind_ticket_issued_v1(mesh_stream_bind_store_v1_t *store,
                                    const mesh_stream_bind_ticket_v1_t *ticket,uint64_t now_ms);
int mesh_stream_bind_ticket_current_v1(mesh_stream_bind_store_v1_t *store,
                                       const mesh_stream_bind_ticket_v1_t *ticket,uint64_t now_ms);

/* An active challenge belongs to exactly one transcript, not just a ticket ID. */
int mesh_stream_bind_ticket_challenge_current_v1(mesh_stream_bind_store_v1_t *store,
    const mesh_stream_bind_ticket_v1_t *ticket,const uint8_t channel_binding[32],uint64_t now_ms);

size_t mesh_stream_bind_ticket_sweep_v1(mesh_stream_bind_store_v1_t *store, uint64_t now_ms);

mesh_stream_bind_result_t
mesh_stream_bind_ticket_invalidate_v1(mesh_stream_bind_store_v1_t *store,
                                      const uint8_t ticket_id[MESH_STREAM_BIND_ID_SIZE],
                                      uint64_t now_ms);

/** Invalidate the ticket named by a structurally valid INIT after send/I/O ambiguity. */
mesh_stream_bind_result_t
mesh_stream_bind_responder_abort_init_v1(mesh_stream_bind_store_v1_t *store,
                                         const uint8_t *input, size_t input_len,
                                         uint64_t now_ms);

mesh_stream_bind_result_t mesh_stream_bind_initiator_start_v1(
    mesh_stream_bind_initiator_v1_t *initiator, const mesh_stream_bind_ticket_v1_t *ticket,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
    const uint8_t channel_binding[MESH_STREAM_BIND_CHANNEL_BINDING_SIZE],
    uint8_t output[MESH_STREAM_BIND_INIT_SIZE]);

mesh_stream_bind_result_t mesh_stream_bind_responder_accept_v1(
    mesh_stream_bind_store_v1_t *store, const uint8_t *input, size_t input_len,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
    const uint8_t channel_binding[MESH_STREAM_BIND_CHANNEL_BINDING_SIZE], uint64_t now_ms,
    uint8_t output[MESH_STREAM_BIND_ACCEPT_SIZE]);

mesh_stream_bind_result_t
mesh_stream_bind_initiator_confirm_v1(mesh_stream_bind_initiator_v1_t *initiator,
                                      const uint8_t *input, size_t input_len,
                                      const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
                                      const uint8_t channel_binding
                                          [MESH_STREAM_BIND_CHANNEL_BINDING_SIZE],
                                      uint8_t output[MESH_STREAM_BIND_CONFIRM_SIZE]);

mesh_stream_bind_result_t
mesh_stream_bind_responder_finish_v1(mesh_stream_bind_store_v1_t *store, const uint8_t *input,
                                     size_t input_len,
                                     const uint8_t channel_binding
                                         [MESH_STREAM_BIND_CHANNEL_BINDING_SIZE],
                                     uint64_t now_ms,
                                     mesh_stream_bind_ticket_v1_t *out_ticket);

#ifdef __cplusplus
}
#endif

#endif
