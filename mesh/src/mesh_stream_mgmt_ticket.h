#ifndef TURBO_P2P_MESH_STREAM_MGMT_TICKET_H
#define TURBO_P2P_MESH_STREAM_MGMT_TICKET_H

#include "mesh_mgmt_dispatch.h"
#include "mesh_stream_bind.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE (56u + 4u + MESH_SERVICE_SCOPE_WIRE_SIZE)
#define MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE (304u + 4u + MESH_SERVICE_SCOPE_WIRE_SIZE)
#define MESH_STREAM_MGMT_TICKET_LIFECYCLE_SIZE 25u

typedef enum {
  MESH_STREAM_MGMT_TICKET_OK = 0,
  MESH_STREAM_MGMT_TICKET_INVALID_ARG = -1,
  MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA = -2,
  MESH_STREAM_MGMT_TICKET_AUTH_FAILED = -3,
  MESH_STREAM_MGMT_TICKET_EXPIRED = -4,
  MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE = -5,
  MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED = -6,
  MESH_STREAM_MGMT_TICKET_RANDOM_FAILURE = -7,
  MESH_STREAM_MGMT_TICKET_INVALID_STATE = -8,
} mesh_stream_mgmt_ticket_result_t;

typedef struct {
  uint8_t stream_id[MESH_STREAM_ID_SIZE];
  uint64_t stream_epoch;
  uint64_t admission_generation;
  uint64_t ttl_ms;
  mesh_service_scope_v1_t service;
} mesh_stream_mgmt_ticket_request_v1_t;

/* Same signed STREAM_TICKET feature, separate lifecycle kinds. The request
 * correlation is the original signed MMP request ID, NOT a ticket bearer
 * credential. CANCEL uses code zero; TERMINAL uses exactly one nonzero code.
 * NOT_OWNED does not claim cancellation (e.g. already handed-off Stream). */
typedef enum {
  MESH_STREAM_TICKET_TERMINAL_NONE=0,
  MESH_STREAM_TICKET_TERMINAL_CANCELLED=1,
  MESH_STREAM_TICKET_TERMINAL_DENIED=2,
  MESH_STREAM_TICKET_TERMINAL_EXPIRED=3,
  MESH_STREAM_TICKET_TERMINAL_NOT_OWNED=4,
  MESH_STREAM_TICKET_TERMINAL_CAPACITY=5,
  MESH_STREAM_TICKET_TERMINAL_FAILED=6
} mesh_stream_ticket_terminal_code_t;
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_lifecycle_encode_v1(
    uint8_t kind,const uint8_t correlation[16],mesh_stream_ticket_terminal_code_t code,
    uint8_t output[MESH_STREAM_MGMT_TICKET_LIFECYCLE_SIZE]);
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_lifecycle_decode_v1(
    uint8_t kind,const uint8_t *payload,size_t length,uint8_t correlation[16],
    mesh_stream_ticket_terminal_code_t *code);

/* Owner-local pending request; never sent on wire. The exact signed request,
 * remote session and local grant generation are captured before sending. */
typedef struct {
  mesh_stream_bind_claims_v1_t claims;
  uint8_t request_message_id[16];
  uint8_t remote_session_id[16];
  uint8_t local_connection_id[16];
  uint64_t remote_incarnation;
  uint64_t remote_principal_epoch;
  uint64_t remote_certificate_serial;
  uint64_t request_started_ms;
  uint64_t authorization_generation;
  uint64_t ttl_ms;
} mesh_stream_mgmt_ticket_pending_v1_t;

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_request_encode_v1(const mesh_stream_mgmt_ticket_request_v1_t *request,
                                          uint8_t *output, size_t output_capacity, size_t *out_len);

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_request_decode_v1(const uint8_t *payload, size_t payload_len,
                                          mesh_stream_mgmt_ticket_request_v1_t *out_request);

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_issued_encode_v1(const uint8_t request_message_id[16],
                                         const mesh_stream_bind_ticket_v1_t *ticket,
                                         uint8_t *output, size_t output_capacity, size_t *out_len);

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_issued_decode_v1(const uint8_t *payload, size_t payload_len,
                                         uint8_t out_request_message_id[16],
                                         mesh_stream_bind_ticket_v1_t *out_ticket);

/**
 * Validate one authenticated request event, issue into the responder-owned
 * store, and encode the response payload. The caller still owns MMP signing
 * and sending; a later send failure must invalidate out_ticket->ticket_id.
 */
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_issue_from_event_v1(
    mesh_stream_bind_store_v1_t *store, const mesh_mgmt_dispatcher_v1_t *dispatcher,
    const mesh_mgmt_dispatch_event_v1_t *event,
    const uint8_t responder_node_id[MESH_STREAM_BIND_NODE_ID_SIZE],
    const uint8_t responder_principal_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE],
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    uint8_t *output, size_t output_capacity, size_t *out_len,
    mesh_stream_bind_ticket_v1_t *out_ticket);

/* Prepare from the actual signed outbound request before network admission.
 * The caller retains pending only if send admission succeeds; terminal failure
 * discards it. local identities are from trusted composition, not the wire. */
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_prepare_pending_v1(
    const mesh_mgmt_dispatcher_v1_t *dispatcher,const uint8_t *frame,size_t frame_len,
    const uint8_t local_node_id[32],const uint8_t local_principal_key[32],
    const mesh_service_authorizer_v1_t *authority,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    mesh_stream_mgmt_ticket_pending_v1_t *pending);

/* Only call from the verified dispatcher event. Exact pending request, peer
 * session, service scope and original local grant must still match.
 * Success consumes pending and returns the local-clock accepted delivery. */
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_accept_from_event_v1(
    const mesh_mgmt_dispatcher_v1_t *dispatcher,const mesh_mgmt_dispatch_event_v1_t *event,
    mesh_stream_mgmt_ticket_pending_v1_t *pending,
    const mesh_service_authorizer_v1_t *authority,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    mesh_stream_bind_requester_ticket_v1_t *out_delivery);

#ifdef __cplusplus
}
#endif

#endif
