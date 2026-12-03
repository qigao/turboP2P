#ifndef TURBO_P2P_MESH_SERVICE_CONTROL_RUNTIME_H
#define TURBO_P2P_MESH_SERVICE_CONTROL_RUNTIME_H

#include "mesh_mgmt_agent_runtime.h"
#include "mesh_mgmt_association.h"
#include "mesh_stream_mgmt_ticket.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One explicit authenticated control owner, exactly one pointer non-NULL.
 * The caller retains the original owner until all transactions settle.
 * No fallback or replacement connection on reply. */
typedef struct {
  mesh_mgmt_agent_runtime_v1_t *runtime;
  mesh_mgmt_association_t *association;
} mesh_service_control_link_v1_t;
const mesh_mgmt_hello_v1_t *mesh_service_control_local_hello_v1(
    const mesh_service_control_link_v1_t *link);
const mesh_mgmt_dispatcher_v1_t *mesh_service_control_event_dispatcher_v1(
    const mesh_service_control_link_v1_t *link,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event);

/* Send one lifecycle notice through the same exact authenticated connection
 * and original native terminal owner as request/reply. No implicit retry. */
mesh_mgmt_agent_runtime_result_t mesh_service_control_lifecycle_send_v1(
    const mesh_service_control_link_v1_t *link,uint8_t kind,const uint8_t target[32],
    const uint8_t connection_id[16],const uint8_t correlation[16],
    mesh_stream_ticket_terminal_code_t code,mesh_mgmt_agent_command_terminal_fn_v4 complete,
    void *context,uint64_t *ticket);

typedef enum {
  MESH_SERVICE_REQUEST_EMPTY=0,
  MESH_SERVICE_REQUEST_WAITING=1,
  MESH_SERVICE_REQUEST_READY=2,
  MESH_SERVICE_REQUEST_FAILED=3
} mesh_service_request_state_t;

/* One explicit requester transaction on the original Runtime owner.
 * Zero-initialize before first use. No internal poll, retry, or dial. The
 * runtime and authority context must outlive it until native completion.
 * An already queued caller supplies its original connection ID and nonzero
 * grant generation; NULL/zero are valid for an immediate unqueued admission.
 * Even an early signed response is retained until the local send terminal.
 * Call receive only in the originating runtime's event callback. Take or
 * cancel outside the callback; cancellation retains outstanding native IO.
 */
typedef struct {
  mesh_service_control_link_v1_t link;
  mesh_service_authorizer_v1_t authority;
  mesh_stream_mgmt_ticket_pending_v1_t pending;
  mesh_stream_bind_requester_ticket_v1_t delivery;
  uint64_t realtime_ms,monotonic_ms;
  uint64_t expected_grant_generation;
  uint64_t native_ticket;
  mesh_stream_mgmt_ticket_result_t last_ticket_result;
  int native_status;
  mesh_service_request_state_t state;
  uint8_t native_pending;
  uint8_t received;
} mesh_service_control_request_v1_t;

mesh_mgmt_agent_runtime_result_t mesh_service_control_request_start_v1(
    mesh_service_control_request_v1_t *request,const mesh_service_control_link_v1_t *link,
    const mesh_service_authorizer_v1_t *authority,const uint8_t target[32],
    const uint8_t expected_connection_id[16],uint64_t expected_grant_generation,
    const mesh_stream_mgmt_ticket_request_v1_t *message,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms);
mesh_stream_mgmt_ticket_result_t mesh_service_control_request_receive_v1(
    mesh_service_control_request_v1_t *request,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,uint64_t now_realtime_ms,uint64_t now_monotonic_ms);
mesh_stream_mgmt_ticket_result_t mesh_service_control_request_take_v1(
    mesh_service_control_request_v1_t *request,uint64_t now_monotonic_ms,
    mesh_stream_bind_requester_ticket_v1_t *out);
/* Fails while the native callback is retained; owner must drain first. */
int mesh_service_control_request_cancel_v1(mesh_service_control_request_v1_t *request);

typedef enum {
  MESH_SERVICE_REPLY_EMPTY=0,
  MESH_SERVICE_REPLY_QUEUED=1,
  MESH_SERVICE_REPLY_SENDING=2,
  MESH_SERVICE_REPLY_SETTLED=3
} mesh_service_reply_state_t;

/* One bounded reply on the same owner; receives verified request during
 * callback, sends outside it, on the exact original Router connection.
 * The ticket remains owned by the store, including after successful send.
 * A failed admission or native terminal revokes it. No retries.
 */
typedef struct {
  mesh_service_control_link_v1_t link;
  mesh_stream_bind_store_v1_t *store;
  mesh_stream_bind_ticket_v1_t ticket;
  uint8_t target[32],connection_id[16];
  uint8_t payload[MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE];
  size_t payload_len;
  uint64_t native_ticket;
  uint64_t monotonic_ms;
  int native_status;
  mesh_service_reply_state_t state;
} mesh_service_control_reply_v1_t;

mesh_stream_mgmt_ticket_result_t mesh_service_control_reply_prepare_v1(
    mesh_service_control_reply_v1_t *reply,const mesh_service_control_link_v1_t *link,
    mesh_stream_bind_store_v1_t *store,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,uint64_t now_realtime_ms,uint64_t now_monotonic_ms);
mesh_mgmt_agent_runtime_result_t mesh_service_control_reply_send_v1(
    mesh_service_control_reply_v1_t *reply,uint64_t now_monotonic_ms);
/* Clear only a settled or queued reply. Queued cancellation invalidates its
 * ticket; successful settled reply leaves the ticket in the responder store. */
int mesh_service_control_reply_reset_v1(mesh_service_control_reply_v1_t *reply,uint64_t now_monotonic_ms);

#ifdef __cplusplus
}
#endif
#endif
