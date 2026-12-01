#ifndef TURBO_MESH_SERVICE_STREAM_CONTROL_H
#define TURBO_MESH_SERVICE_STREAM_CONTROL_H
#include "mesh_service_control_runtime.h"
#include "mesh_transport_endpoint_registry.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Trusted local service policy resolves the exact already-authorized ticket
 * claims to one application receiver/config. No wire-supplied callback or
 * implicit default. Called outside MMP dispatch on the serialized owner. */
typedef int (*mesh_service_stream_receiver_fn)(void *context,
    const mesh_stream_bind_claims_v1_t *claims,mesh_stream_transport_config_v1_t *config,
    mesh_stream_transport_event_fn *on_event,void **event_context);

typedef enum {
    MESH_SERVICE_STREAM_EMPTY=0,
    MESH_SERVICE_STREAM_WAITING,
    MESH_SERVICE_STREAM_AVAILABLE,
    MESH_SERVICE_STREAM_FAILED
} mesh_service_stream_state_t;

typedef struct {
    mesh_service_control_link_v1_t link;
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery; /* explicit data-plane backend */
    mesh_transport_endpoint_registry_t *endpoints;
    mesh_service_authority_v1_t *authority;
    mesh_stream_bind_store_v1_t *store;
    const uint8_t *member_private_key; /* borrowed immutable 32 bytes */
    const uint8_t *principal_private_key; /* borrowed immutable 32 bytes */
    mesh_service_stream_receiver_fn receiver;
    void *receiver_context;
} mesh_service_stream_config_v1_t;

#define MESH_SERVICE_STREAM_CONTROL_LIMIT 64u
#define MESH_SERVICE_STREAM_TERMINAL_TIMEOUT_MS 5000u
typedef struct {
    uint8_t stream_id[MESH_STREAM_ID_SIZE];
    uint64_t stream_epoch,admission_generation;
} mesh_service_stream_key_v1_t;
typedef struct {
    mesh_service_stream_state_t state;
    int result,native_pending,native_status;
    int terminal_pending,terminal_error; /* separate lifecycle exchange */
    mesh_stream_ticket_terminal_code_t remote_result; /* received signed result only */
    uint8_t ticket_id[MESH_STREAM_BIND_ID_SIZE]; /* responder ticket, if issued */
} mesh_service_stream_info_v1_t;

typedef struct mesh_service_stream_transaction_s mesh_service_stream_transaction_t;
/* One bounded transaction registry per explicitly selected control link.
 * Shared Endpoint Registry owns activated endpoints. Stable slots retain
 * request/reply native callback contexts until take or checked stop.
 * Caller zero-initializes and retains all borrowed owners. Association links
 * acquire an exclusive checked control borrow through successful stop.
 * No additional
 * network poll, callback reentry or retransmission of signed requests.
 * Requests are keyed by direction, Stream ID, epoch, admission generation.
 * A queued request retains original connection and grant generation and
 * absolute deadline, even before its actual signed request is admitted. */
typedef struct {
    mesh_service_stream_config_v1_t config;
    mesh_service_stream_transaction_t *slots;
    size_t capacity,cursor;
    int initialized,stopping,processing;
} mesh_service_stream_control_v1_t;

int mesh_service_stream_control_init_v1(mesh_service_stream_control_v1_t *control,
    const mesh_service_stream_config_v1_t *config,size_t capacity);
/* The caller supplies its original absolute monotonic deadline; it may
 * be shorter than the wire request's TTL cap, never longer. Discovery,
 * queueing and handshakes cannot silently refresh this deadline. */
int mesh_service_stream_control_start_v1(mesh_service_stream_control_v1_t *control,
    const uint8_t target[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *sender_config,uint64_t deadline_ms);
/* Only the original verified callback, no send or receiver policy here.
 * Match ISSUED by signed request correlation and original connection. */
mesh_stream_mgmt_ticket_result_t mesh_service_stream_control_receive_v1(
    mesh_service_stream_control_v1_t *control,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event);
/* Progress all admitted slots, at most one new management write per turn.
 * BUSY on the original link is local scheduling, not retrying a send. */
int mesh_service_stream_control_progress_v1(mesh_service_stream_control_v1_t *control);
int mesh_service_stream_control_query_v1(const mesh_service_stream_control_v1_t *control,
    int initiator,const mesh_service_stream_key_v1_t *key,mesh_service_stream_info_v1_t *out);
/* Take the exact activated endpoint (not a READY assertion). BUSY retains
 * its slot; failed terminal consumes only that slot after native drain. */
int mesh_service_stream_control_take_v1(mesh_service_stream_control_v1_t *control,
    int initiator,const mesh_service_stream_key_v1_t *key,mesh_transport_endpoint_handle_v1_t *out);
/* Cancel only an exact unclaimed operation. Unsent work is local-only.
 * An admitted outgoing request sends CANCEL on its original connection and
 * waits for signed TERMINAL (bounded independently of the service deadline).
 * A responder sends TERMINAL after actual local cleanup. Take returns BUSY
 * while the original write or lifecycle exchange is retained. NOT_OWNED
 * explicitly means the remote controller no longer owns that request.
 * Query exposes a received signed result separately from send/timeout error.
 * Never cancel a handed-off endpoint through this controller. */
int mesh_service_stream_control_cancel_v1(mesh_service_stream_control_v1_t *control,
    int initiator,const mesh_service_stream_key_v1_t *key);
/* True only when every admitted outgoing/incoming transaction, including
 * notice-only native continuations, has been consumed or settled.
 * Serialized owner, initialized controller; no endpoint ownership implied. */
int mesh_service_stream_control_idle_v1(const mesh_service_stream_control_v1_t *control);
/* Seal all unclaimed operations; BUSY retains native callback storage.
 * Handed-off endpoints are independently application-owned. */
int mesh_service_stream_control_stop_v1(mesh_service_stream_control_v1_t *control);

#ifdef __cplusplus
}
#endif
#endif
