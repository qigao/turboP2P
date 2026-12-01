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

typedef struct {
    mesh_service_stream_state_t state;
    int result;
    mesh_transport_endpoint_handle_v1_t endpoint;
} mesh_service_stream_slot_v1_t;

/* One requester and one responder transaction per controller; registry owns
 * all activated endpoints. Use the existing MMP event callback and owner
 * progress, not a new listener, thread, poll or retry loop. Zero initialize.
 * Original control link, authority, store, endpoint registry, keys and callback contexts
 * outlive the controller and any handed-off endpoints that borrow them. */
typedef struct {
    mesh_service_stream_config_v1_t config;
    mesh_service_control_request_v1_t request;
    mesh_service_control_reply_v1_t reply;
    mesh_service_stream_slot_v1_t outgoing,incoming;
    mesh_stream_transport_config_v1_t sender_config;
    uint64_t request_deadline;
    int initialized,stopping;
} mesh_service_stream_control_v1_t;

int mesh_service_stream_control_init_v1(mesh_service_stream_control_v1_t *control,
    const mesh_service_stream_config_v1_t *config);
int mesh_service_stream_control_start_v1(mesh_service_stream_control_v1_t *control,
    const uint8_t target[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *sender_config);
/* Call only from the original link's verified event callback (peer is NULL
 * for an association). Does not register,
 * send, activate, or execute application receiver policy in the callback. */
mesh_stream_mgmt_ticket_result_t mesh_service_stream_control_receive_v1(
    mesh_service_stream_control_v1_t *control,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event);
/* Outside callbacks after the existing owners' progress. Drives both
 * transactions, records explicit failures in their respective slots. */
int mesh_service_stream_control_progress_v1(mesh_service_stream_control_v1_t *control);
/* Take an activated handle (not a READY or remote delivery assertion).
 * initiator=1 selects outgoing, 0 selects incoming. BUSY retains transaction;
 * terminal error consumes the failed slot after pending IO is drained. */
int mesh_service_stream_control_take_v1(mesh_service_stream_control_v1_t *control,
    int initiator,mesh_transport_endpoint_handle_v1_t *out);
/* Seal immediately and cancel unclaimed endpoints/tickets; BUSY retains
 * native callback storage until terminals settle. Transferred handles are
 * application-owned and must be closed separately before destroying registry. */
int mesh_service_stream_control_stop_v1(mesh_service_stream_control_v1_t *control);

#ifdef __cplusplus
}
#endif
#endif
