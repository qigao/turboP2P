#ifndef TURBO_MESH_TRANSPORT_ENDPOINT_REGISTRY_H
#define TURBO_MESH_TRANSPORT_ENDPOINT_REGISTRY_H
#include "mesh_transport_secure.h"
#include "mesh_stream_registry.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mesh_transport_endpoint_registry_s mesh_transport_endpoint_registry_t;
typedef struct {
    const mesh_transport_endpoint_registry_t *registry;
    uint64_t owner_generation,generation;
    size_t slot;
} mesh_transport_endpoint_handle_v1_t;

typedef struct {
    mesh_transport_secure_state_t secure_state;
    int result,pending,initiator,activated;
    mesh_stream_session_state_t sender_state;
    uint64_t sent_offset,send_limit,next_send_sequence;
    size_t plain_limit;
    mesh_stream_registry_channel_info_v1_t receiver;
} mesh_transport_endpoint_info_v1_t;

/* One registry owns the exact MTS1 protocol registration on one Network.
 * Explicit Direct or Routed. Fabric progress drives handshakes, native completions
 * and Stream callbacks outside receive. All operations are on that owner,
 * never reentrant. Authority/store/Network outlive the open endpoints.
 * Explicit provision; never allocate a session from an unsolicited packet.
 * The registry config bounds endpoints and receiver Stream Registry slots.
 * Each endpoint owns four bounded reassembly slots, one TX record and scratch.
 */
int mesh_transport_endpoint_registry_create_v1(mesh_network_t *network,
    const mesh_stream_registry_config_v1_t *config,mesh_transport_endpoint_registry_t **out);
/* Unregister/close first; BUSY retains the owner through original terminals.
 * Retry destroy after Fabric progress. Retire from detach also seals the owner. */
int mesh_transport_endpoint_registry_destroy_v1(mesh_transport_endpoint_registry_t *registry);

/* Provision a held endpoint: bounded early ingress may queue, but no Noise
 * flight or Stream state advances until explicit activation. Copy ticket/config;
 * derive channel admission from the authenticated ticket,
 * never from a caller-provided Stream admission. The responder consumes events;
 * the initiator sends frames and observes peer credit through query. One
 * unidirectional stream per ticket. max_frame_size must fit one Noise record;
 * MTS1 fragments that record to the copied Fabric limit and retries the
 * same body on receipt timeout. No alternate transport. */
int mesh_transport_endpoint_provision_v1(mesh_transport_endpoint_registry_t *registry,
    const mesh_transport_secure_config_v1_t *secure,const uint8_t member_key[32],
    const uint8_t principal_key[32],const mesh_stream_transport_config_v1_t *stream,
    mesh_stream_transport_event_fn on_event,void *context,mesh_transport_endpoint_handle_v1_t *out);
/* Use as the exact MTS1 MeshRouting endpoint callback, context = Network.
 * Resolve the live MTS1 registration, not a borrowed registry pointer.
 * Only the verified final-destination MRP callback supplies this view. */
struct mesh_routing_data_view_v1_s;
void mesh_transport_endpoint_registry_routed_receive_v1(
    const struct mesh_routing_data_view_v1_s *view,void *network_context);
/* Enable original held endpoint after the control-plane delivery terminal.
 * Revalidate the exact grant/ticket/path. No activation after close or overflow. */
int mesh_transport_endpoint_activate_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle);
/* Application-facing operations on the activated initiator handle acquired
 * from Service Access (or explicitly provisioned with a ticket). Binding,
 * sequence, offset and canonical metadata belong to the existing Stream
 * session; callers never manufacture frames. MESH_OK is one record admission,
 * not completion. Query exposes committed offset/state and peer credit.
 * BUSY means a pending record/handshake; no internal retry or input queue.
 * Write admits exactly the supplied bytes or fails, including over-credit.
 * END_STREAM is the final DATA, then finish sends graceful CLOSE after its
 * terminal. Cancel sends the protocol CANCEL; close below is local abort. */
int mesh_transport_endpoint_open_stream_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,const mesh_stream_open_v1_t *open);
int mesh_transport_endpoint_write_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,const void *bytes,size_t length,uint8_t end_stream);
int mesh_transport_endpoint_finish_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,uint16_t reason);
int mesh_transport_endpoint_cancel_stream_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,uint16_t reason);
int mesh_transport_endpoint_query_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,mesh_transport_endpoint_info_v1_t *out);
int mesh_transport_endpoint_close_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle);
int mesh_transport_endpoint_release_v1(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle);

#ifdef __cplusplus
}
#endif
#endif
