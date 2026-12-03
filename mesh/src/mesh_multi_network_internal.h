#ifndef TURBO_P2P_MESH_MULTI_NETWORK_INTERNAL_H
#define TURBO_P2P_MESH_MULTI_NETWORK_INTERNAL_H

#include "turbo_mesh_multi_network.h"

typedef int (*mesh_internal_peer_visit_v2_fn)(
    const uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE], void *user_data);

/* Create the existing physical owner in Fabric mode, without an implicit
 * default VPN or any virtual-IP HELLO. Fabric must outlive the owner. */
mesh_network_t *mesh_internal_create_fabric_underlay_v1(
    const mesh_fabric_underlay_config_v1_t *config,mesh_fabric_t *fabric);
mesh_network_t *mesh_internal_network_handle_create_v2(void *state);
void *mesh_internal_network_handle_state_v2(mesh_network_t *network);
void mesh_internal_network_handle_destroy_v2(mesh_network_t *network);
int mesh_internal_send_to_node_v2(
    mesh_network_t *underlay,
    const uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE],
    const uint8_t *frame,size_t frame_len,p2p_app_send_terminal_fn complete,void *context);
int mesh_internal_visit_v2_peers(
    mesh_network_t *underlay, mesh_internal_peer_visit_v2_fn visitor,
    void *user_data);

/** Borrowed physical owner for protocol attachments; expires with Fabric. */
CXX_C_API mesh_network_t *mesh_internal_fabric_underlay_v2(
    mesh_fabric_t *fabric);

/* Borrow the exact current Network for a trusted service scope.
 * Not a remote member assertion. Serialized Fabric owner. */
mesh_network_t *mesh_fabric_service_network_v1(mesh_fabric_t *fabric,
    const uint8_t mesh_id[32],const uint8_t network_uid[16],
    uint64_t network_generation,uint64_t policy_epoch);

/* Exact live, owner-local membership lifetime for an authorized service.
 * Returns zero on no current binding. Neither a feature bit nor a cached
 * member ID is sufficient. Both endpoint IDs are cryptographic node IDs. */
uint64_t mesh_fabric_service_member_generation_v1(
    mesh_fabric_t *fabric,const uint8_t mesh_id[32],const uint8_t network_uid[16],
    uint64_t network_generation,uint64_t policy_epoch,
    const uint8_t initiator_node_id[32],const uint8_t responder_node_id[32]);

/* Called by the authenticated P2P owner callback boundary. */
int mesh_multi_network_offer_message_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const uint8_t *frame, size_t frame_len);
void mesh_multi_network_peer_ready_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE]);
void mesh_multi_network_peer_closed_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE]);

#endif
