#ifndef MESH_VPN_PROFILE_INTERNAL_H
#define MESH_VPN_PROFILE_INTERNAL_H
#include "turbo_mesh_vpn.h"

typedef struct {
    uint32_t ipv4_address;
    uint8_t ipv4_prefix;
    uint32_t roles;
} mesh_vpn_peer_state_t;

typedef struct {
    mesh_vpn_membership_v1_t membership;
    uint64_t route_epoch;
    mesh_vpn_route_v1_t *routes;
    size_t route_count;
    mesh_vpn_packet_authorizer_fn authorize_packet;
    mesh_vpn_packet_received_fn on_packet_received;
    void *user_data;
    uint64_t routed_packets_tx,routed_packets_rx,route_misses;
} mesh_vpn_profile_state_t;

struct mesh_network_state_v2_s;
struct mesh_network_binding_v2_s;

/* Prepare a fully validated owned snapshot before committing Fabric changes. */
int mesh_vpn_profile_prepare(const mesh_fabric_t *fabric,const mesh_network_spec_v2_t *spec,
                             mesh_vpn_profile_state_t *out);
void mesh_vpn_profile_destroy(mesh_vpn_profile_state_t *profile);
void mesh_vpn_profile_replace(mesh_vpn_profile_state_t *profile,mesh_vpn_profile_state_t *prepared);
int mesh_vpn_profile_present(const mesh_vpn_profile_state_t *profile);
int mesh_vpn_profile_encode(const mesh_vpn_profile_state_t *profile,uint8_t *out,size_t capacity,size_t *length);
/* Optional OPEN extension; called after verifying generic membership. */
int mesh_vpn_peer_verify(const struct mesh_network_state_v2_s *network,
    const uint8_t remote[32],const mesh_network_membership_ticket_v1_t *member,
    const mesh_network_issuer_v1_t *issuer,const uint8_t *extension,size_t length,
    mesh_vpn_peer_state_t *out);
int mesh_vpn_peer_equal(const mesh_vpn_peer_state_t *a,const mesh_vpn_peer_state_t *b);
mesh_fabric_protocol_v1_t mesh_vpn_profile_protocol(struct mesh_network_state_v2_s *network);
#endif
