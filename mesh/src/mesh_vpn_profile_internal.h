#ifndef MESH_VPN_PROFILE_INTERNAL_H
#define MESH_VPN_PROFILE_INTERNAL_H
#include "turbo_mesh_vpn.h"
#include "turbo_mesh_delivery.h"

/* Enrollment terminal records outlive a retired VPN profile, when needed.
 * Both profile entry and native send own one reference. */
typedef struct mesh_vpn_enroll_terminal_s mesh_vpn_enroll_terminal_t;
typedef struct {
    uint8_t member_id[32];
    uint64_t link_generation;
    mesh_vpn_membership_v1_t credential;
    mesh_vpn_enroll_terminal_t *pending;
    int verified;
    int requested,replied,reply_due,local_sent,failed;
} mesh_vpn_peer_state_t;

typedef struct {
    mesh_vpn_membership_v1_t membership;
    uint8_t local_node_id[32];
    uint8_t mesh_id[32];
    mesh_network_uid_t network_uid;
    uint16_t frame_mtu;
    uint8_t local_wire[MESH_VPN_MEMBERSHIP_WIRE_SIZE];
    mesh_vpn_peer_state_t *peers; /* bounded to authorized Fabric member limit */
    size_t peer_capacity;
    uint64_t route_epoch;
    mesh_vpn_route_v1_t *routes;
    size_t route_count;
    mesh_vpn_packet_authorizer_fn authorize_packet;
    mesh_vpn_packet_received_fn on_packet_received;
    void *user_data;
    uint64_t routed_packets_tx,routed_packets_rx,route_misses;
} mesh_vpn_profile_state_t;

#endif
