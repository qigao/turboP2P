#ifndef MESH_FABRIC_STATE_H
#define MESH_FABRIC_STATE_H
#include "mesh_multi_network_internal.h"
#include "mesh_vpn_profile_internal.h"

typedef enum {
    MESH_FABRIC_CREATED = 1,
    MESH_FABRIC_RUNNING = 2,
    MESH_FABRIC_DRAINING = 3,
    MESH_FABRIC_CLOSED = 4,
} mesh_fabric_lifecycle_v2_t;

typedef struct mesh_network_state_v2_s mesh_network_state_v2_t;

typedef struct mesh_network_binding_v2_s {
    mesh_network_state_v2_t *network;
    uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE];
    mesh_vpn_peer_state_t vpn;
    uint64_t membership_generation;
    uint64_t node_key_epoch;
    uint64_t not_before_unix_s;
    uint64_t not_after_unix_s;
    uint64_t service_member_generation;
    uint64_t last_rx_sequence;
    uint64_t next_tx_sequence;
    uint64_t local_link_id,remote_link_id;
    uint8_t remote_open_digest[32];
    int active;
    int open_sent,accept_sent,accept_received;
    struct mesh_network_binding_v2_s *next;
} mesh_network_binding_v2_t;

struct mesh_network_state_v2_s {
    mesh_fabric_t *fabric;
    mesh_network_t *handle;
    mesh_network_uid_t uid;
    char name[MESH_NETWORK_NAME_MAX + 1u];
    uint64_t generation;
    uint64_t policy_epoch;
    uint16_t mtu;
    mesh_network_lifecycle_v2_t lifecycle;
    mesh_network_attach_mode_v2_t attach_mode;
    mesh_network_membership_ticket_v1_t local_membership;
    mesh_vpn_profile_state_t vpn;
    uint8_t *authorized_peer_node_ids;
    size_t authorized_peer_count;
    mesh_fabric_protocol_v1_t protocols[MESH_FABRIC_PROTOCOL_LIMIT];
    uint64_t protocol_generations[MESH_FABRIC_PROTOCOL_LIMIT];
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t rejected_frames;
    uint64_t replay_drops;
    struct mesh_network_state_v2_s *next;
};

struct mesh_fabric_s {
    mesh_network_t *underlay;
    uint8_t mesh_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t local_node_id[MESH_NETWORK_IDENTITY_SIZE];
    mesh_network_issuer_v1_t *issuers;
    size_t issuer_count;
    mesh_network_state_v2_t *networks;
    mesh_network_binding_v2_t *bindings;
    size_t network_count;
    size_t binding_count;
    uint64_t next_service_member_generation;
    uint64_t next_link_id;
    uint64_t next_protocol_generation;
    size_t pending_sends,max_pending_sends;
    size_t max_networks;
    size_t max_bindings;
    size_t max_packet_size;
    mesh_fabric_lifecycle_v2_t lifecycle;
    unsigned int dispatch_depth;
    uint64_t rejected_frames;
    uint64_t unauthorized_opens;
    uint64_t capacity_rejections;
};


/* Private owner accessors used by the composed VPN module; they borrow
 * objects only for one serialized owner operation. */
mesh_network_binding_v2_t *mesh_fabric_find_binding(mesh_fabric_t *,mesh_network_state_v2_t *,const uint8_t node_id[32]);
int mesh_fabric_binding_current(const mesh_network_binding_v2_t *,uint64_t now);
uint64_t mesh_fabric_now_unix_s(void);
const mesh_network_issuer_v1_t *mesh_fabric_find_issuer(const mesh_fabric_t *,const uint8_t key_id[32]);
#endif
