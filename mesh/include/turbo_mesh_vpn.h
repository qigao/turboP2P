#ifndef TURBO_MESH_VPN_H
#define TURBO_MESH_VPN_H
#include "turbo_mesh_multi_network.h"

#if defined(_WIN32)
# if defined(MESH_VPN_BUILDING_LIBRARY)
#  define MESH_VPN_API __declspec(dllexport)
# else
#  define MESH_VPN_API __declspec(dllimport)
# endif
#else
# define MESH_VPN_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_VPN_MEMBERSHIP_WIRE_SIZE 84u
#define MESH_VPN_ROUTE_HARD_LIMIT 256u
#define MESH_VPN_PROTOCOL_ID 1u
#define MESH_VPN_PROTOCOL_MAJOR 2u
#define MESH_VPN_KIND_ENROLL_REQUEST 1u
#define MESH_VPN_KIND_ENROLL_RESPONSE 2u
#define MESH_VPN_KIND_IPV4 3u
#define MESH_VPN_MTU_MIN 576u
#define MESH_VPN_MTU_MAX 9000u

/** VPN permissions, not generic Fabric membership roles. */
typedef enum {
    MESH_VPN_ROLE_ACCESS = 1u << 0,
    MESH_VPN_ROLE_SUBNET_ROUTER = 1u << 1,
    MESH_VPN_ROLE_EXIT = 1u << 2,
    MESH_VPN_ROLE_NETWORK_GATEWAY = 1u << 3,
    MESH_VPN_ROLE_KNOWN_MASK =
        MESH_VPN_ROLE_ACCESS | MESH_VPN_ROLE_SUBNET_ROUTER |
        MESH_VPN_ROLE_EXIT | MESH_VPN_ROLE_NETWORK_GATEWAY,
} mesh_vpn_role_v1_t;

typedef enum {
    /** A non-default external prefix terminated by a member router. */
    MESH_VPN_ROUTE_SUBNET = 1,
    /** The 0.0.0.0/0 route terminated by a member exit. */
    MESH_VPN_ROUTE_EXIT = 2,
} mesh_vpn_route_kind_v1_t;

/**
 * One controller-compiled route. next_hop_node_id identifies the terminal
 * gateway member, not an unauthenticated virtual IP. destination_network is
 * a canonical masked IPv4 value in the same numeric representation used by
 * membership tickets. Lower metric wins after longest-prefix selection.
 */
typedef struct {
    uint32_t destination_network;
    uint8_t prefix_length;
    uint8_t kind; /* mesh_vpn_route_kind_v1_t */
    uint16_t metric;
    uint8_t next_hop_node_id[MESH_NETWORK_IDENTITY_SIZE];
} mesh_vpn_route_v1_t;


/* Optional VPN credential, separately signed with the exact base membership
 * signature. Zero initialization means no VPN permission. */
typedef struct {
    uint32_t ipv4_address;
    uint8_t ipv4_prefix;
    uint32_t roles;
    uint8_t signature[MESH_NETWORK_SIGNATURE_SIZE];
} mesh_vpn_membership_v1_t;

typedef int (*mesh_vpn_packet_authorizer_fn)(
    mesh_network_t *network,
    mesh_network_packet_direction_v2_t direction,
    const uint8_t remote_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const uint8_t *packet,
    size_t packet_len,
    void *user_data);

typedef void (*mesh_vpn_packet_received_fn)(
    mesh_network_t *network,
    const uint8_t remote_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const uint8_t *packet,
    size_t packet_len,
    void *user_data);


typedef struct mesh_vpn_profile_spec_v1_s {
    mesh_vpn_membership_v1_t membership;
    uint64_t route_epoch;
    const mesh_vpn_route_v1_t *routes;
    size_t route_count;
    mesh_vpn_packet_authorizer_fn authorize_packet;
    mesh_vpn_packet_received_fn on_packet_received;
    void *user_data;
} mesh_vpn_profile_spec_v1_t;

typedef struct {
    uint32_t ipv4_address;
    uint8_t ipv4_prefix;
    uint64_t route_epoch;
    size_t route_count;
    size_t ready_members;
    uint64_t routed_packets_tx,routed_packets_rx,route_misses;
} mesh_vpn_status_v1_t;

/* Factory configuration is borrowed until attach/apply returns; the profile
 * owns its copied credential, route table and peer state. Omit this factory
 * to run the logical Network without VPN. */
MESH_VPN_API mesh_fabric_protocol_factory_v1_t mesh_vpn_profile_factory_v1(
    const mesh_vpn_profile_spec_v1_t *spec);

/* Verify the base member with the trusted issuer before its VPN credential. */
MESH_VPN_API int mesh_vpn_membership_encode_v1(const mesh_vpn_membership_v1_t *profile,
    uint8_t *out,size_t capacity,size_t *out_len);
MESH_VPN_API int mesh_vpn_membership_decode_v1(const uint8_t *in,size_t length,
    mesh_vpn_membership_v1_t *profile);
MESH_VPN_API int mesh_vpn_membership_sign_v1(mesh_vpn_membership_v1_t *profile,
    const mesh_network_membership_ticket_v1_t *member,const uint8_t private_key[32]);
MESH_VPN_API int mesh_vpn_membership_verify_v1(const mesh_vpn_membership_v1_t *profile,
    const mesh_network_membership_ticket_v1_t *member,const mesh_network_issuer_v1_t *issuer);


/* Resolve a VPN IPv4 destination to a current adjacent member or configured
 * gateway only after independent VPN enrollment on the current READY link.
 * Protocol 1/2.0 prefixes each payload with an explicit kind byte, so the
 * maximum IPv4 packet length is the Network frame payload limit minus one.
 * MESH_OK is local admission, not remote receipt. The native terminal reports
 * the complete VPN wire payload (including kind byte). */
MESH_VPN_API int mesh_vpn_send_packet_v1(mesh_network_t *network,const uint8_t *packet,
    size_t length,mesh_fabric_send_terminal_fn complete,void *context);
MESH_VPN_API int mesh_vpn_get_status_v1(mesh_network_t *network,mesh_vpn_status_v1_t *out);
/** Return one canonical route snapshot entry by stable sorted index. */
MESH_VPN_API int mesh_vpn_get_route_v1(
    mesh_network_t *network, size_t index, mesh_vpn_route_v1_t *out_route);
/** Resolve the deterministic configured route without requiring a live peer. */
MESH_VPN_API int mesh_vpn_lookup_route_v1(
    mesh_network_t *network, uint32_t destination_ipv4,
    mesh_vpn_route_v1_t *out_route);


#ifdef __cplusplus
}
#endif
#endif
