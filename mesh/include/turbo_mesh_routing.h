#ifndef TURBO_MESH_ROUTING_H
#define TURBO_MESH_ROUTING_H
#include "turbo_mesh_multi_network.h"

#if defined(_WIN32)
# if defined(MESH_ROUTING_BUILDING_LIBRARY)
#  define MESH_ROUTING_API __declspec(dllexport)
# else
#  define MESH_ROUTING_API __declspec(dllimport)
# endif
#else
# define MESH_ROUTING_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_ROUTING_MEMBER_LIMIT 64u
#define MESH_ROUTING_EDGE_LIMIT 256u
#define MESH_ROUTING_TOPOLOGY_MAX_LIFETIME_S 3600u
#define MESH_ROUTING_TOPOLOGY_MAX_WIRE (128u + 97u*MESH_ROUTING_MEMBER_LIMIT + 8u*MESH_ROUTING_EDGE_LIMIT + 64u)

typedef struct mesh_routing_s mesh_routing_t;
typedef struct {
    uint8_t member_id[32];
    uint8_t membership_id[16];
    uint64_t membership_generation,node_key_epoch;
    uint8_t transit; /* 0 or 1: explicit authority grant, never a feature advertisement */
    uint8_t signing_public_key[32]; /* separate RFC 8032 key, authority-bound to this member */
} mesh_routing_member_v1_t;

typedef struct {
    uint16_t from,to; /* indices into the canonically sorted member array */
    uint32_t metric;  /* positive, directed edge cost */
} mesh_routing_edge_v1_t;

/* Complete authority-issued MRP1 topology. Member IDs strictly increasing
 * by unsigned byte order; edges strictly increasing by (from,to).
 * The issuer independently authorizes each transit flag. Empty edge set
 * withdraws every route. The topology is not a claim of live remote links. */
typedef struct {
    uint8_t mesh_id[32];
    mesh_network_uid_t network_uid;
    uint64_t network_generation,policy_epoch;
    uint8_t issuer_key_id[32];
    uint64_t sequence,not_before_unix_s,not_after_unix_s;
    size_t member_count,edge_count;
    mesh_routing_member_v1_t members[MESH_ROUTING_MEMBER_LIMIT];
    mesh_routing_edge_v1_t edges[MESH_ROUTING_EDGE_LIMIT];
} mesh_routing_topology_v1_t;

/* Canonical big-endian signed control record, never a native struct dump.
 * Issuer seed belongs to the controller, not a transit member. */
MESH_ROUTING_API int mesh_routing_topology_sign_v1(
    const mesh_routing_topology_v1_t *topology,const uint8_t issuer_seed[32],
    uint8_t *wire,size_t capacity,size_t *length);

/* Serialized on the Fabric owner; router borrows the Network until destroy.
 * Destroy before detach/destroy. A Network snapshot replacement retires the
 * router; create another for the new Network generation. No protocol
 * registration, sockets, transport retries or management runtime. */
MESH_ROUTING_API int mesh_routing_create_v1(mesh_network_t *network,mesh_routing_t **out);
MESH_ROUTING_API void mesh_routing_destroy_v1(mesh_routing_t *router);

/* Verify exact local issuer/scope, signature, canonical form, time window
 * and strictly increasing sequence. Failed replacement preserves old state.
 * Sequence high-water remains even after expiry, for this router lifetime. */
MESH_ROUTING_API int mesh_routing_apply_topology_v1(
    mesh_routing_t *router,const uint8_t *wire,size_t length);

typedef struct {
    uint64_t topology_sequence,total_metric,not_after_unix_s;
    uint8_t topology_digest[32];
    mesh_fabric_member_link_v1_t first_hop;
    size_t member_count; /* source followed by each selected member, destination last */
    uint8_t members[MESH_ROUTING_MEMBER_LIMIT][32];
} mesh_routing_route_v1_t;

/* Local-source deterministic shortest authorized path. Requires a live
 * first-hop Fabric link and exact membership identity from the signed roster.
 * Intermediate members must have transit permission. Lower metric, then
 * fewer edges, then lexical first-hop and predecessor IDs win. This is a
 * copied route candidate, not a send admission or delivery backend. */
MESH_ROUTING_API int mesh_routing_lookup_v1(
    mesh_routing_t *router,const uint8_t destination[32],mesh_routing_route_v1_t *out);

/* Exact current topology grant query, NOT forwarding packet admission. */
MESH_ROUTING_API int mesh_routing_check_transit_v1(
    mesh_routing_t *router,uint64_t sequence,const uint8_t member[32]);

/* Immutable signed DATA record. The exact topology digest plus ordered
 * member indices binds Fabric, Network, epoch, roster, source, destination,
 * path and forwarding grants. No mutable cursor or caller-supplied hop count.
 * Each path is simple, at most 63 edges. The source key is NOT the Noise key.
 * The caller owns wire bytes; encode does not send or admit a native write.
 * Sequence is reserved on successful encode, never reused in this lifetime. */
#define MESH_ROUTING_DATA_HEADER_SIZE 60u
#define MESH_ROUTING_DATA_MAX_WIRE MESH_NETWORK_FRAME_MAX
MESH_ROUTING_API int mesh_routing_encode_data_v1(mesh_routing_t *router,
    const mesh_routing_route_v1_t *route,uint32_t protocol_id,uint16_t major,uint16_t minor,
    const uint8_t *payload,size_t payload_length,const uint8_t signing_seed[32],
    uint8_t *wire,size_t capacity,size_t *wire_length);

typedef struct {
    uint8_t source[32],destination[32];
    uint64_t topology_sequence,packet_sequence;
    uint32_t protocol_id;
    uint16_t major,minor;
    size_t hops_remaining; /* 0 at the destination; derived from signed path */
    mesh_fabric_member_link_v1_t ingress,next_hop;
    const uint8_t *payload; /* borrows the caller's wire */
    size_t payload_length;
} mesh_routing_data_view_v1_t;

/* Authenticate and consume one packet from an actual current adjacent
 * predecessor. Validate the entire signed path and, at a transit member,
 * current authorized next hop. Successful admission consumes the per-source
 * 64-sequence replay window even if later forwarding fails. No retries.
 * Not a protocol registration or delivery/forwarding API. Serialized owner.
 * For network activation, replay high-water must survive recreation OR the
 * authority must advance the topology epoch before any restarted member
 * sends/receives. This slice does not yet provide that production fence. */
MESH_ROUTING_API int mesh_routing_admit_data_v1(mesh_routing_t *router,
    const uint8_t incoming_member[32],const uint8_t *wire,size_t wire_length,
    mesh_routing_data_view_v1_t *out);

#ifdef __cplusplus
}
#endif
#endif
