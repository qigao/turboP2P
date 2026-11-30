#ifndef TURBO_MESH_DELIVERY_H
#define TURBO_MESH_DELIVERY_H

#include "turbo_mesh_multi_network.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Member-addressed delivery is independent of application addresses, channel
 * IDs, service grants and P2P endpoints. Network identity is never inferred
 * from the destination member or the selected backend. */
typedef struct {
    uint8_t mesh_id[32];
    mesh_network_uid_t network_uid;
    uint8_t member_id[32];
    uint32_t protocol_id;
    uint16_t major,minor;
} mesh_delivery_target_v1_t;

typedef enum {
    MESH_DELIVERY_DIRECT=1,
    MESH_DELIVERY_ROUTED=2
} mesh_delivery_mode_v1_t;

/* Copied path selection, valid only within its original Network owner
 * lifetime. Does not retain peer or protocol pointers and is not a lease.
 * For direct delivery first_hop is the final member. A routing provider
 * must bind the final target and a nonzero route generation separately
 * from the first-hop link and egress protocol. Payload limit is the maximum
 * upper payload permitted by this backend (Direct: local frame bound;
 * Routed: signed path-wide frame bound minus routing overhead), NOT
 * available native or transport credit or a measured physical PMTU. */
typedef struct {
    mesh_delivery_target_v1_t target;
    uint8_t source_member_id[32];
    mesh_fabric_member_link_v1_t first_hop;
    uint32_t egress_protocol_id;
    uint16_t egress_major,egress_minor;
    uint64_t egress_registration_generation;
    uint64_t route_generation;
    uint8_t route_digest[32]; /* zero for direct, exact signed path identity for routed */
    size_t payload_limit;
    size_t native_overhead; /* first-hop payload bytes added by backend */
    mesh_delivery_mode_v1_t mode;
} mesh_delivery_path_v1_t;

/* Explicitly select one backend. resolve copies a current plan; send MUST
 * reject a retired plan, not re-resolve or silently switch delivery modes.
 * Both calls are serialized on the original Fabric owner. No callback on
 * failed admission; MESH_OK on send owns exactly one native terminal.
 * The terminal describes ONLY the first physical hop and its Fabric
 * registration/link lifetime, not a remote receipt or current full route.
 * Retain the original path in higher-layer operation state and check its
 * own route/session/grant lifetime before advancing that operation.
 * The optional MeshRouting module supplies a separate routed backend;
 * there is no implicit selection, default routed implementation or stub. */
typedef struct {
    mesh_delivery_mode_v1_t mode;
    int (*resolve)(mesh_network_t *network,const mesh_delivery_target_v1_t *target,
                   mesh_delivery_path_v1_t *out);
    int (*send)(mesh_network_t *network,const mesh_delivery_path_v1_t *path,
                const uint8_t *payload,size_t length,
                mesh_fabric_send_terminal_fn complete,void *context);
} mesh_delivery_backend_v1_t;

/* Direct backend: no routing module required; backed by the existing
 * native Fabric DATA admission and completion owner. */
MESH_API const mesh_delivery_backend_v1_t *mesh_delivery_direct_backend_v1(void);

#ifdef __cplusplus
}
#endif
#endif
