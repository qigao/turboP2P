#ifndef TURBO_P2P_MESH_SERVICE_AUTHORITY_H
#define TURBO_P2P_MESH_SERVICE_AUTHORITY_H

#include "mesh_service_scope.h"
#include "turbo_mesh_multi_network.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Exact ordered endpoint principals, independent of transport feature bits. */
typedef struct {
    uint8_t mesh_id_hash[32];
    uint8_t initiator_node_id[32];
    uint8_t initiator_principal_key[32];
    uint8_t responder_node_id[32];
    uint8_t responder_principal_key[32];
    mesh_service_scope_v1_t service;
} mesh_service_claim_v1_t;

/* Zero denies; a nonzero generation identifies one continuous authorization.
 * Never reuse a generation after revocation, replacement or owner restart
 * while any borrower survives. Owner-local only: never serialize this value.
 * Serialized owner calls; callback must not reenter or retain borrowed claims. */
typedef uint64_t (*mesh_service_authorize_fn)(void *context,
                                             const mesh_service_claim_v1_t *claim);
typedef struct {
    mesh_service_authorize_fn authorize;
    void *context;
} mesh_service_authorizer_v1_t;

#define MESH_SERVICE_AUTHORITY_MAX_GRANTS 4096u
typedef struct mesh_service_grant_entry_s mesh_service_grant_entry_t;
typedef struct {
    mesh_fabric_t *fabric;
    mesh_service_grant_entry_t *entries;
    size_t capacity;
    uint64_t next_generation;
} mesh_service_authority_v1_t;

/* Explicit, trusted local identity projection. Node IDs in the service claim
 * may belong to a management namespace; these are actual Fabric member IDs.
 * A verified certificate/enrollment policy must establish this mapping and
 * validity before calling grant. Never derive it from an untrusted request.
 * No identity equality assumption or fallback. */
typedef struct {
    uint8_t initiator_member_id[32],responder_member_id[32];
    uint64_t expires_at_unix_s; /* exclusive; conservative bound of both identity proofs */
} mesh_service_member_binding_v1_t;

/* The trusted local application/control owner installs exact grants. The
 * Fabric is borrowed and must outlive all authority/stream callers. No wire
 * request may register its own grant; issuer policy must authenticate both
 * principals and their member binding before grant. A Network membership is
 * necessary, not sufficient. The copied binding is scoped to this grant,
 * not a global alias registry. Explicit revoke before changing policy/identity.
 * Stop all callers before destroy. */
int mesh_service_authority_init_v1(mesh_service_authority_v1_t *authority,
                                   mesh_fabric_t *fabric,size_t capacity);
void mesh_service_authority_destroy_v1(mesh_service_authority_v1_t *authority);
int mesh_service_authority_grant_v1(mesh_service_authority_v1_t *authority,
                                    const mesh_service_claim_v1_t *claim,
                                    const mesh_service_member_binding_v1_t *binding,
                                    uint64_t *out_generation);
int mesh_service_authority_revoke_v1(mesh_service_authority_v1_t *authority,
                                     uint64_t generation);
/* Live check of exact scope and both identities against current membership.
 * Detached Networks, old policy epochs and replaced physical member
 * lifetimes invalidate the original grant even after the peer reconnects. */
uint64_t mesh_service_authority_authorize_v1(void *context,
                                            const mesh_service_claim_v1_t *claim);

#ifdef __cplusplus
}
#endif
#endif
