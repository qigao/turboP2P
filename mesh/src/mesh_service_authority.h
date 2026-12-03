#ifndef TURBO_P2P_MESH_SERVICE_AUTHORITY_H
#define TURBO_P2P_MESH_SERVICE_AUTHORITY_H

#include "mesh_service_scope.h"
#include "mesh_mgmt_identity.h"
#include "turbo_mesh_delivery.h"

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

/* Exact canonical scope and ordered endpoint identities; never compare
 * native struct padding or treat reversed principals as equivalent. */
int mesh_service_claim_equal_v1(const mesh_service_claim_v1_t *a,const mesh_service_claim_v1_t *b);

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
#define MESH_SERVICE_AUTHORITY_MAX_IDENTITIES 4096u
typedef struct mesh_service_grant_entry_s mesh_service_grant_entry_t;
typedef struct mesh_service_identity_entry_s mesh_service_identity_entry_t;
typedef struct {
    mesh_fabric_t *fabric;
    mesh_service_grant_entry_t *entries;
    mesh_service_identity_entry_t *identities;
    size_t capacity,identity_capacity;
    uint64_t next_generation;
    uint8_t mesh_id_hash[32],trusted_issuer_key[32];
} mesh_service_authority_v1_t;

/* The trusted local policy owner configures this exact mesh and certificate
 * issuer independently of Fabric membership issuers. Fabric is borrowed.
 * All calls serialized on the original owner, no reentry. No wire request
 * can install a certificate or grant itself. Stop borrowers before destroy.
 * Certificate tombstones/epoch high-water are owner-lifetime state; the
 * trusted policy owner must restore its current enrollment/revocation
 * decisions before accepting service traffic after a process restart. */
int mesh_service_authority_init_v1(mesh_service_authority_v1_t *authority,
    mesh_fabric_t *fabric,const uint8_t mesh_id_hash[32],const uint8_t trusted_issuer_key[32],
    size_t capacity,size_t identity_capacity);
void mesh_service_authority_destroy_v1(mesh_service_authority_v1_t *authority);

/* Verify the existing canonical issuer-signed NODE certificate. The managed
 * node ID names one identity slot; the verified transport peer ID is the
 * Fabric member, never an inferred alias. Replacing or renewing a certificate
 * requires a strictly higher principal epoch and retires every old grant
 * involving that identity, even across Networks. Same epoch is never reused
 * for a different certificate. No implicit service authorization. */
int mesh_service_authority_enroll_v1(mesh_service_authority_v1_t *authority,
    const uint8_t *certificate,size_t certificate_len);
/* Trusted exact certificate revocation. Stale serial/epoch cannot revoke a
 * newer identity; the retired epoch remains a bounded tombstone. */
int mesh_service_authority_revoke_identity_v1(mesh_service_authority_v1_t *authority,
    const uint8_t managed_node_id[32],uint64_t principal_epoch,uint64_t serial);

/* Read the current enrolled identity for discovery, independent of grants.
 * Returns a copy, not a membership or service permission. */
int mesh_service_authority_get_identity_v1(mesh_service_authority_v1_t *authority,
    const uint8_t managed_node_id[32],mesh_mgmt_certificate_v1_t *out);

/* Enumerate stable enrollment slots, copying the original verified wire
 * certificate. Empty, revoked or expired slots return NOT_FOUND. This is
 * local trusted enrollment data, not a network membership or grant list. */
int mesh_service_authority_identity_at_v1(mesh_service_authority_v1_t *authority,
    size_t slot,mesh_mgmt_certificate_v1_t *out,uint8_t wire[MESH_MGMT_CERTIFICATE_V1_SIZE]);

/* One formal grant API. Match both enrolled principals and their verified
 * Fabric members, exact resource scope, current Network epochs and live
 * adjacent membership generation (Direct) or exact current signed topology,
 * route and live first hop (Routed). Explicit backend, no fallback.
 * Management roles are not capabilities. Backend outlives the grant. */
int mesh_service_authority_grant_v1(mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim,const mesh_delivery_backend_v1_t *delivery,
    uint64_t *out_generation);
int mesh_service_authority_revoke_v1(mesh_service_authority_v1_t *authority,uint64_t generation);
/* Live check of exact scope and both identities against current membership.
 * Detached Networks, old policy epochs and replaced physical member
 * lifetimes invalidate the original grant even after the peer reconnects.
 * Stream and Service Control check this callback's identity. Import its
 * canonical DLL address in consumers so those checks work across modules. */
MESH_API uint64_t mesh_service_authority_authorize_v1(void *context,
                                            const mesh_service_claim_v1_t *claim);

/* Copy the exact certified members of a currently authorized claim.
 * Owner-local grant generation is never serialized. Both certificate
 * epochs and serials are included in endpoint handshake scope. */
typedef struct {
    uint8_t initiator_member[32],responder_member[32];
    uint64_t initiator_epoch,initiator_serial,responder_epoch,responder_serial;
    uint64_t grant_generation;
    const mesh_delivery_backend_v1_t *delivery;
} mesh_service_endpoint_binding_v1_t;
int mesh_service_authority_get_binding_v1(mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim,mesh_service_endpoint_binding_v1_t *out);

#ifdef __cplusplus
}
#endif
#endif
