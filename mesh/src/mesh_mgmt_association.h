#ifndef TURBO_MESH_MGMT_ASSOCIATION_H
#define TURBO_MESH_MGMT_ASSOCIATION_H
#include "mesh_service_authority.h"
#include "mesh_mgmt_peer_signer.h"

#ifdef __cplusplus
extern "C" {
#endif
#define MESH_MGMT_ASSOCIATION_MAJOR 1u
#define MESH_MGMT_ASSOCIATION_MINOR 1u

typedef struct mesh_mgmt_association_s mesh_mgmt_association_t;
typedef struct mesh_mgmt_association_registry_s mesh_mgmt_association_registry_t;
#define MESH_MGMT_ASSOCIATION_REGISTRY_LIMIT 64u
typedef enum {
    MESH_MGMT_ASSOCIATION_IDLE=1,
    MESH_MGMT_ASSOCIATION_NOISE,
    MESH_MGMT_ASSOCIATION_NEGOTIATING,
    MESH_MGMT_ASSOCIATION_ESTABLISHED,
    MESH_MGMT_ASSOCIATION_CLOSED
} mesh_mgmt_association_state_t;

/* Management admission uses a trusted reusable exact-pair policy for this
 * canonical Network / policy / feature scope. Each explicit association
 * lifetime obtains a new owner-local grant from the original Authority.
 * Closing the association revokes only that grant. No Stream authorization.
 * The live association ID is independently generated at open, then bound
 * into the real Noise transcript. No common session ID is provisioned. */
int mesh_mgmt_association_scope_v1(const uint8_t network_uid[16],
    uint64_t network_generation,uint64_t policy_epoch,uint64_t features,
    mesh_service_scope_v1_t *out);

typedef struct {
    uint64_t policy_generation; /* owner-local, never serialized */
    uint64_t deadline_ms; /* absolute monotonic deadline, bounded by policy */
    mesh_mgmt_peer_signer_config_v1_t signer;
    mesh_mgmt_dispatch_config_v1_t dispatch;
    mesh_mgmt_connection_event_fn on_event;
    void *event_context;
} mesh_mgmt_association_config_v1_t;

typedef struct {
    mesh_mgmt_association_state_t state;
    int result,pending;
    mesh_mgmt_dispatch_result_t last_dispatch;
    uint64_t completed_writes;
    uint64_t policy_generation,grant_generation; /* owner-local lifetime facts */
    uint8_t association_id[16]; /* public demultiplexer, not a credential */
} mesh_mgmt_association_info_v1_t;

/* One registry owns the single MMA1 Fabric registration and a bounded
 * set of independently authorized associations on the exact Network.
 * Authority and Network outlive it through retirement. No registration
 * from ingress, no extra poll owner, no automatic allocation on the wire.
 * Registry destruction returns BUSY while any slot is retained. Release
 * each child first, after its controllers have stopped borrowing it. */
int mesh_mgmt_association_registry_create_v1(mesh_network_t *network,
    mesh_service_authority_v1_t *authority,size_t capacity,
    mesh_mgmt_association_registry_t **out);
int mesh_mgmt_association_registry_destroy_v1(mesh_mgmt_association_registry_t *registry);

/* Install a trusted owner-local reusable management admission policy.
 * Exact canonical management scope, ordered principals, current enrolled
 * member IDs and certificate epoch/serial, explicit backend and absolute
 * monotonic expiry. One policy per remote member, bounded by registry
 * capacity. Installation does not create a service grant or connection.
 * Revoke by exact generation: immediately seal affected child and forbid
 * future admission. A new enrollment requires a newly installed policy.
 * Policy generations are never reused within this registry lifetime. */
int mesh_mgmt_association_policy_install_v1(mesh_mgmt_association_registry_t *registry,
    const mesh_service_claim_v1_t *claim,const mesh_delivery_backend_v1_t *delivery,
    uint64_t deadline_ms,uint64_t *out_generation);
int mesh_mgmt_association_policy_revoke_v1(mesh_mgmt_association_registry_t *registry,
    uint64_t generation);
/* Select the already installed policy for this exact local composition,
 * remote managed NODE, direction and complete management feature mask.
 * Selection creates no authorization. Create still validates live identities
 * and delivery and issues the independent grant. */
typedef struct {
    uint64_t generation,deadline_ms;
    mesh_service_claim_v1_t claim;
} mesh_mgmt_association_policy_selection_v1_t;
int mesh_mgmt_association_policy_select_v1(mesh_mgmt_association_registry_t *registry,
    mesh_network_t *network,mesh_service_authority_v1_t *authority,
    const uint8_t remote_node[32],int initiator,uint64_t features,
    mesh_mgmt_association_policy_selection_v1_t *out);

/* Admit one single-use IDLE association under the installed policy.
 * Revalidate exact enrollment, Network epoch and policy deadline, then
 * mint one fresh grant using Service Authority's actual delivery binding.
 * No external grant is adopted. No new policy or grant from wire ingress.
 * One retained slot per remote member; old callbacks/controllers must
 * drain before replacement. No auto-dial or hidden retry. */
int mesh_mgmt_association_create_v1(mesh_mgmt_association_registry_t *registry,
    const mesh_mgmt_association_config_v1_t *config,
    const uint8_t member_private[32],mesh_mgmt_association_t **out);
/* Explicit request from the initiator after discovery; target must match
 * the independently granted principal. Generates fresh association, local
 * connection and session identifiers. Does not imply MMP establishment. */
int mesh_mgmt_association_open_v1(mesh_mgmt_association_t *association,
    const uint8_t target_node_id[32]);
/* Exactly one Stream Control registry may borrow this association. The
 * owner cookie identifies the real controller, not a remote credential.
 * Acquisition requires its exact Network and Authority. Close is allowed
 * while borrowed; checked destruction is not. Release only after every
 * retained control transaction and native continuation has settled. */
int mesh_mgmt_association_acquire_control_v1(mesh_mgmt_association_t *association,
    mesh_network_t *network,mesh_service_authority_v1_t *authority,const void *owner);
int mesh_mgmt_association_release_control_v1(mesh_mgmt_association_t *association,const void *owner);
/* Release only this slot after its controller and original native terminal settle. */
int mesh_mgmt_association_destroy_v1(mesh_mgmt_association_t *association);
void mesh_mgmt_association_close_v1(mesh_mgmt_association_t *association);
int mesh_mgmt_association_query_v1(const mesh_mgmt_association_t *association,
    mesh_mgmt_association_info_v1_t *out);
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_association_dispatcher_v1(
    const mesh_mgmt_association_t *association);
/* Only the actual active verified event can borrow its dispatcher. */
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_association_event_dispatcher_v1(
    const mesh_mgmt_association_t *association,const mesh_mgmt_dispatch_event_v1_t *event);
const mesh_mgmt_hello_v1_t *mesh_mgmt_association_local_hello_v1(
    const mesh_mgmt_association_t *association);
uint64_t mesh_mgmt_association_signer_now_v1(const mesh_mgmt_association_t *association);
/* Settle an already closed association after original native IO drains,
 * including after Network retirement removed Fabric progress. No new send.
 * BUSY while the association is open or original native IO is outstanding. */
int mesh_mgmt_association_settle_closed_v1(mesh_mgmt_association_t *association);

/* Build with original signer; returned bytes borrowed until next build.
 * Send only that signed frame, through existing Connection preflight and
 * async transport. MESH_OK admits one logical write; completion observed
 * through query, not a remote event or application receipt. */
int mesh_mgmt_association_build_v1(mesh_mgmt_association_t *association,
    uint8_t kind,const uint8_t *payload,size_t length,const uint8_t **frame,size_t *frame_len);
typedef void (*mesh_mgmt_association_terminal_fn)(void *context,uint64_t ticket,int status);
/* Optional observer, exactly once for admitted writes, never inline on send.
 * Original MMP write token is returned; success is remote Record receipt,
 * not typed event acceptance. Failure/close retains the callback through
 * the original native terminal. */
int mesh_mgmt_association_send_v1(mesh_mgmt_association_t *association,
    const uint8_t *frame,size_t frame_len,mesh_mgmt_association_terminal_fn complete,
    void *context,uint64_t *out_ticket);

/* Install as verified MeshRouting endpoint, context = original Network. */
struct mesh_routing_data_view_v1_s;
void mesh_mgmt_association_routed_receive_v1(const struct mesh_routing_data_view_v1_s *view,
    void *network_context);

#ifdef __cplusplus
}
#endif
#endif
