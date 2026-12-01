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
typedef enum {
    MESH_MGMT_ASSOCIATION_IDLE=1,
    MESH_MGMT_ASSOCIATION_NOISE,
    MESH_MGMT_ASSOCIATION_NEGOTIATING,
    MESH_MGMT_ASSOCIATION_ESTABLISHED,
    MESH_MGMT_ASSOCIATION_CLOSED
} mesh_mgmt_association_state_t;

/* Management admission is a separate exact pair grant for this canonical
 * Network / policy / feature scope. Its resource identifies the admission
 * policy, not an individual association. A grant is consumed by a single
 * local association owner and revoked on close. No Stream authorization.
 * The live association ID is independently generated at open, then bound
 * into the real Noise transcript. No common session ID is provisioned. */
int mesh_mgmt_association_scope_v1(const uint8_t network_uid[16],
    uint64_t network_generation,uint64_t policy_epoch,uint64_t features,
    mesh_service_scope_v1_t *out);

typedef struct {
    mesh_network_t *network;
    mesh_service_authority_v1_t *authority;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_service_claim_v1_t claim;
    uint64_t deadline_ms; /* absolute local monotonic deadline */
    int initiator;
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
    uint8_t association_id[16]; /* public demultiplexer, not a credential */
} mesh_mgmt_association_info_v1_t;

/* Register one single-use authorized association owner per Network, IDLE.
 * The trusted caller must already hold the exact management admission grant
 * for both enrolled principals, selected backend and feature mask.
 * Initiator opens against the selected managed target. Responder waits for
 * the exact authenticated member's first Noise XX Record, copying only a
 * bounded initial flight; the original Fabric progress creates its Record
 * and Noise session. No wire request installs grants or enrollment. No
 * automatic reopening or route/backend change. Config and member key are
 * copied; Network/authority/backend/context borrowed through checked destroy.
 * Close seals the owner and revokes its management grant only. */
int mesh_mgmt_association_create_v1(const mesh_mgmt_association_config_v1_t *config,
    const uint8_t member_private[32],mesh_mgmt_association_t **out);
/* Explicit request from the initiator after discovery; target must match
 * the independently granted principal. Generates fresh association, local
 * connection and session identifiers. Does not imply MMP establishment. */
int mesh_mgmt_association_open_v1(mesh_mgmt_association_t *association,
    const uint8_t target_node_id[32]);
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
