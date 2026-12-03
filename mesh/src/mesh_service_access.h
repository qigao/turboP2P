#ifndef TURBO_MESH_SERVICE_ACCESS_H
#define TURBO_MESH_SERVICE_ACCESS_H
#include "mesh_mgmt_service_catalog.h"
#include "mesh_service_stream_control.h"

#ifdef __cplusplus
extern "C" {
#endif
#define MESH_SERVICE_ACCESS_LIMIT 64u
typedef struct mesh_service_access_s mesh_service_access_t;
typedef enum {
    MESH_SERVICE_ACCESS_EMPTY=0,
    MESH_SERVICE_ACCESS_QUEUED,
    MESH_SERVICE_ACCESS_DISCOVERING,
    MESH_SERVICE_ACCESS_CONNECTING,
    MESH_SERVICE_ACCESS_REQUESTING,
    MESH_SERVICE_ACCESS_AVAILABLE,
    MESH_SERVICE_ACCESS_FAILED
} mesh_service_access_state_t;

/* One bounded access pool for the explicitly composed Network/Authority.
 * One shared verified catalog with one active lookup, a bounded request
 * queue, and one association/control registry per selected managed NODE.
 * stream.link MUST be empty. The pool owns its control associations;
 * the caller retains all borrowed resources, keys and receiver context
 * until the pool and all handed-off endpoints have stopped borrowing them.
 * No automatic reconnect, alternate target, or background owner. */
typedef struct {
    mesh_mgmt_association_registry_t *associations;
    mesh_service_stream_config_v1_t stream;
    mesh_mgmt_peer_signer_config_v1_t signer;
    mesh_mgmt_dispatch_config_v1_t dispatch;
    size_t association_capacity,request_capacity,control_capacity,catalog_capacity;
    uint64_t catalog_max_ttl_ms,association_ttl_ms;
} mesh_service_access_config_v1_t;
typedef struct {
    mesh_mgmt_association_info_v1_t management;
    mesh_stream_mgmt_ticket_result_t last_event_result;
    int closing;
} mesh_service_access_peer_info_v1_t;
typedef struct {
    mesh_service_access_state_t state;
    int result;
    uint8_t selected_owner[32];
    mesh_service_access_peer_info_v1_t peer;
    mesh_service_stream_info_v1_t transaction;
} mesh_service_access_info_v1_t;

int mesh_service_access_create_v1(const mesh_service_access_config_v1_t *config,mesh_service_access_t **out);
/* Check the exact live sender grant on this pool before the application reads
 * local payload. The supplied authority and endpoints must be this pool's
 * owners and the claim's initiator must be its local certified member. */
int mesh_service_access_check_sender_v1(const mesh_service_access_t *access,
    mesh_service_authority_v1_t *authority, const mesh_transport_endpoint_registry_t *endpoints,
    const mesh_service_claim_v1_t *claim, uint64_t grant_generation);
/* Admit a bounded request keyed by Stream ID/epoch/admission generation.
 * No target/address supplied by the application. Discovery queue time,
 * handshake and ticket acquisition share the original absolute deadline.
 * MESH_OK means queued, not an authorization or endpoint assertion.
 * After discovery, if the selected peer requires a new association
 * and every pool slot is occupied, the request fails RESOURCE_EXHAUSTED.
 * Query/take expose that terminal; even an idle peer is not evicted.
 * A closed selected peer retains its original terminal reason until
 * explicit release. Pending requests on that lifetime are never replayed
 * or moved to a new association; consume them before reclaiming the peer. */
int mesh_service_access_start_v1(mesh_service_access_t *access,
    const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender);
/* A repair control message has one certified, already granted recipient.
 * Discover only that owner's signed advertisement and retain the exact grant.
 * Management admission, ticket issuance and endpoint verification still apply. */
int mesh_service_access_start_bound_v1(mesh_service_access_t *access, const mesh_service_claim_v1_t *claim,
    uint64_t grant, const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender);
/* Install a responder association for an independently trusted policy.
 * Multiple distinct peers can listen on this owner. No unsolicited
 * allocation. A duplicate peer is not a second listener. */
int mesh_service_access_listen_v1(mesh_service_access_t *access,const uint8_t initiator_node[32]);
/* Progress the bounded original children, outside Fabric callbacks.
 * At most one DHT lookup is active; different management links and their
 * control registries progress independently. No new Fabric poll. */
int mesh_service_access_progress_v1(mesh_service_access_t *access);
int mesh_service_access_query_v1(const mesh_service_access_t *access,const mesh_service_stream_key_v1_t *key,
    mesh_service_access_info_v1_t *out);
int mesh_service_access_peer_query_v1(const mesh_service_access_t *access,const uint8_t remote_node[32],
    mesh_service_access_peer_info_v1_t *out);
/* Consume just the exact acquisition, retaining any original native
 * callback and remote cancellation wait until settled. Success transfers
 * an activated handle, not a READY assertion. After take, key is absent.
 * Incoming accept is scoped to a peer and exact incoming transaction key. */
int mesh_service_access_take_v1(mesh_service_access_t *access,const mesh_service_stream_key_v1_t *key,
    mesh_transport_endpoint_handle_v1_t *out);
int mesh_service_access_accept_v1(mesh_service_access_t *access,const uint8_t remote_node[32],
    const mesh_service_stream_key_v1_t *key,mesh_transport_endpoint_handle_v1_t *out);
/* Observe the exact incoming transaction, including a retained failed
 * or closing child. NOT_FOUND means no such control borrower exists;
 * it does not promise that a future request cannot arrive. */
int mesh_service_access_incoming_query_v1(const mesh_service_access_t *access,const uint8_t remote_node[32],
    const mesh_service_stream_key_v1_t *key,mesh_service_stream_info_v1_t *out);
int mesh_service_access_cancel_v1(mesh_service_access_t *access,const mesh_service_stream_key_v1_t *key);
/* Explicitly reclaim one idle peer: all referenced outgoing acquisitions
 * must be consumed, and a live control link must have no retained incoming,
 * outgoing or notice-only transaction. BUSY for active work does not seal
 * the peer. An already closed link may discard its unclaimed incoming work.
 * Once retirement begins, BUSY retains the closing slot until native drain;
 * retry the same release after progress. Capacity is not freed before destroy.
 * No automatic eviction, reconnect or handed-off endpoint close. Subsequent
 * explicit acquisition/listen creates a fresh lifetime under current policy. */
int mesh_service_access_release_peer_v1(mesh_service_access_t *access,const uint8_t remote_node[32]);
/* Seal the pool, cancel its exact DHT query, stop all original children
 * and drain retained native callbacks. BUSY retains the entire owner.
 * Already handed-off endpoints remain application-owned. */
int mesh_service_access_destroy_v1(mesh_service_access_t *access);
#ifdef __cplusplus
}
#endif
#endif
