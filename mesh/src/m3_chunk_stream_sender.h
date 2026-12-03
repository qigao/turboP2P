#ifndef M3_CHUNK_STREAM_SENDER_H
#define M3_CHUNK_STREAM_SENDER_H
#include "m3_chunk_stream.h"
#include "m3_repair_plan.h"
#include "mesh_service_access.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    M3_CHUNK_SENDER_EMPTY=0,
    M3_CHUNK_SENDER_ACQUIRING,
    M3_CHUNK_SENDER_STREAMING,
    M3_CHUNK_SENDER_DRAINING,
    M3_CHUNK_SENDER_DONE
} m3_chunk_stream_sender_state_t;

/* One application-owned CID delivery on the original Service Access
 * and Endpoint Registry owners. No new network/poll owner. The source CAS
 * is read and verified once into a bounded owned immutable buffer. The
 * caller installs the exact scope and management policy independently,
 * arranges the remote receiver, and supplies a fresh Stream request key.
 * Access and endpoints must outlive checked destroy. All calls are serialized. */
typedef struct {
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    mesh_transport_endpoint_handle_v1_t endpoint;
    mesh_service_stream_key_v1_t key;
    mesh_service_authority_v1_t *data_authority;
    mesh_service_claim_v1_t data_claim;
    uint64_t data_grant;
    uint64_t payload_size;
    uint8_t expected_owner[32],*bytes;
    size_t frame_limit;
    uint64_t sent_offset;
    m3_chunk_stream_sender_state_t state;
    m3_chunk_store_result_t storage_result;
    int result;
    int cancelling,cancel_sent;
    uint16_t cancel_reason,source_failure_reason;
    uint8_t source_failure_sent; /* local CANCEL record terminal, not application ACK */
} m3_chunk_stream_sender_v1_t;

/* Start the exact independently authorized scope. MESH_OK means accepted
 * by Access, not remotely delivered. On failure no child was admitted;
 * storage_result retains a source CAS error where applicable. */
int m3_chunk_stream_sender_start_v1(m3_chunk_stream_sender_v1_t *sender,
    const m3_chunk_store_v1_t *source,const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const uint8_t expected_owner[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *stream);
/* Source-side composition for one planned repair. All owners run serialized. */
typedef struct {
    const m3_chunk_store_v1_t *store;
    size_t max_chunk_bytes;
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    mesh_service_authority_v1_t *authority;
} m3_repair_local_source_v1_t;

/* Dispatch an action from the pinned manifest and ordered store list used to
 * plan it. Only a current local-source to planned-target grant for that CID
 * may admit a child. Manifest, stores, source descriptor, ticket and stream
 * are borrowed for this call. The authority, Access and endpoints outlive
 * the sender. Use sender progress/cancel/destroy and the remote signed receipt
 * for completion. A failed start admits no child. */
int m3_repair_start_local_v1(m3_chunk_stream_sender_v1_t *sender,
    const m3_repair_local_source_v1_t *source, const m3_object_manifest_v2_t *manifest,
    const m3_repair_stores_v1_t *stores, m3_repair_action_v1_t action,
    const mesh_service_claim_v1_t *claim, uint64_t grant_generation,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket, const mesh_stream_transport_config_v1_t *stream);
/* Drive after the existing Fabric and Access progress. BUSY retains the
 * original child; DONE yields its exact terminal after checked release.
 * MESH_OK at DONE is a graceful local Stream terminal, not a remote
 * application commit. Verify the signed receipt or the destination CAS
 * separately before declaring Object completion. */
int m3_chunk_stream_sender_progress_v1(m3_chunk_stream_sender_v1_t *sender);
/* Seal new DATA and cancel the original acquisition or active Stream.
 * Before OPEN, abort the local endpoint. After a CLOSE is already
 * admitted, cancellation cannot undo a remote CAS publication.
 * BUSY retains all native borrowers until progress observes their terminal. */
int m3_chunk_stream_sender_cancel_v1(m3_chunk_stream_sender_v1_t *sender,uint16_t reason);
int m3_chunk_stream_sender_destroy_v1(m3_chunk_stream_sender_v1_t *sender);

/* Object application request; the data response is a separately authorized
 * ordinary CID import. No pull-specific Transport frame or MMP kind. */
#define M3_CHUNK_PULL_CAPABILITY UINT64_C(4)
#define M3_CHUNK_PULL_WIRE_SIZE (56u+MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE)
typedef struct {
    m3_chunk_cid_v1_t cid;
    mesh_stream_mgmt_ticket_request_v1_t delivery;
} m3_chunk_pull_request_v1_t;

/* Canonical fixed-size M3PULL1 record, also embedded in repair assignments. */
int m3_chunk_pull_encode_v1(const m3_chunk_pull_request_v1_t *request, uint8_t wire[M3_CHUNK_PULL_WIRE_SIZE]);
int m3_chunk_pull_decode_v1(const uint8_t wire[M3_CHUNK_PULL_WIRE_SIZE], m3_chunk_pull_request_v1_t *out);

/* Derive the exact reverse request claim from the independently trusted
 * data claim and canonical request bytes. This does not install a grant. */
int m3_chunk_pull_claim_v1(const mesh_service_claim_v1_t *data_claim,
    const m3_chunk_pull_request_v1_t *request,mesh_service_claim_v1_t *out);
int m3_chunk_pull_sender_start_v1(m3_chunk_stream_sender_v1_t *sender,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *stream);

typedef enum {
    M3_CHUNK_PULL_AWAIT_OPEN=0,
    M3_CHUNK_PULL_RECEIVING,
    M3_CHUNK_PULL_END,
    M3_CHUNK_PULL_READY,
    M3_CHUNK_PULL_FAILED,
    M3_CHUNK_PULL_CANCELLED
} m3_chunk_pull_state_t;

typedef enum {
    M3_CHUNK_PULL_SERVER_EMPTY=0,
    M3_CHUNK_PULL_SERVER_REQUESTING,
    M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY,
    M3_CHUNK_PULL_SERVER_RESPONDING,
    M3_CHUNK_PULL_SERVER_DONE
} m3_chunk_pull_server_state_t;

#define M3_CHUNK_PULL_REGISTRY_LIMIT 64u

/* One fixed-capacity source-side Object service. Each slot owns exactly
 * one existing Pull server state machine. Stable callback context and
 * borrowed owners must outlive all slots and checked destroy. */
typedef struct m3_chunk_pull_slot_s m3_chunk_pull_slot_t;
typedef struct {
    m3_chunk_pull_slot_t *slots;
    mesh_service_authority_v1_t *authority;
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    const m3_chunk_store_v1_t *source;
    size_t capacity,max_bytes;
    uint64_t owner_generation,next_generation;
} m3_chunk_pull_registry_v1_t;
typedef struct {
    const m3_chunk_pull_registry_v1_t *registry;
    size_t slot;
    uint64_t owner_generation,generation;
} m3_chunk_pull_handle_v1_t;

/* Immutable observation, no pointer to the internal decoder/sender.
 * request is populated only after verified CLOSE and checked handoff.
 * response_endpoint is diagnostic; the registry retains its ownership. */
typedef struct {
    m3_chunk_pull_server_state_t state;
    m3_chunk_pull_state_t request_state;
    m3_chunk_stream_sender_state_t sender_state;
    m3_chunk_pull_request_v1_t request;
    mesh_transport_endpoint_handle_v1_t response_endpoint;
    size_t request_received;
    uint64_t sent_offset;
    m3_chunk_store_result_t storage_result;
    int result;
    uint16_t source_failure_reason;
    uint8_t source_failure_sent,accepted;
} m3_chunk_pull_info_v1_t;

/* Zero-initialize once. Change owner_generation on each registry life.
 * Install this registry as the Pull capability receiver before listening.
 * The source/authority/Access/endpoint registry are borrowed, serialized
 * and never replaced or progressed by this registry. */
int m3_chunk_pull_registry_init_v1(m3_chunk_pull_registry_v1_t *registry,
    mesh_service_authority_v1_t *authority,mesh_service_access_t *access,
    mesh_transport_endpoint_registry_t *endpoints,const m3_chunk_store_v1_t *source,
    size_t capacity,size_t max_bytes,uint64_t owner_generation);
/* Explicit trusted provisioning of the exact expected response request.
 * Derive its canonical reverse scope; capture both original grants.
 * No permission comes from incoming wire traffic. Reserve the incoming
 * peer/key and globally unique outgoing response key until release.
 * Duplicate keys and full capacity fail without eviction or allocation
 * of a network child. Caller supplies a fresh acquisition key per life. */
int m3_chunk_pull_registry_admit_v1(m3_chunk_pull_registry_v1_t *registry,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *expected,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket,const mesh_stream_transport_config_v1_t *config,
    uint64_t deadline_ms,m3_chunk_pull_handle_v1_t *out);
int m3_chunk_pull_registry_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context);
/* Drive every occupied nonterminal slot once after Fabric/Access.
 * A child terminal (including an application error) is local to its
 * slot; query exposes it. Return only actual owner-progress errors. */
int m3_chunk_pull_registry_progress_v1(m3_chunk_pull_registry_v1_t *registry);
int m3_chunk_pull_registry_query_v1(const m3_chunk_pull_registry_v1_t *registry,
    m3_chunk_pull_handle_v1_t handle,m3_chunk_pull_info_v1_t *out);
/* Explicit trusted response-policy barrier, one attempt per slot. The
 * actual response comes from the verified received request, not the
 * provisioner's template. Same grant and absolute lifetime throughout. */
int m3_chunk_pull_registry_begin_response_v1(m3_chunk_pull_registry_v1_t *registry,
    m3_chunk_pull_handle_v1_t handle,const mesh_stream_transport_config_v1_t *stream);
int m3_chunk_pull_registry_cancel_v1(m3_chunk_pull_registry_v1_t *registry,m3_chunk_pull_handle_v1_t handle);
/* DONE still consumes capacity; explicit release only after drain.
 * Stale handles never act on a reused slot. Destroy requires all slots
 * released; never revoke shared grants, close peers or evict children. */
int m3_chunk_pull_registry_release_v1(m3_chunk_pull_registry_v1_t *registry,m3_chunk_pull_handle_v1_t handle);
int m3_chunk_pull_registry_destroy_v1(m3_chunk_pull_registry_v1_t *registry);

#ifdef __cplusplus
}
#endif
#endif
