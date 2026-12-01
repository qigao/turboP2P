#ifndef M3_OBJECT_PULL_CLIENT_H
#define M3_OBJECT_PULL_CLIENT_H
#include "m3_chunk_stream_sender.h"
#include "m3_object_transfer.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    M3_OBJECT_PULL_EMPTY=0,
    M3_OBJECT_PULL_REQUESTING,
    M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY,
    M3_OBJECT_PULL_RECEIVING,
    M3_OBJECT_PULL_DONE
} m3_object_pull_client_state_t;

typedef struct m3_object_pull_client_slot_s m3_object_pull_client_slot_t;

/* Bounded missing-CID children of local Object schedulers. Each slot owns
 * its sender and stable importer until checked release. Borrowed Access,
 * authority, endpoints, tasks and destination stores outlive their slots.
 * All calls and the Access receiver callback run on the original owner.
 * Keep this registry's address valid while Access can call its selector. */
typedef struct {
    m3_object_pull_client_slot_t *slots;
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    mesh_service_authority_v1_t *authority;
    size_t capacity,max_chunk_bytes;
    uint64_t owner_generation,next_generation;
} m3_object_pull_client_registry_v1_t;

typedef struct {
    const m3_object_pull_client_registry_v1_t *registry;
    size_t slot;
    uint64_t owner_generation,generation;
} m3_object_pull_client_handle_v1_t;

typedef struct {
    m3_object_pull_client_state_t state;
    m3_object_transfer_result_t task_result;
    mesh_transport_endpoint_handle_v1_t response_endpoint;
    m3_chunk_stream_state_t response_state;
    m3_chunk_store_result_t storage_result;
    uint64_t request_sent,deadline_ms,committed_at_ms;
    size_t response_received;
    int result,abort_result;
    uint16_t cancel_reason;
    uint8_t accepted,created;
} m3_object_pull_client_info_v1_t;

/* Zero-initialize before init. Reuse the Object Pull slot limit. Supply a
 * new nonzero owner generation for each initialization of this address. */
int m3_object_pull_client_registry_init_v1(m3_object_pull_client_registry_v1_t *registry,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    mesh_service_authority_v1_t *authority,size_t capacity,size_t max_chunk_bytes,
    uint64_t owner_generation);
/* Start the scheduler's exact pending CID with one absolute deadline
 * across both directions, capped by the named read's deadline. Invalid
 * arguments or an unavailable slot leave the plan pending. Policy or Access admission failure terminates the
 * task without a child. Success enters WAITING and returns the slot handle.
 * Use a fresh complete acquisition key for each request and response. */
int m3_object_pull_client_registry_start_v1(m3_object_pull_client_registry_v1_t *registry,
    m3_object_transfer_v1_t *task,m3_chunk_store_v1_t *destination,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *pull_stream,uint64_t deadline_ms,
    m3_object_pull_client_handle_v1_t *out);
/* Arm the original importer after the request drains. The trusted owner
 * supplies both directions' policy and arranges the management listener. */
int m3_object_pull_client_registry_begin_response_v1(m3_object_pull_client_registry_v1_t *registry,
    m3_object_pull_client_handle_v1_t handle,const mesh_stream_transport_config_v1_t *stream);
/* Access receiver callback for authorized Object responses. Match the
 * original source node and exact response key before selecting the importer. */
int m3_object_pull_client_registry_select_receiver_v1(void *context,
    const mesh_stream_bind_claims_v1_t *claims,mesh_stream_transport_config_v1_t *config,
    mesh_stream_transport_event_fn *event,void **event_context);
/* After Fabric and Access progress, advance each live slot at most once.
 * Terminal application results stay in their slots. Query copies status.
 * The response endpoint is for observation while the slot retains it. */
int m3_object_pull_client_registry_progress_v1(m3_object_pull_client_registry_v1_t *registry);
int m3_object_pull_client_registry_query_v1(const m3_object_pull_client_registry_v1_t *registry,
    m3_object_pull_client_handle_v1_t handle,m3_object_pull_client_info_v1_t *out);
/* Issue the existing local signed CAS receipt after a successful drain. */
int m3_object_pull_client_registry_receipt_v1(const m3_object_pull_client_registry_v1_t *registry,
    m3_object_pull_client_handle_v1_t handle,const uint8_t principal_private_key[32],
    m3_chunk_receipt_v1_t *out);
/* Cancel only this task and its original children. BUSY retains the slot
 * and importer until the original Access/endpoint terminal is drained. */
int m3_object_pull_client_registry_cancel_v1(m3_object_pull_client_registry_v1_t *registry,
    m3_object_pull_client_handle_v1_t handle);
/* DONE occupies capacity until checked release. Active slots make release
 * BUSY. Destroy is BUSY until all handles are explicitly released. */
int m3_object_pull_client_registry_release_v1(m3_object_pull_client_registry_v1_t *registry,
    m3_object_pull_client_handle_v1_t handle);
int m3_object_pull_client_registry_destroy_v1(m3_object_pull_client_registry_v1_t *registry);

#ifdef __cplusplus
}
#endif
#endif
