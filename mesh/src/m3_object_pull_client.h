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

/* One missing-CID child of the local Object scheduler. Owns the request
 * sender and eventual response endpoint; borrows the stable importer
 * registered in the Access receiver callback. Access, authority, task,
 * importer storage and destination CAS outlive checked destroy.
 * All calls run on the original owner after Fabric/Access progress.
 * The trusted owner supplies policy and performs the explicit management
 * direction change. Neither wire traffic nor this task installs grants. */
typedef struct {
    m3_object_transfer_v1_t *task;
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    mesh_service_authority_v1_t *authority;
    m3_chunk_store_v1_t *destination;
    m3_chunk_stream_import_v1_t *importer;
    m3_chunk_stream_sender_v1_t request_sender;
    m3_chunk_pull_request_v1_t request;
    mesh_service_claim_v1_t data_claim;
    mesh_service_stream_key_v1_t response_key;
    mesh_transport_endpoint_handle_v1_t response;
    uint64_t data_grant,deadline_ms;
    size_t max_chunk_bytes;
    m3_object_pull_client_state_t state;
    m3_object_transfer_result_t task_result;
    int result,abort_result;
    uint8_t owns_importer,accepted;
} m3_object_pull_client_v1_t;

/* Start the scheduler's exact NEED_REQUEST CID with a bounded absolute
 * local deadline across both directions. Invalid/mismatched arguments
 * leave the pending CID untouched. Actual admission errors terminate
 * the task with no child; success enters WAITING and owns its terminal. */
int m3_object_pull_client_start_v1(m3_object_pull_client_v1_t *client,
    m3_object_transfer_v1_t *task,mesh_service_access_t *access,
    mesh_transport_endpoint_registry_t *endpoints,mesh_service_authority_v1_t *authority,
    m3_chunk_store_v1_t *destination,m3_chunk_stream_import_v1_t *importer,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *pull_stream,size_t max_chunk_bytes,uint64_t deadline_ms);
/* Explicit policy barrier after the request sender has drained. Only the
 * trusted owner may arrange the reverse direction and listener. Provision
 * the original expected importer before allowing the remote data request. */
int m3_object_pull_client_begin_response_v1(m3_object_pull_client_v1_t *client,
    const mesh_stream_transport_config_v1_t *stream);
/* BUSY retains the original borrower. DONE means exactly one scheduler
 * completion has been delivered after local drain. task_result preserves
 * the scheduler domain. No remote sender fact is consulted. */
int m3_object_pull_client_progress_v1(m3_object_pull_client_v1_t *client);
/* Cancel local task and seal the response importer. The outgoing request
 * is cancelled through its original sender; an already handed-off inbound
 * response is locally aborted (not a fabricated remote CANCEL). A committed
 * CAS chunk survives cancellation. Retain any selected unclaimed child
 * until checked handoff/terminal or trusted peer reclamation. */
int m3_object_pull_client_cancel_v1(m3_object_pull_client_v1_t *client);
int m3_object_pull_client_destroy_v1(m3_object_pull_client_v1_t *client);

#ifdef __cplusplus
}
#endif
#endif
