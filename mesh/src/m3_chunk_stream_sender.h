#ifndef M3_CHUNK_STREAM_SENDER_H
#define M3_CHUNK_STREAM_SENDER_H
#include "m3_chunk_stream.h"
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
    mesh_service_authority_v1_t *response_authority;
    mesh_service_claim_v1_t response_claim;
    uint64_t response_grant;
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
    M3_CHUNK_PULL_CANCELLED,
    M3_CHUNK_PULL_TAKEN,
    M3_CHUNK_PULL_RESPONDED
} m3_chunk_pull_state_t;

/* One source-side request receiver. Both claims are trusted policy inputs.
 * A fresh pull scope commits to the complete response request. The source
 * must hold its own current data grant before accepting the request;
 * receiving a request cannot grant read or push authority. */
typedef struct {
    mesh_service_authority_v1_t *authority;
    mesh_service_claim_v1_t data_claim,pull_claim;
    mesh_stream_transport_config_v1_t config;
    uint64_t data_grant,pull_grant,admission_generation;
    size_t max_bytes,received;
    uint8_t bytes[M3_CHUNK_PULL_WIRE_SIZE];
    m3_chunk_pull_request_v1_t request;
    m3_chunk_pull_state_t state;
    int result,claimed;
} m3_chunk_pull_receiver_v1_t;

/* Initialize before admitting the exact request ticket. Reinitialize only
 * after its original borrowers have drained. No allocation or wire policy. */
int m3_chunk_pull_receiver_init_v1(m3_chunk_pull_receiver_v1_t *receiver,
    mesh_service_authority_v1_t *authority,const mesh_service_claim_v1_t *data_claim,
    const mesh_service_claim_v1_t *pull_claim,size_t max_bytes,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation);
int m3_chunk_pull_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context);
/* Consume once, only after complete authenticated request and normal CLOSE.
 * Revalidate the original independent grants before returning the response
 * request. The source can then use the existing CID sender. No auto-redial. */
int m3_chunk_pull_take_v1(m3_chunk_pull_receiver_v1_t *receiver,m3_chunk_pull_request_v1_t *out);
/* Start the response from the retained authenticated request after take,
 * once the trusted owner has arranged the data direction. Revalidate the
 * original data grant (the request grant may now be retired). One attempt,
 * including on admission failure; the caller cannot replace the CID/key.
 * If source CAS preparation fails for an authorized request, admit the
 * same response endpoint with an Object-layer CANCEL reason and no DATA.
 * DONE returns the mapped source error after the CANCEL record terminal,
 * or the actual transport failure if that terminal could not be sent.
 * storage_result retains the original CAS result. No retry of failed
 * acquisition and no error delivery under a revoked data grant. */
int m3_chunk_pull_response_start_v1(m3_chunk_pull_receiver_v1_t *receiver,
    m3_chunk_stream_sender_v1_t *sender,const m3_chunk_store_v1_t *source,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const mesh_stream_transport_config_v1_t *stream);

#ifdef __cplusplus
}
#endif
#endif
