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
    m3_chunk_cid_v1_t cid;
    uint8_t expected_owner[32],*bytes;
    size_t frame_limit;
    uint64_t sent_offset;
    m3_chunk_stream_sender_state_t state;
    m3_chunk_store_result_t storage_result;
    int result;
    int cancelling,cancel_sent;
    uint16_t cancel_reason;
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

#ifdef __cplusplus
}
#endif
#endif
