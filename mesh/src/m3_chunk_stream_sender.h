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
    M3_CHUNK_PULL_CANCELLED
} m3_chunk_pull_state_t;

typedef enum {
    M3_CHUNK_PULL_SERVER_EMPTY=0,
    M3_CHUNK_PULL_SERVER_REQUESTING,
    M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY,
    M3_CHUNK_PULL_SERVER_RESPONDING,
    M3_CHUNK_PULL_SERVER_DONE
} m3_chunk_pull_server_state_t;

/* One explicitly provisioned source-side Object Pull owner. Owns the
 * incoming request handoff, bounded decoder and original response sender.
 * The trusted application installs both exact grants, advertises the
 * request scope and arranges the directional management association.
 * The server never derives permission from wire traffic. All borrowed
 * owners and this stable callback context outlive checked destroy. */
typedef struct {
    mesh_service_authority_v1_t *authority;
    mesh_service_access_t *access;
    mesh_transport_endpoint_registry_t *endpoints;
    const m3_chunk_store_v1_t *source;
    mesh_service_claim_v1_t data_claim,pull_claim;
    mesh_stream_transport_config_v1_t config;
    mesh_service_stream_key_v1_t request_key;
    mesh_transport_endpoint_handle_v1_t request_endpoint;
    m3_chunk_stream_sender_v1_t sender;
    uint64_t data_grant,pull_grant,deadline_ms;
    size_t max_bytes,received;
    uint8_t bytes[M3_CHUNK_PULL_WIRE_SIZE];
    m3_chunk_pull_request_v1_t request;
    m3_chunk_pull_state_t request_state;
    m3_chunk_pull_server_state_t state;
    int request_result,result,abort_result;
    uint8_t claimed,accepted;
} m3_chunk_pull_server_v1_t;

/* Supply a stable zero-initialized owner before listening. Capture both
 * original grants, the exact request key and a trusted local absolute
 * monotonic deadline. No ticket, grant, or peer is installed by init. */
int m3_chunk_pull_server_init_v1(m3_chunk_pull_server_v1_t *server,
    mesh_service_authority_v1_t *authority,mesh_service_access_t *access,
    mesh_transport_endpoint_registry_t *endpoints,const m3_chunk_store_v1_t *source,
    const mesh_service_claim_v1_t *data_claim,const mesh_service_claim_v1_t *pull_claim,
    size_t max_bytes,const mesh_stream_transport_config_v1_t *config,
    uint64_t admission_generation,uint64_t deadline_ms);
int m3_chunk_pull_server_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context);
/* Drive after the existing Fabric and Access progress. On a valid normal
 * request CLOSE and checked endpoint release, enter AWAIT_RESPONSE_POLICY.
 * Only there is request a verified, immutable response request for the
 * trusted policy owner. BUSY retains the original child; DONE reports its
 * local terminal, not remote publication or a signed success receipt. */
int m3_chunk_pull_server_progress_v1(m3_chunk_pull_server_v1_t *server);
/* Explicit one-shot response-policy barrier. The trusted owner arranges
 * the data direction, then calls begin_response. Bind the transport
 * template to the retained decoded CID/key; recheck the original data
 * grant, even if the request grant has been retired. Source storage
 * errors use the same authenticated CANCEL terminal, no retry. */
int m3_chunk_pull_server_begin_response_v1(m3_chunk_pull_server_v1_t *server,
    const mesh_stream_transport_config_v1_t *stream);
/* Seal future request selection, cancel/drain only the original incoming
 * endpoint or outgoing sender. Does not revoke shared grants, close the
 * management association or roll back a destination CAS publication. */
int m3_chunk_pull_server_cancel_v1(m3_chunk_pull_server_v1_t *server);
int m3_chunk_pull_server_destroy_v1(m3_chunk_pull_server_v1_t *server);

#ifdef __cplusplus
}
#endif
#endif
