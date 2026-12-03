#ifndef M3_CHUNK_STREAM_H
#define M3_CHUNK_STREAM_H
#include "m3_chunk_store.h"
#include "m3_chunk_receipt.h"
#include "m3_object_manifest.h"
#include "mesh_stream_bind.h"
#include "mesh_stream_transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Application capability interpreted only by the configured Object service. */
#define M3_CHUNK_STREAM_IMPORT_CAPABILITY UINT64_C(1)
#define M3_CHUNK_STREAM_RECEIPT_CAPABILITY UINT64_C(2)
#define M3_CHUNK_STREAM_CONTENT_TYPE "application/octet-stream"

/* Object-layer terminal reasons carried by the existing authenticated
 * CANCEL frame. These are stable wire values, not native error integers.
 * Ordinary cancellation (including unknown reasons) remains CLOSED.
 * A source failure never conveys success or authority to retry. */
typedef enum {
    M3_CHUNK_CANCEL_SOURCE_NOT_FOUND=0x4d01,
    M3_CHUNK_CANCEL_SOURCE_INTEGRITY=0x4d02,
    M3_CHUNK_CANCEL_SOURCE_CAPACITY=0x4d03,
    M3_CHUNK_CANCEL_SOURCE_IO=0x4d04,
    M3_CHUNK_CANCEL_SOURCE_UNKNOWN_COMMIT=0x4d05
} m3_chunk_cancel_reason_t;
int m3_chunk_stream_cancel_result_v1(uint16_t reason);

/* Bind the configured service scope to one exact canonical CID (algorithm,
 * size and digest). This constructs a scope, not an authorization. The
 * trusted owner must separately enroll identities and grant the scope. */
int m3_chunk_stream_scope_v1(mesh_service_scope_v1_t *scope,const m3_chunk_cid_v1_t *cid);

typedef enum {
    M3_CHUNK_STREAM_AWAIT_OPEN=0,
    M3_CHUNK_STREAM_RECEIVING,
    M3_CHUNK_STREAM_END,
    M3_CHUNK_STREAM_COMMITTED,
    M3_CHUNK_STREAM_CANCELLED,
    M3_CHUNK_STREAM_FAILED
} m3_chunk_stream_state_t;

/* One explicitly provisioned bounded nonempty chunk import. No allocation
 * or destination path selection from wire input. The owner retains store,
 * buffer and context until the original endpoint/control owners drain.
 * CAS result is a local publication fact, not a remote signed receipt. */
typedef struct {
    m3_chunk_store_v1_t *store;
    mesh_service_authority_v1_t *authority;
    mesh_service_claim_v1_t claim;
    m3_chunk_cid_v1_t cid;
    mesh_stream_transport_config_v1_t config;
    uint64_t admission_generation,grant_generation,deadline_ms;
    uint8_t *bytes;
    size_t received;
    m3_chunk_stream_state_t state;
    m3_chunk_store_result_t storage_result;
    uuid_t receipt_request_id;
    uint64_t committed_at_ms;
    uint16_t cancel_reason;
    uint8_t claimed,created,sealed;
} m3_chunk_stream_import_v1_t;

/* Pin the original local grant and absolute monotonic application deadline.
 * The caller supplies the generation from its trusted admission, not a
 * wire field. Selection and every receive event (especially CLOSE)
 * enforce this lifetime even before the application progress callback. */
int m3_chunk_stream_import_init_v1(m3_chunk_stream_import_v1_t *importer,
    m3_chunk_store_v1_t *store,mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim,uint64_t grant_generation,uint64_t deadline_ms,
    const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation);
/* Exact trusted receiver selection callback for Service Access. The
 * caller supplies a zero-initialized, preconfigured one-shot importer.
 * Match the complete ordered claim and acquisition key. Sealing blocks
 * future selection and uncommitted data/close; it does not undo a CAS put. */
int m3_chunk_stream_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *on_event,void **event_context);
/* The 16-byte opaque request identifier binds the canonical verified
 * Stream claims (full scope, identities, Stream ID/epoch/admission).
 * Both peers derive it independently from the exact original request.
 * The caller must not reuse the same complete acquisition key. */
int m3_chunk_stream_receipt_request_id_v1(const mesh_stream_bind_claims_v1_t *claims,uuid_t out);
/* Issue the existing signed receipt only after local successful CAS put,
 * using the exact responder principal, not a caller-selected identity.
 * The committed timestamp is immutable. No receipt for cancelled,
 * failed or incomplete transfer. This is local issuance; no delivery. */
int m3_chunk_stream_import_receipt_v1(const m3_chunk_stream_import_v1_t *importer,
    const uint8_t principal_private_key[32],m3_chunk_receipt_v1_t *out);
/* Call only after all borrowers have stopped. Discard partial bytes;
 * never remove a valid already-published CAS chunk. */
void m3_chunk_stream_import_destroy_v1(m3_chunk_stream_import_v1_t *importer);

/* Reverse the exact original import principals and construct a distinct
 * receipt-delivery scope for that acquisition. This is not a grant.
 * Both the management policy and receipt application grant are explicit. */
int m3_chunk_stream_receipt_claim_v1(const mesh_stream_bind_claims_v1_t *original,
    const m3_chunk_cid_v1_t *cid,mesh_service_claim_v1_t *out);

typedef enum {
    M3_CHUNK_RECEIPT_AWAIT_OPEN=0,
    M3_CHUNK_RECEIPT_RECEIVING,
    M3_CHUNK_RECEIPT_END,
    M3_CHUNK_RECEIPT_VERIFIED,
    M3_CHUNK_RECEIPT_CANCELLED,
    M3_CHUNK_RECEIPT_FAILED
} m3_chunk_receipt_receive_state_t;

/* Bounded one-shot receiver on the original import initiator. The expected
 * signer, CID and request ID are derived from its own retained import
 * claims, never from the received receipt. No remote bytes are published
 * until the canonical signed receipt verifies and normal CLOSE is accepted. */
typedef struct {
    mesh_service_claim_v1_t claim;
    m3_chunk_cid_v1_t cid;
    uuid_t request_id;
    mesh_stream_transport_config_v1_t config;
    uint64_t admission_generation,max_age_ms;
    uint8_t bytes[M3_CHUNK_RECEIPT_ENCODED_SIZE];
    size_t received;
    m3_chunk_receipt_receive_state_t state;
    m3_chunk_receipt_result_t result;
    m3_chunk_receipt_v1_t receipt;
    uint8_t claimed;
} m3_chunk_stream_receipt_receiver_v1_t;

/* Initialize before admission. Reinitialize only after all original
 * control and endpoint borrowers have drained. No heap allocation. */
int m3_chunk_stream_receipt_receiver_init_v1(m3_chunk_stream_receipt_receiver_v1_t *receiver,
    const mesh_stream_bind_claims_v1_t *original,const m3_chunk_cid_v1_t *cid,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation,uint64_t max_age_ms);
int m3_chunk_stream_select_receipt_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *on_event,void **event_context);
/* Copy verified application evidence only; BUSY before verification, CLOSED
 * on failure/cancellation. A Record ACK cannot make this API succeed. */
int m3_chunk_stream_received_receipt_v1(const m3_chunk_stream_receipt_receiver_v1_t *receiver,
    m3_chunk_receipt_v1_t *out);
/* Build one placement for the owner's pinned, validated manifest and intended
 * store from the verified return stream for this acquisition. BUSY or CLOSED
 * propagates from the receipt receiver. A mismatched CID or store returns
 * CONFLICT. On error out is cleared. The metadata owner commits the result. */
int m3_chunk_stream_received_placement_v1(const m3_chunk_stream_receipt_receiver_v1_t *receiver,
    const m3_object_manifest_v2_t *manifest, size_t chunk_index,
    const uint8_t target_store_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    m3_object_manifest_placement_v1_t *out);
#ifdef __cplusplus
}
#endif
#endif
