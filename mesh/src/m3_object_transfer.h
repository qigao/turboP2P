#ifndef M3_OBJECT_TRANSFER_H
#define M3_OBJECT_TRANSFER_H
#include "m3_namespace_lookup.h"
#include "m3_object_snapshot.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    M3_OBJECT_TRANSFER_OK=0,
    M3_OBJECT_TRANSFER_BUSY=1,
    M3_OBJECT_TRANSFER_INVALID_ARG=-1,
    M3_OBJECT_TRANSFER_INVALID_STATE=-2,
    M3_OBJECT_TRANSFER_STORAGE_FAILED=-3,
    M3_OBJECT_TRANSFER_DELIVERY_FAILED=-4,
    M3_OBJECT_TRANSFER_SNAPSHOT_FAILED=-5,
    M3_OBJECT_TRANSFER_CANCELLED=-6,
    M3_OBJECT_TRANSFER_LOOKUP_FAILED=-7,
    M3_OBJECT_TRANSFER_TIMEOUT=-8,
    M3_OBJECT_TRANSFER_CLOCK_FAILED=-9
} m3_object_transfer_result_t;

typedef enum {
    M3_OBJECT_TRANSFER_EMPTY=0,
    M3_OBJECT_TRANSFER_SCANNING,
    M3_OBJECT_TRANSFER_NEED_REQUEST,
    M3_OBJECT_TRANSFER_WAITING,
    M3_OBJECT_TRANSFER_CANCELLING,
    M3_OBJECT_TRANSFER_READY,
    M3_OBJECT_TRANSFER_FAILED,
    M3_OBJECT_TRANSFER_STOPPED,
    M3_OBJECT_TRANSFER_TAKEN,
    M3_OBJECT_TRANSFER_LOOKUP_PENDING,
    M3_OBJECT_TRANSFER_LOOKUP_DRAINING,
    M3_OBJECT_TRANSFER_CHUNK_STORED
} m3_object_transfer_state_t;

/* One bounded, serialized application task. The store is borrowed.
 * The only durable progress is verified local CAS bytes. Recreate from
 * trusted manifest/object CIDs to resume. NEED_REQUEST exposes one exact
 * CID but owns no network child; WAITING owns an admitted child.
 * Keep the task at a stable address until any accepted namespace callback
 * or Pull child has reported its terminal. */
typedef struct {
    const m3_chunk_store_v1_t *store;
    m3_chunk_cid_v1_t manifest_cid,object_cid,pending_cid;
    size_t max_bytes,cursor;
    m3_object_manifest_owned_v2_t manifest;
    m3_object_snapshot_v1_t snapshot;
    size_t admitted_count;
    m3_object_transfer_state_t state;
    m3_object_transfer_result_t result;
    m3_chunk_store_result_t storage_result;
    m3_object_snapshot_result_t snapshot_result;
    int delivery_result;
    m3_namespace_lookup_result_t lookup_result;
    uint64_t deadline_ms; /* Named read or repair deadline. Zero for CID-based reads. */
    uint8_t chunk_only;
} m3_object_transfer_v1_t;

/* Zero-initialize before init. The expected CIDs and byte budget are
 * independently supplied by the trusted application. */
m3_object_transfer_result_t m3_object_transfer_init_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *manifest,
    const m3_chunk_cid_v1_t *object,size_t max_bytes);
/* Start one receipt-bearing import of an exact nonempty CID. A successful
 * child must verify the local chunk before CHUNK_STORED. This mode fetches
 * no manifest and has no snapshot to take. The CAS and task outlive the child. */
m3_object_transfer_result_t m3_object_transfer_init_chunk_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid, uint64_t deadline_ms);
/* Initialize from the trusted adapter's completion after the application
 * authorizes a named read. Call inside the callback while the response
 * bytes are valid. A current committed result transfers an owned decoded
 * manifest into the task. Lookup and validation failures leave it empty.
 * Subsequent Pull admission still requires its own scoped grant. */
m3_namespace_lookup_result_t m3_object_transfer_init_resolved_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_store_v1_t *store,m3_namespace_lookup_result_t lookup_result,
    const m3_namespace_lookup_response_v1_t *response,size_t max_bytes);
/* Start a trusted, linearizable named read with an absolute monotonic
 * deadline through snapshot handoff. A failed start leaves the task empty.
 * M3_NAMESPACE_LOOKUP_OK means the adapter accepted the lookup. Progress reports any callback failure
 * as LOOKUP_FAILED with its exact lookup_result, including an inline failure.
 * Start, progress and the provider's callback run on the same serialized
 * owner. Keep the provider live and progressing until the original callback
 * returns, including after cancellation or expiry. Request bytes are borrowed
 * only for this call. */
m3_namespace_lookup_result_t m3_object_transfer_start_named_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_store_v1_t *store,const m3_namespace_lookup_adapter_v1_t *adapter,
    const m3_namespace_lookup_request_v1_t *request,size_t max_bytes,uint64_t deadline_ms);
/* Verify the existing manifest/chunks, expose at most one missing CID,
 * or reconstruct the complete snapshot. BUSY while lookup, policy or
 * an admitted Pull is pending. Terminal errors persist. */
m3_object_transfer_result_t m3_object_transfer_progress_v1(m3_object_transfer_v1_t *task);
/* Copy the one missing CID while NEED_REQUEST. This is an observation,
 * not ownership or permission. Repeat queries do not admit children. */
m3_object_transfer_result_t m3_object_transfer_pending_v1(const m3_object_transfer_v1_t *task,
    m3_chunk_cid_v1_t *out);
/* Record the actual outcome of trusted policy/child admission for that
 * exact CID. Success transfers the one child terminal obligation to
 * its owner and enters WAITING. The child owner must cap admission at
 * the task's deadline and deliver the terminal for every accepted child.
 * Error terminates without a child. Calls are serialized. */
m3_object_transfer_result_t m3_object_transfer_admit_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_cid_v1_t *cid,int admission_result);
/* Success from the child is not proof of durable data: independently
 * verify the exact CID in local CAS before advancing. Pass the actual
 * local import storage result (OK if no local storage failure occurred).
 * Remote source/transport failures belong to delivery_result; local
 * CAS failures retain their original domain and stop this task.
 * No unrelated CID completion or implicit retry. */
m3_object_transfer_result_t m3_object_transfer_complete_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_cid_v1_t *cid,int delivery_result,m3_chunk_store_result_t storage_result);
/* Stop scheduling. NEED_REQUEST can be cancelled immediately. BUSY
 * retains an accepted namespace callback or admitted Pull child through
 * its original completion. Already committed CAS chunks remain. */
m3_object_transfer_result_t m3_object_transfer_cancel_v1(m3_object_transfer_v1_t *task);
/* Transfer ownership of the verified snapshot exactly once within the
 * named read's original deadline. */
m3_object_transfer_result_t m3_object_transfer_take_v1(m3_object_transfer_v1_t *task,
    m3_object_snapshot_v1_t *out);
/* BUSY retains a task with an accepted lookup or admitted Pull.
 * When drained, release the task's owned manifest and snapshot. */
m3_object_transfer_result_t m3_object_transfer_destroy_v1(m3_object_transfer_v1_t *task);

#ifdef __cplusplus
}
#endif
#endif
