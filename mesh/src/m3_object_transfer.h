#ifndef M3_OBJECT_TRANSFER_H
#define M3_OBJECT_TRANSFER_H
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
    M3_OBJECT_TRANSFER_CANCELLED=-6
} m3_object_transfer_result_t;

typedef enum {
    M3_OBJECT_TRANSFER_EMPTY=0,
    M3_OBJECT_TRANSFER_SCANNING,
    M3_OBJECT_TRANSFER_WAITING,
    M3_OBJECT_TRANSFER_CANCELLING,
    M3_OBJECT_TRANSFER_READY,
    M3_OBJECT_TRANSFER_FAILED,
    M3_OBJECT_TRANSFER_STOPPED,
    M3_OBJECT_TRANSFER_TAKEN
} m3_object_transfer_state_t;

/* Submit exactly one CID to the trusted application transfer owner.
 * Zero admits a child, nonzero is its exact admission error. On success,
 * report its one terminal through complete, outside the admission call
 * and only after the original network/receiver borrowers have drained.
 * The CID pointer is borrowed for this call; copy it before returning.
 * The owner, not the scheduler, selects and authorizes the real Service
 * Access acquisition. No implicit policy, retries, or background polling. */
typedef int (*m3_object_transfer_request_fn)(void *context,const m3_chunk_cid_v1_t *cid);

/* One bounded, serialized application task. Store and callback context
 * are borrowed. The only durable progress is verified local CAS bytes.
 * Recreate from the same trusted manifest/object CIDs to resume; no
 * saved cursor, progress database, or unverified partial-byte checkpoint.
 * Keep the task alive until its admitted child reports the terminal. */
typedef struct {
    const m3_chunk_store_v1_t *store;
    m3_chunk_cid_v1_t manifest_cid,object_cid,pending_cid;
    size_t max_bytes,cursor;
    m3_object_manifest_owned_v2_t manifest;
    m3_object_snapshot_v1_t snapshot;
    m3_object_transfer_request_fn request;
    void *context;
    m3_object_transfer_state_t state;
    m3_object_transfer_result_t result;
    m3_chunk_store_result_t storage_result;
    m3_object_snapshot_result_t snapshot_result;
    int delivery_result;
} m3_object_transfer_v1_t;

/* Zero-initialize before init. The expected CIDs and byte budget are
 * independently supplied by the trusted application. */
m3_object_transfer_result_t m3_object_transfer_init_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *manifest,
    const m3_chunk_cid_v1_t *object,size_t max_bytes,
    m3_object_transfer_request_fn request,void *context);
/* Verify the existing manifest/chunks, admit at most one missing CID,
 * or reconstruct the complete snapshot. BUSY while the child is pending.
 * A terminal error remains terminal; no automatic re-admission. */
m3_object_transfer_result_t m3_object_transfer_progress_v1(m3_object_transfer_v1_t *task);
/* Success from the child is not proof of durable data: independently
 * verify the exact CID in local CAS before advancing. Pass the actual
 * local import storage result (OK if no local storage failure occurred).
 * Remote source/transport failures belong to delivery_result; local
 * CAS failures retain their original domain and stop this task.
 * No unrelated CID completion or implicit retry. */
m3_object_transfer_result_t m3_object_transfer_complete_v1(m3_object_transfer_v1_t *task,
    const m3_chunk_cid_v1_t *cid,int delivery_result,m3_chunk_store_result_t storage_result);
/* Stop scheduling. BUSY means the caller must cancel/drain the admitted
 * child and deliver its terminal. Already committed CAS chunks remain. */
m3_object_transfer_result_t m3_object_transfer_cancel_v1(m3_object_transfer_v1_t *task);
/* Transfer ownership of the verified snapshot exactly once. */
m3_object_transfer_result_t m3_object_transfer_take_v1(m3_object_transfer_v1_t *task,
    m3_object_snapshot_v1_t *out);
/* BUSY retains a task with an admitted child. Otherwise release its
 * owned manifest/snapshot; never mutate the CAS or its network owners. */
m3_object_transfer_result_t m3_object_transfer_destroy_v1(m3_object_transfer_v1_t *task);

#ifdef __cplusplus
}
#endif
#endif
