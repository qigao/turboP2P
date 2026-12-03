#ifndef M3_REPAIR_BATCH_H
#define M3_REPAIR_BATCH_H

#include "m3_chunk_stream_sender.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct m3_repair_confirmation_s m3_repair_confirmation_t;

/* Application-owned, serialized local-source repairs. One sender owns at most
 * max_chunk_bytes of payload. Each planned action retains its acquisition key and receipt ID.
 * sent counts gracefully drained senders, confirmed counts verified receipts.
 * The metadata owner publishes the returned placements separately. */
typedef struct {
    m3_repair_local_source_v1_t source;
    const m3_object_manifest_v2_t *manifest;
    const m3_repair_stores_v1_t *stores;
    const m3_repair_action_v1_t *actions;
    uint8_t source_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE];
    m3_chunk_stream_sender_v1_t sender;
    m3_repair_confirmation_t *receipts;
    size_t count, sent, confirmed;
    int stopped;
} m3_repair_batch_v1_t;

/* Zero-initialize the batch. The owner provides capacity actions of scratch,
 * borrowed exclusively through destroy. Keep the pinned manifest, store list,
 * its nested bytes, and the ordered store IDs immutable. Keep the source CAS,
 * authority, Access and endpoint owners live through destroy. Failure admits
 * no child and leaves an empty batch unchanged. An empty plan completes immediately. */
m3_repair_result_t m3_repair_batch_init_v1(m3_repair_batch_v1_t *batch,
    const m3_repair_local_source_v1_t *source, const m3_object_manifest_v2_t *manifest,
    const m3_repair_stores_v1_t *stores, const uint8_t source_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    size_t replicas, m3_repair_action_v1_t *actions, size_t capacity);

/* Admit actions[sent] with its provisioned acquisition. BUSY retains the
 * active sender. A rejected admission leaves the next action available for
 * an explicit retry. Never reuse a complete acquisition across lifetimes. */
int m3_repair_batch_start_next_v1(m3_repair_batch_v1_t *batch,
    const mesh_stream_bind_claims_v1_t *acquisition, uint64_t grant_generation,
    uint64_t ttl_ms, const mesh_stream_transport_config_v1_t *stream);
/* Drive after Fabric/Access progress. OK means all receipts confirmed, BUSY
 * means further policy, native progress or receipt input is needed. A failed
 * sender seals later actions and preserves its exact terminal error. */
int m3_repair_batch_progress_v1(m3_repair_batch_v1_t *batch);
/* Match a verified return Stream to its original acquisition. Drained actions
 * may confirm in any order, including after a later action fails. Returns one
 * placement on success. A duplicate returns ALREADY_EXISTS. Errors clear out. */
int m3_repair_batch_confirm_v1(m3_repair_batch_v1_t *batch, size_t index,
    const m3_chunk_stream_receipt_receiver_v1_t *receiver, m3_object_manifest_placement_v1_t *out);
/* Seal future admissions. BUSY requires progress until the native sender has
 * drained. Cancellation leaves already published CAS bytes intact. Destroy
 * requires a completed or stopped batch and no remaining native borrower. */
int m3_repair_batch_cancel_v1(m3_repair_batch_v1_t *batch, uint16_t reason);
int m3_repair_batch_destroy_v1(m3_repair_batch_v1_t *batch);

#ifdef __cplusplus
}
#endif
#endif
