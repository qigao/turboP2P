#include "m3_repair_batch.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

struct m3_repair_confirmation_s {
    mesh_service_stream_key_v1_t key;
    uuid_t request_id;
    bool confirmed;
};

m3_repair_result_t m3_repair_batch_init_v1(m3_repair_batch_v1_t *batch,
    const m3_repair_local_source_v1_t *source, const m3_object_manifest_v2_t *manifest,
    const m3_repair_stores_v1_t *stores, const uint8_t source_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    size_t replicas, m3_repair_action_v1_t *actions, size_t capacity) {
    if (!batch || batch->manifest || !source || !source->store || !source->store->open ||
        !source->max_chunk_bytes || !source->authority || !source->endpoints || !source->access)
        return M3_REPAIR_INVALID_ARG;
    size_t count = 0u;
    m3_repair_result_t rc = m3_repair_plan_local_v1(manifest, stores, source_id, replicas,
        actions, capacity, &count);
    if (rc != M3_REPAIR_OK) return rc;
    m3_repair_confirmation_t *receipts = NULL;
    if (count) {
        if (count > SIZE_MAX / sizeof(*receipts)) return M3_REPAIR_RESOURCE_EXHAUSTED;
        receipts = calloc(count, sizeof(*receipts));
        if (!receipts) return M3_REPAIR_RESOURCE_EXHAUSTED;
    }
    *batch = (m3_repair_batch_v1_t){.source = *source, .manifest = manifest, .stores = stores,
        .actions = actions, .receipts = receipts, .count = count};
    memcpy(batch->source_id, source_id, sizeof(batch->source_id));
    return M3_REPAIR_OK;
}

int m3_repair_batch_start_next_v1(m3_repair_batch_v1_t *batch,
    const mesh_stream_bind_claims_v1_t *acquisition, uint64_t grant_generation,
    uint64_t ttl_ms, const mesh_stream_transport_config_v1_t *stream) {
    if (!batch || !batch->manifest || !acquisition || !stream) return MESH_ERR_INVALID_ARG;
    if (batch->stopped) return batch->stopped;
    if (batch->sender.state != M3_CHUNK_SENDER_EMPTY) return MESH_ERR_BUSY;
    if (batch->sent == batch->count) return MESH_ERR_NOT_FOUND;
    mesh_service_claim_v1_t claim;
    if (!mesh_stream_bind_service_claim_v1(acquisition, &claim)) return MESH_ERR_INVALID_ARG;
    if (memcmp(claim.initiator_node_id, batch->source_id, sizeof(batch->source_id)))
        return MESH_ERR_UNAUTHORIZED;
    uuid_t request_id;
    int rc = m3_chunk_stream_receipt_request_id_v1(acquisition, request_id);
    if (rc != MESH_OK) return rc;
    for (size_t i = 0; i < batch->sent; ++i) {
        const mesh_service_stream_key_v1_t *key = &batch->receipts[i].key;
        if (key->stream_epoch == acquisition->stream_epoch &&
            key->admission_generation == acquisition->admission_generation &&
            !memcmp(key->stream_id, acquisition->stream_id, sizeof(key->stream_id)))
            return MESH_ERR_ALREADY_EXISTS;
    }
    mesh_stream_mgmt_ticket_request_v1_t ticket = {.service = claim.service, .ttl_ms = ttl_ms,
        .stream_epoch = acquisition->stream_epoch, .admission_generation = acquisition->admission_generation};
    memcpy(ticket.stream_id, acquisition->stream_id, sizeof(ticket.stream_id));
    rc = m3_repair_start_local_v1(&batch->sender, &batch->source, batch->manifest, batch->stores,
        batch->actions[batch->sent], &claim, grant_generation, &ticket, stream);
    if (rc == MESH_OK) {
        batch->receipts[batch->sent].key = batch->sender.key;
        memcpy(batch->receipts[batch->sent].request_id, request_id, sizeof(request_id));
    }
    return rc;
}

int m3_repair_batch_progress_v1(m3_repair_batch_v1_t *batch) {
    if (!batch || !batch->manifest) return MESH_ERR_INVALID_ARG;
    if (batch->sender.state != M3_CHUNK_SENDER_EMPTY) {
        int rc = m3_chunk_stream_sender_progress_v1(&batch->sender);
        if (batch->sender.state != M3_CHUNK_SENDER_DONE) return rc;
        if (rc == MESH_OK) ++batch->sent;
        else if (!batch->stopped) batch->stopped = rc;
        m3_chunk_stream_sender_destroy_v1(&batch->sender);
    }
    if (batch->stopped) return batch->stopped;
    return batch->confirmed == batch->count ? MESH_OK : MESH_ERR_BUSY;
}

int m3_repair_batch_confirm_v1(m3_repair_batch_v1_t *batch, size_t index,
    const m3_chunk_stream_receipt_receiver_v1_t *receiver, m3_object_manifest_placement_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_object_manifest_placement_v1_t){0};
    if (!batch || !batch->manifest || !receiver || index >= batch->count) return MESH_ERR_INVALID_ARG;
    if (index >= batch->sent) return batch->stopped ? batch->stopped : MESH_ERR_BUSY;
    m3_repair_confirmation_t *record = &batch->receipts[index];
    if (memcmp(record->request_id, receiver->request_id, sizeof(record->request_id)))
        return MESH_ERR_CONFLICT;
    if (record->confirmed) return MESH_ERR_ALREADY_EXISTS;
    const m3_repair_action_v1_t action = batch->actions[index];
    int rc = m3_chunk_stream_received_placement_v1(receiver, batch->manifest, action.chunk_index,
        batch->stores->node_ids[action.target_store_index], out);
    if (rc == MESH_OK) {
        record->confirmed = true;
        ++batch->confirmed;
    }
    return rc;
}

int m3_repair_batch_cancel_v1(m3_repair_batch_v1_t *batch, uint16_t reason) {
    if (!batch || !batch->manifest) return MESH_ERR_INVALID_ARG;
    if (batch->confirmed == batch->count) return MESH_OK;
    if (!batch->stopped) batch->stopped = MESH_ERR_CLOSED;
    if (batch->sender.state != M3_CHUNK_SENDER_EMPTY)
        return m3_chunk_stream_sender_cancel_v1(&batch->sender, reason);
    return MESH_OK;
}

int m3_repair_batch_destroy_v1(m3_repair_batch_v1_t *batch) {
    if (!batch) return MESH_ERR_INVALID_ARG;
    if (batch->sender.state != M3_CHUNK_SENDER_EMPTY ||
        (!batch->stopped && batch->confirmed != batch->count)) return MESH_ERR_BUSY;
    free(batch->receipts);
    *batch = (m3_repair_batch_v1_t){0};
    return MESH_OK;
}
