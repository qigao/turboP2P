#include "m3_repair_remote.h"

#include <core/clock.h>
#include <stdbool.h>
#include <string.h>

int m3_repair_remote_prepare_v1(const m3_object_manifest_v2_t *manifest,
    const m3_repair_stores_v1_t *stores, size_t source_index, m3_repair_action_v1_t action,
    const mesh_stream_bind_claims_v1_t *acquisition, uint64_t delivery_ttl_ms,
    m3_repair_remote_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_repair_remote_v1_t){0};
    if (!manifest || !stores || stores->count > M3_REPAIR_MAX_STORES || source_index >= stores->count ||
        action.target_store_index >= stores->count || !stores->node_ids[source_index] ||
        !stores->node_ids[action.target_store_index] || action.chunk_index >= manifest->chunk_count ||
        m3_object_manifest_validate_v2(manifest, UINT64_MAX, UINT32_MAX, SIZE_MAX) != M3_OBJECT_MANIFEST_OK)
        return MESH_ERR_INVALID_ARG;
    m3_repair_remote_v1_t repair = {.chunk_index = (uint32_t)action.chunk_index};
    if (!mesh_stream_bind_service_claim_v1(acquisition, &repair.data_claim)) return MESH_ERR_INVALID_ARG;
    const uint8_t *source = stores->node_ids[source_index], *target = stores->node_ids[action.target_store_index];
    if (memcmp(source, acquisition->initiator_node_id, sizeof(acquisition->initiator_node_id)) ||
        memcmp(target, acquisition->responder_node_id, sizeof(acquisition->responder_node_id)) ||
        !memcmp(source, target, M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE)) return MESH_ERR_UNAUTHORIZED;
    bool recorded = false;
    for (size_t i = 0; i < manifest->placement_count; ++i) {
        const m3_object_manifest_placement_v1_t *p = &manifest->placements[i];
        if (p->chunk_index != action.chunk_index) continue;
        if (!memcmp(p->store_node_id, target, sizeof(p->store_node_id))) return MESH_ERR_ALREADY_EXISTS;
        if (!memcmp(p->store_node_id, source, sizeof(p->store_node_id))) recorded = true;
    }
    if (!recorded) return MESH_ERR_NOT_FOUND;
    repair.request.cid = manifest->chunks[action.chunk_index];
    repair.request.delivery = (mesh_stream_mgmt_ticket_request_v1_t){.service = acquisition->service,
        .stream_epoch = acquisition->stream_epoch, .admission_generation = acquisition->admission_generation,
        .ttl_ms = delivery_ttl_ms};
    memcpy(repair.request.delivery.stream_id, acquisition->stream_id, sizeof(acquisition->stream_id));
    mesh_service_claim_v1_t pull;
    int rc = m3_chunk_pull_claim_v1(&repair.data_claim, &repair.request, &pull);
    if (rc != MESH_OK) return rc;
    rc = m3_chunk_stream_receipt_request_id_v1(acquisition, repair.request_id);
    if (rc == MESH_OK) *out = repair;
    return rc;
}

m3_chunk_receipt_result_t m3_repair_remote_placement_v1(const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt, uint64_t max_age_ms, m3_object_manifest_placement_v1_t *out) {
    if (!out) return M3_CHUNK_RECEIPT_INVALID_ARG;
    *out = (m3_object_manifest_placement_v1_t){0};
    if (!repair || !receipt || !max_age_ms) return M3_CHUNK_RECEIPT_INVALID_ARG;
    m3_chunk_receipt_result_t rc = m3_chunk_receipt_verify_v1(repair->data_claim.responder_principal_key, receipt);
    if (rc != M3_CHUNK_RECEIPT_OK) return rc;
    rc = m3_chunk_receipt_check_binding_v1(receipt, repair->data_claim.responder_node_id,
        &repair->request.cid, repair->request_id, realtime_ms(), max_age_ms);
    if (rc != M3_CHUNK_RECEIPT_OK) return rc;
    rc = m3_chunk_receipt_digest_v1(receipt, out->receipt_digest);
    if (rc == M3_CHUNK_RECEIPT_OK) {
        out->chunk_index = repair->chunk_index;
        memcpy(out->store_node_id, receipt->store_node_id, sizeof(out->store_node_id));
    }
    return rc;
}
