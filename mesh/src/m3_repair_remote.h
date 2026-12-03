#ifndef M3_REPAIR_REMOTE_H
#define M3_REPAIR_REMOTE_H

#include "m3_object_pull_client.h"
#include "m3_repair_plan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Trusted, process-local description of a single remote-source repair.
 * Prepare independently from the pinned namespace manifest and provisioned
 * data acquisition. Use a distinct acquisition per action, including repeated
 * CIDs. Keep this value unchanged until receipt verification. */
typedef struct {
    uint32_t chunk_index;
    mesh_service_claim_v1_t data_claim;
    m3_chunk_pull_request_v1_t request;
    uuid_t request_id;
} m3_repair_remote_v1_t;

/* Select the eligible recorded source and planned new target for one chunk.
 * Copies all needed data. The source's placement is a location hint. Both
 * endpoints must separately grant the exact request and data response. */
int m3_repair_remote_prepare_v1(const m3_object_manifest_v2_t *manifest,
    const m3_repair_stores_v1_t *stores, size_t source_index, m3_repair_action_v1_t action,
    const mesh_stream_bind_claims_v1_t *acquisition, uint64_t delivery_ttl_ms,
    m3_repair_remote_v1_t *out);

/* Start on the destination CAS owner's Pull registry. Supply the original
 * destination-local generations of both grants. A successful start returns
 * the normal Pull handle and borrows the zero-initialized task and CAS until
 * drain and release. Rejection leaves the task empty and clears out. */
int m3_repair_remote_start_v1(m3_object_pull_client_registry_v1_t *registry,
    m3_object_transfer_v1_t *task, m3_chunk_store_v1_t *destination, const m3_repair_remote_v1_t *repair,
    uint64_t data_grant, uint64_t pull_grant, const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *stream, uint64_t deadline_ms,
    m3_object_pull_client_handle_v1_t *out);

/* The authorized metadata owner checks the target's signed evidence against
 * its original repair, with a nonzero age limit. On success out is suitable
 * for guarded namespace publication against the original name and version. */
m3_chunk_receipt_result_t m3_repair_remote_placement_v1(const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt, uint64_t max_age_ms, m3_object_manifest_placement_v1_t *out);

#ifdef __cplusplus
}
#endif
#endif
