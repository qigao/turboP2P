#include "m3_repair_plan.h"

#include <stdbool.h>
#include <string.h>

static bool stores_valid(const m3_repair_stores_v1_t *stores) {
  static const uint8_t zero_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE] = {0};
  if (!stores || !stores->count || stores->count > M3_REPAIR_MAX_STORES)
    return false;
  for (size_t s = 0; s < stores->count; ++s) {
    if (!stores->node_ids[s] || memcmp(stores->node_ids[s], zero_id, sizeof(zero_id)) == 0)
      return false;
    for (size_t i = 0; i < s; ++i)
      if (memcmp(stores->node_ids[i], stores->node_ids[s], sizeof(zero_id)) == 0)
        return false;
  }
  return true;
}

static m3_repair_result_t plan_targets(
    const m3_object_manifest_v2_t *manifest, const m3_repair_stores_v1_t *stores,
    const uint8_t *local_source_id, size_t target_replicas, m3_repair_action_v1_t *actions, size_t capacity,
    size_t *out_count) {
  if (!out_count)
    return M3_REPAIR_INVALID_ARG;
  *out_count = 0;
  if (!target_replicas || (capacity && !actions) || !stores_valid(stores) ||
      m3_object_manifest_validate_v2(manifest, UINT64_MAX, UINT32_MAX, SIZE_MAX) !=
          M3_OBJECT_MANIFEST_OK)
    return M3_REPAIR_INVALID_ARG;

  size_t count = 0;
  for (size_t chunk = 0; chunk < manifest->chunk_count; ++chunk) {
    bool excluded[M3_REPAIR_MAX_STORES] = {false};
    size_t receipts = 0;
    bool has_source = local_source_id != NULL;
    for (size_t i = 0; i < manifest->placement_count; ++i) {
      const m3_object_manifest_placement_v1_t *placement = &manifest->placements[i];
      if (placement->chunk_index != chunk)
        continue;
      ++receipts;
      for (size_t s = 0; s < stores->count; ++s) {
        if (memcmp(placement->store_node_id, stores->node_ids[s],
                   sizeof(placement->store_node_id)) == 0) {
          excluded[s] = true;
          has_source = true;
          break;
        }
      }
    }
    if (receipts >= target_replicas)
      continue;
    size_t missing = target_replicas - receipts;
    size_t available = 0;
    for (size_t s = 0; s < stores->count; ++s) {
      if (local_source_id &&
          memcmp(local_source_id, stores->node_ids[s], M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE) == 0)
        excluded[s] = true;
      if (!excluded[s]) ++available;
    }
    if (!has_source || missing > available)
      return M3_REPAIR_NOT_AVAILABLE;
    if (missing > capacity - count)
      return M3_REPAIR_RESOURCE_EXHAUSTED;
    for (size_t s = 0; s < stores->count && missing; ++s) {
      if (!excluded[s]) {
        actions[count++] = (m3_repair_action_v1_t){.chunk_index = chunk, .target_store_index = s};
        --missing;
      }
    }
  }
  *out_count = count;
  return M3_REPAIR_OK;
}

m3_repair_result_t m3_repair_plan_targets_v1(
    const m3_object_manifest_v2_t *manifest, const m3_repair_stores_v1_t *stores,
    size_t target_replicas, m3_repair_action_v1_t *actions, size_t capacity, size_t *out_count) {
  return plan_targets(manifest, stores, NULL, target_replicas, actions, capacity, out_count);
}

m3_repair_result_t m3_repair_plan_local_v1(
    const m3_object_manifest_v2_t *manifest, const m3_repair_stores_v1_t *stores,
    const uint8_t local_source_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    size_t target_replicas, m3_repair_action_v1_t *actions, size_t capacity, size_t *out_count) {
  static const uint8_t zero_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE] = {0};
  if (!local_source_id || memcmp(local_source_id, zero_id, sizeof(zero_id)) == 0) {
    if (out_count) *out_count = 0u;
    return M3_REPAIR_INVALID_ARG;
  }
  return plan_targets(manifest, stores, local_source_id, target_replicas, actions, capacity, out_count);
}
