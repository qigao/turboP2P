#include "m3_repair.h"

#include <stdlib.h>
#include <string.h>

m3_repair_result_t m3_repair_plan_v1(
    m3_gateway_datapane_v1_t *datapane, const m3_object_manifest_v2_t *manifest,
    size_t target_replicas, m3_repair_action_v1_t *out_actions,
    size_t action_capacity, size_t *out_action_count) {
  m3_repair_stores_v1_t stores = {0};
  _Static_assert(M3_GATEWAY_DATAPANE_MAX_STORES <= M3_REPAIR_MAX_STORES,
                 "repair must accommodate all registered gateway stores");
  if (out_action_count)
    *out_action_count = 0u;
  if (!datapane || datapane->store_count > M3_GATEWAY_DATAPANE_MAX_STORES)
    return M3_REPAIR_INVALID_ARG;
  stores.count = datapane->store_count;
  for (size_t s = 0u; s < stores.count; ++s)
    stores.node_ids[s] = datapane->stores[s].node_id;
  return m3_repair_plan_targets_v1(manifest, &stores, target_replicas,
                                   out_actions, action_capacity, out_action_count);
}

m3_repair_result_t m3_repair_execute_v1(
    m3_gateway_datapane_v1_t *datapane, const m3_object_manifest_v2_t *manifest,
    size_t target_replicas, uint64_t now_ms,
    m3_object_manifest_owned_v2_t *out_updated) {
  m3_repair_action_v1_t actions[M3_GATEWAY_DATAPANE_MAX_STORES *
                                M3_GATEWAY_DATAPANE_MAX_STORES];
  m3_object_manifest_owned_v2_t updated = {0};
  m3_repair_result_t result;
  size_t action_count = 0u;
  size_t capacity;
  size_t added = 0u;

  if (!out_updated)
    return M3_REPAIR_INVALID_ARG;
  memset(out_updated, 0, sizeof(*out_updated));
  result = m3_repair_plan_v1(
      datapane, manifest, target_replicas, actions,
      M3_GATEWAY_DATAPANE_MAX_STORES * M3_GATEWAY_DATAPANE_MAX_STORES,
      &action_count);
  if (result != M3_REPAIR_OK)
    return result;

  updated.manifest.version = M3_OBJECT_MANIFEST_VERSION_2;
  updated.manifest.object_cid = manifest->object_cid;
  updated.manifest.chunk_count = manifest->chunk_count;
  if (manifest->chunk_count > 0u) {
    updated.owned_chunks = (m3_chunk_cid_v1_t *)malloc(
        manifest->chunk_count * sizeof(*updated.owned_chunks));
    if (!updated.owned_chunks)
      return M3_REPAIR_RESOURCE_EXHAUSTED;
    memcpy(updated.owned_chunks, manifest->chunks,
           manifest->chunk_count * sizeof(*updated.owned_chunks));
  }
  updated.manifest.chunks = updated.owned_chunks;

  capacity = manifest->placement_count + action_count;
  if (capacity > 0u) {
    updated.owned_placements = (m3_object_manifest_placement_v1_t *)malloc(
        capacity * sizeof(*updated.owned_placements));
    if (!updated.owned_placements) {
      m3_object_manifest_owned_destroy_v2(&updated);
      return M3_REPAIR_RESOURCE_EXHAUSTED;
    }
    if (manifest->placement_count > 0u) {
      memcpy(updated.owned_placements, manifest->placements,
             manifest->placement_count * sizeof(*updated.owned_placements));
    }
  }
  updated.manifest.placements = updated.owned_placements;
  updated.manifest.placement_count = manifest->placement_count;

  for (size_t a = 0u; a < action_count; a++) {
    const m3_chunk_cid_v1_t *cid = &manifest->chunks[actions[a].chunk_index];
    m3_gateway_datapane_store_v1_t *target =
        &datapane->stores[actions[a].target_store_index];
    m3_chunk_receipt_v1_t receipt;
    uint8_t *bytes;
    size_t read = 0u;
    m3_gateway_datapane_result_t dp_result;

    if (cid->size > SIZE_MAX)
      continue;
    bytes = (uint8_t *)malloc((size_t)cid->size);
    if (!bytes) {
      m3_object_manifest_owned_destroy_v2(&updated);
      return M3_REPAIR_RESOURCE_EXHAUSTED;
    }
    dp_result = m3_gateway_datapane_read_chunk_v1(
        datapane, manifest, actions[a].chunk_index, cid, 0u, (size_t)cid->size,
        now_ms, bytes, &read);
    if (dp_result != M3_GATEWAY_DATAPANE_OK || read != (size_t)cid->size) {
      free(bytes);
      m3_object_manifest_owned_destroy_v2(&updated);
      return M3_REPAIR_NOT_AVAILABLE;
    }
    dp_result = m3_gateway_datapane_put_chunk_v1(
        datapane, actions[a].target_store_index, cid, bytes, (size_t)cid->size,
        now_ms, &receipt);
    free(bytes);
    if (dp_result != M3_GATEWAY_DATAPANE_OK) {
      m3_object_manifest_owned_destroy_v2(&updated);
      return M3_REPAIR_NOT_AVAILABLE;
    }
    {
      m3_object_manifest_placement_v1_t *p =
          &updated.owned_placements[updated.manifest.placement_count + added];

      p->chunk_index = (uint32_t)actions[a].chunk_index;
      memcpy(p->store_node_id, target->node_id, sizeof(p->store_node_id));
      if (m3_chunk_receipt_digest_v1(&receipt, p->receipt_digest) !=
          M3_CHUNK_RECEIPT_OK) {
        m3_object_manifest_owned_destroy_v2(&updated);
        return M3_REPAIR_INTERNAL;
      }
      added++;
    }
  }
  updated.manifest.placement_count += added;
  *out_updated = updated;
  return M3_REPAIR_OK;
}
