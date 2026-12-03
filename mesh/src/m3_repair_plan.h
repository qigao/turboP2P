#ifndef M3_REPAIR_PLAN_H
#define M3_REPAIR_PLAN_H

#include "m3_object_manifest.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  M3_REPAIR_OK = 0,
  M3_REPAIR_INVALID_ARG = -1,
  M3_REPAIR_NOT_FOUND = -2,
  M3_REPAIR_RESOURCE_EXHAUSTED = -3,
  M3_REPAIR_NOT_AVAILABLE = -4,
  M3_REPAIR_INTERNAL = -5,
} m3_repair_result_t;

/** One backfill action: replicate chunk chunk_index onto target_store_index. */
typedef struct {
  size_t chunk_index;
  size_t target_store_index;
} m3_repair_action_v1_t;

/* The repair owner's ordered list of eligible store identities. Each pointer
 * borrows one M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE-byte ID for this call. */
#define M3_REPAIR_MAX_STORES 8u
typedef struct {
  size_t count;
  const uint8_t *node_ids[M3_REPAIR_MAX_STORES];
} m3_repair_stores_v1_t;

/* Plan additions to a committed V2 manifest by chunk and then store order.
 * Each missing placement requires a distinct eligible target and at least one
 * eligible store with an existing receipt for that chunk. Existing receipts
 * count toward the target. The caller separately authorizes data transfer and
 * verifies durable publication before recording any new placement.
 * Actions are scratch on error. Only a successful call publishes a count. */
m3_repair_result_t m3_repair_plan_targets_v1(
    const m3_object_manifest_v2_t *manifest, const m3_repair_stores_v1_t *stores,
    size_t target_replicas, m3_repair_action_v1_t *actions, size_t capacity,
    size_t *out_count);

/* Plan delivery from an explicit local CAS owner. The borrowed source ID is
 * excluded from destinations. Only existing receipts count toward the target.
 * Dispatch verifies authorization and local bytes before starting each action.
 * Output ordering, capacity and failure semantics match the receipt-based plan. */
m3_repair_result_t m3_repair_plan_local_v1(
    const m3_object_manifest_v2_t *manifest, const m3_repair_stores_v1_t *stores,
    const uint8_t local_source_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    size_t target_replicas, m3_repair_action_v1_t *actions, size_t capacity,
    size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif
