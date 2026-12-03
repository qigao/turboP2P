#include <tinytest.h>

#include "m3_repair_plan.h"

static const uint8_t nodes[][M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE] = {{1}, {2}, {3}, {4}};
static const m3_repair_stores_v1_t stores = {
    .count = 3u, .node_ids = {nodes[0], nodes[1], nodes[2]}};
static const m3_chunk_cid_v1_t chunks[] = {
    {.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256, .size = 1u, .digest = {5}},
    {.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256, .size = 1u, .digest = {6}}};
static const m3_object_manifest_placement_v1_t placements[] = {
    {.chunk_index = 1u, .store_node_id = {1}, .receipt_digest = {7}},
    {.chunk_index = 0u, .store_node_id = {2}, .receipt_digest = {8}}};
static const m3_object_manifest_v2_t manifest = {
    .version = M3_OBJECT_MANIFEST_VERSION_2,
    .object_cid = {.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,
                   .size = 2u, .digest = {9}},
    .chunks = chunks, .chunk_count = 2u, .placements = placements, .placement_count = 2u};

spec("Object replica repair planning") {
  it("assigns two distinct new stores per chunk in registration order") {
    m3_repair_action_v1_t actions[4];
    size_t count = 0;
    check_equal(m3_repair_plan_targets_v1(&manifest, &stores, 3u, actions, 4u, &count),
                M3_REPAIR_OK);
    check_equal(count, 4u);
    const size_t targets[] = {0u, 2u, 1u, 2u};
    for (size_t i = 0; i < count; ++i) {
      check_equal(actions[i].chunk_index, i / 2u);
      check_equal(actions[i].target_store_index, targets[i]);
    }
  }

  it("returns an empty plan when recorded placements meet the target") {
    size_t count = 1;
    check_equal(m3_repair_plan_targets_v1(&manifest, &stores, 1u, NULL, 0u, &count),
                M3_REPAIR_OK);
    check_equal(count, 0u);
  }

  it("keeps existing receipts for stores outside the candidate list") {
    const m3_object_manifest_placement_v1_t recorded[] = {
        placements[0], placements[1],
        {.chunk_index = 0u, .store_node_id = {4}, .receipt_digest = {10}},
        {.chunk_index = 1u, .store_node_id = {4}, .receipt_digest = {11}}};
    m3_object_manifest_v2_t current = manifest;
    current.placements = recorded;
    current.placement_count = 4u;
    m3_repair_action_v1_t actions[2];
    size_t count = 0;
    check_equal(m3_repair_plan_targets_v1(&current, &stores, 3u, actions, 2u, &count),
                M3_REPAIR_OK);
    check_equal(count, 2u);
    check_equal(actions[0].target_store_index, 0u);
    check_equal(actions[1].target_store_index, 1u);
  }

  it("reports no source for a nonempty manifest without placement evidence") {
    m3_object_manifest_v2_t unplaced = manifest;
    unplaced.placements = NULL;
    unplaced.placement_count = 0u;
    size_t count = 42;
    check_equal(m3_repair_plan_targets_v1(&unplaced, &stores, 2u, NULL, 0u, &count),
                M3_REPAIR_NOT_AVAILABLE);
    check_equal(count, 0u);
  }

  it("plans from an explicit local source without treating it as a stored replica") {
    m3_object_manifest_v2_t current = manifest;
    current.placements = &placements[1];
    current.placement_count = 1u;
    m3_repair_action_v1_t actions[3];
    size_t count = 0u;
    check_equal(m3_repair_plan_local_v1(&current, &stores, nodes[0], 2u, actions, 3u, &count), M3_REPAIR_OK);
    check_equal(count, 3u);
    check_equal(actions[0].chunk_index, 0u);
    check_equal(actions[0].target_store_index, 2u);
    check_equal(actions[1].chunk_index, 1u);
    check_equal(actions[1].target_store_index, 1u);
    check_equal(actions[2].target_store_index, 2u);
    check_equal(m3_repair_plan_local_v1(&current, &stores, nodes[0], 3u, actions, 3u, &count),
                M3_REPAIR_NOT_AVAILABLE);
    check_equal(count, 0u);
    /* A source can also be outside the destination list. */
    check_equal(m3_repair_plan_local_v1(&current, &stores, nodes[3], 2u, actions, 3u, &count), M3_REPAIR_OK);
    check_equal(count, 3u);
    check_equal(actions[0].target_store_index, 0u);
    const uint8_t zero[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE] = {0};
    check_equal(m3_repair_plan_local_v1(&current, &stores, zero, 2u, actions, 3u, &count),
                M3_REPAIR_INVALID_ARG);
    check_equal(count, 0u);
  }

  it("requires an eligible source and enough distinct destinations") {
    m3_repair_action_v1_t actions[4];
    size_t count = 42;
    m3_repair_stores_v1_t eligible = stores;
    eligible.node_ids[0] = nodes[3];
    check_equal(m3_repair_plan_targets_v1(&manifest, &eligible, 3u, actions, 4u, &count),
                M3_REPAIR_NOT_AVAILABLE);
    check_equal(count, 0u);
    check_equal(m3_repair_plan_targets_v1(&manifest, &stores, 4u, actions, 4u, &count),
                M3_REPAIR_NOT_AVAILABLE);
    check_equal(count, 0u);
  }

  it("requires room for the complete plan") {
    m3_repair_action_v1_t actions[4] = {[3] = {.chunk_index = 99u}};
    size_t count = 42;
    check_equal(m3_repair_plan_targets_v1(&manifest, &stores, 3u, actions, 3u, &count),
                M3_REPAIR_RESOURCE_EXHAUSTED);
    check_equal(count, 0u);
    check_equal(actions[3].chunk_index, 99u);
  }

  it("rejects duplicate candidate identities and duplicate manifest placements") {
    size_t count = 42;
    m3_repair_stores_v1_t duplicate = stores;
    duplicate.node_ids[2] = nodes[0];
    check_equal(m3_repair_plan_targets_v1(&manifest, &duplicate, 1u, NULL, 0u, &count),
                M3_REPAIR_INVALID_ARG);
    check_equal(count, 0u);
    m3_object_manifest_v2_t invalid = manifest;
    const m3_object_manifest_placement_v1_t repeated[] = {placements[0], placements[0]};
    invalid.placements = repeated;
    check_equal(m3_repair_plan_targets_v1(&invalid, &stores, 1u, NULL, 0u, &count),
                M3_REPAIR_INVALID_ARG);
    check_equal(count, 0u);
  }
}
