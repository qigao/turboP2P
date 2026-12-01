#include "m3_chunk_store.h"
#include "m3_namespace_raft_adapter.h"
#include "m3_object_manifest.h"

#include "tinytest.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <file/fs.h>
#include <threads/threads.h>
#include <stdlib.h>
#include <string.h>

enum {
  FIRST_VOTER = 1,
  SECOND_VOTER = 2,
  THIRD_VOTER = 3,
  VOTER_COUNT = 3,
  ELECTION_TICKS = 3,
  HEARTBEAT_TICKS = 1,
  MESSAGE_CAPACITY = 32,
  DELIVERY_LIMIT = 128,
  CATCH_UP_ROUNDS = 8,
  NAMESPACE_CAPACITY = 4,
  MANIFEST_CAPACITY = 512,
  WAL_CAPACITY = 16,
  WAL_SEGMENTS = 4,
  WAL_TRANSACTION_BYTES = 8 * 1024,
  SNAPSHOT_CAPACITY = 4096,
  READ_DEADLINE_MS = 500
};

static const tr_raft_node_id_t voters[] = {FIRST_VOTER, SECOND_VOTER, THIRD_VOTER};
static const char *const wal_names[] = {"raft-one", "raft-two", "raft-three"};
static const uint8_t bucket[] = "objects", key[] = "head";
static const m3_namespace_lookup_request_v1_t lookup_request = {
    .tenant_id = {9u}, .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
    .object_key = key, .object_key_size = sizeof(key) - 1u, .require_linearizable = 1u};

typedef struct {
  uint8_t *bytes;
  size_t size;
} manifest_bytes_t;

typedef struct {
  size_t calls;
  m3_namespace_lookup_result_t result;
  bool has_response;
  bool linearizable;
  uint64_t applied_index;
  size_t manifest_size;
  uint8_t manifest_bytes[MANIFEST_CAPACITY];
} lookup_capture_t;

typedef struct {
  m3_namespace_local_store_v1_t store;
  m3_namespace_raft_adapter_v1_t *adapter;
  char wal_prefix[SALTS_FS_MAX_PATH];
} cluster_node_t;

typedef struct {
  cluster_node_t nodes[VOTER_COUNT];
  tr_raft_message_t messages[MESSAGE_CAPACITY];
  size_t head, count;
  tr_raft_node_id_t isolated;
  char *directory;
  manifest_bytes_t original, updated, replacement;
  lookup_capture_t read;
} cluster_t;

static int enqueue_message(void *context, const tr_raft_message_t *message) {
  cluster_t *cluster = context;
  if (message->from < FIRST_VOTER || message->from > THIRD_VOTER ||
      message->to < FIRST_VOTER || message->to > THIRD_VOTER)
    return SALTS_EINVAL;
  /* Loss models a partition or an offline follower. Delivery never reenters a sender. */
  if (message->from == cluster->isolated || message->to == cluster->isolated ||
      !cluster->nodes[message->to - 1u].adapter)
    return SALTS_OK;
  if (cluster->count == MESSAGE_CAPACITY)
    return SALTS_ENOSPC;
  const size_t tail = (cluster->head + cluster->count) % MESSAGE_CAPACITY;
  cluster->messages[tail] = *message;
  ++cluster->count;
  return SALTS_OK;
}

static tr_raft_service_t *node_service(cluster_node_t *node) {
  tr_raft_service_t *service = m3_namespace_raft_adapter_service_v1(node->adapter);
  check_not_null(service);
  return service;
}

static uint32_t election_timeout(tr_raft_node_id_t id) {
  return ELECTION_TICKS + (uint32_t)(id - 1u);
}

static void node_open(cluster_t *cluster, tr_raft_node_id_t id, bool create) {
  cluster_node_t *node = &cluster->nodes[id - 1u];
  const m3_namespace_raft_wal_config_v1_t config = {
      .wal = {.path_prefix = node->wal_prefix,
          .segment_bytes = TR_RAFT_WAL_MIN_SEGMENT_BYTES,
          .max_transaction_bytes = WAL_TRANSACTION_BYTES, .max_live_segments = WAL_SEGMENTS,
          .max_log_entries = WAL_CAPACITY, .max_snapshot_bytes = SNAPSHOT_CAPACITY,
          .create_if_missing = create},
      .core = {.self_id = id, .voters = voters, .voter_count = VOTER_COUNT,
          .heartbeat_ticks = HEARTBEAT_TICKS, .election_min_ticks = ELECTION_TICKS,
          .election_max_ticks = ELECTION_TICKS + VOTER_COUNT - 1u,
          .initial_election_timeout_ticks = election_timeout(id), .max_log_entries = WAL_CAPACITY},
      .transport = {.context = cluster, .enqueue = enqueue_message},
      .max_pending_reads = 4u};
  check_equal(m3_namespace_local_store_init_v1(&node->store, NAMESPACE_CAPACITY,
      32u, 64u, MANIFEST_CAPACITY, 1024u, 4u), M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_raft_adapter_open_wal_v1(&config, &node->store, &node->adapter),
      SALTS_OK);
}

static int node_close(cluster_node_t *node) {
  const int result = m3_namespace_raft_adapter_close_v1(&node->adapter);
  m3_namespace_local_store_destroy_v1(&node->store);
  return result;
}

static void drain_messages(cluster_t *cluster) {
  for (size_t delivered = 0u; cluster->count && delivered < DELIVERY_LIMIT; ++delivered) {
    const tr_raft_message_t message = cluster->messages[cluster->head];
    cluster->head = (cluster->head + 1u) % MESSAGE_CAPACITY;
    --cluster->count;
    check_equal(tr_raft_service_step(node_service(&cluster->nodes[message.to - 1u]), &message),
        SALTS_OK);
  }
  check_equal(cluster->count, 0u);
}

static void tick(cluster_t *cluster, tr_raft_node_id_t id, uint32_t elapsed_ticks) {
  const tr_raft_tick_t advance = {
      .elapsed_ticks = elapsed_ticks, .next_election_timeout_ticks = election_timeout(id)};
  check_equal(tr_raft_service_tick(node_service(&cluster->nodes[id - 1u]), &advance), SALTS_OK);
  drain_messages(cluster);
}

static tr_raft_status_t node_status(cluster_node_t *node) {
  tr_raft_service_status_t status;
  check_equal(tr_raft_service_status(node_service(node), &status), SALTS_OK);
  return status.core;
}

static manifest_bytes_t make_manifest(uint8_t value) {
  m3_chunk_cid_v1_t cid;
  check_equal(m3_chunk_cid_calculate_v1(&value, sizeof(value), &cid), M3_CHUNK_STORE_OK);
  const m3_object_manifest_v1_t manifest = {
      .version = M3_OBJECT_MANIFEST_VERSION, .object_cid = cid, .chunks = &cid, .chunk_count = 1u};
  manifest_bytes_t encoded = {0};
  check_equal(m3_object_manifest_encode_v1(&manifest, 1024u, 4u, &encoded.bytes, &encoded.size),
      M3_OBJECT_MANIFEST_OK);
  return encoded;
}

static tr_raft_operation_status_t propose_put(cluster_node_t *node, uint64_t command_id,
    const manifest_bytes_t *manifest) {
  const m3_namespace_raft_command_v1_t command = {
      .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u},
      .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
      .object_key = key, .object_key_size = sizeof(key) - 1u,
      .manifest_bytes = manifest->bytes, .manifest_size = manifest->size};
  tr_raft_operation_status_t receipt;
  check_equal(m3_namespace_raft_propose_v1(node->adapter, command_id, &command, &receipt), SALTS_OK);
  check_equal(receipt.state, TR_RAFT_OPERATION_PENDING);
  check_greater(receipt.index, receipt.commit_index);
  return receipt;
}

static void capture_lookup(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
  lookup_capture_t *capture = context;
  ++capture->calls;
  capture->result = result;
  capture->has_response = response != NULL;
  if (response) {
    capture->linearizable = response->linearizable;
    capture->applied_index = response->applied_index;
    capture->manifest_size = response->manifest_size;
    if (response->manifest_bytes && response->manifest_size <= sizeof(capture->manifest_bytes))
      memcpy(capture->manifest_bytes, response->manifest_bytes, response->manifest_size);
  }
}

static void check_lookup(const lookup_capture_t *capture, uint64_t index,
    const manifest_bytes_t *manifest) {
  check_equal(capture->calls, 1u);
  check_equal(capture->result, M3_NAMESPACE_LOOKUP_OK);
  check_true(capture->has_response);
  check_true(capture->linearizable);
  check_equal(capture->applied_index, index);
  check_equal(capture->manifest_size, manifest->size);
  check_equal(capture->manifest_bytes, manifest->bytes, manifest->size);
}

static void check_committed(cluster_node_t *node, uint64_t index,
    const manifest_bytes_t *manifest) {
  const tr_raft_status_t status = node_status(node);
  check_equal(status.commit_index, index);
  check_equal(status.applied_index, index);
  lookup_capture_t capture = {0};
  check_equal(m3_namespace_local_store_lookup_at_least_v1(&node->store, index,
      &lookup_request, capture_lookup, &capture), M3_NAMESPACE_LOOKUP_OK);
  check_lookup(&capture, index, manifest);
}

static void wait_for_catch_up(cluster_t *cluster, tr_raft_node_id_t leader,
    cluster_node_t *follower, uint64_t index) {
  for (size_t round = 0u; follower->store.applied_index < index && round < CATCH_UP_ROUNDS; ++round)
    tick(cluster, leader, HEARTBEAT_TICKS);
}

static uint64_t elect_and_commit(cluster_t *cluster) {
  tick(cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
  cluster_node_t *leader = &cluster->nodes[FIRST_VOTER - 1u];
  check_equal(node_status(leader).role, TR_RAFT_LEADER);
  const tr_raft_operation_status_t receipt = propose_put(leader, 1u, &cluster->original);
  drain_messages(cluster);
  tick(cluster, FIRST_VOTER, HEARTBEAT_TICKS);
  for (size_t i = 0u; i < VOTER_COUNT; ++i)
    check_committed(&cluster->nodes[i], receipt.index, &cluster->original);
  return receipt.index;
}

static void check_read_poll(cluster_node_t *node, size_t expected) {
  size_t completed = 0u;
  check_equal(m3_namespace_raft_adapter_poll_v1(node->adapter, &completed), SALTS_OK);
  check_equal(completed, expected);
}

static void wait_for_deadline(uint64_t deadline) {
  for (uint64_t now = monotonic_ms(); now < deadline; now = monotonic_ms()) {
    check_true(now != 0u);
    sleep_ms((uint32_t)(deadline - now));
  }
}

spec("M3 namespace across three TurboRaft WAL voters") {
  static cluster_t cluster;

  before_each() {
    cluster = (cluster_t){0};
    cluster.directory = tt_make_temp_dir("m3-raft-cluster");
    check_not_null(cluster.directory);
    for (size_t i = 0u; i < VOTER_COUNT; ++i) {
      cluster_node_t *node = &cluster.nodes[i];
      check_equal(fs_path_join(node->wal_prefix, sizeof(node->wal_prefix),
          cluster.directory, wal_names[i]), SALTS_OK);
      node_open(&cluster, voters[i], true);
    }
    cluster.original = make_manifest(0x31u);
    cluster.updated = make_manifest(0x32u);
  }

  after_each() {
    int close_result = SALTS_OK;
    for (size_t i = 0u; i < VOTER_COUNT; ++i) {
      const int result = node_close(&cluster.nodes[i]);
      if (close_result == SALTS_OK)
        close_result = result;
    }
    m3_object_manifest_bytes_free_v1(cluster.original.bytes);
    m3_object_manifest_bytes_free_v1(cluster.updated.bytes);
    m3_object_manifest_bytes_free_v1(cluster.replacement.bytes);
    int remove_result = 0;
    if (cluster.directory) {
      remove_result = tt_remove_tree(cluster.directory);
      free(cluster.directory);
    }
    check_equal(close_result, SALTS_OK);
    check_equal(remove_result, 0);
  }

  it("commits with a majority and persists a restarted follower's catch-up") {
    const uint64_t original_index = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    cluster_node_t *follower = &cluster.nodes[THIRD_VOTER - 1u];
    check_equal(node_close(follower), SALTS_OK);

    const tr_raft_operation_status_t receipt = propose_put(leader, 2u, &cluster.updated);
    check_equal(receipt.commit_index, original_index);
    check_committed(leader, original_index, &cluster.original);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, receipt.index, &cluster.updated);
    check_committed(&cluster.nodes[SECOND_VOTER - 1u], receipt.index, &cluster.updated);

    node_open(&cluster, THIRD_VOTER, false);
    check_committed(follower, original_index, &cluster.original);
    wait_for_catch_up(&cluster, FIRST_VOTER, follower, receipt.index);
    check_committed(follower, receipt.index, &cluster.updated);

    check_equal(node_close(follower), SALTS_OK);
    node_open(&cluster, THIRD_VOTER, false);
    check_committed(follower, receipt.index, &cluster.updated);
  }

  it("fences an isolated leader's read and write through failover") {
    const uint64_t original_index = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    const m3_namespace_lookup_adapter_v1_t lookup =
        m3_namespace_raft_lookup_adapter_v1(leader->adapter);

    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &cluster.read),
        M3_NAMESPACE_LOOKUP_OK);
    check_read_poll(leader, 0u);
    check_equal(cluster.read.calls, 0u);
    drain_messages(&cluster);
    check_read_poll(leader, 1u);
    check_lookup(&cluster.read, original_index, &cluster.original);

    cluster.isolated = FIRST_VOTER;
    const tr_raft_operation_status_t receipt = propose_put(leader, 2u, &cluster.updated);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, original_index, &cluster.original);
    lookup_capture_t uncommitted = {0};
    check_equal(m3_namespace_local_store_lookup_at_least_v1(&leader->store, receipt.index,
        &lookup_request, capture_lookup, &uncommitted), M3_NAMESPACE_LOOKUP_STALE);
    check_equal(uncommitted.calls, 0u);

    cluster.read = (lookup_capture_t){0};
    m3_namespace_lookup_request_v1_t timed = lookup_request;
    const uint64_t now = monotonic_ms();
    check_greater(now, 0u);
    timed.deadline_ms = now + READ_DEADLINE_MS;
    check_equal(lookup.start(lookup.context, &timed, capture_lookup, &cluster.read),
        M3_NAMESPACE_LOOKUP_OK);
    check_read_poll(leader, 0u);
    check_equal(cluster.read.calls, 0u);
    wait_for_deadline(timed.deadline_ms);
    check_read_poll(leader, 1u);
    check_equal(cluster.read.calls, 1u);
    check_equal(cluster.read.result, M3_NAMESPACE_LOOKUP_TIMEOUT);
    check_false(cluster.read.has_response);
    check_read_poll(leader, 0u);

    tick(&cluster, SECOND_VOTER, election_timeout(SECOND_VOTER));
    cluster_node_t *new_leader = &cluster.nodes[SECOND_VOTER - 1u];
    check_equal(node_status(new_leader).role, TR_RAFT_LEADER);
    cluster.replacement = make_manifest(0x33u);
    const tr_raft_operation_status_t replacement = propose_put(new_leader, 3u, &cluster.replacement);
    check_greater(replacement.term, receipt.term);
    check_equal(replacement.index, receipt.index);
    drain_messages(&cluster);
    tick(&cluster, SECOND_VOTER, HEARTBEAT_TICKS);
    check_committed(new_leader, replacement.index, &cluster.replacement);
    check_committed(&cluster.nodes[THIRD_VOTER - 1u], replacement.index, &cluster.replacement);
    check_committed(leader, original_index, &cluster.original);

    cluster.isolated = 0u;
    wait_for_catch_up(&cluster, SECOND_VOTER, leader, replacement.index);
    check_equal(node_status(leader).role, TR_RAFT_FOLLOWER);
    check_committed(leader, replacement.index, &cluster.replacement);
    tr_raft_operation_status_t superseded;
    check_equal(tr_raft_service_operation_status(node_service(leader),
        receipt.term, receipt.index, &superseded), SALTS_OK);
    check_equal(superseded.state, TR_RAFT_OPERATION_LOST);
    check_read_poll(leader, 0u);
    check_equal(cluster.read.calls, 1u);
  }
}
