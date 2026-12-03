#include "m3_chunk_store.h"
#include "m3_namespace_raft_adapter.h"
#include "m3_object_manifest.h"
#include "m3_raft_tls_link_fixture.h"
#ifdef M3_GATEWAY_TEST_TLS_DIR
#include "m3_raft_gateway_fixture.h"
#endif

#include "tinytest.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <file/fs.h>
#include <threads/threads.h>
#include <turboraft/raft_snapshot_receiver.h>
#include <turboraft/raft_snapshot_sender.h>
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
  m3_namespace_raft_wal_config_v1_t config;
  tr_raft_snapshot_request_t snapshot_requests[VOTER_COUNT];
} cluster_node_t;

typedef struct {
  cluster_node_t nodes[VOTER_COUNT];
  tr_raft_message_t messages[MESSAGE_CAPACITY];
  size_t head, count;
  tr_raft_node_id_t isolated;
  char *directory;
  manifest_bytes_t original, updated, replacement;
  lookup_capture_t read;
  tr_raft_snapshot_sender_t *sender;
  tr_raft_snapshot_receiver_t *receiver;
  raft_link_t link;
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

static int enqueue_snapshot(void *context, const tr_raft_snapshot_request_t *request) {
  cluster_node_t *leader = context;
  if (request->peer_id < FIRST_VOTER || request->peer_id > THIRD_VOTER)
    return SALTS_EINVAL;
  leader->snapshot_requests[request->peer_id - 1u] = *request;
  return SALTS_OK;
}

static void init_store(cluster_node_t *node) {
  check_equal(m3_namespace_local_store_init_v1(&node->store, NAMESPACE_CAPACITY,
      32u, 64u, MANIFEST_CAPACITY, 1024u, 4u), M3_NAMESPACE_LOCAL_OK);
}

static void node_open(cluster_t *cluster, tr_raft_node_id_t id, bool create) {
  cluster_node_t *node = &cluster->nodes[id - 1u];
  const tr_raft_index_t threshold = node->config.snapshot_entry_threshold;
  node->config = (m3_namespace_raft_wal_config_v1_t){
      .wal = {.path_prefix = node->wal_prefix,
          .segment_bytes = TR_RAFT_WAL_MIN_SEGMENT_BYTES,
          .max_transaction_bytes = WAL_TRANSACTION_BYTES, .max_live_segments = WAL_SEGMENTS,
          .max_log_entries = WAL_CAPACITY, .max_snapshot_bytes = SNAPSHOT_CAPACITY,
          .create_if_missing = create},
      .core = {.self_id = id, .voters = voters, .voter_count = VOTER_COUNT,
          .heartbeat_ticks = HEARTBEAT_TICKS, .election_min_ticks = ELECTION_TICKS,
          .election_max_ticks = ELECTION_TICKS + VOTER_COUNT - 1u,
          .initial_election_timeout_ticks = election_timeout(id), .max_log_entries = WAL_CAPACITY},
      .transport = {.context = cluster, .enqueue = enqueue_message,
          .snapshot_context = node, .enqueue_snapshot = enqueue_snapshot},
      .snapshot_entry_threshold = threshold, .max_pending_reads = 4u};
  init_store(node);
  check_equal(m3_namespace_raft_adapter_open_wal_v1(&node->config, &node->store, &node->adapter),
      SALTS_OK);
}

static int activate_follower(void *context, tr_raft_term_t leader_term, tr_raft_index_t index,
    tr_raft_term_t term, const tr_raft_conf_t *membership, const uint8_t *data, size_t size) {
  cluster_node_t *node = context;
  if (node->adapter) return SALTS_EBUSY;
  const m3_namespace_raft_peer_checkpoint_v1_t peer = {
      .leader_term = leader_term, .point = {index, term, *membership}, .bytes = data, .size = size};
  return m3_namespace_raft_adapter_open_peer_checkpoint_v1(
      &node->config, &node->store, &peer, &node->adapter);
}

static int node_close(cluster_node_t *node) {
  const int result = m3_namespace_raft_adapter_close_v1(&node->adapter);
  m3_namespace_local_store_destroy_v1(&node->store);
  return result;
}

static int deliver_messages(cluster_t *cluster) {
  for (size_t delivered = 0u; cluster->count && delivered < DELIVERY_LIMIT; ++delivered) {
    const tr_raft_message_t message = cluster->messages[cluster->head];
    cluster->head = (cluster->head + 1u) % MESSAGE_CAPACITY;
    --cluster->count;
    const tr_raft_message_t *delivered_message = &message;
    if (cluster->link.ends[LINK_LEADER].session &&
        ((message.from == FIRST_VOTER && message.to == THIRD_VOTER) ||
         (message.from == THIRD_VOTER && message.to == FIRST_VOTER))) {
      const tr_raft_transport_payload_t payload = {.group_id = LINK_GROUP,
          .kind = TR_RAFT_WIRE_PAYLOAD_RAFT, .data.raft = message};
      const size_t source = message.from == FIRST_VOTER ? LINK_LEADER : LINK_FOLLOWER;
      delivered_message = &link_deliver(&cluster->link, source, &payload)->data.raft;
    }
    const int result = tr_raft_service_step(node_service(&cluster->nodes[message.to - 1u]), delivered_message);
    if (result != SALTS_OK) return result;
  }
  check_equal(cluster->count, 0u);
  return SALTS_OK;
}

static void drain_messages(cluster_t *cluster) {
  check_equal(deliver_messages(cluster), SALTS_OK);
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

typedef struct {
  m3_namespace_lookup_adapter_v1_t lookup;
  lookup_capture_t original, retry;
  m3_namespace_lookup_result_t admission;
} retry_lookup_t;

static void retry_unavailable_lookup(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
  retry_lookup_t *request = context;
  capture_lookup(result, response, &request->original);
  if (result == M3_NAMESPACE_LOOKUP_UNAVAILABLE)
    request->admission = request->lookup.start(request->lookup.context, &lookup_request,
        capture_lookup, &request->retry);
}

#ifdef M3_GATEWAY_TEST_TLS_DIR
typedef struct {
  tr_raft_service_t *service;
  lookup_capture_t read;
  int snapshot_result;
} checkpoint_read_t;

static void checkpoint_after_read(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
  checkpoint_read_t *checkpoint = context;
  capture_lookup(result, response, &checkpoint->read);
  if (result == M3_NAMESPACE_LOOKUP_OK)
    checkpoint->snapshot_result = tr_raft_service_trigger_snapshot(checkpoint->service);
}
#endif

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

static void transfer_checkpoint(cluster_t *cluster, cluster_node_t *follower,
    const m3_namespace_raft_peer_checkpoint_v1_t *peer, bool corrupt_final) {
  check_equal(tr_raft_snapshot_sender_begin(cluster->sender, peer->leader_term, peer->point.index,
      peer->point.term, &peer->point.configuration, peer->bytes, peer->size), SALTS_OK);
  for (size_t offset = 0u; offset < peer->size;) {
    tr_raft_snapshot_chunk_t chunk;
    check_equal(tr_raft_snapshot_sender_next_chunk(cluster->sender, &chunk), SALTS_OK);
    check_equal(chunk.snapshot_offset, offset);
    check_greater(chunk.data_length, 0u);
    check_true(chunk.data_length <= peer->size - offset);
    offset += chunk.data_length;
    check_equal(chunk.done, offset == peer->size);
    tr_raft_transport_payload_t outgoing = {.group_id = LINK_GROUP,
        .kind = TR_RAFT_WIRE_PAYLOAD_SNAPSHOT_CHUNK, .data.snapshot_chunk = chunk};
    uint8_t damaged[LINK_CHUNK_BYTES];
    if (chunk.done && corrupt_final) {
      check_true(chunk.data_length <= sizeof(damaged));
      memcpy(damaged, chunk.data, chunk.data_length);
      damaged[0] ^= 1u;
      outgoing.data.snapshot_chunk.data = damaged;
    }
    const tr_raft_snapshot_chunk_t *incoming =
        &link_deliver(&cluster->link, LINK_LEADER, &outgoing)->data.snapshot_chunk;
    tr_raft_snapshot_receive_result_t received;
    const bool rejected = chunk.done && corrupt_final;
    check_equal(tr_raft_snapshot_receiver_handle(cluster->receiver, incoming, &received),
        rejected ? SALTS_EPROTO : SALTS_OK);
    check_equal(received.installed, chunk.done && !rejected);
    if (received.installed) {
      check_committed(follower, peer->point.index, &cluster->updated);
      /* Losing the final ACK must not repeat installation. */
      incoming = &link_deliver(&cluster->link, LINK_LEADER, &outgoing)->data.snapshot_chunk;
      check_equal(tr_raft_snapshot_receiver_handle(cluster->receiver, incoming, &received), SALTS_OK);
      check_false(received.installed);
    } else {
      check_null(follower->adapter);
    }
    const tr_raft_transport_payload_t reply = {.group_id = LINK_GROUP,
        .kind = TR_RAFT_WIRE_PAYLOAD_SNAPSHOT_ACK, .data.snapshot_ack = received.ack};
    const tr_raft_snapshot_ack_t *ack =
        &link_deliver(&cluster->link, LINK_FOLLOWER, &reply)->data.snapshot_ack;
    check_equal(ack->accepted, !rejected);
    check_equal(tr_raft_snapshot_sender_acknowledge(cluster->sender, ack), SALTS_OK);
  }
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

static m3_namespace_lookup_response_v1_t read_repair_base(cluster_t *cluster, lookup_capture_t *capture) {
  cluster_node_t *leader = &cluster->nodes[FIRST_VOTER - 1u];
  const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
  *capture = (lookup_capture_t){0};
  check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, capture), M3_NAMESPACE_LOOKUP_OK);
  drain_messages(cluster);
  check_read_poll(leader, 1u);
  check_equal(capture->result, M3_NAMESPACE_LOOKUP_OK);
  check_equal(capture->calls, 1u);
  check_true(capture->has_response && capture->linearizable);
  check_true(capture->manifest_size <= sizeof(capture->manifest_bytes));
  return (m3_namespace_lookup_response_v1_t){.manifest_bytes = capture->manifest_bytes,
      .manifest_size = capture->manifest_size, .linearizable = capture->linearizable,
      .applied_index = capture->applied_index};
}

static void wait_for_deadline(uint64_t deadline) {
  for (uint64_t now = monotonic_ms(); now < deadline; now = monotonic_ms()) {
    check_true(now != 0u);
    sleep_ms((uint32_t)(deadline - now));
  }
}

spec("M3 namespace across three TurboRaft WAL voters") {
  static cluster_t cluster;
#ifdef M3_GATEWAY_TEST_TLS_DIR
  static raft_gateway_fixture_t gateway;
#endif

  before_each() {
    cluster = (cluster_t){0};
#ifdef M3_GATEWAY_TEST_TLS_DIR
    gateway = (raft_gateway_fixture_t){0};
#endif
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
    link_close(&cluster.link);
    tr_raft_snapshot_sender_destroy(cluster.sender);
    tr_raft_snapshot_receiver_destroy(cluster.receiver);
    int close_result = SALTS_OK;
#ifdef M3_GATEWAY_TEST_TLS_DIR
    if (gateway.gateway.config.raft_writer) {
      const int closing = m3_gateway_chttp_close_v1(&gateway.gateway, GATEWAY_TEST_IO_TIMEOUT_MS);
      if (closing == SALTS_EBUSY && gateway.gateway.put_ticket.generation)
        check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_ECANCELED);
      else check_true(closing == SALTS_OK || closing == SALTS_EBUSY);
    }
#endif
    for (size_t i = 0u; i < VOTER_COUNT; ++i) {
      const int result = node_close(&cluster.nodes[i]);
      if (close_result == SALTS_OK)
        close_result = result;
    }
#ifdef M3_GATEWAY_TEST_TLS_DIR
    raft_gateway_close(&gateway);
#endif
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

  it("rejects inapplicable writes before they enter the WAL, including behind an uncommitted PUT") {
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    check_equal(node_close(leader), SALTS_OK);
    leader->config.snapshot_entry_threshold = NAMESPACE_CAPACITY;
    node_open(&cluster, FIRST_VOTER, false);
    uint64_t initial = elect_and_commit(&cluster);
    for (size_t i = 1u; i < NAMESPACE_CAPACITY; ++i) {
      initial = propose_put(leader, 1u + i, &cluster.original).index;
      drain_messages(&cluster);
      tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    }
    check_equal(node_status(leader).log_base_index, initial);
    m3_namespace_raft_command_v1_t command = {
        .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u},
        .bucket = bucket, .bucket_size = sizeof(bucket) - 1u, .object_key = key,
        .object_key_size = sizeof(key) - 1u, .manifest_bytes = cluster.original.bytes,
        .manifest_size = 1u};
    tr_raft_operation_status_t receipt = {0};
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 10u, &command, &receipt), SALTS_EPROTO);
    check_equal(node_status(leader).last_log_index, initial);
    check_equal(cluster.count, 0u);
    check_committed(leader, initial, &cluster.original);

    /* Fill the remaining slots without delivering the replication traffic. */
    uint8_t new_key = 0u;
    command.object_key = &new_key;
    command.object_key_size = 1u;
    command.manifest_size = cluster.original.size;
    for (size_t i = 1u; i < NAMESPACE_CAPACITY; ++i) {
      new_key = (uint8_t)('a' + i);
      check_equal(m3_namespace_raft_propose_v1(leader->adapter, 10u + i, &command, &receipt), SALTS_OK);
      check_equal(receipt.state, TR_RAFT_OPERATION_PENDING);
    }
    const uint64_t full = receipt.index;
    const uint8_t last_key = new_key;
    new_key = 'z';
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 20u, &command, &receipt), SALTS_ENOMEM);
    check_equal(node_status(leader).last_log_index, full);
    check_equal(leader->store.count, 1u);
    check_committed(leader, initial, &cluster.original);

    /* Placement depends on the precise version staged by the pending PUT. */
    new_key = last_key;
    command.type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT;
    command.manifest_bytes = cluster.updated.bytes;
    command.manifest_size = cluster.updated.size;
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 21u, &command, &receipt), SALTS_EPROTO);
    check_equal(node_status(leader).last_log_index, full);
    command.manifest_bytes = cluster.original.bytes;
    command.manifest_size = cluster.original.size;
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 22u, &command, &receipt), SALTS_OK);
    check_committed(leader, initial, &cluster.original);
    command.type = M3_NAMESPACE_RAFT_COMMAND_PUT;
    command.object_key = key;
    command.object_key_size = sizeof(key) - 1u;
    command.manifest_bytes = cluster.updated.bytes;
    command.manifest_size = cluster.updated.size;
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 23u, &command, &receipt), SALTS_EBUSY);
    check_equal(node_status(leader).last_log_index, full + 1u);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    const tr_raft_operation_status_t overwrite = propose_put(leader, 23u, &cluster.updated);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    for (size_t i = 0u; i < VOTER_COUNT; ++i) {
      check_equal(cluster.nodes[i].store.count, (size_t)NAMESPACE_CAPACITY);
      check_committed(&cluster.nodes[i], overwrite.index, &cluster.updated);
    }
    check_equal(node_close(leader), SALTS_OK);
    node_open(&cluster, FIRST_VOTER, false);
    check_committed(leader, overwrite.index, &cluster.updated);
  }

  it("preserves both repairs across a stale writer, quorum application and WAL replay") {
    const uint64_t initial = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    lookup_capture_t capture;
    m3_namespace_lookup_response_v1_t base = read_repair_base(&cluster, &capture);
    check_equal(base.applied_index, initial);
    const m3_object_manifest_placement_v1_t placements[] = {
        {.chunk_index = 0u, .store_node_id = {2u}, .receipt_digest = {22u}},
        {.chunk_index = 0u, .store_node_id = {1u}, .receipt_digest = {11u}}};
    tr_raft_operation_status_t first = {0}, second = {0};
    /* A pending PUT for a different name must allow this repair. */
    const m3_namespace_raft_command_v1_t other = {.type = M3_NAMESPACE_CHANGE_PUT, .tenant_id = {8u},
        .bucket = bucket, .bucket_size = sizeof(bucket) - 1u, .object_key = key,
        .object_key_size = sizeof(key) - 1u, .manifest_bytes = cluster.original.bytes,
        .manifest_size = cluster.original.size};
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 2u, &other, &second), SALTS_OK);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 3u, &lookup_request,
        &base, &placements[0], &first), SALTS_OK);
    check_equal(first.state, TR_RAFT_OPERATION_PENDING);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placements[1], &second), SALTS_EBUSY);
    check_equal(second.index, 0u);
    check_equal(node_status(leader).last_log_index, first.index);
    check_committed(leader, initial, &cluster.original);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placements[1], &second), SALTS_EBUSY);
    base = read_repair_base(&cluster, &capture);
    check_equal(base.applied_index, first.index);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placements[1], &second), SALTS_OK);
    check_equal(second.index, first.index + 1u);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    tr_raft_operation_status_t status;
    check_equal(tr_raft_service_operation_status(node_service(leader), second.term, second.index,
        &status), SALTS_OK);
    check_equal(status.state, TR_RAFT_OPERATION_APPLIED);

    /* Encode the expected two placements independently from the proposal. */
    m3_object_manifest_owned_v2_t expected = {0};
    check_equal(m3_object_manifest_decode_v2(cluster.original.bytes, cluster.original.size,
        1024u, 4u, 2u, &expected), M3_OBJECT_MANIFEST_OK);
    expected.manifest.placements = placements;
    expected.manifest.placement_count = 2u;
    check_equal(m3_object_manifest_encode_v2(&expected.manifest, 1024u, 4u, 2u,
        &cluster.replacement.bytes, &cluster.replacement.size), M3_OBJECT_MANIFEST_OK);
    m3_object_manifest_owned_destroy_v2(&expected);
    for (size_t i = 0u; i < VOTER_COUNT; ++i)
      check_committed(&cluster.nodes[i], second.index, &cluster.replacement);
    cluster_node_t *follower = &cluster.nodes[THIRD_VOTER - 1u];
    check_equal(node_close(follower), SALTS_OK);
    node_open(&cluster, THIRD_VOTER, false);
    check_committed(follower, second.index, &cluster.replacement);

    base = read_repair_base(&cluster, &capture);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 5u, &lookup_request,
        &base, &placements[0], &first), SALTS_OK);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, first.index, &cluster.replacement);
    m3_object_manifest_placement_v1_t collision = placements[0];
    collision.receipt_digest[0]++;
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 6u, &lookup_request,
        &base, &collision, &second), SALTS_EINVAL);
    const tr_raft_operation_status_t overwrite = propose_put(leader, 6u, &cluster.updated);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 7u, &lookup_request,
        &base, &placements[0], &second), SALTS_EBUSY);
    check_equal(node_status(leader).last_log_index, overwrite.index);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, overwrite.index, &cluster.updated);
  }

  it("requires a fresh read when a name is deleted and recreated with identical content") {
    elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    lookup_capture_t capture;
    m3_namespace_lookup_response_v1_t base = read_repair_base(&cluster, &capture);
    const m3_object_manifest_placement_v1_t placement = {.store_node_id = {1u}, .receipt_digest = {11u}};
    const m3_namespace_raft_command_v1_t remove = {.type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE,
        .tenant_id = {9u}, .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
        .object_key = key, .object_key_size = sizeof(key) - 1u};
    tr_raft_operation_status_t receipt;
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 2u, &remove, &receipt), SALTS_OK);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 3u, &lookup_request,
        &base, &placement, &receipt), SALTS_EBUSY);
    const tr_raft_operation_status_t recreated = propose_put(leader, 3u, &cluster.original);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placement, &receipt), SALTS_EBUSY);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placement, &receipt), SALTS_EBUSY);
    check_equal(node_status(leader).last_log_index, recreated.index);
    base = read_repair_base(&cluster, &capture);
    check_equal(base.applied_index, recreated.index);
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 4u, &lookup_request,
        &base, &placement, &receipt), SALTS_OK);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_equal(node_status(leader).applied_index, receipt.index);
  }

  it("rejects a repair that would exceed the Raft entry bound before appending") {
    const uint64_t initial = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    lookup_capture_t capture;
    m3_namespace_lookup_response_v1_t base = read_repair_base(&cluster, &capture);
    m3_object_manifest_placement_v1_t placement = {.store_node_id = {1u}, .receipt_digest = {11u}};
    tr_raft_operation_status_t receipt;
    base.linearizable = 0u;
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 2u, &lookup_request,
        &base, &placement, &receipt), SALTS_EINVAL);
    check_equal(node_status(leader).last_log_index, initial);
    /* A one-chunk manifest and these key lengths fit three store records. */
    for (uint8_t store = 1u; store <= 3u; ++store) {
      placement.store_node_id[0] = store;
      placement.receipt_digest[0] = store;
      base = read_repair_base(&cluster, &capture);
      check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 1u + store, &lookup_request,
          &base, &placement, &receipt), SALTS_OK);
      drain_messages(&cluster);
      tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    }
    const uint64_t last = receipt.index;
    base = read_repair_base(&cluster, &capture);
    placement.store_node_id[0] = 4u;
    check_equal(m3_namespace_raft_propose_placement_v1(leader->adapter, 5u, &lookup_request,
        &base, &placement, &receipt), SALTS_EMSGSIZE);
    check_equal(receipt.index, 0u);
    check_equal(node_status(leader).last_log_index, last);
  }

  it("preserves a recoverable WAL when a replacement checkpoint would keep a suffix") {
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    check_equal(node_close(leader), SALTS_OK);
    leader->config.snapshot_entry_threshold = 1u;
    node_open(&cluster, FIRST_VOTER, false);
    const uint64_t base = elect_and_commit(&cluster);
    tr_raft_service_t *service = node_service(leader);
    tr_raft_conf_t conf;
    check_equal(tr_raft_service_configuration(service, &conf), SALTS_OK);
    /* The service also accepts entries outside the namespace proposer. Its
     * checkpoint callback must independently protect the prior durable image. */
    const m3_namespace_raft_command_v1_t command = {
        .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u}, .bucket = bucket,
        .bucket_size = sizeof(bucket) - 1u, .object_key = key, .object_key_size = sizeof(key) - 1u,
        .manifest_bytes = cluster.updated.bytes, .manifest_size = cluster.updated.size};
    uint8_t encoded[TR_RAFT_MAX_ENTRY_BYTES];
    size_t size = 0u;
    check_equal(m3_namespace_raft_command_encode_v1(&command, encoded, sizeof(encoded), &size), SALTS_OK);
    tr_raft_proposal_t put = {.data = encoded, .data_length = size};
    for (put.command_id = 2u; put.command_id <= 5u; ++put.command_id)
      check_equal(tr_raft_service_propose(service, &put), SALTS_OK);
    check_equal(deliver_messages(&cluster), SALTS_ENOTSUP);
    tr_raft_service_status_t failed;
    check_equal(tr_raft_service_status(service, &failed), SALTS_OK);
    check_true(failed.faulted);
    check_equal(failed.core.log_base_index, base);
    check_equal(failed.core.applied_index, base + 1u);
    check_equal(failed.core.commit_index, base + 1u);
    check_equal(failed.core.last_log_index, base + 4u);

    uint8_t image[SNAPSHOT_CAPACITY];
    size_t image_size = 0u;
    m3_namespace_local_store_v1_t view = leader->store;
    view.applied_index = base + 2u; /* All four writes contain the same manifest. */
    check_equal(m3_namespace_local_store_write_snapshot_v1(&view, image, sizeof(image), &image_size),
        M3_NAMESPACE_LOCAL_OK);
    check_equal(node_close(leader), SALTS_OK);
    init_store(leader);
    check_equal(activate_follower(leader, failed.core.term, view.applied_index, failed.core.term,
        &conf, image, image_size), SALTS_ENOTSUP);
    check_null(leader->adapter);
    check_equal(leader->store.applied_index, 0u);
    m3_namespace_local_store_destroy_v1(&leader->store);
    leader->config.snapshot_entry_threshold = 0u;
    node_open(&cluster, FIRST_VOTER, false);
    check_equal(node_status(leader).log_base_index, base);
    check_equal(node_status(leader).last_log_index, failed.core.last_log_index);
    check_committed(leader, failed.core.commit_index, &cluster.updated);
  }

  it("validates against a recovered uncommitted write and skips Raft membership entries") {
    const uint64_t original = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    cluster.isolated = FIRST_VOTER;
    const tr_raft_operation_status_t pending = propose_put(leader, 2u, &cluster.updated);
    check_equal(node_close(leader), SALTS_OK);
    node_open(&cluster, FIRST_VOTER, false);
    check_committed(leader, original, &cluster.original);
    check_equal(node_status(leader).last_log_index, pending.index);
    cluster.isolated = 0u;
    tick(&cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
    check_equal(node_status(leader).role, TR_RAFT_LEADER);
    check_committed(leader, original, &cluster.original);
    const m3_namespace_raft_command_v1_t placement = {
        .type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT, .tenant_id = {9u},
        .bucket = bucket, .bucket_size = sizeof(bucket) - 1u, .object_key = key,
        .object_key_size = sizeof(key) - 1u, .manifest_bytes = cluster.updated.bytes,
        .manifest_size = cluster.updated.size};
    tr_raft_operation_status_t receipt;
    check_equal(m3_namespace_raft_propose_v1(leader->adapter, 3u, &placement, &receipt), SALTS_OK);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, receipt.index, &cluster.updated);

    /* Leave the confirmed barrier queued while a newer PUT is applied. */
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    lookup_capture_t delayed = {0};
    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &delayed), M3_NAMESPACE_LOOKUP_OK);
    drain_messages(&cluster);
    const tr_raft_membership_change_t change = {.transition_id = 1u, .voters = voters,
        .voter_count = 2u, .learners = &voters[2], .learner_count = 1u};
    check_equal(tr_raft_service_change_membership_with_receipt(node_service(leader), &change, &receipt), SALTS_OK);
    check_equal(receipt.state, TR_RAFT_OPERATION_PENDING);
    const tr_raft_operation_status_t put = propose_put(leader, 4u, &cluster.original);
    check_equal(put.index, receipt.index + 1u);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    lookup_capture_t capture = {0};
    check_equal(m3_namespace_local_store_lookup_at_least_v1(&leader->store, put.index,
        &lookup_request, capture_lookup, &capture), M3_NAMESPACE_LOOKUP_OK);
    check_lookup(&capture, put.index, &cluster.original);
    check_read_poll(leader, 1u);
    check_lookup(&delayed, put.index, &cluster.original);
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

  it("recovers a compacted checkpoint and resumes replication over mutually authenticated TLS") {
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    cluster_node_t *follower = &cluster.nodes[THIRD_VOTER - 1u];
    check_equal(node_close(leader), SALTS_OK);
    leader->config.snapshot_entry_threshold = 2u;
    node_open(&cluster, FIRST_VOTER, false);
    elect_and_commit(&cluster);
    check_equal(node_close(follower), SALTS_OK);
    follower->config.wal.create_if_missing = false;
    const tr_raft_operation_status_t base = propose_put(leader, 2u, &cluster.updated);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    cluster.replacement = make_manifest(0x33u);
    const tr_raft_operation_status_t tail = propose_put(leader, 3u, &cluster.replacement);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, tail.index, &cluster.replacement);
    const tr_raft_snapshot_request_t request = leader->snapshot_requests[THIRD_VOTER - 1u];
    check_equal(request.peer_id, THIRD_VOTER);
    check_equal(request.snapshot_index, base.index);
    check_equal(request.snapshot_term, base.term);

    uint8_t image[SNAPSHOT_CAPACITY];
    size_t size;
    tr_raft_snapshot_point_t point;
    check_equal(m3_namespace_raft_provide_checkpoint_v1(leader->adapter, base.index, base.term + 1u,
        &point, image, sizeof(image), &size), SALTS_ENOENT);
    check_equal(m3_namespace_raft_provide_checkpoint_v1(leader->adapter, base.index, base.term,
        &point, image, 1u, &size), SALTS_ENOSPC);
    check_equal(size, 0u);
    check_equal(point.index, 0u);
    check_equal(m3_namespace_raft_provide_checkpoint_v1(leader->adapter, request.snapshot_index,
        request.snapshot_term, &point, image, sizeof(image), &size), SALTS_OK);
    const tr_raft_snapshot_sender_config_t send_config = {.self_id = FIRST_VOTER, .peer_id = THIRD_VOTER,
        .max_snapshot_bytes = sizeof(image), .chunk_size = LINK_CHUNK_BYTES, .max_inflight_chunks = 1u};
    const tr_raft_snapshot_receiver_config_t receive_config = {.self_id = THIRD_VOTER,
        .max_snapshot_bytes = sizeof(image), .max_buffered_snapshot_bytes = sizeof(image),
        .install = activate_follower, .install_context = follower};
    check_equal(tr_raft_snapshot_sender_create(&send_config, &cluster.sender), SALTS_OK);
    check_equal(tr_raft_snapshot_receiver_create(&receive_config, &cluster.receiver), SALTS_OK);
    init_store(follower);
    check_equal(activate_follower(follower, request.leader_term, point.index + 1u,
        point.term, &point.configuration, image, size), SALTS_EPROTO);
    check_null(follower->adapter);
    check_equal(follower->store.count, 0u);
    const m3_namespace_raft_peer_checkpoint_v1_t peer = {
        .leader_term = request.leader_term, .point = point, .bytes = image, .size = size};
    link_open(&cluster.link, FIRST_VOTER, THIRD_VOTER);
    transfer_checkpoint(&cluster, follower, &peer, true);
    link_close(&cluster.link);
    tr_raft_snapshot_sender_reset(cluster.sender);
    m3_namespace_local_store_destroy_v1(&follower->store);
    node_open(&cluster, THIRD_VOTER, false);
    check_committed(follower, base.index - 1u, &cluster.original);
    check_equal(node_close(follower), SALTS_OK);
    init_store(follower);
    link_open(&cluster.link, FIRST_VOTER, THIRD_VOTER);
    transfer_checkpoint(&cluster, follower, &peer, false);
    tr_raft_snapshot_sender_status_t sent;
    check_equal(tr_raft_snapshot_sender_get_status(cluster.sender, &sent), SALTS_OK);
    check_true(sent.complete);
    check_equal(tr_raft_service_snapshot_completed(node_service(leader), request.peer_id, sent.snapshot_index),
        SALTS_OK);
    drain_messages(&cluster);
    wait_for_catch_up(&cluster, FIRST_VOTER, follower, tail.index);
    check_committed(follower, tail.index, &cluster.replacement);
    check_equal(cluster.link.ends[LINK_FOLLOWER].last_append_index, tail.index);
    check_equal(cluster.link.ends[LINK_LEADER].last_match_index, tail.index);

    const tr_raft_operation_status_t next = propose_put(leader, 4u, &cluster.original);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(follower, next.index, &cluster.original);
    check_equal(cluster.link.ends[LINK_FOLLOWER].last_append_index, next.index);
    check_equal(cluster.link.ends[LINK_LEADER].last_match_index, next.index);
    uint8_t committed_image[SNAPSHOT_CAPACITY];
    size_t committed_size;
    tr_raft_snapshot_point_t committed_point;
    check_equal(m3_namespace_raft_provide_checkpoint_v1(leader->adapter, next.index, next.term,
        &committed_point, committed_image, sizeof(committed_image), &committed_size), SALTS_OK);
    const tr_raft_operation_status_t later = propose_put(leader, 5u, &cluster.original);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(follower, later.index, &cluster.original);
    check_equal(node_close(follower), SALTS_OK);
    init_store(follower);
    check_equal(activate_follower(follower, request.leader_term, committed_point.index,
        committed_point.term, &committed_point.configuration, committed_image, committed_size), SALTS_OK);
    check_equal(node_status(follower).log_base_index, base.index);
    check_committed(follower, later.index, &cluster.original);
    check_equal(node_close(follower), SALTS_OK);
    init_store(follower);
    /* A well-formed image at the same coordinates must still match the durable bytes. */
    uint8_t different[SNAPSHOT_CAPACITY];
    size_t different_size;
    m3_namespace_local_store_v1_t view = leader->store;
    view.applied_index = point.index;
    check_equal(m3_namespace_local_store_write_snapshot_v1(
        &view, different, sizeof(different), &different_size), M3_NAMESPACE_LOCAL_OK);
    check_equal(activate_follower(follower, request.leader_term, point.index,
        point.term, &point.configuration, different, different_size), SALTS_EPROTO);
    tr_raft_conf_t different_membership = point.configuration;
    ++different_membership.transition_id;
    check_equal(activate_follower(follower, request.leader_term, point.index,
        point.term, &different_membership, image, size), SALTS_EPROTO);
    check_null(follower->adapter);
    check_equal(follower->store.applied_index, 0u);
    check_equal(activate_follower(follower, request.leader_term + 1u, point.index,
        point.term, &point.configuration, image, size), SALTS_OK);
    check_equal(node_status(follower).term, request.leader_term + 1u);
    check_committed(follower, later.index, &cluster.original);
    check_equal(node_close(follower), SALTS_OK);
    init_store(follower);
    check_equal(activate_follower(follower, request.leader_term, point.index,
        point.term, &point.configuration, image, size), SALTS_EPROTO);
    check_null(follower->adapter);
    m3_namespace_local_store_destroy_v1(&follower->store);
    node_open(&cluster, THIRD_VOTER, false);
    check_equal(node_status(follower).term, request.leader_term + 1u);
    check_committed(follower, later.index, &cluster.original);
  }

#ifdef M3_GATEWAY_TEST_TLS_DIR
  it("releases a signed GET when the leader faults between read confirmations") {
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    check_equal(node_close(leader), SALTS_OK);
    leader->config.wal.create_if_missing = false;
    leader->config.wal.max_snapshot_bytes = cluster.original.size;
    leader->config.snapshot_entry_threshold = WAL_CAPACITY;
    init_store(leader);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(&leader->config, &leader->store, &leader->adapter), SALTS_OK);
    char cas_root[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(cas_root, sizeof(cas_root), cluster.directory, "cas"), SALTS_OK);
    raft_gateway_open(&gateway, cas_root, lookup_request.tenant_id, NULL);
    static const uint8_t bytes[] = {'w', 0, 'r'};
    uint8_t encoded[MANIFEST_CAPACITY];
    const manifest_bytes_t manifest = {encoded,
        raft_gateway_manifest(&gateway, bytes, sizeof(bytes), encoded, sizeof(encoded))};
    tick(&cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
    const tr_raft_operation_status_t committed = propose_put(leader, 1u, &manifest);
    drain_messages(&cluster);
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    static checkpoint_read_t checkpoint;
    checkpoint = (checkpoint_read_t){.service = node_service(leader)};
    check_equal(lookup.start(lookup.context, &lookup_request, checkpoint_after_read, &checkpoint),
        M3_NAMESPACE_LOOKUP_OK);
    drain_messages(&cluster);
    raft_gateway_begin_get(&gateway, &lookup);
    drain_messages(&cluster);
    static retry_lookup_t pending;
    pending = (retry_lookup_t){.lookup = lookup};
    check_equal(lookup.start(lookup.context, &lookup_request, retry_unavailable_lookup, &pending),
        M3_NAMESPACE_LOOKUP_OK);
    tr_raft_service_status_t status;
    check_equal(tr_raft_service_status(checkpoint.service, &status), SALTS_OK);
    check_equal(status.completed_read_count, 2u);
    check_equal(status.core.pending_read_count, 1u);

    size_t completed = 0u;
    check_equal(m3_namespace_raft_adapter_poll_v1(leader->adapter, &completed), SALTS_EPROTO);
    check_lookup(&checkpoint.read, committed.index, &manifest);
    check_equal(checkpoint.snapshot_result, SALTS_ENOSPC);
    check_equal(completed, 3u);
    check_equal(pending.original.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_false(pending.original.has_response);
    check_equal(pending.admission, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_OK);
    static const char unavailable[] = "object metadata unavailable";
    raft_gateway_expect(&gateway, 503u, unavailable, sizeof(unavailable) - 1u);
    check_equal(m3_namespace_raft_adapter_poll_v1(leader->adapter, &completed), SALTS_EPROTO);
    check_equal(completed, 0u);
    check_equal(node_close(leader), SALTS_OK);
    check_equal(pending.original.calls, 1u);
    check_equal(pending.retry.calls, 0u);
    node_open(&cluster, FIRST_VOTER, false);
    check_committed(leader, committed.index, &manifest);
    tick(&cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
    /* Establish a current-term commit while preserving the recovered object. */
    const tr_raft_membership_change_t change = {.transition_id = 1u, .voters = voters,
        .voter_count = 2u, .learners = &voters[2], .learner_count = 1u};
    check_equal(tr_raft_service_change_membership(node_service(leader), &change), SALTS_OK);
    drain_messages(&cluster);
    const m3_namespace_lookup_adapter_v1_t reopened = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    raft_gateway_begin_get(&gateway, &reopened);
    drain_messages(&cluster);
    check_read_poll(leader, 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_OK);
    raft_gateway_expect(&gateway, 200u, bytes, sizeof(bytes));
  }

  it("acknowledges a signed PUT after quorum apply and serves its bytes after a membership change") {
    const uint8_t bytes[] = {'p', 0u, 't'};
    const uint64_t original = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    char cas_root[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(cas_root, sizeof(cas_root), cluster.directory, "cas"), SALTS_OK);
    raft_gateway_open(&gateway, cas_root, lookup_request.tenant_id, leader->adapter);

    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.reader, NULL);
    raft_gateway_expect(&gateway, 403u, "object write denied", strlen("object write denied"));
    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.writer, EMPTY_PAYLOAD_SHA256);
    check_equal(raft_gateway_poll_put(&gateway), SALTS_OK);
    raft_gateway_expect(&gateway, 400u, "invalid object PUT", strlen("invalid object PUT"));
    check_equal(node_status(leader).last_log_index, original);

    cluster.isolated = THIRD_VOTER;
    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.writer, NULL);
    check_equal(raft_gateway_poll_put(&gateway), SALTS_EBUSY);
    const uint64_t index = gateway.gateway.put_index;
    check_equal(index, original + 1u);
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_EBUSY);
    check_committed(leader, original, &cluster.original);
    drain_messages(&cluster);
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_OK);
    raft_gateway_expect(&gateway, 200u, NULL, 0u);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_equal(cluster.nodes[SECOND_VOTER - 1u].store.applied_index, index);
    check_equal(cluster.nodes[THIRD_VOTER - 1u].store.applied_index, original);
    const tr_raft_membership_change_t change = {.transition_id = 1u, .voters = voters,
        .voter_count = 2u, .learners = &voters[2], .learner_count = 1u};
    tr_raft_operation_status_t membership;
    check_equal(tr_raft_service_change_membership_with_receipt(node_service(leader), &change, &membership),
        SALTS_OK);
    check_equal(membership.state, TR_RAFT_OPERATION_PENDING);
    check_greater(membership.index, index);
    check_read_poll(leader, 0u);
    check_equal(leader->store.applied_index, index);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_true(node_status(leader).applied_index >= membership.index);

    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    raft_gateway_begin_get(&gateway, &lookup);
    check_read_poll(leader, 0u);
    drain_messages(&cluster);
    check_read_poll(leader, 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_OK);
    raft_gateway_expect(&gateway, 200u, bytes, sizeof(bytes));
  }

  it("detaches a timed-out PUT and fences an overwritten PUT by its original term") {
    const uint8_t bytes[] = {'l', 'a', 't', 'e'};
    const uint64_t original = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    cluster_node_t *successor = &cluster.nodes[SECOND_VOTER - 1u];
    char cas_root[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(cas_root, sizeof(cas_root), cluster.directory, "cas"), SALTS_OK);
    raft_gateway_open(&gateway, cas_root, lookup_request.tenant_id, leader->adapter);
    cluster.isolated = FIRST_VOTER;
    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.writer, NULL);
    check_equal(raft_gateway_poll_put(&gateway), SALTS_EBUSY);
    const uint64_t late = gateway.gateway.put_index;
    raft_gateway_expect(&gateway, 504u, "object write deadline", strlen("object write deadline"));
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_ECANCELED);
    check_committed(leader, original, &cluster.original);
    cluster.isolated = 0u;
    wait_for_catch_up(&cluster, FIRST_VOTER, successor, late);
    check_equal(successor->store.applied_index, late);
    check_equal(node_status(leader).last_log_index, late);

    cluster.isolated = FIRST_VOTER;
    raft_gateway_begin_put(&gateway, NULL, 0u, &gateway.writer, NULL);
    check_equal(raft_gateway_poll_put(&gateway), SALTS_EBUSY);
    const uint64_t displaced = gateway.gateway.put_index;
    tick(&cluster, SECOND_VOTER, election_timeout(SECOND_VOTER));
    const tr_raft_operation_status_t replacement = propose_put(successor, 77u, &cluster.updated);
    check_equal(replacement.index, displaced);
    check_not_equal(replacement.term, gateway.gateway.put_term);
    drain_messages(&cluster);
    cluster.isolated = 0u;
    wait_for_catch_up(&cluster, SECOND_VOTER, leader, displaced);
    check_committed(leader, displaced, &cluster.updated);
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_OK);
    raft_gateway_expect(&gateway, 503u, "object write unavailable", strlen("object write unavailable"));
  }

  it("expires an unclaimed PUT and releases a submitted PUT on gateway close") {
    const uint64_t original = elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    char cas_root[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(cas_root, sizeof(cas_root), cluster.directory, "cas"), SALTS_OK);
    raft_gateway_open(&gateway, cas_root, lookup_request.tenant_id, leader->adapter);
    const uint8_t bytes[] = {3u, 2u, 1u};
    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.writer, NULL);
    raft_gateway_expect(&gateway, 504u, "object write deadline", strlen("object write deadline"));
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_ENOENT);
    check_equal(node_status(leader).last_log_index, original);
    m3_chunk_cid_v1_t cid;
    uint8_t read_bytes[sizeof(bytes)];
    size_t read;
    check_equal(m3_chunk_cid_calculate_v1(bytes, sizeof(bytes), &cid), M3_CHUNK_STORE_OK);
    check_equal(m3_chunk_store_read_range_v1(&gateway.cas, &cid, 0u, sizeof(bytes),
        read_bytes, &read), M3_CHUNK_STORE_NOT_FOUND);

    raft_gateway_begin_put(&gateway, bytes, sizeof(bytes), &gateway.writer, NULL);
    check_equal(raft_gateway_poll_put(&gateway), SALTS_EBUSY);
    const uint64_t submitted = gateway.gateway.put_index;
    check_equal(m3_gateway_chttp_close_v1(&gateway.gateway, GATEWAY_TEST_IO_TIMEOUT_MS), SALTS_EBUSY);
    raft_gateway_join(&gateway);
    check_true(gateway.job.result != SALTS_OK || gateway.job.response.status_code == 503u);
    check_equal(m3_gateway_chttp_poll_raft_put_v1(&gateway.gateway), SALTS_ECANCELED);
    check_equal(m3_gateway_chttp_close_v1(&gateway.gateway, GATEWAY_TEST_IO_TIMEOUT_MS), SALTS_OK);
    drain_messages(&cluster);
    check_equal(leader->store.applied_index, submitted);
    check_equal(node_close(leader), SALTS_OK);
    node_open(&cluster, FIRST_VOTER, false);
    check_equal(leader->store.applied_index, submitted);
  }

  it("serves a signed GET only after quorum confirms the namespace version") {
    static const uint8_t first[] = {'v', 0, 1}, second[] = {'v', 0, 2};
    static const char timeout[] = "object read deadline";
    char cas_root[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(cas_root, sizeof(cas_root), cluster.directory, "cas"), SALTS_OK);
    raft_gateway_open(&gateway, cas_root, lookup_request.tenant_id, NULL);
    /* Both versions already exist in CAS throughout the election and partition. */
    uint8_t first_bytes[MANIFEST_CAPACITY], second_bytes[MANIFEST_CAPACITY];
    const manifest_bytes_t first_manifest = {first_bytes,
        raft_gateway_manifest(&gateway, first, sizeof(first), first_bytes, sizeof(first_bytes))};
    const manifest_bytes_t second_manifest = {second_bytes,
        raft_gateway_manifest(&gateway, second, sizeof(second), second_bytes, sizeof(second_bytes))};
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    tick(&cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
    const tr_raft_operation_status_t original = propose_put(leader, 1u, &first_manifest);
    drain_messages(&cluster);
    tick(&cluster, FIRST_VOTER, HEARTBEAT_TICKS);
    check_committed(leader, original.index, &first_manifest);
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    raft_gateway_begin_get(&gateway, &lookup);
    check_read_poll(leader, 0u);
    drain_messages(&cluster);
    check_read_poll(leader, 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_OK);
    raft_gateway_expect(&gateway, 200u, first, sizeof(first));

    cluster.isolated = FIRST_VOTER;
    tick(&cluster, SECOND_VOTER, election_timeout(SECOND_VOTER));
    cluster_node_t *successor = &cluster.nodes[SECOND_VOTER - 1u];
    check_equal(node_status(successor).role, TR_RAFT_LEADER);
    const tr_raft_operation_status_t newer = propose_put(successor, 2u, &second_manifest);
    drain_messages(&cluster);
    tick(&cluster, SECOND_VOTER, HEARTBEAT_TICKS);
    check_committed(successor, newer.index, &second_manifest);
    check_committed(leader, original.index, &first_manifest);
    raft_gateway_begin_get(&gateway, &lookup);
    check_read_poll(leader, 0u);
    raft_gateway_expect(&gateway, 504u, timeout, sizeof(timeout) - 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_EBUSY);
    check_read_poll(leader, 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_ECANCELED);

    const m3_namespace_lookup_adapter_v1_t current = m3_namespace_raft_lookup_adapter_v1(successor->adapter);
    raft_gateway_begin_get(&gateway, &current);
    drain_messages(&cluster);
    check_read_poll(successor, 1u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_OK);
    raft_gateway_expect(&gateway, 200u, second, sizeof(second));

    raft_gateway_begin_get(&gateway, &current);
    check_equal(m3_gateway_chttp_close_v1(&gateway.gateway, GATEWAY_TEST_IO_TIMEOUT_MS), SALTS_EBUSY);
    raft_gateway_join(&gateway);
    check_true(gateway.job.result != SALTS_OK || gateway.job.response.status_code == 503u);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_EBUSY);
    check_equal(node_close(successor), SALTS_OK);
    check_equal(m3_gateway_chttp_poll_local_read_v1(&gateway.gateway, NULL, NULL), SALTS_ECANCELED);
    check_equal(m3_gateway_chttp_close_v1(&gateway.gateway, GATEWAY_TEST_IO_TIMEOUT_MS), SALTS_OK);
  }
#endif

  it("keeps a pending read while the Raft service is paused for backup") {
    elect_and_commit(&cluster);
    cluster_node_t *leader = &cluster.nodes[FIRST_VOTER - 1u];
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(leader->adapter);
    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &cluster.read),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(tr_raft_service_prepare_backup(node_service(leader)), SALTS_OK);
    check_read_poll(leader, 0u);
    check_equal(cluster.read.calls, 0u);
    check_equal(node_close(leader), SALTS_OK);
    check_equal(cluster.read.calls, 1u);
    check_equal(cluster.read.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
  }

  it("keeps a confirmed read and releases an abandoned read across two elections") {
    elect_and_commit(&cluster);
    cluster_node_t *node = &cluster.nodes[FIRST_VOTER - 1u];
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(node->adapter);
    static lookup_capture_t current;
    static retry_lookup_t abandoned;
    current = (lookup_capture_t){0};
    abandoned = (retry_lookup_t){.lookup = lookup};
    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &cluster.read),
        M3_NAMESPACE_LOOKUP_OK);
    drain_messages(&cluster);
    cluster.isolated = FIRST_VOTER;
    check_equal(lookup.start(lookup.context, &lookup_request, retry_unavailable_lookup, &abandoned),
        M3_NAMESPACE_LOOKUP_OK);

    tick(&cluster, SECOND_VOTER, election_timeout(SECOND_VOTER));
    check_equal(node_status(&cluster.nodes[SECOND_VOTER - 1u]).role, TR_RAFT_LEADER);
    cluster.isolated = 0u;
    tick(&cluster, SECOND_VOTER, HEARTBEAT_TICKS);
    check_equal(node_status(node).role, TR_RAFT_FOLLOWER);
    /* The namespace owner does not poll until this same node leads again. */
    tick(&cluster, FIRST_VOTER, election_timeout(FIRST_VOTER));
    check_equal(node_status(node).role, TR_RAFT_LEADER);
    const tr_raft_operation_status_t write = propose_put(node, 2u, &cluster.updated);
    drain_messages(&cluster);
    check_committed(node, write.index, &cluster.updated);
    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &current), M3_NAMESPACE_LOOKUP_OK);

    check_read_poll(node, 2u);
    check_lookup(&cluster.read, write.index, &cluster.updated);
    check_equal(abandoned.original.calls, 1u);
    check_equal(abandoned.original.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_false(abandoned.original.has_response);
    check_equal(abandoned.admission, M3_NAMESPACE_LOOKUP_OK);
    check_equal(abandoned.retry.calls, 0u);
    check_equal(current.calls, 0u);
    drain_messages(&cluster);
    check_read_poll(node, 2u);
    check_lookup(&current, write.index, &cluster.updated);
    check_lookup(&abandoned.retry, write.index, &cluster.updated);
    check_read_poll(node, 0u);
    check_equal(abandoned.original.calls, 1u);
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

    static lookup_capture_t abandoned;
    abandoned = (lookup_capture_t){0};
    check_equal(lookup.start(lookup.context, &lookup_request, capture_lookup, &abandoned),
        M3_NAMESPACE_LOOKUP_OK);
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
    check_read_poll(leader, 1u);
    check_equal(abandoned.calls, 1u);
    check_equal(abandoned.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_false(abandoned.has_response);
    check_read_poll(leader, 0u);
    check_equal(cluster.read.calls, 1u);
  }
}
