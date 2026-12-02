#include "m3_chunk_store.h"
#include "m3_namespace_raft_adapter.h"
#include "m3_object_manifest.h"

#include "tinytest.h"

#include <core/error_codes.h>
#include <file/fs.h>
#include <stdlib.h>

enum {
  NAMESPACE_CAPACITY = 4,
  MANIFEST_CAPACITY = 512,
  WAL_CAPACITY = 8,
  WAL_SEGMENTS = 4,
  WAL_TRANSACTION_BYTES = 8 * 1024,
  SNAPSHOT_CAPACITY = 4096,
  CHECKPOINT_INDEX = 2,
  COMMITTED_INDEX = 4
};

static const uint8_t bucket[] = "objects", key[] = "head", second_key[] = "next";

typedef struct {
  char *directory;
  tr_raft_wal_storage_t *wal;
  tr_raft_wal_recovery_t recovery;
  m3_namespace_raft_adapter_v1_t *namespace_adapter;
  m3_namespace_local_store_v1_t source, restored;
  uint8_t *snapshot, *original, *updated;
  size_t snapshot_size, original_size, updated_size;
} wal_fixture_t;

typedef struct {
  const uint8_t *manifest;
  size_t manifest_size;
  uint64_t applied_index;
  size_t calls;
} lookup_expectation_t;

typedef struct {
  m3_namespace_raft_adapter_v1_t **owner;
  size_t calls;
  m3_namespace_lookup_result_t result;
  int reentrant_close;
} close_capture_t;

static void capture_closed_read(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
  (void)response;
  close_capture_t *capture = context;
  ++capture->calls;
  capture->result = result;
  capture->reentrant_close = m3_namespace_raft_adapter_close_v1(capture->owner);
}

static void check_manifest(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
  lookup_expectation_t *expectation = context;
  ++expectation->calls;
  check_equal(result, M3_NAMESPACE_LOOKUP_OK);
  check_not_null(response);
  check_true(response->linearizable);
  check_equal(response->applied_index, expectation->applied_index);
  check_equal(response->manifest_size, expectation->manifest_size);
  check_equal(response->manifest_bytes, expectation->manifest, expectation->manifest_size);
}

static void init_namespace(m3_namespace_local_store_v1_t *store, size_t capacity) {
  check_equal(m3_namespace_local_store_init_v1(
      store, capacity, 32u, 64u, MANIFEST_CAPACITY, 1024u, 4u),
      M3_NAMESPACE_LOCAL_OK);
}

static uint8_t *make_manifest(uint8_t value, size_t *out_size) {
  m3_chunk_cid_v1_t cid;
  check_equal(m3_chunk_cid_calculate_v1(&value, sizeof(value), &cid), M3_CHUNK_STORE_OK);
  const m3_object_manifest_v1_t manifest = {
      .version = M3_OBJECT_MANIFEST_VERSION, .object_cid = cid, .chunks = &cid,
      .chunk_count = 1u};
  uint8_t *bytes = NULL;
  check_equal(m3_object_manifest_encode_v1(&manifest, 1024u, 4u, &bytes, out_size),
      M3_OBJECT_MANIFEST_OK);
  return bytes;
}

static int discard_message(void *context, const tr_raft_message_t *message) {
  (void)context;
  (void)message;
  return SALTS_OK;
}

static int read_short(void *context, uint64_t offset, uint8_t *output,
    size_t capacity, size_t *out_size) {
  const tr_raft_snapshot_source_t *source = context;
  const size_t step = 17u;
  return source->read_at(source->context, offset, output,
      capacity > step ? step : capacity, out_size);
}

static int read_empty(void *context, uint64_t offset, uint8_t *output,
    size_t capacity, size_t *out_size) {
  (void)context;
  (void)offset;
  (void)output;
  (void)capacity;
  *out_size = 0u;
  return SALTS_OK;
}

static m3_namespace_raft_wal_config_v1_t checkpoint_config(const char *prefix) {
  static const tr_raft_node_id_t voter = 1u;
  return (m3_namespace_raft_wal_config_v1_t){
      .wal = {.path_prefix = prefix, .create_if_missing = true, .max_log_entries = WAL_CAPACITY,
          .segment_bytes = TR_RAFT_WAL_MIN_SEGMENT_BYTES, .max_live_segments = WAL_SEGMENTS,
          .max_transaction_bytes = WAL_TRANSACTION_BYTES, .max_snapshot_bytes = SNAPSHOT_CAPACITY},
      .core = {.self_id = voter, .voters = &voter, .voter_count = 1u, .heartbeat_ticks = 1u,
          .election_min_ticks = 3u, .election_max_ticks = 5u, .initial_election_timeout_ticks = 3u,
          .max_log_entries = WAL_CAPACITY},
      .transport = {.enqueue = discard_message}, .max_pending_reads = 4u,
      .snapshot_entry_threshold = 2u};
}

static tr_raft_service_t *elect_single_voter(wal_fixture_t *fixture) {
  tr_raft_service_t *service = m3_namespace_raft_adapter_service_v1(fixture->namespace_adapter);
  const tr_raft_tick_t election = {.elapsed_ticks = 3u, .next_election_timeout_ticks = 3u};
  check_equal(tr_raft_service_tick(service, &election), SALTS_OK);
  return service;
}

static int propose_manifest(wal_fixture_t *fixture, uint64_t id, const uint8_t *name,
    size_t name_size, const uint8_t *bytes, size_t size) {
  const m3_namespace_raft_command_v1_t command = {.type = M3_NAMESPACE_RAFT_COMMAND_PUT,
      .tenant_id = {9u}, .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
      .object_key = name, .object_key_size = name_size, .manifest_bytes = bytes, .manifest_size = size};
  tr_raft_operation_status_t receipt;
  return m3_namespace_raft_propose_v1(fixture->namespace_adapter, id, &command, &receipt);
}

static void verify_local(wal_fixture_t *fixture, uint64_t index, const uint8_t *name,
    size_t name_size, const uint8_t *bytes, size_t size) {
  const m3_namespace_lookup_request_v1_t request = {.tenant_id = {9u}, .bucket = bucket,
      .bucket_size = sizeof(bucket) - 1u, .object_key = name, .object_key_size = name_size,
      .require_linearizable = 1u};
  lookup_expectation_t expected = {bytes, size, index, 0u};
  check_equal(m3_namespace_local_store_lookup_at_least_v1(&fixture->restored, index,
      &request, check_manifest, &expected), M3_NAMESPACE_LOOKUP_OK);
  check_equal(expected.calls, 1u);
}

static void inspect_closed_checkpoint(wal_fixture_t *fixture, tr_raft_wal_storage_config_t *wal,
    uint64_t snapshot_index, uint64_t commit_index) {
  check_equal(m3_namespace_raft_adapter_close_v1(&fixture->namespace_adapter), SALTS_OK);
  wal->create_if_missing = false;
  check_equal(tr_raft_wal_storage_open(wal, &fixture->wal), SALTS_OK);
  check_equal(tr_raft_wal_storage_load(fixture->wal, &fixture->recovery), SALTS_OK);
  check_equal(fixture->recovery.snapshot_index, snapshot_index);
  check_equal(fixture->recovery.commit_index, commit_index);
  check_equal(fixture->recovery.entry_count, commit_index - snapshot_index);
  check_true(fixture->recovery.has_snapshot_configuration);
  tr_raft_wal_recovery_destroy(&fixture->recovery);
  const int result = tr_raft_wal_storage_close(fixture->wal);
  fixture->wal = NULL;
  check_equal(result, SALTS_OK);
  m3_namespace_local_store_destroy_v1(&fixture->restored);
  init_namespace(&fixture->restored, NAMESPACE_CAPACITY);
}

spec("M3 namespace recovery from the TurboRaft WAL") {
  static wal_fixture_t fixture;

  before_each() {
    fixture = (wal_fixture_t){0};
    fixture.directory = tt_make_temp_dir("m3-wal");
    check_not_null(fixture.directory);
    init_namespace(&fixture.source, NAMESPACE_CAPACITY);
    init_namespace(&fixture.restored, NAMESPACE_CAPACITY);
  }

  after_each() {
    check_equal(m3_namespace_raft_adapter_close_v1(&fixture.namespace_adapter), SALTS_OK);
    tr_raft_wal_recovery_destroy(&fixture.recovery);
    if (fixture.wal)
      check_equal(tr_raft_wal_storage_close(fixture.wal), SALTS_OK);
    m3_namespace_local_store_destroy_v1(&fixture.restored);
    m3_namespace_local_store_destroy_v1(&fixture.source);
    m3_namespace_local_store_snapshot_bytes_free_v1(fixture.snapshot);
    m3_object_manifest_bytes_free_v1(fixture.original);
    m3_object_manifest_bytes_free_v1(fixture.updated);
    if (fixture.directory) {
      check_equal(tt_remove_tree(fixture.directory), 0);
      free(fixture.directory);
    }
  }

  it("reclaims log capacity and recovers a checkpoint plus its committed suffix") {
    char prefix[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(prefix, sizeof(prefix), fixture.directory, "raft"), SALTS_OK);
    m3_namespace_raft_wal_config_v1_t boot = checkpoint_config(prefix);
    m3_namespace_raft_wal_config_v1_t unreachable = boot;
    unreachable.wal.max_log_entries = 1u;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &unreachable, &fixture.restored, &fixture.namespace_adapter), SALTS_EINVAL);
    check_null(fixture.namespace_adapter);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    tr_raft_service_t *service = elect_single_voter(&fixture);
    fixture.original = make_manifest(0x41u, &fixture.original_size);
    fixture.updated = make_manifest(0x42u, &fixture.updated_size);
    const uint64_t base = 2u * WAL_CAPACITY;
    for (uint64_t i = 1u; i <= base; ++i)
      check_equal(propose_manifest(&fixture, i, key, sizeof(key) - 1u,
          fixture.original, fixture.original_size), SALTS_OK);
    check_equal(propose_manifest(&fixture, base + 1u, second_key, sizeof(second_key) - 1u,
        fixture.updated, fixture.updated_size), SALTS_OK);
    tr_raft_service_status_t status;
    check_equal(tr_raft_service_status(service, &status), SALTS_OK);
    check_equal(status.core.log_base_index, base);
    check_equal(status.core.log_entry_count, 1u);
    inspect_closed_checkpoint(&fixture, &boot.wal, base, base + 1u);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    verify_local(&fixture, base + 1u, key, sizeof(key) - 1u, fixture.original, fixture.original_size);
    verify_local(&fixture, base + 1u, second_key, sizeof(second_key) - 1u, fixture.updated, fixture.updated_size);

    service = elect_single_voter(&fixture);
    const tr_raft_node_id_t learner = 2u;
    const tr_raft_membership_change_t change = {.transition_id = 7u, .voters = boot.core.voters,
        .voter_count = 1u, .learners = &learner, .learner_count = 1u};
    check_equal(tr_raft_service_change_membership(service, &change), SALTS_OK);
    check_equal(tr_raft_service_status(service, &status), SALTS_OK);
    check_equal(status.core.log_base_index, base + 2u);
    verify_local(&fixture, base + 2u, key, sizeof(key) - 1u, fixture.original, fixture.original_size);
    inspect_closed_checkpoint(&fixture, &boot.wal, base + 2u, base + 2u);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    verify_local(&fixture, base + 2u, key, sizeof(key) - 1u, fixture.original, fixture.original_size);
    check_equal(tr_raft_service_status(
        m3_namespace_raft_adapter_service_v1(fixture.namespace_adapter), &status), SALTS_OK);
    check_equal(status.core.learner_count, 1u);
  }

  it("reopens the applied namespace through a trailing membership entry without a checkpoint") {
    char prefix[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(prefix, sizeof(prefix), fixture.directory, "raft"), SALTS_OK);
    m3_namespace_raft_wal_config_v1_t boot = checkpoint_config(prefix);
    boot.snapshot_entry_threshold = 0u;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    tr_raft_service_t *service = elect_single_voter(&fixture);
    fixture.original = make_manifest(0x41u, &fixture.original_size);
    check_equal(propose_manifest(&fixture, 1u, key, sizeof(key) - 1u,
        fixture.original, fixture.original_size), SALTS_OK);
    const uint64_t put = fixture.restored.applied_index;
    const tr_raft_node_id_t learner = 2u;
    const tr_raft_membership_change_t change = {.transition_id = 7u, .voters = boot.core.voters,
        .voter_count = 1u, .learners = &learner, .learner_count = 1u};
    check_equal(tr_raft_service_change_membership(service, &change), SALTS_OK);
    tr_raft_service_status_t status;
    check_equal(tr_raft_service_status(service, &status), SALTS_OK);
    check_greater(status.core.applied_index, put);
    check_equal(status.core.log_base_index, 0u);

    check_equal(m3_namespace_raft_adapter_close_v1(&fixture.namespace_adapter), SALTS_OK);
    m3_namespace_local_store_destroy_v1(&fixture.restored);
    init_namespace(&fixture.restored, NAMESPACE_CAPACITY);
    boot.wal.create_if_missing = false;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    verify_local(&fixture, status.core.applied_index, key, sizeof(key) - 1u,
        fixture.original, fixture.original_size);
  }

  it("recovers committed writes after the next checkpoint exceeds its byte limit") {
    char prefix[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(prefix, sizeof(prefix), fixture.directory, "raft"), SALTS_OK);
    m3_namespace_raft_wal_config_v1_t boot = checkpoint_config(prefix);
    fixture.original = make_manifest(0x41u, &fixture.original_size);
    fixture.updated = make_manifest(0x42u, &fixture.updated_size);
    const uint8_t tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {9u};
    check_equal(m3_namespace_local_store_apply_put_v1(&fixture.source, 1u, tenant,
        bucket, sizeof(bucket) - 1u, key, sizeof(key) - 1u, fixture.original, fixture.original_size),
        M3_NAMESPACE_LOCAL_OK);
    check_equal(m3_namespace_local_store_encode_snapshot_v1(&fixture.source,
        &fixture.snapshot, &fixture.snapshot_size), M3_NAMESPACE_LOCAL_OK);
    boot.wal.max_snapshot_bytes = fixture.snapshot_size;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    tr_raft_service_t *service = elect_single_voter(&fixture);
    for (uint64_t id = 1u; id <= 2u; ++id)
      check_equal(propose_manifest(&fixture, id, key, sizeof(key) - 1u,
          fixture.original, fixture.original_size), SALTS_OK);
    check_equal(propose_manifest(&fixture, 3u, second_key, sizeof(second_key) - 1u,
        fixture.updated, fixture.updated_size), SALTS_OK);
    const m3_namespace_lookup_request_v1_t request = {.tenant_id = {9u}, .bucket = bucket,
        .bucket_size = sizeof(bucket) - 1u, .object_key = key, .object_key_size = sizeof(key) - 1u,
        .require_linearizable = 1u};
    const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_raft_lookup_adapter_v1(fixture.namespace_adapter);
    static close_capture_t held;
    held = (close_capture_t){.owner = &fixture.namespace_adapter};
    check_equal(lookup.start(lookup.context, &request, capture_closed_read, &held), M3_NAMESPACE_LOOKUP_OK);
    check_equal(propose_manifest(&fixture, 4u, second_key, sizeof(second_key) - 1u,
        fixture.updated, fixture.updated_size), SALTS_ENOSPC);
    tr_raft_service_status_t status;
    check_equal(tr_raft_service_status(service, &status), SALTS_OK);
    check_true(status.faulted);
    check_equal(status.core.log_base_index, 2u);
    check_equal(status.completed_read_count, 1u);
    size_t completed = 0u;
    check_equal(m3_namespace_raft_adapter_poll_v1(fixture.namespace_adapter, &completed), SALTS_EPROTO);
    check_equal(completed, 1u);
    check_equal(held.calls, 1u);
    check_equal(held.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_equal(held.reentrant_close, SALTS_EBUSY);
    inspect_closed_checkpoint(&fixture, &boot.wal, 2u, 4u);
    check_equal(held.calls, 1u);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_ENOSPC);
    check_null(fixture.namespace_adapter);
    check_equal(fixture.restored.applied_index, 0u);
    check_equal(fixture.restored.count, 0u);
    boot.wal.max_snapshot_bytes = SNAPSHOT_CAPACITY;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    verify_local(&fixture, 4u, key, sizeof(key) - 1u, fixture.original, fixture.original_size);
    verify_local(&fixture, 4u, second_key, sizeof(second_key) - 1u, fixture.updated, fixture.updated_size);
    inspect_closed_checkpoint(&fixture, &boot.wal, 4u, 4u);
  }

  it("publishes a complete recovery and releases the WAL on failure and shutdown") {
    static const tr_raft_conf_t members = {
        .phase = TR_RAFT_CONF_FINAL, .transition_id = 1u, .member_count = 1u,
        .members = {{1u, TR_RAFT_CONF_OLD_VOTER | TR_RAFT_CONF_NEW_VOTER}}};
    static const tr_raft_node_id_t voter = 1u;
    const m3_namespace_lookup_request_v1_t request = {
        .tenant_id = {9u}, .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
        .object_key = key, .object_key_size = sizeof(key) - 1u, .require_linearizable = 1u};
    char path_prefix[SALTS_FS_MAX_PATH];
    check_equal(fs_path_join(path_prefix, sizeof(path_prefix), fixture.directory, "raft"), SALTS_OK);
    tr_raft_wal_storage_config_t config = {
        .path_prefix = path_prefix, .segment_bytes = TR_RAFT_WAL_MIN_SEGMENT_BYTES,
        .max_transaction_bytes = WAL_TRANSACTION_BYTES, .max_live_segments = WAL_SEGMENTS,
        .max_log_entries = WAL_CAPACITY, .max_snapshot_bytes = SNAPSHOT_CAPACITY,
        .create_if_missing = true};
    check_equal(tr_raft_wal_storage_open(&config, &fixture.wal), SALTS_OK);
    check_equal(tr_raft_wal_storage_load(fixture.wal, &fixture.recovery), SALTS_OK);
    tr_raft_core_config_t empty_core = {.initial_applied_index = 99u};
    check_equal(m3_namespace_raft_restore_wal_v1(
        &fixture.restored, &fixture.recovery, &empty_core), SALTS_OK);
    check_null(empty_core.initial_log_entries);
    check_equal(empty_core.initial_log_entry_count, 0u);
    check_equal(empty_core.initial_applied_index, 0u);
    check_equal(empty_core.initial_commit_index, 0u);
    tr_raft_wal_recovery_destroy(&fixture.recovery);

    fixture.original = make_manifest(0x31u, &fixture.original_size);
    fixture.updated = make_manifest(0x32u, &fixture.updated_size);
    check_equal(m3_namespace_local_store_apply_put_v1(&fixture.source, CHECKPOINT_INDEX,
        request.tenant_id, bucket, request.bucket_size, key, request.object_key_size,
        fixture.original, fixture.original_size), M3_NAMESPACE_LOCAL_OK);
    check_equal(m3_namespace_local_store_encode_snapshot_v1(
        &fixture.source, &fixture.snapshot, &fixture.snapshot_size), M3_NAMESPACE_LOCAL_OK);
    check_equal(tr_raft_wal_storage_install_snapshot(fixture.wal, 2u, CHECKPOINT_INDEX,
        1u, &members, fixture.snapshot, fixture.snapshot_size), SALTS_OK);

    const m3_namespace_raft_command_v1_t updated = {
        .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u},
        .bucket = bucket, .bucket_size = request.bucket_size,
        .object_key = key, .object_key_size = request.object_key_size,
        .manifest_bytes = fixture.updated, .manifest_size = fixture.updated_size};
    m3_namespace_raft_command_v1_t inserted = updated;
    inserted.object_key = second_key;
    inserted.object_key_size = sizeof(second_key) - 1u;
    tr_raft_entry_t suffix[] = {
        {.index = CHECKPOINT_INDEX + 1u, .term = 2u, .command_id = CHECKPOINT_INDEX + 1u},
        {.index = COMMITTED_INDEX, .term = 2u, .command_id = COMMITTED_INDEX}};
    check_equal(m3_namespace_raft_command_encode_v1(
        &updated, suffix[0].data, sizeof(suffix[0].data), &suffix[0].data_length), SALTS_OK);
    check_equal(m3_namespace_raft_command_encode_v1(
        &inserted, suffix[1].data, sizeof(suffix[1].data), &suffix[1].data_length), SALTS_OK);
    tr_raft_storage_t storage;
    check_equal(tr_raft_wal_storage_bind(fixture.wal, &storage), SALTS_OK);
    check_equal(storage.begin(storage.context), SALTS_OK);
    check_equal(storage.append_log(storage.context, suffix, 2u), SALTS_OK);
    check_equal(storage.write_commit_index(storage.context, COMMITTED_INDEX), SALTS_OK);
    check_equal(storage.commit(storage.context), SALTS_OK);
    const int close_result = tr_raft_wal_storage_close(fixture.wal);
    fixture.wal = NULL;
    check_equal(close_result, SALTS_OK);

    config.create_if_missing = false;
    check_equal(tr_raft_wal_storage_open(&config, &fixture.wal), SALTS_OK);
    check_equal(tr_raft_wal_storage_load(fixture.wal, &fixture.recovery), SALTS_OK);
    check_equal(fixture.recovery.snapshot_index, CHECKPOINT_INDEX);
    check_equal(fixture.recovery.commit_index, COMMITTED_INDEX);
    check_equal(fixture.recovery.entry_count, 2u);
    const m3_namespace_raft_wal_config_v1_t boot = {
        .wal = config,
        .core = {.self_id = voter, .voters = &voter, .voter_count = 1u,
            .heartbeat_ticks = 1u, .election_min_ticks = 3u, .election_max_ticks = 5u,
            .initial_election_timeout_ticks = 3u, .max_log_entries = WAL_CAPACITY},
        .transport = {.enqueue = discard_message},
        .max_pending_reads = 4u};
    tr_raft_core_config_t recovered_core = boot.core;
    recovered_core.initial_term = 99u;
    tr_raft_wal_recovery_t mismatched = fixture.recovery;
    --mismatched.snapshot_index;
    check_equal(m3_namespace_raft_restore_wal_v1(
        &fixture.restored, &mismatched, &recovered_core), SALTS_EPROTO);
    tr_raft_wal_recovery_t shortened = fixture.recovery;
    shortened.snapshot_source.read_at = read_empty;
    check_equal(m3_namespace_raft_restore_wal_v1(
        &fixture.restored, &shortened, &recovered_core), SALTS_EPROTO);
    check_equal(recovered_core.initial_term, 99u);
    check_equal(fixture.restored.count, 0u);
    check_equal(fixture.restored.applied_index, 0u);

    shortened.snapshot_source.read_at = read_short;
    shortened.snapshot_source.context = &fixture.recovery.snapshot_source;
    check_equal(m3_namespace_raft_restore_wal_v1(
        &fixture.restored, &shortened, &recovered_core), SALTS_OK);
    check_equal(recovered_core.initial_applied_index, CHECKPOINT_INDEX);
    check_equal(recovered_core.initial_commit_index, COMMITTED_INDEX);
    static lookup_expectation_t expected;
    expected = (lookup_expectation_t){fixture.original, fixture.original_size, CHECKPOINT_INDEX, 0u};
    check_equal(m3_namespace_local_store_lookup_at_least_v1(
        &fixture.restored, COMMITTED_INDEX, &request, check_manifest, &expected),
        M3_NAMESPACE_LOOKUP_STALE);
    check_equal(expected.calls, 0u);
    check_equal(m3_namespace_local_store_lookup_at_least_v1(
        &fixture.restored, CHECKPOINT_INDEX, &request, check_manifest, &expected),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(expected.calls, 1u);

    tr_raft_wal_recovery_destroy(&fixture.recovery);
    const int inspection_close = tr_raft_wal_storage_close(fixture.wal);
    fixture.wal = NULL;
    check_equal(inspection_close, SALTS_OK);
    m3_namespace_local_store_destroy_v1(&fixture.restored);
    init_namespace(&fixture.restored, 1u);
    m3_namespace_local_entry_t *empty_entries = fixture.restored.entries;
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_ENOMEM);
    check_null(fixture.namespace_adapter);
    check_true(fixture.restored.entries == empty_entries);
    check_equal(fixture.restored.count, 0u);
    check_equal(fixture.restored.applied_index, 0u);
    m3_namespace_local_store_destroy_v1(&fixture.restored);
    init_namespace(&fixture.restored, NAMESPACE_CAPACITY);

    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    tr_raft_service_t *service = m3_namespace_raft_adapter_service_v1(fixture.namespace_adapter);
    check_not_null(service);
    check_equal(fixture.restored.applied_index, COMMITTED_INDEX);
    check_equal(fixture.restored.count, 2u);
    expected = (lookup_expectation_t){fixture.updated, fixture.updated_size, COMMITTED_INDEX, 0u};
    check_equal(m3_namespace_local_store_lookup_at_least_v1(
        &fixture.restored, COMMITTED_INDEX, &request, check_manifest, &expected),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(expected.calls, 1u);

    const tr_raft_tick_t election = {.elapsed_ticks = 3u, .next_election_timeout_ticks = 3u};
    check_equal(tr_raft_service_tick(service, &election), SALTS_OK);
    tr_raft_service_status_t status;
    check_equal(tr_raft_service_status(service, &status), SALTS_OK);
    check_equal(status.core.role, TR_RAFT_LEADER);
    tr_raft_operation_status_t receipt;
    check_equal(m3_namespace_raft_propose_v1(fixture.namespace_adapter,
        COMMITTED_INDEX + 1u, &updated, &receipt), SALTS_OK);
    check_equal(tr_raft_service_poll(service), SALTS_OK);
    check_greater(fixture.restored.applied_index, (uint64_t)COMMITTED_INDEX);

    const m3_namespace_lookup_adapter_v1_t lookup =
        m3_namespace_raft_lookup_adapter_v1(fixture.namespace_adapter);
    expected.applied_index = fixture.restored.applied_index;
    expected.calls = 0u;
    check_equal(lookup.start(lookup.context, &request, check_manifest, &expected),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(expected.calls, 0u);
    size_t completed = 0u;
    check_equal(m3_namespace_raft_adapter_poll_v1(fixture.namespace_adapter, &completed), SALTS_OK);
    check_equal(completed, 1u);
    check_equal(expected.calls, 1u);

    static close_capture_t closed;
    closed = (close_capture_t){.owner = &fixture.namespace_adapter};
    check_equal(lookup.start(lookup.context, &request, capture_closed_read, &closed),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(closed.calls, 0u);
    const uint64_t last_applied = fixture.restored.applied_index;
    check_equal(m3_namespace_raft_adapter_close_v1(&fixture.namespace_adapter), SALTS_OK);
    check_null(fixture.namespace_adapter);
    check_equal(closed.calls, 1u);
    check_equal(closed.result, M3_NAMESPACE_LOOKUP_UNAVAILABLE);
    check_equal(closed.reentrant_close, SALTS_EBUSY);
    check_equal(fixture.restored.applied_index, last_applied);

    m3_namespace_local_store_destroy_v1(&fixture.restored);
    init_namespace(&fixture.restored, NAMESPACE_CAPACITY);
    check_equal(m3_namespace_raft_adapter_open_wal_v1(
        &boot, &fixture.restored, &fixture.namespace_adapter), SALTS_OK);
    check_equal(fixture.restored.applied_index, last_applied);
    expected.calls = 0u;
    check_equal(m3_namespace_local_store_lookup_at_least_v1(
        &fixture.restored, last_applied, &request, check_manifest, &expected),
        M3_NAMESPACE_LOOKUP_OK);
    check_equal(expected.calls, 1u);
  }
}
