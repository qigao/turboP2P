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
