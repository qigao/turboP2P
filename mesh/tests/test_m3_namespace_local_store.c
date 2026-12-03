#include "m3_namespace_local_store.h"
#include "m3_namespace_raft_command.h"
#include "m3_namespace_read_index.h"
#include "m3_object_manifest.h"
#include "m3_object_transfer.h"

#include "tinytest.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <file/fs.h>
#include <threads/threads.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  TEST_NAMESPACE_CAPACITY = 2,
  TEST_MAX_BUCKET_BYTES = 32,
  TEST_MAX_OBJECT_KEY_BYTES = 64,
  TEST_MAX_MANIFEST_BYTES = 512,
  TEST_MAX_OBJECT_BYTES = 1024,
  TEST_MAX_CHUNKS = 4
};

typedef struct {
  size_t calls;
  m3_namespace_lookup_result_t result;
  uint8_t manifest[TEST_MAX_MANIFEST_BYTES];
  size_t manifest_size;
  uint64_t applied_index;
  uint8_t linearizable;
} namespace_lookup_capture_t;

static void fill_bytes(uint8_t *bytes, size_t size, uint8_t value) { memset(bytes, value, size); }

static uint8_t *make_manifest(uint8_t seed, size_t *out_size) {
  m3_chunk_cid_v1_t chunk;
  m3_object_manifest_v1_t manifest;
  uint8_t *bytes = NULL;

  memset(&chunk, 0, sizeof(chunk));
  chunk.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
  chunk.size = 4u;
  fill_bytes(chunk.digest, sizeof(chunk.digest), seed);
  memset(&manifest, 0, sizeof(manifest));
  manifest.version = M3_OBJECT_MANIFEST_VERSION;
  manifest.object_cid.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
  manifest.object_cid.size = chunk.size;
  fill_bytes(manifest.object_cid.digest, sizeof(manifest.object_cid.digest), (uint8_t)(seed + 1u));
  manifest.chunks = &chunk;
  manifest.chunk_count = 1u;
  check_equal(m3_object_manifest_encode_v1(&manifest, TEST_MAX_OBJECT_BYTES, TEST_MAX_CHUNKS,
                                            &bytes, out_size),
               M3_OBJECT_MANIFEST_OK);
  check_not_null(bytes);
  return bytes;
}

static void init_store(m3_namespace_local_store_v1_t *store, size_t capacity) {
  memset(store, 0, sizeof(*store));
  check_equal(m3_namespace_local_store_init_v1(store, capacity, TEST_MAX_BUCKET_BYTES,
                                                TEST_MAX_OBJECT_KEY_BYTES, TEST_MAX_MANIFEST_BYTES,
                                                TEST_MAX_OBJECT_BYTES, TEST_MAX_CHUNKS),
               M3_NAMESPACE_LOCAL_OK);
}

static void capture_lookup(m3_namespace_lookup_result_t result,
                           const m3_namespace_lookup_response_v1_t *response, void *user_data) {
  namespace_lookup_capture_t *capture = (namespace_lookup_capture_t *)user_data;

  capture->calls++;
  capture->result = result;
  if (response) {
    check_less_equal(response->manifest_size, sizeof(capture->manifest));
    memcpy(capture->manifest, response->manifest_bytes, response->manifest_size);
    capture->manifest_size = response->manifest_size;
    capture->applied_index = response->applied_index;
    capture->linearizable = response->linearizable;
  }
}

static namespace_lookup_capture_t
lookup(m3_namespace_local_store_v1_t *store,
       const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const char *bucket,
       const char *object_key) {
  m3_namespace_lookup_adapter_v1_t adapter = m3_namespace_local_store_adapter_v1(store);
  m3_namespace_lookup_request_v1_t request;
  namespace_lookup_capture_t capture;

  memset(&request, 0, sizeof(request));
  memset(&capture, 0, sizeof(capture));
  memcpy(request.tenant_id, tenant_id, sizeof(request.tenant_id));
  request.bucket = (const uint8_t *)bucket;
  request.bucket_size = strlen(bucket);
  request.object_key = (const uint8_t *)object_key;
  request.object_key_size = strlen(object_key);
  request.require_linearizable = 1u;
  check_not_null(adapter.start);
  check_equal(adapter.start(adapter.context, &request, capture_lookup, &capture),
               M3_NAMESPACE_LOOKUP_OK);
  return capture;
}

static void apply_replay_sequence(m3_namespace_local_store_v1_t *store,
                                  const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                                  const uint8_t *first_manifest, size_t first_manifest_size,
                                  const uint8_t *second_manifest, size_t second_manifest_size) {
  static const uint8_t bucket[] = "bucket";
  static const uint8_t object_key[] = "object";

  check_equal(m3_namespace_local_store_apply_put_v1(
                   store, 1u, tenant_id, bucket, sizeof(bucket) - 1u, object_key,
                   sizeof(object_key) - 1u, first_manifest, first_manifest_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   store, 2u, tenant_id, bucket, sizeof(bucket) - 1u, object_key,
                   sizeof(object_key) - 1u, second_manifest, second_manifest_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(store, 3u, tenant_id, bucket,
                                                           sizeof(bucket) - 1u, object_key,
                                                           sizeof(object_key) - 1u),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   store, 4u, tenant_id, bucket, sizeof(bucket) - 1u, object_key,
                   sizeof(object_key) - 1u, first_manifest, first_manifest_size),
               M3_NAMESPACE_LOCAL_OK);
}

enum { TEST_LIST_MAX_ITEMS = 8 };

typedef struct {
  size_t calls;
  size_t bucket_size[TEST_LIST_MAX_ITEMS];
  size_t object_key_size[TEST_LIST_MAX_ITEMS];
  size_t manifest_size[TEST_LIST_MAX_ITEMS];
  uint8_t bucket[TEST_LIST_MAX_ITEMS][TEST_MAX_BUCKET_BYTES];
  uint8_t object_key[TEST_LIST_MAX_ITEMS][TEST_MAX_OBJECT_KEY_BYTES];
  uint8_t manifest[TEST_LIST_MAX_ITEMS][TEST_MAX_MANIFEST_BYTES];
} namespace_list_capture_t;

static void capture_list(const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
                         size_t object_key_size, const uint8_t *manifest_bytes,
                         size_t manifest_size, void *user_data) {
  namespace_list_capture_t *capture = (namespace_list_capture_t *)user_data;

  check_true(capture->calls < TEST_LIST_MAX_ITEMS);
  if (capture->calls >= TEST_LIST_MAX_ITEMS)
    return;
  check_less_equal(bucket_size, sizeof(capture->bucket[capture->calls]));
  check_less_equal(object_key_size, sizeof(capture->object_key[capture->calls]));
  check_less_equal(manifest_size, sizeof(capture->manifest[capture->calls]));
  memcpy(capture->bucket[capture->calls], bucket, bucket_size);
  capture->bucket_size[capture->calls] = bucket_size;
  memcpy(capture->object_key[capture->calls], object_key, object_key_size);
  capture->object_key_size[capture->calls] = object_key_size;
  memcpy(capture->manifest[capture->calls], manifest_bytes, manifest_size);
  capture->manifest_size[capture->calls] = manifest_size;
  capture->calls++;
}

static void run_list(const m3_namespace_local_store_v1_t *store,
                     const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                     const char *bucket, const char *prefix, namespace_list_capture_t *capture) {
  memset(capture, 0, sizeof(*capture));
  check_equal(m3_namespace_local_store_list_v1(
                   store, tenant_id, bucket ? (const uint8_t *)bucket : NULL,
                   bucket ? strlen(bucket) : 0u, prefix ? (const uint8_t *)prefix : NULL,
                   prefix ? strlen(prefix) : 0u, capture_list, capture),
               M3_NAMESPACE_LOCAL_OK);
}

static void test_persist_load_round_trip(void) {
  m3_namespace_local_store_v1_t store;
  m3_namespace_local_store_v1_t loaded;
  namespace_list_capture_t capture;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  char *root = tt_make_temp_dir("m3ns");
  uint8_t *manifest_one;
  uint8_t *manifest_two;
  uint8_t *manifest_three;
  size_t manifest_one_size = 0u;
  size_t manifest_two_size = 0u;
  size_t manifest_three_size = 0u;

  check_not_null(root);
  fill_bytes(tenant_id, sizeof(tenant_id), 5u);
  manifest_one = make_manifest(41u, &manifest_one_size);
  manifest_two = make_manifest(42u, &manifest_two_size);
  manifest_three = make_manifest(43u, &manifest_three_size);

  init_store(&store, 3u);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 1u, tenant_id, (const uint8_t *)"bucket-a", 8u, (const uint8_t *)"alpha",
                   5u, manifest_one, manifest_one_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 2u, tenant_id, (const uint8_t *)"bucket-a", 8u, (const uint8_t *)"beta",
                   4u, manifest_two, manifest_two_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 3u, tenant_id, (const uint8_t *)"bucket-b", 8u, (const uint8_t *)"gamma",
                   5u, manifest_three, manifest_three_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&store, 4u, tenant_id,
                                                           (const uint8_t *)"bucket-a", 8u,
                                                           (const uint8_t *)"alpha", 5u),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(store.applied_index, 4u);
  check_equal(store.count, 3u);

  /* persist is idempotent: a second call must produce the same state */
  check_equal(m3_namespace_local_store_persist_v1(&store, root), M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_persist_v1(&store, root), M3_NAMESPACE_LOCAL_OK);
  m3_namespace_local_store_destroy_v1(&store);

  init_store(&loaded, 3u);
  check_equal(m3_namespace_local_store_load_v1(&loaded, root, 3u), M3_NAMESPACE_LOCAL_OK);
  check_equal(loaded.applied_index, 4u);
  check_equal(loaded.count, 3u);

  /* tombstone survives the round trip and live objects resolve */
  run_list(&loaded, tenant_id, NULL, NULL, &capture);
  check_equal(capture.calls, 2u);
  check_equal(capture.bucket[0], "bucket-a", 8u);
  check_equal(capture.object_key[0], "beta", 4u);
  check_equal(capture.manifest_size[0], manifest_two_size);
  check_equal(capture.manifest[0], manifest_two, manifest_two_size);
  check_equal(capture.bucket[1], "bucket-b", 8u);
  check_equal(capture.object_key[1], "gamma", 5u);
  check_equal(capture.manifest_size[1], manifest_three_size);
  check_equal(capture.manifest[1], manifest_three, manifest_three_size);

  run_list(&loaded, tenant_id, "bucket-a", "b", &capture);
  check_equal(capture.calls, 1u);
  check_equal(capture.object_key[0], "beta", 4u);

  run_list(&loaded, tenant_id, "bucket-a", "z", &capture);
  check_equal(capture.calls, 0u);

  run_list(&loaded, tenant_id, "bucket-missing", NULL, &capture);
  check_equal(capture.calls, 0u);

  {
    namespace_lookup_capture_t lookup_capture = lookup(&loaded, tenant_id, "bucket-b", "gamma");
    check_equal(lookup_capture.calls, 1u);
    check_equal(lookup_capture.result, M3_NAMESPACE_LOOKUP_OK);
    check_equal(lookup_capture.applied_index, 4u);
    check_equal(lookup_capture.manifest_size, manifest_three_size);
    check_equal(lookup_capture.manifest, manifest_three, manifest_three_size);
  }

  m3_namespace_local_store_destroy_v1(&loaded);
  check_equal(tt_remove_tree(root), 0);
  free(root);
  m3_object_manifest_bytes_free_v1(manifest_three);
  m3_object_manifest_bytes_free_v1(manifest_two);
  m3_object_manifest_bytes_free_v1(manifest_one);
}

static void test_load_first_run_returns_empty(void) {
  m3_namespace_local_store_v1_t store;
  char *root = tt_make_temp_dir("m3ns");
  char missing_root[512];

  check_not_null(root);

  /* no state file in an existing root: first run */
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_load_v1(&store, root, TEST_NAMESPACE_CAPACITY),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(store.count, 0u);
  check_equal(store.applied_index, 0u);

  /* loading into a non-empty store is rejected */
  {
    uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
    fill_bytes(tenant_id, sizeof(tenant_id), 3u);
    check_equal(m3_namespace_local_store_apply_tombstone_v1(&store, 1u, tenant_id,
                                                             (const uint8_t *)"bucket", 6u,
                                                             (const uint8_t *)"missing", 7u),
                 M3_NAMESPACE_LOCAL_OK);
    check_equal(m3_namespace_local_store_load_v1(&store, root, TEST_NAMESPACE_CAPACITY),
                 M3_NAMESPACE_LOCAL_INVALID_STATE);
  }
  m3_namespace_local_store_destroy_v1(&store);

  /* a capacity mismatch is rejected */
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_load_v1(&store, root, TEST_NAMESPACE_CAPACITY + 1u),
               M3_NAMESPACE_LOCAL_INVALID_ARG);
  m3_namespace_local_store_destroy_v1(&store);

  /* a missing root directory is also a first run */
  snprintf(missing_root, sizeof(missing_root), "%s%cno-such-dir", root, '/');
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_load_v1(&store, missing_root, TEST_NAMESPACE_CAPACITY),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(store.count, 0u);
  check_equal(store.applied_index, 0u);
  m3_namespace_local_store_destroy_v1(&store);

  check_equal(tt_remove_tree(root), 0);
  free(root);
}

static void test_load_corrupt_file_fails(void) {
  m3_namespace_local_store_v1_t store;
  char *root = tt_make_temp_dir("m3ns");
  char state_path[512];
  static const uint8_t garbage[] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

  check_not_null(root);
  /* the module-owned state file name; load reads exactly this path */
  snprintf(state_path, sizeof(state_path), "%s%cnamespace.bin", root, '/');

  /* garbage bytes are rejected as corrupt */
  check_equal(tt_write_file(state_path, garbage, sizeof(garbage)), 0);
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_load_v1(&store, root, TEST_NAMESPACE_CAPACITY),
               M3_NAMESPACE_LOCAL_CORRUPT);
  check_equal(store.count, 0u);
  check_equal(store.applied_index, 0u);
  m3_namespace_local_store_destroy_v1(&store);

  /* a truncated header is rejected as corrupt */
  check_equal(tt_write_file(state_path, "M3NSLOC1", 8), 0);
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_load_v1(&store, root, TEST_NAMESPACE_CAPACITY),
               M3_NAMESPACE_LOCAL_CORRUPT);
  m3_namespace_local_store_destroy_v1(&store);

  check_equal(tt_remove_tree(root), 0);
  free(root);
}

static void test_list_enumerates_deterministically(void) {
  m3_namespace_local_store_v1_t store;
  namespace_list_capture_t capture;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t other_tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t zero_tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {0};
  static const uint8_t bad_bucket[] = {'b', 0x00, 'x'};
  uint8_t *manifest;
  uint8_t *manifest_two;
  size_t manifest_size = 0u;
  size_t manifest_two_size = 0u;

  fill_bytes(tenant_id, sizeof(tenant_id), 6u);
  fill_bytes(other_tenant, sizeof(other_tenant), 8u);
  manifest = make_manifest(51u, &manifest_size);
  manifest_two = make_manifest(52u, &manifest_two_size);
  init_store(&store, 4u);
  check_equal(
      m3_namespace_local_store_apply_put_v1(&store, 1u, tenant_id, (const uint8_t *)"bucket-a", 8u,
                                            (const uint8_t *)"alpha", 5u, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 2u, tenant_id, (const uint8_t *)"bucket-a", 8u, (const uint8_t *)"beta",
                   4u, manifest_two, manifest_two_size),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(
      m3_namespace_local_store_apply_put_v1(&store, 3u, tenant_id, (const uint8_t *)"bucket-b", 8u,
                                            (const uint8_t *)"gamma", 5u, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&store, 4u, tenant_id,
                                                           (const uint8_t *)"bucket-a", 8u,
                                                           (const uint8_t *)"alpha", 5u),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 5u, other_tenant, (const uint8_t *)"bucket-a", 8u,
                   (const uint8_t *)"zeta", 4u, manifest_two, manifest_two_size),
               M3_NAMESPACE_LOCAL_OK);

  /* all buckets, insertion order, tombstone skipped, tenant filtered */
  run_list(&store, tenant_id, NULL, NULL, &capture);
  check_equal(capture.calls, 2u);
  check_equal(capture.bucket[0], "bucket-a", 8u);
  check_equal(capture.object_key[0], "beta", 4u);
  check_equal(capture.bucket[1], "bucket-b", 8u);
  check_equal(capture.object_key[1], "gamma", 5u);
  check_equal(capture.manifest[0], manifest_two, manifest_two_size);
  check_equal(capture.manifest[1], manifest, manifest_size);

  /* single bucket with prefix filter */
  run_list(&store, tenant_id, "bucket-a", "b", &capture);
  check_equal(capture.calls, 1u);
  check_equal(capture.object_key[0], "beta", 4u);

  /* tombstoned alpha never matches even under its own prefix */
  run_list(&store, tenant_id, "bucket-a", "al", &capture);
  check_equal(capture.calls, 0u);

  run_list(&store, tenant_id, "bucket-b", NULL, &capture);
  check_equal(capture.calls, 1u);
  check_equal(capture.object_key[0], "gamma", 5u);

  /* empty prefix matches every key in the bucket */
  run_list(&store, tenant_id, "bucket-b", "", &capture);
  check_equal(capture.calls, 1u);

  /* the other tenant only sees its own object */
  run_list(&store, other_tenant, NULL, NULL, &capture);
  check_equal(capture.calls, 1u);
  check_equal(capture.bucket[0], "bucket-a", 8u);
  check_equal(capture.object_key[0], "zeta", 4u);

  /* invalid arguments are rejected */
  check_equal(m3_namespace_local_store_list_v1(&store, tenant_id, NULL, 0u, NULL, 0u, NULL, NULL),
               M3_NAMESPACE_LOCAL_INVALID_ARG);
  check_equal(
      m3_namespace_local_store_list_v1(&store, NULL, NULL, 0u, NULL, 0u, capture_list, &capture),
      M3_NAMESPACE_LOCAL_INVALID_ARG);
  check_equal(m3_namespace_local_store_list_v1(&store, zero_tenant, NULL, 0u, NULL, 0u,
                                                capture_list, &capture),
               M3_NAMESPACE_LOCAL_INVALID_ARG);
  check_equal(m3_namespace_local_store_list_v1(&store, tenant_id, bad_bucket, sizeof(bad_bucket),
                                                NULL, 0u, capture_list, &capture),
               M3_NAMESPACE_LOCAL_INVALID_ARG);

  m3_namespace_local_store_destroy_v1(&store);
  m3_object_manifest_bytes_free_v1(manifest_two);
  m3_object_manifest_bytes_free_v1(manifest);
}

static void test_replay_is_deterministic_and_fenced(void) {
  m3_namespace_local_store_v1_t first;
  m3_namespace_local_store_v1_t replay;
  namespace_lookup_capture_t first_lookup;
  namespace_lookup_capture_t replay_lookup;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t *manifest_one;
  uint8_t *manifest_two;
  size_t manifest_one_size = 0u;
  size_t manifest_two_size = 0u;

  fill_bytes(tenant_id, sizeof(tenant_id), 7u);
  manifest_one = make_manifest(11u, &manifest_one_size);
  manifest_two = make_manifest(21u, &manifest_two_size);
  init_store(&first, TEST_NAMESPACE_CAPACITY);
  init_store(&replay, TEST_NAMESPACE_CAPACITY);

  apply_replay_sequence(&first, tenant_id, manifest_one, manifest_one_size, manifest_two,
                        manifest_two_size);
  apply_replay_sequence(&replay, tenant_id, manifest_one, manifest_one_size, manifest_two,
                        manifest_two_size);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&first, 4u, tenant_id,
                                                           (const uint8_t *)"bucket", 6u,
                                                           (const uint8_t *)"object", 6u),
               M3_NAMESPACE_LOCAL_OUT_OF_ORDER);

  first_lookup = lookup(&first, tenant_id, "bucket", "object");
  replay_lookup = lookup(&replay, tenant_id, "bucket", "object");
  check_equal(first_lookup.calls, 1u);
  check_equal(first_lookup.result, M3_NAMESPACE_LOOKUP_OK);
  check_true(first_lookup.linearizable);
  check_equal(first_lookup.applied_index, 4u);
  check_equal(first_lookup.manifest_size, replay_lookup.manifest_size);
  check_equal(first_lookup.manifest, replay_lookup.manifest, first_lookup.manifest_size);
  check_equal(first_lookup.manifest, manifest_one, manifest_one_size);
  check_equal(first.count, replay.count);
  check_equal(first.applied_index, replay.applied_index);

  m3_namespace_local_store_destroy_v1(&replay);
  m3_namespace_local_store_destroy_v1(&first);
  m3_object_manifest_bytes_free_v1(manifest_two);
  m3_object_manifest_bytes_free_v1(manifest_one);
}

static void test_tombstones_are_idempotent_and_capacity_is_bounded(void) {
  m3_namespace_local_store_v1_t store;
  namespace_lookup_capture_t capture;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t *manifest;
  size_t manifest_size = 0u;

  fill_bytes(tenant_id, sizeof(tenant_id), 9u);
  manifest = make_manifest(31u, &manifest_size);
  init_store(&store, 1u);
  check_equal(
      m3_namespace_local_store_apply_put_v1(&store, 1u, tenant_id, (const uint8_t *)"bucket", 6u,
                                            (const uint8_t *)"one", 3u, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&store, 2u, tenant_id,
                                                           (const uint8_t *)"bucket", 6u,
                                                           (const uint8_t *)"one", 3u),
               M3_NAMESPACE_LOCAL_OK);
  capture = lookup(&store, tenant_id, "bucket", "one");
  check_equal(capture.calls, 1u);
  check_equal(capture.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&store, 3u, tenant_id,
                                                           (const uint8_t *)"bucket", 6u,
                                                           (const uint8_t *)"missing", 7u),
               M3_NAMESPACE_LOCAL_OK);
  check_equal(store.applied_index, 3u);
  check_equal(
      m3_namespace_local_store_apply_put_v1(&store, 4u, tenant_id, (const uint8_t *)"bucket", 6u,
                                            (const uint8_t *)"two", 3u, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED);
  check_equal(store.applied_index, 3u);
  check_equal(m3_namespace_local_store_apply_put_v1(
                   &store, 4u, tenant_id, (const uint8_t *)"bucket", 6u, (const uint8_t *)"one", 3u,
                   (const uint8_t *)"corrupt", 7u),
               M3_NAMESPACE_LOCAL_CORRUPT);
  check_equal(store.applied_index, 3u);

  m3_namespace_local_store_destroy_v1(&store);
  m3_object_manifest_bytes_free_v1(manifest);
}

static void test_resolved_transfer_requires_current_metadata(void) {
  static const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {1};
  static const uint8_t bucket[] = "objects";
  static const uint8_t key[] = "committed";
  m3_namespace_local_store_v1_t namespace_store;
  init_store(&namespace_store, TEST_NAMESPACE_CAPACITY);
  size_t manifest_size = 0u;
  uint8_t *manifest = make_manifest(0x41u, &manifest_size);
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_apply_put_v1(
      &namespace_store, 1u, tenant_id, bucket, sizeof(bucket) - 1u,
      key, sizeof(key) - 1u, manifest, manifest_size));
  free(manifest);
  namespace_lookup_capture_t found = lookup(&namespace_store, tenant_id, "objects", "committed");
  namespace_lookup_capture_t missing = lookup(&namespace_store, tenant_id, "objects", "missing");
  check_equal(M3_NAMESPACE_LOOKUP_OK, found.result);
  check_equal(M3_NAMESPACE_LOOKUP_NOT_FOUND, missing.result);

  char *root = tt_make_temp_dir("m3-named-read");
  check_not_null(root);
  m3_chunk_store_v1_t cas = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));
  m3_object_transfer_v1_t task = {0};
  check_equal(M3_NAMESPACE_LOOKUP_NOT_FOUND, m3_object_transfer_init_resolved_v1(
      &task, &cas, missing.result, NULL, TEST_MAX_OBJECT_BYTES));
  m3_namespace_lookup_response_v1_t response = {
      .manifest_bytes = found.manifest,
      .manifest_size = found.manifest_size,
      .applied_index = found.applied_index,
  };
  check_equal(M3_NAMESPACE_LOOKUP_STALE, m3_object_transfer_init_resolved_v1(
      &task, &cas, found.result, &response, TEST_MAX_OBJECT_BYTES));
  response.linearizable = found.linearizable;
  response.manifest_size--;
  check_equal(M3_NAMESPACE_LOOKUP_CORRUPT, m3_object_transfer_init_resolved_v1(
      &task, &cas, found.result, &response, TEST_MAX_OBJECT_BYTES));
  response.manifest_size = found.manifest_size;
  check_equal(M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED, m3_object_transfer_init_resolved_v1(
      &task, &cas, found.result, &response, 1u));
  check_equal(M3_OBJECT_TRANSFER_EMPTY, task.state);

  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_init_resolved_v1(
      &task, &cas, found.result, &response, TEST_MAX_OBJECT_BYTES));
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_progress_v1(&task));
  m3_chunk_cid_v1_t pending = {0};
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_pending_v1(&task, &pending));
  check_equal(4u, pending.size);
  check_equal(0x41u, pending.digest[0]);
  check_equal(0u, task.admitted_count);
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
  m3_namespace_local_store_destroy_v1(&namespace_store);
}

typedef struct {
  m3_namespace_lookup_adapter_v1_t local;
  m3_namespace_lookup_request_v1_t request;
  uint8_t bucket[TEST_MAX_BUCKET_BYTES];
  uint8_t key[TEST_MAX_OBJECT_KEY_BYTES];
  m3_namespace_lookup_complete_cb complete;
  void *user_data;
} deferred_lookup_t;

static m3_namespace_lookup_result_t queue_lookup(void *context,
    const m3_namespace_lookup_request_v1_t *request,
    m3_namespace_lookup_complete_cb complete, void *user_data) {
  deferred_lookup_t *deferred = context;
  if (deferred->complete) return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  if (request->bucket_size > sizeof(deferred->bucket) || request->object_key_size > sizeof(deferred->key))
    return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  deferred->request = *request;
  memcpy(deferred->bucket, request->bucket, request->bucket_size);
  memcpy(deferred->key, request->object_key, request->object_key_size);
  deferred->request.bucket = deferred->bucket;
  deferred->request.object_key = deferred->key;
  deferred->complete = complete;
  deferred->user_data = user_data;
  return M3_NAMESPACE_LOOKUP_OK;
}

static void deliver_lookup(deferred_lookup_t *deferred) {
  m3_namespace_lookup_complete_cb complete = deferred->complete;
  void *user_data = deferred->user_data;
  check_true(complete != NULL);
  deferred->complete = NULL;
  deferred->user_data = NULL;
  m3_namespace_lookup_result_t result = deferred->local.start(deferred->local.context,
      &deferred->request, complete, user_data);
  if (result != M3_NAMESPACE_LOOKUP_OK) complete(result, NULL, user_data);
}

static void wait_for_deadline(uint64_t expires) {
  for (uint64_t now = monotonic_ms(); now < expires; now = monotonic_ms()) {
    check_true(now != 0u);
    sleep_ms((uint32_t)(expires - now));
  }
}

static void test_named_lookup_owns_deferred_completion(void) {
  static const uint8_t bucket[] = "objects";
  uint8_t key[] = "committed";
  const m3_namespace_lookup_request_v1_t request = {.tenant_id = {1}, .bucket = bucket,
      .bucket_size = sizeof(bucket) - 1u, .object_key = key, .object_key_size = sizeof(key) - 1u,
      .require_linearizable = 1u};
  m3_namespace_local_store_v1_t namespace_store;
  init_store(&namespace_store, TEST_NAMESPACE_CAPACITY);
  size_t manifest_size = 0u;
  uint8_t *manifest = make_manifest(0x41u, &manifest_size);
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_apply_put_v1(&namespace_store,
      1u, request.tenant_id, request.bucket, request.bucket_size, request.object_key,
      request.object_key_size, manifest, manifest_size));
  m3_object_manifest_bytes_free_v1(manifest);
  deferred_lookup_t deferred = {.local = m3_namespace_local_store_adapter_v1(&namespace_store)};
  const m3_namespace_lookup_adapter_v1_t adapter = {.context = &deferred, .start = queue_lookup};
  char *root = tt_make_temp_dir("m3-deferred-read");
  check_not_null(root);
  m3_chunk_store_v1_t cas = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));

  m3_object_transfer_v1_t task = {0}, rejected = {0};
  m3_chunk_cid_v1_t pending = {0};
  m3_object_snapshot_v1_t snapshot = {0};
  const uint64_t deadline = monotonic_ms() + 5000u;
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, deadline));
  check_equal(M3_OBJECT_TRANSFER_LOOKUP_PENDING, task.state);
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_progress_v1(&task));
  check_equal(M3_OBJECT_TRANSFER_INVALID_STATE, m3_object_transfer_pending_v1(&task, &pending));
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_destroy_v1(&task));
  check_equal(M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED, m3_object_transfer_start_named_v1(
      &rejected, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, deadline));
  check_equal(M3_OBJECT_TRANSFER_EMPTY, rejected.state);

  key[0] = 'x';
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_cancel_v1(&task));
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_take_v1(&task, &snapshot));
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_destroy_v1(&task));
  deliver_lookup(&deferred);
  check_equal(M3_NAMESPACE_LOOKUP_OK, task.lookup_result);
  check_equal(M3_OBJECT_TRANSFER_CANCELLED, m3_object_transfer_progress_v1(&task));
  check_equal(M3_OBJECT_TRANSFER_CANCELLED, m3_object_transfer_take_v1(&task, &snapshot));
  check_equal(0u, task.manifest.manifest.version);
  check_equal(0u, task.admitted_count);
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));

  key[0] = 'c';
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, monotonic_ms() + 5000u));
  deliver_lookup(&deferred);
  check_equal(M3_OBJECT_TRANSFER_SCANNING, task.state);
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_progress_v1(&task));
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_pending_v1(&task, &pending));
  check_equal(0x41u, pending.digest[0]);
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));

  check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, monotonic_ms()));
  check_equal(M3_OBJECT_TRANSFER_EMPTY, task.state);
  check_true(deferred.complete == NULL);
  /* Exercise callback-time expiry and expiry first observed by progress. */
  enum { LOOKUP_TIMEOUT_MS = 250 };
  for (int progress_first = 0; progress_first < 2; ++progress_first) {
    const uint64_t expires = monotonic_ms() + LOOKUP_TIMEOUT_MS;
    check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(&task, &cas, &adapter,
        &request, TEST_MAX_OBJECT_BYTES, expires));
    wait_for_deadline(expires);
    if (progress_first) {
      check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_progress_v1(&task));
      check_equal(M3_OBJECT_TRANSFER_LOOKUP_DRAINING, task.state);
      check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, task.lookup_result);
      check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_cancel_v1(&task));
    }
    check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_destroy_v1(&task));
    deliver_lookup(&deferred);
    check_equal(M3_OBJECT_TRANSFER_LOOKUP_FAILED, m3_object_transfer_progress_v1(&task));
    check_equal(M3_OBJECT_TRANSFER_LOOKUP_FAILED, m3_object_transfer_take_v1(&task, &snapshot));
    check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, task.lookup_result);
    check_equal(0u, task.manifest.manifest.version);
    check_equal(0u, task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));
  }

  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
  m3_namespace_local_store_destroy_v1(&namespace_store);
}

static void test_named_read_deadline_after_lookup(void) {
  static const uint8_t payload[] = {0x01, 0x23, 0x45, 0x67};
  static const uint8_t bucket[] = "objects", key[] = "deadline";
  const m3_namespace_lookup_request_v1_t request = {.tenant_id = {1}, .bucket = bucket,
      .bucket_size = sizeof(bucket) - 1u, .object_key = key, .object_key_size = sizeof(key) - 1u,
      .require_linearizable = 1u};
  char *root = tt_make_temp_dir("m3-read-deadline");
  check_not_null(root);
  m3_chunk_store_v1_t cas = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));
  m3_chunk_cid_v1_t cid = {0}, manifest_cid = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(payload, sizeof(payload), &cid));
  check_equal(M3_CHUNK_STORE_OK, m3_object_prepare_local_v1(&cas, &cid, payload, sizeof(payload),
      TEST_MAX_OBJECT_BYTES, sizeof(payload), NULL, &manifest_cid));
  uint8_t manifest[TEST_MAX_MANIFEST_BYTES];
  size_t manifest_size = 0u;
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_read_range_v1(&cas, &manifest_cid, 0u,
      (size_t)manifest_cid.size, manifest, &manifest_size));
  m3_namespace_local_store_v1_t metadata;
  init_store(&metadata, TEST_NAMESPACE_CAPACITY);
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_apply_put_v1(&metadata, 1u,
      request.tenant_id, request.bucket, request.bucket_size, request.object_key,
      request.object_key_size, manifest, manifest_size));
  const m3_namespace_lookup_adapter_v1_t adapter = m3_namespace_local_store_adapter_v1(&metadata);
  m3_object_transfer_v1_t scanning = {0}, planned = {0}, prepared = {0};
  m3_object_transfer_v1_t *tasks[] = {&scanning, &planned, &prepared};
  enum { READ_TIMEOUT_MS = 500 };
  const uint64_t expires = monotonic_ms() + READ_TIMEOUT_MS;
  for (size_t i = 0; i < sizeof(tasks) / sizeof(tasks[0]); ++i) {
    check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(tasks[i], &cas, &adapter,
        &request, TEST_MAX_OBJECT_BYTES, expires));
    check_equal(M3_OBJECT_TRANSFER_SCANNING, tasks[i]->state);
    check_equal(expires, tasks[i]->deadline_ms);
  }
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_progress_v1(&prepared));
  check_true(prepared.snapshot.initialized);
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_delete_v1(&cas, &cid));
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_progress_v1(&planned));
  check_equal(M3_OBJECT_TRANSFER_NEED_REQUEST, planned.state);

  wait_for_deadline(expires);
  check_equal(M3_OBJECT_TRANSFER_TIMEOUT, m3_object_transfer_progress_v1(&scanning));
  check_equal(M3_OBJECT_TRANSFER_TIMEOUT, m3_object_transfer_progress_v1(&planned));
  m3_chunk_cid_v1_t pending = {0};
  check_equal(M3_OBJECT_TRANSFER_INVALID_STATE, m3_object_transfer_pending_v1(&planned, &pending));
  m3_object_snapshot_v1_t snapshot = {0};
  check_equal(M3_OBJECT_TRANSFER_TIMEOUT, m3_object_transfer_take_v1(&prepared, &snapshot));
  check_true(!snapshot.bytes && !prepared.snapshot.bytes);
  for (size_t i = 0; i < sizeof(tasks) / sizeof(tasks[0]); ++i) {
    check_equal(0u, tasks[i]->admitted_count);
    check_equal(M3_OBJECT_TRANSFER_TIMEOUT, m3_object_transfer_progress_v1(tasks[i]));
    check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(tasks[i]));
  }
  m3_namespace_local_store_destroy_v1(&metadata);
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
}

static void test_raft_command_wire_compatibility(void) {
  static const uint8_t legacy[] = {
    'M', '3', 'N', 'S', 1u, 2u, 0u, 3u, 0u, 4u, 0u, 0u,
    [12] = 7u, [44] = 'b', 'k', 't', 'n', 'a', 'm', 'e'
  };
  const m3_namespace_lookup_request_v1_t request = {
    .tenant_id = {7u}, .bucket = (const uint8_t *)"bkt", .bucket_size = 3u,
    .object_key = (const uint8_t *)"name", .object_key_size = 4u, .require_linearizable = 1u
  };
  m3_namespace_raft_command_v1_t command = {
    .type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE, .tenant_id = {7u},
    .bucket = request.bucket, .bucket_size = request.bucket_size,
    .object_key = request.object_key, .object_key_size = request.object_key_size
  };
  uint8_t bytes[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES + 1u] = {0};
  size_t size = 0u;
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(
      &command, bytes, sizeof(bytes), &size));
  check_equal(sizeof(legacy), size);
  check_equal(legacy, bytes, sizeof(legacy));
  m3_namespace_raft_command_v1_t decoded = {0};
  check_equal(SALTS_OK, m3_namespace_raft_command_decode_v1(legacy, sizeof(legacy), &decoded));
  check_equal(command.type, decoded.type);
  check_equal(command.tenant_id, decoded.tenant_id, sizeof(command.tenant_id));
  check_true(decoded.bucket == legacy + 44u && decoded.object_key == legacy + 47u);
  check_true(decoded.manifest_bytes == NULL && decoded.manifest_size == 0u);
  check_equal(SALTS_EPROTO, m3_namespace_raft_command_decode_v1(bytes, size - 1u, &decoded));
  check_equal(SALTS_EPROTO, m3_namespace_raft_command_decode_v1(bytes, size + 1u, &decoded));
  check_true(decoded.object_key == legacy + 47u);
  check_equal(SALTS_EINVAL, m3_namespace_raft_command_encode_v1(
      &command, bytes, sizeof(legacy) - 1u, &size));
  check_equal(0u, size);

  uint8_t payload[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES - sizeof(legacy) + 1u] = {0};
  command.type = M3_NAMESPACE_RAFT_COMMAND_PUT;
  command.manifest_bytes = payload;
  command.manifest_size = sizeof(payload) - 1u;
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(
      &command, bytes, sizeof(bytes), &size));
  check_equal(M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES, size);
  check_equal(SALTS_OK, m3_namespace_raft_command_decode_v1(bytes, size, &decoded));
  check_equal(command.manifest_size, decoded.manifest_size);
  check_equal(SALTS_EPROTO, m3_namespace_raft_command_decode_v1(bytes, sizeof(bytes), &decoded));
  command.manifest_size = sizeof(payload);
  check_equal(SALTS_EINVAL, m3_namespace_raft_command_encode_v1(
      &command, bytes, sizeof(bytes), &size));
  check_equal(0u, size);
}

typedef struct {
  uint64_t submitted_id;
  m3_namespace_lookup_result_t result;
} namespace_read_index_fixture_t;

static m3_namespace_lookup_result_t submit_read_index(void *context, uint64_t request_id) {
  namespace_read_index_fixture_t *fixture = context;
  fixture->submitted_id = request_id;
  return fixture->result;
}

static void test_read_index_admission_and_close(void) {
  m3_namespace_lookup_request_v1_t request = {
    .tenant_id = {9u}, .bucket = (const uint8_t *)"bkt", .bucket_size = 3u,
    .object_key = (const uint8_t *)"object", .object_key_size = 6u, .require_linearizable = 1u
  };
  m3_namespace_local_store_v1_t store;
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  m3_namespace_read_index_v1_t reads = {0};
  namespace_read_index_fixture_t provider = {0};
  check_equal(SALTS_OK, m3_namespace_read_index_init_v1(&reads, &store, 1u, 1u,
      submit_read_index, &provider));
  const m3_namespace_lookup_adapter_v1_t adapter = m3_namespace_read_index_adapter_v1(&reads);
  namespace_lookup_capture_t first = {0}, next = {0};
  request.deadline_ms = monotonic_ms();
  check_true(request.deadline_ms != 0u);
  check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, adapter.start(adapter.context, &request,
      capture_lookup, &first));
  check_equal(0u, provider.submitted_id);

  request.deadline_ms = 0u;
  check_equal(M3_NAMESPACE_LOOKUP_OK, adapter.start(adapter.context, &request,
      capture_lookup, &first));
  const uint64_t closed_id = provider.submitted_id;
  check_true(closed_id != 0u);
  check_equal(M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED, adapter.start(adapter.context, &request,
      capture_lookup, &next));
  check_equal(closed_id, provider.submitted_id);
  check_equal(0u, first.calls);
  check_equal(SALTS_OK, m3_namespace_read_index_close_v1(&reads));
  check_equal(1u, first.calls);
  check_equal(M3_NAMESPACE_LOOKUP_UNAVAILABLE, first.result);
  check_equal(0u, first.manifest_size);
  check_equal(SALTS_OK, m3_namespace_read_index_close_v1(&reads));

  check_equal(SALTS_OK, m3_namespace_read_index_init_v1(&reads, &store, 1u, 2u,
      submit_read_index, &provider));
  const m3_namespace_lookup_adapter_v1_t reopened = m3_namespace_read_index_adapter_v1(&reads);
  request.deadline_ms = monotonic_ms() + 500u;
  check_equal(M3_NAMESPACE_LOOKUP_OK, reopened.start(reopened.context, &request,
      capture_lookup, &next));
  const uint64_t next_id = provider.submitted_id;
  check_true(next_id != closed_id);
  size_t retired = 0u;
  check_equal(m3_namespace_read_index_retire_through_v1(&reads, closed_id, &retired), SALTS_EINVAL);
  check_equal(m3_namespace_read_index_retire_through_v1(&reads, next_id + 1u, &retired), SALTS_EINVAL);
  check_equal(retired, 0u);
  check_equal(SALTS_ENOENT, m3_namespace_read_index_complete_v1(&reads, closed_id, 1u));
  check_equal(1u, first.calls);
  check_equal(0u, next.calls);
  wait_for_deadline(request.deadline_ms);
  check_equal(SALTS_OK, m3_namespace_read_index_complete_v1(&reads, next_id, 1u));
  check_equal(1u, next.calls);
  check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, next.result);
  check_equal(0u, next.manifest_size);

  request.deadline_ms = 0u;
  provider.result = M3_NAMESPACE_LOOKUP_UNAVAILABLE;
  check_equal(M3_NAMESPACE_LOOKUP_UNAVAILABLE, reopened.start(reopened.context, &request,
      capture_lookup, &next));
  const uint64_t rejected_id = provider.submitted_id;
  provider.result = M3_NAMESPACE_LOOKUP_OK;
  check_equal(M3_NAMESPACE_LOOKUP_OK, reopened.start(reopened.context, &request,
      capture_lookup, &next));
  check_equal(SALTS_ENOENT, m3_namespace_read_index_complete_v1(&reads, rejected_id, 1u));
  check_equal(1u, next.calls);
  check_equal(SALTS_OK, m3_namespace_read_index_complete_v1(&reads, provider.submitted_id, 1u));
  check_equal(2u, next.calls);
  check_equal(M3_NAMESPACE_LOOKUP_STALE, next.result);
  check_equal(SALTS_OK, m3_namespace_read_index_close_v1(&reads));
  m3_namespace_local_store_destroy_v1(&store);
}

static void test_raft_replay_batch_rollback(void) {
  static const uint8_t bucket[] = "bkt", primary[] = "primary", secondary[] = "secondary";
  static const uint8_t overflow[] = "overflow";
  size_t old_size = 0u, replacement_size = 0u, new_size = 0u;
  uint8_t *old_manifest = make_manifest(0x21u, &old_size);
  uint8_t *replacement = make_manifest(0x31u, &replacement_size);
  uint8_t *new_manifest = make_manifest(0x41u, &new_size);
  m3_namespace_raft_command_v1_t replace = {
    .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u},
    .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
    .object_key = primary, .object_key_size = sizeof(primary) - 1u,
    .manifest_bytes = replacement, .manifest_size = replacement_size
  };
  m3_namespace_local_store_v1_t store;
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  check_equal(m3_namespace_local_store_apply_put_v1(&store, 1u, replace.tenant_id, bucket,
      replace.bucket_size, primary, replace.object_key_size, old_manifest, old_size),
      M3_NAMESPACE_LOCAL_OK);

  m3_namespace_raft_command_v1_t insert = replace;
  insert.object_key = secondary;
  insert.object_key_size = sizeof(secondary) - 1u;
  insert.manifest_bytes = new_manifest;
  insert.manifest_size = new_size;
  m3_namespace_raft_command_v1_t place = insert;
  place.type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT;
  m3_namespace_raft_command_v1_t erase = replace;
  erase.type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE;
  erase.manifest_bytes = NULL;
  erase.manifest_size = 0u;
  m3_namespace_raft_command_v1_t conflict = place;
  conflict.manifest_bytes = replacement;
  conflict.manifest_size = replacement_size;

  enum { BATCH_SIZE = 5, PREFIX_SIZE = BATCH_SIZE - 1 };
  const m3_namespace_raft_command_v1_t commands[BATCH_SIZE] = {
    replace, insert, place, erase, conflict
  };
  uint8_t bytes[BATCH_SIZE][M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES];
  m3_namespace_raft_entry_v1_t entries[BATCH_SIZE];
  for (size_t i = 0u; i < BATCH_SIZE; ++i) {
    size_t size = 0u;
    check_equal(m3_namespace_raft_command_encode_v1(&commands[i], bytes[i], sizeof(bytes[i]),
        &size), SALTS_OK);
    entries[i] = (m3_namespace_raft_entry_v1_t){.index = 3u + i, .bytes = bytes[i], .size = size};
  }
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, 0u),
      M3_NAMESPACE_LOCAL_INVALID_ARG);
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, SIZE_MAX),
      M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED);
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, BATCH_SIZE),
      M3_NAMESPACE_LOCAL_CONFLICT);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);

  --entries[PREFIX_SIZE].size;
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, BATCH_SIZE),
      M3_NAMESPACE_LOCAL_CORRUPT);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);
  ++entries[PREFIX_SIZE].size;
  const uint64_t last_index = entries[PREFIX_SIZE].index;
  entries[PREFIX_SIZE].index = entries[PREFIX_SIZE - 1u].index;
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, BATCH_SIZE),
      M3_NAMESPACE_LOCAL_OUT_OF_ORDER);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);
  entries[PREFIX_SIZE].index = last_index;

  insert.object_key = overflow;
  insert.object_key_size = sizeof(overflow) - 1u;
  check_equal(m3_namespace_raft_command_encode_v1(&insert, bytes[PREFIX_SIZE],
      sizeof(bytes[PREFIX_SIZE]), &entries[PREFIX_SIZE].size), SALTS_OK);
  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, BATCH_SIZE),
      M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);

  const m3_namespace_lookup_request_v1_t request = {.tenant_id = {9u},
      .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
      .object_key = primary, .object_key_size = sizeof(primary) - 1u,
      .require_linearizable = 1u};
  namespace_lookup_capture_t current = {0};
  check_equal(m3_namespace_local_store_lookup_at_least_v1(&store, entries[0].index, &request,
      capture_lookup, &current), M3_NAMESPACE_LOOKUP_STALE);
  check_equal(current.calls, 0u);
  current = lookup(&store, replace.tenant_id, "bkt", "primary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_OK);
  check_equal(current.manifest_size, old_size);
  check_equal(current.manifest, old_manifest, old_size);
  current = lookup(&store, replace.tenant_id, "bkt", "secondary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);

  check_equal(m3_namespace_raft_command_apply_batch_v1(&store, entries, PREFIX_SIZE),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(store.count, 2u);
  check_equal(store.applied_index, entries[PREFIX_SIZE - 1u].index);
  current = lookup(&store, replace.tenant_id, "bkt", "primary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);
  current = lookup(&store, replace.tenant_id, "bkt", "secondary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_OK);
  check_equal(current.applied_index, store.applied_index);
  check_equal(current.manifest_size, new_size);
  check_equal(current.manifest, new_manifest, new_size);

  m3_namespace_local_store_destroy_v1(&store);
  m3_object_manifest_bytes_free_v1(old_manifest);
  m3_object_manifest_bytes_free_v1(replacement);
  m3_object_manifest_bytes_free_v1(new_manifest);
}

static void test_persisted_batch_resumes_at_saved_index(void) {
  static const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {9u};
  static const uint8_t bucket[] = "bkt", primary[] = "primary", secondary[] = "secondary";
  const size_t capacity = TEST_NAMESPACE_CAPACITY;
  char *root = tt_make_temp_dir("m3-ns-batch");
  check_not_null(root);
  m3_namespace_local_store_v1_t store;
  init_store(&store, capacity);

  size_t old_size = 0u, new_size = 0u;
  uint8_t *old_manifest = make_manifest(0x51u, &old_size);
  uint8_t *new_manifest = make_manifest(0x61u, &new_size);
  check_equal(m3_namespace_local_store_commit_put_v1(&store, root, tenant_id,
      bucket, sizeof(bucket) - 1u, primary, sizeof(primary) - 1u, old_manifest, old_size),
      M3_NAMESPACE_LOCAL_OK);

  m3_namespace_committed_change_v1_t batch[2] = {
    {.index = 2u, .change = {.type = M3_NAMESPACE_CHANGE_PUT, .tenant_id = {9u},
        .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
        .object_key = primary, .object_key_size = sizeof(primary) - 1u,
        .manifest_bytes = new_manifest, .manifest_size = new_size}}
  };
  batch[1] = batch[0];
  batch[1].index = 3u;
  batch[1].change.object_key = secondary;
  batch[1].change.object_key_size = sizeof(secondary) - 1u;
  batch[1].change.manifest_bytes = old_manifest;
  batch[1].change.manifest_size = old_size;

  check_equal(m3_namespace_local_store_validate_batch_v1(&store, batch, 2u), M3_NAMESPACE_LOCAL_OK);
  check_equal(store.count, 1u);
  check_equal(store.applied_index, 1u);
  namespace_lookup_capture_t before = lookup(&store, tenant_id, "bkt", "primary");
  check_equal(before.result, M3_NAMESPACE_LOOKUP_OK);
  check_equal(before.manifest_size, old_size);
  check_equal(before.manifest, old_manifest, old_size);
  check_equal(lookup(&store, tenant_id, "bkt", "secondary").result, M3_NAMESPACE_LOOKUP_NOT_FOUND);

  char staging_path[SALTS_FS_MAX_PATH];
  check_equal(fs_path_join(staging_path, sizeof(staging_path), root, "namespace.bin.tmp"), 0);
  check_equal(fs_mkdir(staging_path, 0700), 0);
  check_equal(m3_namespace_local_store_commit_batch_v1(&store, root, batch, 2u),
      M3_NAMESPACE_LOCAL_INVALID_STATE);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);
  namespace_lookup_capture_t current = lookup(&store, tenant_id, "bkt", "primary");
  check_equal(current.manifest_size, old_size);
  check_equal(current.manifest, old_manifest, old_size);
  current = lookup(&store, tenant_id, "bkt", "secondary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);

  m3_namespace_local_store_destroy_v1(&store);
  init_store(&store, capacity);
  check_equal(m3_namespace_local_store_load_v1(&store, root, capacity), M3_NAMESPACE_LOCAL_OK);
  check_equal(store.applied_index, 1u);
  check_equal(store.count, 1u);
  current = lookup(&store, tenant_id, "bkt", "primary");
  check_equal(current.manifest_size, old_size);
  check_equal(current.manifest, old_manifest, old_size);
  check_equal(fs_rmdir(staging_path), 0);

  check_equal(m3_namespace_local_store_commit_batch_v1(&store, root, batch, 2u),
      M3_NAMESPACE_LOCAL_OK);
  m3_namespace_local_store_destroy_v1(&store);
  init_store(&store, capacity);
  check_equal(m3_namespace_local_store_load_v1(&store, root, capacity), M3_NAMESPACE_LOCAL_OK);
  check_equal(store.applied_index, 3u);
  check_equal(store.count, 2u);
  current = lookup(&store, tenant_id, "bkt", "primary");
  check_equal(current.applied_index, 3u);
  check_equal(current.manifest_size, new_size);
  check_equal(current.manifest, new_manifest, new_size);
  current = lookup(&store, tenant_id, "bkt", "secondary");
  check_equal(current.manifest_size, old_size);
  check_equal(current.manifest, old_manifest, old_size);
  check_equal(m3_namespace_local_store_commit_batch_v1(&store, root, batch, 2u),
      M3_NAMESPACE_LOCAL_OUT_OF_ORDER);
  check_equal(store.applied_index, 3u);

  batch[0].index = 4u;
  batch[0].change.type = M3_NAMESPACE_CHANGE_TOMBSTONE;
  batch[0].change.manifest_bytes = NULL;
  batch[0].change.manifest_size = 0u;
  check_equal(m3_namespace_local_store_commit_batch_v1(&store, root, batch, 1u),
      M3_NAMESPACE_LOCAL_OK);
  m3_namespace_local_store_destroy_v1(&store);
  init_store(&store, capacity);
  check_equal(m3_namespace_local_store_load_v1(&store, root, capacity), M3_NAMESPACE_LOCAL_OK);
  check_equal(store.applied_index, 4u);
  current = lookup(&store, tenant_id, "bkt", "primary");
  check_equal(current.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);
  current = lookup(&store, tenant_id, "bkt", "secondary");
  check_equal(current.applied_index, 4u);
  check_equal(current.manifest_size, old_size);
  check_equal(current.manifest, old_manifest, old_size);

  m3_namespace_local_store_destroy_v1(&store);
  m3_object_manifest_bytes_free_v1(old_manifest);
  m3_object_manifest_bytes_free_v1(new_manifest);
  check_equal(tt_remove_tree(root), 0);
  free(root);
}

static void test_checkpoint_restore_requires_exact_index(void) {
  static const uint8_t legacy_snapshot[] = {
      'M', '3', 'N', 'S', 'L', 'O', 'C', '1',
      [11] = 1u, [23] = 2u, [31] = 1u, [39] = 32u, [47] = 64u, [54] = 2u,
      [56] = 0x55, 0x29, 0x0f, 0xc6, 0xdc, 0x61, 0x42, 0x17,
      [64] = 9u, [99] = 3u, [103] = 7u, [108] = 1u,
      [112] = 'b', 'k', 't', 'r', 'e', 't', 'i', 'r', 'e', 'd'
  };
  static const uint8_t retired[] = "retired", bucket[] = "bkt", live[] = "live";
  const m3_namespace_lookup_request_v1_t request = {.tenant_id = {9u},
      .bucket = bucket, .bucket_size = sizeof(bucket) - 1u,
      .object_key = live, .object_key_size = sizeof(live) - 1u, .require_linearizable = 1u};
  m3_namespace_local_store_v1_t source, restored;
  init_store(&source, TEST_NAMESPACE_CAPACITY);
  init_store(&restored, TEST_NAMESPACE_CAPACITY);
  size_t manifest_size = 0u, image_size = 0u;
  uint8_t *manifest = make_manifest(0x71u, &manifest_size);
  uint8_t *image = NULL;

  check_equal(m3_namespace_local_store_apply_put_v1(&source, 1u, request.tenant_id,
      bucket, request.bucket_size, retired, sizeof(retired) - 1u, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_apply_tombstone_v1(&source, 2u, request.tenant_id,
      bucket, request.bucket_size, retired, sizeof(retired) - 1u), M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_encode_snapshot_v1(&source, &image, &image_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(image_size, sizeof(legacy_snapshot));
  check_equal(image, legacy_snapshot, sizeof(legacy_snapshot));
  uint8_t buffer[sizeof(legacy_snapshot)] = {0};
  size_t written = 0u;
  check_equal(m3_namespace_local_store_write_snapshot_v1(&source, buffer, sizeof(buffer), &written),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(written, sizeof(buffer));
  check_equal(buffer, legacy_snapshot, sizeof(buffer));
  check_equal(m3_namespace_local_store_write_snapshot_v1(&source, buffer, sizeof(buffer) - 1u, &written),
      M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED);
  check_equal(written, 0u);
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 3u,
      legacy_snapshot, sizeof(legacy_snapshot)), M3_NAMESPACE_LOCAL_CONFLICT);
  check_equal(restored.applied_index, 0u);
  m3_namespace_local_store_snapshot_bytes_free_v1(image);

  check_equal(m3_namespace_local_store_apply_put_v1(&source, 3u, request.tenant_id,
      bucket, request.bucket_size, live, request.object_key_size, manifest, manifest_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_encode_snapshot_v1(&source, &image, &image_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 0u, image, image_size),
      M3_NAMESPACE_LOCAL_INVALID_ARG);
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 2u, image, image_size),
      M3_NAMESPACE_LOCAL_CONFLICT);
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 3u, image, SIZE_MAX),
      M3_NAMESPACE_LOCAL_CORRUPT);
  image[image_size - 1u] ^= 1u;
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 3u, image, image_size),
      M3_NAMESPACE_LOCAL_CORRUPT);
  check_equal(restored.applied_index, 0u);
  check_equal(restored.count, 0u);
  image[image_size - 1u] ^= 1u;
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 3u, image, image_size),
      M3_NAMESPACE_LOCAL_OK);
  check_equal(m3_namespace_local_store_restore_snapshot_v1(&restored, 3u, image, image_size),
      M3_NAMESPACE_LOCAL_INVALID_STATE);
  m3_namespace_local_store_snapshot_bytes_free_v1(image);
  m3_namespace_local_store_destroy_v1(&source);

  check_equal(restored.applied_index, 3u);
  check_equal(restored.count, 2u);
  namespace_lookup_capture_t captured = {0};
  check_equal(m3_namespace_local_store_lookup_at_least_v1(&restored, 4u, &request,
      capture_lookup, &captured), M3_NAMESPACE_LOOKUP_STALE);
  check_equal(captured.calls, 0u);
  check_equal(m3_namespace_local_store_lookup_at_least_v1(&restored, 3u, &request,
      capture_lookup, &captured), M3_NAMESPACE_LOOKUP_OK);
  check_equal(captured.result, M3_NAMESPACE_LOOKUP_OK);
  check_equal(captured.applied_index, 3u);
  check_equal(captured.manifest_size, manifest_size);
  check_equal(captured.manifest, manifest, manifest_size);
  captured = lookup(&restored, request.tenant_id, "bkt", "retired");
  check_equal(captured.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);

  const m3_namespace_raft_command_v1_t command = {
      .type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE, .tenant_id = {9u},
      .bucket = bucket, .bucket_size = request.bucket_size,
      .object_key = live, .object_key_size = request.object_key_size
  };
  uint8_t frame[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES];
  size_t frame_size = 0u;
  check_equal(m3_namespace_raft_command_encode_v1(&command, frame, sizeof(frame), &frame_size),
      SALTS_OK);
  check_equal(m3_namespace_raft_command_apply_v1(&restored, 3u, frame, frame_size),
      M3_NAMESPACE_LOCAL_OUT_OF_ORDER);
  check_equal(m3_namespace_raft_command_apply_v1(&restored, 4u, frame, frame_size),
      M3_NAMESPACE_LOCAL_OK);
  captured = lookup(&restored, request.tenant_id, "bkt", "live");
  check_equal(captured.result, M3_NAMESPACE_LOOKUP_NOT_FOUND);
  check_equal(restored.applied_index, 4u);
  m3_namespace_local_store_destroy_v1(&restored);
  m3_object_manifest_bytes_free_v1(manifest);
}

static void test_raft_replay_read_index(void) {
  static const uint8_t payload[] = {0x19u, 0u, 0x86u, 0x04u};
  static const m3_namespace_lookup_request_v1_t request = {
    .tenant_id = {9u}, .bucket = (const uint8_t *)"bkt", .bucket_size = 3u,
    .object_key = (const uint8_t *)"object", .object_key_size = 6u, .require_linearizable = 1u
  };
  char *root = tt_make_temp_dir("m3-raft-replay");
  check_not_null(root);
  m3_chunk_store_v1_t cas = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));
  m3_chunk_cid_v1_t cid = {0}, manifest_cid = {0};
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(payload, sizeof(payload), &cid));
  check_equal(M3_CHUNK_STORE_OK, m3_object_prepare_local_v1(&cas, &cid, payload, sizeof(payload),
      TEST_MAX_OBJECT_BYTES, sizeof(payload), NULL, &manifest_cid));
  uint8_t manifest[TEST_MAX_MANIFEST_BYTES], frame[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES];
  size_t manifest_size = 0u, frame_size = 0u;
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_read_range_v1(&cas, &manifest_cid, 0u,
      (size_t)manifest_cid.size, manifest, &manifest_size));

  m3_namespace_local_store_v1_t store;
  init_store(&store, TEST_NAMESPACE_CAPACITY);
  namespace_lookup_capture_t captured = {0};
  check_equal(M3_NAMESPACE_LOOKUP_INVALID_ARG, m3_namespace_local_store_lookup_at_least_v1(
      &store, 0u, &request, capture_lookup, &captured));
  check_equal(M3_NAMESPACE_LOOKUP_STALE, m3_namespace_local_store_lookup_at_least_v1(
      &store, 1u, &request, capture_lookup, &captured));
  check_equal(0u, captured.calls);

  m3_namespace_raft_command_v1_t command = {
    .type = M3_NAMESPACE_RAFT_COMMAND_PUT, .tenant_id = {9u},
    .bucket = request.bucket, .bucket_size = request.bucket_size,
    .object_key = request.object_key, .object_key_size = request.object_key_size,
    .manifest_bytes = manifest, .manifest_size = manifest_size
  };
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(&command, frame, sizeof(frame), &frame_size));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_raft_command_apply_v1(&store, 1u, frame, frame_size));
  check_equal(M3_NAMESPACE_LOCAL_OUT_OF_ORDER,
      m3_namespace_raft_command_apply_v1(&store, 1u, frame, frame_size));
  check_equal(M3_NAMESPACE_LOCAL_CORRUPT,
      m3_namespace_raft_command_apply_v1(&store, 2u, frame, frame_size - 1u));
  check_equal(1u, store.applied_index);

  m3_namespace_read_index_v1_t reads = {0};
  namespace_read_index_fixture_t provider = {0};
  check_equal(SALTS_OK, m3_namespace_read_index_init_v1(&reads, &store, 1u, 1u,
      submit_read_index, &provider));
  const m3_namespace_lookup_adapter_v1_t adapter = m3_namespace_read_index_adapter_v1(&reads);
  m3_object_transfer_v1_t task = {0};
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, monotonic_ms() + 5000u));
  check_equal(M3_OBJECT_TRANSFER_LOOKUP_PENDING, task.state);
  check_equal(SALTS_OK, m3_namespace_read_index_complete_v1(&reads, provider.submitted_id, 2u));
  check_equal(M3_NAMESPACE_LOOKUP_STALE, task.lookup_result);
  check_equal(M3_OBJECT_TRANSFER_LOOKUP_FAILED, m3_object_transfer_progress_v1(&task));
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));

  m3_object_manifest_owned_v2_t decoded = {0};
  check_equal(M3_OBJECT_MANIFEST_OK, m3_object_manifest_decode_v2(manifest, manifest_size,
      TEST_MAX_OBJECT_BYTES, TEST_MAX_CHUNKS, 4u, &decoded));
  const m3_object_manifest_placement_v1_t placement = {
    .chunk_index = 0u, .store_node_id = {1u}, .receipt_digest = {2u}
  };
  decoded.manifest.placements = &placement;
  decoded.manifest.placement_count = 1u;
  decoded.manifest.object_cid.digest[0] ^= 1u;
  uint8_t *updated = NULL;
  size_t updated_size = 0u;
  check_equal(M3_OBJECT_MANIFEST_OK, m3_object_manifest_encode_v2(&decoded.manifest,
      TEST_MAX_OBJECT_BYTES, TEST_MAX_CHUNKS, 4u, &updated, &updated_size));
  command.type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT;
  command.manifest_bytes = updated;
  command.manifest_size = updated_size;
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(&command, frame, sizeof(frame), &frame_size));
  check_equal(M3_NAMESPACE_LOCAL_CONFLICT,
      m3_namespace_raft_command_apply_v1(&store, 2u, frame, frame_size));
  check_equal(1u, store.applied_index);
  m3_object_manifest_bytes_free_v2(updated);

  decoded.manifest.object_cid = cid;
  updated = NULL;
  check_equal(M3_OBJECT_MANIFEST_OK, m3_object_manifest_encode_v2(&decoded.manifest,
      TEST_MAX_OBJECT_BYTES, TEST_MAX_CHUNKS, 4u, &updated, &updated_size));
  command.manifest_bytes = updated;
  command.manifest_size = updated_size;
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(&command, frame, sizeof(frame), &frame_size));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_raft_command_apply_v1(&store, 2u, frame, frame_size));
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_namespace_local_store_lookup_at_least_v1(
      &store, 1u, &request, capture_lookup, &captured));
  check_equal(1u, captured.calls);
  check_equal(2u, captured.applied_index);
  check_equal(M3_NAMESPACE_LOOKUP_OK, captured.result);
  check_true(captured.linearizable);
  check_equal(updated_size, captured.manifest_size);
  check_equal(updated, captured.manifest, updated_size);
  m3_object_manifest_bytes_free_v2(updated);
  m3_object_manifest_owned_destroy_v2(&decoded);

  const uint64_t deadline = monotonic_ms() + 500u;
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &request, TEST_MAX_OBJECT_BYTES, deadline));
  const uint64_t expired_id = provider.submitted_id;
  check_equal(M3_OBJECT_TRANSFER_BUSY, m3_object_transfer_destroy_v1(&task));
  wait_for_deadline(deadline);
  size_t expired_count = 0u;
  check_equal(SALTS_OK, m3_namespace_read_index_expire_v1(&reads, &expired_count));
  check_equal(1u, expired_count);
  check_equal(M3_NAMESPACE_LOOKUP_TIMEOUT, task.lookup_result);
  check_equal(M3_OBJECT_TRANSFER_LOOKUP_FAILED, m3_object_transfer_progress_v1(&task));
  check_true(!task.snapshot.bytes);
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));

  uint8_t bucket[] = "bkt", key[] = "object";
  m3_namespace_lookup_request_v1_t borrowed = request;
  borrowed.bucket = bucket;
  borrowed.object_key = key;
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_object_transfer_start_named_v1(
      &task, &cas, &adapter, &borrowed, TEST_MAX_OBJECT_BYTES, monotonic_ms() + 5000u));
  bucket[0] = key[0] = borrowed.tenant_id[0] = 0u;
  check_true(provider.submitted_id != expired_id);
  check_equal(SALTS_ENOENT, m3_namespace_read_index_complete_v1(&reads, expired_id, 2u));
  check_equal(M3_OBJECT_TRANSFER_LOOKUP_PENDING, task.state);
  check_equal(SALTS_OK, m3_namespace_read_index_complete_v1(&reads, provider.submitted_id, 2u));
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_progress_v1(&task));
  m3_object_snapshot_v1_t snapshot = {0};
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_take_v1(&task, &snapshot));
  check_equal(sizeof(payload), snapshot.size);
  check_equal(payload, snapshot.bytes, sizeof(payload));
  m3_object_snapshot_destroy_v1(&snapshot);
  check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task));
  check_equal(SALTS_OK, m3_namespace_read_index_close_v1(&reads));

  command.type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE;
  command.manifest_bytes = NULL;
  command.manifest_size = 0u;
  check_equal(SALTS_OK, m3_namespace_raft_command_encode_v1(&command, frame, sizeof(frame), &frame_size));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_raft_command_apply_v1(&store, 3u, frame, frame_size));
  captured = (namespace_lookup_capture_t){0};
  check_equal(M3_NAMESPACE_LOOKUP_OK, m3_namespace_local_store_lookup_at_least_v1(
      &store, 2u, &request, capture_lookup, &captured));
  check_equal(1u, captured.calls);
  check_equal(M3_NAMESPACE_LOOKUP_NOT_FOUND, captured.result);
  check_equal(0u, captured.manifest_size);
  m3_namespace_local_store_destroy_v1(&store);
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
}

spec("M3 local namespace committed state machine") {
  it("replays PUT and tombstone deterministically with index fencing") {
    test_replay_is_deterministic_and_fenced();
  }
  it("keeps tombstones idempotent and preserves bounded capacity") {
    test_tombstones_are_idempotent_and_capacity_is_bounded();
  }
  it("round-trips a persisted namespace through load") { test_persist_load_round_trip(); }
  it("treats a missing state file as a first run") { test_load_first_run_returns_empty(); }
  it("rejects corrupt persisted state") { test_load_corrupt_file_fails(); }
  it("lists buckets and prefixes deterministically") { test_list_enumerates_deterministically(); }
  it("starts Object transfer only from current bounded metadata") {
    test_resolved_transfer_requires_current_metadata();
  }
  it("retains a deferred named lookup until its original completion") {
    test_named_lookup_owns_deferred_completion();
  }
  it("expires a named read through snapshot handoff") {
    test_named_read_deadline_after_lookup();
  }
  it("keeps the legacy M3NS v1 layout and frame bound") { test_raft_command_wire_compatibility(); }
  it("rolls back committed batches and replays their prefix from the same index") {
    test_raft_replay_batch_rollback();
  }
  it("restores the last committed batch after reopening the namespace") {
    test_persisted_batch_resumes_at_saved_index();
  }
  it("restores checkpoint state only at the authoritative applied index") {
    test_checkpoint_restore_requires_exact_index();
  }
  it("bounds ReadIndex admission and fences results across owner restarts") {
    test_read_index_admission_and_close();
  }
  it("retires expired named reads while gating successful reads by ReadIndex") {
    test_raft_replay_read_index();
  }
}
