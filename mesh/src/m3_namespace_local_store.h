#ifndef M3_NAMESPACE_LOCAL_STORE_H
#define M3_NAMESPACE_LOCAL_STORE_H

#include "m3_namespace_lookup.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  M3_NAMESPACE_LOCAL_OK = 0,
  M3_NAMESPACE_LOCAL_INVALID_ARG = -1,
  M3_NAMESPACE_LOCAL_INVALID_STATE = -2,
  M3_NAMESPACE_LOCAL_OUT_OF_ORDER = -3,
  M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED = -4,
  M3_NAMESPACE_LOCAL_CORRUPT = -5,
  M3_NAMESPACE_LOCAL_NOT_FOUND = -6,
  M3_NAMESPACE_LOCAL_CONFLICT = -7,
} m3_namespace_local_result_t;

typedef enum {
  M3_NAMESPACE_CHANGE_PUT = 1,
  M3_NAMESPACE_CHANGE_TOMBSTONE = 2,
  M3_NAMESPACE_CHANGE_UPDATE_PLACEMENT = 3,
} m3_namespace_change_type_t;

/** The namespace borrows the key and manifest bytes during application. */
typedef struct {
  m3_namespace_change_type_t type;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  const uint8_t *bucket;
  size_t bucket_size;
  const uint8_t *object_key;
  size_t object_key_size;
  const uint8_t *manifest_bytes;
  size_t manifest_size;
} m3_namespace_change_v1_t;

typedef struct {
  uint64_t index;
  m3_namespace_change_v1_t change;
} m3_namespace_committed_change_v1_t;

typedef struct m3_namespace_local_entry_s m3_namespace_local_entry_t;

/**
 * Bounded single-owner namespace for local/stage profiles only.
 *
 * This is not a distributed metadata implementation and must not be used as a
 * substitute for the Raft/ReadIndex adapter in a multi-node deployment.
 */
typedef struct {
  m3_namespace_local_entry_t *entries;
  size_t capacity;
  size_t count;
  size_t max_bucket_bytes;
  size_t max_object_key_bytes;
  size_t max_manifest_bytes;
  uint64_t max_object_bytes;
  size_t max_chunks;
  uint64_t applied_index;
  uint8_t open;
} m3_namespace_local_store_v1_t;

/** The caller must zero-initialize store before first init. */
m3_namespace_local_result_t
m3_namespace_local_store_init_v1(m3_namespace_local_store_v1_t *store, size_t capacity,
                                 size_t max_bucket_bytes, size_t max_object_key_bytes,
                                 size_t max_manifest_bytes, uint64_t max_object_bytes,
                                 size_t max_chunks);

void m3_namespace_local_store_destroy_v1(m3_namespace_local_store_v1_t *store);

/**
 * Apply a nonempty batch in increasing index order on the exclusive owner.
 * Success publishes all entries and the final applied index. Any error
 * restores the original entries, count and applied index in memory.
 */
m3_namespace_local_result_t m3_namespace_local_store_apply_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count);

/** Check the same ordered changes on the exclusive store owner. Both success
 * and failure restore the original entries, manifest storage and applied index. */
m3_namespace_local_result_t m3_namespace_local_store_validate_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count);

/** Validate a pending prefix followed by a placement update. The name must
 * still contain the borrowed base bytes and predate or match its read index. CONFLICT or
 * NOT_FOUND requires a fresh lookup. All staged changes are rolled back. */
m3_namespace_local_result_t m3_namespace_local_store_validate_repair_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count, const m3_namespace_lookup_response_v1_t *base);

/**
 * Commit a batch to the existing namespace snapshot under root. The exclusive
 * owner must have provisioned or loaded the namespace at root. A successful
 * commit publishes the entries and their final applied index in one snapshot.
 * Any failure preserves the prior in-memory state and snapshot.
 */
m3_namespace_local_result_t m3_namespace_local_store_commit_batch_v1(
    m3_namespace_local_store_v1_t *store, const char *root,
    const m3_namespace_committed_change_v1_t *entries, size_t entry_count);

/**
 * Apply one already-committed object version. committed_index must advance
 * monotonically. Validation and allocation complete before visible mutation.
 */
m3_namespace_local_result_t m3_namespace_local_store_apply_put_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    const uint8_t *manifest_bytes, size_t manifest_size);

/**
 * Commit one local object version at the next index and persist the namespace
 * to its existing root. The exclusive owner must have loaded or provisioned
 * this store at root and must hold it through the complete call.
 * On failure the prior entry, count, applied index and state file are kept.
 * Root and publication use the same contract as persist_v1.
 */
m3_namespace_local_result_t m3_namespace_local_store_commit_put_v1(
    m3_namespace_local_store_v1_t *store, const char *root,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    const uint8_t *manifest_bytes, size_t manifest_size);

/**
 * Apply one committed placement update: replace the stored manifest of an
 * existing object version with a manifest that carries more durable receipts
 * (repair). The incoming manifest must decode and its object CID must match
 * the stored version exactly, otherwise the update is CONFLICT. Missing
 * objects are NOT_FOUND. Only a successful update advances applied_index.
 */
m3_namespace_local_result_t m3_namespace_local_store_apply_update_placement_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
    size_t object_key_size, const uint8_t *manifest_bytes, size_t manifest_size);

/**
 * Apply one committed object tombstone. Missing objects are idempotent no-ops
 * that still advance applied_index. Older or duplicate indexes are fenced.
 */
m3_namespace_local_result_t m3_namespace_local_store_apply_tombstone_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size);

/** Return an inline, single-owner linearizable lookup adapter. */
m3_namespace_lookup_adapter_v1_t
m3_namespace_local_store_adapter_v1(m3_namespace_local_store_v1_t *store);

/**
 * Read the current namespace on its owner after the caller has obtained a
 * trusted nonzero ReadIndex for this replica. If the store is behind, return
 * STALE without borrowing the callback context or reporting absence.
 * Success calls back inline with the actual local applied index.
 */
m3_namespace_lookup_result_t m3_namespace_local_store_lookup_at_least_v1(
    m3_namespace_local_store_v1_t *store, uint64_t read_index,
    const m3_namespace_lookup_request_v1_t *request,
    m3_namespace_lookup_complete_cb complete_cb, void *user_data);

/**
 * Encode the current namespace and applied index as one M3NSLOC1 image.
 * The exclusive owner holds the store through the call. On success the
 * caller owns the bytes and releases them with
 * m3_namespace_local_store_snapshot_bytes_free_v1(). Supplied outputs are
 * cleared on failure.
 */
m3_namespace_local_result_t m3_namespace_local_store_encode_snapshot_v1(
    const m3_namespace_local_store_v1_t *store, uint8_t **out_bytes, size_t *out_size);

void m3_namespace_local_store_snapshot_bytes_free_v1(uint8_t *bytes);

/** Encode into caller-owned storage. Returns RESOURCE_EXHAUSTED if the image
 * exceeds capacity. On failure a supplied out_size receives zero. */
m3_namespace_local_result_t m3_namespace_local_store_write_snapshot_v1(
    const m3_namespace_local_store_v1_t *store, uint8_t *buffer, size_t capacity, size_t *out_size);

/** Maximum addressable image size for this store, or zero for invalid bounds. */
size_t m3_namespace_local_store_snapshot_limit_v1(const m3_namespace_local_store_v1_t *store);

/** Check an image size against the open store's snapshot limits. */
int m3_namespace_local_store_snapshot_size_valid_v1(
    const m3_namespace_local_store_v1_t *store, uint64_t size);

/**
 * Restore a trusted checkpoint image into an open, empty namespace. The
 * caller supplies its nonzero applied index from the same Raft checkpoint as
 * the bytes. The image is borrowed for this call. A different encoded index
 * returns CONFLICT. Invalid images return CORRUPT. A nonempty store returns
 * INVALID_STATE. Failed validation or allocation preserves the empty store.
 */
m3_namespace_local_result_t m3_namespace_local_store_restore_snapshot_v1(
    m3_namespace_local_store_v1_t *store, uint64_t expected_applied_index,
    const uint8_t *bytes, size_t size);

/**
 * Persist the current applied namespace to an absolute directory root.
 *
 * The root parent must already exist. Persistence is atomic (temp + rename)
 * and idempotent; the on-disk format is versioned and owned by this module
 * (<root>/namespace.bin). On failure the previous state file is left intact.
 * Callers must externally exclude concurrent mutations during persist.
 */
m3_namespace_local_result_t
m3_namespace_local_store_persist_v1(m3_namespace_local_store_v1_t *store, const char *root);

/**
 * Load and validate a persisted namespace into an already-initialized empty
 * store. Missing root/state is a normal "first run" and returns OK with an
 * empty namespace (applied_index stays 0). capacity must equal the store's
 * initialized capacity.
 */
m3_namespace_local_result_t m3_namespace_local_store_load_v1(m3_namespace_local_store_v1_t *store,
                                                             const char *root, size_t capacity);

/**
 * Enumerate buckets (bucket == NULL) or objects under one bucket with a
 * key prefix (prefix == NULL matches every key in the bucket). Entries are
 * visited in deterministic insertion order that a persist/load round trip
 * preserves; manifest bytes are borrowed and valid only during the callback.
 * Tombstoned entries are skipped.
 */
typedef void (*m3_namespace_list_cb)(const uint8_t *bucket, size_t bucket_size,
                                     const uint8_t *object_key, size_t object_key_size,
                                     const uint8_t *manifest_bytes, size_t manifest_size,
                                     void *user_data);

m3_namespace_local_result_t
m3_namespace_local_store_list_v1(const m3_namespace_local_store_v1_t *store,
                                 const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                                 const uint8_t *bucket, size_t bucket_size, const uint8_t *prefix,
                                 size_t prefix_size, m3_namespace_list_cb callback,
                                 void *user_data);

#ifdef __cplusplus
}
#endif

#endif
