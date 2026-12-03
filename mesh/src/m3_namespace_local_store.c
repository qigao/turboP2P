#include "m3_namespace_local_store.h"
#include "m3_object_manifest.h"

/* Placement records per chunk are bounded by the data plane replica cap. */
#define M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK 8u

#include <file/fs.h>

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

struct m3_namespace_local_entry_s {
  uint8_t occupied;
  uint8_t tombstoned;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t *bucket;
  size_t bucket_size;
  uint8_t *object_key;
  size_t object_key_size;
  uint8_t *manifest_bytes;
  size_t manifest_size;
  uint64_t committed_index;
};

typedef struct {
  m3_namespace_local_entry_t *entry;
  m3_namespace_local_entry_t before;
} m3_namespace_entry_undo_t;

static void restore_entry(const m3_namespace_entry_undo_t *undo) {
  m3_namespace_local_entry_t *entry = undo->entry;
  free(entry->manifest_bytes);
  if (!undo->before.occupied) {
    free(entry->bucket);
    free(entry->object_key);
  }
  *entry = undo->before;
}

/* Preserve the previous manifest until the batch's outcome is known. */
static void retire_entry(m3_namespace_entry_undo_t previous, m3_namespace_entry_undo_t *undo) {
  if (undo) {
    *undo = previous;
  } else {
    free(previous.before.manifest_bytes);
  }
}

/*
 * V1 snapshot layout (big-endian), encoded and decoded by the namespace.
 * The 64-byte header is followed by one
 * variable-length record per applied entry, written in entry-array order so a
 * persist/load round trip preserves list order.
 *
 * Header:
 *   [0..8)    magic "M3NSLOC1"
 *   [8..12)   version (1)
 *   [12..16)  reserved (0)
 *   [16..24)  applied_index
 *   [24..32)  entry_count
 *   [32..40)  max_bucket_bytes
 *   [40..48)  max_object_key_bytes
 *   [48..56)  max_manifest_bytes
 *   [56..64)  checksum (FNV-1a over the header before this field and the records)
 *
 * Record:
 *   [0..32)   tenant_id
 *   [32..36)  bucket_size
 *   [36..40)  object_key_size
 *   [40..44)  manifest_size (0 for tombstoned entries)
 *   [44]      tombstoned (0/1)
 *   [45..48)  reserved (0)
 *   [48..)    bucket bytes, object_key bytes, manifest bytes
 */
enum {
  M3_NAMESPACE_LOCAL_VERSION = 1u,
  M3_NAMESPACE_LOCAL_HEADER_SIZE = 64,
  M3_NAMESPACE_LOCAL_OFFSET_VERSION = 8,
  M3_NAMESPACE_LOCAL_OFFSET_RESERVED = 12,
  M3_NAMESPACE_LOCAL_OFFSET_APPLIED_INDEX = 16,
  M3_NAMESPACE_LOCAL_OFFSET_ENTRY_COUNT = 24,
  M3_NAMESPACE_LOCAL_OFFSET_MAX_BUCKET_BYTES = 32,
  M3_NAMESPACE_LOCAL_OFFSET_MAX_OBJECT_KEY_BYTES = 40,
  M3_NAMESPACE_LOCAL_OFFSET_MAX_MANIFEST_BYTES = 48,
  M3_NAMESPACE_LOCAL_OFFSET_CHECKSUM = 56,
  M3_NAMESPACE_LOCAL_RECORD_OFFSET_BUCKET = 32,
  M3_NAMESPACE_LOCAL_RECORD_OFFSET_OBJECT_KEY = 36,
  M3_NAMESPACE_LOCAL_RECORD_OFFSET_MANIFEST = 40,
  M3_NAMESPACE_LOCAL_RECORD_OFFSET_TOMBSTONED = 44,
  M3_NAMESPACE_LOCAL_RECORD_OFFSET_RESERVED = 45,
  M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET = 48,
  M3_NAMESPACE_LOCAL_FILE_MODE = 0600,
};

static const char M3_NAMESPACE_LOCAL_STATE_FILE[] = "namespace.bin";
static const char M3_NAMESPACE_LOCAL_TEMP_FILE[] = "namespace.bin.tmp";
static const uint8_t m3_namespace_local_magic[8] = {'M', '3', 'N', 'S', 'L', 'O', 'C', '1'};

static int bytes_are_zero(const uint8_t *bytes, size_t size) {
  uint8_t aggregate = 0u;

  if (!bytes)
    return 0;
  for (size_t i = 0; i < size; i++)
    aggregate |= bytes[i];
  return aggregate == 0u;
}

static int key_is_valid(const uint8_t *bytes, size_t size, size_t maximum) {
  return bytes && size > 0u && size <= maximum && memchr(bytes, 0, size) == NULL;
}

static int entry_matches(const m3_namespace_local_entry_t *entry,
                         const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                         const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
                         size_t object_key_size) {
  return entry && entry->occupied &&
         memcmp(entry->tenant_id, tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) == 0 &&
         entry->bucket_size == bucket_size && entry->object_key_size == object_key_size &&
         memcmp(entry->bucket, bucket, bucket_size) == 0 &&
         memcmp(entry->object_key, object_key, object_key_size) == 0;
}

static m3_namespace_local_entry_t *
find_entry(m3_namespace_local_store_v1_t *store,
           const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
           size_t bucket_size, const uint8_t *object_key, size_t object_key_size) {
  if (!store || !store->entries)
    return NULL;
  for (size_t i = 0; i < store->capacity; i++) {
    if (entry_matches(&store->entries[i], tenant_id, bucket, bucket_size, object_key,
                      object_key_size)) {
      return &store->entries[i];
    }
  }
  return NULL;
}

static m3_namespace_local_entry_t *find_free_entry(m3_namespace_local_store_v1_t *store) {
  if (!store || !store->entries)
    return NULL;
  for (size_t i = 0; i < store->capacity; i++) {
    if (!store->entries[i].occupied)
      return &store->entries[i];
  }
  return NULL;
}

static void write_u32_be(uint8_t *output, uint32_t value) {
  output[0] = (uint8_t)(value >> 24u);
  output[1] = (uint8_t)(value >> 16u);
  output[2] = (uint8_t)(value >> 8u);
  output[3] = (uint8_t)value;
}

static void write_u64_be(uint8_t *output, uint64_t value) {
  write_u32_be(output, (uint32_t)(value >> 32u));
  write_u32_be(output + 4u, (uint32_t)value);
}

static uint32_t read_u32_be(const uint8_t *input) {
  return ((uint32_t)input[0] << 24u) | ((uint32_t)input[1] << 16u) | ((uint32_t)input[2] << 8u) |
         (uint32_t)input[3];
}

static uint64_t read_u64_be(const uint8_t *input) {
  return ((uint64_t)read_u32_be(input) << 32u) | (uint64_t)read_u32_be(input + 4u);
}

static uint64_t fnv1a_bytes(const uint8_t *bytes, size_t size, uint64_t hash) {
  for (size_t i = 0u; i < size; i++) {
    hash ^= (uint64_t)bytes[i];
    hash *= UINT64_C(1099511628211);
  }
  return hash;
}

static uint64_t snapshot_checksum(const uint8_t *bytes, size_t size) {
  const uint64_t header = fnv1a_bytes(bytes, M3_NAMESPACE_LOCAL_OFFSET_CHECKSUM,
                                     UINT64_C(1469598103934665603));
  return fnv1a_bytes(bytes + M3_NAMESPACE_LOCAL_HEADER_SIZE,
                    size - M3_NAMESPACE_LOCAL_HEADER_SIZE, header);
}

static int u64_add_checked(uint64_t a, uint64_t b, uint64_t *out) {
  if (a > UINT64_MAX - b)
    return -1;
  *out = a + b;
  return 0;
}

static int u64_mul_add_checked(uint64_t a, uint64_t b, uint64_t add, uint64_t *out) {
  uint64_t product;

  if (a != 0u && b > UINT64_MAX / a)
    return -1;
  product = a * b;
  if (product > UINT64_MAX - add)
    return -1;
  *out = product + add;
  return 0;
}

static int read_exact(file_t file, uint8_t *bytes, size_t size) {
  size_t offset = 0u;

  while (offset < size) {
    const size_t remaining = size - offset;
    const size_t count = remaining > INT_MAX ? INT_MAX : remaining;
    int read_size = fs_read(file, (char *)bytes + offset, count);
    if (read_size <= 0)
      return -1;
    offset += (size_t)read_size;
  }
  return 0;
}

static m3_namespace_local_result_t write_all(file_t file, const uint8_t *bytes, size_t size) {
  size_t written = 0u;

  while (written < size) {
    const size_t remaining = size - written;
    const size_t count = remaining > INT_MAX ? INT_MAX : remaining;
    int result = fs_write(file, (const char *)bytes + written, count);
    if (result <= 0)
      return M3_NAMESPACE_LOCAL_INVALID_STATE;
    written += (size_t)result;
  }
  return M3_NAMESPACE_LOCAL_OK;
}

/*
 * The V1 record encodes lengths as u32, so entries whose component sizes
 * exceed UINT32_MAX cannot be persisted. Such sizes cannot be produced through
 * apply_put with realistic limits, but the store bounds are caller-controlled.
 */
static int record_size(const m3_namespace_local_entry_t *entry, uint64_t *out_size) {
  uint64_t size;

  if (entry->bucket_size > UINT32_MAX || entry->object_key_size > UINT32_MAX ||
      entry->manifest_size > UINT32_MAX)
    return -1;
  size = M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET;
  size += (uint64_t)entry->bucket_size;
  size += (uint64_t)entry->object_key_size;
  size += (uint64_t)entry->manifest_size;
  *out_size = size;
  return 0;
}

static void clear_loaded_entries(m3_namespace_local_store_v1_t *store, size_t count) {
  for (size_t i = 0u; i < count; i++) {
    m3_namespace_local_entry_t *entry = &store->entries[i];
    free(entry->bucket);
    free(entry->object_key);
    free(entry->manifest_bytes);
    memset(entry, 0, sizeof(*entry));
  }
  store->count = 0u;
}

m3_namespace_local_result_t
m3_namespace_local_store_init_v1(m3_namespace_local_store_v1_t *store, size_t capacity,
                                 size_t max_bucket_bytes, size_t max_object_key_bytes,
                                 size_t max_manifest_bytes, uint64_t max_object_bytes,
                                 size_t max_chunks) {
  if (!store || store->open || capacity == 0u || max_bucket_bytes == 0u ||
      max_object_key_bytes == 0u || max_manifest_bytes == 0u || max_object_bytes == 0u ||
      max_chunks == 0u || max_chunks > SIZE_MAX / M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK) {
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  }
  memset(store, 0, sizeof(*store));
  store->entries = (m3_namespace_local_entry_t *)calloc(capacity, sizeof(*store->entries));
  if (!store->entries)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  store->capacity = capacity;
  store->max_bucket_bytes = max_bucket_bytes;
  store->max_object_key_bytes = max_object_key_bytes;
  store->max_manifest_bytes = max_manifest_bytes;
  store->max_object_bytes = max_object_bytes;
  store->max_chunks = max_chunks;
  store->open = 1u;
  return M3_NAMESPACE_LOCAL_OK;
}

void m3_namespace_local_store_destroy_v1(m3_namespace_local_store_v1_t *store) {
  if (!store)
    return;
  if (store->entries) {
    for (size_t i = 0; i < store->capacity; i++) {
      free(store->entries[i].bucket);
      free(store->entries[i].object_key);
      free(store->entries[i].manifest_bytes);
    }
  }
  free(store->entries);
  memset(store, 0, sizeof(*store));
}

static m3_namespace_local_result_t namespace_put(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    const uint8_t *manifest_bytes, size_t manifest_size, m3_namespace_entry_undo_t *undo) {
  m3_namespace_local_entry_t *entry;
  m3_object_manifest_owned_v2_t manifest = {0};
  uint8_t *bucket_copy = NULL;
  uint8_t *key_copy = NULL;
  uint8_t *manifest_copy = NULL;
  int is_new;

  if (!store || !store->open || !tenant_id ||
      bytes_are_zero(tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) ||
      !key_is_valid(bucket, bucket_size, store->max_bucket_bytes) ||
      !key_is_valid(object_key, object_key_size, store->max_object_key_bytes) || !manifest_bytes ||
      manifest_size == 0u || manifest_size > store->max_manifest_bytes || committed_index == 0u) {
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  }
  if (committed_index <= store->applied_index)
    return M3_NAMESPACE_LOCAL_OUT_OF_ORDER;
  if (m3_object_manifest_decode_v2(
          manifest_bytes, manifest_size, store->max_object_bytes,
          store->max_chunks,
          store->max_chunks * M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK,
          &manifest) != M3_OBJECT_MANIFEST_OK) {
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
  m3_object_manifest_owned_destroy_v2(&manifest);

  entry = find_entry(store, tenant_id, bucket, bucket_size, object_key, object_key_size);
  is_new = entry == NULL;
  if (is_new) {
    entry = find_free_entry(store);
    if (!entry)
      return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
    bucket_copy = (uint8_t *)malloc(bucket_size);
    key_copy = (uint8_t *)malloc(object_key_size);
    if (!bucket_copy || !key_copy)
      goto failed;
    memcpy(bucket_copy, bucket, bucket_size);
    memcpy(key_copy, object_key, object_key_size);
  }
  manifest_copy = (uint8_t *)malloc(manifest_size);
  if (!manifest_copy)
    goto failed;
  memcpy(manifest_copy, manifest_bytes, manifest_size);

  const m3_namespace_entry_undo_t previous = {.entry = entry, .before = *entry};
  if (is_new) {
    memcpy(entry->tenant_id, tenant_id, sizeof(entry->tenant_id));
    entry->bucket = bucket_copy;
    entry->bucket_size = bucket_size;
    entry->object_key = key_copy;
    entry->object_key_size = object_key_size;
    entry->occupied = 1u;
    store->count++;
  }
  entry->manifest_bytes = manifest_copy;
  entry->manifest_size = manifest_size;
  entry->committed_index = committed_index;
  entry->tombstoned = 0u;
  store->applied_index = committed_index;
  retire_entry(previous, undo);
  return M3_NAMESPACE_LOCAL_OK;

failed:
  free(bucket_copy);
  free(key_copy);
  free(manifest_copy);
  return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
}

m3_namespace_local_result_t m3_namespace_local_store_apply_put_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    const uint8_t *manifest_bytes, size_t manifest_size) {
  return namespace_put(store, committed_index, tenant_id, bucket, bucket_size,
                       object_key, object_key_size, manifest_bytes, manifest_size, NULL);
}

m3_namespace_local_result_t m3_namespace_local_store_commit_put_v1(
    m3_namespace_local_store_v1_t *store, const char *root,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    const uint8_t *manifest_bytes, size_t manifest_size) {
  if (!store || !store->open || !root || !root[0])
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (store->applied_index == UINT64_MAX)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  if (!tenant_id)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  m3_namespace_committed_change_v1_t entry = {
    .index = store->applied_index + 1u,
    .change = {.type = M3_NAMESPACE_CHANGE_PUT, .bucket = bucket, .bucket_size = bucket_size,
        .object_key = object_key, .object_key_size = object_key_size,
        .manifest_bytes = manifest_bytes, .manifest_size = manifest_size}
  };
  memcpy(entry.change.tenant_id, tenant_id, sizeof(entry.change.tenant_id));
  return m3_namespace_local_store_commit_batch_v1(store, root, &entry, 1u);
}

static m3_namespace_local_result_t namespace_update_placement(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
    size_t object_key_size, const uint8_t *manifest_bytes, size_t manifest_size,
    m3_namespace_entry_undo_t *undo) {
  m3_object_manifest_owned_v2_t incoming = {0};
  m3_object_manifest_owned_v2_t stored = {0};
  m3_namespace_local_entry_t *entry;
  uint8_t *manifest_copy = NULL;

  if (!store || !store->open || !tenant_id ||
      bytes_are_zero(tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) ||
      !key_is_valid(bucket, bucket_size, store->max_bucket_bytes) ||
      !key_is_valid(object_key, object_key_size, store->max_object_key_bytes) ||
      !manifest_bytes || manifest_size == 0u ||
      manifest_size > store->max_manifest_bytes || committed_index == 0u) {
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  }
  if (committed_index <= store->applied_index)
    return M3_NAMESPACE_LOCAL_OUT_OF_ORDER;
  if (m3_object_manifest_decode_v2(
          manifest_bytes, manifest_size, store->max_object_bytes,
          store->max_chunks,
          store->max_chunks * M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK,
          &incoming) != M3_OBJECT_MANIFEST_OK) {
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
  entry = find_entry(store, tenant_id, bucket, bucket_size, object_key,
                     object_key_size);
  if (!entry || entry->tombstoned) {
    m3_object_manifest_owned_destroy_v2(&incoming);
    return M3_NAMESPACE_LOCAL_NOT_FOUND;
  }
  if (m3_object_manifest_decode_v2(
          entry->manifest_bytes, entry->manifest_size, store->max_object_bytes,
          store->max_chunks,
          store->max_chunks * M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK,
          &stored) != M3_OBJECT_MANIFEST_OK) {
    m3_object_manifest_owned_destroy_v2(&incoming);
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
  if (incoming.manifest.object_cid.size != stored.manifest.object_cid.size ||
      memcmp(incoming.manifest.object_cid.digest, stored.manifest.object_cid.digest,
             sizeof(incoming.manifest.object_cid.digest)) != 0) {
    m3_object_manifest_owned_destroy_v2(&incoming);
    m3_object_manifest_owned_destroy_v2(&stored);
    return M3_NAMESPACE_LOCAL_CONFLICT;
  }
  m3_object_manifest_owned_destroy_v2(&incoming);
  m3_object_manifest_owned_destroy_v2(&stored);

  manifest_copy = (uint8_t *)malloc(manifest_size);
  if (!manifest_copy)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  memcpy(manifest_copy, manifest_bytes, manifest_size);
  const m3_namespace_entry_undo_t previous = {.entry = entry, .before = *entry};
  entry->manifest_bytes = manifest_copy;
  entry->manifest_size = manifest_size;
  entry->committed_index = committed_index;
  entry->tombstoned = 0u;
  store->applied_index = committed_index;
  retire_entry(previous, undo);
  return M3_NAMESPACE_LOCAL_OK;
}

m3_namespace_local_result_t m3_namespace_local_store_apply_update_placement_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
    size_t object_key_size, const uint8_t *manifest_bytes, size_t manifest_size) {
  return namespace_update_placement(store, committed_index, tenant_id, bucket, bucket_size,
      object_key, object_key_size, manifest_bytes, manifest_size, NULL);
}

static m3_namespace_local_result_t namespace_tombstone(m3_namespace_local_store_v1_t *store,
    uint64_t committed_index, const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key, size_t object_key_size,
    m3_namespace_entry_undo_t *undo) {
  m3_namespace_local_entry_t *entry;

  if (!store || !store->open || !tenant_id ||
      bytes_are_zero(tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) ||
      !key_is_valid(bucket, bucket_size, store->max_bucket_bytes) ||
      !key_is_valid(object_key, object_key_size, store->max_object_key_bytes) ||
      committed_index == 0u) {
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  }
  if (committed_index <= store->applied_index)
    return M3_NAMESPACE_LOCAL_OUT_OF_ORDER;

  entry = find_entry(store, tenant_id, bucket, bucket_size, object_key, object_key_size);
  if (entry) {
    const m3_namespace_entry_undo_t previous = {.entry = entry, .before = *entry};
    entry->manifest_bytes = NULL;
    entry->manifest_size = 0u;
    entry->committed_index = committed_index;
    entry->tombstoned = 1u;
    retire_entry(previous, undo);
  }
  store->applied_index = committed_index;
  return M3_NAMESPACE_LOCAL_OK;
}

m3_namespace_local_result_t m3_namespace_local_store_apply_tombstone_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], const uint8_t *bucket,
    size_t bucket_size, const uint8_t *object_key, size_t object_key_size) {
  return namespace_tombstone(store, committed_index, tenant_id, bucket, bucket_size,
      object_key, object_key_size, NULL);
}

static m3_namespace_local_result_t apply_change(m3_namespace_local_store_v1_t *store,
    const m3_namespace_committed_change_v1_t *entry, m3_namespace_entry_undo_t *undo) {
  const m3_namespace_change_v1_t *change = &entry->change;
  switch (change->type) {
  case M3_NAMESPACE_CHANGE_PUT:
    return namespace_put(store, entry->index, change->tenant_id, change->bucket,
        change->bucket_size, change->object_key, change->object_key_size,
        change->manifest_bytes, change->manifest_size, undo);
  case M3_NAMESPACE_CHANGE_TOMBSTONE:
    return namespace_tombstone(store, entry->index, change->tenant_id, change->bucket,
        change->bucket_size, change->object_key, change->object_key_size, undo);
  case M3_NAMESPACE_CHANGE_UPDATE_PLACEMENT:
    return namespace_update_placement(store, entry->index, change->tenant_id, change->bucket,
        change->bucket_size, change->object_key, change->object_key_size,
        change->manifest_bytes, change->manifest_size, undo);
  default:
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
}

static m3_namespace_local_result_t namespace_apply_batch(
    m3_namespace_local_store_v1_t *store, const char *root,
    const m3_namespace_committed_change_v1_t *entries, size_t entry_count, bool validate_only,
    const m3_namespace_lookup_response_v1_t *base) {
  if (!store || !store->open || !entries || !entry_count)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (!validate_only && !root && entry_count == 1u)
    return apply_change(store, entries, NULL);
  if (entry_count > SIZE_MAX / sizeof(*entries) ||
      entry_count > SIZE_MAX / sizeof(m3_namespace_entry_undo_t))
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  if (base && (!base->manifest_bytes || !base->manifest_size || !base->linearizable || !base->applied_index ||
      entries[entry_count - 1u].change.type != M3_NAMESPACE_CHANGE_UPDATE_PLACEMENT))
    return M3_NAMESPACE_LOCAL_INVALID_ARG;

  m3_namespace_entry_undo_t single = {0};
  m3_namespace_entry_undo_t *undo = entry_count == 1u
      ? &single : calloc(entry_count, sizeof(*undo));
  if (!undo)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;

  const uint64_t previous_index = store->applied_index;
  const size_t previous_count = store->count;
  size_t applied = 0u;
  m3_namespace_local_result_t result = M3_NAMESPACE_LOCAL_OK;
  for (; applied < entry_count; ++applied) {
    result = apply_change(store, &entries[applied], &undo[applied]);
    if (result != M3_NAMESPACE_LOCAL_OK)
      break;
  }
  if (result == M3_NAMESPACE_LOCAL_OK && base) {
    /* The final undo record holds this name's exact value after the pending
     * prefix, including earlier writes to the same name within the batch. */
    const m3_namespace_local_entry_t *prior = &undo[entry_count - 1u].before;
    if (prior->committed_index > base->applied_index || prior->manifest_size != base->manifest_size ||
        memcmp(prior->manifest_bytes, base->manifest_bytes, prior->manifest_size) != 0)
      result = M3_NAMESPACE_LOCAL_CONFLICT;
  }
  /* The exclusive owner can serialize the staged state before publishing it. */
  if (result == M3_NAMESPACE_LOCAL_OK && root)
    result = m3_namespace_local_store_persist_v1(store, root);
  if (result == M3_NAMESPACE_LOCAL_OK && !validate_only) {
    for (size_t i = 0u; i < applied; ++i)
      free(undo[i].before.manifest_bytes);
  } else {
    /* Repeated changes to one key restore its original manifest in reverse. */
    while (applied > 0u) {
      const m3_namespace_entry_undo_t *previous = &undo[--applied];
      if (previous->entry)
        restore_entry(previous);
    }
    store->count = previous_count;
    store->applied_index = previous_index;
  }
  if (undo != &single)
    free(undo);
  return result;
}

m3_namespace_local_result_t m3_namespace_local_store_apply_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count) {
  return namespace_apply_batch(store, NULL, entries, entry_count, false, NULL);
}

m3_namespace_local_result_t m3_namespace_local_store_validate_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count) {
  return namespace_apply_batch(store, NULL, entries, entry_count, true, NULL);
}

m3_namespace_local_result_t m3_namespace_local_store_validate_repair_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_committed_change_v1_t *entries,
    size_t entry_count, const m3_namespace_lookup_response_v1_t *base) {
  if (!base) return M3_NAMESPACE_LOCAL_INVALID_ARG;
  return namespace_apply_batch(store, NULL, entries, entry_count, true, base);
}

m3_namespace_local_result_t m3_namespace_local_store_commit_batch_v1(
    m3_namespace_local_store_v1_t *store, const char *root,
    const m3_namespace_committed_change_v1_t *entries, size_t entry_count) {
  if (!root || !root[0])
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  return namespace_apply_batch(store, root, entries, entry_count, false, NULL);
}

static m3_namespace_lookup_result_t
local_lookup_at_least(m3_namespace_local_store_v1_t *store, uint64_t read_index,
                      const m3_namespace_lookup_request_v1_t *request,
                      m3_namespace_lookup_complete_cb complete_cb, void *user_data) {
  m3_namespace_local_entry_t *entry;
  m3_namespace_lookup_response_v1_t response = {0};

  if (!store || !store->open || !request || !complete_cb || !request->require_linearizable ||
      (read_index == 0u && store->applied_index == 0u) ||
      bytes_are_zero(request->tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) ||
      !key_is_valid(request->bucket, request->bucket_size, store->max_bucket_bytes) ||
      !key_is_valid(request->object_key, request->object_key_size, store->max_object_key_bytes)) {
    return M3_NAMESPACE_LOOKUP_INVALID_ARG;
  }
  if (store->applied_index < read_index)
    return M3_NAMESPACE_LOOKUP_STALE;

  entry = find_entry(store, request->tenant_id, request->bucket, request->bucket_size,
                     request->object_key, request->object_key_size);
  if (!entry || entry->tombstoned) {
    complete_cb(M3_NAMESPACE_LOOKUP_NOT_FOUND, NULL, user_data);
    return M3_NAMESPACE_LOOKUP_OK;
  }
  response.manifest_bytes = entry->manifest_bytes;
  response.manifest_size = entry->manifest_size;
  response.applied_index = store->applied_index;
  response.linearizable = 1u;
  complete_cb(M3_NAMESPACE_LOOKUP_OK, &response, user_data);
  return M3_NAMESPACE_LOOKUP_OK;
}

static m3_namespace_lookup_result_t
local_lookup_start(void *context, const m3_namespace_lookup_request_v1_t *request,
                   m3_namespace_lookup_complete_cb complete_cb, void *user_data) {
  return local_lookup_at_least(context, 0u, request, complete_cb, user_data);
}

m3_namespace_lookup_result_t m3_namespace_local_store_lookup_at_least_v1(
    m3_namespace_local_store_v1_t *store, uint64_t read_index,
    const m3_namespace_lookup_request_v1_t *request,
    m3_namespace_lookup_complete_cb complete_cb, void *user_data) {
  if (read_index == 0u)
    return M3_NAMESPACE_LOOKUP_INVALID_ARG;
  return local_lookup_at_least(store, read_index, request, complete_cb, user_data);
}

m3_namespace_lookup_adapter_v1_t
m3_namespace_local_store_adapter_v1(m3_namespace_local_store_v1_t *store) {
  m3_namespace_lookup_adapter_v1_t adapter = {0};

  if (store && store->open) {
    adapter.context = store;
    adapter.start = local_lookup_start;
  }
  return adapter;
}

static m3_namespace_local_result_t encode_snapshot(
    const m3_namespace_local_store_v1_t *store, uint8_t *buffer, size_t capacity,
    uint8_t **out_bytes, size_t *out_size) {
  uint64_t total_size;
  size_t offset;
  size_t index;
  size_t count = 0u;
  if (out_bytes)
    *out_bytes = NULL;
  if (out_size)
    *out_size = 0u;
  if (!store || !store->open || (!out_bytes && !buffer) || !out_size)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;

  total_size = M3_NAMESPACE_LOCAL_HEADER_SIZE;
  for (index = 0u; index < store->capacity; index++) {
    const m3_namespace_local_entry_t *entry = &store->entries[index];
    uint64_t record_size_value;

    if (!entry->occupied)
      continue;
    if (record_size(entry, &record_size_value) != 0)
      return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
    if (total_size > UINT64_MAX - record_size_value)
      return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
    total_size += record_size_value;
    count++;
  }
  if (total_size > capacity)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;

  uint8_t *bytes = buffer ? buffer : malloc((size_t)total_size);
  if (!bytes)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  memset(bytes, 0, (size_t)total_size);
  memcpy(bytes, m3_namespace_local_magic, sizeof(m3_namespace_local_magic));
  write_u32_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_VERSION, M3_NAMESPACE_LOCAL_VERSION);
  write_u32_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_RESERVED, 0u);
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_APPLIED_INDEX, store->applied_index);
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_ENTRY_COUNT, (uint64_t)count);
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_BUCKET_BYTES,
               (uint64_t)store->max_bucket_bytes);
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_OBJECT_KEY_BYTES,
               (uint64_t)store->max_object_key_bytes);
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_MANIFEST_BYTES,
               (uint64_t)store->max_manifest_bytes);

  offset = M3_NAMESPACE_LOCAL_HEADER_SIZE;
  for (index = 0u; index < store->capacity; index++) {
    const m3_namespace_local_entry_t *entry = &store->entries[index];
    uint64_t record_size_value;
    uint8_t *record;

    if (!entry->occupied)
      continue;
    if (record_size(entry, &record_size_value) != 0) {
      if (!buffer)
        free(bytes);
      return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
    }
    record = bytes + offset;
    memcpy(record, entry->tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE);
    write_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_BUCKET, (uint32_t)entry->bucket_size);
    write_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_OBJECT_KEY,
                 (uint32_t)entry->object_key_size);
    write_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_MANIFEST,
                 (uint32_t)entry->manifest_size);
    record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_TOMBSTONED] = entry->tombstoned ? 1u : 0u;
    memcpy(record + M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET, entry->bucket, entry->bucket_size);
    memcpy(record + M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET + entry->bucket_size,
           entry->object_key, entry->object_key_size);
    if (entry->manifest_size > 0u) {
      memcpy(record + M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET + entry->bucket_size +
                 entry->object_key_size,
             entry->manifest_bytes, entry->manifest_size);
    }
    offset += (size_t)record_size_value;
  }
  write_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_CHECKSUM,
               snapshot_checksum(bytes, (size_t)total_size));
  if (out_bytes)
    *out_bytes = bytes;
  *out_size = (size_t)total_size;
  return M3_NAMESPACE_LOCAL_OK;
}

m3_namespace_local_result_t m3_namespace_local_store_encode_snapshot_v1(
    const m3_namespace_local_store_v1_t *store, uint8_t **out_bytes, size_t *out_size) {
  return encode_snapshot(store, NULL, SIZE_MAX, out_bytes, out_size);
}

m3_namespace_local_result_t m3_namespace_local_store_write_snapshot_v1(
    const m3_namespace_local_store_v1_t *store, uint8_t *buffer, size_t capacity, size_t *out_size) {
  return encode_snapshot(store, buffer, capacity, NULL, out_size);
}

void m3_namespace_local_store_snapshot_bytes_free_v1(uint8_t *bytes) {
  free(bytes);
}

m3_namespace_local_result_t
m3_namespace_local_store_persist_v1(m3_namespace_local_store_v1_t *store, const char *root) {
  char state_path[SALTS_FS_MAX_PATH];
  char temp_path[SALTS_FS_MAX_PATH];
  if (!store || !store->open || !root || root[0] == '\0')
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (fs_path_join(state_path, sizeof(state_path), root, M3_NAMESPACE_LOCAL_STATE_FILE) != 0 ||
      fs_path_join(temp_path, sizeof(temp_path), root, M3_NAMESPACE_LOCAL_TEMP_FILE) != 0)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;

  uint8_t *bytes;
  size_t size;
  m3_namespace_local_result_t result =
      m3_namespace_local_store_encode_snapshot_v1(store, &bytes, &size);
  if (result != M3_NAMESPACE_LOCAL_OK)
    return result;
  file_t file = fs_open(temp_path, SALTS_FS_O_WRONLY | SALTS_FS_O_CREAT | SALTS_FS_O_TRUNC,
                         M3_NAMESPACE_LOCAL_FILE_MODE);
  if (file == SALTS_INVALID_FILE) {
    result = M3_NAMESPACE_LOCAL_INVALID_STATE;
    goto cleanup;
  }
  result = write_all(file, bytes, size);
  if (result != M3_NAMESPACE_LOCAL_OK)
    goto cleanup;
  if (fs_fsync(file) != 0) {
    result = M3_NAMESPACE_LOCAL_INVALID_STATE;
    goto cleanup;
  }
  int close_result = fs_close(file);
  file = SALTS_INVALID_FILE;
  if (close_result != 0 || fs_rename(temp_path, state_path) != 0) {
    result = M3_NAMESPACE_LOCAL_INVALID_STATE;
    goto cleanup;
  }
  result = M3_NAMESPACE_LOCAL_OK;

cleanup:
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
  if (result != M3_NAMESPACE_LOCAL_OK)
    (void)fs_unlink(temp_path);
  m3_namespace_local_store_snapshot_bytes_free_v1(bytes);
  return result;
}

static int manifest_decodes(const m3_namespace_local_store_v1_t *store,
                            const uint8_t *manifest_bytes, size_t manifest_size) {
  m3_object_manifest_owned_v2_t owned = {0};
  int ok;

  ok = m3_object_manifest_decode_v2(
           manifest_bytes, manifest_size, store->max_object_bytes,
           store->max_chunks,
           store->max_chunks * M3_NAMESPACE_LOCAL_MAX_PLACEMENTS_PER_CHUNK,
           &owned) == M3_OBJECT_MANIFEST_OK;
  m3_object_manifest_owned_destroy_v2(&owned);
  return ok;
}

size_t m3_namespace_local_store_snapshot_limit_v1(const m3_namespace_local_store_v1_t *store) {
  uint64_t max_record = M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET;
  uint64_t worst_total;
  /* The initialized capacity and record limits bound every image. */
  if (!store || !store->open ||
      u64_add_checked(max_record, store->max_bucket_bytes, &max_record) != 0 ||
      u64_add_checked(max_record, store->max_object_key_bytes, &max_record) != 0 ||
      u64_add_checked(max_record, store->max_manifest_bytes, &max_record) != 0 ||
      u64_mul_add_checked((uint64_t)store->capacity, max_record, M3_NAMESPACE_LOCAL_HEADER_SIZE,
                          &worst_total) != 0)
    return 0u;
  return worst_total > SIZE_MAX ? SIZE_MAX : (size_t)worst_total;
}

int m3_namespace_local_store_snapshot_size_valid_v1(
    const m3_namespace_local_store_v1_t *store, uint64_t size) {
  return size >= M3_NAMESPACE_LOCAL_HEADER_SIZE &&
      size <= m3_namespace_local_store_snapshot_limit_v1(store);
}

/* The callers validate the image size and hold an empty store exclusively. */
static m3_namespace_local_result_t decode_snapshot(
    m3_namespace_local_store_v1_t *store, const uint8_t *bytes, size_t size,
    uint64_t expected_applied_index) {
  uint64_t applied_index;
  uint64_t entry_count;
  size_t offset;
  size_t index;

  if (memcmp(bytes, m3_namespace_local_magic, sizeof(m3_namespace_local_magic)) != 0 ||
      read_u32_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_VERSION) != M3_NAMESPACE_LOCAL_VERSION ||
      read_u32_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_RESERVED) != 0u) {
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
  applied_index = read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_APPLIED_INDEX);
  entry_count = read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_ENTRY_COUNT);
  if (entry_count > store->capacity || (applied_index == 0u && entry_count != 0u) ||
      read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_BUCKET_BYTES) !=
          (uint64_t)store->max_bucket_bytes ||
      read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_OBJECT_KEY_BYTES) !=
          (uint64_t)store->max_object_key_bytes ||
      read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_MAX_MANIFEST_BYTES) !=
          (uint64_t)store->max_manifest_bytes) {
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }

  if (snapshot_checksum(bytes, size) != read_u64_be(bytes + M3_NAMESPACE_LOCAL_OFFSET_CHECKSUM))
    return M3_NAMESPACE_LOCAL_CORRUPT;
  if (expected_applied_index && applied_index != expected_applied_index)
    return M3_NAMESPACE_LOCAL_CONFLICT;

  /* Validate every record and the exact image size before mutating. */
  offset = M3_NAMESPACE_LOCAL_HEADER_SIZE;
  for (index = 0u; index < (size_t)entry_count; index++) {
    const uint8_t *record;
    uint32_t bucket_size;
    uint32_t object_key_size;
    uint32_t manifest_size;
    uint8_t tombstoned;
    uint64_t record_size_value;

    if ((uint64_t)size - (uint64_t)offset < M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET) {
      return M3_NAMESPACE_LOCAL_CORRUPT;
    }
    record = bytes + offset;
    bucket_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_BUCKET);
    object_key_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_OBJECT_KEY);
    manifest_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_MANIFEST);
    tombstoned = record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_TOMBSTONED];
    if (tombstoned > 1u || record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_RESERVED] != 0u ||
        record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_RESERVED + 1u] != 0u ||
        record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_RESERVED + 2u] != 0u || bucket_size == 0u ||
        bucket_size > store->max_bucket_bytes || object_key_size == 0u ||
        object_key_size > store->max_object_key_bytes ||
        manifest_size > store->max_manifest_bytes ||
        (tombstoned != 0u ? manifest_size != 0u : manifest_size == 0u) ||
        bytes_are_zero(record, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE)) {
      return M3_NAMESPACE_LOCAL_CORRUPT;
    }
    record_size_value = M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET;
    record_size_value += (uint64_t)bucket_size;
    record_size_value += (uint64_t)object_key_size;
    record_size_value += (uint64_t)manifest_size;
    if (record_size_value > (uint64_t)size - (uint64_t)offset) {
      return M3_NAMESPACE_LOCAL_CORRUPT;
    }
    if (tombstoned == 0u) {
      const uint8_t *manifest_bytes =
          record + M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET + bucket_size + object_key_size;
      if (!manifest_decodes(store, manifest_bytes, manifest_size)) {
        return M3_NAMESPACE_LOCAL_CORRUPT;
      }
    }
    offset += (size_t)record_size_value;
  }
  if (offset != size) {
    return M3_NAMESPACE_LOCAL_CORRUPT;
  }
  /* Second pass: commit the validated records into the empty store. */
  offset = M3_NAMESPACE_LOCAL_HEADER_SIZE;
  for (index = 0u; index < (size_t)entry_count; index++) {
    const uint8_t *record = bytes + offset;
    uint32_t bucket_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_BUCKET);
    uint32_t object_key_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_OBJECT_KEY);
    uint32_t manifest_size = read_u32_be(record + M3_NAMESPACE_LOCAL_RECORD_OFFSET_MANIFEST);
    uint8_t tombstoned = record[M3_NAMESPACE_LOCAL_RECORD_OFFSET_TOMBSTONED];
    const uint8_t *bucket_bytes = record + M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET;
    const uint8_t *key_bytes = bucket_bytes + bucket_size;
    const uint8_t *manifest_bytes = key_bytes + object_key_size;
    m3_namespace_local_entry_t *entry = &store->entries[index];
    uint8_t *bucket_copy = (uint8_t *)malloc(bucket_size);
    uint8_t *key_copy = (uint8_t *)malloc(object_key_size);
    uint8_t *manifest_copy = tombstoned ? NULL : (uint8_t *)malloc(manifest_size);

    if (!bucket_copy || !key_copy || (!tombstoned && !manifest_copy)) {
      free(bucket_copy);
      free(key_copy);
      free(manifest_copy);
      clear_loaded_entries(store, index);
      return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
    }
    memcpy(bucket_copy, bucket_bytes, bucket_size);
    memcpy(key_copy, key_bytes, object_key_size);
    memcpy(entry->tenant_id, record, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE);
    entry->bucket = bucket_copy;
    entry->bucket_size = bucket_size;
    entry->object_key = key_copy;
    entry->object_key_size = object_key_size;
    entry->manifest_bytes = manifest_copy;
    entry->manifest_size = manifest_size;
    entry->tombstoned = tombstoned;
    entry->committed_index = applied_index;
    entry->occupied = 1u;
    store->count++;
    if (manifest_copy) {
      memcpy(manifest_copy, manifest_bytes, manifest_size);
    }
    offset += M3_NAMESPACE_LOCAL_RECORD_PAYLOAD_OFFSET + (size_t)bucket_size +
              (size_t)object_key_size + (size_t)manifest_size;
  }
  store->applied_index = applied_index;
  return M3_NAMESPACE_LOCAL_OK;
}

m3_namespace_local_result_t m3_namespace_local_store_restore_snapshot_v1(
    m3_namespace_local_store_v1_t *store, uint64_t expected_applied_index,
    const uint8_t *bytes, size_t size) {
  if (!store || !store->open || !expected_applied_index || !bytes)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (store->count != 0u || store->applied_index != 0u)
    return M3_NAMESPACE_LOCAL_INVALID_STATE;
  if (!m3_namespace_local_store_snapshot_size_valid_v1(store, size))
    return M3_NAMESPACE_LOCAL_CORRUPT;
  return decode_snapshot(store, bytes, size, expected_applied_index);
}

m3_namespace_local_result_t m3_namespace_local_store_load_v1(m3_namespace_local_store_v1_t *store,
                                                             const char *root, size_t capacity) {
  char state_path[SALTS_FS_MAX_PATH];
  fs_stat_t stat;
  if (!store || !store->open || !root || !root[0] || capacity == 0u ||
      capacity != store->capacity)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (store->count != 0u || store->applied_index != 0u)
    return M3_NAMESPACE_LOCAL_INVALID_STATE;
  if (fs_path_join(state_path, sizeof(state_path), root, M3_NAMESPACE_LOCAL_STATE_FILE) != 0)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;

  const int stat_result = fs_stat(state_path, &stat);
  if (stat_result == -ENOENT)
    return M3_NAMESPACE_LOCAL_OK;
  if (stat_result != 0 || !stat.is_file ||
      !m3_namespace_local_store_snapshot_size_valid_v1(store, stat.size))
    return M3_NAMESPACE_LOCAL_CORRUPT;

  file_t file = fs_open(state_path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE)
    return M3_NAMESPACE_LOCAL_CORRUPT;
  const size_t size = (size_t)stat.size;
  uint8_t *bytes = malloc(size);
  if (!bytes) {
    (void)fs_close(file);
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;
  }
  const int read_result = read_exact(file, bytes, size);
  const int close_result = fs_close(file);
  m3_namespace_local_result_t result = M3_NAMESPACE_LOCAL_CORRUPT;
  if (read_result == 0 && close_result == 0)
    result = decode_snapshot(store, bytes, size, 0u);
  free(bytes);
  return result;
}

m3_namespace_local_result_t
m3_namespace_local_store_list_v1(const m3_namespace_local_store_v1_t *store,
                                 const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                                 const uint8_t *bucket, size_t bucket_size, const uint8_t *prefix,
                                 size_t prefix_size, m3_namespace_list_cb callback,
                                 void *user_data) {
  if (!store || !store->open || !tenant_id ||
      bytes_are_zero(tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) || !callback)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (bucket && !key_is_valid(bucket, bucket_size, store->max_bucket_bytes))
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (prefix && prefix_size > store->max_object_key_bytes)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;

  /*
   * Deterministic insertion order: the entry array is filled in index order by
   * apply_put and rebuilt in the same order by load, so a persist/load round
   * trip does not reorder enumeration.
   */
  for (size_t i = 0u; i < store->capacity; i++) {
    const m3_namespace_local_entry_t *entry = &store->entries[i];

    if (!entry->occupied || entry->tombstoned ||
        memcmp(entry->tenant_id, tenant_id, M3_CHUNK_CAPABILITY_TENANT_ID_SIZE) != 0)
      continue;
    if (bucket &&
        (entry->bucket_size != bucket_size || memcmp(entry->bucket, bucket, bucket_size) != 0))
      continue;
    if (prefix && (entry->object_key_size < prefix_size ||
                   memcmp(entry->object_key, prefix, prefix_size) != 0))
      continue;
    callback(entry->bucket, entry->bucket_size, entry->object_key, entry->object_key_size,
             entry->manifest_bytes, entry->manifest_size, user_data);
  }
  return M3_NAMESPACE_LOCAL_OK;
}
