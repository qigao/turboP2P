#include "mesh_control_artifact_registry.h"

#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_wire.h"
#include <threads/threads.h>

#include <crypto/sha256.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

enum {
  REGISTRY_FILE_MODE = 0600,
  REGISTRY_DIRECTORY_MODE = 0700,
  REGISTRY_HEADER_SIZE = 64,
  REGISTRY_TOMBSTONE_SIZE = 40,
  REGISTRY_FILE_VERSION = 1
};

static const uint8_t REGISTRY_MAGIC[8] = {'T', 'M', 'A', 'R', 'E', 'G', '1', 0};

typedef struct {
  mesh_control_artifact_document_v1_t document;
  uint8_t occupied;
} artifact_entry_v1_t;

typedef struct {
  mesh_control_deployment_document_v1_t document;
  uint8_t occupied;
} deployment_entry_v1_t;

typedef struct {
  uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE];
  uint64_t deleted_generation;
  uint8_t occupied;
} deployment_tombstone_v1_t;

typedef struct {
  artifact_entry_v1_t *artifacts;
  deployment_entry_v1_t *deployments;
  deployment_tombstone_v1_t *tombstones;
  size_t artifact_count;
  size_t deployment_count;
  size_t tombstone_count;
  uint64_t generation;
} registry_snapshot_v1_t;

struct mesh_control_artifact_registry_impl_v1 {
  mesh_control_artifact_registry_config_v1_t config;
  artifact_entry_v1_t *artifacts;
  deployment_entry_v1_t *deployments;
  deployment_tombstone_v1_t *tombstones;
  mesh_control_artifact_publisher_v1_t *publishers;
  size_t artifact_count;
  size_t deployment_count;
  size_t tombstone_count;
  uint64_t generation;
  char path[SALTS_FS_MAX_PATH];
  char temp_path[SALTS_FS_MAX_PATH];
  char lock_path[SALTS_FS_MAX_PATH];
  char activation_root[SALTS_FS_MAX_PATH];
  file_t lock_file;
  sync_mutex_t mutex;
  uint8_t mutex_initialized;
  uint8_t write_active;
};

static int bytes_zero(const uint8_t *bytes, size_t size) {
  uint8_t value = 0u;
  size_t index;
  if (!bytes) return 1;
  for (index = 0u; index < size; ++index) value |= bytes[index];
  return value == 0u;
}

static int ensure_directory(const char *path) {
  fs_stat_t stat;
  if (fs_stat(path, &stat) == 0) return stat.is_directory ? 0 : -1;
  if (fs_mkdir(path, REGISTRY_DIRECTORY_MODE) != 0) return -1;
  return fs_stat(path, &stat) == 0 && stat.is_directory ? 0 : -1;
}

static size_t artifact_index(const artifact_entry_v1_t *entries,
                             size_t capacity,
                             const uint8_t id[MESH_CONTROL_DIGEST_SIZE]) {
  size_t index;
  for (index = 0u; index < capacity; ++index)
    if (entries[index].occupied &&
        memcmp(entries[index].document.artifact_id, id,
               MESH_CONTROL_DIGEST_SIZE) == 0)
      return index;
  return capacity;
}

static size_t deployment_index(
    const deployment_entry_v1_t *entries, size_t capacity,
    const uint8_t id[MESH_CONTROL_DIGEST_SIZE]) {
  size_t index;
  for (index = 0u; index < capacity; ++index)
    if (entries[index].occupied &&
        memcmp(entries[index].document.deployment_resource_id, id,
               MESH_CONTROL_DIGEST_SIZE) == 0)
      return index;
  return capacity;
}

static size_t tombstone_index(
    const deployment_tombstone_v1_t *entries, size_t capacity,
    const uint8_t id[MESH_CONTROL_DIGEST_SIZE]) {
  size_t index;
  for (index = 0u; index < capacity; ++index)
    if (entries[index].occupied &&
        memcmp(entries[index].deployment_resource_id, id,
               MESH_CONTROL_DIGEST_SIZE) == 0)
      return index;
  return capacity;
}

static int artifact_documents_equal(
    const mesh_control_artifact_document_v1_t *left,
    const mesh_control_artifact_document_v1_t *right) {
  uint8_t left_bytes[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
  uint8_t right_bytes[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
  size_t left_size = 0u;
  size_t right_size = 0u;
  return mesh_control_artifact_document_encode_v1(
             left, left_bytes, sizeof(left_bytes), &left_size) ==
             MESH_CONTROL_OK &&
         mesh_control_artifact_document_encode_v1(
             right, right_bytes, sizeof(right_bytes), &right_size) ==
             MESH_CONTROL_OK &&
         left_size == sizeof(left_bytes) &&
         right_size == sizeof(right_bytes) &&
         memcmp(left_bytes, right_bytes, sizeof(left_bytes)) == 0;
}

static int deployment_documents_equal(
    const mesh_control_deployment_document_v1_t *left,
    const mesh_control_deployment_document_v1_t *right) {
  uint8_t left_bytes[MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1];
  uint8_t right_bytes[MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1];
  size_t left_size = 0u;
  size_t right_size = 0u;
  return mesh_control_deployment_document_encode_v1(
             left, left_bytes, sizeof(left_bytes), &left_size) ==
             MESH_CONTROL_OK &&
         mesh_control_deployment_document_encode_v1(
             right, right_bytes, sizeof(right_bytes), &right_size) ==
             MESH_CONTROL_OK &&
         left_size == sizeof(left_bytes) &&
         right_size == sizeof(right_bytes) &&
         memcmp(left_bytes, right_bytes, sizeof(left_bytes)) == 0;
}

static int publish_file_noreplace(const char *staged_path,
                                  const char *target_path) {
#ifdef _WIN32
  if (MoveFileExA(staged_path, target_path, MOVEFILE_WRITE_THROUGH)) return 0;
  {
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) {
      (void)fs_unlink(staged_path);
      return 0;
    }
  }
  return -1;
#else
  char directory[SALTS_FS_MAX_PATH];
  int dir_fd;
  int open_flags = O_RDONLY;
  int sync_rc;
  if (link(staged_path, target_path) != 0) {
    if (errno == EEXIST) {
      (void)fs_unlink(staged_path);
      return 0;
    }
    return -1;
  }
  (void)fs_unlink(staged_path);
  if (fs_path_dirname(target_path, directory, sizeof(directory)) != 0)
    return -1;
#ifdef O_DIRECTORY
  open_flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
  open_flags |= O_CLOEXEC;
#endif
  dir_fd = open(directory, open_flags);
  if (dir_fd < 0) return -1;
  do {
    sync_rc = fsync(dir_fd);
  } while (sync_rc != 0 && errno == EINTR);
  (void)close(dir_fd);
  return sync_rc == 0 ? 0 : -1;
#endif
}

static int durable_replace_file(const char *old_path, const char *new_path) {
#ifdef _WIN32
  return MoveFileExA(old_path, new_path,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
             ? 0
             : -1;
#else
  char directory[SALTS_FS_MAX_PATH];
  int dir_fd;
  int open_flags = O_RDONLY;
  int sync_rc;
  if (fs_rename(old_path, new_path) != 0) return -1;
  if (fs_path_dirname(new_path, directory, sizeof(directory)) != 0)
    return -1;
#ifdef O_DIRECTORY
  open_flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
  open_flags |= O_CLOEXEC;
#endif
  dir_fd = open(directory, open_flags);
  if (dir_fd < 0) return -1;
  do {
    sync_rc = fsync(dir_fd);
  } while (sync_rc != 0 && errno == EINTR);
  (void)close(dir_fd);
  return sync_rc == 0 ? 0 : -1;
#endif
}

static const mesh_control_artifact_publisher_v1_t *find_publisher(
    const struct mesh_control_artifact_registry_impl_v1 *impl,
    const uint8_t key_id[MESH_CONTROL_DIGEST_SIZE]) {
  size_t index;
  for (index = 0u; index < impl->config.trusted_publisher_count; ++index)
    if (memcmp(impl->publishers[index].key_id, key_id,
               MESH_CONTROL_DIGEST_SIZE) == 0)
      return &impl->publishers[index];
  return NULL;
}

static mesh_control_artifact_registry_result_t verify_artifact(
    const struct mesh_control_artifact_registry_impl_v1 *impl,
    const mesh_control_artifact_document_v1_t *artifact) {
  const mesh_control_artifact_publisher_v1_t *publisher;
  uint8_t encoded[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
  size_t encoded_size = 0u;
  if (!artifact || artifact->object_size > impl->config.max_artifact_bytes ||
      mesh_control_artifact_document_encode_v1(
          artifact, encoded, sizeof(encoded), &encoded_size) !=
          MESH_CONTROL_OK ||
      encoded_size != sizeof(encoded))
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  publisher = find_publisher(impl, artifact->publisher_key_id);
  if (!publisher ||
      mesh_control_artifact_document_verify_v1(
          artifact, publisher->public_key) != MESH_CONTROL_OK)
    return MESH_CONTROL_ARTIFACT_REGISTRY_UNAUTHORIZED;
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

static void snapshot_destroy(registry_snapshot_v1_t *snapshot) {
  if (!snapshot) return;
  free(snapshot->artifacts);
  free(snapshot->deployments);
  free(snapshot->tombstones);
  memset(snapshot, 0, sizeof(*snapshot));
}

static mesh_control_artifact_registry_result_t snapshot_begin(
    struct mesh_control_artifact_registry_impl_v1 *impl,
    registry_snapshot_v1_t *snapshot) {
  uint8_t busy;
  snapshot->artifacts = (artifact_entry_v1_t *)calloc(
      impl->config.artifact_capacity, sizeof(*snapshot->artifacts));
  snapshot->deployments = (deployment_entry_v1_t *)calloc(
      impl->config.deployment_capacity, sizeof(*snapshot->deployments));
  snapshot->tombstones = (deployment_tombstone_v1_t *)calloc(
      impl->config.deployment_capacity, sizeof(*snapshot->tombstones));
  if (!snapshot->artifacts || !snapshot->deployments || !snapshot->tombstones) {
    snapshot_destroy(snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  }
  sync_mutex_lock(&impl->mutex);
  busy = impl->write_active;
  if (busy || impl->generation == UINT64_MAX) {
    sync_mutex_unlock(&impl->mutex);
    snapshot_destroy(snapshot);
    return busy ? MESH_CONTROL_ARTIFACT_REGISTRY_BUSY
                : MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_STATE;
  }
  impl->write_active = 1u;
  memcpy(snapshot->artifacts, impl->artifacts,
         impl->config.artifact_capacity * sizeof(*impl->artifacts));
  memcpy(snapshot->deployments, impl->deployments,
         impl->config.deployment_capacity * sizeof(*impl->deployments));
  memcpy(snapshot->tombstones, impl->tombstones,
         impl->config.deployment_capacity * sizeof(*impl->tombstones));
  snapshot->artifact_count = impl->artifact_count;
  snapshot->deployment_count = impl->deployment_count;
  snapshot->tombstone_count = impl->tombstone_count;
  snapshot->generation = impl->generation + 1u;
  sync_mutex_unlock(&impl->mutex);
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

static void snapshot_abort(struct mesh_control_artifact_registry_impl_v1 *impl,
                           registry_snapshot_v1_t *snapshot) {
  sync_mutex_lock(&impl->mutex);
  impl->write_active = 0u;
  sync_mutex_unlock(&impl->mutex);
  snapshot_destroy(snapshot);
}

static mesh_control_artifact_registry_result_t write_all(
    file_t file, const uint8_t *bytes, size_t size) {
  size_t offset = 0u;
  while (offset < size) {
    int written = fs_write(file, (const char *)bytes + offset,
                                 size - offset);
    if (written <= 0) return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
    offset += (size_t)written;
  }
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

static mesh_control_artifact_registry_result_t persist_snapshot(
    const struct mesh_control_artifact_registry_impl_v1 *impl,
    const registry_snapshot_v1_t *snapshot) {
  uint64_t total_size = REGISTRY_HEADER_SIZE;
  uint8_t *bytes = NULL;
  uint8_t digest[MESH_CONTROL_DIGEST_SIZE];
  size_t offset = REGISTRY_HEADER_SIZE;
  size_t index;
  file_t file = SALTS_INVALID_FILE;
  mesh_control_artifact_registry_result_t result =
      MESH_CONTROL_ARTIFACT_REGISTRY_IO;

  if (snapshot->artifact_count >
          (SIZE_MAX - REGISTRY_HEADER_SIZE) /
              MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1 ||
      snapshot->deployment_count >
          (SIZE_MAX - REGISTRY_HEADER_SIZE -
           snapshot->artifact_count *
               MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1) /
              MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1 ||
      snapshot->tombstone_count >
          (SIZE_MAX - REGISTRY_HEADER_SIZE -
           snapshot->artifact_count *
               MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1 -
           snapshot->deployment_count *
               MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1) /
              REGISTRY_TOMBSTONE_SIZE)
    return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  total_size += snapshot->artifact_count *
                MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1;
  total_size += snapshot->deployment_count *
                MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1;
  total_size += snapshot->tombstone_count * REGISTRY_TOMBSTONE_SIZE;
  if (total_size > SIZE_MAX)
    return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  bytes = (uint8_t *)calloc(1u, (size_t)total_size);
  if (!bytes) return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  memcpy(bytes, REGISTRY_MAGIC, sizeof(REGISTRY_MAGIC));
  mesh_mgmt_wire_write_u32(bytes + 8u, REGISTRY_FILE_VERSION);
  mesh_mgmt_wire_write_u32(bytes + 12u, (uint32_t)snapshot->tombstone_count);
  mesh_mgmt_wire_write_u64(bytes + 16u, snapshot->generation);
  mesh_mgmt_wire_write_u32(bytes + 24u, (uint32_t)snapshot->artifact_count);
  mesh_mgmt_wire_write_u32(bytes + 28u,
                           (uint32_t)snapshot->deployment_count);
  for (index = 0u; index < impl->config.artifact_capacity; ++index) {
    size_t encoded = 0u;
    if (!snapshot->artifacts[index].occupied) continue;
    if (mesh_control_artifact_document_encode_v1(
            &snapshot->artifacts[index].document, bytes + offset,
            (size_t)total_size - offset, &encoded) != MESH_CONTROL_OK ||
        encoded != MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1)
      goto cleanup;
    offset += encoded;
  }
  for (index = 0u; index < impl->config.deployment_capacity; ++index) {
    size_t encoded = 0u;
    if (!snapshot->deployments[index].occupied) continue;
    if (mesh_control_deployment_document_encode_v1(
            &snapshot->deployments[index].document, bytes + offset,
            (size_t)total_size - offset, &encoded) != MESH_CONTROL_OK ||
        encoded != MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1)
      goto cleanup;
    offset += encoded;
  }
  for (index = 0u; index < impl->config.deployment_capacity; ++index) {
    if (!snapshot->tombstones || !snapshot->tombstones[index].occupied)
      continue;
    memcpy(bytes + offset, snapshot->tombstones[index].deployment_resource_id,
           MESH_CONTROL_DIGEST_SIZE);
    mesh_mgmt_wire_write_u64(bytes + offset + MESH_CONTROL_DIGEST_SIZE,
                             snapshot->tombstones[index].deleted_generation);
    offset += REGISTRY_TOMBSTONE_SIZE;
  }
  if (offset != (size_t)total_size ||
      mesh_mgmt_blake2b_256(bytes, (size_t)total_size, digest) !=
          MESH_MGMT_CRYPTO_OK)
    goto cleanup;
  memcpy(bytes + 32u, digest, sizeof(digest));
  file = fs_open(impl->temp_path,
                       SALTS_FS_O_WRONLY | SALTS_FS_O_CREAT |
                           SALTS_FS_O_TRUNC,
                       REGISTRY_FILE_MODE);
  if (file == SALTS_INVALID_FILE) goto cleanup;
  result = write_all(file, bytes, (size_t)total_size);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) goto cleanup;
  {
    int fsync_rc = fs_fsync(file);
    int close_rc = fs_close(file);
    file = SALTS_INVALID_FILE;
    if (fsync_rc != 0 || close_rc != 0) {
      result = MESH_CONTROL_ARTIFACT_REGISTRY_IO;
      goto cleanup;
    }
  }
  if (durable_replace_file(impl->temp_path, impl->path) != 0) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_IO;
    goto cleanup;
  }
  result = MESH_CONTROL_ARTIFACT_REGISTRY_OK;

cleanup:
  if (file != SALTS_INVALID_FILE) (void)fs_close(file);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK)
    (void)fs_unlink(impl->temp_path);
  free(bytes);
  return result;
}

static mesh_control_artifact_registry_result_t snapshot_commit(
    struct mesh_control_artifact_registry_impl_v1 *impl,
    registry_snapshot_v1_t *snapshot) {
  mesh_control_artifact_registry_result_t result =
      persist_snapshot(impl, snapshot);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) {
    snapshot_abort(impl, snapshot);
    return result;
  }
  sync_mutex_lock(&impl->mutex);
  memcpy(impl->artifacts, snapshot->artifacts,
         impl->config.artifact_capacity * sizeof(*impl->artifacts));
  memcpy(impl->deployments, snapshot->deployments,
         impl->config.deployment_capacity * sizeof(*impl->deployments));
  memcpy(impl->tombstones, snapshot->tombstones,
         impl->config.deployment_capacity * sizeof(*impl->tombstones));
  impl->artifact_count = snapshot->artifact_count;
  impl->deployment_count = snapshot->deployment_count;
  impl->tombstone_count = snapshot->tombstone_count;
  impl->generation = snapshot->generation;
  impl->write_active = 0u;
  sync_mutex_unlock(&impl->mutex);
  snapshot_destroy(snapshot);
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

static mesh_control_artifact_registry_result_t hash_file(
    const char *path, uint64_t max_bytes,
    uint8_t out_digest[MESH_CONTROL_DIGEST_SIZE], uint64_t *out_size) {
  uint8_t buffer[16u * 1024u];
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  salts_crypto_sha256_ctx_t hash;
  uint64_t read_total = 0u;
  mesh_control_artifact_registry_result_t result =
      MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  if (out_size) *out_size = 0u;
  if (!path || !out_digest || fs_lstat(path, &stat) != 0)
    return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  if (!stat.is_file || stat.is_symlink || stat.size == 0u ||
      stat.size > max_bytes)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
  if (salts_crypto_sha256_init(&hash) != SALTS_CRYPTO_OK)
    return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  file = fs_open(path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE) goto cleanup;
  for (;;) {
    int read_size = fs_read(file, (char *)buffer, sizeof(buffer));
    if (read_size < 0) goto cleanup;
    if (read_size == 0) break;
    if ((uint64_t)read_size > max_bytes - read_total) {
      result = MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
      goto cleanup;
    }
    if (salts_crypto_sha256_update(&hash, buffer, (size_t)read_size) !=
        SALTS_CRYPTO_OK)
      goto cleanup;
    read_total += (uint64_t)read_size;
  }
  if (fs_close(file) != 0) {
    file = SALTS_INVALID_FILE;
    goto cleanup;
  }
  file = SALTS_INVALID_FILE;
  if (read_total == 0u || read_total != stat.size) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
    goto cleanup;
  }
  if (salts_crypto_sha256_final(&hash, out_digest) != SALTS_CRYPTO_OK)
    goto cleanup;
  if (out_size) *out_size = read_total;
  result = MESH_CONTROL_ARTIFACT_REGISTRY_OK;
cleanup:
  if (file != SALTS_INVALID_FILE) (void)fs_close(file);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK)
    memset(out_digest, 0, MESH_CONTROL_DIGEST_SIZE);
  return result;
}

static int config_valid(
    const mesh_control_artifact_registry_config_v1_t *config) {
  size_t left;
  size_t right;
  if (!config || !config->path || !config->activation_root ||
      !fs_path_is_absolute(config->path) ||
      !fs_path_is_absolute(config->activation_root) ||
      strlen(config->path) >= SALTS_FS_MAX_PATH - 6u ||
      strlen(config->activation_root) >= SALTS_FS_MAX_PATH ||
      config->artifact_capacity == 0u ||
      config->artifact_capacity > MESH_CONTROL_ARTIFACT_REGISTRY_MAX_ARTIFACTS_V1 ||
      config->deployment_capacity == 0u ||
      config->deployment_capacity >
          MESH_CONTROL_ARTIFACT_REGISTRY_MAX_DEPLOYMENTS_V1 ||
      config->max_artifact_bytes == 0u || !config->trusted_publishers ||
      config->trusted_publisher_count == 0u ||
      config->trusted_publisher_count >
          MESH_CONTROL_ARTIFACT_REGISTRY_MAX_PUBLISHERS_V1)
    return 0;
  for (left = 0u; left < config->trusted_publisher_count; ++left) {
    if (bytes_zero(config->trusted_publishers[left].key_id,
                   MESH_CONTROL_DIGEST_SIZE) ||
        bytes_zero(config->trusted_publishers[left].public_key,
                   MESH_MGMT_ED25519_PUBLIC_KEY_SIZE))
      return 0;
    for (right = left + 1u; right < config->trusted_publisher_count; ++right)
      if (memcmp(config->trusted_publishers[left].key_id,
                 config->trusted_publishers[right].key_id,
                 MESH_CONTROL_DIGEST_SIZE) == 0)
        return 0;
  }
  return 1;
}

static mesh_control_artifact_registry_result_t load_snapshot(
    struct mesh_control_artifact_registry_impl_v1 *impl) {
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  uint8_t *bytes = NULL;
  uint8_t expected_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t actual_digest[MESH_CONTROL_DIGEST_SIZE];
  uint32_t artifact_count;
  uint32_t deployment_count;
  uint32_t tombstone_count;
  uint64_t expected_size;
  size_t offset = 0u;
  size_t index;
  mesh_control_artifact_registry_result_t result =
      MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
  if (fs_access(impl->path, SALTS_FS_ACCESS_EXISTS) != 0)
    return MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND;
  if (fs_lstat(impl->path, &stat) != 0 || !stat.is_file ||
      stat.is_symlink || stat.size < REGISTRY_HEADER_SIZE ||
      stat.size > SIZE_MAX)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
  bytes = (uint8_t *)malloc((size_t)stat.size);
  if (!bytes) return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  file = fs_open(impl->path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE) goto cleanup;
  while (offset < (size_t)stat.size) {
    int read_size = fs_read(file, (char *)bytes + offset,
                                  (size_t)stat.size - offset);
    if (read_size <= 0) goto cleanup;
    offset += (size_t)read_size;
  }
  if (fs_close(file) != 0) {
    file = SALTS_INVALID_FILE;
    goto cleanup;
  }
  file = SALTS_INVALID_FILE;
  if (memcmp(bytes, REGISTRY_MAGIC, sizeof(REGISTRY_MAGIC)) != 0 ||
      mesh_mgmt_wire_read_u32(bytes + 8u) != REGISTRY_FILE_VERSION)
    goto cleanup;
  tombstone_count = mesh_mgmt_wire_read_u32(bytes + 12u);
  artifact_count = mesh_mgmt_wire_read_u32(bytes + 24u);
  deployment_count = mesh_mgmt_wire_read_u32(bytes + 28u);
  if (artifact_count > impl->config.artifact_capacity ||
      deployment_count > impl->config.deployment_capacity ||
      tombstone_count > impl->config.deployment_capacity)
    goto cleanup;
  expected_size = REGISTRY_HEADER_SIZE +
                  (uint64_t)artifact_count *
                      MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1 +
                  (uint64_t)deployment_count *
                      MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1 +
                  (uint64_t)tombstone_count * REGISTRY_TOMBSTONE_SIZE;
  if (expected_size != stat.size) goto cleanup;
  memcpy(expected_digest, bytes + 32u, sizeof(expected_digest));
  memset(bytes + 32u, 0, MESH_CONTROL_DIGEST_SIZE);
  if (mesh_mgmt_blake2b_256(bytes, (size_t)stat.size, actual_digest) !=
          MESH_MGMT_CRYPTO_OK ||
      !mesh_mgmt_crypto_equal_32(expected_digest, actual_digest))
    goto cleanup;
  memcpy(bytes + 32u, expected_digest, sizeof(expected_digest));
  offset = REGISTRY_HEADER_SIZE;
  for (index = 0u; index < artifact_count; ++index) {
    if (mesh_control_artifact_document_decode_v1(
            bytes + offset, MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1,
            &impl->artifacts[index].document) != MESH_CONTROL_OK ||
        verify_artifact(impl, &impl->artifacts[index].document) !=
            MESH_CONTROL_ARTIFACT_REGISTRY_OK ||
        artifact_index(impl->artifacts, index,
                       impl->artifacts[index].document.artifact_id) != index)
      goto cleanup;
    impl->artifacts[index].occupied = 1u;
    offset += MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1;
  }
  for (index = 0u; index < deployment_count; ++index) {
    deployment_entry_v1_t *entry = &impl->deployments[index];
    size_t artifact;
    size_t prior;
    if (mesh_control_deployment_document_decode_v1(
            bytes + offset, MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1,
            &entry->document) != MESH_CONTROL_OK ||
        deployment_index(impl->deployments, index,
                         entry->document.deployment_resource_id) != index)
      goto cleanup;
    for (prior = 0u; prior < index; ++prior)
      if (memcmp(impl->deployments[prior].document.execution_deployment_id,
                 entry->document.execution_deployment_id,
                 MESH_CONTROL_ID_SIZE) == 0)
        goto cleanup;
    artifact = artifact_index(impl->artifacts, artifact_count,
                              entry->document.artifact_id);
    if (artifact == artifact_count ||
        impl->artifacts[artifact].document.runtime != entry->document.runtime ||
        memcmp(impl->artifacts[artifact].document.module_digest,
               entry->document.module_digest, MESH_CONTROL_DIGEST_SIZE) != 0)
      goto cleanup;
    entry->occupied = 1u;
    offset += MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1;
  }
  for (index = 0u; index < tombstone_count; ++index) {
    deployment_tombstone_v1_t *entry = &impl->tombstones[index];
    memcpy(entry->deployment_resource_id, bytes + offset,
           MESH_CONTROL_DIGEST_SIZE);
    entry->deleted_generation =
        mesh_mgmt_wire_read_u64(bytes + offset + MESH_CONTROL_DIGEST_SIZE);
    if (bytes_zero(entry->deployment_resource_id, MESH_CONTROL_DIGEST_SIZE) ||
        entry->deleted_generation == 0u ||
        deployment_index(impl->deployments, deployment_count,
                         entry->deployment_resource_id) != deployment_count ||
        tombstone_index(impl->tombstones, index,
                        entry->deployment_resource_id) != index)
      goto cleanup;
    entry->occupied = 1u;
    offset += REGISTRY_TOMBSTONE_SIZE;
  }
  impl->artifact_count = artifact_count;
  impl->deployment_count = deployment_count;
  impl->tombstone_count = tombstone_count;
  impl->generation = mesh_mgmt_wire_read_u64(bytes + 16u);
  if (impl->generation == 0u) goto cleanup;
  result = MESH_CONTROL_ARTIFACT_REGISTRY_OK;
cleanup:
  if (file != SALTS_INVALID_FILE) (void)fs_close(file);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) {
    memset(impl->artifacts, 0,
           impl->config.artifact_capacity * sizeof(*impl->artifacts));
    memset(impl->deployments, 0,
           impl->config.deployment_capacity * sizeof(*impl->deployments));
    memset(impl->tombstones, 0,
           impl->config.deployment_capacity * sizeof(*impl->tombstones));
  }
  free(bytes);
  return result;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_open_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_registry_config_v1_t *config) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  int length;
  mesh_control_artifact_registry_result_t result;
  registry_snapshot_v1_t empty = {0};
  if (!registry || registry->impl || !config_valid(config))
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = (struct mesh_control_artifact_registry_impl_v1 *)calloc(1u,
                                                                 sizeof(*impl));
  if (!impl) return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  impl->lock_file = SALTS_INVALID_FILE;
  impl->config = *config;
  impl->artifacts = (artifact_entry_v1_t *)calloc(
      config->artifact_capacity, sizeof(*impl->artifacts));
  impl->deployments = (deployment_entry_v1_t *)calloc(
      config->deployment_capacity, sizeof(*impl->deployments));
  impl->tombstones = (deployment_tombstone_v1_t *)calloc(
      config->deployment_capacity, sizeof(*impl->tombstones));
  impl->publishers = (mesh_control_artifact_publisher_v1_t *)calloc(
      config->trusted_publisher_count, sizeof(*impl->publishers));
  if (!impl->artifacts || !impl->deployments || !impl->tombstones ||
      !impl->publishers) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
    goto failed;
  }
  memcpy(impl->publishers, config->trusted_publishers,
         config->trusted_publisher_count * sizeof(*impl->publishers));
  memcpy(impl->path, config->path, strlen(config->path) + 1u);
  memcpy(impl->activation_root, config->activation_root,
         strlen(config->activation_root) + 1u);
  impl->config.path = impl->path;
  impl->config.activation_root = impl->activation_root;
  impl->config.trusted_publishers = impl->publishers;
  length = snprintf(impl->temp_path, sizeof(impl->temp_path), "%s.tmp",
                    impl->path);
  if (length < 0 || (size_t)length >= sizeof(impl->temp_path)) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
    goto failed;
  }
  length = snprintf(impl->lock_path, sizeof(impl->lock_path), "%s.lock",
                    impl->path);
  if (length < 0 || (size_t)length >= sizeof(impl->lock_path) ||
      ensure_directory(impl->activation_root) != 0) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_IO;
    goto failed;
  }
  impl->lock_file = fs_open(impl->lock_path,
                                  SALTS_FS_O_RDWR | SALTS_FS_O_CREAT,
                                  REGISTRY_FILE_MODE);
  if (impl->lock_file == SALTS_INVALID_FILE ||
      fs_lock(impl->lock_file,
                    SALTS_FS_LOCK_EXCLUSIVE | SALTS_FS_LOCK_NONBLOCK,
                    0u, 1u) != 0) {
    result = MESH_CONTROL_ARTIFACT_REGISTRY_IO;
    goto failed;
  }
  sync_mutex_init(&impl->mutex);
  impl->mutex_initialized = 1u;
  result = load_snapshot(impl);
  if (result == MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND) {
    empty.artifacts = impl->artifacts;
    empty.deployments = impl->deployments;
    empty.tombstones = impl->tombstones;
    empty.generation = 1u;
    result = persist_snapshot(impl, &empty);
    if (result == MESH_CONTROL_ARTIFACT_REGISTRY_OK)
      impl->generation = 1u;
  }
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) goto failed;
  registry->impl = impl;
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
failed:
  if (impl->mutex_initialized) sync_mutex_destroy(&impl->mutex);
  if (impl->lock_file != SALTS_INVALID_FILE) {
    (void)fs_unlock(impl->lock_file, 0u, 1u);
    (void)fs_close(impl->lock_file);
  }
  free(impl->publishers);
  free(impl->tombstones);
  free(impl->deployments);
  free(impl->artifacts);
  memset(impl, 0, sizeof(*impl));
  free(impl);
  return result;
}

void mesh_control_artifact_registry_close_v1(
    mesh_control_artifact_registry_v1_t *registry) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  if (!registry || !registry->impl) return;
  impl = registry->impl;
  sync_mutex_lock(&impl->mutex);
  if (impl->write_active) {
    sync_mutex_unlock(&impl->mutex);
    return;
  }
  sync_mutex_unlock(&impl->mutex);
  sync_mutex_destroy(&impl->mutex);
  (void)fs_unlock(impl->lock_file, 0u, 1u);
  (void)fs_close(impl->lock_file);
  free(impl->publishers);
  free(impl->tombstones);
  free(impl->deployments);
  free(impl->artifacts);
  memset(impl, 0, sizeof(*impl));
  free(impl);
  registry->impl = NULL;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_validate_artifact_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_document_v1_t *artifact) {
  if (!registry || !registry->impl || !artifact)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  return verify_artifact(registry->impl, artifact);
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_put_artifact_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_document_v1_t *artifact) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  registry_snapshot_v1_t snapshot = {0};
  size_t index;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !artifact)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  result = verify_artifact(impl, artifact);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  result = snapshot_begin(impl, &snapshot);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  index = artifact_index(snapshot.artifacts, impl->config.artifact_capacity,
                         artifact->artifact_id);
  if (index != impl->config.artifact_capacity) {
    if (artifact_documents_equal(&snapshot.artifacts[index].document,
                                 artifact)) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
    }
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
  }
  for (index = 0u; index < impl->config.artifact_capacity; ++index)
    if (!snapshot.artifacts[index].occupied) break;
  if (index == impl->config.artifact_capacity) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  }
  snapshot.artifacts[index].document = *artifact;
  snapshot.artifacts[index].occupied = 1u;
  snapshot.artifact_count++;
  return snapshot_commit(impl, &snapshot);
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_artifact_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE],
    mesh_control_artifact_document_v1_t *out_artifact) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  size_t index;
  if (!registry || !registry->impl || !artifact_id || !out_artifact)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  sync_mutex_lock(&impl->mutex);
  index = artifact_index(impl->artifacts, impl->config.artifact_capacity,
                         artifact_id);
  if (index != impl->config.artifact_capacity)
    *out_artifact = impl->artifacts[index].document;
  sync_mutex_unlock(&impl->mutex);
  return index == impl->config.artifact_capacity
             ? MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND
             : MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_remove_artifact_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE]) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  registry_snapshot_v1_t snapshot = {0};
  size_t index;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !artifact_id ||
      bytes_zero(artifact_id, MESH_CONTROL_DIGEST_SIZE))
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  result = snapshot_begin(impl, &snapshot);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  for (index = 0u; index < impl->config.deployment_capacity; ++index)
    if (snapshot.deployments[index].occupied &&
        memcmp(snapshot.deployments[index].document.artifact_id, artifact_id,
               MESH_CONTROL_DIGEST_SIZE) == 0) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
    }
  index = artifact_index(snapshot.artifacts, impl->config.artifact_capacity,
                         artifact_id);
  if (index == impl->config.artifact_capacity) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND;
  }
  memset(&snapshot.artifacts[index], 0, sizeof(snapshot.artifacts[index]));
  snapshot.artifact_count--;
  return snapshot_commit(impl, &snapshot);
}

static void digest_hex(const uint8_t digest[MESH_CONTROL_DIGEST_SIZE],
                       char output[MESH_CONTROL_DIGEST_SIZE * 2u + 1u]) {
  static const char HEX[] = "0123456789abcdef";
  size_t index;
  for (index = 0u; index < MESH_CONTROL_DIGEST_SIZE; ++index) {
    output[index * 2u] = HEX[digest[index] >> 4u];
    output[index * 2u + 1u] = HEX[digest[index] & 0x0fu];
  }
  output[MESH_CONTROL_DIGEST_SIZE * 2u] = '\0';
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activation_path_v1(
    const mesh_control_artifact_registry_v1_t *registry, uint16_t runtime,
    const uint8_t module_digest[MESH_CONTROL_DIGEST_SIZE], char *output,
    size_t output_capacity) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  char hex[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char filename[MESH_CONTROL_DIGEST_SIZE * 2u + 8u];
  int length;
  if (!registry || !registry->impl || !module_digest || !output ||
      output_capacity == 0u || bytes_zero(module_digest, MESH_CONTROL_DIGEST_SIZE) ||
      (runtime != MESH_CONTROL_ARTIFACT_WASM_V1 &&
       runtime != MESH_CONTROL_ARTIFACT_NATIVE_V1))
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  digest_hex(module_digest, hex);
  length = snprintf(filename, sizeof(filename), "%s.%s", hex,
                    runtime == MESH_CONTROL_ARTIFACT_WASM_V1 ? "wasm"
                                                             : "native");
  if (length < 0 || (size_t)length >= sizeof(filename) ||
      fs_path_join(output, output_capacity, impl->activation_root,
                         filename) != 0)
    return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activate_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_deployment_document_v1_t *deployment,
    const char *module_path) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  registry_snapshot_v1_t snapshot = {0};
  char expected_path[SALTS_FS_MAX_PATH];
  uint8_t digest[MESH_CONTROL_DIGEST_SIZE];
  size_t artifact;
  size_t index;
  size_t prior;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !deployment || !module_path ||
      mesh_control_deployment_document_encode_v1(
          deployment, NULL, 0u, &prior) != MESH_CONTROL_RESOURCE_EXHAUSTED)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  result = mesh_control_artifact_registry_activation_path_v1(
      registry, deployment->runtime, deployment->module_digest, expected_path,
      sizeof(expected_path));
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK ||
      strcmp(expected_path, module_path) != 0)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  uint64_t file_size = 0u;
  size_t tomb_index;
  result = hash_file(module_path, impl->config.max_artifact_bytes, digest,
                     &file_size);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  if (!mesh_mgmt_crypto_equal_32(digest, deployment->module_digest))
    return MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
  result = snapshot_begin(impl, &snapshot);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  artifact = artifact_index(snapshot.artifacts,
                            impl->config.artifact_capacity,
                            deployment->artifact_id);
  if (artifact == impl->config.artifact_capacity ||
      snapshot.artifacts[artifact].document.runtime != deployment->runtime ||
      snapshot.artifacts[artifact].document.object_size != file_size ||
      memcmp(snapshot.artifacts[artifact].document.module_digest,
             deployment->module_digest, MESH_CONTROL_DIGEST_SIZE) != 0) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
  }
  tomb_index = tombstone_index(snapshot.tombstones,
                               impl->config.deployment_capacity,
                               deployment->deployment_resource_id);
  if (tomb_index != impl->config.deployment_capacity &&
      deployment->generation <=
          snapshot.tombstones[tomb_index].deleted_generation) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_STALE;
  }
  index = deployment_index(snapshot.deployments,
                           impl->config.deployment_capacity,
                           deployment->deployment_resource_id);
  if (index != impl->config.deployment_capacity) {
    if (snapshot.deployments[index].document.generation >
        deployment->generation) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_STALE;
    }
    if (snapshot.deployments[index].document.generation ==
        deployment->generation) {
      int equal = deployment_documents_equal(
          &snapshot.deployments[index].document, deployment);
      snapshot_abort(impl, &snapshot);
      return equal ? MESH_CONTROL_ARTIFACT_REGISTRY_OK
                   : MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
    }
  } else {
    for (index = 0u; index < impl->config.deployment_capacity; ++index)
      if (!snapshot.deployments[index].occupied) break;
    if (index == impl->config.deployment_capacity) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
    }
    snapshot.deployment_count++;
  }
  for (prior = 0u; prior < impl->config.deployment_capacity; ++prior)
    if (prior != index && snapshot.deployments[prior].occupied &&
        memcmp(snapshot.deployments[prior].document.execution_deployment_id,
               deployment->execution_deployment_id,
               MESH_CONTROL_ID_SIZE) == 0) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
    }
  if (tomb_index != impl->config.deployment_capacity) {
    memset(&snapshot.tombstones[tomb_index], 0,
           sizeof(snapshot.tombstones[tomb_index]));
    snapshot.tombstone_count--;
  }
#ifndef _WIN32
  if (chmod(module_path,
            deployment->runtime == MESH_CONTROL_ARTIFACT_NATIVE_V1 ? 0500
                                                                   : 0400) !=
      0) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  }
#endif
  snapshot.deployments[index].document = *deployment;
  snapshot.deployments[index].occupied = 1u;
  return snapshot_commit(impl, &snapshot);
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activate_staged_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_deployment_document_v1_t *deployment,
    const char *staged_path) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  char expected_path[SALTS_FS_MAX_PATH];
  uint8_t digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t file_size = 0u;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !deployment || !staged_path ||
      staged_path[0] == '\0')
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  result = mesh_control_artifact_registry_activation_path_v1(
      registry, deployment->runtime, deployment->module_digest, expected_path,
      sizeof(expected_path));
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  if (strcmp(expected_path, staged_path) == 0)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  result = hash_file(staged_path, impl->config.max_artifact_bytes, digest,
                     &file_size);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) {
    if (result == MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY)
      (void)fs_unlink(staged_path);
    return result;
  }
  if (!mesh_mgmt_crypto_equal_32(digest, deployment->module_digest)) {
    (void)fs_unlink(staged_path);
    return MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY;
  }
#ifndef _WIN32
  if (chmod(staged_path,
            deployment->runtime == MESH_CONTROL_ARTIFACT_NATIVE_V1 ? 0500
                                                                   : 0400) !=
      0) {
    (void)fs_unlink(staged_path);
    return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  }
#endif
  if (publish_file_noreplace(staged_path, expected_path) != 0) {
    (void)fs_unlink(staged_path);
    return MESH_CONTROL_ARTIFACT_REGISTRY_IO;
  }
  return mesh_control_artifact_registry_activate_v1(registry, deployment,
                                                    expected_path);
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_deactivate_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE],
    uint64_t generation) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  registry_snapshot_v1_t snapshot = {0};
  size_t index;
  size_t tomb_index;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !deployment_resource_id ||
      bytes_zero(deployment_resource_id, MESH_CONTROL_DIGEST_SIZE) ||
      generation == 0u)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  result = snapshot_begin(impl, &snapshot);
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK) return result;
  tomb_index = tombstone_index(snapshot.tombstones,
                               impl->config.deployment_capacity,
                               deployment_resource_id);
  index = deployment_index(snapshot.deployments,
                           impl->config.deployment_capacity,
                           deployment_resource_id);
  if (index == impl->config.deployment_capacity) {
    if (tomb_index != impl->config.deployment_capacity) {
      if (generation < snapshot.tombstones[tomb_index].deleted_generation) {
        snapshot_abort(impl, &snapshot);
        return MESH_CONTROL_ARTIFACT_REGISTRY_STALE;
      }
      if (generation == snapshot.tombstones[tomb_index].deleted_generation) {
        snapshot_abort(impl, &snapshot);
        return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
      }
      snapshot.tombstones[tomb_index].deleted_generation = generation;
      return snapshot_commit(impl, &snapshot);
    }
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND;
  }
  if (generation < snapshot.deployments[index].document.generation) {
    snapshot_abort(impl, &snapshot);
    return MESH_CONTROL_ARTIFACT_REGISTRY_STALE;
  }
  if (tomb_index == impl->config.deployment_capacity) {
    for (tomb_index = 0u; tomb_index < impl->config.deployment_capacity;
         ++tomb_index)
      if (!snapshot.tombstones[tomb_index].occupied) break;
    if (tomb_index == impl->config.deployment_capacity) {
      snapshot_abort(impl, &snapshot);
      return MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED;
    }
    memcpy(snapshot.tombstones[tomb_index].deployment_resource_id,
           deployment_resource_id, MESH_CONTROL_DIGEST_SIZE);
    snapshot.tombstones[tomb_index].occupied = 1u;
    snapshot.tombstone_count++;
  }
  snapshot.tombstones[tomb_index].deleted_generation = generation;
  memset(&snapshot.deployments[index], 0,
         sizeof(snapshot.deployments[index]));
  snapshot.deployment_count--;
  return snapshot_commit(impl, &snapshot);
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_deployment_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE],
    mesh_control_active_deployment_v1_t *out_deployment) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  size_t index;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !deployment_resource_id ||
      !out_deployment)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  memset(out_deployment, 0, sizeof(*out_deployment));
  sync_mutex_lock(&impl->mutex);
  index = deployment_index(impl->deployments,
                           impl->config.deployment_capacity,
                           deployment_resource_id);
  if (index != impl->config.deployment_capacity)
    out_deployment->document = impl->deployments[index].document;
  sync_mutex_unlock(&impl->mutex);
  if (index == impl->config.deployment_capacity)
    return MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND;
  result = mesh_control_artifact_registry_activation_path_v1(
      registry, out_deployment->document.runtime,
      out_deployment->document.module_digest, out_deployment->module_path,
      sizeof(out_deployment->module_path));
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK)
    memset(out_deployment, 0, sizeof(*out_deployment));
  return result;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_resolve_function_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_function_spec_v1_t *spec,
    mesh_control_active_deployment_v1_t *out_deployment) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  size_t index;
  size_t found = SIZE_MAX;
  mesh_control_artifact_registry_result_t result;
  if (!registry || !registry->impl || !spec || !out_deployment ||
      mesh_control_function_spec_validate_v1(spec) != MESH_CONTROL_OK)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  memset(out_deployment, 0, sizeof(*out_deployment));
  sync_mutex_lock(&impl->mutex);
  for (index = 0u; index < impl->config.deployment_capacity; ++index) {
    const mesh_control_deployment_document_v1_t *deployment;
    if (!impl->deployments[index].occupied) continue;
    deployment = &impl->deployments[index].document;
    if (deployment->runtime == spec->runtime &&
        deployment->generation == spec->generation &&
        deployment->required_capabilities == spec->required_capabilities &&
        memcmp(deployment->provider_id, spec->provider_id,
               MESH_CONTROL_DIGEST_SIZE) == 0 &&
        memcmp(deployment->module_digest, spec->artifact_digest,
               MESH_CONTROL_DIGEST_SIZE) == 0 &&
        memcmp(deployment->config_digest, spec->config_digest,
               MESH_CONTROL_DIGEST_SIZE) == 0 &&
        memcmp(deployment->network_policy_digest,
               spec->network_policy_digest, MESH_CONTROL_DIGEST_SIZE) == 0) {
      if (found != SIZE_MAX) {
        sync_mutex_unlock(&impl->mutex);
        return MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT;
      }
      found = index;
    }
  }
  if (found != SIZE_MAX)
    out_deployment->document = impl->deployments[found].document;
  sync_mutex_unlock(&impl->mutex);
  if (found == SIZE_MAX) return MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND;
  result = mesh_control_artifact_registry_activation_path_v1(
      registry, out_deployment->document.runtime,
      out_deployment->document.module_digest, out_deployment->module_path,
      sizeof(out_deployment->module_path));
  if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK)
    memset(out_deployment, 0, sizeof(*out_deployment));
  return result;
}

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_stats_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    mesh_control_artifact_registry_stats_v1_t *out_stats) {
  struct mesh_control_artifact_registry_impl_v1 *impl;
  if (!registry || !registry->impl || !out_stats)
    return MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG;
  impl = registry->impl;
  sync_mutex_lock(&impl->mutex);
  out_stats->artifact_count = impl->artifact_count;
  out_stats->deployment_count = impl->deployment_count;
  out_stats->artifact_capacity = impl->config.artifact_capacity;
  out_stats->deployment_capacity = impl->config.deployment_capacity;
  out_stats->generation = impl->generation;
  sync_mutex_unlock(&impl->mutex);
  return MESH_CONTROL_ARTIFACT_REGISTRY_OK;
}
