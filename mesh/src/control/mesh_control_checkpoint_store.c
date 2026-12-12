#include "mesh_control_checkpoint_store.h"

#include "mesh_mgmt_crypto.h"

#include <crypto/symmetric.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/file.h>
#endif

static int try_lock_exclusive_file(file_t fd) {
#ifdef _WIN32
  return fs_lock(fd, SALTS_FS_LOCK_EXCLUSIVE | SALTS_FS_LOCK_NONBLOCK, 0, 1u);
#else
  return flock((int)fd, LOCK_EX | LOCK_NB) == 0 ? 0 : -1;
#endif
}

static void unlock_exclusive_file(file_t fd) {
#ifdef _WIN32
  (void)fs_unlock(fd, 0, 1u);
#else
  (void)flock((int)fd, LOCK_UN);
#endif
}

#define CHECKPOINT_STORE_MODE 0600
#define CHECKPOINT_STORE_MIN_FILE_SIZE 256u

static int bytes_zero(const uint8_t *bytes, size_t size) {
  uint8_t aggregate = 0u;
  size_t index;
  if (!bytes)
    return 1;
  for (index = 0u; index < size; ++index)
    aggregate |= bytes[index];
  return aggregate == 0u;
}

static int
checkpoint_authenticate(const uint8_t key[MESH_CONTROL_CHECKPOINT_STORE_AUTH_KEY_SIZE_V1],
                        const uint8_t *bytes, size_t size,
                        uint8_t output[MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1]) {
  size_t output_size = 0u;
  if (!key || !bytes || !output || size > INT_MAX)
    return 0;
  return salts_crypto_hmac(SALTS_CRYPTO_SHA256, key,
                           MESH_CONTROL_CHECKPOINT_STORE_AUTH_KEY_SIZE_V1, bytes, size, output,
                           MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1, &output_size) ==
             SALTS_CRYPTO_OK &&
         output_size == MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1;
}

static int path_is_absolute(const char *path) {
  if (!path || path[0] == '\0')
    return 0;
  if (path[0] == '/')
    return 1;
  return (path[0] == '\\' && path[1] == '\\') ||
         (isalpha((unsigned char)path[0]) && path[1] == ':' && (path[2] == '/' || path[2] == '\\'));
}

static mesh_control_checkpoint_store_result_t
map_checkpoint_result(mesh_control_checkpoint_result_t result) {
  switch (result) {
  case MESH_CONTROL_CHECKPOINT_OK:
    return MESH_CONTROL_CHECKPOINT_STORE_OK;
  case MESH_CONTROL_CHECKPOINT_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_CHECKPOINT_STORE_RESOURCE_EXHAUSTED;
  case MESH_CONTROL_CHECKPOINT_CORRUPT:
    return MESH_CONTROL_CHECKPOINT_STORE_CORRUPT;
  case MESH_CONTROL_CHECKPOINT_BINDING_MISMATCH:
    return MESH_CONTROL_CHECKPOINT_STORE_BINDING_MISMATCH;
  case MESH_CONTROL_CHECKPOINT_INVALID_STATE:
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_STATE;
  default:
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;
  }
}

static mesh_control_checkpoint_store_result_t write_all(file_t file, const uint8_t *bytes,
                                                        size_t size) {
  size_t offset = 0u;
  while (offset < size) {
    int written = fs_write(file, (const char *)bytes + offset, size - offset);
    if (written <= 0)
      return MESH_CONTROL_CHECKPOINT_STORE_IO;
    offset += (size_t)written;
  }
  return MESH_CONTROL_CHECKPOINT_STORE_OK;
}

static mesh_control_checkpoint_store_result_t
read_exact_file(const char *path, size_t max_size, uint8_t **out_bytes, size_t *out_size) {
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  uint8_t *bytes = NULL;
  uint8_t trailing;
  size_t offset = 0u;
  int read_size;

  if (!path || !out_bytes || !out_size || fs_stat(path, &stat) != 0 || !stat.is_file ||
      stat.size < CHECKPOINT_STORE_MIN_FILE_SIZE || stat.size > max_size || stat.size > SIZE_MAX) {
    return MESH_CONTROL_CHECKPOINT_STORE_CORRUPT;
  }
  bytes = (uint8_t *)malloc((size_t)stat.size);
  if (!bytes)
    return MESH_CONTROL_CHECKPOINT_STORE_RESOURCE_EXHAUSTED;
  file = fs_open(path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE)
    goto io_failed;
  while (offset < (size_t)stat.size) {
    read_size = fs_read(file, (char *)bytes + offset, (size_t)stat.size - offset);
    if (read_size <= 0)
      goto io_failed;
    offset += (size_t)read_size;
  }
  read_size = fs_read(file, (char *)&trailing, 1u);
  if (read_size != 0 || fs_close(file) != 0)
    goto io_failed_closed;
  *out_bytes = bytes;
  *out_size = offset;
  return MESH_CONTROL_CHECKPOINT_STORE_OK;

io_failed:
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
io_failed_closed:
  free(bytes);
  return MESH_CONTROL_CHECKPOINT_STORE_IO;
}

static mesh_control_checkpoint_store_result_t checkpoint_store_open(
    mesh_control_checkpoint_store_v1_t *store, const char *path,
    const uint8_t authentication_key[MESH_CONTROL_CHECKPOINT_STORE_AUTH_KEY_SIZE_V1]) {
  int length;
  mesh_control_checkpoint_store_result_t result = MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;

  if (!store || !path || !path_is_absolute(path) || strlen(path) >= SALTS_FS_MAX_PATH)
    return result;
  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
  memcpy(store->path, path, strlen(path) + 1u);
  length = snprintf(store->temp_path, sizeof(store->temp_path), "%s.tmp", path);
  if (length < 0 || (size_t)length >= sizeof(store->temp_path))
    goto failed;
  length = snprintf(store->lock_path, sizeof(store->lock_path), "%s.lock", path);
  if (length < 0 || (size_t)length >= sizeof(store->lock_path))
    goto failed;
  store->lock_file =
      fs_open(store->lock_path, SALTS_FS_O_RDWR | SALTS_FS_O_CREAT, CHECKPOINT_STORE_MODE);
  if (store->lock_file == SALTS_INVALID_FILE) {
    result = MESH_CONTROL_CHECKPOINT_STORE_IO;
    goto failed;
  }
  if (try_lock_exclusive_file(store->lock_file) != 0) {
    result = MESH_CONTROL_CHECKPOINT_STORE_LOCKED;
    goto failed;
  }
  store->open = 1u;
  if (authentication_key) {
    memcpy(store->authentication_key, authentication_key, sizeof(store->authentication_key));
    store->authenticated = 1u;
  }
  return MESH_CONTROL_CHECKPOINT_STORE_OK;

failed:
  mesh_control_checkpoint_store_close_v1(store);
  return result;
}

mesh_control_checkpoint_store_result_t
mesh_control_checkpoint_store_open_v1(mesh_control_checkpoint_store_v1_t *store, const char *path) {
  return checkpoint_store_open(store, path, NULL);
}

mesh_control_checkpoint_store_result_t mesh_control_checkpoint_store_open_authenticated_v1(
    mesh_control_checkpoint_store_v1_t *store, const char *path,
    const uint8_t authentication_key[MESH_CONTROL_CHECKPOINT_STORE_AUTH_KEY_SIZE_V1]) {
  if (bytes_zero(authentication_key, MESH_CONTROL_CHECKPOINT_STORE_AUTH_KEY_SIZE_V1))
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;
  return checkpoint_store_open(store, path, authentication_key);
}

mesh_control_checkpoint_store_result_t
mesh_control_checkpoint_store_load_v1(const mesh_control_checkpoint_store_v1_t *store,
                                      mesh_control_owner_v1_t *owner, uint64_t now_ms,
                                      uint8_t *out_found) {
  uint8_t *bytes = NULL;
  size_t payload_size;
  size_t size = 0u;
  mesh_control_checkpoint_store_result_t result;

  if (!store || store->open == 0u || !owner || !out_found)
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;
  *out_found = 0u;
  if (fs_access(store->path, SALTS_FS_ACCESS_EXISTS) != 0)
    return MESH_CONTROL_CHECKPOINT_STORE_OK;
  result = read_exact_file(
      store->path,
      MESH_CONTROL_CHECKPOINT_MAX_SIZE_V1 +
          (store->authenticated ? MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1 : 0u),
      &bytes, &size);
  if (result != MESH_CONTROL_CHECKPOINT_STORE_OK)
    return result;
  payload_size = size;
  if (store->authenticated) {
    uint8_t expected[MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1];
    if (size < CHECKPOINT_STORE_MIN_FILE_SIZE + MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1) {
      result = MESH_CONTROL_CHECKPOINT_STORE_CORRUPT;
      goto cleanup;
    }
    payload_size = size - MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1;
    if (!checkpoint_authenticate(store->authentication_key, bytes, payload_size, expected) ||
        !mesh_mgmt_crypto_equal_32(expected, bytes + payload_size)) {
      mesh_mgmt_crypto_wipe(expected, sizeof(expected));
      result = MESH_CONTROL_CHECKPOINT_STORE_AUTH_FAILED;
      goto cleanup;
    }
    mesh_mgmt_crypto_wipe(expected, sizeof(expected));
  }
  result =
      map_checkpoint_result(mesh_control_checkpoint_restore_v1(owner, bytes, payload_size, now_ms));
cleanup:
  mesh_mgmt_crypto_wipe(bytes, size);
  free(bytes);
  if (result == MESH_CONTROL_CHECKPOINT_STORE_OK)
    *out_found = 1u;
  return result;
}

mesh_control_checkpoint_store_result_t
mesh_control_checkpoint_store_save_bytes_v1(const mesh_control_checkpoint_store_v1_t *store,
                                            const uint8_t *bytes, size_t size) {
  file_t file = SALTS_INVALID_FILE;
  uint8_t authenticator[MESH_CONTROL_CHECKPOINT_STORE_AUTH_TAG_SIZE_V1] = {0};
  mesh_control_checkpoint_store_result_t result = MESH_CONTROL_CHECKPOINT_STORE_IO;
  int close_result;
  int fsync_result;

  if (!store || store->open == 0u || !bytes || size == 0u ||
      size > MESH_CONTROL_CHECKPOINT_MAX_SIZE_V1)
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;
  file = fs_open(store->temp_path, SALTS_FS_O_WRONLY | SALTS_FS_O_CREAT | SALTS_FS_O_TRUNC,
                 CHECKPOINT_STORE_MODE);
  if (file == SALTS_INVALID_FILE) {
    result = MESH_CONTROL_CHECKPOINT_STORE_IO;
    goto cleanup;
  }
  result = write_all(file, bytes, size);
  if (result != MESH_CONTROL_CHECKPOINT_STORE_OK)
    goto cleanup;
  if (store->authenticated) {
    if (!checkpoint_authenticate(store->authentication_key, bytes, size, authenticator)) {
      result = MESH_CONTROL_CHECKPOINT_STORE_AUTH_FAILED;
      goto cleanup;
    }
    result = write_all(file, authenticator, sizeof(authenticator));
    if (result != MESH_CONTROL_CHECKPOINT_STORE_OK)
      goto cleanup;
  }
  fsync_result = fs_fsync(file);
  close_result = fs_close(file);
  file = SALTS_INVALID_FILE;
  if (fsync_result != 0 || close_result != 0) {
    result = MESH_CONTROL_CHECKPOINT_STORE_IO;
    goto cleanup;
  }
  if (fs_rename(store->temp_path, store->path) != 0) {
    result = MESH_CONTROL_CHECKPOINT_STORE_IO;
    goto cleanup;
  }
  result = MESH_CONTROL_CHECKPOINT_STORE_OK;

cleanup:
  mesh_mgmt_crypto_wipe(authenticator, sizeof(authenticator));
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
  if (result != MESH_CONTROL_CHECKPOINT_STORE_OK &&
      fs_access(store->temp_path, SALTS_FS_ACCESS_EXISTS) == 0) {
    (void)fs_unlink(store->temp_path);
  }
  return result;
}

mesh_control_checkpoint_store_result_t
mesh_control_checkpoint_store_save_v1(const mesh_control_checkpoint_store_v1_t *store,
                                      const mesh_control_owner_v1_t *owner) {
  uint8_t *bytes = NULL;
  size_t size = 0u;
  mesh_control_checkpoint_store_result_t result;

  if (!store || store->open == 0u || !owner)
    return MESH_CONTROL_CHECKPOINT_STORE_INVALID_ARG;
  result = map_checkpoint_result(mesh_control_checkpoint_encode_v1(owner, &bytes, &size));
  if (result == MESH_CONTROL_CHECKPOINT_STORE_OK)
    result = mesh_control_checkpoint_store_save_bytes_v1(store, bytes, size);
  mesh_control_checkpoint_free_v1(bytes);
  return result;
}

void mesh_control_checkpoint_store_close_v1(mesh_control_checkpoint_store_v1_t *store) {
  if (!store)
    return;
  if (store->lock_file != SALTS_INVALID_FILE) {
    if (store->open != 0u)
      unlock_exclusive_file(store->lock_file);
    (void)fs_close(store->lock_file);
  }
  mesh_mgmt_crypto_wipe(store, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
}
