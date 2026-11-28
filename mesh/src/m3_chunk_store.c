#include "m3_chunk_store.h"

#include <openssl/evp.h>
#include <core/platform.h>
#include <errno.h>
#include <limits.h>
#ifndef _WIN32
#include <sys/file.h>
#endif

#include <stdio.h>
#include <string.h>

enum {
  M3_CHUNK_STORE_IO_BLOCK = 32 * 1024,
  M3_CHUNK_STORE_DIRECTORY_MODE = 0700,
  M3_CHUNK_STORE_FILE_MODE = 0600,
  M3_CHUNK_STORE_TEMP_RANDOM_SIZE = 16,
};

static const char M3_CHUNK_STORE_LAYOUT[] = "v1";
static const char M3_CHUNK_STORE_CHUNKS[] = "chunks";
static const char M3_CHUNK_STORE_TEMP[] = "tmp";
static const char M3_CHUNK_STORE_LOCK[] = ".store.lock";

static int cid_is_valid(const m3_chunk_cid_v1_t *cid) {
  return cid &&
         cid->hash_algorithm == M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
}

static int cid_equal(const m3_chunk_cid_v1_t *left,
                     const m3_chunk_cid_v1_t *right) {
  return cid_is_valid(left) && cid_is_valid(right) &&
         left->hash_algorithm == right->hash_algorithm &&
         left->size == right->size &&
         memcmp(left->digest, right->digest, sizeof(left->digest)) == 0;
}

static void bytes_to_hex(const uint8_t *bytes, size_t size, char *output) {
  static const char digits[] = "0123456789abcdef";

  for (size_t i = 0; i < size; i++) {
    output[i * 2u] = digits[bytes[i] >> 4u];
    output[i * 2u + 1u] = digits[bytes[i] & 0x0fu];
  }
  output[size * 2u] = '\0';
}

static m3_chunk_store_result_t ensure_directory(const char *path) {
  fs_stat_t stat;

  if (!path)
    return M3_CHUNK_STORE_INVALID_ARG;
  int stat_rc=fs_lstat(path,&stat);
  if (stat_rc==0) {
    return stat.is_directory && !stat.is_symlink ? M3_CHUNK_STORE_OK
                                                  : M3_CHUNK_STORE_CORRUPT;
  }
  if (stat_rc!=-ENOENT) return M3_CHUNK_STORE_IO;
  if (fs_mkdir(path,M3_CHUNK_STORE_DIRECTORY_MODE)!=0) return M3_CHUNK_STORE_IO;
  return M3_CHUNK_STORE_OK;
}

static m3_chunk_store_result_t join_path(char output[M3_CHUNK_STORE_PATH_MAX],
                                         const char *base,
                                         const char *component) {
  if (!output || !base || !component ||
      fs_path_join(output, M3_CHUNK_STORE_PATH_MAX, base, component) != 0)
    return M3_CHUNK_STORE_INVALID_ARG;
  return M3_CHUNK_STORE_OK;
}

static m3_chunk_store_result_t build_chunk_path(
    const m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid,
    char shard_path[M3_CHUNK_STORE_PATH_MAX],
    char chunk_path[M3_CHUNK_STORE_PATH_MAX]) {
  char digest_hex[M3_CHUNK_CID_DIGEST_SIZE * 2u + 1u];
  char shard[3];
  char filename[M3_CHUNK_CID_DIGEST_SIZE * 2u + 7u];

  if (!store || !store->open || !cid_is_valid(cid) || !shard_path ||
      !chunk_path)
    return M3_CHUNK_STORE_INVALID_ARG;

  bytes_to_hex(cid->digest, sizeof(cid->digest), digest_hex);
  shard[0] = digest_hex[0];
  shard[1] = digest_hex[1];
  shard[2] = '\0';
  if (snprintf(filename, sizeof(filename), "%s.chunk", digest_hex + 2) < 0)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (join_path(shard_path, store->chunks_path, shard) !=
          M3_CHUNK_STORE_OK ||
      join_path(chunk_path, shard_path, filename) != M3_CHUNK_STORE_OK)
    return M3_CHUNK_STORE_INVALID_ARG;
  return M3_CHUNK_STORE_OK;
}

/* Paths below the retained root are derived exclusively from CID hex. */
static void chunk_relative(const m3_chunk_cid_v1_t *cid,char path[72]) {
  char hex[65];
  bytes_to_hex(cid->digest,32u,hex);
  (void)snprintf(path,72u,"%.2s/%s.chunk",hex,hex+2u);
}

static m3_chunk_store_result_t write_all(fs_root_file_t *file,
                                          const uint8_t *bytes, size_t size) {
  size_t written = 0u;

  while (written < size) {
    const size_t remain=size-written;
    const size_t batch=remain>M3_CHUNK_STORE_IO_BLOCK?M3_CHUNK_STORE_IO_BLOCK:remain;
    int result=fs_root_file_write(file,(const char *)bytes+written,batch);
    if (result <= 0)
      return M3_CHUNK_STORE_IO;
    written += (size_t)result;
  }
  return M3_CHUNK_STORE_OK;
}

static m3_chunk_store_result_t hash_bytes(
    const uint8_t *bytes, size_t size,
    uint8_t digest[M3_CHUNK_CID_DIGEST_SIZE]) {
  static const uint8_t empty = 0u;
  unsigned int digest_size = 0u;

  if ((!bytes && size > 0u) || !digest)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (EVP_Digest(size > 0u ? bytes : &empty, size, digest, &digest_size,
                 EVP_sha256(), NULL) != 1 ||
      digest_size != M3_CHUNK_CID_DIGEST_SIZE)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  return M3_CHUNK_STORE_OK;
}

static m3_chunk_store_result_t read_verify_range(
    const fs_root_t *root,const char *path, const m3_chunk_cid_v1_t *cid, uint64_t offset,
    size_t length, uint8_t *buffer, size_t *out_read) {
  fs_stat_t stat;
  fs_root_file_t *file=NULL;
  EVP_MD_CTX *hash = NULL;
  uint8_t block[M3_CHUNK_STORE_IO_BLOCK];
  uint8_t digest[M3_CHUNK_CID_DIGEST_SIZE];
  uint64_t position = 0u;
  size_t copied = 0u;
  unsigned int digest_size = 0u;
  int read_size = 0;
  m3_chunk_store_result_t result = M3_CHUNK_STORE_IO;

  if (!path || !cid_is_valid(cid) || (!buffer && length > 0u) || !out_read)
    return M3_CHUNK_STORE_INVALID_ARG;
  *out_read = 0u;

  int rc=fs_root_lstat(root,path,&stat);
  if (rc!=0) return rc==-ENOENT?M3_CHUNK_STORE_NOT_FOUND:
                         rc==-ELOOP?M3_CHUNK_STORE_CORRUPT:M3_CHUNK_STORE_IO;
  if (!stat.is_file || stat.is_symlink || stat.size!=cid->size)
    return M3_CHUNK_STORE_CORRUPT;
  rc=fs_root_file_open(root,path,SALTS_FS_O_RDONLY,0,&file);
  if (rc!=0) return rc==-ELOOP?M3_CHUNK_STORE_CORRUPT:M3_CHUNK_STORE_IO;
  if (fs_root_file_stat(file,&stat)!=0 || stat.size!=cid->size) {
    result=M3_CHUNK_STORE_CORRUPT;
    goto cleanup;
  }
  hash = EVP_MD_CTX_new();
  if (!hash) {
    result = M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  if (EVP_DigestInit_ex(hash, EVP_sha256(), NULL) != 1) {
    result = M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }

  while ((read_size = fs_root_file_read(file, (char *)block, sizeof(block))) > 0) {
    uint64_t block_end = position + (uint64_t)read_size;
    uint64_t range_end = offset + (uint64_t)length;

    if (block_end < position || block_end>cid->size ||
        EVP_DigestUpdate(hash, block, (size_t)read_size) != 1) {
      result = M3_CHUNK_STORE_CORRUPT;
      goto cleanup;
    }
    if (length > 0u && block_end > offset && position < range_end) {
      uint64_t copy_start = position > offset ? position : offset;
      uint64_t copy_end = block_end < range_end ? block_end : range_end;
      size_t copy_size = (size_t)(copy_end - copy_start);
      size_t block_offset = (size_t)(copy_start - position);
      memcpy(buffer + copied, block + block_offset, copy_size);
      copied += copy_size;
    }
    position = block_end;
  }
  if (read_size < 0 || position != cid->size || copied != length) {
    result = M3_CHUNK_STORE_CORRUPT;
    goto cleanup;
  }
  if (EVP_DigestFinal_ex(hash, digest, &digest_size) != 1 ||
      digest_size != sizeof(digest)) {
    result = M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  if (memcmp(digest, cid->digest, sizeof(digest)) != 0) {
    result = M3_CHUNK_STORE_CORRUPT;
    goto cleanup;
  }
  result = M3_CHUNK_STORE_OK;
  *out_read = copied;

cleanup:
  EVP_MD_CTX_free(hash);
  if (file && fs_root_file_close(file) != 0 &&
      result == M3_CHUNK_STORE_OK) {
    *out_read = 0u;
    result = M3_CHUNK_STORE_IO;
  }
  return result;
}

m3_chunk_store_result_t m3_chunk_cid_calculate_v1(
    const uint8_t *bytes, size_t size, m3_chunk_cid_v1_t *out_cid) {
  m3_chunk_store_result_t result;

  if ((!bytes && size > 0u) || !out_cid)
    return M3_CHUNK_STORE_INVALID_ARG;
  memset(out_cid, 0, sizeof(*out_cid));
  result = hash_bytes(bytes, size, out_cid->digest);
  if (result != M3_CHUNK_STORE_OK) {
    memset(out_cid, 0, sizeof(*out_cid));
    return result;
  }
  out_cid->hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
  out_cid->size = (uint64_t)size;
  return M3_CHUNK_STORE_OK;
}

m3_chunk_store_result_t m3_chunk_store_open_v1(
    m3_chunk_store_v1_t *store, const char *root, uint64_t max_chunk_bytes) {
  char layout_path[M3_CHUNK_STORE_PATH_MAX];
  m3_chunk_store_result_t result;

  if (!store || store->open || !root || root[0] == '\0' || max_chunk_bytes == 0u ||
      !fs_path_is_absolute(root) || strlen(root) >= sizeof(store->root))
    return M3_CHUNK_STORE_INVALID_ARG;

  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
  memcpy(store->root, root, strlen(root) + 1u);
  store->max_chunk_bytes = max_chunk_bytes;

  result = ensure_directory(store->root);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = join_path(layout_path, store->root, M3_CHUNK_STORE_LAYOUT);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = ensure_directory(layout_path);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = join_path(store->chunks_path, layout_path, M3_CHUNK_STORE_CHUNKS);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = ensure_directory(store->chunks_path);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = join_path(store->temp_path, layout_path, M3_CHUNK_STORE_TEMP);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = ensure_directory(store->temp_path);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;
  result = join_path(store->lock_path, layout_path, M3_CHUNK_STORE_LOCK);
  if (result != M3_CHUNK_STORE_OK)
    goto failed;

  fs_stat_t lock_stat;
  int lock_rc=fs_lstat(store->lock_path,&lock_stat);
  if ((lock_rc==0 && (!lock_stat.is_file || lock_stat.is_symlink)) ||
      (lock_rc!=0 && lock_rc!=-ENOENT)) {
    result=lock_rc==0?M3_CHUNK_STORE_CORRUPT:M3_CHUNK_STORE_IO;
    goto failed;
  }
  store->lock_file =
      fs_open(store->lock_path, SALTS_FS_O_RDWR | SALTS_FS_O_CREAT,
                    M3_CHUNK_STORE_FILE_MODE);
  if (store->lock_file == SALTS_INVALID_FILE) {
    result = M3_CHUNK_STORE_IO;
    goto failed;
  }
#ifdef _WIN32
  if (fs_lock(store->lock_file,
                    SALTS_FS_LOCK_EXCLUSIVE | SALTS_FS_LOCK_NONBLOCK, 0, 1u) != 0) {
#else
  if (flock(store->lock_file,LOCK_EX|LOCK_NB)!=0) {
#endif
    result = M3_CHUNK_STORE_LOCKED;
    goto failed;
  }

  if (fs_root_open(store->chunks_path,&store->chunks_root)!=0 ||
      fs_root_open(store->temp_path,&store->temp_root)!=0) {
    result=M3_CHUNK_STORE_IO;
    goto failed;
  }
  store->open = 1u;
  return M3_CHUNK_STORE_OK;

failed:
  if (store->chunks_root) (void)fs_root_close(store->chunks_root);
  if (store->temp_root) (void)fs_root_close(store->temp_root);
  if (store->lock_file != SALTS_INVALID_FILE)
    (void)fs_close(store->lock_file);
  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
  return result;
}

void m3_chunk_store_close_v1(m3_chunk_store_v1_t *store) {
  if (!store)
    return;
  if (store->chunks_root) (void)fs_root_close(store->chunks_root);
  if (store->temp_root) (void)fs_root_close(store->temp_root);
  if (store->open && store->lock_file != SALTS_INVALID_FILE)
    (void)fs_close(store->lock_file);
  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
}

m3_chunk_store_result_t m3_chunk_store_put_bytes_v1(
    m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *expected_cid,
    const uint8_t *bytes, size_t size, uint8_t *out_created) {
  m3_chunk_cid_v1_t actual_cid;
  fs_stat_t stat;
  fs_root_file_t *file=NULL;
  char relative[72];
  uint8_t random_bytes[M3_CHUNK_STORE_TEMP_RANDOM_SIZE];
  char random_hex[M3_CHUNK_STORE_TEMP_RANDOM_SIZE * 2u + 1u];
  char digest_hex[M3_CHUNK_CID_DIGEST_SIZE * 2u + 1u];
  char shard_path[M3_CHUNK_STORE_PATH_MAX];
  char chunk_path[M3_CHUNK_STORE_PATH_MAX];
  char temp_name[M3_CHUNK_CID_DIGEST_SIZE * 2u +
                 M3_CHUNK_STORE_TEMP_RANDOM_SIZE * 2u + 7u];
  char temp_path[M3_CHUNK_STORE_PATH_MAX];
  size_t verified = 0u;
  m3_chunk_store_result_t result;

  if (out_created)
    *out_created = 0u;
  if (!store || !store->open || !cid_is_valid(expected_cid) ||
      (!bytes && size > 0u) || expected_cid->size != (uint64_t)size)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  if ((uint64_t)size > store->max_chunk_bytes)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;

  result = m3_chunk_cid_calculate_v1(bytes, size, &actual_cid);
  if (result != M3_CHUNK_STORE_OK)
    return result;
  if (!cid_equal(&actual_cid, expected_cid))
    return M3_CHUNK_STORE_DIGEST_MISMATCH;

  result = build_chunk_path(store, expected_cid, shard_path, chunk_path);
  if (result != M3_CHUNK_STORE_OK)
    return result;
  chunk_relative(expected_cid,relative);
  int rc=fs_root_lstat(store->chunks_root,relative,&stat);
  if (rc==0) return read_verify_range(store->chunks_root,relative,
      expected_cid,0u,0u,NULL,&verified);
  if (rc!=-ENOENT) return rc==-ELOOP?M3_CHUNK_STORE_CORRUPT:M3_CHUNK_STORE_IO;
  char shard[3]={relative[0],relative[1],0};
  rc=fs_root_lstat(store->chunks_root,shard,&stat);
  if (rc==0) {
    if (!stat.is_directory || stat.is_symlink) return M3_CHUNK_STORE_CORRUPT;
  } else if (rc!=-ENOENT ||
             fs_root_mkdir(store->chunks_root,shard,M3_CHUNK_STORE_DIRECTORY_MODE)!=0)
    return M3_CHUNK_STORE_IO;
  if (secure_random(random_bytes, sizeof(random_bytes)) != 0)
    return M3_CHUNK_STORE_CSPRNG_FAILED;

  bytes_to_hex(random_bytes, sizeof(random_bytes), random_hex);
  bytes_to_hex(expected_cid->digest, sizeof(expected_cid->digest), digest_hex);
  if (snprintf(temp_name, sizeof(temp_name), "%s-%s.tmp", digest_hex,
               random_hex) < 0 ||
      join_path(temp_path, store->temp_path, temp_name) != M3_CHUNK_STORE_OK)
    return M3_CHUNK_STORE_INVALID_ARG;

  if (fs_root_file_open(store->temp_root,temp_name,
      SALTS_FS_O_WRONLY|SALTS_FS_O_CREAT|SALTS_FS_ROOT_O_EXCL,
      M3_CHUNK_STORE_FILE_MODE,&file)!=0)
    return M3_CHUNK_STORE_IO;
  result=write_all(file,bytes,size);
  int close_rc=fs_root_file_close(file);
  file=NULL;
  if (result!=M3_CHUNK_STORE_OK || close_rc!=0) {
    result=M3_CHUNK_STORE_IO;
    goto cleanup;
  }
  /* Exclusive cooperative owner and trusted directory ancestors. The
   * path-based durable primitive is not a hostile-local-writer boundary. */
  fs_replace_state_t publication;
  if (fs_replace_durable(temp_path,chunk_path,&publication)!=0 ||
      publication!=SALTS_FS_REPLACE_PUBLISHED_DURABLE) {
    if (publication==SALTS_FS_REPLACE_DURABILITY_UNKNOWN) {
      store->faulted=1u;
      result=M3_CHUNK_STORE_COMMIT_UNKNOWN;
    } else result=M3_CHUNK_STORE_IO;
    goto cleanup;
  }
  result=read_verify_range(store->chunks_root,relative,expected_cid,0u,0u,NULL,&verified);
  if (result!=M3_CHUNK_STORE_OK) goto cleanup;
  if (out_created) *out_created=1u;
  return M3_CHUNK_STORE_OK;

cleanup:
  (void)fs_root_unlink(store->temp_root,temp_name);
  return result;
}

m3_chunk_store_result_t m3_chunk_store_read_range_v1(
    const m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid,
    uint64_t offset, size_t length, uint8_t *buffer, size_t *out_read) {
  if (out_read)
    *out_read = 0u;
  if (!store || !store->open || !cid_is_valid(cid) || !out_read ||
      (!buffer && length > 0u) || cid->size > store->max_chunk_bytes ||
      offset > cid->size || (uint64_t)length > cid->size - offset)
    return M3_CHUNK_STORE_INVALID_ARG;

  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  char relative[72];
  chunk_relative(cid,relative);
  return read_verify_range(store->chunks_root,relative,cid,offset,length,buffer,out_read);
}

static int hex_value(char ch) {
  if (ch >= '0' && ch <= '9')
    return ch - '0';
  if (ch >= 'a' && ch <= 'f')
    return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F')
    return ch - 'A' + 10;
  return -1;
}

static m3_chunk_store_result_t parse_chunk_name(
    const char *shard, const char *name, fs_stat_t *stat,
    m3_chunk_cid_v1_t *out_cid) {
  char digest_hex[M3_CHUNK_CID_DIGEST_SIZE * 2u + 1u];
  size_t name_len;

  if (!shard || !name || !out_cid || strlen(shard) != 2u)
    return M3_CHUNK_STORE_CORRUPT;
  name_len = strlen(name);
  if (name_len != M3_CHUNK_CID_DIGEST_SIZE * 2u - 2u + 6u ||
      strcmp(name + name_len - 6u, ".chunk") != 0)
    return M3_CHUNK_STORE_CORRUPT;
  memcpy(digest_hex, shard, 2u);
  memcpy(digest_hex + 2u, name, name_len - 6u);
  digest_hex[M3_CHUNK_CID_DIGEST_SIZE * 2u] = '\0';
  memset(out_cid, 0, sizeof(*out_cid));
  out_cid->hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
  out_cid->size = (uint64_t)stat->size;
  for (size_t i = 0u; i < M3_CHUNK_CID_DIGEST_SIZE; i++) {
    int hi = hex_value(digest_hex[i * 2u]);
    int lo = hex_value(digest_hex[i * 2u + 1u]);

    if (hi < 0 || lo < 0)
      return M3_CHUNK_STORE_CORRUPT;
    out_cid->digest[i] = (uint8_t)((hi << 4) | lo);
  }
  return M3_CHUNK_STORE_OK;
}

static m3_chunk_store_result_t entry_is_directory(
    const char *path, fs_dirent_type_t type, int *out_is_dir) {
  fs_stat_t stat;

  if (type == SALTS_FS_DIRENT_DIRECTORY) {
    *out_is_dir = 1;
    return M3_CHUNK_STORE_OK;
  }
  if (type == SALTS_FS_DIRENT_FILE) {
    *out_is_dir = 0;
    return M3_CHUNK_STORE_OK;
  }
  if (fs_lstat(path, &stat) != 0)
    return M3_CHUNK_STORE_IO;
  *out_is_dir = stat.is_directory && !stat.is_symlink;
  return M3_CHUNK_STORE_OK;
}

m3_chunk_store_result_t m3_chunk_store_enumerate_v1(
    const m3_chunk_store_v1_t *store, m3_chunk_store_enumerate_cb callback,
    void *user_data) {
  fs_dir_t *root = NULL;
  fs_dirent_t root_entry;
  m3_chunk_store_result_t result = M3_CHUNK_STORE_OK;

  if (!store || !store->open || !callback)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  if (fs_opendir(store->chunks_path, &root) != 0)
    return M3_CHUNK_STORE_IO;
  while (fs_readdir(root, &root_entry) > 0) {
    char shard_path[M3_CHUNK_STORE_PATH_MAX];
    fs_dir_t *shard = NULL;
    fs_dirent_t entry;
    int is_dir = 0;

    if (strlen(root_entry.name) != 2u)
      continue;
    if (join_path(shard_path, store->chunks_path, root_entry.name) !=
            M3_CHUNK_STORE_OK ||
        entry_is_directory(shard_path, root_entry.type, &is_dir) !=
            M3_CHUNK_STORE_OK ||
        !is_dir) {
      continue;
    }
    if (fs_opendir(shard_path, &shard) != 0) {
      result = M3_CHUNK_STORE_IO;
      break;
    }
    while (fs_readdir(shard, &entry) > 0) {
      char chunk_path[M3_CHUNK_STORE_PATH_MAX];
      fs_stat_t stat;
      m3_chunk_cid_v1_t cid;
      int is_file = 0;

      if (join_path(chunk_path, shard_path, entry.name) != M3_CHUNK_STORE_OK) {
        result = M3_CHUNK_STORE_IO;
        break;
      }
      if (entry_is_directory(chunk_path, entry.type, &is_file) !=
              M3_CHUNK_STORE_OK ||
          is_file)
        continue;
      if (fs_lstat(chunk_path, &stat) != 0 || !stat.is_file ||
          stat.is_symlink) {
        result = M3_CHUNK_STORE_CORRUPT;
        break;
      }
      if (parse_chunk_name(root_entry.name, entry.name, &stat, &cid) !=
          M3_CHUNK_STORE_OK) {
        result = M3_CHUNK_STORE_CORRUPT;
        break;
      }
      if (callback(&cid, stat.mtime, user_data) != 0) {
        result = M3_CHUNK_STORE_ABORTED;
        break;
      }
    }
    fs_closedir(shard);
    if (result != M3_CHUNK_STORE_OK)
      break;
  }
  fs_closedir(root);
  return result;
}

m3_chunk_store_result_t m3_chunk_store_delete_v1(
    m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid) {
  char shard_path[M3_CHUNK_STORE_PATH_MAX];
  char chunk_path[M3_CHUNK_STORE_PATH_MAX];
  fs_stat_t stat;
  m3_chunk_store_result_t result;

  if (!store || !store->open || !cid_is_valid(cid))
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  result = build_chunk_path(store, cid, shard_path, chunk_path);
  if (result != M3_CHUNK_STORE_OK)
    return result;
  char relative[72];
  chunk_relative(cid,relative);
  int rc=fs_root_lstat(store->chunks_root,relative,&stat);
  if (rc!=0) return rc==-ENOENT?M3_CHUNK_STORE_NOT_FOUND:M3_CHUNK_STORE_IO;
  if (!stat.is_file || stat.is_symlink || stat.size!=cid->size)
    return M3_CHUNK_STORE_CORRUPT;
  if (fs_root_unlink(store->chunks_root,relative)!=0) return M3_CHUNK_STORE_IO;
  /* Keep shard directories; avoiding deletion races also simplifies reopen. */
  return M3_CHUNK_STORE_OK;
}
