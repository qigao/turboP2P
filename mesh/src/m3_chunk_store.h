#ifndef M3_CHUNK_STORE_H
#define M3_CHUNK_STORE_H

#include "m3_chunk_cid.h"
#include <file/fs.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif


#define M3_CHUNK_STORE_PATH_MAX 4096u

typedef enum {
  M3_CHUNK_STORE_OK = 0,
  M3_CHUNK_STORE_INVALID_ARG = -1,
  M3_CHUNK_STORE_IO = -2,
  M3_CHUNK_STORE_NOT_FOUND = -3,
  M3_CHUNK_STORE_CORRUPT = -4,
  M3_CHUNK_STORE_DIGEST_MISMATCH = -5,
  M3_CHUNK_STORE_RESOURCE_EXHAUSTED = -6,
  M3_CHUNK_STORE_LOCKED = -7,
  M3_CHUNK_STORE_CSPRNG_FAILED = -8,
  M3_CHUNK_STORE_ABORTED = -9,
  M3_CHUNK_STORE_COMMIT_UNKNOWN = -10,
} m3_chunk_store_result_t;


typedef struct {
  char root[M3_CHUNK_STORE_PATH_MAX];
  char chunks_path[M3_CHUNK_STORE_PATH_MAX];
  char temp_path[M3_CHUNK_STORE_PATH_MAX];
  char lock_path[M3_CHUNK_STORE_PATH_MAX];
  file_t lock_file;
  fs_root_t *chunks_root;
  fs_root_t *temp_root;
  uint64_t max_chunk_bytes;
  uint8_t open, faulted;
} m3_chunk_store_v1_t;

/**
 * Calculate a versioned immutable content identity for bounded bytes.
 *
 * The caller retains ownership of bytes. A zero-length chunk may use NULL.
 */
m3_chunk_store_result_t m3_chunk_cid_calculate_v1(
    const uint8_t *bytes, size_t size, m3_chunk_cid_v1_t *out_cid);

/**
 * Open one process-exclusive local CAS rooted at an absolute host path.
 *
 * The caller zero-initializes store before open; the root parent must already
 * exist. The store creates and validates its
 * versioned internal directories without following symbolic links. The CAS
 * directory and its ancestors are trusted local administrative assets;
 * callers serialize all operations with the exclusive store owner.
 */
m3_chunk_store_result_t m3_chunk_store_open_v1(
    m3_chunk_store_v1_t *store, const char *root, uint64_t max_chunk_bytes);

/**
 * Close the store. Callers must externally exclude concurrent operations.
 */
void m3_chunk_store_close_v1(m3_chunk_store_v1_t *store);

/**
 * Publish bytes after verifying the caller-provided CID.
 *
 * Publication uses exclusive CSPRNG-named staging and Salts durable replace
 * (file/destination parent flush). Existing valid CID is idempotent; corrupt
 * bytes are never overwritten by a cooperating owner. Ambiguous publication
 * fences this owner until close/reopen. Directory creation durability is a
 * separate deployment/storage qualification; no M3 replica receipt here.
 * out_created is one only for a newly published, verified chunk.
 */
m3_chunk_store_result_t m3_chunk_store_put_bytes_v1(
    m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *expected_cid,
    const uint8_t *bytes, size_t size, uint8_t *out_created);

/**
 * Read an exact range after validating the complete immutable chunk.
 *
 * offset and length must fit within cid->size. buffer must provide length
 * bytes. On integrity failure, out_read remains zero and buffer is unusable.
 */
m3_chunk_store_result_t m3_chunk_store_read_range_v1(
    const m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid,
    uint64_t offset, size_t length, uint8_t *buffer, size_t *out_read);

/** Enumeration callback; return nonzero to abort. cid carries digest and
 *  size; modified_us is the chunk file mtime in microseconds since epoch. */
typedef int (*m3_chunk_store_enumerate_cb)(const m3_chunk_cid_v1_t *cid,
                                           uint64_t modified_us,
                                           void *user_data);

/**
 * Enumerate every published chunk in the CAS. The callback runs on the
 * caller's thread; do not call other store functions from it. Returns OK when
 * the walk finished, or the callback's nonzero value mapped as
 * M3_CHUNK_STORE_ABORTED.
 */
m3_chunk_store_result_t m3_chunk_store_enumerate_v1(
    const m3_chunk_store_v1_t *store, m3_chunk_store_enumerate_cb callback,
    void *user_data);

/** Delete one published chunk (and its empty shard directory). */
m3_chunk_store_result_t m3_chunk_store_delete_v1(
    m3_chunk_store_v1_t *store, const m3_chunk_cid_v1_t *cid);

#ifdef __cplusplus
}
#endif

#endif
