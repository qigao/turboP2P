#include "m3_object_snapshot.h"
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

static int cid_equal(const m3_chunk_cid_v1_t *a,const m3_chunk_cid_v1_t *b) {
  return a->hash_algorithm==b->hash_algorithm && a->size==b->size &&
      CRYPTO_memcmp(a->digest,b->digest,32u)==0;
}

m3_object_snapshot_result_t m3_object_snapshot_load_v1(
    const m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *expected,
    const m3_object_manifest_v2_t *manifest,size_t max_bytes,
    m3_object_snapshot_v1_t *out) {
  if (!store || !store->open || !expected || !manifest || !out ||
      out->initialized || out->bytes || !max_bytes)
    return M3_OBJECT_SNAPSHOT_INVALID_ARG;
  if (expected->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256 ||
      !cid_equal(expected,&manifest->object_cid))
    return M3_OBJECT_SNAPSHOT_DENIED;
  if (max_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES)
    max_bytes=M3_OBJECT_SNAPSHOT_MAX_BYTES;
  if (expected->size>max_bytes ||
      manifest->chunk_count>M3_OBJECT_SNAPSHOT_MAX_CHUNKS ||
      manifest->placement_count>M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS)
    return M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED;
  if (m3_object_manifest_validate_v2(manifest,max_bytes,
      M3_OBJECT_SNAPSHOT_MAX_CHUNKS,M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS)!=
      M3_OBJECT_MANIFEST_OK)
    return M3_OBJECT_SNAPSHOT_INTEGRITY;
  const size_t size=(size_t)expected->size;
  uint8_t *bytes=malloc(size?size:1u);
  if (!bytes) return M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED;
  size_t offset=0u;
  m3_object_snapshot_result_t result=M3_OBJECT_SNAPSHOT_INTEGRITY;
  for (size_t i=0u;i<manifest->chunk_count;++i) {
    const m3_chunk_cid_v1_t *cid=&manifest->chunks[i];
    if (cid->size>store->max_chunk_bytes) {
      result=M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED;
      goto failed;
    }
    const size_t length=(size_t)cid->size;
    size_t read=0u;
    m3_chunk_store_result_t rc=m3_chunk_store_read_range_v1(
        store,cid,0u,length,bytes+offset,&read);
    if (rc!=M3_CHUNK_STORE_OK) {
      switch (rc) {
        case M3_CHUNK_STORE_NOT_FOUND: result=M3_OBJECT_SNAPSHOT_NOT_FOUND; break;
        case M3_CHUNK_STORE_CORRUPT:
        case M3_CHUNK_STORE_DIGEST_MISMATCH: result=M3_OBJECT_SNAPSHOT_INTEGRITY; break;
        case M3_CHUNK_STORE_RESOURCE_EXHAUSTED: result=M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED; break;
        default: result=M3_OBJECT_SNAPSHOT_IO; break;
      }
      goto failed;
    }
    if (read!=length) goto failed;
    offset+=length;
  }
  m3_chunk_cid_v1_t actual={0};
  if (offset!=size ||
      m3_chunk_cid_calculate_v1(bytes,size,&actual)!=M3_CHUNK_STORE_OK ||
      !cid_equal(&actual,expected))
    goto failed;
  out->cid=*expected;
  out->bytes=bytes;
  out->size=size;
  out->initialized=1u;
  return M3_OBJECT_SNAPSHOT_OK;
failed:
  OPENSSL_cleanse(bytes,size);
  free(bytes);
  return result;
}

m3_object_snapshot_result_t m3_object_snapshot_read_v1(
    const m3_object_snapshot_v1_t *snapshot,uint64_t offset,
    uint8_t *destination,size_t length) {
  if (!snapshot || !snapshot->initialized || (!destination && length))
    return M3_OBJECT_SNAPSHOT_INVALID_ARG;
  if (offset>snapshot->size || length>snapshot->size-offset)
    return M3_OBJECT_SNAPSHOT_RANGE;
  if (length) memcpy(destination,snapshot->bytes+(size_t)offset,length);
  return M3_OBJECT_SNAPSHOT_OK;
}

void m3_object_snapshot_destroy_v1(m3_object_snapshot_v1_t *snapshot) {
  if (!snapshot) return;
  if (snapshot->bytes) {
    OPENSSL_cleanse((void *)snapshot->bytes,snapshot->size);
    free((void *)snapshot->bytes);
  }
  memset(snapshot,0,sizeof(*snapshot));
}
