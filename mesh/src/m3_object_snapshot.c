#include "m3_object_snapshot.h"
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

static int cid_equal(const m3_chunk_cid_v1_t *a,const m3_chunk_cid_v1_t *b) {
  return a->hash_algorithm==b->hash_algorithm && a->size==b->size &&
      CRYPTO_memcmp(a->digest,b->digest,32u)==0;
}

m3_chunk_store_result_t m3_object_manifest_load_cas_v2(
    const m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *expected_manifest,
    const m3_chunk_cid_v1_t *expected_object,size_t max_object_bytes,
    m3_object_manifest_owned_v2_t *out) {
  if (!store || !store->open || !expected_manifest || !expected_object || !out ||
      out->manifest.version || out->owned_chunks || out->owned_placements ||
      !max_object_bytes || expected_manifest->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256 ||
      expected_object->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256 ||
      !expected_manifest->size)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (max_object_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES)
    max_object_bytes=M3_OBJECT_SNAPSHOT_MAX_BYTES;
  const size_t max_manifest=m3_object_manifest_encoded_size_v2(
      M3_OBJECT_SNAPSHOT_MAX_CHUNKS,M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS);
  if (expected_object->size>max_object_bytes || expected_manifest->size>max_manifest ||
      expected_manifest->size>store->max_chunk_bytes)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  const size_t length=(size_t)expected_manifest->size;
  uint8_t *bytes=malloc(length);
  if (!bytes) return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  size_t read=0u;
  m3_chunk_store_result_t rc=m3_chunk_store_read_range_v1(
      store,expected_manifest,0u,length,bytes,&read);
  m3_object_manifest_owned_v2_t decoded={0};
  if (rc==M3_CHUNK_STORE_OK) {
    m3_object_manifest_result_t mr=m3_object_manifest_decode_v2(bytes,read,max_object_bytes,
        M3_OBJECT_SNAPSHOT_MAX_CHUNKS,M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS,&decoded);
    if (mr!=M3_OBJECT_MANIFEST_OK)
      rc=mr==M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED?M3_CHUNK_STORE_RESOURCE_EXHAUSTED:
          mr==M3_OBJECT_MANIFEST_CRYPTO_FAILED?M3_CHUNK_STORE_IO:M3_CHUNK_STORE_CORRUPT;
    else if (!cid_equal(expected_object,&decoded.manifest.object_cid))
      rc=M3_CHUNK_STORE_DIGEST_MISMATCH;
  }
  free(bytes);
  if (rc==M3_CHUNK_STORE_OK) *out=decoded;
  else m3_object_manifest_owned_destroy_v2(&decoded);
  return rc;
}

m3_chunk_store_result_t m3_object_manifest_next_missing_v2(
    const m3_chunk_store_v1_t *store,const m3_object_manifest_v2_t *manifest,size_t *cursor) {
  if (!store || !store->open || !manifest || !cursor || *cursor>manifest->chunk_count ||
      (manifest->chunk_count && !manifest->chunks))
    return M3_CHUNK_STORE_INVALID_ARG;
  while (*cursor<manifest->chunk_count) {
    const m3_chunk_cid_v1_t *cid=&manifest->chunks[*cursor];
    size_t verified=0u;
    m3_chunk_store_result_t rc=m3_chunk_store_read_range_v1(store,cid,0u,0u,NULL,&verified);
    if (rc==M3_CHUNK_STORE_NOT_FOUND) return M3_CHUNK_STORE_OK;
    if (rc!=M3_CHUNK_STORE_OK) return rc;
    ++*cursor;
  }
  return M3_CHUNK_STORE_OK;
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


m3_chunk_store_result_t m3_object_prepare_local_v1(
    m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *expected,
    const uint8_t *bytes,size_t size,size_t max_bytes,size_t chunk_bytes,
    const uint8_t expected_manifest_digest[32],m3_chunk_cid_v1_t *out_manifest) {
  if (!store || !store->open || !store->max_chunk_bytes || !expected ||
      (!bytes && size) || !max_bytes || !out_manifest)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  if (!chunk_bytes || (uint64_t)chunk_bytes>store->max_chunk_bytes)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (max_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES)
    max_bytes=M3_OBJECT_SNAPSHOT_MAX_BYTES;
  if (size>max_bytes) return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  if (expected->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256)
    return M3_CHUNK_STORE_INVALID_ARG;
  m3_chunk_cid_v1_t actual={0};
  m3_chunk_store_result_t rc=m3_chunk_cid_calculate_v1(bytes,size,&actual);
  if (rc!=M3_CHUNK_STORE_OK) return rc;
  if (!cid_equal(&actual,expected)) return M3_CHUNK_STORE_DIGEST_MISMATCH;

  const size_t chunk_size=chunk_bytes;
  const size_t count=size?1u+(size-1u)/chunk_size:0u;
  if (count>M3_OBJECT_SNAPSHOT_MAX_CHUNKS)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  const size_t manifest_size=m3_object_manifest_encoded_size_v2(count,0u);
  if (!manifest_size || manifest_size>store->max_chunk_bytes)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  m3_object_manifest_owned_v2_t prepared={0};
  uint8_t *encoded=NULL;
  size_t encoded_size=0u;
  m3_chunk_cid_v1_t manifest_cid={0};
  if (count) {
    prepared.owned_chunks=calloc(count,sizeof(*prepared.owned_chunks));
    if (!prepared.owned_chunks) return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  }
  prepared.manifest.version=M3_OBJECT_MANIFEST_VERSION_2;
  prepared.manifest.object_cid=actual;
  prepared.manifest.chunks=prepared.owned_chunks;
  prepared.manifest.chunk_count=count;
  size_t offset=0u;
  for (size_t i=0u;i<count;++i) {
    const size_t length=size-offset<chunk_size?size-offset:chunk_size;
    rc=m3_chunk_cid_calculate_v1(bytes+offset,length,&prepared.owned_chunks[i]);
    if (rc!=M3_CHUNK_STORE_OK) goto failed;
    offset+=length;
  }
  m3_object_manifest_result_t mr=m3_object_manifest_encode_v2(&prepared.manifest,
      M3_OBJECT_SNAPSHOT_MAX_BYTES,M3_OBJECT_SNAPSHOT_MAX_CHUNKS,
      M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS,&encoded,&encoded_size);
  if (mr!=M3_OBJECT_MANIFEST_OK) {
    rc=mr==M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED
        ?M3_CHUNK_STORE_RESOURCE_EXHAUSTED:M3_CHUNK_STORE_IO;
    goto failed;
  }
  rc=m3_chunk_cid_calculate_v1(encoded,encoded_size,&manifest_cid);
  if (rc!=M3_CHUNK_STORE_OK) goto failed;
  if (expected_manifest_digest &&
      CRYPTO_memcmp(expected_manifest_digest,manifest_cid.digest,32u)!=0) {
    rc=M3_CHUNK_STORE_DIGEST_MISMATCH;
    goto failed;
  }
  offset=0u;
  for (size_t i=0u;i<count;++i) {
    const m3_chunk_cid_v1_t *cid=&prepared.owned_chunks[i];
    const size_t length=(size_t)cid->size;
    uint8_t created=0u;
    rc=m3_chunk_store_put_bytes_v1(store,cid,bytes+offset,length,&created);
    if (rc!=M3_CHUNK_STORE_OK) goto failed;
    offset+=length;
  }
  uint8_t created=0u;
  rc=m3_chunk_store_put_bytes_v1(store,&manifest_cid,encoded,encoded_size,&created);
  if (rc==M3_CHUNK_STORE_OK) *out_manifest=manifest_cid;
failed:
  m3_object_manifest_bytes_free_v2(encoded);
  m3_object_manifest_owned_destroy_v2(&prepared);
  return rc;
}
