#ifndef M3_OBJECT_SNAPSHOT_H
#define M3_OBJECT_SNAPSHOT_H
#include "m3_chunk_store.h"
#include "m3_object_manifest.h"
#ifdef __cplusplus
extern "C" {
#endif

/* First broker slice: one bounded immutable local snapshot, not a streaming
 * download or namespace authorization. A trusted owner supplies the exact
 * already authorized CID and manifest. No guest-controlled paths or callbacks. */
#define M3_OBJECT_SNAPSHOT_MAX_BYTES (16u * 1024u * 1024u)
#define M3_OBJECT_SNAPSHOT_MAX_CHUNKS 1024u
#define M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS 1024u

typedef enum {
  M3_OBJECT_SNAPSHOT_OK=0,
  M3_OBJECT_SNAPSHOT_INVALID_ARG=-1,
  M3_OBJECT_SNAPSHOT_DENIED=-2,
  M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED=-3,
  M3_OBJECT_SNAPSHOT_INTEGRITY=-4,
  M3_OBJECT_SNAPSHOT_NOT_FOUND=-5,
  M3_OBJECT_SNAPSHOT_IO=-6,
  M3_OBJECT_SNAPSHOT_RANGE=-7
} m3_object_snapshot_result_t;

typedef struct {
  m3_chunk_cid_v1_t cid;
  const uint8_t *bytes; /* owned, read-only; never expose this pointer to a guest */
  size_t size;
  uint8_t initialized;
} m3_object_snapshot_v1_t;

/* Run only on the disk/management owner, with serialized CAS access.
 * Reconstruct in manifest order; verify every complete chunk and the final
 * whole-object SHA-256 before making bytes visible. No partial publication.
 * out must be zero-initialized, and is unchanged on failure. max_bytes is
 * the already authorized input budget; the independent hard caps also apply. */
m3_object_snapshot_result_t m3_object_snapshot_load_v1(
    const m3_chunk_store_v1_t *store,
    const m3_chunk_cid_v1_t *expected_cid,
    const m3_object_manifest_v2_t *manifest,
    size_t max_bytes,m3_object_snapshot_v1_t *out);

m3_object_snapshot_result_t m3_object_snapshot_read_v1(
    const m3_object_snapshot_v1_t *snapshot,uint64_t offset,
    uint8_t *destination,size_t length);
void m3_object_snapshot_destroy_v1(m3_object_snapshot_v1_t *snapshot);

#ifdef __cplusplus
}
#endif
#endif
