#ifndef M3_NAMESPACE_RAFT_COMMAND_H
#define M3_NAMESPACE_RAFT_COMMAND_H

#include "m3_namespace_local_store.h"

#ifdef __cplusplus
extern "C" {
#endif

#define M3_NAMESPACE_RAFT_COMMAND_VERSION 1u
#define M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES 512u

typedef enum {
  M3_NAMESPACE_RAFT_COMMAND_PUT = 1,
  M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE = 2,
  M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT = 3,
} m3_namespace_raft_command_type_t;

/** Borrowed command view. The canonical encoder copies all bytes. */
typedef struct {
  m3_namespace_raft_command_type_t type;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  const uint8_t *bucket;
  size_t bucket_size;
  const uint8_t *object_key;
  size_t object_key_size;
  const uint8_t *manifest_bytes;
  size_t manifest_size;
} m3_namespace_raft_command_v1_t;

/** Write the canonical M3NS v1 frame within its 512-byte entry bound.
 * Returns SALTS_OK or SALTS_EINVAL. On error out_size is zero when supplied. */
int m3_namespace_raft_command_encode_v1(
    const m3_namespace_raft_command_v1_t *command, uint8_t *output,
    size_t output_capacity, size_t *out_size);

/** Returns SALTS_OK with views borrowed from the frame, or SALTS_EPROTO
 * with out_command untouched. */
int m3_namespace_raft_command_decode_v1(
    const uint8_t *bytes, size_t size,
    m3_namespace_raft_command_v1_t *out_command);

/** Apply one already-committed frame on the namespace owner. Malformed
 * frames return CORRUPT. Store errors preserve their original result.
 * A failed frame leaves the local applied index and entries intact. */
m3_namespace_local_result_t m3_namespace_raft_command_apply_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t *bytes, size_t size);

#ifdef __cplusplus
}
#endif

#endif
