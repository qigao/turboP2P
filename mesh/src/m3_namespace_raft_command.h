#ifndef M3_NAMESPACE_RAFT_COMMAND_H
#define M3_NAMESPACE_RAFT_COMMAND_H

#include "m3_namespace_local_store.h"

#ifdef __cplusplus
extern "C" {
#endif

#define M3_NAMESPACE_RAFT_COMMAND_VERSION 1u
#define M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES 512u

/* These operation codes are part of the M3NS v1 wire format. */
typedef m3_namespace_change_type_t m3_namespace_raft_command_type_t;
#define M3_NAMESPACE_RAFT_COMMAND_PUT M3_NAMESPACE_CHANGE_PUT
#define M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE M3_NAMESPACE_CHANGE_TOMBSTONE
#define M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT M3_NAMESPACE_CHANGE_UPDATE_PLACEMENT

/** Borrowed command view. The canonical encoder copies all bytes. */
typedef m3_namespace_change_v1_t m3_namespace_raft_command_v1_t;

typedef struct {
  uint64_t index;
  const uint8_t *bytes;
  size_t size;
} m3_namespace_raft_entry_v1_t;

/** Check name and manifest lengths against the v1 entry bound before staging
 * payload bytes. Returns SALTS_OK with the frame size or SALTS_EINVAL. */
int m3_namespace_raft_frame_size_v1(size_t bucket_size,size_t object_key_size,
    size_t manifest_size,size_t *out_size);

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

/**
 * Decode a nonempty batch of committed frames and apply it as one namespace
 * update on the exclusive owner. Frames are borrowed until return.
 * Malformed frames return CORRUPT. Store errors propagate after rollback.
 */
m3_namespace_local_result_t m3_namespace_raft_command_apply_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_raft_entry_v1_t *entries,
    size_t entry_count);

#ifdef __cplusplus
}
#endif

#endif
