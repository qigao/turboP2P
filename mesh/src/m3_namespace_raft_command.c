#include "m3_namespace_raft_command.h"

#include <core/error_codes.h>
#include <stdlib.h>
#include <string.h>

enum {
  COMMAND_MAGIC_SIZE = 4,
  COMMAND_VERSION_OFFSET = 4,
  COMMAND_TYPE_OFFSET = 5,
  COMMAND_BUCKET_SIZE_OFFSET = 6,
  COMMAND_KEY_SIZE_OFFSET = 8,
  COMMAND_MANIFEST_SIZE_OFFSET = 10,
  COMMAND_TENANT_OFFSET = 12,
  COMMAND_HEADER_SIZE = COMMAND_TENANT_OFFSET +
                        M3_CHUNK_CAPABILITY_TENANT_ID_SIZE,
};

static const uint8_t COMMAND_MAGIC[COMMAND_MAGIC_SIZE] = {'M', '3', 'N', 'S'};

static void write_u16(uint8_t *output, uint16_t value) {
  output[0] = (uint8_t)(value >> 8u);
  output[1] = (uint8_t)value;
}

static uint16_t read_u16(const uint8_t *input) {
  return (uint16_t)(((uint16_t)input[0] << 8u) | input[1]);
}

int m3_namespace_raft_frame_size_v1(size_t bucket_size, size_t object_key_size,
                                   size_t manifest_size, size_t *out_size) {
  size_t size = COMMAND_HEADER_SIZE;

  if (!out_size || bucket_size == 0u || object_key_size == 0u ||
      bucket_size > UINT16_MAX || object_key_size > UINT16_MAX ||
      manifest_size > UINT16_MAX || bucket_size > SIZE_MAX - size) {
    return SALTS_EINVAL;
  }
  size += bucket_size;
  if (object_key_size > SIZE_MAX - size) {
    return SALTS_EINVAL;
  }
  size += object_key_size;
  if (manifest_size > SIZE_MAX - size) {
    return SALTS_EINVAL;
  }
  size += manifest_size;
  if (size > M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES) {
    return SALTS_EINVAL;
  }
  *out_size = size;
  return SALTS_OK;
}

int m3_namespace_raft_command_encode_v1(
    const m3_namespace_raft_command_v1_t *command, uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  size_t size;
  uint8_t *cursor;

  if (!out_size) {
    return SALTS_EINVAL;
  }
  *out_size = 0u;
  if (!command || !output || !command->bucket || !command->object_key ||
      (command->type != M3_NAMESPACE_RAFT_COMMAND_PUT &&
       command->type != M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE &&
       command->type != M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT) ||
      ((command->type == M3_NAMESPACE_RAFT_COMMAND_PUT ||
        command->type == M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT) &&
       (!command->manifest_bytes || command->manifest_size == 0u)) ||
      (command->type == M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE &&
       (command->manifest_bytes || command->manifest_size != 0u))) {
    return SALTS_EINVAL;
  }
  if (m3_namespace_raft_frame_size_v1(command->bucket_size, command->object_key_size,
                         command->manifest_size, &size) != SALTS_OK ||
      output_capacity < size) {
    return SALTS_EINVAL;
  }

  memcpy(output, COMMAND_MAGIC, sizeof(COMMAND_MAGIC));
  output[COMMAND_VERSION_OFFSET] = M3_NAMESPACE_RAFT_COMMAND_VERSION;
  output[COMMAND_TYPE_OFFSET] = (uint8_t)command->type;
  write_u16(output + COMMAND_BUCKET_SIZE_OFFSET,
            (uint16_t)command->bucket_size);
  write_u16(output + COMMAND_KEY_SIZE_OFFSET,
            (uint16_t)command->object_key_size);
  write_u16(output + COMMAND_MANIFEST_SIZE_OFFSET,
            (uint16_t)command->manifest_size);
  memcpy(output + COMMAND_TENANT_OFFSET, command->tenant_id,
         sizeof(command->tenant_id));
  cursor = output + COMMAND_HEADER_SIZE;
  memcpy(cursor, command->bucket, command->bucket_size);
  cursor += command->bucket_size;
  memcpy(cursor, command->object_key, command->object_key_size);
  cursor += command->object_key_size;
  if (command->manifest_size != 0u) {
    memcpy(cursor, command->manifest_bytes, command->manifest_size);
  }
  *out_size = size;
  return SALTS_OK;
}

int m3_namespace_raft_command_decode_v1(
    const uint8_t *bytes, size_t size,
    m3_namespace_raft_command_v1_t *out_command) {
  m3_namespace_raft_command_v1_t decoded;
  size_t expected_size;

  if (!bytes || !out_command || size < COMMAND_HEADER_SIZE ||
      size > M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES ||
      memcmp(bytes, COMMAND_MAGIC, sizeof(COMMAND_MAGIC)) != 0 ||
      bytes[COMMAND_VERSION_OFFSET] != M3_NAMESPACE_RAFT_COMMAND_VERSION) {
    return SALTS_EPROTO;
  }
  memset(&decoded, 0, sizeof(decoded));
  decoded.type = (m3_namespace_raft_command_type_t)bytes[COMMAND_TYPE_OFFSET];
  decoded.bucket_size = read_u16(bytes + COMMAND_BUCKET_SIZE_OFFSET);
  decoded.object_key_size = read_u16(bytes + COMMAND_KEY_SIZE_OFFSET);
  decoded.manifest_size = read_u16(bytes + COMMAND_MANIFEST_SIZE_OFFSET);
  if ((decoded.type != M3_NAMESPACE_RAFT_COMMAND_PUT &&
       decoded.type != M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE &&
       decoded.type != M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT) ||
      ((decoded.type == M3_NAMESPACE_RAFT_COMMAND_PUT ||
        decoded.type == M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT) &&
       decoded.manifest_size == 0u) ||
      (decoded.type == M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE &&
       decoded.manifest_size != 0u) ||
      m3_namespace_raft_frame_size_v1(decoded.bucket_size, decoded.object_key_size,
                         decoded.manifest_size, &expected_size) != SALTS_OK ||
      expected_size != size) {
    return SALTS_EPROTO;
  }

  memcpy(decoded.tenant_id, bytes + COMMAND_TENANT_OFFSET,
         sizeof(decoded.tenant_id));
  decoded.bucket = bytes + COMMAND_HEADER_SIZE;
  decoded.object_key = decoded.bucket + decoded.bucket_size;
  decoded.manifest_bytes = decoded.manifest_size == 0u
                               ? NULL
                               : decoded.object_key + decoded.object_key_size;
  *out_command = decoded;
  return SALTS_OK;
}

m3_namespace_local_result_t m3_namespace_raft_command_apply_v1(
    m3_namespace_local_store_v1_t *store, uint64_t committed_index,
    const uint8_t *bytes, size_t size) {
  const m3_namespace_raft_entry_v1_t entry = {
      .index = committed_index, .bytes = bytes, .size = size};
  return m3_namespace_raft_command_apply_batch_v1(store, &entry, 1u);
}

m3_namespace_local_result_t m3_namespace_raft_command_apply_batch_v1(
    m3_namespace_local_store_v1_t *store, const m3_namespace_raft_entry_v1_t *entries,
    size_t entry_count) {
  if (!store || !store->open || !entries || !entry_count)
    return M3_NAMESPACE_LOCAL_INVALID_ARG;
  if (entry_count > SIZE_MAX / sizeof(*entries) ||
      entry_count > SIZE_MAX / sizeof(m3_namespace_committed_change_v1_t))
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;

  m3_namespace_committed_change_v1_t single;
  m3_namespace_committed_change_v1_t *changes = entry_count == 1u
      ? &single : malloc(entry_count * sizeof(*changes));
  if (!changes)
    return M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED;

  m3_namespace_local_result_t result = M3_NAMESPACE_LOCAL_OK;
  for (size_t i = 0u; i < entry_count; ++i) {
    if (entries[i].index == 0u) {
      result = M3_NAMESPACE_LOCAL_INVALID_ARG;
      break;
    }
    if (m3_namespace_raft_command_decode_v1(entries[i].bytes, entries[i].size,
          &changes[i].change) != SALTS_OK) {
      result = M3_NAMESPACE_LOCAL_CORRUPT;
      break;
    }
    changes[i].index = entries[i].index;
  }
  if (result == M3_NAMESPACE_LOCAL_OK)
    result = m3_namespace_local_store_apply_batch_v1(store, changes, entry_count);
  if (changes != &single)
    free(changes);
  return result;
}
