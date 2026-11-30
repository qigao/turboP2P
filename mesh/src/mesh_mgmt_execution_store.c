#include "mesh_mgmt_execution_store.h"

#include <errno.h>
#ifndef _WIN32
#include <sys/file.h>
#endif
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXECUTION_STORE_HEADER_SIZE 64u
#define EXECUTION_STORE_FULL_RECORD_SIZE_V4 980u
#define EXECUTION_STORE_RECORD_PREFIX_SIZE 72u
#define EXECUTION_STORE_RETIRED_FLAG_OFFSET 67u
#define EXECUTION_STORE_TOMBSTONE_ACK_OFFSET 72u
#define EXECUTION_STORE_TOMBSTONE_KEY_OFFSET (72u + MESH_MGMT_EXECUTION_ACK_SIZE_V1)
#define EXECUTION_STORE_TOMBSTONE_SIZE_V4 (EXECUTION_STORE_TOMBSTONE_KEY_OFFSET + 32u)
_Static_assert(EXECUTION_STORE_TOMBSTONE_SIZE_V4 == 412u, "tombstone layout");
#define EXECUTION_STORE_REQUESTER_OFFSET 576u
#define EXECUTION_STORE_ACK_OFFSET 672u
_Static_assert(EXECUTION_STORE_ACK_OFFSET + MESH_MGMT_EXECUTION_ACK_SIZE_V1 == EXECUTION_STORE_FULL_RECORD_SIZE_V4, "receipt layout");
#define EXECUTION_STORE_RESULT_FLAG_OFFSET 64u
#define EXECUTION_STORE_RESULT_CANONICAL_OFFSET 72u
#define EXECUTION_STORE_RESULT_SIGNATURE_OFFSET 511u
#define EXECUTION_STORE_DIGEST_OFFSET 32u
#define EXECUTION_STORE_DIGEST_SIZE 32u
#define EXECUTION_STORE_MODE 0600

static const uint8_t execution_store_magic[8] = {
    'T', 'M', 'E', 'X', 'J', 'N', 'L', '1'};

static int zero_bytes(const uint8_t *bytes,size_t size) {
  uint8_t combined=0u;
  for (size_t i=0;i<size;++i) combined|=bytes[i];
  return combined==0u;
}

static size_t tombstone_lower_bound(const mesh_mgmt_execution_store_v1_t *store,
                                    const uint8_t command_id[16]) {
  size_t lo=0u,hi=store->tombstone_count;
  while (lo<hi) {
    size_t mid=lo+(hi-lo)/2u;
    if (memcmp(store->tombstones[mid].entry.command_id,command_id,16u)<0)
      lo=mid+1u;
    else hi=mid;
  }
  return lo;
}

static const mesh_mgmt_execution_tombstone_v1_t *find_tombstone(
    const mesh_mgmt_execution_store_v1_t *store,const uint8_t command_id[16]) {
  size_t i=tombstone_lower_bound(store,command_id);
  return i<store->tombstone_count &&
      memcmp(store->tombstones[i].entry.command_id,command_id,16u)==0
      ? &store->tombstones[i] : NULL;
}

static int compare_tombstones(const void *lhs,const void *rhs) {
  const mesh_mgmt_execution_tombstone_v1_t *a=lhs,*b=rhs;
  return memcmp(a->entry.command_id,b->entry.command_id,16u);
}

static void write_u32(uint8_t *output, uint32_t value) {
  output[0] = (uint8_t)(value >> 24u);
  output[1] = (uint8_t)(value >> 16u);
  output[2] = (uint8_t)(value >> 8u);
  output[3] = (uint8_t)value;
}

static void write_u64(uint8_t *output, uint64_t value) {
  write_u32(output, (uint32_t)(value >> 32u));
  write_u32(output + 4u, (uint32_t)value);
}

static uint32_t read_u32(const uint8_t *input) {
  return ((uint32_t)input[0] << 24u) | ((uint32_t)input[1] << 16u) |
         ((uint32_t)input[2] << 8u) | (uint32_t)input[3];
}

static uint64_t read_u64(const uint8_t *input) {
  return ((uint64_t)read_u32(input) << 32u) |
         (uint64_t)read_u32(input + 4u);
}

static int32_t read_i32(const uint8_t *input) {
  uint32_t encoded = read_u32(input);
  int64_t signed_value = encoded <= INT32_MAX
                             ? (int64_t)encoded
                             : (int64_t)encoded - 4294967296LL;
  return (int32_t)signed_value;
}

static mesh_mgmt_execution_store_result_t map_journal_result(
    mesh_mgmt_execution_result_t result) {
  switch (result) {
  case MESH_MGMT_EXECUTION_OK:
    return MESH_MGMT_EXECUTION_STORE_OK;
  case MESH_MGMT_EXECUTION_CONFLICT:
    return MESH_MGMT_EXECUTION_STORE_CONFLICT;
  case MESH_MGMT_EXECUTION_NOT_FOUND:
    return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  case MESH_MGMT_EXECUTION_INVALID_STATE:
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  case MESH_MGMT_EXECUTION_RESOURCE_EXHAUSTED:
    return MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
  default:
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  }
}

static int calculate_snapshot_digest(
    const uint8_t *bytes, size_t size,
    uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE]) {
  EVP_MD_CTX *context;
  unsigned int digest_size = 0u;
  int result = -1;

  if (!bytes || size < EXECUTION_STORE_HEADER_SIZE || !digest)
    return -1;
  context = EVP_MD_CTX_new();
  if (!context)
    return -1;
  if (EVP_DigestInit_ex(context, EVP_sha256(), NULL) == 1 &&
      EVP_DigestUpdate(context, bytes, EXECUTION_STORE_DIGEST_OFFSET) == 1 &&
      EVP_DigestUpdate(
          context, bytes + EXECUTION_STORE_HEADER_SIZE,
          size - EXECUTION_STORE_HEADER_SIZE) == 1 &&
      EVP_DigestFinal_ex(context, digest, &digest_size) == 1 &&
      digest_size == MESH_MGMT_EXECUTION_DIGEST_SIZE)
    result = 0;
  EVP_MD_CTX_free(context);
  return result;
}

static mesh_mgmt_execution_store_result_t write_all(
    file_t file, const uint8_t *bytes, size_t size) {
  size_t written = 0u;

  while (written < size) {
    int result =
        fs_write(file, (const char *)bytes + written, size - written);
    if (result <= 0)
      return MESH_MGMT_EXECUTION_STORE_IO;
    written += (size_t)result;
  }
  return MESH_MGMT_EXECUTION_STORE_OK;
}

static mesh_mgmt_execution_store_result_t read_exact_file(
    const char *path, uint8_t **out_bytes, size_t *out_size) {
  const uint64_t max_size =
      EXECUTION_STORE_HEADER_SIZE +
      (uint64_t)MESH_MGMT_EXECUTION_JOURNAL_MAX *
          EXECUTION_STORE_FULL_RECORD_SIZE_V4 +
      (uint64_t)MESH_MGMT_EXECUTION_TOMBSTONE_MAX * EXECUTION_STORE_TOMBSTONE_SIZE_V4;
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  uint8_t *bytes = NULL;
  size_t offset = 0u;
  int read_size;
  uint8_t trailing;

  if (fs_lstat(path, &stat) != 0 || !stat.is_file || stat.is_symlink ||
      stat.size < EXECUTION_STORE_HEADER_SIZE || stat.size > max_size ||
      stat.size > SIZE_MAX)
    return MESH_MGMT_EXECUTION_STORE_CORRUPT;
  bytes = (uint8_t *)malloc((size_t)stat.size);
  if (!bytes)
    return MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
  file = fs_open(path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE)
    goto failed;
  while (offset < (size_t)stat.size) {
    read_size = fs_read(file, (char *)bytes + offset,
                              (size_t)stat.size - offset);
    if (read_size <= 0)
      goto failed;
    offset += (size_t)read_size;
  }
  read_size = fs_read(file, (char *)&trailing, 1u);
  int close_result = fs_close(file);
  if (read_size != 0 || close_result != 0)
    goto failed_closed;
  *out_bytes = bytes;
  *out_size = offset;
  return MESH_MGMT_EXECUTION_STORE_OK;

failed:
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
failed_closed:
  free(bytes);
  return MESH_MGMT_EXECUTION_STORE_IO;
}

static mesh_mgmt_execution_store_result_t persist_snapshot(
    mesh_mgmt_execution_store_v1_t *store) {
  uint8_t *bytes = NULL;
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  file_t file = SALTS_INVALID_FILE;
  size_t count = 0u;
  size_t size, offset;
  size_t index;
  mesh_mgmt_execution_store_result_t result =
      MESH_MGMT_EXECUTION_STORE_IO;

  count=store->journal.count+store->tombstone_count;
  size=EXECUTION_STORE_HEADER_SIZE +
      store->journal.count*EXECUTION_STORE_FULL_RECORD_SIZE_V4 +
      store->tombstone_count*EXECUTION_STORE_TOMBSTONE_SIZE_V4;
  bytes = (uint8_t *)calloc(1u, size);
  if (!bytes) {
    result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  memcpy(bytes, execution_store_magic, sizeof(execution_store_magic));
  write_u32(bytes + 8u, MESH_MGMT_EXECUTION_STORE_VERSION);
  write_u32(bytes + 12u, EXECUTION_STORE_FULL_RECORD_SIZE_V4);
  write_u32(bytes + 16u, (uint32_t)count);
  write_u64(bytes + 24u, store->journal.generation);
  offset=EXECUTION_STORE_HEADER_SIZE;
  for (index = 0u; index < store->journal.capacity; ++index) {
    const mesh_mgmt_execution_journal_entry_v1_t *entry =
        &store->journal.entries[index];
    const mesh_mgmt_execution_stored_result_v1_t *stored_result =
        &store->results[index];
    uint8_t *record = bytes + offset;
    size_t canonical_size = 0u;

    if (!entry->occupied)
      continue;
    memcpy(record, entry->command_id, MESH_MGMT_EXECUTION_ID_SIZE);
    memcpy(record + 16u, entry->request_digest,
           MESH_MGMT_EXECUTION_DIGEST_SIZE);
    write_u32(record + 48u, (uint32_t)entry->state);
    write_u32(record + 52u, (uint32_t)entry->result_code);
    write_u64(record + 56u, entry->generation);
    if (stored_result->occupied) {
      record[EXECUTION_STORE_RESULT_FLAG_OFFSET] = 1u;
      if (mesh_mgmt_execution_result_encode_canonical_v1(
              &stored_result->result,
              record + EXECUTION_STORE_RESULT_CANONICAL_OFFSET,
              MESH_MGMT_EXECUTION_RESULT_CANONICAL_SIZE_V1,
              &canonical_size) != MESH_MGMT_EXECUTION_RESULT_OK ||
          canonical_size != MESH_MGMT_EXECUTION_RESULT_CANONICAL_SIZE_V1) {
        result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
        goto cleanup;
      }
      memcpy(record + EXECUTION_STORE_RESULT_SIGNATURE_OFFSET,
             stored_result->result.signature,
             MESH_MGMT_EXECUTION_SIGNATURE_SIZE);
    }
    if (stored_result->requester_bound) {
      record[65u]=1u;
      memcpy(record+EXECUTION_STORE_REQUESTER_OFFSET,stored_result->requester.mesh_id,32u);
      memcpy(record+EXECUTION_STORE_REQUESTER_OFFSET+32u,stored_result->requester.node_id,32u);
      memcpy(record+EXECUTION_STORE_REQUESTER_OFFSET+64u,stored_result->requester.principal_key,32u);
    }
    if (stored_result->acknowledged) {
      record[66u]=1u;
      memcpy(record+EXECUTION_STORE_ACK_OFFSET,stored_result->receipt,
             MESH_MGMT_EXECUTION_ACK_SIZE_V1);
    }
    offset+=EXECUTION_STORE_FULL_RECORD_SIZE_V4;
  }
  for (index=0u;index<store->tombstone_count;++index) {
    const mesh_mgmt_execution_tombstone_v1_t *t=&store->tombstones[index];
    uint8_t *record=bytes+offset;
    memcpy(record,t->entry.command_id,16u);
    memcpy(record+16u,t->entry.request_digest,32u);
    write_u32(record+48u,(uint32_t)t->entry.state);
    write_u32(record+52u,(uint32_t)t->entry.result_code);
    write_u64(record+56u,t->entry.generation);
    record[65u]=1u;
    record[66u]=1u;
    record[EXECUTION_STORE_RETIRED_FLAG_OFFSET]=1u;
    memcpy(record+EXECUTION_STORE_TOMBSTONE_ACK_OFFSET,t->receipt,sizeof(t->receipt));
    memcpy(record+EXECUTION_STORE_TOMBSTONE_KEY_OFFSET,t->executor_key,32u);
    offset+=EXECUTION_STORE_TOMBSTONE_SIZE_V4;
  }
  if (calculate_snapshot_digest(bytes, size, digest) != 0) {
    result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  memcpy(bytes + EXECUTION_STORE_DIGEST_OFFSET, digest, sizeof(digest));

  file = fs_open(store->temp_path,
                       SALTS_FS_O_WRONLY | SALTS_FS_O_CREAT |
                           SALTS_FS_O_TRUNC,
                       EXECUTION_STORE_MODE);
  if (file == SALTS_INVALID_FILE)
    goto cleanup;
  result = write_all(file, bytes, size);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    goto cleanup;
  if (fs_close(file) != 0) {
    file = SALTS_INVALID_FILE;
    result = MESH_MGMT_EXECUTION_STORE_IO;
    goto cleanup;
  }
  file = SALTS_INVALID_FILE;
  fs_replace_state_t publication;
  if (fs_replace_durable(store->temp_path, store->path, &publication) != 0 ||
      publication != SALTS_FS_REPLACE_PUBLISHED_DURABLE) {
    if (publication == SALTS_FS_REPLACE_DURABILITY_UNKNOWN) {
      store->faulted = 1u;
      result = MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
    } else {
      result = MESH_MGMT_EXECUTION_STORE_IO;
    }
    goto cleanup;
  }
  result = MESH_MGMT_EXECUTION_STORE_OK;

cleanup:
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    (void)fs_unlink(store->temp_path);
  free(bytes);
  return result;
}

static mesh_mgmt_execution_store_result_t load_snapshot(
    mesh_mgmt_execution_store_v1_t *store) {
  mesh_mgmt_execution_journal_entry_v1_t *entries = NULL;
  uint8_t *bytes = NULL;
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  uint32_t count;
  uint32_t version;
  uint32_t record_size;
  uint64_t generation;
  size_t active_count=0u;
  size_t offset=EXECUTION_STORE_HEADER_SIZE;
  size_t size = 0u;
  size_t index;
  mesh_mgmt_execution_store_result_t result;

  result = read_exact_file(store->path, &bytes, &size);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    return result;
  if (memcmp(bytes, execution_store_magic, sizeof(execution_store_magic)) !=
          0 ||
      read_u32(bytes + 20u) != 0u) {
    result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
    goto cleanup;
  }
  version = read_u32(bytes + 8u);
  record_size = read_u32(bytes + 12u);
  if (version != MESH_MGMT_EXECUTION_STORE_VERSION ||
      record_size != EXECUTION_STORE_FULL_RECORD_SIZE_V4) {
    result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
    goto cleanup;
  }
  count = read_u32(bytes + 16u);
  generation = read_u64(bytes + 24u);
  if (count > store->journal.capacity+store->tombstone_capacity ||
      (size_t)count >
          (SIZE_MAX - EXECUTION_STORE_HEADER_SIZE) /
              record_size) {
    result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  if (size < EXECUTION_STORE_HEADER_SIZE + (size_t)count * EXECUTION_STORE_TOMBSTONE_SIZE_V4 ||
      size > EXECUTION_STORE_HEADER_SIZE + (size_t)count * record_size ||
      calculate_snapshot_digest(bytes, size, digest) != 0 ||
      memcmp(digest, bytes + EXECUTION_STORE_DIGEST_OFFSET,
             EXECUTION_STORE_DIGEST_SIZE) != 0) {
    result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
    goto cleanup;
  }
  if (count > 0u) {
    entries = (mesh_mgmt_execution_journal_entry_v1_t *)calloc(
        store->journal.capacity, sizeof(*entries));
    if (!entries) {
      result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
      goto cleanup;
    }
  }
  for (index = 0u; index < count; ++index) {
    if (size-offset<EXECUTION_STORE_RECORD_PREFIX_SIZE) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
    const uint8_t *record=bytes+offset;
    if (record[EXECUTION_STORE_RETIRED_FLAG_OFFSET]>1u) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
    const size_t length=record[EXECUTION_STORE_RETIRED_FLAG_OFFSET]
        ? EXECUTION_STORE_TOMBSTONE_SIZE_V4 : EXECUTION_STORE_FULL_RECORD_SIZE_V4;
    if (size-offset<length) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
    offset+=length;
    mesh_mgmt_execution_journal_entry_v1_t entry={0};
    memcpy(entry.command_id,record,16u);
    memcpy(entry.request_digest,record+16u,32u);
    entry.state=(mesh_mgmt_execution_state_t)read_u32(record+48u);
    entry.result_code=read_i32(record+52u);
    entry.generation=read_u64(record+56u);
    entry.occupied=1u;
    if (entry.generation==0u || entry.generation>generation) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
    if (record[EXECUTION_STORE_RETIRED_FLAG_OFFSET]) {
      const uint8_t *receipt=record+EXECUTION_STORE_TOMBSTONE_ACK_OFFSET;
      const uint8_t *key=record+EXECUTION_STORE_TOMBSTONE_KEY_OFFSET;
      if (store->tombstone_count==store->tombstone_capacity) {
        result=MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED; goto cleanup;
      }
      if (record[64u]!=0u || record[65u]!=1u || record[66u]!=1u ||
          !zero_bytes(record+68u,4u) ||
          !mesh_mgmt_execution_state_is_terminal_v1(entry.state) ||
          zero_bytes(key,32u) ||
          mesh_mgmt_execution_ack_validate_receipt_v1(receipt,
              MESH_MGMT_EXECUTION_ACK_SIZE_V1)!=MESH_MGMT_EXECUTION_RESULT_OK ||
          memcmp(entry.command_id,receipt+MESH_MGMT_EXECUTION_ACK_COMMAND_OFFSET_V1,16u)!=0 ||
          memcmp(entry.request_digest,receipt+MESH_MGMT_EXECUTION_ACK_REQUEST_DIGEST_OFFSET_V1,32u)!=0) {
        result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
      }
      mesh_mgmt_execution_tombstone_v1_t *t=&store->tombstones[store->tombstone_count++];
      t->entry=entry;
      memcpy(t->receipt,receipt,sizeof(t->receipt));
      memcpy(t->executor_key,key,32u);
      continue;
    }
    if (active_count==store->journal.capacity) {
      result=MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED; goto cleanup;
    }
    const size_t active=active_count++;
    entries[active]=entry;
    {
      uint8_t has_result = record[EXECUTION_STORE_RESULT_FLAG_OFFSET];
      size_t reserved_index;

      if (has_result > 1u || record[65u] > 1u || record[66u] > 1u) {
        result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
        goto cleanup;
      }
      for (reserved_index = 67u; reserved_index < 72u; ++reserved_index) {
        if (record[reserved_index] != 0u) {
          result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
          goto cleanup;
        }
      }
      if (record[575u] != 0u) {
        result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
        goto cleanup;
      }
      if (has_result) {
        mesh_mgmt_execution_result_v1_t *stored =
            &store->results[active].result;
        if (mesh_mgmt_execution_result_decode_canonical_v1(
                record + EXECUTION_STORE_RESULT_CANONICAL_OFFSET,
                MESH_MGMT_EXECUTION_RESULT_CANONICAL_SIZE_V1,
                stored) != MESH_MGMT_EXECUTION_RESULT_OK) {
          result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
          goto cleanup;
        }
        memcpy(stored->signature,
               record + EXECUTION_STORE_RESULT_SIGNATURE_OFFSET,
               MESH_MGMT_EXECUTION_SIGNATURE_SIZE);
        if (mesh_mgmt_execution_result_verify_v1(
                stored, stored->signer_public_key) !=
                MESH_MGMT_EXECUTION_RESULT_OK ||
            memcmp(stored->command_id, entries[active].command_id,
                   MESH_MGMT_EXECUTION_ID_SIZE) != 0 ||
            memcmp(stored->request_digest, entries[active].request_digest,
                   MESH_MGMT_EXECUTION_DIGEST_SIZE) != 0 ||
            stored->state != entries[active].state ||
            !mesh_mgmt_execution_state_is_terminal_v1(
                entries[active].state)) {
          result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
          goto cleanup;
        }
        store->results[active].occupied = 1u;
      } else {
        for (reserved_index = EXECUTION_STORE_RESULT_CANONICAL_OFFSET;
             reserved_index < EXECUTION_STORE_REQUESTER_OFFSET;
             ++reserved_index) {
          if (record[reserved_index] != 0u) {
            result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
            goto cleanup;
          }
        }
      }
      mesh_mgmt_execution_stored_result_v1_t *meta=&store->results[active];
      if (record[65u]) {
        memcpy(meta->requester.mesh_id,record+EXECUTION_STORE_REQUESTER_OFFSET,32u);
        memcpy(meta->requester.node_id,record+EXECUTION_STORE_REQUESTER_OFFSET+32u,32u);
        memcpy(meta->requester.principal_key,record+EXECUTION_STORE_REQUESTER_OFFSET+64u,32u);
        if (!mesh_mgmt_execution_requester_valid_v1(&meta->requester)) {
          result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
        }
        meta->requester_bound=1u;
      } else if (!zero_bytes(record+EXECUTION_STORE_REQUESTER_OFFSET,96u)) {
        result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
      }
      if (record[66u]) {
        if (!meta->requester_bound || !meta->occupied ||
            mesh_mgmt_execution_ack_verify_v1(&meta->requester,&meta->result,
                meta->result.signer_public_key,record+EXECUTION_STORE_ACK_OFFSET,
                MESH_MGMT_EXECUTION_ACK_SIZE_V1)!=MESH_MGMT_EXECUTION_RESULT_OK) {
          result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
        }
        memcpy(meta->receipt,record+EXECUTION_STORE_ACK_OFFSET,sizeof(meta->receipt));
        meta->acknowledged=1u;
      } else if (!zero_bytes(record+EXECUTION_STORE_ACK_OFFSET,MESH_MGMT_EXECUTION_ACK_SIZE_V1)) {
        result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
      }
    }
  }
  if (offset!=size) {
    result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
  }
  if (store->tombstone_count>1u)
    qsort(store->tombstones,store->tombstone_count,sizeof(*store->tombstones),compare_tombstones);
  for (index=1u;index<store->tombstone_count;++index) {
    if (compare_tombstones(&store->tombstones[index-1u],&store->tombstones[index])==0) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
  }
  for (index=0u;index<active_count;++index) {
    if (find_tombstone(store,entries[index].command_id)) {
      result=MESH_MGMT_EXECUTION_STORE_CORRUPT; goto cleanup;
    }
  }
  if (mesh_mgmt_execution_journal_import_v1(&store->journal, entries,
                                             active_count) !=
          MESH_MGMT_EXECUTION_OK ||
      store->journal.generation > generation) {
    result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
    goto cleanup;
  }
  /* Terminal compaction may remove the entry carrying the highest mutation
   * generation. The integrity-checked header remains the monotonic fact. */
  store->journal.generation = generation;
  result = MESH_MGMT_EXECUTION_STORE_OK;

cleanup:
  free(entries);
  free(bytes);
  return result;
}

static void save_rollback(mesh_mgmt_execution_store_v1_t *store,
                          size_t *out_count, uint64_t *out_generation) {
  memcpy(store->rollback_entries, store->journal.entries,
         store->journal.capacity * sizeof(*store->journal.entries));
  memcpy(store->rollback_results, store->results,
         store->journal.capacity * sizeof(*store->results));
  *out_count = store->journal.count;
  *out_generation = store->journal.generation;
}

static void restore_rollback(mesh_mgmt_execution_store_v1_t *store,
                             size_t count, uint64_t generation) {
  memcpy(store->journal.entries, store->rollback_entries,
         store->journal.capacity * sizeof(*store->journal.entries));
  memcpy(store->results, store->rollback_results,
         store->journal.capacity * sizeof(*store->results));
  store->journal.count = count;
  store->journal.generation = generation;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_open_v1(
    mesh_mgmt_execution_store_v1_t *store, const char *path,
    size_t capacity, size_t tombstone_capacity, size_t *out_recovered) {
  fs_stat_t stat;
  size_t recovered = 0u;
  int path_length;
  mesh_mgmt_execution_store_result_t result;

  if (!store || !path || tombstone_capacity>MESH_MGMT_EXECUTION_TOMBSTONE_MAX ||
      !fs_path_is_absolute(path) ||
      strlen(path) >= MESH_MGMT_EXECUTION_STORE_PATH_MAX)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
  if (mesh_mgmt_execution_journal_init_v1(&store->journal, capacity) !=
      MESH_MGMT_EXECUTION_OK)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  store->rollback_entries =
      (mesh_mgmt_execution_journal_entry_v1_t *)calloc(
          capacity, sizeof(*store->rollback_entries));
  if (!store->rollback_entries) {
    result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
    goto failed;
  }
  store->results = (mesh_mgmt_execution_stored_result_v1_t *)calloc(
      capacity, sizeof(*store->results));
  store->rollback_results =
      (mesh_mgmt_execution_stored_result_v1_t *)calloc(
          capacity, sizeof(*store->rollback_results));
  if (!store->results || !store->rollback_results) {
    result = MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
    goto failed;
  }
  store->tombstone_capacity=tombstone_capacity;
  if (tombstone_capacity) {
    store->tombstones=calloc(tombstone_capacity,sizeof(*store->tombstones));
    if (!store->tombstones) {
      result=MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED; goto failed;
    }
  }
  memcpy(store->path, path, strlen(path) + 1u);
  path_length =
      snprintf(store->temp_path, sizeof(store->temp_path), "%s.tmp", path);
  if (path_length < 0 || (size_t)path_length >= sizeof(store->temp_path)) {
    result = MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
    goto failed;
  }
  path_length =
      snprintf(store->lock_path, sizeof(store->lock_path), "%s.lock", path);
  if (path_length < 0 || (size_t)path_length >= sizeof(store->lock_path)) {
    result = MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
    goto failed;
  }
  if (fs_lstat(store->lock_path, &stat) == 0 && stat.is_symlink) {
    result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
    goto failed;
  }
  store->lock_file = fs_open(
      store->lock_path, SALTS_FS_O_RDWR | SALTS_FS_O_CREAT,
      EXECUTION_STORE_MODE);
  if (store->lock_file == SALTS_INVALID_FILE) {
    result = MESH_MGMT_EXECUTION_STORE_IO;
    goto failed;
  }
#ifdef _WIN32
  if (fs_lock(store->lock_file, SALTS_FS_LOCK_EXCLUSIVE | SALTS_FS_LOCK_NONBLOCK,
              0u, 1u) != 0) {
#else
  if (flock(store->lock_file, LOCK_EX | LOCK_NB) != 0) {
#endif
    result = MESH_MGMT_EXECUTION_STORE_LOCKED;
    goto failed;
  }

  store->open = 1u;
  int stat_result = fs_lstat(store->path, &stat);
  if (stat_result == 0) {
    if (!stat.is_file || stat.is_symlink) {
      result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
      goto failed;
    }
    result = load_snapshot(store);
    if (result != MESH_MGMT_EXECUTION_STORE_OK)
      goto failed;
    if (mesh_mgmt_execution_journal_recover_v1(&store->journal,
                                                &recovered) !=
        MESH_MGMT_EXECUTION_OK) {
      result = MESH_MGMT_EXECUTION_STORE_CORRUPT;
      goto failed;
    }
    if (recovered > 0u) {
      result = persist_snapshot(store);
      if (result != MESH_MGMT_EXECUTION_STORE_OK)
        goto failed;
    }
  } else if (stat_result == -ENOENT) {
    result = persist_snapshot(store);
    if (result != MESH_MGMT_EXECUTION_STORE_OK)
      goto failed;
  } else {
    result = MESH_MGMT_EXECUTION_STORE_IO;
    goto failed;
  }
  if (out_recovered)
    *out_recovered = recovered;
  return MESH_MGMT_EXECUTION_STORE_OK;

failed:
  mesh_mgmt_execution_store_close_v1(store);
  return result;
}

void mesh_mgmt_execution_store_close_v1(
    mesh_mgmt_execution_store_v1_t *store) {
  if (!store)
    return;
  if (store->path[0] != '\0' && store->lock_file != SALTS_INVALID_FILE)
    (void)fs_close(store->lock_file);
  free(store->rollback_entries);
  free(store->results);
  free(store->rollback_results);
  free(store->tombstones);
  mesh_mgmt_execution_journal_destroy_v1(&store->journal);
  memset(store, 0, sizeof(*store));
  store->lock_file = SALTS_INVALID_FILE;
}

static size_t find_entry_index(const mesh_mgmt_execution_store_v1_t *store,
                               const uint8_t command_id[16]);

static mesh_mgmt_execution_store_result_t submit(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    const uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    const mesh_mgmt_execution_requester_v1_t *requester,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  size_t saved_count;
  uint64_t saved_generation;
  mesh_mgmt_execution_result_t journal_result;
  mesh_mgmt_execution_store_result_t result;

  if (!store || !store->open || !command_id || !request_digest || !out_entry)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  const mesh_mgmt_execution_tombstone_v1_t *t=find_tombstone(store,command_id);
  if (t) {
    *out_entry=t->entry;
    if (!requester || memcmp(t->entry.request_digest,request_digest,32u)!=0 ||
        memcmp(t->receipt+MESH_MGMT_EXECUTION_ACK_MESH_OFFSET_V1,requester->mesh_id,32u)!=0 ||
        memcmp(t->receipt+MESH_MGMT_EXECUTION_ACK_REQUESTER_OFFSET_V1,requester->node_id,32u)!=0 ||
        memcmp(t->receipt+MESH_MGMT_EXECUTION_ACK_PRINCIPAL_OFFSET_V1,requester->principal_key,32u)!=0)
      return MESH_MGMT_EXECUTION_STORE_CONFLICT;
    return MESH_MGMT_EXECUTION_STORE_RETIRED;
  }
  save_rollback(store, &saved_count, &saved_generation);
  journal_result = mesh_mgmt_execution_journal_submit_v1(
      &store->journal, command_id, request_digest, out_entry);
  result = map_journal_result(journal_result);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    return result;
  size_t index=find_entry_index(store,command_id);
  mesh_mgmt_execution_stored_result_v1_t *meta=&store->results[index];
  if (store->journal.generation == saved_generation) {
    if (meta->requester_bound != (requester!=NULL) ||
        (requester && memcmp(&meta->requester,requester,sizeof(*requester))!=0))
      return MESH_MGMT_EXECUTION_STORE_CONFLICT;
    return MESH_MGMT_EXECUTION_STORE_OK;
  }
  if (requester) {
    meta->requester=*requester;
    meta->requester_bound=1u;
  }
  result = persist_snapshot(store);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    restore_rollback(store, saved_count, saved_generation);
  return result;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_submit_v1(
    mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    const uint8_t digest[32], mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  return submit(store,command_id,digest,NULL,out_entry);
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_submit_bound_v1(
    mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    const uint8_t digest[32], const mesh_mgmt_execution_requester_v1_t *requester,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  if (!mesh_mgmt_execution_requester_valid_v1(requester))
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  return submit(store,command_id,digest,requester,out_entry);
}

static size_t find_entry_index(
    const mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE]) {
  size_t index;

  for (index = 0u; index < store->journal.capacity; ++index) {
    if (store->journal.entries[index].occupied &&
        memcmp(store->journal.entries[index].command_id, command_id,
               MESH_MGMT_EXECUTION_ID_SIZE) == 0)
      return index;
  }
  return store->journal.capacity;
}

static int result_is_equal(const mesh_mgmt_execution_result_v1_t *lhs,
                           const mesh_mgmt_execution_result_v1_t *rhs) {
  uint8_t lhs_canonical[MESH_MGMT_EXECUTION_RESULT_CANONICAL_SIZE_V1];
  uint8_t rhs_canonical[MESH_MGMT_EXECUTION_RESULT_CANONICAL_SIZE_V1];
  size_t lhs_size = 0u;
  size_t rhs_size = 0u;

  return mesh_mgmt_execution_result_encode_canonical_v1(
             lhs, lhs_canonical, sizeof(lhs_canonical), &lhs_size) ==
             MESH_MGMT_EXECUTION_RESULT_OK &&
         mesh_mgmt_execution_result_encode_canonical_v1(
             rhs, rhs_canonical, sizeof(rhs_canonical), &rhs_size) ==
             MESH_MGMT_EXECUTION_RESULT_OK &&
         lhs_size == rhs_size &&
         memcmp(lhs_canonical, rhs_canonical, lhs_size) == 0 &&
         memcmp(lhs->signature, rhs->signature,
                MESH_MGMT_EXECUTION_SIGNATURE_SIZE) == 0;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_authorize_artifact_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32]) {
  if (!store || !store->open || !requester || !result || !expected_executor_key ||
      !mesh_mgmt_execution_requester_valid_v1(requester))
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted) return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  if (!result->has_output_artifact ||
      mesh_mgmt_execution_result_verify_v1(result,expected_executor_key)!=
          MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_STORE_CONFLICT;
  const mesh_mgmt_execution_tombstone_v1_t *t=find_tombstone(store,result->command_id);
  if (t)
    return memcmp(t->executor_key,expected_executor_key,32u)==0 &&
           mesh_mgmt_execution_ack_verify_v1(requester,result,expected_executor_key,
               t->receipt,sizeof(t->receipt))==MESH_MGMT_EXECUTION_RESULT_OK
        ?MESH_MGMT_EXECUTION_STORE_OK:MESH_MGMT_EXECUTION_STORE_CONFLICT;
  const size_t index=find_entry_index(store,result->command_id);
  if (index==store->journal.capacity) return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  const mesh_mgmt_execution_stored_result_v1_t *meta=&store->results[index];
  return meta->requester_bound && meta->occupied &&
         memcmp(meta->requester.mesh_id,requester->mesh_id,32u)==0 &&
         memcmp(meta->requester.node_id,requester->node_id,32u)==0 &&
         memcmp(meta->requester.principal_key,requester->principal_key,32u)==0 &&
         result_is_equal(&meta->result,result)
      ?MESH_MGMT_EXECUTION_STORE_OK:MESH_MGMT_EXECUTION_STORE_CONFLICT;
}

mesh_mgmt_execution_store_result_t
mesh_mgmt_execution_store_commit_result_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const mesh_mgmt_execution_result_v1_t *result,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  mesh_mgmt_execution_journal_entry_v1_t *entry;
  size_t index;
  size_t saved_count;
  uint64_t saved_generation;
  int32_t terminal_code;
  mesh_mgmt_execution_result_t journal_result;
  mesh_mgmt_execution_store_result_t store_result;

  if (!store || !store->open || !result ||
      mesh_mgmt_execution_result_verify_v1(
          result, result->signer_public_key) !=
          MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  index = find_entry_index(store, result->command_id);
  if (index == store->journal.capacity)
    return find_tombstone(store,result->command_id) ? MESH_MGMT_EXECUTION_STORE_RETIRED
                                                   : MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  entry = &store->journal.entries[index];
  if (memcmp(entry->request_digest, result->request_digest,
             MESH_MGMT_EXECUTION_DIGEST_SIZE) != 0)
    return MESH_MGMT_EXECUTION_STORE_CONFLICT;
  if (mesh_mgmt_execution_state_is_terminal_v1(entry->state)) {
    if (!store->results[index].occupied)
      return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
    if (!result_is_equal(&store->results[index].result, result))
      return MESH_MGMT_EXECUTION_STORE_CONFLICT;
    if (out_entry)
      *out_entry = *entry;
    return MESH_MGMT_EXECUTION_STORE_OK;
  }
  if (entry->state != MESH_MGMT_EXECUTION_STATE_RUNNING)
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  terminal_code = result->runtime_code != 0 ? result->runtime_code
                                            : result->guest_exit_code;
  save_rollback(store, &saved_count, &saved_generation);
  journal_result = mesh_mgmt_execution_journal_transition_v1(
      &store->journal, result->command_id, result->state, terminal_code,
      out_entry);
  store_result = map_journal_result(journal_result);
  if (store_result != MESH_MGMT_EXECUTION_STORE_OK)
    return store_result;
  store->results[index].result = *result;
  store->results[index].occupied = 1u;
  store_result = persist_snapshot(store);
  if (store_result != MESH_MGMT_EXECUTION_STORE_OK)
    restore_rollback(store, saved_count, saved_generation);
  return store_result;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_result_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_result_v1_t *out_result) {
  size_t index;

  if (!store || !store->open || !command_id || !out_result)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  index = find_entry_index(store, command_id);
  if (index == store->journal.capacity) {
    if (!find_tombstone(store,command_id)) return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
    memset(out_result,0,sizeof(*out_result));
    return MESH_MGMT_EXECUTION_STORE_RETIRED;
  }
  if (!store->results[index].occupied)
    return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  *out_result = store->results[index].result;
  return MESH_MGMT_EXECUTION_STORE_OK;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  if (!store || !store->open || !command_id || !out_entry)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  const mesh_mgmt_execution_tombstone_v1_t *t=find_tombstone(store,command_id);
  if (t) {
    *out_entry=t->entry;
    return MESH_MGMT_EXECUTION_STORE_OK;
  }
  return map_journal_result(mesh_mgmt_execution_journal_get_v1(
      &store->journal, command_id, out_entry));
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_transition_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_state_t next_state, int32_t result_code,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry) {
  size_t saved_count;
  uint64_t saved_generation;
  mesh_mgmt_execution_result_t journal_result;
  mesh_mgmt_execution_store_result_t result;

  if (!store || !store->open || !command_id)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  if (find_tombstone(store,command_id) ||
      mesh_mgmt_execution_state_is_terminal_v1(next_state))
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  save_rollback(store, &saved_count, &saved_generation);
  journal_result = mesh_mgmt_execution_journal_transition_v1(
      &store->journal, command_id, next_state, result_code, out_entry);
  result = map_journal_result(journal_result);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    return result;
  result = persist_snapshot(store);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    restore_rollback(store, saved_count, saved_generation);
  return result;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_commit_ack_v1(
    mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    const uint8_t expected_executor_key[32],const uint8_t *receipt,size_t size) {
  if (!store || !store->open || !command_id || !expected_executor_key ||
      !receipt || size!=MESH_MGMT_EXECUTION_ACK_SIZE_V1)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted) return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  const mesh_mgmt_execution_tombstone_v1_t *t=find_tombstone(store,command_id);
  if (t)
    return memcmp(t->executor_key,expected_executor_key,32u)==0 &&
           memcmp(t->receipt,receipt,size)==0
        ? MESH_MGMT_EXECUTION_STORE_OK : MESH_MGMT_EXECUTION_STORE_CONFLICT;
  size_t index=find_entry_index(store,command_id);
  if (index==store->journal.capacity) return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  mesh_mgmt_execution_stored_result_v1_t *meta=&store->results[index];
  if (!meta->requester_bound || !meta->occupied ||
      !mesh_mgmt_execution_state_is_terminal_v1(store->journal.entries[index].state))
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  if (mesh_mgmt_execution_ack_verify_v1(&meta->requester,&meta->result,
          expected_executor_key,receipt,size)!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_STORE_CONFLICT;
  if (meta->acknowledged)
    return memcmp(meta->receipt,receipt,size)==0
        ? MESH_MGMT_EXECUTION_STORE_OK : MESH_MGMT_EXECUTION_STORE_CONFLICT;
  if (store->journal.generation==UINT64_MAX)
    return MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
  size_t count;
  uint64_t generation;
  save_rollback(store,&count,&generation);
  memcpy(meta->receipt,receipt,size);
  meta->acknowledged=1u;
  store->journal.entries[index].generation=++store->journal.generation;
  mesh_mgmt_execution_store_result_t rc=persist_snapshot(store);
  if (rc!=MESH_MGMT_EXECUTION_STORE_OK) restore_rollback(store,count,generation);
  return rc;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_ack_v1(
    const mesh_mgmt_execution_store_v1_t *store,const uint8_t command_id[16],
    uint8_t output[MESH_MGMT_EXECUTION_ACK_SIZE_V1]) {
  if (!store || !store->open || !command_id || !output)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted) return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  const mesh_mgmt_execution_tombstone_v1_t *t=find_tombstone(store,command_id);
  if (t) {
    memcpy(output,t->receipt,sizeof(t->receipt));
    return MESH_MGMT_EXECUTION_STORE_OK;
  }
  size_t index=find_entry_index(store,command_id);
  if (index==store->journal.capacity || !store->results[index].acknowledged)
    return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  memcpy(output,store->results[index].receipt,MESH_MGMT_EXECUTION_ACK_SIZE_V1);
  return MESH_MGMT_EXECUTION_STORE_OK;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_compact_acked_v1(
    mesh_mgmt_execution_store_v1_t *store,const uint8_t command_id[16],
    const uint8_t expected_executor_key[32]) {
  if (!store || !store->open || !command_id || !expected_executor_key ||
      zero_bytes(expected_executor_key,32u))
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted) return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  const mesh_mgmt_execution_tombstone_v1_t *existing=find_tombstone(store,command_id);
  if (existing)
    return memcmp(existing->executor_key,expected_executor_key,32u)==0
        ? MESH_MGMT_EXECUTION_STORE_OK : MESH_MGMT_EXECUTION_STORE_CONFLICT;
  size_t index=find_entry_index(store,command_id);
  if (index==store->journal.capacity) return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  mesh_mgmt_execution_stored_result_v1_t *meta=&store->results[index];
  if (!meta->requester_bound || !meta->occupied || !meta->acknowledged ||
      !mesh_mgmt_execution_state_is_terminal_v1(store->journal.entries[index].state))
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  if (mesh_mgmt_execution_ack_verify_v1(&meta->requester,&meta->result,
          expected_executor_key,meta->receipt,sizeof(meta->receipt))!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_STORE_CONFLICT;
  if (store->journal.generation==UINT64_MAX)
    return MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
  size_t count;
  uint64_t generation;
  save_rollback(store,&count,&generation);
  if (store->tombstone_count==store->tombstone_capacity)
    return MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED;
  const size_t pos=tombstone_lower_bound(store,command_id);
  memmove(store->tombstones+pos+1u,store->tombstones+pos,
      (store->tombstone_count-pos)*sizeof(*store->tombstones));
  mesh_mgmt_execution_tombstone_v1_t *t=&store->tombstones[pos];
  t->entry=store->journal.entries[index];
  t->entry.generation=++store->journal.generation;
  memcpy(t->receipt,meta->receipt,sizeof(t->receipt));
  memcpy(t->executor_key,expected_executor_key,32u);
  ++store->tombstone_count;
  memset(&store->journal.entries[index],0,sizeof(store->journal.entries[index]));
  memset(meta,0,sizeof(*meta));
  --store->journal.count;
  mesh_mgmt_execution_store_result_t rc=persist_snapshot(store);
  if (rc!=MESH_MGMT_EXECUTION_STORE_OK) {
    --store->tombstone_count;
    memmove(store->tombstones+pos,store->tombstones+pos+1u,
        (store->tombstone_count-pos)*sizeof(*store->tombstones));
    memset(store->tombstones+store->tombstone_count,0,sizeof(*store->tombstones));
    restore_rollback(store,count,generation);
  }
  return rc;
}

mesh_mgmt_execution_store_result_t
mesh_mgmt_execution_store_forget_terminal_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE]) {
  size_t index;
  size_t saved_count;
  uint64_t saved_generation;
  mesh_mgmt_execution_store_result_t result;

  if (!store || !store->open || !command_id)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (store->faulted)
    return MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN;
  if (find_tombstone(store,command_id))
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  index = find_entry_index(store, command_id);
  if (index == store->journal.capacity)
    return MESH_MGMT_EXECUTION_STORE_NOT_FOUND;
  if (store->results[index].requester_bound ||
      !mesh_mgmt_execution_state_is_terminal_v1(store->journal.entries[index].state))
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  save_rollback(store, &saved_count, &saved_generation);
  memset(&store->journal.entries[index], 0,
         sizeof(store->journal.entries[index]));
  memset(&store->results[index], 0, sizeof(store->results[index]));
  store->journal.count--;
  store->journal.generation++;
  result = persist_snapshot(store);
  if (result != MESH_MGMT_EXECUTION_STORE_OK)
    restore_rollback(store, saved_count, saved_generation);
  return result;
}
