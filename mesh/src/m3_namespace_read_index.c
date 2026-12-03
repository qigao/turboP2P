#include "m3_namespace_read_index.h"
#include "m3_namespace_raft_command.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <stdlib.h>
#include <string.h>

struct m3_namespace_read_index_slot_s {
  uint64_t request_id;
  m3_namespace_lookup_request_v1_t name;
  uint8_t keys[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES];
  m3_namespace_lookup_complete_cb complete;
  void *user_data;
};

int m3_namespace_read_index_init_v1(m3_namespace_read_index_v1_t *owner,
    m3_namespace_local_store_v1_t *store, size_t capacity, uint32_t generation,
    m3_namespace_read_index_submit_fn submit, void *submit_context) {
  if (!owner || owner->slots || !store || !store->open || !capacity ||
      capacity > M3_NAMESPACE_READ_INDEX_MAX_PENDING || !generation || !submit)
    return SALTS_EINVAL;
  m3_namespace_read_index_slot_t *slots = calloc(capacity, sizeof(*slots));
  if (!slots) return SALTS_ENOMEM;
  *owner = (m3_namespace_read_index_v1_t){.store=store, .slots=slots,
      .capacity=capacity, .submit=submit, .submit_context=submit_context, .generation=generation};
  return SALTS_OK;
}

static m3_namespace_lookup_result_t deadline_status(uint64_t deadline, uint64_t now) {
  if (!deadline) return M3_NAMESPACE_LOOKUP_OK;
  if (!now) return M3_NAMESPACE_LOOKUP_UNAVAILABLE;
  return now >= deadline ? M3_NAMESPACE_LOOKUP_TIMEOUT : M3_NAMESPACE_LOOKUP_OK;
}

static m3_namespace_lookup_result_t start_lookup(void *context,
    const m3_namespace_lookup_request_v1_t *name, m3_namespace_lookup_complete_cb complete,
    void *user_data) {
  m3_namespace_read_index_v1_t *owner = context;
  if (!owner || !owner->slots || !name || !complete || !name->bucket ||
      !name->bucket_size || !name->object_key || !name->object_key_size ||
      !name->require_linearizable || name->bucket_size > SIZE_MAX - name->object_key_size)
    return M3_NAMESPACE_LOOKUP_INVALID_ARG;
  if (owner->closing) return M3_NAMESPACE_LOOKUP_UNAVAILABLE;
  if (name->bucket_size + name->object_key_size > M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES ||
      owner->sequence == UINT32_MAX)
    return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  m3_namespace_lookup_result_t result = deadline_status(name->deadline_ms, monotonic_ms());
  if (result != M3_NAMESPACE_LOOKUP_OK) return result;

  for (size_t i = 0u; i < owner->capacity; ++i) {
    m3_namespace_read_index_slot_t *slot = &owner->slots[i];
    if (slot->request_id) continue;
    slot->request_id = ((uint64_t)owner->generation << 32u) | ++owner->sequence;
    slot->name = *name;
    memcpy(slot->keys, name->bucket, name->bucket_size);
    memcpy(slot->keys + name->bucket_size, name->object_key, name->object_key_size);
    slot->name.bucket = slot->keys;
    slot->name.object_key = slot->keys + name->bucket_size;
    slot->complete = complete;
    slot->user_data = user_data;
    const uint8_t was_busy = owner->busy;
    owner->busy = 1u;
    result = owner->submit(owner->submit_context, slot->request_id);
    owner->busy = was_busy;
    if (result != M3_NAMESPACE_LOOKUP_OK) memset(slot, 0, sizeof(*slot));
    return result;
  }
  return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
}

m3_namespace_lookup_adapter_v1_t
m3_namespace_read_index_adapter_v1(m3_namespace_read_index_v1_t *owner) {
  return owner && owner->slots ?
      (m3_namespace_lookup_adapter_v1_t){.context=owner, .start=start_lookup} :
      (m3_namespace_lookup_adapter_v1_t){0};
}

static void finish_slot(m3_namespace_read_index_v1_t *owner,
    m3_namespace_read_index_slot_t *slot, m3_namespace_lookup_result_t result, uint64_t read_index) {
  m3_namespace_read_index_slot_t completed = *slot;
  memset(slot, 0, sizeof(*slot));
  if (result == M3_NAMESPACE_LOOKUP_OK) {
    /* Preserve the name through lookup when the callback reuses this slot. */
    completed.name.bucket = completed.keys;
    completed.name.object_key = completed.keys + completed.name.bucket_size;
    result = m3_namespace_local_store_lookup_at_least_v1(owner->store, read_index,
        &completed.name, completed.complete, completed.user_data);
    if (result == M3_NAMESPACE_LOOKUP_OK) return;
  }
  completed.complete(result, NULL, completed.user_data);
}

int m3_namespace_read_index_complete_v1(m3_namespace_read_index_v1_t *owner,
    uint64_t request_id, uint64_t read_index) {
  if (!owner || !owner->slots || !request_id) return SALTS_EINVAL;
  if (owner->busy) return SALTS_EBUSY;
  for (size_t i = 0u; i < owner->capacity; ++i) {
    m3_namespace_read_index_slot_t *slot = &owner->slots[i];
    if (slot->request_id != request_id) continue;
    owner->busy = 1u;
    finish_slot(owner, slot, deadline_status(slot->name.deadline_ms, monotonic_ms()), read_index);
    owner->busy = 0u;
    return SALTS_OK;
  }
  return SALTS_ENOENT;
}

int m3_namespace_read_index_expire_v1(m3_namespace_read_index_v1_t *owner,
    size_t *out_completed) {
  return m3_namespace_read_index_retire_through_v1(owner, 0u, out_completed);
}

int m3_namespace_read_index_retire_through_v1(m3_namespace_read_index_v1_t *owner,
    uint64_t last_id, size_t *out_completed) {
  if (!owner || !owner->slots || !out_completed) return SALTS_EINVAL;
  *out_completed = 0u;
  if (last_id && ((last_id >> 32u) != owner->generation ||
      !(uint32_t)last_id || (uint32_t)last_id > owner->sequence)) return SALTS_EINVAL;
  if (owner->busy) return SALTS_EBUSY;
  const uint64_t now = monotonic_ms();
  owner->busy = 1u;
  for (size_t i = 0u; i < owner->capacity; ++i) {
    m3_namespace_read_index_slot_t *slot = &owner->slots[i];
    if (!slot->request_id) continue;
    m3_namespace_lookup_result_t status = deadline_status(slot->name.deadline_ms, now);
    if (status == M3_NAMESPACE_LOOKUP_OK && slot->request_id <= last_id)
      status = M3_NAMESPACE_LOOKUP_UNAVAILABLE;
    if (status != M3_NAMESPACE_LOOKUP_OK) {
      finish_slot(owner, slot, status, 0u);
      ++*out_completed;
    }
  }
  owner->busy = 0u;
  return SALTS_OK;
}

int m3_namespace_read_index_close_v1(m3_namespace_read_index_v1_t *owner) {
  if (!owner) return SALTS_EINVAL;
  if (owner->busy) return SALTS_EBUSY;
  owner->busy = owner->closing = 1u;
  for (size_t i = 0u; i < owner->capacity; ++i) {
    m3_namespace_read_index_slot_t *slot = &owner->slots[i];
    if (slot->request_id)
      finish_slot(owner, slot, M3_NAMESPACE_LOOKUP_UNAVAILABLE, 0u);
  }
  free(owner->slots);
  memset(owner, 0, sizeof(*owner));
  return SALTS_OK;
}
