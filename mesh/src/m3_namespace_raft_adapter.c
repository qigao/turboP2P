#include "m3_namespace_raft_adapter.h"

#include <core/error_codes.h>

#include <stdlib.h>
#include <string.h>

_Static_assert(M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES <= TR_RAFT_MAX_ENTRY_BYTES,
               "Raft entries must hold a complete M3NS v1 command");

struct m3_namespace_raft_adapter_s {
  tr_raft_service_t *service;
  m3_namespace_read_index_v1_t reads;
};

static int map_store_result(m3_namespace_local_result_t result) {
  switch (result) {
  case M3_NAMESPACE_LOCAL_OK:
    return SALTS_OK;
  case M3_NAMESPACE_LOCAL_INVALID_ARG:
    return SALTS_EINVAL;
  case M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED:
    return SALTS_ENOMEM;
  case M3_NAMESPACE_LOCAL_INVALID_STATE:
  case M3_NAMESPACE_LOCAL_OUT_OF_ORDER:
  case M3_NAMESPACE_LOCAL_CORRUPT:
  default:
    return SALTS_EPROTO;
  }
}

static int apply_batch(void *context, const tr_raft_entry_t *entries,
                       size_t entry_count) {
  m3_namespace_raft_adapter_v1_t *adapter =
      (m3_namespace_raft_adapter_v1_t *)context;

  if (!adapter || !adapter->reads.store || adapter->reads.closing ||
      !entries || entry_count == 0u) {
    return SALTS_EINVAL;
  }
  if (entry_count > SIZE_MAX / sizeof(*entries) ||
      entry_count > SIZE_MAX / sizeof(m3_namespace_raft_entry_v1_t))
    return SALTS_ENOMEM;

  m3_namespace_raft_entry_v1_t single;
  m3_namespace_raft_entry_v1_t *frames = entry_count == 1u
      ? &single : malloc(entry_count * sizeof(*frames));
  if (!frames)
    return SALTS_ENOMEM;
  for (size_t i = 0u; i < entry_count; ++i) {
    frames[i] = (m3_namespace_raft_entry_v1_t){
        .index = entries[i].index, .bytes = entries[i].data, .size = entries[i].data_length};
  }
  const m3_namespace_local_result_t result =
      m3_namespace_raft_command_apply_batch_v1(adapter->reads.store, frames, entry_count);
  if (frames != &single)
    free(frames);
  return map_store_result(result);
}

static m3_namespace_lookup_result_t submit_read_index(void *context, uint64_t request_id) {
  m3_namespace_raft_adapter_v1_t *adapter = context;
  if (!adapter->service) return M3_NAMESPACE_LOOKUP_INVALID_ARG;
  const int result = tr_raft_service_read_index(adapter->service, request_id);
  if (result == SALTS_OK) return M3_NAMESPACE_LOOKUP_OK;
  return result == SALTS_EINVAL ? M3_NAMESPACE_LOOKUP_INVALID_ARG
                                 : M3_NAMESPACE_LOOKUP_UNAVAILABLE;
}

int m3_namespace_raft_adapter_create_v1(
    m3_namespace_local_store_v1_t *store, size_t max_pending_reads,
    m3_namespace_raft_adapter_v1_t **out_adapter) {
  m3_namespace_raft_adapter_v1_t *adapter;

  if (!out_adapter) {
    return SALTS_EINVAL;
  }
  *out_adapter = NULL;
  if (!store || !store->open || max_pending_reads == 0u ||
      max_pending_reads > M3_NAMESPACE_RAFT_MAX_PENDING_READS) {
    return SALTS_EINVAL;
  }
  adapter = (m3_namespace_raft_adapter_v1_t *)calloc(1u, sizeof(*adapter));
  if (!adapter) {
    return SALTS_ENOMEM;
  }
  /* The freshly bound service owns this adapter's entire ReadIndex stream. */
  const int result = m3_namespace_read_index_init_v1(&adapter->reads, store,
      max_pending_reads, 1u, submit_read_index, adapter);
  if (result != SALTS_OK) {
    free(adapter);
    return result;
  }
  *out_adapter = adapter;
  return SALTS_OK;
}

void m3_namespace_raft_adapter_destroy_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  if (adapter && m3_namespace_read_index_close_v1(&adapter->reads) == SALTS_OK)
    free(adapter);
}

tr_raft_state_machine_t m3_namespace_raft_state_machine_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  tr_raft_state_machine_t state_machine;

  memset(&state_machine, 0, sizeof(state_machine));
  if (adapter && adapter->reads.store && !adapter->reads.closing) {
    state_machine.context = adapter;
    state_machine.apply_batch = apply_batch;
  }
  return state_machine;
}

int m3_namespace_raft_adapter_bind_service_v1(
    m3_namespace_raft_adapter_v1_t *adapter, tr_raft_service_t *service) {
  if (!adapter || !adapter->reads.store || adapter->reads.closing || !service ||
      (adapter->service && adapter->service != service)) {
    return SALTS_EINVAL;
  }
  adapter->service = service;
  return SALTS_OK;
}

m3_namespace_lookup_adapter_v1_t m3_namespace_raft_lookup_adapter_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  return m3_namespace_read_index_adapter_v1(adapter ? &adapter->reads : NULL);
}

int m3_namespace_raft_adapter_poll_v1(
    m3_namespace_raft_adapter_v1_t *adapter, size_t *out_completed) {
  if (!out_completed) {
    return SALTS_EINVAL;
  }
  *out_completed = 0u;
  if (!adapter || !adapter->service || !adapter->reads.store) {
    return SALTS_EINVAL;
  }
  int result = m3_namespace_read_index_expire_v1(&adapter->reads, out_completed);
  if (result != SALTS_OK) return result;

  /* Callbacks may enqueue another request, so bound the provider work per poll. */
  for (size_t i = 0u; i < adapter->reads.capacity; ++i) {
    tr_raft_read_state_t read_state;
    result = tr_raft_service_take_read_state(adapter->service, &read_state);
    if (result == SALTS_ENOENT || result == SALTS_EBUSY) return SALTS_OK;
    if (result != SALTS_OK) return result;
    result = m3_namespace_read_index_complete_v1(&adapter->reads, read_state.context_id,
        read_state.index);
    if (result == SALTS_ENOENT) continue;
    if (result != SALTS_OK) return SALTS_EPROTO;
    ++*out_completed;
  }
  return SALTS_OK;
}

int m3_namespace_raft_propose_v1(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command,
    tr_raft_operation_status_t *out_receipt) {
  uint8_t bytes[TR_RAFT_MAX_ENTRY_BYTES];
  size_t size = 0u;
  tr_raft_proposal_t proposal;
  int result;

  if (!adapter || !adapter->service || adapter->reads.closing || command_id == 0u ||
      !out_receipt) {
    return SALTS_EINVAL;
  }
  result = m3_namespace_raft_command_encode_v1(command, bytes, sizeof(bytes),
                                               &size);
  if (result != SALTS_OK) {
    return SALTS_EINVAL;
  }
  proposal.command_id = command_id;
  proposal.data = bytes;
  proposal.data_length = size;
  return tr_raft_service_propose_with_receipt(adapter->service, &proposal,
                                              out_receipt);
}
