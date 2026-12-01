#include "m3_namespace_raft_adapter.h"

#include <core/error_codes.h>
#include <turbo_error.h>

#include <stdlib.h>
#include <string.h>

_Static_assert(M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES <= TR_RAFT_MAX_ENTRY_BYTES,
               "Raft entries must hold a complete M3NS v1 command");

static const uint64_t READ_CONTEXT_PREFIX = UINT64_C(0x4d33000000000000);
static const uint64_t READ_CONTEXT_SEQUENCE_MASK = UINT64_C(0x0000ffffffffffff);

typedef struct {
  uint8_t active;
  uint64_t context_id;
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  uint8_t key_bytes[TR_RAFT_MAX_ENTRY_BYTES];
  size_t bucket_size;
  size_t object_key_size;
  m3_namespace_lookup_complete_cb complete_cb;
  void *user_data;
} m3_namespace_pending_read_v1_t;

struct m3_namespace_raft_adapter_s {
  m3_namespace_local_store_v1_t *store;
  tr_raft_service_t *service;
  m3_namespace_pending_read_v1_t *pending;
  size_t pending_capacity;
  size_t pending_count;
  uint64_t next_read_sequence;
  uint8_t open;
};

static int map_store_result(m3_namespace_local_result_t result) {
  switch (result) {
  case M3_NAMESPACE_LOCAL_OK:
    return TURBO_OK;
  case M3_NAMESPACE_LOCAL_INVALID_ARG:
    return TURBO_EINVAL;
  case M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED:
    return TURBO_ENOMEM;
  case M3_NAMESPACE_LOCAL_INVALID_STATE:
  case M3_NAMESPACE_LOCAL_OUT_OF_ORDER:
  case M3_NAMESPACE_LOCAL_CORRUPT:
  default:
    return TURBO_EPROTO;
  }
}

static int apply_batch(void *context, const tr_raft_entry_t *entries,
                       size_t entry_count) {
  m3_namespace_raft_adapter_v1_t *adapter =
      (m3_namespace_raft_adapter_v1_t *)context;

  if (!adapter || !adapter->open || !adapter->store || !entries ||
      entry_count == 0u) {
    return TURBO_EINVAL;
  }
  for (size_t i = 0u; i < entry_count; ++i) {
    const m3_namespace_local_result_t result = m3_namespace_raft_command_apply_v1(
        adapter->store, entries[i].index, entries[i].data, entries[i].data_length);
    if (result != M3_NAMESPACE_LOCAL_OK) {
      return map_store_result(result);
    }
  }
  return TURBO_OK;
}

int m3_namespace_raft_adapter_create_v1(
    m3_namespace_local_store_v1_t *store, size_t max_pending_reads,
    m3_namespace_raft_adapter_v1_t **out_adapter) {
  m3_namespace_raft_adapter_v1_t *adapter;

  if (!out_adapter) {
    return TURBO_EINVAL;
  }
  *out_adapter = NULL;
  if (!store || !store->open || max_pending_reads == 0u ||
      max_pending_reads > M3_NAMESPACE_RAFT_MAX_PENDING_READS ||
      max_pending_reads > SIZE_MAX / sizeof(m3_namespace_pending_read_v1_t)) {
    return TURBO_EINVAL;
  }
  adapter = (m3_namespace_raft_adapter_v1_t *)calloc(1u, sizeof(*adapter));
  if (!adapter) {
    return TURBO_ENOMEM;
  }
  adapter->pending = (m3_namespace_pending_read_v1_t *)calloc(
      max_pending_reads, sizeof(*adapter->pending));
  if (!adapter->pending) {
    free(adapter);
    return TURBO_ENOMEM;
  }
  adapter->store = store;
  adapter->pending_capacity = max_pending_reads;
  adapter->open = 1u;
  *out_adapter = adapter;
  return TURBO_OK;
}

void m3_namespace_raft_adapter_destroy_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  if (!adapter) {
    return;
  }
  if (adapter->pending) {
    memset(adapter->pending, 0,
           adapter->pending_capacity * sizeof(*adapter->pending));
    free(adapter->pending);
  }
  memset(adapter, 0, sizeof(*adapter));
  free(adapter);
}

tr_raft_state_machine_t m3_namespace_raft_state_machine_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  tr_raft_state_machine_t state_machine;

  memset(&state_machine, 0, sizeof(state_machine));
  if (adapter && adapter->open) {
    state_machine.context = adapter;
    state_machine.apply_batch = apply_batch;
  }
  return state_machine;
}

int m3_namespace_raft_adapter_bind_service_v1(
    m3_namespace_raft_adapter_v1_t *adapter, tr_raft_service_t *service) {
  if (!adapter || !adapter->open || !service ||
      (adapter->service && adapter->service != service)) {
    return TURBO_EINVAL;
  }
  adapter->service = service;
  return TURBO_OK;
}

static m3_namespace_pending_read_v1_t *find_pending_by_context(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t context_id) {
  for (size_t i = 0u; i < adapter->pending_capacity; ++i) {
    if (adapter->pending[i].active &&
        adapter->pending[i].context_id == context_id) {
      return &adapter->pending[i];
    }
  }
  return NULL;
}

static uint64_t allocate_context_id(m3_namespace_raft_adapter_v1_t *adapter) {
  for (size_t attempt = 0u; attempt <= adapter->pending_count; ++attempt) {
    uint64_t context_id;

    adapter->next_read_sequence =
        (adapter->next_read_sequence + 1u) & READ_CONTEXT_SEQUENCE_MASK;
    if (adapter->next_read_sequence == 0u) {
      adapter->next_read_sequence = 1u;
    }
    context_id = READ_CONTEXT_PREFIX | adapter->next_read_sequence;
    if (!find_pending_by_context(adapter, context_id)) {
      return context_id;
    }
  }
  return 0u;
}

static m3_namespace_lookup_result_t lookup_start(
    void *context, const m3_namespace_lookup_request_v1_t *request,
    m3_namespace_lookup_complete_cb complete_cb, void *user_data) {
  m3_namespace_raft_adapter_v1_t *adapter =
      (m3_namespace_raft_adapter_v1_t *)context;
  m3_namespace_pending_read_v1_t *slot = NULL;
  size_t key_size;
  int result;

  if (!adapter || !adapter->open || !adapter->service || !request ||
      !complete_cb || !request->bucket || request->bucket_size == 0u ||
      !request->object_key || request->object_key_size == 0u ||
      !request->require_linearizable ||
      request->bucket_size > SIZE_MAX - request->object_key_size) {
    return M3_NAMESPACE_LOOKUP_INVALID_ARG;
  }
  key_size = request->bucket_size + request->object_key_size;
  if (key_size > TR_RAFT_MAX_ENTRY_BYTES) {
    return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  }
  for (size_t i = 0u; i < adapter->pending_capacity; ++i) {
    if (!adapter->pending[i].active) {
      slot = &adapter->pending[i];
      break;
    }
  }
  if (!slot) {
    return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  }

  slot->context_id = allocate_context_id(adapter);
  if (slot->context_id == 0u) {
    return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
  }
  slot->active = 1u;
  memcpy(slot->tenant_id, request->tenant_id, sizeof(slot->tenant_id));
  memcpy(slot->key_bytes, request->bucket, request->bucket_size);
  memcpy(slot->key_bytes + request->bucket_size, request->object_key,
         request->object_key_size);
  slot->bucket_size = request->bucket_size;
  slot->object_key_size = request->object_key_size;
  slot->complete_cb = complete_cb;
  slot->user_data = user_data;
  ++adapter->pending_count;

  result = tr_raft_service_read_index(adapter->service, slot->context_id);
  if (result != TURBO_OK) {
    memset(slot, 0, sizeof(*slot));
    --adapter->pending_count;
    return result == TURBO_EINVAL ? M3_NAMESPACE_LOOKUP_INVALID_ARG
                                 : M3_NAMESPACE_LOOKUP_UNAVAILABLE;
  }
  return M3_NAMESPACE_LOOKUP_OK;
}

m3_namespace_lookup_adapter_v1_t m3_namespace_raft_lookup_adapter_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  m3_namespace_lookup_adapter_v1_t lookup;

  memset(&lookup, 0, sizeof(lookup));
  if (adapter && adapter->open) {
    lookup.context = adapter;
    lookup.start = lookup_start;
  }
  return lookup;
}

typedef struct {
  m3_namespace_raft_adapter_v1_t *adapter;
  m3_namespace_pending_read_v1_t *pending;
  uint8_t called;
} lookup_bridge_v1_t;

static void complete_linearizable_lookup(
    m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *user_data) {
  lookup_bridge_v1_t *bridge = (lookup_bridge_v1_t *)user_data;
  m3_namespace_lookup_complete_cb complete_cb = bridge->pending->complete_cb;
  void *complete_user_data = bridge->pending->user_data;

  bridge->called = 1u;
  memset(bridge->pending, 0, sizeof(*bridge->pending));
  --bridge->adapter->pending_count;
  complete_cb(result, response, complete_user_data);
}

int m3_namespace_raft_adapter_poll_v1(
    m3_namespace_raft_adapter_v1_t *adapter, size_t *out_completed) {
  size_t completed = 0u;

  if (!out_completed) {
    return TURBO_EINVAL;
  }
  *out_completed = 0u;
  if (!adapter || !adapter->open || !adapter->service || !adapter->store) {
    return TURBO_EINVAL;
  }
  for (;;) {
    tr_raft_read_state_t read_state;
    m3_namespace_pending_read_v1_t *pending;
    m3_namespace_lookup_request_v1_t request;
    lookup_bridge_v1_t bridge;
    m3_namespace_lookup_result_t lookup_result;
    m3_namespace_lookup_complete_cb failed_cb;
    void *failed_user_data;
    int result = tr_raft_service_take_read_state(adapter->service, &read_state);

    if (result == TURBO_ENOENT) {
      *out_completed = completed;
      return TURBO_OK;
    }
    if (result != TURBO_OK) {
      return result;
    }
    pending = find_pending_by_context(adapter, read_state.context_id);
    if (!pending) {
      return TURBO_EPROTO;
    }

    memset(&request, 0, sizeof(request));
    memcpy(request.tenant_id, pending->tenant_id, sizeof(request.tenant_id));
    request.bucket = pending->key_bytes;
    request.bucket_size = pending->bucket_size;
    request.object_key = pending->key_bytes + pending->bucket_size;
    request.object_key_size = pending->object_key_size;
    request.require_linearizable = 1u;
    bridge.adapter = adapter;
    bridge.pending = pending;
    bridge.called = 0u;
    lookup_result = m3_namespace_local_store_lookup_at_least_v1(
        adapter->store, read_state.index, &request, complete_linearizable_lookup, &bridge);
    if (lookup_result != M3_NAMESPACE_LOOKUP_OK) {
      failed_cb = pending->complete_cb;
      failed_user_data = pending->user_data;
      memset(pending, 0, sizeof(*pending));
      --adapter->pending_count;
      failed_cb(lookup_result, NULL, failed_user_data);
    } else if (!bridge.called) {
      return TURBO_EPROTO;
    }
    ++completed;
  }
}

int m3_namespace_raft_propose_v1(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command,
    tr_raft_operation_status_t *out_receipt) {
  uint8_t bytes[TR_RAFT_MAX_ENTRY_BYTES];
  size_t size = 0u;
  tr_raft_proposal_t proposal;
  int result;

  if (!adapter || !adapter->open || !adapter->service || command_id == 0u ||
      !out_receipt) {
    return TURBO_EINVAL;
  }
  result = m3_namespace_raft_command_encode_v1(command, bytes, sizeof(bytes),
                                               &size);
  if (result != SALTS_OK) {
    return TURBO_EINVAL;
  }
  proposal.command_id = command_id;
  proposal.data = bytes;
  proposal.data_length = size;
  return tr_raft_service_propose_with_receipt(adapter->service, &proposal,
                                              out_receipt);
}
