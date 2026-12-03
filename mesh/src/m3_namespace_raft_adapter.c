#include "m3_namespace_raft_adapter.h"

#include <core/error_codes.h>
#include <crypto/sha256.h>

#include <stdlib.h>
#include <string.h>

_Static_assert(M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES <= TR_RAFT_MAX_ENTRY_BYTES,
               "Raft entries must hold a complete M3NS v1 command");

struct m3_namespace_raft_adapter_s {
  tr_raft_service_t *service;
  tr_raft_wal_storage_t *wal;
  tr_raft_index_t snapshot_entry_threshold;
  m3_namespace_read_index_v1_t reads;
  uint64_t last_read_id, previous_batch_last_id;
  uint8_t closing;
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

static int read_image(const tr_raft_snapshot_source_t *source, uint8_t *bytes, size_t size) {
  for (size_t offset = 0u; offset < size;) {
    size_t count = 0u;
    const size_t remaining = size - offset;
    const int result = source->read_at(source->context, offset, bytes + offset, remaining, &count);
    if (result != SALTS_OK)
      return result;
    if (!count || count > remaining)
      return SALTS_EPROTO;
    offset += count;
  }
  return SALTS_OK;
}

int m3_namespace_raft_provide_checkpoint_v1(void *context, tr_raft_index_t index,
    tr_raft_term_t term, tr_raft_snapshot_point_t *out_point, uint8_t *buffer,
    size_t capacity, size_t *out_size) {
  m3_namespace_raft_adapter_v1_t *adapter = context;
  if (out_point) *out_point = (tr_raft_snapshot_point_t){0};
  if (out_size) *out_size = 0u;
  if (!adapter || adapter->closing || !adapter->wal || !index || !term ||
      !out_point || !buffer || !out_size)
    return SALTS_EINVAL;
  tr_raft_wal_recovery_t recovery = {0};
  int result = tr_raft_wal_storage_load(adapter->wal, &recovery);
  if (result != SALTS_OK)
    goto finish;
  if (index != recovery.snapshot_index || term != recovery.snapshot_term) {
    result = SALTS_ENOENT;
    goto finish;
  }
  if (!recovery.has_snapshot_configuration || !recovery.snapshot_source.read_at ||
      recovery.snapshot_source.size != recovery.snapshot_size) {
    result = SALTS_EPROTO;
    goto finish;
  }
  if (recovery.snapshot_size > capacity) {
    result = SALTS_ENOSPC;
    goto finish;
  }
  result = read_image(&recovery.snapshot_source, buffer, (size_t)recovery.snapshot_size);
  if (result == SALTS_OK) {
    *out_point = (tr_raft_snapshot_point_t){index, term, recovery.snapshot_configuration};
    *out_size = (size_t)recovery.snapshot_size;
  }
finish:
  tr_raft_wal_recovery_destroy(&recovery);
  return result;
}

static int restore_checkpoint(m3_namespace_local_store_v1_t *store,
    const tr_raft_wal_recovery_t *recovery) {
  const tr_raft_snapshot_source_t *source = &recovery->snapshot_source;
  if (!recovery->snapshot_term || recovery->snapshot_term > recovery->term ||
      recovery->snapshot_index > recovery->commit_index ||
      !source->read_at || source->size != recovery->snapshot_size ||
      !m3_namespace_local_store_snapshot_size_valid_v1(store, source->size))
    return SALTS_EPROTO;

  const size_t size = (size_t)source->size;
  uint8_t *bytes = malloc(size);
  if (!bytes)
    return SALTS_ENOMEM;

  int result = read_image(source, bytes, size);
  if (result == SALTS_OK) {
    result = map_store_result(m3_namespace_local_store_restore_snapshot_v1(
        store, recovery->snapshot_index, bytes, size));
  }
  free(bytes);
  return result;
}

static void configure_replay(const tr_raft_wal_recovery_t *recovery, tr_raft_core_config_t *core) {
  core->initial_configuration = recovery->has_snapshot_configuration
      ? &recovery->snapshot_configuration : NULL;
  core->initial_term = recovery->term;
  core->initial_vote = recovery->voted_for;
  core->initial_last_log_index = recovery->snapshot_index;
  core->initial_last_log_term = recovery->snapshot_term;
  /* WAL recovery may allocate a buffer even when Raft requires a NULL entry pointer. */
  core->initial_log_entries = recovery->entry_count ? recovery->entries : NULL;
  core->initial_log_entry_count = recovery->entry_count;
  core->initial_commit_index = recovery->commit_index;
  core->initial_applied_index = recovery->snapshot_index;
}

int m3_namespace_raft_restore_wal_v1(m3_namespace_local_store_v1_t *store,
    const tr_raft_wal_recovery_t *recovery, tr_raft_core_config_t *core) {
  if (!store || !store->open || store->count || store->applied_index || !recovery || !core)
    return SALTS_EINVAL;
  if (recovery->entry_count && !recovery->entries)
    return SALTS_EPROTO;
  if (recovery->snapshot_index) {
    const int result = restore_checkpoint(store, recovery);
    if (result != SALTS_OK)
      return result;
  } else if (recovery->snapshot_term || recovery->snapshot_size ||
             recovery->snapshot_source.size || recovery->has_snapshot_configuration) {
    return SALTS_EPROTO;
  }
  configure_replay(recovery, core);
  return SALTS_OK;
}

static int apply_batch(void *context, const tr_raft_entry_t *entries,
                       size_t entry_count) {
  m3_namespace_raft_adapter_v1_t *adapter =
      (m3_namespace_raft_adapter_v1_t *)context;

  if (!adapter || !adapter->reads.store || adapter->closing ||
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
  tr_raft_service_status_t status;
  if (tr_raft_service_status(adapter->service, &status) != SALTS_OK)
    return M3_NAMESPACE_LOOKUP_UNAVAILABLE;
  const int result = tr_raft_service_read_index(adapter->service, request_id);
  if (result == SALTS_OK) {
    /* When the core starts a fresh batch, older IDs can only be in the
     * service's confirmed queue or have been discarded on step-down. */
    if (!status.core.pending_read_count)
      adapter->previous_batch_last_id = adapter->last_read_id;
    adapter->last_read_id = request_id;
    return M3_NAMESPACE_LOOKUP_OK;
  }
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

int m3_namespace_raft_adapter_close_v1(m3_namespace_raft_adapter_v1_t **owner) {
  if (!owner)
    return SALTS_EINVAL;
  m3_namespace_raft_adapter_v1_t *adapter = *owner;
  if (!adapter)
    return SALTS_OK;
  if (adapter->closing)
    return SALTS_EBUSY;
  adapter->closing = 1u;
  int result = m3_namespace_read_index_close_v1(&adapter->reads);
  if (result != SALTS_OK) {
    adapter->closing = 0u;
    return result;
  }
  *owner = NULL;
  if (adapter->wal) {
    tr_raft_service_destroy(adapter->service);
    result = tr_raft_wal_storage_close(adapter->wal);
  }
  free(adapter);
  return result;
}

void m3_namespace_raft_adapter_destroy_v1(m3_namespace_raft_adapter_v1_t *adapter) {
  (void)m3_namespace_raft_adapter_close_v1(&adapter);
}

static int create_checkpoint(void *context, tr_raft_index_t applied_index,
    uint8_t *buffer, size_t capacity, size_t *out_size) {
  const m3_namespace_raft_adapter_v1_t *adapter = context;
  /* Raft applies membership records internally. Its snapshot point covers
   * every preceding application callback as well as those records. */
  m3_namespace_local_store_v1_t view = *adapter->reads.store;
  if (view.applied_index > applied_index)
    return SALTS_EPROTO;
  view.applied_index = applied_index;
  const m3_namespace_local_result_t result =
      m3_namespace_local_store_write_snapshot_v1(&view, buffer, capacity, out_size);
  return result == M3_NAMESPACE_LOCAL_RESOURCE_EXHAUSTED ? SALTS_ENOSPC : map_store_result(result);
}

static int store_checkpoint(void *context, tr_raft_index_t index, tr_raft_term_t term,
    const tr_raft_conf_t *membership, const uint8_t *bytes, size_t size) {
  m3_namespace_raft_adapter_v1_t *adapter = context;
  /* TurboRaft 0.3.2 deletes the previous image even when its snapshot
   * record remains in a live segment alongside a retained log suffix. */
  tr_raft_service_status_t status;
  int result = tr_raft_service_status(adapter->service, &status);
  if (result != SALTS_OK) return result;
  if (status.core.log_base_index && index < status.core.last_log_index)
    return SALTS_ENOTSUP;
  result = tr_raft_wal_storage_store_snapshot(
      adapter->wal, index, term, membership, bytes, size);
  if (result == SALTS_OK)
    adapter->reads.store->applied_index = index;
  return result;
}

static bool same_membership(const tr_raft_conf_t *a, const tr_raft_conf_t *b) {
  if (a->phase != b->phase || a->transition_id != b->transition_id ||
      a->member_count != b->member_count)
    return false;
  for (size_t i = 0u; i < a->member_count; ++i)
    if (a->members[i].node_id != b->members[i].node_id || a->members[i].roles != b->members[i].roles)
      return false;
  return true;
}

static int verify_duplicate(const tr_raft_wal_recovery_t *recovery,
    const m3_namespace_raft_peer_checkpoint_v1_t *peer) {
  uint8_t digest[SALTS_CRYPTO_SHA256_DIGEST_SIZE];
  if (peer->point.term != recovery->snapshot_term || peer->size != recovery->snapshot_size ||
      !same_membership(&peer->point.configuration, &recovery->snapshot_configuration))
    return SALTS_EPROTO;
  if (salts_crypto_sha256(peer->bytes, peer->size, digest) != SALTS_CRYPTO_OK)
    return SALTS_EIO;
  return memcmp(digest, recovery->snapshot_source.digest, sizeof(digest)) ? SALTS_EPROTO : SALTS_OK;
}

static int acknowledge_term(tr_raft_wal_storage_t *wal, tr_raft_wal_recovery_t *recovery,
    tr_raft_term_t leader_term) {
  if (leader_term == recovery->term)
    return SALTS_OK;
  /* A later term can send the same checkpoint after a lost ACK. Persist
   * the term and clear the prior vote before acknowledging that leader. */
  tr_raft_storage_t storage;
  int result = tr_raft_wal_storage_bind(wal, &storage);
  if (result != SALTS_OK) return result;
  result = storage.begin(storage.context);
  if (result != SALTS_OK) return result;
  result = storage.write_hard_state(storage.context, leader_term, 0u);
  if (result != SALTS_OK) {
    const int rollback = storage.rollback(storage.context);
    return rollback == SALTS_OK ? result : rollback;
  }
  result = storage.commit(storage.context);
  if (result == SALTS_OK) {
    recovery->term = leader_term;
    recovery->voted_for = 0u;
  }
  return result;
}

static uint8_t member_roles(const tr_raft_conf_t *membership, tr_raft_node_id_t id) {
  for (size_t i = 0u; i < membership->member_count; ++i)
    if (membership->members[i].node_id == id)
      return membership->members[i].roles;
  return 0u;
}

static int recover_peer(tr_raft_wal_storage_t *wal, tr_raft_wal_recovery_t *recovery,
    m3_namespace_local_store_v1_t *staged, tr_raft_core_config_t *core,
    const m3_namespace_raft_peer_checkpoint_v1_t *peer) {
  const tr_raft_snapshot_point_t *point = &peer->point;
  if (!point->index || !point->term || peer->leader_term < point->term ||
      peer->leader_term < recovery->term || point->index < recovery->snapshot_index ||
      tr_raft_conf_validate(&point->configuration) != SALTS_OK)
    return SALTS_EPROTO;
  const uint8_t self = member_roles(&point->configuration, core->self_id);
  const uint8_t voter = TR_RAFT_CONF_OLD_VOTER | TR_RAFT_CONF_NEW_VOTER;
  if (!self)
    return SALTS_EPROTO;
  if (peer->leader_term == recovery->term && recovery->voted_for &&
      (!(self & voter) || !(member_roles(&point->configuration, recovery->voted_for) & voter)))
    return SALTS_EPROTO;

  const bool duplicate = point->index == recovery->snapshot_index;
  if (!duplicate && point->index <= recovery->commit_index) {
    /* The durable log already covers this transfer. Replay our committed
     * suffix, even if more entries committed while the checkpoint was in flight. */
    const uint64_t offset = point->index - recovery->snapshot_index - 1u;
    if (offset >= recovery->entry_count || recovery->entries[offset].term != point->term)
      return SALTS_EPROTO;
    const int result = acknowledge_term(wal, recovery, peer->leader_term);
    return result == SALTS_OK ? m3_namespace_raft_restore_wal_v1(staged, recovery, core) : result;
  }
  int result = map_store_result(m3_namespace_local_store_restore_snapshot_v1(
      staged, point->index, peer->bytes, peer->size));
  if (result != SALTS_OK) return result;
  if (duplicate) {
    result = verify_duplicate(recovery, peer);
    if (result == SALTS_OK)
      result = acknowledge_term(wal, recovery, peer->leader_term);
  } else {
    /* A matching entry past the commit retains the entries after it. A
     * conflicting or newer remote checkpoint replaces the entire suffix. */
    const uint64_t covered = point->index - recovery->snapshot_index;
    if (recovery->snapshot_index && covered < recovery->entry_count &&
        recovery->entries[covered - 1u].term == point->term)
      return SALTS_ENOTSUP;
    result = tr_raft_wal_storage_install_snapshot(wal, peer->leader_term, point->index,
        point->term, &point->configuration, peer->bytes, peer->size);
    if (result != SALTS_OK) return result;
    tr_raft_wal_recovery_destroy(recovery);
    result = tr_raft_wal_storage_load(wal, recovery);
  }
  if (result == SALTS_OK)
    configure_replay(recovery, core);
  return result;
}

static int open_wal(
    const m3_namespace_raft_wal_config_v1_t *config, m3_namespace_local_store_v1_t *store,
    const m3_namespace_raft_peer_checkpoint_v1_t *peer,
    m3_namespace_raft_adapter_v1_t **out_adapter) {
  if (!out_adapter)
    return SALTS_EINVAL;
  *out_adapter = NULL;
  if (!config || !store || !store->open || store->count || store->applied_index)
    return SALTS_EINVAL;
  if (config->snapshot_entry_threshold > config->wal.max_log_entries)
    return SALTS_EINVAL;
  const uint64_t wal_limit = config->wal.max_snapshot_bytes
      ? config->wal.max_snapshot_bytes : TR_RAFT_WAL_DEFAULT_MAX_SNAPSHOT_BYTES;
  if (peer && peer->size > wal_limit)
    return SALTS_ERANGE;

  m3_namespace_local_store_v1_t staged = {0};
  m3_namespace_raft_adapter_v1_t *adapter = NULL;
  tr_raft_wal_recovery_t recovery = {0};
  tr_raft_service_config_t service = {.core = config->core, .transport = config->transport};
  int result = map_store_result(m3_namespace_local_store_init_v1(&staged,
      store->capacity, store->max_bucket_bytes, store->max_object_key_bytes,
      store->max_manifest_bytes, store->max_object_bytes, store->max_chunks));
  if (result != SALTS_OK)
    return result;

  result = m3_namespace_raft_adapter_create_v1(&staged, config->max_pending_reads, &adapter);
  if (result != SALTS_OK)
    goto finish;
  result = tr_raft_wal_storage_open(&config->wal, &adapter->wal);
  if (result != SALTS_OK)
    goto finish;
  result = tr_raft_wal_storage_load(adapter->wal, &recovery);
  if (result != SALTS_OK)
    goto finish;
  result = peer ? recover_peer(adapter->wal, &recovery, &staged, &service.core, peer)
                : m3_namespace_raft_restore_wal_v1(&staged, &recovery, &service.core);
  if (result != SALTS_OK)
    goto finish;
  result = tr_raft_wal_storage_bind(adapter->wal, &service.storage);
  if (result != SALTS_OK)
    goto finish;
  service.state_machine = m3_namespace_raft_state_machine_v1(adapter);
  if (config->snapshot_entry_threshold) {
    adapter->snapshot_entry_threshold = config->snapshot_entry_threshold;
    const size_t namespace_limit = m3_namespace_local_store_snapshot_limit_v1(store);
    service.snapshot_policy = (tr_raft_snapshot_policy_t){
        .applied_entry_threshold = config->snapshot_entry_threshold,
        .max_snapshot_bytes = wal_limit,
        .max_buffered_snapshot_bytes = namespace_limit < wal_limit ? namespace_limit : wal_limit,
        .create = create_checkpoint, .create_context = adapter,
        .store = store_checkpoint, .store_context = adapter};
  }
  result = tr_raft_service_create(&service, &adapter->service);
  if (result != SALTS_OK)
    goto finish;
  result = tr_raft_service_poll(adapter->service);
  if (result != SALTS_OK)
    goto finish;
  tr_raft_service_status_t status;
  result = tr_raft_service_status(adapter->service, &status);
  if (result != SALTS_OK)
    goto finish;
  if (status.faulted || status.core.applied_index < staged.applied_index)
    result = SALTS_EPROTO;
  else if (status.core.applied_index < recovery.commit_index)
    result = SALTS_EBUSY;
  else
    /* Configuration entries do not invoke the namespace replay callback. */
    staged.applied_index = status.core.applied_index;

finish:
  tr_raft_wal_recovery_destroy(&recovery);
  if (result != SALTS_OK) {
    (void)m3_namespace_raft_adapter_close_v1(&adapter);
    m3_namespace_local_store_destroy_v1(&staged);
    return result;
  }

  /* Move the recovered entries into the caller's stable store address. */
  m3_namespace_local_store_destroy_v1(store);
  *store = staged;
  adapter->reads.store = store;
  *out_adapter = adapter;
  return SALTS_OK;
}

int m3_namespace_raft_adapter_open_wal_v1(
    const m3_namespace_raft_wal_config_v1_t *config, m3_namespace_local_store_v1_t *store,
    m3_namespace_raft_adapter_v1_t **out_adapter) {
  return open_wal(config, store, NULL, out_adapter);
}

int m3_namespace_raft_adapter_open_peer_checkpoint_v1(
    const m3_namespace_raft_wal_config_v1_t *config, m3_namespace_local_store_v1_t *store,
    const m3_namespace_raft_peer_checkpoint_v1_t *checkpoint,
    m3_namespace_raft_adapter_v1_t **out_adapter) {
  if (!checkpoint || !checkpoint->bytes) {
    if (out_adapter) *out_adapter = NULL;
    return SALTS_EINVAL;
  }
  return open_wal(config, store, checkpoint, out_adapter);
}

const m3_namespace_local_store_v1_t *m3_namespace_raft_wal_store_v1(
    const m3_namespace_raft_adapter_v1_t *adapter) {
  return adapter && adapter->wal && !adapter->closing ? adapter->reads.store : NULL;
}

tr_raft_service_t *m3_namespace_raft_adapter_service_v1(m3_namespace_raft_adapter_v1_t *adapter) {
  return adapter && !adapter->closing ? adapter->service : NULL;
}

tr_raft_state_machine_t m3_namespace_raft_state_machine_v1(
    m3_namespace_raft_adapter_v1_t *adapter) {
  tr_raft_state_machine_t state_machine;

  memset(&state_machine, 0, sizeof(state_machine));
  if (adapter && adapter->reads.store && !adapter->closing) {
    state_machine.context = adapter;
    state_machine.apply_batch = apply_batch;
  }
  return state_machine;
}

int m3_namespace_raft_adapter_bind_service_v1(
    m3_namespace_raft_adapter_v1_t *adapter, tr_raft_service_t *service) {
  if (!adapter || !adapter->reads.store || adapter->closing || !service ||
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

static int retire_reads(m3_namespace_raft_adapter_v1_t *adapter,
    uint64_t through, size_t *out_completed) {
  if (!through) return SALTS_OK;
  /* Callbacks may have submitted a newer batch while confirmations drained. */
  if (adapter->last_read_id == through) adapter->last_read_id = 0u;
  if (adapter->previous_batch_last_id <= through) adapter->previous_batch_last_id = 0u;
  size_t retired = 0u;
  const int result = m3_namespace_read_index_retire_through_v1(&adapter->reads, through, &retired);
  *out_completed += retired;
  return result;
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

  tr_raft_service_status_t status;
  result = tr_raft_service_status(adapter->service, &status);
  if (result != SALTS_OK) return result;
  /* Capture both queues before callbacks can submit more reads. Raft drops
   * unconfirmed IDs on step-down but keeps already confirmed results. */
  const uint64_t retire_through = status.core.pending_read_count
      ? adapter->previous_batch_last_id : adapter->last_read_id;
  const bool confirmations_fit = status.completed_read_count <= adapter->reads.capacity;
  int take_result = SALTS_OK;
  for (size_t i = 0u; i < adapter->reads.capacity; ++i) {
    tr_raft_read_state_t read_state;
    take_result = tr_raft_service_take_read_state(adapter->service, &read_state);
    if (take_result != SALTS_OK) break;
    /* take_read_state also waits for local apply. The WAL service invokes
     * this store's apply_batch for every namespace entry, so a trailing
     * configuration change can advance the fence without changing a name. */
    if (adapter->wal && adapter->reads.store->applied_index < read_state.index)
      adapter->reads.store->applied_index = read_state.index;
    result = m3_namespace_read_index_complete_v1(&adapter->reads, read_state.context_id,
        read_state.index);
    if (result == SALTS_ENOENT) continue;
    if (result != SALTS_OK) return SALTS_EPROTO;
    ++*out_completed;
  }
  if (adapter->last_read_id) {
    /* A callback or a transport operation inside take_read_state can fault
     * the service during this poll. Even queued proofs are then inaccessible. */
    result = tr_raft_service_status(adapter->service, &status);
    if (result != SALTS_OK) return result;
    if (status.faulted) {
      result = retire_reads(adapter, adapter->last_read_id, out_completed);
      if (result != SALTS_OK) return result;
      return take_result == SALTS_OK || take_result == SALTS_ENOENT || take_result == SALTS_EBUSY
          ? SALTS_EPROTO : take_result;
    }
  }
  if (take_result == SALTS_EBUSY) return SALTS_OK;
  if (take_result != SALTS_OK && take_result != SALTS_ENOENT) return take_result;
  /* A prior confirmation beyond this poll's limit still owns its callback. */
  return confirmations_fit ? retire_reads(adapter, retire_through, out_completed) : SALTS_OK;
}

static int validate_proposal_batch(m3_namespace_local_store_v1_t *store,
    const m3_namespace_committed_change_v1_t *changes, size_t count,
    const m3_namespace_lookup_response_v1_t *base) {
  if (!base)
    return map_store_result(m3_namespace_local_store_validate_batch_v1(store, changes, count));
  const m3_namespace_local_result_t result =
      m3_namespace_local_store_validate_repair_v1(store, changes, count, base);
  if (result == M3_NAMESPACE_LOCAL_CONFLICT || result == M3_NAMESPACE_LOCAL_NOT_FOUND)
    return SALTS_EBUSY;
  return map_store_result(result);
}

static int validate_after_pending(m3_namespace_local_store_v1_t *store,
    const tr_raft_status_t *core, const tr_raft_wal_recovery_t *wal,
    const m3_namespace_committed_change_v1_t *candidate,
    const m3_namespace_lookup_response_v1_t *base) {
  if (wal->snapshot_index > core->applied_index || wal->commit_index != core->commit_index ||
      core->last_log_index - wal->snapshot_index != wal->entry_count || !wal->entries)
    return SALTS_EPROTO;
  const size_t first = (size_t)(core->applied_index - wal->snapshot_index);
  const size_t pending = wal->entry_count - first;
  if (pending >= SIZE_MAX / sizeof(*candidate))
    return SALTS_ENOMEM;
  m3_namespace_committed_change_v1_t *changes = malloc((pending + 1u) * sizeof(*changes));
  if (!changes)
    return SALTS_ENOMEM;
  size_t count = 0u;
  int result = SALTS_OK;
  for (size_t i = first; i < wal->entry_count; ++i) {
    const tr_raft_entry_t *entry = &wal->entries[i];
    /* TurboRaft applies its zero-command-ID membership entries outside the namespace. */
    if (!entry->command_id)
      continue;
    result = m3_namespace_raft_command_decode_v1(entry->data, entry->data_length, &changes[count].change);
    if (result != SALTS_OK)
      break;
    changes[count++].index = entry->index;
  }
  if (result == SALTS_OK) {
    changes[count++] = *candidate;
    result = validate_proposal_batch(store, changes, count, base);
  }
  free(changes);
  return result;
}

static int validate_wal_proposal(m3_namespace_raft_adapter_v1_t *adapter,
    const m3_namespace_raft_command_v1_t *command, const m3_namespace_lookup_response_v1_t *base) {
  tr_raft_service_status_t status;
  int result = tr_raft_service_status(adapter->service, &status);
  if (result != SALTS_OK) return result;
  /* Ordinary writes delegate these rejections to the service. A conditional
   * repair can only reach submission after its base has been checked. */
  if (status.core.role != TR_RAFT_LEADER || status.faulted || status.backup_prepared ||
      status.core.leadership_transfer_target) {
    if (!base) return SALTS_OK;
    return status.faulted ? SALTS_EPROTO : SALTS_EBUSY;
  }
  if (status.core.applied_index > status.core.last_log_index ||
      adapter->reads.store->applied_index > status.core.applied_index)
    return SALTS_EPROTO;
  if (base && base->applied_index > status.core.applied_index)
    return SALTS_EBUSY;
  if (status.core.last_log_index == UINT64_MAX)
    return SALTS_ENOSPC;
  /* Give the current-term batch a chance to commit at its snapshot boundary.
   * A new leader still needs its first current-term write to commit older entries. */
  if (adapter->snapshot_entry_threshold && status.core.applied_index < status.core.last_log_index &&
      status.core.last_log_term == status.core.term &&
      status.core.last_log_index - status.core.log_base_index >= adapter->snapshot_entry_threshold)
    return SALTS_EBUSY;
  const m3_namespace_committed_change_v1_t next = {
      .index = status.core.last_log_index + 1u, .change = *command};
  if (status.core.applied_index == status.core.last_log_index)
    return validate_proposal_batch(adapter->reads.store, &next, 1u, base);

  tr_raft_wal_recovery_t wal = {0};
  result = tr_raft_wal_storage_load(adapter->wal, &wal);
  if (result == SALTS_OK)
    result = validate_after_pending(adapter->reads.store, &status.core, &wal, &next, base);
  tr_raft_wal_recovery_destroy(&wal);
  return result;
}

static int propose_namespace_change(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command, const m3_namespace_lookup_response_v1_t *base,
    tr_raft_operation_status_t *out_receipt) {
  uint8_t bytes[TR_RAFT_MAX_ENTRY_BYTES];
  size_t size = 0u;
  tr_raft_proposal_t proposal;
  int result;

  if (!adapter || !adapter->service || adapter->closing || command_id == 0u ||
      !out_receipt) {
    return SALTS_EINVAL;
  }
  result = m3_namespace_raft_command_encode_v1(command, bytes, sizeof(bytes),
                                               &size);
  if (result != SALTS_OK) {
    return SALTS_EINVAL;
  }
  if (adapter->wal) {
    result = validate_wal_proposal(adapter, command, base);
    if (result != SALTS_OK) return result;
  }
  proposal.command_id = command_id;
  proposal.data = bytes;
  proposal.data_length = size;
  return tr_raft_service_propose_with_receipt(adapter->service, &proposal,
                                              out_receipt);
}

int m3_namespace_raft_propose_v1(m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command, tr_raft_operation_status_t *out_receipt) {
  return propose_namespace_change(adapter, command_id, command, NULL, out_receipt);
}

static int append_placement(m3_object_manifest_v2_t *manifest,
    const m3_object_manifest_placement_v1_t *placement, m3_object_manifest_placement_v1_t **added) {
  if (placement->chunk_index >= manifest->chunk_count)
    return SALTS_EINVAL;
  for (size_t i = 0u; i < manifest->placement_count; ++i) {
    const m3_object_manifest_placement_v1_t *existing = &manifest->placements[i];
    if (existing->chunk_index == placement->chunk_index &&
        memcmp(existing->store_node_id, placement->store_node_id, sizeof(existing->store_node_id)) == 0)
      return memcmp(existing->receipt_digest, placement->receipt_digest,
          sizeof(existing->receipt_digest)) == 0 ? SALTS_OK : SALTS_EINVAL;
  }
  /* The decoded input fits in one bounded Raft entry. */
  const size_t count = manifest->placement_count + 1u;
  m3_object_manifest_placement_v1_t *records = malloc(count * sizeof(*records));
  if (!records) return SALTS_ENOMEM;
  if (manifest->placement_count)
    memcpy(records, manifest->placements, manifest->placement_count * sizeof(*records));
  records[manifest->placement_count] = *placement;
  *added = records;
  manifest->placements = records;
  manifest->placement_count = count;
  return SALTS_OK;
}

int m3_namespace_raft_propose_placement_v1(m3_namespace_raft_adapter_v1_t *adapter,
    uint64_t command_id, const m3_namespace_lookup_request_v1_t *name,
    const m3_namespace_lookup_response_v1_t *base,
    const m3_object_manifest_placement_v1_t *placement, tr_raft_operation_status_t *out_receipt) {
  if (!out_receipt) return SALTS_EINVAL;
  *out_receipt = (tr_raft_operation_status_t){0};
  const m3_namespace_local_store_v1_t *store = m3_namespace_raft_wal_store_v1(adapter);
  if (!store || !command_id || !name || !name->bucket || !name->bucket_size ||
      !name->object_key || !name->object_key_size || !base || !base->linearizable ||
      !base->applied_index || !base->manifest_bytes || !base->manifest_size || !placement)
    return SALTS_EINVAL;
  if (base->manifest_size > M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES ||
      base->manifest_size > store->max_manifest_bytes)
    return SALTS_EMSGSIZE;
  m3_object_manifest_owned_v2_t decoded = {0};
  m3_object_manifest_result_t codec = m3_object_manifest_decode_v2(base->manifest_bytes,
      base->manifest_size, store->max_object_bytes, store->max_chunks, SIZE_MAX, &decoded);
  if (codec == M3_OBJECT_MANIFEST_CRYPTO_FAILED) return SALTS_EIO;
  if (codec != M3_OBJECT_MANIFEST_OK)
    return codec == M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED ? SALTS_ENOMEM : SALTS_EPROTO;

  m3_object_manifest_v2_t updated = decoded.manifest;
  m3_object_manifest_placement_v1_t *records = NULL;
  int result = append_placement(&updated, placement, &records);
  uint8_t *encoded = NULL;
  size_t size = 0u;
  if (result != SALTS_OK) goto done;
  const size_t manifest_size = m3_object_manifest_encoded_size_v2(updated.chunk_count, updated.placement_count);
  size_t frame_size = 0u;
  if (!manifest_size || manifest_size > store->max_manifest_bytes ||
      m3_namespace_raft_frame_size_v1(name->bucket_size, name->object_key_size, manifest_size,
          &frame_size) != SALTS_OK) {
    result = SALTS_EMSGSIZE;
    goto done;
  }
  codec = m3_object_manifest_encode_v2(&updated, store->max_object_bytes, store->max_chunks,
      SIZE_MAX, &encoded, &size);
  if (codec != M3_OBJECT_MANIFEST_OK) {
    result = codec == M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED ? SALTS_ENOMEM : SALTS_EINVAL;
    if (codec == M3_OBJECT_MANIFEST_CRYPTO_FAILED) result = SALTS_EIO;
    goto done;
  }
  m3_namespace_raft_command_v1_t command = {.type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT,
      .bucket = name->bucket, .bucket_size = name->bucket_size, .object_key = name->object_key,
      .object_key_size = name->object_key_size, .manifest_bytes = encoded, .manifest_size = size};
  memcpy(command.tenant_id, name->tenant_id, sizeof(command.tenant_id));
  result = propose_namespace_change(adapter, command_id, &command, base, out_receipt);
done:
  m3_object_manifest_bytes_free_v2(encoded);
  free(records);
  m3_object_manifest_owned_destroy_v2(&decoded);
  return result;
}
