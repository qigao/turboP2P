#ifndef M3_NAMESPACE_RAFT_ADAPTER_H
#define M3_NAMESPACE_RAFT_ADAPTER_H

#include "m3_namespace_raft_command.h"
#include "m3_namespace_read_index.h"
#include "m3_object_manifest.h"

#include <turboraft/raft_service.h>
#include <turboraft/raft_wal_storage.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define M3_NAMESPACE_RAFT_MAX_PENDING_READS M3_NAMESPACE_READ_INDEX_MAX_PENDING

typedef struct m3_namespace_raft_adapter_s m3_namespace_raft_adapter_v1_t;

typedef struct {
  tr_raft_wal_storage_config_t wal;
  tr_raft_core_config_t core;
  tr_raft_transport_t transport;
  size_t max_pending_reads;
  /** Applied entries between local checkpoints, bounded by the WAL and core
   * log entry limits. Zero disables local checkpoints.
   * Peers behind a compacted prefix require snapshot delivery via transport.
   * TurboRaft 0.3.2 cannot safely replace an older WAL checkpoint while
   * retaining a log suffix. Such a local snapshot faults the service with
   * ENOTSUP before storage changes. Reopen with a higher threshold or zero
   * to replay the durable commit and continue. */
  tr_raft_index_t snapshot_entry_threshold;
} m3_namespace_raft_wal_config_v1_t;

/**
 * Open a WAL-backed adapter on the exclusive owner. The WAL supplies the
 * persisted recovery fields. The caller supplies bootstrap voters and
 * learners, timing and transport. The adapter owns the WAL and service.
 * The initialized empty store and transport contexts must outlive it.
 * Success publishes the recovered namespace after committed replay.
 * Failure preserves the caller's store and clears out_adapter.
 */
int m3_namespace_raft_adapter_open_wal_v1(
    const m3_namespace_raft_wal_config_v1_t *config, m3_namespace_local_store_v1_t *store,
    m3_namespace_raft_adapter_v1_t **out_adapter);

/** Buffered TurboRaft snapshot provider. Copies the exact durable checkpoint
 * into caller storage on the adapter owner. Failure clears point and size. */
int m3_namespace_raft_provide_checkpoint_v1(void *context, tr_raft_index_t index,
    tr_raft_term_t term, tr_raft_snapshot_point_t *out_point, uint8_t *buffer,
    size_t capacity, size_t *out_size);

typedef struct {
  tr_raft_term_t leader_term;
  tr_raft_snapshot_point_t point;
  const uint8_t *bytes;
  size_t size;
} m3_namespace_raft_peer_checkpoint_v1_t;

/** Restart a stopped replica from a completed, authenticated peer transfer.
 * Open requires the same empty store and exclusive ownership as open_wal.
 * The image is borrowed for the call. Success permits the final peer ACK.
 * A failure leaves the output empty. After a WAL write, ordinary open can
 * recover durable state. Repeating the same durable checkpoint is supported.
 * ENOTSUP rejects a replacement that would keep a matching local suffix
 * and discard an older image still needed for WAL recovery in 0.3.2. */
int m3_namespace_raft_adapter_open_peer_checkpoint_v1(
    const m3_namespace_raft_wal_config_v1_t *config, m3_namespace_local_store_v1_t *store,
    const m3_namespace_raft_peer_checkpoint_v1_t *checkpoint,
    m3_namespace_raft_adapter_v1_t **out_adapter);

/**
 * Close read admission and complete outstanding reads with UNAVAILABLE.
 * The callback may observe EBUSY from a reentrant close. Otherwise close
 * consumes the handle and clears it, including on a WAL close error.
 * An owned service is released before its WAL. The caller retains the store.
 */
int m3_namespace_raft_adapter_close_v1(m3_namespace_raft_adapter_v1_t **adapter);

/** Borrow the service for owner-thread progress and transport delivery.
 * Service operations and transport callbacks finish before close. */
tr_raft_service_t *m3_namespace_raft_adapter_service_v1(m3_namespace_raft_adapter_v1_t *adapter);

/* Borrow the WAL-backed namespace on its owner for configuration validation.
 * Returns NULL for a closed or externally bound service. */
const m3_namespace_local_store_v1_t *m3_namespace_raft_wal_store_v1(
    const m3_namespace_raft_adapter_v1_t *adapter);

/**
 * Prepare a fresh namespace and the recovery fields of core from one open
 * WAL recovery. Keep recovery alive through service creation because core
 * borrows its configuration and entries. Failure preserves the empty store
 * and all core fields. The service applies the committed suffix after create.
 */
int m3_namespace_raft_restore_wal_v1(m3_namespace_local_store_v1_t *store,
    const tr_raft_wal_recovery_t *recovery, tr_raft_core_config_t *core);

/** The store is borrowed and must remain open until adapter destruction. */
int m3_namespace_raft_adapter_create_v1(
    m3_namespace_local_store_v1_t *store, size_t max_pending_reads,
    m3_namespace_raft_adapter_v1_t **out_adapter);
/** Compatibility destruction for externally owned services. */
void m3_namespace_raft_adapter_destroy_v1(
    m3_namespace_raft_adapter_v1_t *adapter);

tr_raft_state_machine_t m3_namespace_raft_state_machine_v1(
    m3_namespace_raft_adapter_v1_t *adapter);

/** Bind a fresh service using this adapter's state machine. The adapter
 * exclusively consumes the service's read states. Destroy the service first. */
int m3_namespace_raft_adapter_bind_service_v1(
    m3_namespace_raft_adapter_v1_t *adapter, tr_raft_service_t *service);

m3_namespace_lookup_adapter_v1_t m3_namespace_raft_lookup_adapter_v1(
    m3_namespace_raft_adapter_v1_t *adapter);

/** Settle confirmed reads and report UNAVAILABLE for barriers discarded on
 * step-down. The WAL owner accounts for membership entries through each
 * locally applied, quorum-confirmed barrier. If the service faults, poll
 * settles outstanding reads, including inaccessible confirmations, before
 * returning the error. out_completed counts callbacks even on error.
 * Callbacks may enqueue reads but must not destroy the adapter during poll. */
int m3_namespace_raft_adapter_poll_v1(
    m3_namespace_raft_adapter_v1_t *adapter, size_t *out_completed);

/** Submit bounded metadata and return its Raft fencing receipt on success.
 * A WAL-backed leader validates the proposed namespace change after its
 * unapplied log suffix before submitting it. An accepted proposal can still
 * be pending. Use the receipt's term and index to query its application.
 * EBUSY at a local checkpoint boundary allows retry after Raft progress. */
int m3_namespace_raft_propose_v1(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command,
    tr_raft_operation_status_t *out_receipt);

/** Append one verified placement to the pinned manifest on the WAL leader.
 * The authorized repair owner supplies a linearizable lookup for name and
 * a placement verified for its exact chunk and intended store. Inputs are
 * borrowed during the call. EBUSY requires fresh lookup and revalidation
 * after Raft progress. EMSGSIZE means the updated entry exceeds the bound.
 * An identical placement can be reaffirmed with a new Raft receipt. A
 * different digest for an existing chunk/store pair returns EINVAL.
 * Only APPLIED at the returned term and index confirms publication. */
int m3_namespace_raft_propose_placement_v1(m3_namespace_raft_adapter_v1_t *adapter,
    uint64_t command_id, const m3_namespace_lookup_request_v1_t *name,
    const m3_namespace_lookup_response_v1_t *base,
    const m3_object_manifest_placement_v1_t *placement, tr_raft_operation_status_t *out_receipt);

#ifdef __cplusplus
}
#endif

#endif
