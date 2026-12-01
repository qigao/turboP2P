#ifndef M3_NAMESPACE_RAFT_ADAPTER_H
#define M3_NAMESPACE_RAFT_ADAPTER_H

#include "m3_namespace_raft_command.h"
#include "m3_namespace_read_index.h"

#include <turboraft/raft_service.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define M3_NAMESPACE_RAFT_MAX_PENDING_READS M3_NAMESPACE_READ_INDEX_MAX_PENDING

typedef struct m3_namespace_raft_adapter_s m3_namespace_raft_adapter_v1_t;

/** The store is borrowed and must remain open until adapter destruction. */
int m3_namespace_raft_adapter_create_v1(
    m3_namespace_local_store_v1_t *store, size_t max_pending_reads,
    m3_namespace_raft_adapter_v1_t **out_adapter);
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

/** Callbacks may enqueue reads but must not destroy the adapter during poll. */
int m3_namespace_raft_adapter_poll_v1(
    m3_namespace_raft_adapter_v1_t *adapter, size_t *out_completed);

/** Submit bounded metadata and return its Raft fencing receipt. */
int m3_namespace_raft_propose_v1(
    m3_namespace_raft_adapter_v1_t *adapter, uint64_t command_id,
    const m3_namespace_raft_command_v1_t *command,
    tr_raft_operation_status_t *out_receipt);

#ifdef __cplusplus
}
#endif

#endif
