#ifndef MESH_MGMT_EXECUTION_NODE_H
#define MESH_MGMT_EXECUTION_NODE_H

#include "mesh_mgmt_agent_runtime.h"
#include "mesh_mgmt_execution_egress.h"
#include "mesh_mgmt_execution_sender.h"
#include "mesh_mgmt_execution_service.h"
#include "mesh_mgmt_execution_worker.h"
#include "mesh_mgmt_execution_process.h"
#include "mesh_mgmt_execution_artifact.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MGMT_EXECUTION_NODE_MAX_DEPLOYMENTS \
  MESH_MGMT_EXECUTION_RUNNER_MAX_DEPLOYMENTS
#define MESH_MGMT_EXECUTION_NODE_RAW_CAPABILITIES \
  MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1
#define MESH_MGMT_EXECUTION_NODE_SUPPORTED_CAPABILITIES \
  MESH_MGMT_EXECUTION_SUPPORTED_WASM_CAPABILITIES_V1

typedef enum {
  MESH_MGMT_EXECUTION_NODE_OK = 0,
  MESH_MGMT_EXECUTION_NODE_INVALID_ARG = -1,
  MESH_MGMT_EXECUTION_NODE_INVALID_CONFIG = -2,
  MESH_MGMT_EXECUTION_NODE_DEPLOYMENT_FAILED = -3,
  MESH_MGMT_EXECUTION_NODE_STORE_FAILED = -4,
  MESH_MGMT_EXECUTION_NODE_ORCHESTRATOR_FAILED = -5,
  MESH_MGMT_EXECUTION_NODE_SERVICE_FAILED = -6,
  MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED = -7,
  MESH_MGMT_EXECUTION_NODE_WORKER_FAILED = -8,
  MESH_MGMT_EXECUTION_NODE_DISABLED = -9,
  MESH_MGMT_EXECUTION_NODE_BUSY = -10,
  MESH_MGMT_EXECUTION_NODE_CLOSED = -11,
  MESH_MGMT_EXECUTION_NODE_SEND_FAILED = -12,
  MESH_MGMT_EXECUTION_NODE_EMPTY = -13,
  MESH_MGMT_EXECUTION_NODE_CONFLICT = -14,
  MESH_MGMT_EXECUTION_NODE_SANDBOX_FAILED = -15,
  MESH_MGMT_EXECUTION_NODE_PLATFORM_UNSUPPORTED = -16,
  MESH_MGMT_EXECUTION_NODE_OBJECT_BROKER_FAILED = -17
} mesh_mgmt_execution_node_result_t;

typedef struct {
  uint8_t command_id[16];
  uint8_t request_digest[32];
  mesh_mgmt_execution_store_result_t store_result;
} mesh_mgmt_execution_node_ack_completion_v1_t;

typedef struct {
  const char *store_path;
  size_t store_capacity; /* active commands */
  size_t tombstone_capacity; /* permanent retired IDs */
  size_t deployment_capacity;
  size_t worker_queue_capacity;
  size_t egress_capacity;
  const mesh_mgmt_execution_deployment_v1_t *deployments;
  size_t deployment_count;
  uint8_t local_node_id[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  uint8_t result_private_key[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  uint8_t grant_issuer_key[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  uint32_t host_capabilities;
  uint32_t hard_capabilities;
  mesh_mgmt_execution_limits_v1_t host_limits;
  mesh_mgmt_execution_limits_v1_t hard_limits;
  uint64_t worker_generation;
  mesh_mgmt_execution_clock_v1_fn clock_now_ms;
  void *clock_context;
  /* Mandatory isolated worker profile. The Node copies the configuration,
   * verifies the trusted binary and probes the OS policy before opening Store.
   * No injectable execution callback or in-process fallback. */
  mesh_mgmt_execution_process_config_v1_t process;
  mesh_mgmt_execution_object_broker_config_v1_t object_broker;
} mesh_mgmt_execution_node_config_v1_t;

/**
 * Single-owner composition root for one node's prestaged TurboWasm
 * execution boundary. An unsupported OS cannot initialize an execution Node;
 * forwarding-only Mesh nodes do not instantiate it. Submit is called from
 * the MMP event loop; execution and
 * durable store access are serialized by the one-thread worker. Every admitted
 * job reserves one Egress slot until its terminal is consumed. The worker
 * never waits for the MMP owner or drops results on ordinary backpressure.
 */
typedef struct {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_process_v1_t process;
  mesh_mgmt_execution_object_broker_v1_t object_broker;
  mesh_mgmt_execution_store_v1_t store;
  mesh_mgmt_execution_orchestrator_v1_t orchestrator;
  mesh_mgmt_execution_service_v1_t service;
  mesh_mgmt_execution_egress_v1_t egress;
  mesh_mgmt_execution_worker_v1_t worker;
  /* Address-stable original RESULT native terminal association. Destroy
   * refuses while in flight or unresolved; it never frees callback storage
   * that the P2P Owner may still reference after a logical disconnect. */
  mesh_mgmt_execution_sender_pending_v5_t response_sender;
  mesh_mgmt_execution_authorization_input_v1_t authorization_template;
  uint8_t grant_issuer_key[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  /* Owner-only count; Egress consumption releases a reserved slot, not an ACK. */
  uint64_t admitted;
  atomic_bool publication_fault;
  /* One copied ACK job and retained completion on the same Store worker. */
  atomic_uint ack_slot;
  uint8_t ack_receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  mesh_mgmt_execution_node_ack_completion_v1_t ack_completion;
  /* Bounded private artifact read on the same Store/CAS worker. */
  atomic_uint artifact_slot;
  mesh_mgmt_execution_requester_v1_t artifact_requester;
  mesh_mgmt_execution_artifact_request_v1_t artifact_request;
  mesh_mgmt_execution_artifact_response_v1_t artifact_response;
  uint64_t parked_results;
  uint8_t initialized;
  uint8_t accepting;
  uint8_t worker_drained;
} mesh_mgmt_execution_node_v1_t;

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_init_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_node_config_v1_t *config);

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_shadow_command_v1_t *command);

/* Owner-only; event must be the authenticated typed MMP dispatch callback.
 * Copies the independently signed receipt; successful admission is NOT a
 * durable ACK. The original single execution worker serializes the Store
 * write with all guest jobs. Take completion explicitly before reuse. */
mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_ack_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_dispatch_event_v1_t *event);

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_take_ack_v1(
    mesh_mgmt_execution_node_v1_t *node,
    mesh_mgmt_execution_node_ack_completion_v1_t *completion);

/* Owner-only. Submit only a current authenticated typed dispatch event.
 * Take moves a complete response to caller-owned storage; sender must keep
 * its own native terminal continuation and target the returned original node.
 * No network callback accesses disk; shutdown refuses a retained completion. */
mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_artifact_v1(
    mesh_mgmt_execution_node_v1_t *node,const mesh_mgmt_dispatch_event_v1_t *event);
mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_take_artifact_v1(
    mesh_mgmt_execution_node_v1_t *node,mesh_mgmt_execution_requester_v1_t *requester,
    mesh_mgmt_execution_artifact_response_v1_t *response);

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_send_next_v1(
    mesh_mgmt_execution_node_v1_t *node,
    mesh_mgmt_agent_runtime_v1_t *runtime);

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_shutdown_v1(
    mesh_mgmt_execution_node_v1_t *node);

/* Offline maintenance after checked shutdown: no Worker, Egress, native
 * send or ACK completion may still own the result. Runs on management owner,
 * not a network callback. Store retains permanent replay tombstone. */
mesh_mgmt_execution_store_result_t mesh_mgmt_execution_node_compact_acked_v1(
    mesh_mgmt_execution_node_v1_t *node,const uint8_t command_id[16]);

/**
 * Explicitly release a failed wire continuation after shutdown has joined the
 * Worker. The exact signed RESULT must already be in the healthy durable
 * Store. Does not delete the journal, mark a remote ACK, initiate a send, or
 * permit implicit replay. A fresh authorized request may fetch that result.
 * STATUS without a committed RESULT, a live native callback, a mismatching
 * identity, and ambiguous storage are not releasable through this API.
 * Call on the original owner; expected_result is a caller-owned copy.
 */
mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_park_failed_result_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const uint8_t expected_requester_node_id[32],
    const mesh_mgmt_execution_result_v1_t *expected_result);

/* Checked teardown returns BUSY rather than destroying an Egress/Runtime
 * callback context before the original encrypted wire terminal. */
mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_destroy_v2(
    mesh_mgmt_execution_node_v1_t *node);

/* Existing nonreporting entry preserves resources on BUSY. New production
 * callers must use checked destroy_v2 before releasing the containing owner. */
void mesh_mgmt_execution_node_destroy_v1(
    mesh_mgmt_execution_node_v1_t *node);

#ifdef __cplusplus
}
#endif

#endif
