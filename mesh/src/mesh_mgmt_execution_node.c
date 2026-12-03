#include "mesh_mgmt_execution_node.h"

#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_execution_wire.h"

#include <string.h>

enum { ACK_SLOT_IDLE, ACK_SLOT_RUNNING, ACK_SLOT_READY };
enum { ARTIFACT_SLOT_IDLE, ARTIFACT_SLOT_RUNNING, ARTIFACT_SLOT_READY };

static int bytes_are_zero(const uint8_t *bytes, size_t size) {
  uint8_t combined = 0u;
  size_t index;

  for (index = 0u; index < size; ++index)
    combined |= bytes[index];
  return combined == 0u;
}

static int limits_are_valid(
    const mesh_mgmt_execution_limits_v1_t *limits) {
  return limits->module_bytes != 0u && limits->stack_bytes != 0u &&
         limits->linear_memory_bytes != 0u && limits->timeout_ms != 0u &&
         limits->control_flow_steps != 0u && limits->host_calls != 0u &&
         limits->copied_guest_bytes != 0u && limits->input_bytes != 0u &&
         limits->stdout_bytes != 0u && limits->stderr_bytes != 0u;
}

static int config_is_valid(
    const mesh_mgmt_execution_node_config_v1_t *config) {
  if (!config || !config->store_path || config->store_path[0] == '\0' ||
      !config->deployments || config->deployment_count == 0u ||
      config->deployment_capacity < config->deployment_count ||
      config->deployment_capacity >
          MESH_MGMT_EXECUTION_NODE_MAX_DEPLOYMENTS ||
      !config->process.worker_program ||
      config->store_capacity == 0u ||
      config->tombstone_capacity == 0u ||
      config->tombstone_capacity > MESH_MGMT_EXECUTION_TOMBSTONE_MAX ||
      config->worker_queue_capacity == 0u ||
      config->worker_queue_capacity >
          MESH_MGMT_EXECUTION_WORKER_MAX_QUEUE_CAPACITY ||
      config->egress_capacity == 0u ||
      config->egress_capacity > MESH_MGMT_EXECUTION_EGRESS_MAX_CAPACITY ||
      bytes_are_zero(config->local_node_id,
                     sizeof(config->local_node_id)) ||
      bytes_are_zero(config->result_private_key,
                     sizeof(config->result_private_key)) ||
      bytes_are_zero(config->grant_issuer_key,
                     sizeof(config->grant_issuer_key)) ||
      config->host_capabilities == 0u ||
      config->hard_capabilities == 0u ||
      (config->host_capabilities &
       ~MESH_MGMT_EXECUTION_NODE_SUPPORTED_CAPABILITIES) != 0u ||
      (config->hard_capabilities &
       ~MESH_MGMT_EXECUTION_NODE_SUPPORTED_CAPABILITIES) != 0u ||
      (((config->host_capabilities & config->hard_capabilities &
          MESH_MGMT_EXECUTION_CAP_OBJECT_READ)!=0u) !=
       (config->object_broker.resource_count!=0u)) ||
      !limits_are_valid(&config->host_limits) ||
      !limits_are_valid(&config->hard_limits) ||
      config->worker_generation == 0u || !config->clock_now_ms)
    return 0;
  const uint32_t caps=config->host_capabilities&config->hard_capabilities;
  const int objects=(caps&(MESH_MGMT_EXECUTION_CAP_OBJECT_READ|
                           MESH_MGMT_EXECUTION_CAP_OBJECT_WRITE))!=0u;
  if (objects!= (config->object_broker.cas_root!=NULL))
    return 0;
  if (caps&MESH_MGMT_EXECUTION_CAP_OBJECT_WRITE) {
    const uint64_t budget=config->host_limits.stdout_bytes<config->hard_limits.stdout_bytes
        ?config->host_limits.stdout_bytes:config->hard_limits.stdout_bytes;
    if (budget>MESH_MGMT_EXECUTION_ARTIFACT_MAX_BYTES_V1 ||
        config->object_broker.max_chunk_bytes<MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1 ||
        config->process.maximum_output_bytes<MESH_MGMT_EXECUTION_PROCESS_RESPONSE_BYTES_V1 ||
        budget>config->process.maximum_output_bytes-MESH_MGMT_EXECUTION_PROCESS_RESPONSE_BYTES_V1)
      return 0;
  }
  return 1;
}

static int verify_grant(void *context,
                        const mesh_mgmt_execution_grant_v1_t *grant,
                        uint64_t now_ms) {
  const mesh_mgmt_execution_node_v1_t *node =
      (const mesh_mgmt_execution_node_v1_t *)context;

  return node && mesh_mgmt_execution_grant_verify_v1(
                     grant, node->grant_issuer_key, now_ms) ==
                     MESH_MGMT_EXECUTION_WIRE_OK
             ? 0
             : -1;
}

static mesh_mgmt_execution_node_result_t register_deployments(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_node_config_v1_t *config) {
  uint8_t actual_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  size_t index;

  for (index = 0u; index < config->deployment_count; ++index) {
    const mesh_mgmt_execution_deployment_v1_t *deployment =
        &config->deployments[index];

    memset(actual_digest, 0, sizeof(actual_digest));
    if (!deployment->module_path || deployment->module_path[0] == '\0' ||
        deployment->runtime != MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1 ||
        mesh_mgmt_execution_runner_module_digest_v1(
            deployment->module_path, config->hard_limits.module_bytes,
            actual_digest, NULL) != MESH_MGMT_EXECUTION_RUNNER_OK ||
        !mesh_mgmt_crypto_equal_32(actual_digest,
                                   deployment->module_digest) ||
        mesh_mgmt_execution_runner_register_v1(
            &node->runner, deployment) != MESH_MGMT_EXECUTION_RUNNER_OK) {
      mesh_mgmt_crypto_wipe(actual_digest, sizeof(actual_digest));
      return MESH_MGMT_EXECUTION_NODE_DEPLOYMENT_FAILED;
    }
  }
  mesh_mgmt_crypto_wipe(actual_digest, sizeof(actual_digest));
  return MESH_MGMT_EXECUTION_NODE_OK;
}

/* One bounded completion reservation per accepted job. No second queue and
 * no wait on the network owner. Publication failure violates the ownership
 * contract: fence new work and retain the node for explicit recovery. */
static void node_completion(void *context,
    const mesh_mgmt_execution_shadow_command_v1_t *command,
    mesh_mgmt_execution_service_result_t result,
    const uint8_t *payload, size_t size,
    const mesh_mgmt_execution_result_v1_t *execution_result) {
  mesh_mgmt_execution_node_v1_t *node = context;
  if (mesh_mgmt_execution_egress_try_push_v1(&node->egress, command, result,
          payload, size, execution_result) != MESH_MGMT_EXECUTION_EGRESS_OK)
    atomic_store_explicit(&node->publication_fault, true, memory_order_release);
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_init_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_node_config_v1_t *config) {
  mesh_mgmt_execution_orchestrator_config_v1_t orchestrator_config;
  mesh_mgmt_execution_service_config_v1_t service_config;
  mesh_mgmt_execution_worker_config_v1_t worker_config;
  mesh_mgmt_execution_node_result_t result;

  if (!node || !config)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  /* Reinit must not wipe a live callback's address-stable continuation. */
  if (node->initialized ||
      node->response_sender.state != MESH_MGMT_EXECUTION_SEND_IDLE)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  memset(node, 0, sizeof(*node));
  node->store.lock_file = SALTS_INVALID_FILE;
  atomic_init(&node->publication_fault, false);
  atomic_init(&node->ack_slot, ACK_SLOT_IDLE);
  atomic_init(&node->artifact_slot,ARTIFACT_SLOT_IDLE);
  if (!config_is_valid(config))
    return MESH_MGMT_EXECUTION_NODE_INVALID_CONFIG;
#ifndef MESH_EXECUTION_LINUX_PROCESS
  return MESH_MGMT_EXECUTION_NODE_PLATFORM_UNSUPPORTED;
#else
  if (mesh_mgmt_execution_runner_init_v1(
          &node->runner, config->deployment_capacity) !=
      MESH_MGMT_EXECUTION_RUNNER_OK)
    return MESH_MGMT_EXECUTION_NODE_DEPLOYMENT_FAILED;
  result = register_deployments(node, config);
  if (result != MESH_MGMT_EXECUTION_NODE_OK)
    goto failed;
  if (mesh_mgmt_execution_process_init_v1(&node->process,&config->process)!=
          MESH_MGMT_EXECUTION_RUNNER_OK ||
      mesh_mgmt_execution_process_probe_v1(&node->process)!=
          MESH_MGMT_EXECUTION_RUNNER_OK) {
    result=MESH_MGMT_EXECUTION_NODE_SANDBOX_FAILED;
    goto failed;
  }
  if (config->object_broker.cas_root &&
      mesh_mgmt_execution_object_broker_init_v1(&node->object_broker,&config->object_broker)!=
          MESH_MGMT_EXECUTION_RUNNER_OK) {
    result=MESH_MGMT_EXECUTION_NODE_OBJECT_BROKER_FAILED;
    goto failed;
  }
  if (mesh_mgmt_execution_store_open_v1(
          &node->store, config->store_path, config->store_capacity,
          config->tombstone_capacity, NULL) !=
      MESH_MGMT_EXECUTION_STORE_OK) {
    result = MESH_MGMT_EXECUTION_NODE_STORE_FAILED;
    goto failed;
  }

  memcpy(node->grant_issuer_key, config->grant_issuer_key,
         sizeof(node->grant_issuer_key));
  memset(&orchestrator_config, 0, sizeof(orchestrator_config));
  orchestrator_config.store = &node->store;
  orchestrator_config.runner = &node->runner;
  memcpy(orchestrator_config.local_node_id, config->local_node_id,
         sizeof(orchestrator_config.local_node_id));
  memcpy(orchestrator_config.result_private_key, config->result_private_key,
         sizeof(orchestrator_config.result_private_key));
  orchestrator_config.worker_generation = config->worker_generation;
  orchestrator_config.verify_grant = verify_grant;
  orchestrator_config.verify_grant_context = node;
  orchestrator_config.clock_now_ms = config->clock_now_ms;
  orchestrator_config.clock_context = config->clock_context;
  orchestrator_config.execute_runner = mesh_mgmt_execution_process_run_v1;
  orchestrator_config.execute_runner_context = &node->process;
  orchestrator_config.object_broker=&node->object_broker;
  if (mesh_mgmt_execution_orchestrator_init_v1(
          &node->orchestrator, &orchestrator_config) !=
      MESH_MGMT_EXECUTION_ORCHESTRATOR_OK) {
    result = MESH_MGMT_EXECUTION_NODE_ORCHESTRATOR_FAILED;
    goto failed;
  }

  memset(&service_config, 0, sizeof(service_config));
  service_config.orchestrator = &node->orchestrator;
  service_config.enabled = 1u;
  if (mesh_mgmt_execution_service_init_v1(
          &node->service, &service_config) !=
      MESH_MGMT_EXECUTION_SERVICE_OK) {
    result = MESH_MGMT_EXECUTION_NODE_SERVICE_FAILED;
    goto failed;
  }
  if (mesh_mgmt_execution_egress_init_v1(
          &node->egress, config->egress_capacity) !=
      MESH_MGMT_EXECUTION_EGRESS_OK) {
    result = MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
    goto failed;
  }

  memset(&worker_config, 0, sizeof(worker_config));
  worker_config.service = &node->service;
  worker_config.queue_capacity = config->worker_queue_capacity;
  worker_config.completion = node_completion;
  worker_config.completion_context = node;
  if (mesh_mgmt_execution_worker_init_v1(
          &node->worker, &worker_config) !=
      MESH_MGMT_EXECUTION_WORKER_OK) {
    result = MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
    goto failed;
  }

  node->authorization_template.host_capabilities =
      config->host_capabilities;
  node->authorization_template.hard_capabilities =
      config->hard_capabilities;
  node->authorization_template.host_limits = config->host_limits;
  node->authorization_template.hard_limits = config->hard_limits;
  node->initialized = 1u;
  node->accepting = 1u;
  return MESH_MGMT_EXECUTION_NODE_OK;

failed:
  mesh_mgmt_execution_node_destroy_v1(node);
  return result;
#endif
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_shadow_command_v1_t *command) {
  mesh_mgmt_execution_authorization_input_v1_t authorization;
  mesh_mgmt_execution_worker_result_t worker_result;

  if (!node || !command || !node->initialized)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  if (!node->accepting)
    return MESH_MGMT_EXECUTION_NODE_CLOSED;
  if (atomic_load_explicit(&node->publication_fault, memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  /* consumed is the sole credit-release fact. The owner reserves capacity
   * for queued, running, and published-but-unconsumed jobs together. */
  if (node->admitted - (uint64_t)atomic_load_explicit(
          &node->egress.consumed, memory_order_acquire) >= node->egress.capacity)
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  authorization = node->authorization_template;
  authorization.requested_capabilities = command->grant.capabilities;
  authorization.requested_limits = command->grant.max_limits;
  worker_result = mesh_mgmt_execution_worker_try_submit_v1(
      &node->worker, command, &authorization);
  switch (worker_result) {
    case MESH_MGMT_EXECUTION_WORKER_OK:
      ++node->admitted;
      return MESH_MGMT_EXECUTION_NODE_OK;
    case MESH_MGMT_EXECUTION_WORKER_FULL:
    case MESH_MGMT_EXECUTION_WORKER_RESOURCE_EXHAUSTED:
      return MESH_MGMT_EXECUTION_NODE_BUSY;
    case MESH_MGMT_EXECUTION_WORKER_DISABLED:
      return MESH_MGMT_EXECUTION_NODE_DISABLED;
    case MESH_MGMT_EXECUTION_WORKER_CLOSED:
      return MESH_MGMT_EXECUTION_NODE_CLOSED;
    default:
      return MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
  }
}

static void commit_ack_job(void *arg) {
  mesh_mgmt_execution_node_v1_t *node=arg;
  mesh_mgmt_execution_node_ack_completion_v1_t completion={0};
  memcpy(completion.command_id,node->ack_receipt+MESH_MGMT_EXECUTION_ACK_COMMAND_OFFSET_V1,16u);
  memcpy(completion.request_digest,node->ack_receipt+MESH_MGMT_EXECUTION_ACK_REQUEST_DIGEST_OFFSET_V1,32u);
  completion.store_result=mesh_mgmt_execution_store_commit_ack_v1(
      &node->store,completion.command_id,node->orchestrator.result_public_key,
      node->ack_receipt,sizeof(node->ack_receipt));
  node->ack_completion=completion;
  atomic_store_explicit(&node->ack_slot,ACK_SLOT_READY,memory_order_release);
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_ack_v1(
    mesh_mgmt_execution_node_v1_t *node,const mesh_mgmt_dispatch_event_v1_t *event) {
  const uint8_t *receipt=NULL;
  if (!node || !node->initialized || !event)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  if (!node->accepting) return MESH_MGMT_EXECUTION_NODE_CLOSED;
  if (event->type!=MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_ACK ||
      event->kind!=MESH_MGMT_KIND_COMMAND_RESULT_ACK ||
      !mesh_mgmt_crypto_equal_32(event->envelope.header.target_node_id,
                                  node->orchestrator.local_node_id) ||
      mesh_mgmt_execution_ack_validate_envelope_v1(&event->envelope)!=
          MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  if (atomic_load_explicit(&node->publication_fault,memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  if (atomic_load_explicit(&node->ack_slot,memory_order_acquire)!=ACK_SLOT_IDLE)
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  if (mesh_mgmt_execution_ack_decode_payload_v1(event->envelope.frame.payload,
          event->envelope.frame.payload_len,&receipt)!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  memcpy(node->ack_receipt,receipt,sizeof(node->ack_receipt));
  atomic_store_explicit(&node->ack_slot,ACK_SLOT_RUNNING,memory_order_release);
  int rc=threadpool_try_submit(node->worker.pool,commit_ack_job,node);
  if (rc==SALTS_OK) return MESH_MGMT_EXECUTION_NODE_OK;
  atomic_store_explicit(&node->ack_slot,ACK_SLOT_IDLE,memory_order_release);
  if (rc==SALTS_ENOBUFS) return MESH_MGMT_EXECUTION_NODE_BUSY;
  if (rc==SALTS_ESHUTDOWN) return MESH_MGMT_EXECUTION_NODE_CLOSED;
  return MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_take_ack_v1(
    mesh_mgmt_execution_node_v1_t *node,mesh_mgmt_execution_node_ack_completion_v1_t *out) {
  if (!node || !node->initialized || !out)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  if (atomic_load_explicit(&node->ack_slot,memory_order_acquire)!=ACK_SLOT_READY)
    return MESH_MGMT_EXECUTION_NODE_EMPTY;
  *out=node->ack_completion;
  memset(&node->ack_completion,0,sizeof(node->ack_completion));
  memset(node->ack_receipt,0,sizeof(node->ack_receipt));
  atomic_store_explicit(&node->ack_slot,ACK_SLOT_IDLE,memory_order_release);
  return MESH_MGMT_EXECUTION_NODE_OK;
}

static void read_artifact_job(void *arg) {
  mesh_mgmt_execution_node_v1_t *node=arg;
  const mesh_mgmt_execution_artifact_request_v1_t *request=&node->artifact_request;
  mesh_mgmt_execution_artifact_response_v1_t *response=&node->artifact_response;
  memset(response,0,sizeof(*response));
  memcpy(response->request_hash,request->request_hash,32u);
  memcpy(response->recipient_principal,node->artifact_requester.principal_key,32u);
  response->status=MESH_MGMT_EXECUTION_ARTIFACT_DENIED;
  mesh_mgmt_execution_store_result_t auth=mesh_mgmt_execution_store_authorize_artifact_v1(
      &node->store,&node->artifact_requester,&request->result,node->orchestrator.result_public_key);
  if (auth==MESH_MGMT_EXECUTION_STORE_OK && node->object_broker.initialized) {
    m3_object_snapshot_v1_t snapshot={0};
    size_t offset=0u,length=0u;
    response->status=MESH_MGMT_EXECUTION_ARTIFACT_UNAVAILABLE;
    if (mesh_mgmt_execution_artifact_range_v1(&request->result,request->index,&offset,&length) &&
        mesh_mgmt_execution_object_restore_output_v1(&node->object_broker.store,
            &request->result,node->orchestrator.result_public_key,
            MESH_MGMT_EXECUTION_ARTIFACT_MAX_BYTES_V1,&snapshot)==M3_CHUNK_STORE_OK &&
        m3_object_snapshot_read_v1(&snapshot,offset,response->bytes,length)==M3_OBJECT_SNAPSHOT_OK) {
      response->size=length;
      response->status=MESH_MGMT_EXECUTION_ARTIFACT_OK;
    }
    m3_object_snapshot_destroy_v1(&snapshot);
  }
  atomic_store_explicit(&node->artifact_slot,ARTIFACT_SLOT_READY,memory_order_release);
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_submit_artifact_v1(
    mesh_mgmt_execution_node_v1_t *node,const mesh_mgmt_dispatch_event_v1_t *event) {
  if (!node || !node->initialized || !event) return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  if (!node->accepting) return MESH_MGMT_EXECUTION_NODE_CLOSED;
  if (event->type!=MESH_MGMT_DISPATCH_EVENT_ARTIFACT_REQUEST ||
      event->kind!=MESH_MGMT_KIND_ARTIFACT_REQUEST ||
      event->envelope.frame.kind!=MESH_MGMT_KIND_ARTIFACT_REQUEST ||
      event->envelope.header.forward_budget ||
      !mesh_mgmt_crypto_equal_32(event->envelope.header.target_node_id,node->orchestrator.local_node_id))
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  if (atomic_load_explicit(&node->publication_fault,memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  if (atomic_load_explicit(&node->artifact_slot,memory_order_acquire)!=ARTIFACT_SLOT_IDLE)
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  mesh_mgmt_execution_artifact_request_v1_t request;
  if (mesh_mgmt_execution_artifact_request_decode_v1(event->envelope.frame.payload,
      event->envelope.frame.payload_len,&request)!=MESH_MGMT_EXECUTION_WIRE_OK ||
      !mesh_mgmt_crypto_equal_32(request.result.target_node_id,node->orchestrator.local_node_id))
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  mesh_mgmt_execution_requester_v1_t requester;
  memcpy(requester.mesh_id,event->envelope.header.mesh_id_hash,32u);
  memcpy(requester.node_id,event->envelope.header.origin_node_id,32u);
  memcpy(requester.principal_key,event->envelope.header.origin_principal_key,32u);
  if (!mesh_mgmt_execution_requester_valid_v1(&requester))
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  node->artifact_requester=requester;
  node->artifact_request=request;
  atomic_store_explicit(&node->artifact_slot,ARTIFACT_SLOT_RUNNING,memory_order_release);
  const int rc=threadpool_try_submit(node->worker.pool,read_artifact_job,node);
  if (rc==SALTS_OK) return MESH_MGMT_EXECUTION_NODE_OK;
  atomic_store_explicit(&node->artifact_slot,ARTIFACT_SLOT_IDLE,memory_order_release);
  if (rc==SALTS_ENOBUFS) return MESH_MGMT_EXECUTION_NODE_BUSY;
  if (rc==SALTS_ESHUTDOWN) return MESH_MGMT_EXECUTION_NODE_CLOSED;
  return MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_try_take_artifact_v1(
    mesh_mgmt_execution_node_v1_t *node,mesh_mgmt_execution_requester_v1_t *requester,
    mesh_mgmt_execution_artifact_response_v1_t *response) {
  if (!node || !node->initialized || !requester || !response)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  if (atomic_load_explicit(&node->artifact_slot,memory_order_acquire)!=ARTIFACT_SLOT_READY)
    return MESH_MGMT_EXECUTION_NODE_EMPTY;
  *requester=node->artifact_requester;
  *response=node->artifact_response;
  mesh_mgmt_crypto_wipe(&node->artifact_response,sizeof(node->artifact_response));
  memset(&node->artifact_request,0,sizeof(node->artifact_request));
  memset(&node->artifact_requester,0,sizeof(node->artifact_requester));
  atomic_store_explicit(&node->artifact_slot,ARTIFACT_SLOT_IDLE,memory_order_release);
  return MESH_MGMT_EXECUTION_NODE_OK;
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_send_next_v1(
    mesh_mgmt_execution_node_v1_t *node,
    mesh_mgmt_agent_runtime_v1_t *runtime) {
  mesh_mgmt_execution_sender_result_t sender_result;

  if (!node || !runtime || !node->initialized)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  sender_result = mesh_mgmt_execution_sender_send_next_runtime_v5(
      &node->response_sender, &node->egress, runtime);
  if (sender_result == MESH_MGMT_EXECUTION_SENDER_OK)
    return MESH_MGMT_EXECUTION_NODE_OK; /* native full write, head committed */
  if (sender_result == MESH_MGMT_EXECUTION_SENDER_EMPTY)
    return MESH_MGMT_EXECUTION_NODE_EMPTY;
  if (sender_result == MESH_MGMT_EXECUTION_SENDER_IN_FLIGHT)
    return MESH_MGMT_EXECUTION_NODE_BUSY; /* admission != wire terminal */
  return MESH_MGMT_EXECUTION_NODE_SEND_FAILED;
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_shutdown_v1(
    mesh_mgmt_execution_node_v1_t *node) {
  if (!node || !node->initialized)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  node->accepting = 0u;
  if (mesh_mgmt_execution_worker_shutdown_v1(&node->worker) !=
      MESH_MGMT_EXECUTION_WORKER_OK)
    return MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
  if (atomic_load_explicit(&node->publication_fault, memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  node->worker_drained = 1u;
  /* A confirmed native write must first be committed on the sender owner
   * turn. A failure is indeterminate and cannot be silently discarded. */
  if (node->response_sender.state != MESH_MGMT_EXECUTION_SEND_IDLE ||
      atomic_load_explicit(&node->ack_slot,memory_order_acquire)!=ACK_SLOT_IDLE ||
      atomic_load_explicit(&node->artifact_slot,memory_order_acquire)!=ARTIFACT_SLOT_IDLE ||
      (node->egress.initialized &&
       atomic_load_explicit(&node->egress.pending, memory_order_acquire) != 0u))
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  return MESH_MGMT_EXECUTION_NODE_OK;
}

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_node_compact_acked_v1(
    mesh_mgmt_execution_node_v1_t *node,const uint8_t command_id[16]) {
  if (!node || !node->initialized || !command_id)
    return MESH_MGMT_EXECUTION_STORE_INVALID_ARG;
  if (node->accepting || !node->worker_drained ||
      node->response_sender.state!=MESH_MGMT_EXECUTION_SEND_IDLE ||
      atomic_load_explicit(&node->publication_fault,memory_order_acquire) ||
      atomic_load_explicit(&node->ack_slot,memory_order_acquire)!=ACK_SLOT_IDLE ||
      atomic_load_explicit(&node->artifact_slot,memory_order_acquire)!=ARTIFACT_SLOT_IDLE ||
      atomic_load_explicit(&node->egress.pending,memory_order_acquire)!=0u)
    return MESH_MGMT_EXECUTION_STORE_INVALID_STATE;
  return mesh_mgmt_execution_store_compact_acked_v1(&node->store,command_id,
      node->orchestrator.result_public_key);
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_park_failed_result_v1(
    mesh_mgmt_execution_node_v1_t *node,
    const uint8_t expected_requester_node_id[32],
    const mesh_mgmt_execution_result_v1_t *expected_result) {
  mesh_mgmt_execution_egress_item_v1_t item;
  mesh_mgmt_execution_result_v1_t stored;
  mesh_mgmt_execution_sender_pending_v5_t *pending;
  uint8_t wire[MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1];
  size_t size = 0u;

  if (!node || !node->initialized || !expected_requester_node_id || !expected_result)
    return MESH_MGMT_EXECUTION_NODE_INVALID_ARG;
  pending = &node->response_sender;
  if (node->accepting || !node->worker_drained ||
      pending->state == MESH_MGMT_EXECUTION_SEND_IN_FLIGHT ||
      pending->state == MESH_MGMT_EXECUTION_SEND_WIRE_OK)
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  if (pending->state != MESH_MGMT_EXECUTION_SEND_WIRE_FAILED &&
      pending->state != MESH_MGMT_EXECUTION_SEND_ADMISSION_FAILED)
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  if (atomic_load_explicit(&node->publication_fault, memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  if (pending->egress != &node->egress ||
      mesh_mgmt_execution_egress_peek_v1(&node->egress, &item) !=
          MESH_MGMT_EXECUTION_EGRESS_OK)
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  if (item.service_result != MESH_MGMT_EXECUTION_SERVICE_OK ||
      !mesh_mgmt_crypto_equal_32(item.target_node_id, expected_requester_node_id) ||
      !mesh_mgmt_crypto_equal_32(item.target_node_id, pending->target_node_id) ||
      !mesh_mgmt_crypto_equal_16(item.command_id, expected_result->command_id) ||
      !mesh_mgmt_crypto_equal_16(item.command_id, pending->command_id) ||
      !mesh_mgmt_crypto_equal_16(item.correlation_id, expected_result->correlation_id) ||
      !mesh_mgmt_crypto_equal_16(item.correlation_id, pending->correlation_id) ||
      !mesh_mgmt_crypto_equal_32(item.request_digest, expected_result->request_digest) ||
      !mesh_mgmt_crypto_equal_32(item.request_digest, pending->request_digest))
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  /* Worker is joined, so this is a read of the sole owner's committed in-memory
   * snapshot, with no disk I/O or concurrent Store mutation on the I/O owner. */
  if (mesh_mgmt_execution_store_get_result_v1(&node->store, item.command_id,
                                               &stored) != MESH_MGMT_EXECUTION_STORE_OK ||
      mesh_mgmt_execution_result_verify_v1(&stored, node->orchestrator.result_public_key) !=
          MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_NODE_STORE_FAILED;
  if (mesh_mgmt_execution_result_verify_v1(expected_result,
          node->orchestrator.result_public_key) != MESH_MGMT_EXECUTION_RESULT_OK ||
      memcmp(expected_result->signature, stored.signature, sizeof(stored.signature)) != 0 ||
      !mesh_mgmt_crypto_equal_32(stored.target_node_id, item.executor_node_id) ||
      mesh_mgmt_execution_command_result_encode_v1(&stored, wire, sizeof(wire), &size) !=
          MESH_MGMT_EXECUTION_WIRE_OK ||
      size != item.result_payload_size || memcmp(wire, item.result_payload, size) != 0)
    return MESH_MGMT_EXECUTION_NODE_CONFLICT;
  /* Release volatile delivery only. The signed result and command dedupe
   * record remain durable even across destroy/reopen. No send/ACK is inferred. */
  if (mesh_mgmt_execution_egress_consume_v1(&node->egress) != MESH_MGMT_EXECUTION_EGRESS_OK)
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  pending->runtime = NULL;
  pending->egress = NULL;
  pending->ticket = 0u;
  pending->state = MESH_MGMT_EXECUTION_SEND_IDLE;
  ++node->parked_results;
  return MESH_MGMT_EXECUTION_NODE_OK;
}

mesh_mgmt_execution_node_result_t mesh_mgmt_execution_node_destroy_v2(
    mesh_mgmt_execution_node_v1_t *node) {
  if (!node || bytes_are_zero((const uint8_t *)node, sizeof(*node)))
    return MESH_MGMT_EXECUTION_NODE_OK;
  /* Never free the address-stable P2P terminal callback or any queued
   * RESULT on early Destroy. The caller must continue original owner
   * progress, commit the full-wire result and explicitly retry. */
  if (node->response_sender.state != MESH_MGMT_EXECUTION_SEND_IDLE)
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  node->accepting = 0u;
  if (node->worker.initialized &&
      mesh_mgmt_execution_worker_shutdown_v1(&node->worker) !=
          MESH_MGMT_EXECUTION_WORKER_OK)
    return MESH_MGMT_EXECUTION_NODE_WORKER_FAILED;
  if (atomic_load_explicit(&node->publication_fault, memory_order_acquire))
    return MESH_MGMT_EXECUTION_NODE_EGRESS_FAILED;
  /* Stop drained all accepted Work. Never silently erase an unsent or
   * indeterminate durable Worker result from the still-owned Egress. */
  if (atomic_load_explicit(&node->ack_slot,memory_order_acquire)!=ACK_SLOT_IDLE ||
      atomic_load_explicit(&node->artifact_slot,memory_order_acquire)!=ARTIFACT_SLOT_IDLE ||
      (node->egress.initialized &&
       atomic_load_explicit(&node->egress.pending, memory_order_acquire) != 0u))
    return MESH_MGMT_EXECUTION_NODE_BUSY;
  mesh_mgmt_execution_worker_destroy_v1(&node->worker);
  if (node->egress.initialized)
    (void)mesh_mgmt_execution_egress_close_v1(&node->egress);
  mesh_mgmt_execution_egress_destroy_v1(&node->egress);
  mesh_mgmt_execution_service_destroy_v1(&node->service);
  mesh_mgmt_execution_orchestrator_destroy_v1(&node->orchestrator);
  mesh_mgmt_execution_store_close_v1(&node->store);
  mesh_mgmt_execution_object_broker_destroy_v1(&node->object_broker);
#ifdef MESH_EXECUTION_LINUX_PROCESS
  mesh_mgmt_execution_process_destroy_v1(&node->process);
#endif
  mesh_mgmt_execution_runner_destroy_v1(&node->runner);
  mesh_mgmt_crypto_wipe(node, sizeof(*node));
  return MESH_MGMT_EXECUTION_NODE_OK;
}

void mesh_mgmt_execution_node_destroy_v1(
    mesh_mgmt_execution_node_v1_t *node) {
  (void)mesh_mgmt_execution_node_destroy_v2(node);
}
