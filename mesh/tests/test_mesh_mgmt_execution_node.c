#include <tinytest.h>

#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_execution_node.h"
#include "mesh_mgmt_execution_inbox.h"
#include "mesh_mgmt_execution_wire.h"
#include <core/clock.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic TEST signing key, not a product or user credential. */
static const uint8_t TEST_NODE_EXECUTION_PRIVATE_KEY[32] = {
    1u, 3u, 5u, 7u, 9u, 11u, 13u, 15u,
    17u, 19u, 21u, 23u, 25u, 27u, 29u, 31u,
    2u, 4u, 6u, 8u, 10u, 12u, 14u, 16u,
    18u, 20u, 22u, 24u, 26u, 28u, 30u, 32u
};

/* A distinct requester authority; no executor or Grant issuer key reuse. */
static const uint8_t TEST_REQUESTER_PRIVATE_KEY[32] = {
    0x92u,0x81u,0x73u,0x65u,0x54u,0x43u,0x32u,0x21u,
    0x13u,0x25u,0x37u,0x49u,0x5bu,0x6du,0x7fu,0x81u,
    0x93u,0xa5u,0xb7u,0xc9u,0xdbu,0xedu,0xffu,0x12u,
    0x24u,0x36u,0x48u,0x5au,0x6cu,0x7eu,0x80u,0x94u
};

static uint64_t node_test_now(void *context) {
  (void)context;
  return 1000u;
}

static void fill_limits(mesh_mgmt_execution_limits_v1_t *limits) {
  memset(limits, 0, sizeof(*limits));
  limits->module_bytes = 1024u * 1024u;
  limits->stack_bytes = 64u * 1024u;
  limits->linear_memory_bytes = 256u * 1024u;
  limits->timeout_ms = 1000u;
  limits->control_flow_steps = 1000000u;
  limits->host_calls = 128u;
  limits->copied_guest_bytes = 1024u * 1024u;
  limits->input_bytes = 64u * 1024u;
  limits->stdout_bytes = 64u * 1024u;
  limits->stderr_bytes = 64u * 1024u;
}

static void fill_config(
    mesh_mgmt_execution_node_config_v1_t *config,
    mesh_mgmt_execution_deployment_v1_t *deployment,
    const char *store_path) {
  memset(config, 0, sizeof(*config));
  memset(deployment, 0, sizeof(*deployment));
  memset(deployment->deployment_id, 0x21, sizeof(deployment->deployment_id));
  deployment->generation = 1u;
  deployment->module_path = MESH_TEST_EXECUTION_WASM;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   deployment->module_path, 1024u * 1024u,
                   deployment->module_digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  config->store_path = store_path;
  config->store_capacity = 8u;
  config->tombstone_capacity = 16u;
  config->deployment_capacity = 1u;
  config->worker_queue_capacity = 4u;
  config->egress_capacity = 4u;
  config->deployments = deployment;
  config->deployment_count = 1u;
  memset(config->local_node_id, 0x31, sizeof(config->local_node_id));
  memcpy(config->result_private_key, TEST_NODE_EXECUTION_PRIVATE_KEY,
         sizeof(config->result_private_key));
  check_equal(mesh_mgmt_ed25519_public_from_private(
                   TEST_NODE_EXECUTION_PRIVATE_KEY, config->grant_issuer_key),
               MESH_MGMT_CRYPTO_OK);
  config->host_capabilities = MESH_MGMT_EXECUTION_NODE_RAW_CAPABILITIES;
  config->hard_capabilities = MESH_MGMT_EXECUTION_NODE_RAW_CAPABILITIES;
  fill_limits(&config->host_limits);
  fill_limits(&config->hard_limits);
  config->worker_generation = 1u;
  config->clock_now_ms = node_test_now;
  config->process.worker_program=MESH_TEST_EXECUTION_WORKER;
  config->process.maximum_worker_bytes=64u*1024u*1024u;
  config->process.maximum_output_bytes=4096u;
  config->process.maximum_address_space_bytes=UINT64_C(536870912);
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(config->process.worker_program,
      config->process.maximum_worker_bytes,config->process.worker_sha256,NULL),
      MESH_MGMT_EXECUTION_RUNNER_OK);
}

static void cleanup_store(const char *path) {
  char lock_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 6u];
  char tmp_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 5u];
  snprintf(lock_path,sizeof(lock_path),"%s.lock",path);
  snprintf(tmp_path,sizeof(tmp_path),"%s.tmp",path);
  (void)remove(path);
  (void)remove(lock_path);
  (void)remove(tmp_path);
}

static void test_binds_every_prestaged_module_digest(void) {
  mesh_mgmt_execution_node_config_v1_t config;
  mesh_mgmt_execution_deployment_v1_t deployment;
  mesh_mgmt_execution_node_v1_t node;
  char *store_path = tt_make_temp_file("mesh-execution-node", ".journal");

  check_not_null(store_path);
  if (!store_path)
    return;
  (void)remove(store_path);
  fill_config(&config, &deployment, store_path);
  memset(&node, 0, sizeof(node));
  const char *worker=config.process.worker_program;
  config.process.worker_program=NULL;
  check_equal(mesh_mgmt_execution_node_init_v1(&node,&config),
              MESH_MGMT_EXECUTION_NODE_INVALID_CONFIG);
  check_true(!node.initialized && !node.accepting && !node.store.open);
  config.process.worker_program=worker;
  config.process.worker_sha256[0]^=1u;
  check_equal(mesh_mgmt_execution_node_init_v1(&node,&config),
              MESH_MGMT_EXECUTION_NODE_SANDBOX_FAILED);
  check_true(!node.initialized && !node.accepting && !node.store.open);
  check_true(fs_access(store_path,SALTS_FS_ACCESS_EXISTS)!=0);
  config.process.worker_sha256[0]^=1u;
  mesh_mgmt_execution_process_config_v1_t correct=config.process;
  config.process.worker_program=MESH_TEST_EXECUTION_WRONG_WORKER;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(config.process.worker_program,
      config.process.maximum_worker_bytes,config.process.worker_sha256,NULL),
      MESH_MGMT_EXECUTION_RUNNER_OK);
  /* Digest-matched executable which exits zero without establishing policy
   * is not a restricted worker. The startup probe must reject it. */
  check_equal(mesh_mgmt_execution_node_init_v1(&node,&config),
              MESH_MGMT_EXECUTION_NODE_SANDBOX_FAILED);
  check_true(!node.initialized && !node.accepting && !node.store.open);
  check_true(fs_access(store_path,SALTS_FS_ACCESS_EXISTS)!=0);
  config.process=correct;
  check_equal(mesh_mgmt_execution_node_init_v1(&node, &config),
               MESH_MGMT_EXECUTION_NODE_OK);
  check_true(node.process.initialized);
  check_equal(node.process.started,0u); /* probe is not guest execution */
  check_true(node.process.config.worker_program==node.process.worker_program);
  mesh_mgmt_execution_node_destroy_v1(&node);

  deployment.module_digest[0] ^= 0xffu;
  check_equal(mesh_mgmt_execution_node_init_v1(&node, &config),
               MESH_MGMT_EXECUTION_NODE_DEPLOYMENT_FAILED);
  mesh_mgmt_execution_node_destroy_v1(&node);
  cleanup_store(store_path);
  free(store_path);
}


static void fill_execution_command(
    const mesh_mgmt_execution_node_config_v1_t *config,
    const mesh_mgmt_execution_deployment_v1_t *deployment,
    mesh_mgmt_execution_shadow_command_v1_t *command) {
  mesh_mgmt_execution_grant_v1_t *grant = &command->grant;
  mesh_mgmt_execution_request_v1_t *request = &command->request;
  memset(command, 0, sizeof(*command));

  grant->version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  memset(grant->grant_id, 0x11, sizeof(grant->grant_id));
  memset(grant->mesh_id, 0x22, sizeof(grant->mesh_id));
  grant->policy_epoch = 1u;
  check_equal(mesh_mgmt_ed25519_public_from_private(TEST_REQUESTER_PRIVATE_KEY,
      grant->subject_principal), MESH_MGMT_CRYPTO_OK);
  memcpy(grant->target_node_id, config->local_node_id,
         sizeof(grant->target_node_id));
  memcpy(grant->deployment_id, deployment->deployment_id,
         sizeof(grant->deployment_id));
  grant->deployment_generation = deployment->generation;
  memcpy(grant->package_digest, deployment->module_digest,
         sizeof(grant->package_digest));
  grant->operation = MESH_MGMT_EXECUTION_OPERATION_RUN_PRESTAGED_WASM;
  grant->capabilities = config->host_capabilities;
  grant->max_limits = config->host_limits;
  grant->not_before_ms = 900u;
  grant->expires_at_ms = 5000u;
  check_equal(mesh_mgmt_execution_grant_sign_v1(
      grant, TEST_NODE_EXECUTION_PRIVATE_KEY), MESH_MGMT_EXECUTION_WIRE_OK);

  request->version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  memset(request->command_id, 0x44, sizeof(request->command_id));
  memcpy(request->grant_id, grant->grant_id, sizeof(request->grant_id));
  memcpy(request->target_node_id, grant->target_node_id,
         sizeof(request->target_node_id));
  memcpy(request->deployment_id, grant->deployment_id,
         sizeof(request->deployment_id));
  request->deployment_generation = grant->deployment_generation;
  memcpy(request->package_digest, grant->package_digest,
         sizeof(request->package_digest));
  request->input_kind = MESH_MGMT_EXECUTION_INPUT_NONE;
  request->output_mode = MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
  request->deadline_ms = 4000u;
  memset(request->request_nonce, 0x55, sizeof(request->request_nonce));
  memset(request->correlation_id, 0x66, sizeof(request->correlation_id));
  memset(command->reply_node_id, 0x77, sizeof(command->reply_node_id));
  check_equal(mesh_mgmt_execution_grant_verify_v1(
      grant, config->grant_issuer_key, node_test_now(NULL)),
      MESH_MGMT_EXECUTION_WIRE_OK);
  check_equal(mesh_mgmt_execution_request_validate_v1(
      request, node_test_now(NULL)), MESH_MGMT_EXECUTION_OK);
  check_equal(mesh_mgmt_execution_request_bind_v1(
      grant, request), MESH_MGMT_EXECUTION_OK);
  check_equal(mesh_mgmt_execution_request_digest_v1(
      request, command->request_digest), MESH_MGMT_EXECUTION_RESULT_OK);
}

static int await_signed_worker_result(
    mesh_mgmt_execution_node_v1_t *node,
    mesh_mgmt_execution_egress_item_v1_t *out_item) {
  const uint64_t deadline = monotonic_ms() + 10000u;
  for (;;) {
    mesh_mgmt_execution_egress_result_t result =
        mesh_mgmt_execution_egress_peek_v1(&node->egress, out_item);
    if (result == MESH_MGMT_EXECUTION_EGRESS_OK) return 1;
    if (result != MESH_MGMT_EXECUTION_EGRESS_EMPTY ||
        monotonic_ms() >= deadline) return 0;
    sleep_ms(1u);
  }
}

static mesh_mgmt_execution_inbox_result_t await_inbox(
    mesh_mgmt_execution_inbox_v1_t *inbox,
    mesh_mgmt_execution_inbox_completion_v1_t *completion) {
  const uint64_t deadline=monotonic_ms()+10000u;
  for (;;) {
    mesh_mgmt_execution_inbox_result_t rc=
        mesh_mgmt_execution_inbox_try_take_v1(inbox,completion);
    if (rc!=MESH_MGMT_EXECUTION_INBOX_EMPTY || monotonic_ms()>=deadline)
      return rc;
    sleep_ms(1u);
  }
}

/* This really runs an installed/prestaged WebAssembly guest via the
 * production Node → Worker → Service → Orchestrator → TurboWasm runner,
 * not the old stub/fixture that only signed an invented result. */
static void test_worker_executes_real_prestaged_wasm_once(void) {
  mesh_mgmt_execution_node_config_v1_t config = {0};
  mesh_mgmt_execution_deployment_v1_t deployment = {0};
  mesh_mgmt_execution_node_v1_t node = {0};
  mesh_mgmt_execution_shadow_command_v1_t command = {0};
  mesh_mgmt_execution_egress_item_v1_t item = {0};
  mesh_mgmt_execution_result_v1_t decoded = {0};
  uint8_t original_signature[MESH_MGMT_EXECUTION_SIGNATURE_SIZE] = {0};
  uint64_t generation;
  char *path = tt_make_temp_file("mesh-execution-real-wasm", ".journal");

  check_not_null(path);
  if (!path) return;
  (void)remove(path);
  fill_config(&config, &deployment, path);
  deployment.module_path = MESH_TEST_EXECUTION_SUCCESS_WASM;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
      deployment.module_path, config.hard_limits.module_bytes,
      deployment.module_digest, NULL), MESH_MGMT_EXECUTION_RUNNER_OK);
  config.egress_capacity = 1u; /* Worker queue can hold four, Egress only one. */
  /* The production Node owns its restricted process; no caller-injected runner. */
  check_equal(mesh_mgmt_execution_node_init_v1(&node, &config),
               MESH_MGMT_EXECUTION_NODE_OK);
  check_true(node.orchestrator.execute_runner==mesh_mgmt_execution_process_run_v1);
  check_true(node.orchestrator.execute_runner_context==&node.process);
  fill_execution_command(&config, &deployment, &command);

  /* Requester resolves the expected signer BEFORE sending, persists the
   * immutable request, and can reopen it without a volatile RPC registry. */
  char *inbox_path=tt_make_temp_file("mesh-execution-inbox",".journal");
  check_not_null(inbox_path);
  (void)remove(inbox_path);
  mesh_mgmt_execution_inbox_v1_t inbox={0};
  mesh_mgmt_execution_inbox_config_v1_t inbox_config={0};
  mesh_mgmt_execution_inbox_completion_v1_t received={0};
  mesh_mgmt_execution_rpc_binding_v1_t binding={0};
  inbox_config.path=inbox_path;
  inbox_config.command_capacity=1u;
  memcpy(inbox_config.requester.mesh_id,command.grant.mesh_id,32u);
  memcpy(inbox_config.requester.node_id,command.reply_node_id,32u);
  memcpy(inbox_config.requester.principal_key,command.grant.subject_principal,32u);
  memcpy(inbox_config.requester_private_key,TEST_REQUESTER_PRIVATE_KEY,32u);
  memset(inbox_config.authentication_key,0x42,32u);
  memcpy(binding.command_id,command.request.command_id,16u);
  memcpy(binding.correlation_id,command.request.correlation_id,16u);
  memcpy(binding.request_digest,command.request_digest,32u);
  memcpy(binding.target_node_id,command.request.target_node_id,32u);
  memcpy(binding.result_signer_public_key,node.orchestrator.result_public_key,32u);
  binding.deadline_ms=command.request.deadline_ms;
  check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&inbox_config),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(mesh_mgmt_execution_inbox_try_register_v1(&inbox,1u,&binding,1000u),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(mesh_mgmt_execution_inbox_try_register_v1(&inbox,2u,&binding,1000u),
              MESH_MGMT_EXECUTION_INBOX_BUSY);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.token,1u);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_OK);
  check_equal(received.ack_ready,0u);

  mesh_mgmt_execution_rpc_binding_v1_t other=binding;
  other.command_id[0]^=1u;
  other.correlation_id[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_try_register_v1(&inbox,3u,&other,1000u),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_RESOURCE_EXHAUSTED);
  check_equal(received.ack_ready,0u);
  other=binding;
  other.result_signer_public_key[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_try_register_v1(&inbox,4u,&other,1000u),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_CONFLICT);
  check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&inbox_config),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(mesh_mgmt_execution_inbox_try_recover_v1(&inbox,5u,binding.command_id),
              MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_NOT_FOUND);
  check_equal(received.ack_ready,0u);

  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
               MESH_MGMT_EXECUTION_NODE_OK);
  /* Credit reserved even if the Worker has not started. The second command
   * must not be admitted just because the Egress ring is temporarily empty. */
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
              MESH_MGMT_EXECUTION_NODE_BUSY);
  check_true(await_signed_worker_result(&node, &item));
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
              MESH_MGMT_EXECUTION_NODE_BUSY);
  check_equal(item.service_result, MESH_MGMT_EXECUTION_SERVICE_OK);
  check_equal(item.result_payload_size,
                MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1);
  check_equal(mesh_mgmt_execution_command_result_decode_v1(
      item.result_payload, item.result_payload_size, &decoded),
      MESH_MGMT_EXECUTION_WIRE_OK);
  check_equal(mesh_mgmt_execution_result_verify_v1(
      &decoded, node.orchestrator.result_public_key),
      MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(decoded.state, MESH_MGMT_EXECUTION_STATE_SUCCEEDED);
  check_equal(decoded.guest_exit_code, 0);
  check_true(decoded.usage.invocations > 0u);
  check_equal(decoded.request_digest, command.request_digest,
               sizeof(command.request_digest));
  check_equal(decoded.command_id, command.request.command_id,
               sizeof(command.request.command_id));
  check_equal(decoded.correlation_id, command.request.correlation_id,
               sizeof(command.request.correlation_id));
  check_equal(decoded.target_node_id, config.local_node_id,
               sizeof(config.local_node_id));
  check_equal(decoded.package_digest, deployment.module_digest,
               sizeof(deployment.module_digest));
  memcpy(original_signature, decoded.signature, sizeof(original_signature));
  generation = node.store.journal.generation;
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress),
               MESH_MGMT_EXECUTION_EGRESS_OK);

  /* Explicit repeat of the identical operation reads the committed signed
   * result; it does NOT execute a second guest or advance the store journal. */
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
               MESH_MGMT_EXECUTION_NODE_OK);
  check_true(await_signed_worker_result(&node, &item));
  check_equal(item.service_result, MESH_MGMT_EXECUTION_SERVICE_OK);
  check_equal(original_signature, item.result.signature,
               sizeof(original_signature));
  check_equal(node.store.journal.generation, generation);
  mesh_mgmt_execution_egress_stats_v1_t stats = {0};
  check_equal(mesh_mgmt_execution_egress_get_stats_v1(&node.egress, &stats),
              MESH_MGMT_EXECUTION_EGRESS_OK);
  check_equal(stats.rejected_full, 0u);
  check_equal(stats.published, 2u);
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress),
               MESH_MGMT_EXECUTION_EGRESS_OK);

  check_equal(mesh_mgmt_execution_node_shutdown_v1(&node),
               MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
               MESH_MGMT_EXECUTION_NODE_CLOSED);

  /* Store mutations are legal after joining the executor Worker in this
   * test. The requester's actual independent persistence worker must now
   * durably accept the real signed guest RESULT before it can emit ACK.
   * Response envelope fields are a local fixture, not an MMP session. */
  mesh_mgmt_execution_requester_v1_t requester={0};
  memcpy(requester.mesh_id,command.grant.mesh_id,32u);
  memcpy(requester.node_id,command.reply_node_id,32u);
  memcpy(requester.principal_key,command.grant.subject_principal,32u);
  uint8_t ack[MESH_MGMT_EXECUTION_ACK_SIZE_V1], actual[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  uint8_t invalid[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&node.store,command.request.command_id,actual),
              MESH_MGMT_EXECUTION_STORE_NOT_FOUND);
  check_equal(mesh_mgmt_execution_node_compact_acked_v1(&node,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_ack_build_v1(&requester,&decoded,
      node.orchestrator.result_public_key,TEST_NODE_EXECUTION_PRIVATE_KEY,ack),
      MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED);
  mesh_mgmt_execution_response_v1_t response={0};
  response.kind=MESH_MGMT_KIND_COMMAND_RESULT;
  memcpy(response.origin_node_id,binding.target_node_id,32u);
  memcpy(response.target_node_id,requester.node_id,32u);
  response.result=decoded;
  response.origin_node_id[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_try_accept_v1(&inbox,6u,&response),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED);
  check_equal(received.ack_ready,0u);
  response.origin_node_id[0]^=1u;
  response.result.signature[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_try_accept_v1(&inbox,7u,&response),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED);
  check_equal(received.ack_ready,0u);
  response.result.signature[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_try_accept_v1(&inbox,8u,&response),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_OK);
  check_equal(received.ack_ready,1u);
  memcpy(ack,received.ack,sizeof(ack));
  check_equal(received.result.signature,decoded.signature,sizeof(decoded.signature));

  check_equal(mesh_mgmt_execution_inbox_try_accept_v1(&inbox,9u,&response),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_OK);
  check_equal(received.ack_ready,1u);
  check_equal(received.ack,ack,sizeof(ack));
  check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
  inbox_config.authentication_key[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&inbox_config),
              MESH_MGMT_EXECUTION_INBOX_STORE_FAILED);
  inbox_config.authentication_key[0]^=1u;
  check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&inbox_config),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(mesh_mgmt_execution_inbox_try_recover_v1(&inbox,10u,binding.command_id),MESH_MGMT_EXECUTION_INBOX_OK);
  /* Close drains but never discards a retained completion. */
  check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_BUSY);
  check_equal(await_inbox(&inbox,&received),MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(received.store_result,MESH_CONTROL_DURABLE_OUTBOX_OK);
  check_equal(received.ack_ready,1u);
  check_equal(received.ack,ack,sizeof(ack));
  check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
  cleanup_store(inbox_path);
  free(inbox_path);
  check_equal(mesh_mgmt_execution_ack_verify_v1(&requester,&decoded,
      node.orchestrator.result_public_key,ack,sizeof(ack)), MESH_MGMT_EXECUTION_RESULT_OK);
  /* Distinguish immutable receipt storage from canonical network payload. */
  uint8_t ack_payload[MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1+1u]={0};
  const uint8_t *borrowed=NULL;
  check_equal(mesh_mgmt_execution_ack_encode_payload_v1(ack,ack_payload),
              MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(mesh_mgmt_execution_ack_decode_payload_v1(ack_payload,
      MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1,&borrowed),MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(borrowed,ack,sizeof(ack));
  check_equal(mesh_mgmt_execution_ack_decode_payload_v1(ack,sizeof(ack),&borrowed),
              MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA);
  check_true(borrowed==NULL);
  check_equal(mesh_mgmt_execution_ack_decode_payload_v1(ack_payload,sizeof(ack_payload),&borrowed),
              MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA);
  ack_payload[1u]^=1u; /* incorrect TLV field ID */
  check_equal(mesh_mgmt_execution_ack_decode_payload_v1(ack_payload,
      MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1,&borrowed),
      MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA);
  ack_payload[1u]^=1u;
  ack_payload[3u]^=1u; /* incorrect TLV value length */
  check_equal(mesh_mgmt_execution_ack_decode_payload_v1(ack_payload,
      MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1,&borrowed),
      MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,ack,sizeof(ack)-1u),
      MESH_MGMT_EXECUTION_STORE_INVALID_ARG);
  memcpy(invalid,ack,sizeof(ack));
  invalid[212u]^=1u;
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,invalid,sizeof(invalid)),
      MESH_MGMT_EXECUTION_STORE_CONFLICT);
  memcpy(invalid,ack,sizeof(ack));
  invalid[sizeof(invalid)-1u]^=1u;
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,invalid,sizeof(invalid)),
      MESH_MGMT_EXECUTION_STORE_CONFLICT);
  mesh_mgmt_execution_requester_v1_t wrong=requester;
  wrong.node_id[0]^=1u;
  check_equal(mesh_mgmt_execution_ack_build_v1(&wrong,&decoded,node.orchestrator.result_public_key,
      TEST_REQUESTER_PRIVATE_KEY,invalid), MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,invalid,sizeof(invalid)), MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_store_forget_terminal_v1(&node.store,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,ack,sizeof(ack)), MESH_MGMT_EXECUTION_STORE_OK);
  ++generation;
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&node.store,command.request.command_id,
      node.orchestrator.result_public_key,ack,sizeof(ack)), MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_store_forget_terminal_v1(&node.store,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(node.process.started,1u);
  check_equal(node.process.succeeded,1u);
  check_equal(mesh_mgmt_execution_node_destroy_v2(&node), MESH_MGMT_EXECUTION_NODE_OK);
  /* A fresh Node owns a new Worker; exact authorized duplicate recovers
   * the original signed result without executing guest instructions again. */
  check_equal(mesh_mgmt_execution_node_init_v1(&node, &config), MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(node.store.journal.generation, generation);
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&node.store,command.request.command_id,actual),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(ack,actual,sizeof(ack));
  mesh_mgmt_execution_shadow_command_v1_t wrong_command=command;
  wrong_command.reply_node_id[0]^=1u;
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node,&wrong_command),
              MESH_MGMT_EXECUTION_NODE_OK);
  check_true(await_signed_worker_result(&node,&item));
  check_equal(item.service_result,MESH_MGMT_EXECUTION_SERVICE_CONFLICT);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress),MESH_MGMT_EXECUTION_EGRESS_OK);
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node, &command),
              MESH_MGMT_EXECUTION_NODE_OK);
  check_true(await_signed_worker_result(&node, &item));
  check_equal(item.service_result, MESH_MGMT_EXECUTION_SERVICE_OK);
  check_equal(original_signature, item.result.signature, sizeof(original_signature));
  check_equal(node.store.journal.generation, generation);
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress), MESH_MGMT_EXECUTION_EGRESS_OK);
  /* An acknowledged RESULT still cannot be retired while the Worker is live. */
  check_equal(mesh_mgmt_execution_node_compact_acked_v1(&node,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(mesh_mgmt_execution_node_shutdown_v1(&node), MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(node.process.started,0u); /* recovered result, no child launch */
  fs_stat_t before={0},after={0};
  check_equal(fs_stat(path,&before),0);
  check_equal(mesh_mgmt_execution_node_compact_acked_v1(&node,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_OK);
  ++generation;
  check_equal(node.store.journal.generation,generation);
  check_equal(fs_stat(path,&after),0);
  check_equal(before.size-after.size,568u);
  check_equal(node.store.journal.count,0u);
  check_equal(node.store.tombstone_count,1u);
  check_equal(mesh_mgmt_execution_node_compact_acked_v1(&node,command.request.command_id),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_store_get_result_v1(&node.store,command.request.command_id,&decoded),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  check_equal(mesh_mgmt_execution_node_destroy_v2(&node), MESH_MGMT_EXECUTION_NODE_OK);

  check_equal(mesh_mgmt_execution_node_init_v1(&node,&config),MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&node.store,command.request.command_id,actual),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(ack,actual,sizeof(ack));
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node,&command),MESH_MGMT_EXECUTION_NODE_OK);
  check_true(await_signed_worker_result(&node,&item));
  check_equal(item.service_result,MESH_MGMT_EXECUTION_SERVICE_RETIRED);
  check_equal(item.result_payload_size,0u);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress),MESH_MGMT_EXECUTION_EGRESS_OK);
  check_equal(mesh_mgmt_execution_node_try_submit_v1(&node,&wrong_command),MESH_MGMT_EXECUTION_NODE_OK);
  check_true(await_signed_worker_result(&node,&item));
  check_equal(item.service_result,MESH_MGMT_EXECUTION_SERVICE_CONFLICT);
  check_equal(node.store.journal.generation,generation);
  check_equal(mesh_mgmt_execution_egress_consume_v1(&node.egress),MESH_MGMT_EXECUTION_EGRESS_OK);
  check_equal(mesh_mgmt_execution_node_shutdown_v1(&node), MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(node.process.started,0u); /* retired requests never launch */
  check_equal(mesh_mgmt_execution_node_destroy_v2(&node), MESH_MGMT_EXECUTION_NODE_OK);
  cleanup_store(path);
  free(path);
}

spec("mesh management TurboWasm node composition") {
  describe("prestaged deployment boundary") {
    it("binds configured digests before accepting work") {
      test_binds_every_prestaged_module_digest();
    }
    it("runs a REAL prestaged success Wasm via the Worker and replays only the durable result") {
      test_worker_executes_real_prestaged_wasm_once();
    }
  }
}
