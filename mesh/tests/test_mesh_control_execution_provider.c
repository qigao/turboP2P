#include "mesh_control_execution_provider.h"
#include "tinytest.h"

#include <core/clock.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#else
#include <unistd.h>
#endif

#ifndef MESH_TEST_EXECUTION_WORKER
static const char *resolve_sibling_exe(char buf[SALTS_FS_MAX_PATH],
                                       const char *name) {
  char self[SALTS_FS_MAX_PATH];
  char *slash;
  memset(self, 0, sizeof(self));
#ifdef _WIN32
  if (GetModuleFileNameA(NULL, self, (DWORD)(sizeof(self) - 1u)) == 0)
    return name;
#elif defined(__APPLE__)
  {
    uint32_t sz = (uint32_t)(sizeof(self) - 1u);
    if (_NSGetExecutablePath(self, &sz) != 0) return name;
  }
#else
  {
    ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1u);
    if (len <= 0) return name;
    self[len] = '\0';
  }
#endif
  slash = strrchr(self, '/');
  {
    char *bslash = strrchr(self, '\\');
    if (bslash && (!slash || bslash > slash)) slash = bslash;
  }
  if (!slash) return name;
  *slash = '\0';
#ifdef _WIN32
  (void)snprintf(buf, SALTS_FS_MAX_PATH, "%s/%s.exe", self, name);
#else
  (void)snprintf(buf, SALTS_FS_MAX_PATH, "%s/%s", self, name);
#endif
  return buf;
}
static char g_exec_worker_buf[SALTS_FS_MAX_PATH];
static char g_native_worker_buf[SALTS_FS_MAX_PATH];
#define MESH_TEST_EXECUTION_WORKER \
  resolve_sibling_exe(g_exec_worker_buf, "mesh-execution-worker")
#define MESH_TEST_NATIVE_WORKER \
  resolve_sibling_exe(g_native_worker_buf, "mesh_native_test_worker")
#endif

static void cleanup_store_files(const char *path) {
  char lock_path[SALTS_FS_MAX_PATH + 6u];
  char temp_path[SALTS_FS_MAX_PATH + 5u];
  (void)snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
  (void)snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
  if (fs_access(path, SALTS_FS_ACCESS_EXISTS) == 0)
    (void)fs_unlink(path);
  if (fs_access(lock_path, SALTS_FS_ACCESS_EXISTS) == 0)
    (void)fs_unlink(lock_path);
  if (fs_access(temp_path, SALTS_FS_ACCESS_EXISTS) == 0)
    (void)fs_unlink(temp_path);
}

static uint64_t test_now(void *context) {
  (void)context;
  return 1000u;
}

static void make_limits(mesh_mgmt_execution_limits_v1_t *limits) {
  memset(limits, 0, sizeof(*limits));
  limits->module_bytes = 1024u * 1024u;
  limits->stack_bytes = 64u * 1024u;
  limits->linear_memory_bytes = 256u * 1024u;
  limits->timeout_ms = 5000u;
  limits->control_flow_steps = 1000000u;
  limits->host_calls = 64u;
  limits->copied_guest_bytes = 64u * 1024u;
  limits->input_bytes = 64u * 1024u;
  limits->stdout_bytes = 64u * 1024u;
  limits->stderr_bytes = 64u * 1024u;
}

static void make_request(
    mesh_control_provider_request_v1_t *request,
    const mesh_control_execution_deployment_v1_t *deployment,
    uint16_t runtime, uint16_t desired_state, uint8_t operation_byte) {
  memset(request, 0, sizeof(*request));
  memset(request->operation.operation_id, operation_byte,
         sizeof(request->operation.operation_id));
  request->operation.action = MESH_CONTROL_DESIRED_APPLY;
  request->spec.schema_version = MESH_CONTROL_SCHEMA_V1;
  request->spec.runtime = runtime;
  request->spec.desired_state = desired_state;
  request->spec.flags = MESH_CONTROL_FUNCTION_FLAG_PRESTAGED |
                        MESH_CONTROL_FUNCTION_FLAG_OUT_OF_PROCESS;
  memset(request->spec.function_id, 0x11,
         sizeof(request->spec.function_id));
  memset(request->spec.provider_id, 0x22,
         sizeof(request->spec.provider_id));
  memcpy(request->spec.artifact_digest,
         deployment->deployment.module_digest,
         sizeof(request->spec.artifact_digest));
  memcpy(request->spec.config_digest, deployment->config_digest,
         sizeof(request->spec.config_digest));
  memcpy(request->spec.network_policy_digest,
         deployment->network_policy_digest,
         sizeof(request->spec.network_policy_digest));
  request->spec.generation = 1u;
  request->spec.required_capabilities = MESH_MGMT_EXECUTION_CAP_CORE;
  request->spec.limits.memory_bytes = 128u * 1024u;
  request->spec.limits.cpu_time_ms = 3000u;
  request->spec.limits.input_bytes = 4096u;
  request->spec.limits.output_bytes = 8192u;
  request->spec.limits.concurrency = 1u;
  request->spec.limits.host_calls = 8u;
}

static int wait_completion(
    mesh_control_provider_v1_t *descriptor,
    mesh_control_provider_completion_v1_t *completion) {
  uint64_t started = monotonic_ms();
  while (monotonic_ms() - started < 10000u) {
    mesh_control_result_t result = descriptor->ops.try_peek_completion(
        descriptor->context, completion);
    if (result == MESH_CONTROL_OK) return 1;
    if (result != MESH_CONTROL_EMPTY) return 0;
    sleep_ms(1u);
  }
  return 0;
}

static int wait_drained(mesh_control_provider_v1_t *descriptor) {
  uint64_t started = monotonic_ms();
  while (monotonic_ms() - started < 10000u) {
    if (descriptor->ops.is_drained(descriptor->context)) return 1;
    sleep_ms(1u);
  }
  return 0;
}

static void run_provider_case(uint16_t runtime, const char *module_path,
                              uint64_t deployment_generation,
                              uint16_t expected_running_state,
                              int seed_interrupted_claim) {
  mesh_mgmt_execution_process_config_v1_t process_config;
  mesh_mgmt_execution_process_v1_t process = {0};
  mesh_control_execution_deployment_v1_t deployment;
  mesh_control_execution_provider_config_v1_t provider_config;
  mesh_control_execution_provider_v1_t provider = {0};
  mesh_control_provider_v1_t descriptor;
  mesh_control_provider_request_v1_t request;
  mesh_control_provider_completion_v1_t completion;
  uint8_t worker_digest[MESH_CONTROL_DIGEST_SIZE];
  char *journal_path = tt_make_temp_file("mesh-control-execution", ".bin");

  check_not_null(journal_path);
  if (!journal_path) return;
  cleanup_store_files(journal_path);

  memset(&process_config, 0, sizeof(process_config));
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   MESH_TEST_EXECUTION_WORKER, 64u * 1024u * 1024u,
                   worker_digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  process_config.worker_program = MESH_TEST_EXECUTION_WORKER;
  memcpy(process_config.worker_sha256, worker_digest,
         sizeof(process_config.worker_sha256));
  process_config.maximum_worker_bytes = 64u * 1024u * 1024u;
  process_config.allow_direct_process_for_tests = 1u;
  process_config.maximum_output_bytes = 64u * 1024u;
  process_config.native_capabilities = MESH_MGMT_EXECUTION_CAP_CORE;
  check_equal(mesh_mgmt_execution_process_init_v1(&process,
                                                    &process_config),
               MESH_MGMT_EXECUTION_RUNNER_OK);

  memset(&deployment, 0, sizeof(deployment));
  memset(deployment.deployment.deployment_id, 0x33,
         sizeof(deployment.deployment.deployment_id));
  deployment.deployment.generation = deployment_generation;
  deployment.deployment.module_path = module_path;
  deployment.deployment.runtime =
      runtime == MESH_CONTROL_FUNCTION_WASM
          ? MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1
          : MESH_MGMT_EXECUTION_DEPLOYMENT_NATIVE_PROCESS_V1;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   module_path, 1024u * 1024u,
                   deployment.deployment.module_digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memset(deployment.config_digest, 0x44,
         sizeof(deployment.config_digest));
  memset(deployment.network_policy_digest, 0x55,
         sizeof(deployment.network_policy_digest));

  memset(&provider_config, 0, sizeof(provider_config));
  memset(provider_config.provider_id, 0x22,
         sizeof(provider_config.provider_id));
  memset(provider_config.local_node_id, 0x66,
         sizeof(provider_config.local_node_id));
  provider_config.runtime = runtime;
  provider_config.capabilities =
      runtime == MESH_CONTROL_FUNCTION_WASM
          ? MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1
          : MESH_MGMT_EXECUTION_CAP_CORE;
  make_limits(&provider_config.hard_limits);
  provider_config.deployments = &deployment;
  provider_config.deployment_count = 1u;
  provider_config.process = &process;
  provider_config.journal_path = journal_path;
  provider_config.journal_capacity = 4u;
  memset(provider_config.result_private_key, 0x61,
         sizeof(provider_config.result_private_key));
  provider_config.worker_generation = 1u;
  provider_config.now_ms = test_now;
  if (seed_interrupted_claim) {
    mesh_mgmt_execution_store_v1_t store;
    mesh_mgmt_execution_journal_entry_v1_t entry;
    uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
    make_request(&request, &deployment, runtime,
                 MESH_CONTROL_FUNCTION_RUNNING, 0x72);
    request.spec.required_capabilities = provider_config.capabilities;
    check_equal(mesh_control_execution_provider_request_digest_v1(
                     &request, request_digest),
                 MESH_CONTROL_OK);
    check_equal(mesh_mgmt_execution_store_open_v1(
                     &store, journal_path,
                     provider_config.journal_capacity, NULL),
                 MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(mesh_mgmt_execution_store_submit_v1(
                     &store, request.operation.operation_id,
                     request_digest, &entry),
                 MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(mesh_mgmt_execution_store_transition_v1(
                     &store, request.operation.operation_id,
                     MESH_MGMT_EXECUTION_STATE_STAGING, 0, &entry),
                 MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(mesh_mgmt_execution_store_transition_v1(
                     &store, request.operation.operation_id,
                     MESH_MGMT_EXECUTION_STATE_RUNNING, 0, &entry),
                 MESH_MGMT_EXECUTION_STORE_OK);
    mesh_mgmt_execution_store_close_v1(&store);
  }
  if (runtime == MESH_CONTROL_FUNCTION_WASM) {
    provider_config.capabilities = MESH_MGMT_EXECUTION_CAP_CORE;
    check_equal(mesh_control_execution_provider_init_v1(
                     &provider, &provider_config, &descriptor),
                 MESH_CONTROL_INVALID_ARG);
    provider_config.capabilities =
        MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  }
  check_equal(mesh_control_execution_provider_init_v1(
                   &provider, &provider_config, &descriptor),
               MESH_CONTROL_OK);

  make_request(&request, &deployment, runtime,
               MESH_CONTROL_FUNCTION_STAGED, 0x71);
  request.spec.required_capabilities = provider_config.capabilities;
  check_equal(descriptor.ops.try_start(descriptor.context, &request),
               MESH_CONTROL_OK);
  check_equal(descriptor.ops.try_start(descriptor.context, &request),
               MESH_CONTROL_RESOURCE_EXHAUSTED);
  check_true(wait_completion(&descriptor, &completion));
  check_equal(completion.state, MESH_CONTROL_PROVIDER_COMPLETED);
  check_equal(descriptor.ops.ack_completion(
                   descriptor.context, request.operation.operation_id),
               MESH_CONTROL_OK);

  make_request(&request, &deployment, runtime,
               MESH_CONTROL_FUNCTION_RUNNING, 0x72);
  request.spec.required_capabilities = provider_config.capabilities;
  check_equal(descriptor.ops.try_start(descriptor.context, &request),
               MESH_CONTROL_OK);
  check_true(wait_completion(&descriptor, &completion));
  check_equal(completion.state, expected_running_state);
  if (seed_interrupted_claim)
    check_true(process.started == 0u);
  else
    check_true(process.started != 0u);
  descriptor.ops.close(descriptor.context);
  check_false(descriptor.ops.is_drained(descriptor.context));
  check_equal(descriptor.ops.ack_completion(
                   descriptor.context, request.operation.operation_id),
               MESH_CONTROL_OK);
  check_true(descriptor.ops.is_drained(descriptor.context));
  mesh_control_execution_provider_destroy_v1(&provider);

  {
    uint64_t starts_before_replay = process.started;
    check_equal(mesh_control_execution_provider_init_v1(
                     &provider, &provider_config, &descriptor),
                 MESH_CONTROL_OK);
    check_equal(descriptor.ops.try_start(descriptor.context, &request),
                 MESH_CONTROL_OK);
    check_true(wait_completion(&descriptor, &completion));
    check_equal(completion.state, expected_running_state);
    check_true(process.started == starts_before_replay);
    check_equal(descriptor.ops.ack_completion(
                     descriptor.context, request.operation.operation_id),
                 MESH_CONTROL_OK);
    descriptor.ops.close(descriptor.context);
    check_true(wait_drained(&descriptor));
    mesh_control_execution_provider_destroy_v1(&provider);
  }
  mesh_mgmt_execution_process_destroy_v1(&process);
  cleanup_store_files(journal_path);
  free(journal_path);
}

static void run_dynamic_registry_case(void) {
  static const uint8_t publisher_private_key[32] = {
      0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
      0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
      0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
      0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
  char *root = tt_make_temp_dir("mesh-execution-registry");
  char registry_path[SALTS_FS_MAX_PATH];
  char activation_root[SALTS_FS_MAX_PATH];
  char journal_path[SALTS_FS_MAX_PATH];
  char module_path[SALTS_FS_MAX_PATH];
  fs_buf_t module = {0};
  mesh_control_artifact_publisher_v1_t publisher;
  mesh_control_artifact_registry_config_v1_t registry_config;
  mesh_control_artifact_registry_v1_t registry = {0};
  mesh_control_artifact_document_v1_t artifact;
  mesh_control_deployment_document_v1_t active;
  mesh_mgmt_execution_process_config_v1_t process_config;
  mesh_mgmt_execution_process_v1_t process = {0};
  mesh_control_execution_provider_config_v1_t provider_config;
  mesh_control_execution_provider_v1_t provider = {0};
  mesh_control_provider_v1_t descriptor;
  mesh_control_execution_deployment_v1_t request_deployment;
  mesh_control_provider_request_v1_t request;
  mesh_control_provider_completion_v1_t completion;
  uint8_t worker_digest[MESH_CONTROL_DIGEST_SIZE];

  check_not_null(root);
  if (!root) return;
  check_equal(fs_path_join(registry_path, sizeof(registry_path), root,
                           "registry.bin"),
              0);
  check_equal(fs_path_join(activation_root, sizeof(activation_root),
                           root, "active"),
              0);
  check_equal(fs_path_join(journal_path, sizeof(journal_path), root,
                           "journal.bin"),
              0);
  memset(&publisher, 0, sizeof(publisher));
  memset(publisher.key_id, 0x91, sizeof(publisher.key_id));
  check_equal(mesh_mgmt_ed25519_public_from_private(
                   publisher_private_key, publisher.public_key),
               MESH_MGMT_CRYPTO_OK);
  memset(&registry_config, 0, sizeof(registry_config));
  registry_config.path = registry_path;
  registry_config.activation_root = activation_root;
  registry_config.artifact_capacity = 2u;
  registry_config.deployment_capacity = 2u;
  registry_config.max_artifact_bytes = 1024u * 1024u;
  registry_config.trusted_publishers = &publisher;
  registry_config.trusted_publisher_count = 1u;
  check_equal(mesh_control_artifact_registry_open_v1(&registry,
                                                       &registry_config),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);
  memset(&artifact, 0, sizeof(artifact));
  artifact.schema_version = MESH_CONTROL_SCHEMA_V1;
  artifact.runtime = MESH_CONTROL_ARTIFACT_WASM_V1;
  memset(artifact.artifact_id, 0x92, sizeof(artifact.artifact_id));
  memset(artifact.tenant_id, 0x93, sizeof(artifact.tenant_id));
  memcpy(artifact.publisher_key_id, publisher.key_id,
         sizeof(artifact.publisher_key_id));
  artifact.bucket_size = sizeof("programs") - 1u;
  artifact.object_key_size = sizeof("dynamic.wasm") - 1u;
  memcpy(artifact.bucket, "programs", artifact.bucket_size);
  memcpy(artifact.object_key, "dynamic.wasm", artifact.object_key_size);
  check_equal(fs_read_file(MESH_TEST_EXECUTION_SUCCESS_WASM, &module), 0);
  artifact.object_size = module.len;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   MESH_TEST_EXECUTION_SUCCESS_WASM, 1024u * 1024u,
                   artifact.module_digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memcpy(artifact.object_digest, artifact.module_digest,
         sizeof(artifact.object_digest));
  check_equal(mesh_control_artifact_document_sign_v1(
                   &artifact, publisher_private_key),
               MESH_CONTROL_OK);
  check_equal(mesh_control_artifact_registry_put_artifact_v1(&registry,
                                                               &artifact),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);
  memset(&active, 0, sizeof(active));
  active.schema_version = MESH_CONTROL_SCHEMA_V1;
  active.runtime = MESH_CONTROL_FUNCTION_WASM;
  memset(active.deployment_resource_id, 0x95,
         sizeof(active.deployment_resource_id));
  memset(active.execution_deployment_id, 0x33,
         sizeof(active.execution_deployment_id));
  memcpy(active.artifact_id, artifact.artifact_id, sizeof(active.artifact_id));
  memset(active.provider_id, 0x22, sizeof(active.provider_id));
  memcpy(active.module_digest, artifact.module_digest,
         sizeof(active.module_digest));
  memset(active.config_digest, 0x44, sizeof(active.config_digest));
  memset(active.network_policy_digest, 0x55,
         sizeof(active.network_policy_digest));
  active.generation = 9u;
  active.required_capabilities = MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  check_equal(mesh_control_artifact_registry_activation_path_v1(
                   &registry, active.runtime, active.module_digest,
                   module_path, sizeof(module_path)),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);
  check_equal(fs_write_file(module_path, &module), 0);
  fs_buf_free(&module);
  check_equal(mesh_control_artifact_registry_activate_v1(
                   &registry, &active, module_path),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);

  memset(&process_config, 0, sizeof(process_config));
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   MESH_TEST_EXECUTION_WORKER, 64u * 1024u * 1024u,
                   worker_digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  process_config.worker_program = MESH_TEST_EXECUTION_WORKER;
  memcpy(process_config.worker_sha256, worker_digest,
         sizeof(process_config.worker_sha256));
  process_config.maximum_worker_bytes = 64u * 1024u * 1024u;
  process_config.allow_direct_process_for_tests = 1u;
  process_config.maximum_output_bytes = 64u * 1024u;
  check_equal(mesh_mgmt_execution_process_init_v1(&process, &process_config),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memset(&provider_config, 0, sizeof(provider_config));
  memcpy(provider_config.provider_id, active.provider_id,
         sizeof(provider_config.provider_id));
  memset(provider_config.local_node_id, 0x66,
         sizeof(provider_config.local_node_id));
  provider_config.runtime = MESH_CONTROL_FUNCTION_WASM;
  provider_config.capabilities = MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  make_limits(&provider_config.hard_limits);
  provider_config.deployment_registry = &registry;
  provider_config.process = &process;
  provider_config.journal_path = journal_path;
  provider_config.journal_capacity = 2u;
  memset(provider_config.result_private_key, 0x61,
         sizeof(provider_config.result_private_key));
  provider_config.worker_generation = 1u;
  provider_config.now_ms = test_now;
  check_equal(mesh_control_execution_provider_init_v1(
                   &provider, &provider_config, &descriptor),
               MESH_CONTROL_OK);
  memset(&request_deployment, 0, sizeof(request_deployment));
  memcpy(request_deployment.deployment.module_digest, active.module_digest,
         sizeof(request_deployment.deployment.module_digest));
  memcpy(request_deployment.config_digest, active.config_digest,
         sizeof(request_deployment.config_digest));
  memcpy(request_deployment.network_policy_digest,
         active.network_policy_digest,
         sizeof(request_deployment.network_policy_digest));
  make_request(&request, &request_deployment, MESH_CONTROL_FUNCTION_WASM,
               MESH_CONTROL_FUNCTION_STAGED, 0xa1);
  request.spec.generation = active.generation;
  request.spec.required_capabilities = active.required_capabilities;
  check_equal(descriptor.ops.try_start(descriptor.context, &request),
               MESH_CONTROL_OK);
  check_true(wait_completion(&descriptor, &completion));
  check_equal(completion.state, MESH_CONTROL_PROVIDER_COMPLETED);
  check_equal(descriptor.ops.ack_completion(
                   descriptor.context, request.operation.operation_id),
               MESH_CONTROL_OK);
  descriptor.ops.close(descriptor.context);
  check_true(wait_drained(&descriptor));
  mesh_control_execution_provider_destroy_v1(&provider);
  mesh_mgmt_execution_process_destroy_v1(&process);
  mesh_control_artifact_registry_close_v1(&registry);
  check_equal(tt_remove_tree(root), 0);
  free(root);
}

spec("mesh control isolated execution provider") {
  describe("bounded Native and TurboWASM strategy") {
    it("runs a prestaged WASM module in the authenticated child") {
      run_provider_case(MESH_CONTROL_FUNCTION_WASM,
                        MESH_TEST_EXECUTION_SUCCESS_WASM, 1u,
                        MESH_CONTROL_PROVIDER_COMPLETED, 0);
    }
    it("runs a prestaged Native binary outside the agent process") {
      run_provider_case(MESH_CONTROL_FUNCTION_NATIVE,
                        MESH_TEST_NATIVE_WORKER, 2u,
                        MESH_CONTROL_PROVIDER_COMPLETED, 0);
    }
    it("fences an interrupted durable claim instead of rerunning it") {
      run_provider_case(MESH_CONTROL_FUNCTION_NATIVE,
                        MESH_TEST_NATIVE_WORKER, 3u,
                        MESH_CONTROL_PROVIDER_FAILED, 1);
    }
    it("resolves an atomically activated deployment without restart") {
      run_dynamic_registry_case();
    }
  }
}
