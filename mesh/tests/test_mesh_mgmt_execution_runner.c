#include "mesh_mgmt_execution_runner.h"
#include <turbowasm.h>
#include "tinytest.h"

#include <string.h>
#include "data/execution_input_fixture.h"
#include "data/execution_output_fixture.h"

static void fill_bytes(uint8_t *bytes, size_t size, uint8_t value) {
  memset(bytes, value, size);
}

static void make_request(mesh_mgmt_execution_request_v1_t *request,
                         const uint8_t deployment_id[MESH_MGMT_EXECUTION_ID_SIZE],
                         const uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE]) {
  memset(request, 0, sizeof(*request));
  request->version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  fill_bytes(request->command_id, sizeof(request->command_id), 1u);
  fill_bytes(request->grant_id, sizeof(request->grant_id), 2u);
  fill_bytes(request->target_node_id, sizeof(request->target_node_id), 3u);
  memcpy(request->deployment_id, deployment_id,
         MESH_MGMT_EXECUTION_ID_SIZE);
  request->deployment_generation = 1u;
  memcpy(request->package_digest, digest,
         MESH_MGMT_EXECUTION_DIGEST_SIZE);
  request->input_kind = MESH_MGMT_EXECUTION_INPUT_NONE;
  request->output_mode = MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
  request->deadline_ms = 2000u;
  fill_bytes(request->request_nonce, sizeof(request->request_nonce), 4u);
  fill_bytes(request->correlation_id, sizeof(request->correlation_id), 5u);
}

static void make_policy(
    mesh_mgmt_execution_effective_policy_v1_t *policy) {
  memset(policy, 0, sizeof(*policy));
  policy->capabilities = MESH_MGMT_EXECUTION_CAP_CORE |
                         MESH_MGMT_EXECUTION_CAP_UTILS |
                         MESH_MGMT_EXECUTION_CAP_APP;
  policy->limits.module_bytes = 1024u * 1024u;
  policy->limits.stack_bytes = 64u * 1024u;
  policy->limits.linear_memory_bytes = 256u * 1024u;
  policy->limits.timeout_ms = 1000u;
  policy->limits.control_flow_steps = 1000000u;
  policy->limits.host_calls = 64u;
  policy->limits.copied_guest_bytes = 64u * 1024u;
  policy->limits.input_bytes = MESH_MGMT_EXECUTION_INLINE_INPUT_MAX;
  policy->limits.stdout_bytes = 64u * 1024u;
  policy->limits.stderr_bytes = 64u * 1024u;
}

static void test_registry_and_digest_binding(void) {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_deployment_v1_t deployment;
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  uint8_t other_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];

  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   MESH_TEST_EXECUTION_WASM, 1024u * 1024u, digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memset(&deployment, 0, sizeof(deployment));
  fill_bytes(deployment.deployment_id, sizeof(deployment.deployment_id), 9u);
  deployment.generation = 1u;
  memcpy(deployment.module_digest, digest, sizeof(digest));
  deployment.module_path = MESH_TEST_EXECUTION_WASM;

  check_equal(mesh_mgmt_execution_runner_init_v1(&runner, 2u),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_register_v1(&runner, &deployment),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_register_v1(&runner, &deployment),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memcpy(other_digest, digest, sizeof(digest));
  other_digest[0] ^= 0xffu;
  memcpy(deployment.module_digest, other_digest, sizeof(other_digest));
  check_equal(mesh_mgmt_execution_runner_register_v1(&runner, &deployment),
               MESH_MGMT_EXECUTION_RUNNER_CONFLICT);
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}

static void test_runs_only_the_registered_digest(void) {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_deployment_v1_t deployment;
  mesh_mgmt_execution_request_v1_t request;
  mesh_mgmt_execution_effective_policy_v1_t policy;
  mesh_mgmt_execution_runner_output_v1_t output;
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];

  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
                   MESH_TEST_EXECUTION_WASM, 1024u * 1024u, digest, NULL),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  memset(&deployment, 0, sizeof(deployment));
  fill_bytes(deployment.deployment_id, sizeof(deployment.deployment_id), 8u);
  deployment.generation = 1u;
  memcpy(deployment.module_digest, digest, sizeof(digest));
  deployment.module_path = MESH_TEST_EXECUTION_WASM;
  make_request(&request, deployment.deployment_id, digest);
  make_policy(&policy);

  check_equal(mesh_mgmt_execution_runner_init_v1(&runner, 1u),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_register_v1(&runner, &deployment),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  request.package_digest[0] ^= 0xffu;
  check_equal(mesh_mgmt_execution_runner_run_v1(
                   &runner, &request, &policy, 1000u, NULL, &output),
               MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  request.package_digest[0] ^= 0xffu;
  check_equal(mesh_mgmt_execution_runner_run_v1(
                   &runner, &request, &policy, 1000u, NULL, &output),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(output.runtime_code, 0);
  check_equal(output.guest_exit_code, 7);
  check_equal(output.invocations, 1u);
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}

static void test_success_wasm_guest_follows_native_runtime_budget(void) {
  mesh_mgmt_execution_runner_v1_t runner = {0};
  mesh_mgmt_execution_deployment_v1_t deployment = {0};
  mesh_mgmt_execution_request_v1_t request = {0};
  mesh_mgmt_execution_effective_policy_v1_t policy = {0};
  mesh_mgmt_execution_runner_output_v1_t output = {0};
  uint8_t digest[32] = {0};
  uint8_t empty_hash[32] = {0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,
                            0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
                            0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,
                            0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55};

  check_equal(mesh_mgmt_execution_runner_module_digest_v1(
      MESH_TEST_EXECUTION_SUCCESS_WASM, 1024u * 1024u, digest, NULL),
      MESH_MGMT_EXECUTION_RUNNER_OK);
  memset(deployment.deployment_id, 0x31, sizeof(deployment.deployment_id));
  deployment.generation = 1u;
  deployment.module_path = MESH_TEST_EXECUTION_SUCCESS_WASM;
  memcpy(deployment.module_digest, digest, sizeof(digest));
  make_request(&request, deployment.deployment_id, digest);
  make_policy(&policy);
  check_equal(mesh_mgmt_execution_runner_init_v1(&runner, 1u),
              MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_register_v1(&runner, &deployment),
              MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_run_v1(
      &runner, &request, &policy, 1000u, NULL, &output),
      MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(output.runtime_code, 0);
  check_equal(output.guest_exit_code, 0);
  check_equal(output.invocations, (uint64_t)1u);
  check_equal(output.modules_loaded, (uint64_t)1u);
  check_equal(empty_hash, output.stdout_digest, sizeof(empty_hash));
  check_equal(empty_hash, output.stderr_digest, sizeof(empty_hash));

  /* Inline input is a different host ABI; failing closed avoids treating
   * successful execution that ignored caller input as a completed command. */
  request.input_kind = MESH_MGMT_EXECUTION_INPUT_INLINE;
  memcpy(request.inline_input, "input", 5u);
  request.inline_input_size = 5u;
  request.input_length = 5u;
  memset(request.input_digest, 0x55, sizeof(request.input_digest));
  check_equal(mesh_mgmt_execution_runner_run_v1(
      &runner, &request, &policy, 1000u, NULL, &output),
      MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  request.input_kind = MESH_MGMT_EXECUTION_INPUT_NONE;
  request.input_length = 0u;
  request.inline_input_size = 0u;
  memset(request.input_digest, 0, sizeof(request.input_digest));

  policy.limits.control_flow_steps = 1u;
  check_equal(mesh_mgmt_execution_runner_run_v1(
      &runner, &request, &policy, 1000u, NULL, &output),
      MESH_MGMT_EXECUTION_RUNNER_RUNTIME);
  check_equal(output.runtime_code, (int)TURBOWASM_FUEL_EXHAUSTED);
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}

static void test_rejects_capability_semantic_drift(void) {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_request_v1_t request;
  mesh_mgmt_execution_effective_policy_v1_t policy;
  mesh_mgmt_execution_runner_output_v1_t output;
  uint8_t deployment_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];

  fill_bytes(deployment_id, sizeof(deployment_id), 7u);
  fill_bytes(digest, sizeof(digest), 6u);
  make_request(&request, deployment_id, digest);
  make_policy(&policy);
  policy.capabilities |= MESH_MGMT_EXECUTION_CAP_HTTP;
  check_equal(mesh_mgmt_execution_runner_init_v1(&runner, 1u),
               MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_run_v1(
                   &runner, &request, &policy, 1000u, NULL, &output),
               MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}

static void test_input_host_profile(void) {
  mesh_mgmt_execution_runner_v1_t runner={0};
  mesh_mgmt_execution_deployment_v1_t d[3]={{0}};
  mesh_mgmt_execution_request_v1_t request={0};
  mesh_mgmt_execution_effective_policy_v1_t policy={0};
  mesh_mgmt_execution_runner_output_v1_t out={0};
  const char *modules[]={MESH_TEST_EXECUTION_INPUT_WASM,
      MESH_TEST_EXECUTION_INPUT_OOB_WASM,MESH_TEST_EXECUTION_INPUT_UNKNOWN_WASM};
  check_equal(mesh_mgmt_execution_runner_init_v1(&runner,3u),MESH_MGMT_EXECUTION_RUNNER_OK);
  for (size_t i=0;i<3u;++i) {
    memset(d[i].deployment_id,(int)(0x70u+i),16u);
    d[i].generation=1u;
    d[i].module_path=modules[i];
    check_equal(mesh_mgmt_execution_runner_module_digest_v1(modules[i],1024u*1024u,
        d[i].module_digest,NULL),MESH_MGMT_EXECUTION_RUNNER_OK);
    check_equal(mesh_mgmt_execution_runner_register_v1(&runner,&d[i]),MESH_MGMT_EXECUTION_RUNNER_OK);
  }
  make_request(&request,d[0].deployment_id,d[0].module_digest);
  request.deployment_generation=1u;
  make_policy(&policy);
  fill_inline_input(&request);
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  policy.capabilities=MESH_MGMT_EXECUTION_INPUT_WASM_CAPABILITIES_V1;
  policy.limits.host_calls=3u;
  policy.limits.copied_guest_bytes=6u;
  policy.limits.input_bytes=4u;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.guest_exit_code,0);
  check_equal(out.host_calls,3u);
  check_equal(out.copied_guest_bytes,6u);
  request.input_digest[0]^=1u;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  check_equal(out.host_calls,0u);
  request.input_digest[0]^=1u;
  policy.limits.input_bytes=3u;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  policy.limits.input_bytes=4u;
  policy.limits.host_calls=2u;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  check_equal(out.host_calls,2u);
  check_equal(out.copied_guest_bytes,4u);
  policy.limits.host_calls=3u;
  policy.limits.copied_guest_bytes=5u;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  check_equal(out.host_calls,3u);
  check_equal(out.copied_guest_bytes,4u);
  policy.limits.copied_guest_bytes=6u;
  for (size_t i=1u;i<3u;++i) {
    memcpy(request.deployment_id,d[i].deployment_id,16u);
    memcpy(request.package_digest,d[i].module_digest,32u);
    check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
        i==1u ? MESH_MGMT_EXECUTION_RUNNER_RUNTIME : MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
    check_equal(out.copied_guest_bytes,0u);
    check_equal(out.host_calls,i==1u ? 1u : 0u);
  }
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}

static void test_output_host_profile(void) {
  mesh_mgmt_execution_runner_v1_t runner={0};
  mesh_mgmt_execution_deployment_v1_t d[4]={{0}};
  mesh_mgmt_execution_request_v1_t request={0};
  mesh_mgmt_execution_effective_policy_v1_t policy={0};
  mesh_mgmt_execution_runner_output_v1_t out={0};
  uint8_t digest[32],empty[32];
  expected_output_digest(digest,0);
  expected_output_digest(empty,1);
  const char *modules[]={MESH_TEST_EXECUTION_IO_WASM,MESH_TEST_EXECUTION_OUTPUT_WASM,
    MESH_TEST_EXECUTION_OUTPUT_FAILED_WASM,MESH_TEST_EXECUTION_OUTPUT_OOB_WASM};
  check_equal(mesh_mgmt_execution_runner_init_v1(&runner,4u),MESH_MGMT_EXECUTION_RUNNER_OK);
  for (size_t i=0;i<4u;++i) {
    memset(d[i].deployment_id,(int)(0x90u+i),16u);
    d[i].generation=1u;
    d[i].module_path=modules[i];
    check_equal(mesh_mgmt_execution_runner_module_digest_v1(modules[i],1024u*1024u,
        d[i].module_digest,NULL),MESH_MGMT_EXECUTION_RUNNER_OK);
    check_equal(mesh_mgmt_execution_runner_register_v1(&runner,&d[i]),MESH_MGMT_EXECUTION_RUNNER_OK);
  }
  make_request(&request,d[0].deployment_id,d[0].module_digest);
  request.deployment_generation=1u;
  make_policy(&policy);
  fill_inline_input(&request);
  policy.capabilities=MESH_MGMT_EXECUTION_INPUT_WASM_CAPABILITIES_V1;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  policy.capabilities=MESH_MGMT_EXECUTION_IO_WASM_CAPABILITIES_V1;
  policy.limits.host_calls=4u;
  policy.limits.copied_guest_bytes=8u;
  policy.limits.stdout_bytes=4u;
  policy.limits.input_bytes=4u;
  request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_NONE;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
  check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
              MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.guest_exit_code,0);
  check_equal(out.host_calls,4u);
  check_equal(out.copied_guest_bytes,8u);
  check_equal(out.stdout_bytes,4u);
  check_equal(out.stdout_digest,digest,32u);
  check_equal(out.stderr_digest,empty,32u);
  for (unsigned i=0;i<3u;++i) {
    policy.limits.host_calls=i==0u?3u:4u;
    policy.limits.copied_guest_bytes=i==1u?7u:8u;
    policy.limits.stdout_bytes=i==2u?3u:4u;
    check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
                MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
    check_equal(out.host_calls,i==0u?3u:4u);
    check_equal(out.copied_guest_bytes,6u);
    check_equal(out.stdout_bytes,0u);
    check_equal(out.stdout_digest,empty,32u);
  }
  policy.capabilities=MESH_MGMT_EXECUTION_OUTPUT_WASM_CAPABILITIES_V1;
  policy.limits.host_calls=2u;
  policy.limits.copied_guest_bytes=8u;
  policy.limits.stdout_bytes=8u;
  for (size_t i=1u;i<4u;++i) {
    make_request(&request,d[i].deployment_id,d[i].module_digest);
    request.deployment_generation=1u;
    check_equal(mesh_mgmt_execution_runner_run_v1(&runner,&request,&policy,1000u,NULL,&out),
          i==3u ? MESH_MGMT_EXECUTION_RUNNER_RUNTIME : MESH_MGMT_EXECUTION_RUNNER_OK);
    check_equal(out.host_calls,i==3u?2u:1u);
    check_equal(out.copied_guest_bytes,i==3u?2u:4u);
    check_equal(out.stdout_bytes,i==1u?4u:0u);
    check_equal(out.stdout_digest,i==1u?digest:empty,32u);
    if (i==2u) check_equal(out.guest_exit_code,7);
  }
  mesh_mgmt_execution_runner_destroy_v1(&runner);
}
spec("mesh management local node execution runner E1") {
  describe("prestaged deployment registry") {
    it("is idempotent and rejects digest rebinding") {
      test_registry_and_digest_binding();
    }
  }
  describe("TurboWasm execution") {
    it("runs only the registered generation and digest") {
      test_runs_only_the_registered_digest();
    }
    it("executes a genuine successful wasm32 guest with fuel and SHA-256 output accounting") {
      test_success_wasm_guest_follows_native_runtime_budget();
    }
    it("rejects capabilities outside the raw Wasm profile") {
      test_rejects_capability_semantic_drift();
    }
    it("qualifies exact input imports, digest, protected memory and cumulative budgets") {
      test_input_host_profile();
    }
    it("commits ordered digest output only on success and enforces shared budgets") {
      test_output_host_profile();
    }
  }
}
