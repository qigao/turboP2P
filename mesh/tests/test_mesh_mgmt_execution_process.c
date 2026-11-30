#include "mesh_mgmt_execution_process.h"
#include "tinytest.h"
#include <core/clock.h>
#include <core/process.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "data/execution_input_fixture.h"
#include "data/execution_output_fixture.h"
#include "data/execution_object_fixture.h"

typedef struct {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_deployment_v1_t deployment;
  mesh_mgmt_execution_request_v1_t request;
  mesh_mgmt_execution_effective_policy_v1_t policy;
  mesh_mgmt_execution_process_config_v1_t config;
  mesh_mgmt_execution_process_v1_t process;
} fixture;

static void setup(fixture *f,const char *module,const char *worker) {
  memset(f,0,sizeof(*f));
  memset(f->deployment.deployment_id,0x44,16u);
  f->deployment.generation=1u;
  f->deployment.module_path=module;
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(module,1024u*1024u,
      f->deployment.module_digest,NULL),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_init_v1(&f->runner,1u),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_runner_register_v1(&f->runner,&f->deployment),MESH_MGMT_EXECUTION_RUNNER_OK);
  f->request.version=MESH_MGMT_EXECUTION_SCHEMA_V1;
  memset(f->request.command_id,1,16u);
  memset(f->request.grant_id,2,16u);
  memset(f->request.target_node_id,3,32u);
  memcpy(f->request.deployment_id,f->deployment.deployment_id,16u);
  f->request.deployment_generation=1u;
  memcpy(f->request.package_digest,f->deployment.module_digest,32u);
  f->request.input_kind=MESH_MGMT_EXECUTION_INPUT_NONE;
  f->request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
  f->request.deadline_ms=10000u;
  memset(f->request.request_nonce,4,16u);
  memset(f->request.correlation_id,5,16u);
  f->policy.capabilities=MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  mesh_mgmt_execution_limits_v1_t *l=&f->policy.limits;
  l->module_bytes=1024u*1024u;
  l->stack_bytes=64u*1024u;
  l->linear_memory_bytes=256u*1024u;
  l->timeout_ms=5000u;
  l->control_flow_steps=1000000u;
  l->host_calls=64u;
  l->copied_guest_bytes=64u*1024u;
  l->input_bytes=64u*1024u;
  l->stdout_bytes=64u*1024u;
  l->stderr_bytes=64u*1024u;
  f->config.worker_program=worker;
  f->config.maximum_worker_bytes=64u*1024u*1024u;
  f->config.maximum_output_bytes=4096u;
  f->config.maximum_address_space_bytes=UINT64_C(536870912);
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(worker,
      f->config.maximum_worker_bytes,f->config.worker_sha256,NULL),MESH_MGMT_EXECUTION_RUNNER_OK);
}
static void destroy(fixture *f) {
  mesh_mgmt_execution_process_destroy_v1(&f->process);
  mesh_mgmt_execution_runner_destroy_v1(&f->runner);
}
static mesh_mgmt_execution_runner_result_t run(fixture *f,mesh_mgmt_execution_runner_output_v1_t *out) {
  return mesh_mgmt_execution_process_run_v1(&f->process,&f->runner,&f->request,&f->policy,1000u,NULL,out);
}

static void real_child(void) {
  fixture f;
  mesh_mgmt_execution_runner_output_v1_t out={0};
  setup(&f,MESH_TEST_EXECUTION_WASM,MESH_TEST_EXECUTION_WORKER);
  f.config.worker_sha256[0]^=1u;
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  f.config.worker_sha256[0]^=1u;
  f.config.maximum_address_space_bytes=0u;
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG);
  f.config.maximum_address_space_bytes=UINT64_C(536870912);
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_process_probe_v1(&f.process),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(f.process.started,0u);
  mesh_mgmt_execution_runner_result_t rc=run(&f,&out);
  if (rc!=MESH_MGMT_EXECUTION_RUNNER_OK)
    fprintf(stderr,"sandbox worker: rc=%d runtime=%d stage=%d error=%s\n",
      (int)rc,out.runtime_code,out.runtime_stage,out.error_text);
  check_equal(rc,MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.runtime_code,0);
  check_equal(out.guest_exit_code,7);
  check_equal(out.invocations,1u);
  check_equal(out.host_calls,0u);
  check_equal(f.process.started,1u);
  check_equal(f.process.succeeded,1u);
  check_equal(f.process.crashed,0u);
  check_equal(f.process.timed_out,0u);
  f.request.package_digest[0]^=1u;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  f.request.package_digest[0]^=1u;
  f.policy.capabilities=MESH_MGMT_EXECUTION_CAP_CORE;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  f.policy.capabilities=MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  f.request.deadline_ms=999u;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG);
  check_equal(f.process.started,1u);
  destroy(&f);
}

static void input_child(void) {
  fixture f;
  mesh_mgmt_execution_runner_output_v1_t out={0};
  setup(&f,MESH_TEST_EXECUTION_INPUT_WASM,MESH_TEST_EXECUTION_WORKER);
  fill_inline_input(&f.request);
  f.policy.capabilities=MESH_MGMT_EXECUTION_INPUT_WASM_CAPABILITIES_V1;
  f.policy.limits.host_calls=3u;
  f.policy.limits.copied_guest_bytes=6u;
  f.policy.limits.input_bytes=4u;
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_process_probe_v1(&f.process),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.guest_exit_code,0);
  check_equal(out.host_calls,3u);
  check_equal(out.copied_guest_bytes,6u);
  check_equal(f.process.started,1u);
  check_equal(f.process.succeeded,1u);
  f.request.input_digest[0]^=1u;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  f.request.input_digest[0]^=1u;
  f.policy.capabilities=MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  check_equal(f.process.started,1u); /* parent rejects before child launch */
  f.policy.capabilities=MESH_MGMT_EXECUTION_INPUT_WASM_CAPABILITIES_V1;
  f.policy.limits.copied_guest_bytes=5u;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  check_equal(out.host_calls,3u);
  check_equal(out.copied_guest_bytes,4u);
  check_equal(f.process.started,2u);
  check_equal(f.process.succeeded,1u);
  destroy(&f);
}
static void output_child(void) {
  fixture f;
  mesh_mgmt_execution_runner_output_v1_t out={0};
  uint8_t digest[32],empty[32];
  expected_output_digest(digest,0);
  expected_output_digest(empty,1);
  setup(&f,MESH_TEST_EXECUTION_IO_WASM,MESH_TEST_EXECUTION_WORKER);
  fill_inline_input(&f.request);
  f.policy.capabilities=MESH_MGMT_EXECUTION_IO_WASM_CAPABILITIES_V1;
  f.policy.limits.host_calls=4u;
  f.policy.limits.copied_guest_bytes=8u;
  f.policy.limits.input_bytes=4u;
  f.policy.limits.stdout_bytes=4u;
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(mesh_mgmt_execution_process_probe_v1(&f.process),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.guest_exit_code,0);
  check_equal(out.host_calls,4u);
  check_equal(out.copied_guest_bytes,8u);
  check_equal(out.stdout_bytes,4u);
  check_equal(out.stdout_digest,digest,32u);
  check_equal(f.process.started,1u);
  uint8_t captured[4]={0};
  const uint8_t expected[]={0x56,0x78,0x12,0x34};
  mesh_mgmt_execution_runner_io_v1_t capture={0};
  capture.output_capture=captured;
  capture.output_capture_capacity=sizeof(captured);
  check_equal(mesh_mgmt_execution_process_run_v1(&f.process,&f.runner,&f.request,
      &f.policy,1000u,&capture,&out),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(out.stdout_bytes,4u);
  check_equal(captured,expected,sizeof(expected));
  check_equal(out.stdout_digest,digest,32u);
  check_equal(f.process.started,2u);
  capture.output_capture_capacity=3u;
  check_equal(mesh_mgmt_execution_process_run_v1(&f.process,&f.runner,&f.request,
      &f.policy,1000u,&capture,&out),MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  check_equal(f.process.started,2u);
  capture.output_capture_capacity=sizeof(captured);
  memset(captured,0xa5,sizeof(captured));
  f.policy.limits.stdout_bytes=3u;
  check_equal(mesh_mgmt_execution_process_run_v1(&f.process,&f.runner,&f.request,
      &f.policy,1000u,&capture,&out),MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  const uint8_t sentinel[]={0xa5,0xa5,0xa5,0xa5};
  check_equal(captured,sentinel,sizeof(sentinel));
  check_equal(out.host_calls,4u);
  check_equal(out.copied_guest_bytes,6u);
  check_equal(out.stdout_bytes,0u);
  check_equal(out.stdout_digest,empty,32u);
  check_equal(f.process.started,3u);
  f.request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_NONE;
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  check_equal(f.process.started,3u);
  destroy(&f);
}
static void object_child(void) {
  fixture f;
  uint8_t bytes[TEST_OBJECT_BYTES],digest[32];
  m3_chunk_cid_v1_t cid={0};
  mesh_mgmt_execution_runner_output_v1_t out={0};
  mesh_mgmt_execution_runner_io_v1_t io={0};
  fill_test_object(bytes);
  check_equal(m3_chunk_cid_calculate_v1(bytes,sizeof(bytes),&cid),M3_CHUNK_STORE_OK);
  setup(&f,MESH_TEST_EXECUTION_OBJECT_WASM,MESH_TEST_EXECUTION_WORKER);
  fill_object_request(&f.request,&cid);
  f.policy.capabilities=MESH_MGMT_EXECUTION_OBJECT_IO_WASM_CAPABILITIES_V1;
  f.policy.limits.input_bytes=sizeof(bytes);
  f.policy.limits.host_calls=4u;
  f.policy.limits.copied_guest_bytes=8u;
  f.policy.limits.stdout_bytes=4u;
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_OK);
  check_equal(run(&f,&out),MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED);
  check_equal(f.process.started,0u);
  io.object_input=bytes;
  io.object_input_size=sizeof(bytes);
  bytes[0]^=1u;
  check_equal(mesh_mgmt_execution_process_run_v1(&f.process,&f.runner,&f.request,&f.policy,1000u,&io,&out),
              MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH);
  bytes[0]^=1u;
  check_equal(f.process.started,0u);
  check_equal(mesh_mgmt_execution_process_run_v1(&f.process,&f.runner,&f.request,&f.policy,1000u,&io,&out),
              MESH_MGMT_EXECUTION_RUNNER_OK);
  expected_output_digest(digest,0);
  check_equal(out.guest_exit_code,0);
  check_equal(out.host_calls,4u);
  check_equal(out.copied_guest_bytes,8u);
  check_equal(out.stdout_bytes,4u);
  check_equal(out.stdout_digest,digest,32u);
  check_equal(f.process.started,1u);
  destroy(&f);
}
static void fault_child(const char *path,mesh_mgmt_execution_runner_result_t expected) {
  fixture f;
  mesh_mgmt_execution_runner_output_v1_t out={0};
  setup(&f,MESH_TEST_EXECUTION_SUCCESS_WASM,path);
  check_equal(mesh_mgmt_execution_process_init_v1(&f.process,&f.config),MESH_MGMT_EXECUTION_RUNNER_OK);
  /* The hang case alone qualifies the short request deadline.
   * Crash and capture-limit fixtures qualify their own distinct terminal
   * causes; do not race a 250 ms deadline against runner scheduling. */
  const uint64_t budget=expected==MESH_MGMT_EXECUTION_RUNNER_TIMEOUT ? 250u : 2000u;
  f.request.deadline_ms=1000u+budget;
  const uint64_t started=monotonic_ms();
  const mesh_mgmt_execution_runner_result_t actual=run(&f,&out);
  const uint64_t elapsed=monotonic_ms()-started;
  if (actual!=expected)
    fprintf(stderr,"fault worker=%s expected=%d actual=%d elapsed=%llu ms "
      "crashed=%llu timed_out=%llu output_exhausted=%llu\n",path,
      (int)expected,(int)actual,(unsigned long long)elapsed,
      (unsigned long long)f.process.crashed,(unsigned long long)f.process.timed_out,
      (unsigned long long)f.process.output_exhausted);
  check_equal(actual,expected);
  check_true(elapsed<3000u);
  check_equal(f.process.started,1u);
  check_equal(f.process.succeeded,0u);
  check_equal(out.invocations,0u);
  check_equal(f.process.timed_out,
      expected==MESH_MGMT_EXECUTION_RUNNER_TIMEOUT ? 1u : 0u);
  check_equal(f.process.crashed,
      expected==MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED ? 1u : 0u);
  check_equal(f.process.output_exhausted,
      expected==MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED ? 1u : 0u);
  destroy(&f);
}
static void kernel_probe(void) {
  process_options_t opts;
  process_t *child=NULL;
  process_result_t result={0};
  int original=open("/dev/null",O_RDONLY);
  check_true(original>=0);
  int fd=fcntl(original,F_DUPFD,100);
  check_true(fd>=100);
  close(original);
  char descriptor[32];
  (void)snprintf(descriptor,sizeof(descriptor),"%d",fd);
  const char *args[]={descriptor,NULL};
  check_equal(setenv("MESH_TEST_PARENT_SECRET","fixture",1),0);
  process_options_init(&opts);
  opts.program=MESH_TEST_EXECUTION_SANDBOX_PROBE;
  opts.args=args;
  opts.flags=SALTS_PROCESS_CLEAN_ENVIRONMENT|SALTS_PROCESS_PIPE_STDIN|
      SALTS_PROCESS_CAPTURE_STDOUT|SALTS_PROCESS_CAPTURE_STDERR;
  opts.timeout_ms=5000u;
  opts.max_output_bytes=4096u;
  check_equal(process_spawn(&opts,&child),SALTS_OK);
  close(fd);
  unsetenv("MESH_TEST_PARENT_SECRET");
  check_equal(process_wait(child,&result),SALTS_OK);
  if (result.state!=SALTS_PROCESS_EXITED || result.exit_code!=0)
    fprintf(stderr,"sandbox policy probe state=%d exit=%d signal=%d\n",
      (int)result.state,result.exit_code,result.term_signal);
  check_equal(result.state,SALTS_PROCESS_EXITED);
  check_equal(result.exit_code,0);
  process_destroy(child);
}

spec("Restricted Linux TurboWasm execution process") {
  it("executes the actual raw guest only in the restricted worker") { real_child(); }
  it("copies signed inline input through bounded imports inside the restricted worker") { input_child(); }
  it("commits a bounded output digest through restricted child IPC") { output_child(); }
  it("transfers a verified 128 KiB object without path or fd authority") { object_child(); }
  it("enforces inherited descriptor, clean environment, filesystem/network/process/mapping restrictions and AS limit") {
    kernel_probe();
  }
  it("terminates and reaps a real unresponsive worker at the request deadline") {
    fault_child(MESH_TEST_EXECUTION_HANG_WORKER,MESH_MGMT_EXECUTION_RUNNER_TIMEOUT);
  }
  it("contains a real child crash without losing parent ownership") {
    fault_child(MESH_TEST_EXECUTION_CRASH_WORKER,MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED);
  }
  it("terminates and reaps a child exceeding the capture budget") {
    fault_child(MESH_TEST_EXECUTION_OUTPUT_WORKER,MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED);
  }
}
