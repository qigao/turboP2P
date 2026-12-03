#include "mesh_mgmt_execution_process.h"

#include "mesh_mgmt_execution_result.h"
#include "mesh_mgmt_wire.h"
#include "mesh_mgmt_execution_linux_sandbox.h"
#include <core/platform.h>
#include <core/clock.h>
#include <core/process.h>
#include <unistd.h>
#include <errno.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#define PROCESS_KEY_SIZE 32u
#define PROCESS_REQUEST_HEADER_SIZE 120u
#define PROCESS_REQUEST_HMAC_OFFSET 88u
#define PROCESS_OUTPUT_SIZE 392u
#define PROCESS_RESPONSE_SIZE MESH_MGMT_EXECUTION_PROCESS_RESPONSE_BYTES_V1
#define PROCESS_RESPONSE_HMAC_OFFSET 408u
#define PROCESS_CAPTURE_OUTPUT_FLAG 1u
#define PROCESS_MAX_FRAME_BYTES 65536u

static const uint8_t REQUEST_MAGIC[4] = {'M', 'E', 'X', 'Q'};
static const uint8_t RESPONSE_MAGIC[4] = {'M', 'E', 'X', 'R'};
static const uint8_t PROBE_MAGIC[8] = {'M','E','X','P',0,0,0,1};

static int zero_bytes(const uint8_t *bytes, size_t size) {
  uint8_t value = 0u;
  size_t index;
  for (index = 0u; index < size; ++index) value |= bytes[index];
  return value == 0u;
}

static int absolute_path(const char *path) {
  return path && strlen(path)<SALTS_FS_MAX_PATH && fs_path_is_absolute(path);
}

static int digest_equal(const uint8_t lhs[32], const uint8_t rhs[32]) {
  return CRYPTO_memcmp(lhs, rhs, 32u) == 0;
}

static int verify_file(const char *path, uint32_t maximum,
                       const uint8_t expected[32]) {
  uint8_t digest[32];
  int result = mesh_mgmt_execution_runner_module_digest_v1(
                   path, maximum, digest, NULL) ==
                   MESH_MGMT_EXECUTION_RUNNER_OK &&
               digest_equal(digest, expected);
  OPENSSL_cleanse(digest, sizeof(digest));
  return result;
}

static int hmac_sha256(const uint8_t key[32], const uint8_t *data,
                       size_t size, uint8_t output[32]) {
  unsigned int output_size = 0u;
  return HMAC(EVP_sha256(), key, 32, data, size, output, &output_size) &&
         output_size == 32u;
}

static int request_hmac(const uint8_t key[32],const uint8_t *header,
                        const uint8_t *request,size_t request_size,
                        uint8_t output[32]) {
  uint8_t bytes[PROCESS_REQUEST_HMAC_OFFSET+MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1];
  if (request_size>MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1) return 0;
  memcpy(bytes,header,PROCESS_REQUEST_HMAC_OFFSET);
  memcpy(bytes+PROCESS_REQUEST_HMAC_OFFSET,request,request_size);
  int rc=hmac_sha256(key,bytes,PROCESS_REQUEST_HMAC_OFFSET+request_size,output);
  OPENSSL_cleanse(bytes,sizeof(bytes));
  return rc;
}

static size_t encode_limits(const mesh_mgmt_execution_limits_v1_t *limits,
                            uint8_t *output) {
  size_t offset = 0u;
#define WRITE32(value) do { mesh_mgmt_wire_write_u32(output + offset, (value)); offset += 4u; } while (0)
#define WRITE64(value) do { mesh_mgmt_wire_write_u64(output + offset, (value)); offset += 8u; } while (0)
  WRITE32(limits->module_bytes);
  WRITE32(limits->stack_bytes);
  WRITE32(limits->linear_memory_bytes);
  WRITE64(limits->timeout_ms);
  WRITE64(limits->control_flow_steps);
  WRITE32(limits->host_calls);
  WRITE64(limits->copied_guest_bytes);
  WRITE64(limits->input_bytes);
  WRITE64(limits->stdout_bytes);
  WRITE64(limits->stderr_bytes);
#undef WRITE32
#undef WRITE64
  return offset;
}

static int decode_limits(const uint8_t *input,
                         mesh_mgmt_execution_limits_v1_t *limits) {
  size_t offset = 0u;
#define READ32(field) do { (field) = mesh_mgmt_wire_read_u32(input + offset); offset += 4u; } while (0)
#define READ64(field) do { (field) = mesh_mgmt_wire_read_u64(input + offset); offset += 8u; } while (0)
  memset(limits, 0, sizeof(*limits));
  READ32(limits->module_bytes);
  READ32(limits->stack_bytes);
  READ32(limits->linear_memory_bytes);
  READ64(limits->timeout_ms);
  READ64(limits->control_flow_steps);
  READ32(limits->host_calls);
  READ64(limits->copied_guest_bytes);
  READ64(limits->input_bytes);
  READ64(limits->stdout_bytes);
  READ64(limits->stderr_bytes);
#undef READ32
#undef READ64
  return offset == 64u;
}

static size_t encode_output(const mesh_mgmt_execution_runner_output_v1_t *out,
                            uint8_t *bytes) {
  size_t offset = 0u;
  mesh_mgmt_wire_write_u32(bytes + offset, (uint32_t)out->runtime_code); offset += 4u;
  mesh_mgmt_wire_write_u32(bytes + offset, (uint32_t)out->runtime_stage); offset += 4u;
  mesh_mgmt_wire_write_u32(bytes + offset, (uint32_t)out->guest_exit_code); offset += 4u;
#define WRITE64(value) do { mesh_mgmt_wire_write_u64(bytes + offset, (value)); offset += 8u; } while (0)
  WRITE64(out->invocations); WRITE64(out->host_calls);
  WRITE64(out->copied_guest_bytes); WRITE64(out->modules_loaded);
  WRITE64(out->modules_rejected);
#undef WRITE64
  mesh_mgmt_wire_write_u32(bytes + offset, out->open_handles); offset += 4u;
  mesh_mgmt_wire_write_u64(bytes + offset, out->stdout_bytes); offset += 8u;
  mesh_mgmt_wire_write_u64(bytes + offset, out->stderr_bytes); offset += 8u;
  memcpy(bytes + offset, out->stdout_digest, 32u); offset += 32u;
  memcpy(bytes + offset, out->stderr_digest, 32u); offset += 32u;
  memcpy(bytes + offset, out->error_text, sizeof(out->error_text));
  offset += sizeof(out->error_text);
  return offset;
}

static int decode_output(const uint8_t *bytes,
                         mesh_mgmt_execution_runner_output_v1_t *out) {
  size_t offset = 0u;
  memset(out, 0, sizeof(*out));
  out->runtime_code = (int32_t)mesh_mgmt_wire_read_u32(bytes + offset); offset += 4u;
  out->runtime_stage = (int32_t)mesh_mgmt_wire_read_u32(bytes + offset); offset += 4u;
  out->guest_exit_code = (int32_t)mesh_mgmt_wire_read_u32(bytes + offset); offset += 4u;
#define READ64(field) do { (field) = mesh_mgmt_wire_read_u64(bytes + offset); offset += 8u; } while (0)
  READ64(out->invocations); READ64(out->host_calls);
  READ64(out->copied_guest_bytes); READ64(out->modules_loaded);
  READ64(out->modules_rejected);
#undef READ64
  out->open_handles = mesh_mgmt_wire_read_u32(bytes + offset); offset += 4u;
  out->stdout_bytes = mesh_mgmt_wire_read_u64(bytes + offset); offset += 8u;
  out->stderr_bytes = mesh_mgmt_wire_read_u64(bytes + offset); offset += 8u;
  memcpy(out->stdout_digest, bytes + offset, 32u); offset += 32u;
  memcpy(out->stderr_digest, bytes + offset, 32u); offset += 32u;
  memcpy(out->error_text, bytes + offset, sizeof(out->error_text));
  out->error_text[sizeof(out->error_text) - 1u] = '\0';
  offset += sizeof(out->error_text);
  return offset == PROCESS_OUTPUT_SIZE;
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_process_init_v1(
    mesh_mgmt_execution_process_v1_t *process,
    const mesh_mgmt_execution_process_config_v1_t *config) {
  size_t index;
  if (!process || process->initialized || !config ||
      !absolute_path(config->worker_program) ||
      zero_bytes(config->worker_sha256, sizeof(config->worker_sha256)) ||
      config->maximum_worker_bytes == 0u ||
      config->maximum_output_bytes < PROCESS_RESPONSE_SIZE ||
      config->maximum_address_space_bytes<UINT64_C(67108864) ||
      config->maximum_address_space_bytes>UINT64_C(2147483648) ||
      config->maximum_output_bytes>PROCESS_MAX_FRAME_BYTES ||
      config->sandbox_arg_count > MESH_MGMT_EXECUTION_PROCESS_MAX_SANDBOX_ARGS_V1 ||
      (config->sandbox_arg_count && (!config->sandbox_args || !config->sandbox_program)))
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (config->sandbox_program &&
      (!absolute_path(config->sandbox_program) ||
       zero_bytes(config->sandbox_sha256, sizeof(config->sandbox_sha256))))
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (!verify_file(config->worker_program,config->maximum_worker_bytes,
                   config->worker_sha256))
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
  if (config->sandbox_program &&
      !verify_file(config->sandbox_program,config->maximum_worker_bytes,config->sandbox_sha256))
    return MESH_MGMT_EXECUTION_RUNNER_SANDBOX_FAILED;
  for (index = 0u; index < config->sandbox_arg_count; ++index)
    if (!config->sandbox_args[index] || !config->sandbox_args[index][0] ||
        strlen(config->sandbox_args[index]) >=
            MESH_MGMT_EXECUTION_PROCESS_MAX_SANDBOX_ARG_SIZE_V1)
      return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(process, 0, sizeof(*process));
  process->config = *config;
  memcpy(process->worker_program, config->worker_program,
         strlen(config->worker_program) + 1u);
  process->config.worker_program = process->worker_program;
  if (config->sandbox_program) {
    memcpy(process->sandbox_program, config->sandbox_program,
           strlen(config->sandbox_program) + 1u);
    process->config.sandbox_program = process->sandbox_program;
  }
  for (index = 0u; index < config->sandbox_arg_count; ++index) {
    memcpy(process->sandbox_arg_storage[index], config->sandbox_args[index],
           strlen(config->sandbox_args[index]) + 1u);
    process->sandbox_args[index] = process->sandbox_arg_storage[index];
  }
  process->config.sandbox_args = process->sandbox_args;
  process->initialized = 1u;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}

static int write_bytes(process_t *child, const uint8_t *data, size_t size) {
  size_t offset = 0u;
  while (offset < size) {
    size_t written = 0u;
    if (process_write_stdin(child, data + offset, size - offset,
                                  &written) != SALTS_OK || written == 0u)
      return 0;
    offset += written;
  }
  return 1;
}

static size_t read_stdout_all(process_t *child, uint8_t *output,
                              size_t capacity) {
  size_t total = 0u;
  for (;;) {
    size_t count = 0u;
    int result = process_read_stdout(child, output + total,
                                           capacity - total, &count);
    total += count;
    if (result == SALTS_EOF) return total;
    if (result != SALTS_OK || total == capacity) return 0u;
  }
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_process_probe_v1(
    mesh_mgmt_execution_process_v1_t *process) {
  if (!process || !process->initialized)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (!verify_file(process->config.worker_program,process->config.maximum_worker_bytes,
                   process->config.worker_sha256) ||
      (process->config.sandbox_program &&
       !verify_file(process->config.sandbox_program,process->config.maximum_worker_bytes,
                    process->config.sandbox_sha256)))
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
  char address_space[32];
  (void)snprintf(address_space,sizeof(address_space),"%llu",
      (unsigned long long)process->config.maximum_address_space_bytes);
  const char *args[MESH_MGMT_EXECUTION_PROCESS_MAX_SANDBOX_ARGS_V1+4u];
  size_t argc=0u;
  if (process->config.sandbox_program) {
    for (size_t i=0;i<process->config.sandbox_arg_count;++i)
      args[argc++]=process->config.sandbox_args[i];
    args[argc++]=process->config.worker_program;
  }
  args[argc++]="--mesh-execution-worker-probe-v1";
  args[argc++]=address_space;
  args[argc]=NULL;
  process_options_t options;
  process_options_init(&options);
  options.program=process->config.sandbox_program
      ? process->config.sandbox_program : process->config.worker_program;
  options.args=args;
  options.flags=SALTS_PROCESS_PIPE_STDIN|SALTS_PROCESS_CAPTURE_STDOUT|
      SALTS_PROCESS_CAPTURE_STDERR|SALTS_PROCESS_CLEAN_ENVIRONMENT;
  options.timeout_ms=5000u;
  options.max_output_bytes=process->config.maximum_output_bytes;
  process_t *child=NULL;
  process_result_t terminal={0};
  uint8_t response[sizeof(PROBE_MAGIC)+1u];
  mesh_mgmt_execution_runner_result_t rc=MESH_MGMT_EXECUTION_RUNNER_SANDBOX_FAILED;
  if (process_spawn(&options,&child)!=SALTS_OK || !child)
    return rc;
  int closed=process_close_stdin(child);
  if (process_wait(child,&terminal)==SALTS_OK &&
      closed==SALTS_OK && terminal.state==SALTS_PROCESS_EXITED && terminal.exit_code==0 &&
      read_stdout_all(child,response,sizeof(response))==sizeof(PROBE_MAGIC) &&
      memcmp(response,PROBE_MAGIC,sizeof(PROBE_MAGIC))==0)
    rc=MESH_MGMT_EXECUTION_RUNNER_OK;
  process_destroy(child);
  return rc;
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_process_run_v1(
    void *context, const mesh_mgmt_execution_runner_v1_t *runner,
    const mesh_mgmt_execution_request_v1_t *request,
    const mesh_mgmt_execution_effective_policy_v1_t *policy,
    uint64_t now_ms, const mesh_mgmt_execution_runner_io_v1_t *io,
    mesh_mgmt_execution_runner_output_v1_t *out) {
  mesh_mgmt_execution_process_v1_t *process =
      (mesh_mgmt_execution_process_v1_t *)context;
  mesh_mgmt_execution_deployment_v1_t deployment;
  char module_path[SALTS_FS_MAX_PATH];
  char generation[32],address_space[32];
  char deployment_hex[33];
  char digest_hex[65];
  const char *args[MESH_MGMT_EXECUTION_PROCESS_MAX_SANDBOX_ARGS_V1 + 8u];
  uint8_t request_bytes[MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1];
  uint8_t frame[PROCESS_REQUEST_HEADER_SIZE + MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1];
  uint8_t fixed_response[PROCESS_RESPONSE_SIZE + 1u];
  uint8_t *response=fixed_response;
  size_t capture_limit=0u;
  uint8_t key[PROCESS_KEY_SIZE];
  uint8_t expected_hmac[32];
  size_t request_size = 0u;
  size_t arg_count = 0u;
  size_t input_size;
  size_t response_size;
  size_t index;
  process_options_t options;
  process_t *child = NULL;
  process_result_t child_result;
  int32_t runner_code;
  mesh_mgmt_execution_runner_result_t result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
  const uint64_t entered=monotonic_ms();
  if (!process || !process->initialized || !runner || !request || !policy ||
      now_ms == 0u || !out)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  if (mesh_mgmt_execution_request_validate_v1(request, now_ms) !=
      MESH_MGMT_EXECUTION_OK)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (process->config.sandbox_program &&
      !verify_file(process->sandbox_program, process->config.maximum_worker_bytes,
                   process->config.sandbox_sha256)) {
    process->rejected_sandbox++;
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  }
  if (mesh_mgmt_execution_runner_resolve_v1(
          runner, request->deployment_id, request->deployment_generation,
          &deployment, module_path, sizeof(module_path)) !=
      MESH_MGMT_EXECUTION_RUNNER_OK)
    return MESH_MGMT_EXECUTION_RUNNER_NOT_FOUND;
  if (deployment.runtime!=MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1 ||
      !policy->limits.timeout_ms || policy->limits.timeout_ms>3600000u)
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  result=mesh_mgmt_execution_runner_validate_object_v1(request,policy,io);
  if (result!=MESH_MGMT_EXECUTION_RUNNER_OK) return result;
  result=mesh_mgmt_execution_runner_capture_limit_v1(policy,io,&capture_limit);
  if (result!=MESH_MGMT_EXECUTION_RUNNER_OK) return result;
  if (capture_limit>process->config.maximum_output_bytes-PROCESS_RESPONSE_SIZE)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  if (!digest_equal(deployment.module_digest,request->package_digest))
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
  if (!verify_file(process->worker_program,
                   process->config.maximum_worker_bytes,
                   process->config.worker_sha256)) {
    process->rejected_digest++;
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
  }
  if (mesh_mgmt_execution_request_encode_canonical_v1(
          request, request_bytes, sizeof(request_bytes), &request_size) !=
      MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(frame, 0, sizeof(frame));
  memcpy(frame, REQUEST_MAGIC, sizeof(REQUEST_MAGIC));
  mesh_mgmt_wire_write_u16(frame + 4u, 1u);
  if (capture_limit) mesh_mgmt_wire_write_u16(frame+6u,PROCESS_CAPTURE_OUTPUT_FLAG);
  mesh_mgmt_wire_write_u32(frame + 8u, (uint32_t)request_size);
  mesh_mgmt_wire_write_u32(frame + 12u, policy->capabilities);
  if (encode_limits(&policy->limits, frame + 16u) != 64u)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  mesh_mgmt_wire_write_u64(frame + 80u, now_ms);
  memcpy(frame + PROCESS_REQUEST_HEADER_SIZE, request_bytes, request_size);
  if (secure_random(key, sizeof(key)) != 0)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  if (!request_hmac(key, frame, request_bytes, request_size,
                    frame + PROCESS_REQUEST_HMAC_OFFSET)) {
    OPENSSL_cleanse(key, sizeof(key));
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  }
  for (index = 0u; index < 16u; ++index)
    (void)snprintf(deployment_hex + index * 2u, 3u, "%02x", deployment.deployment_id[index]);
  for (index = 0u; index < 32u; ++index)
    (void)snprintf(digest_hex + index * 2u, 3u, "%02x", deployment.module_digest[index]);
  (void)snprintf(generation, sizeof(generation), "%llu",
                 (unsigned long long)deployment.generation);
  if (process->config.sandbox_program)
    for (index = 0u; index < process->config.sandbox_arg_count; ++index)
      args[arg_count++] = process->config.sandbox_args[index];
  if (process->config.sandbox_program) args[arg_count++] = process->worker_program;
  args[arg_count++] = "--mesh-execution-worker-v1";
  args[arg_count++] = module_path;
  args[arg_count++] = deployment_hex;
  args[arg_count++] = generation;
  args[arg_count++] = digest_hex;
  (void)snprintf(address_space,sizeof(address_space),"%llu",
      (unsigned long long)process->config.maximum_address_space_bytes);
  args[arg_count++]=address_space;
  args[arg_count] = NULL;
  process_options_init(&options);
  options.program = process->config.sandbox_program
                        ? process->sandbox_program
                        : process->worker_program;
  options.args = args;
  options.env = NULL;
  options.flags = SALTS_PROCESS_PIPE_STDIN | SALTS_PROCESS_CAPTURE_STDOUT |
                  SALTS_PROCESS_CAPTURE_STDERR | SALTS_PROCESS_CLEAN_ENVIRONMENT;
  uint64_t duration=request->deadline_ms-now_ms;
  if (duration>policy->limits.timeout_ms) duration=policy->limits.timeout_ms;
  uint64_t elapsed=monotonic_ms()-entered;
  if (elapsed>=duration) {
    result=MESH_MGMT_EXECUTION_RUNNER_TIMEOUT;
    goto cleanup;
  }
  options.timeout_ms=duration-elapsed;
  options.max_output_bytes = process->config.maximum_output_bytes;
  if (capture_limit) {
    response=malloc(PROCESS_RESPONSE_SIZE+capture_limit+1u);
    if (!response) {
      result=MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
      goto cleanup;
    }
  }
  if (process_spawn(&options, &child) != SALTS_OK || !child) {
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  ++process->started;
  input_size = PROCESS_REQUEST_HEADER_SIZE + request_size;
  int input_ok=write_bytes(child,key,sizeof(key)) && write_bytes(child,frame,input_size);
  if (input_ok && (policy->capabilities&MESH_MGMT_EXECUTION_CAP_OBJECT_READ))
    input_ok=write_bytes(child,io->object_input,io->object_input_size);
  int closed=process_close_stdin(child);
  if (process_wait(child,&child_result)!=SALTS_OK) {
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  if (child_result.state==SALTS_PROCESS_TIMED_OUT) {
    ++process->timed_out;
    result=MESH_MGMT_EXECUTION_RUNNER_TIMEOUT;
    goto cleanup;
  }
  if (child_result.state==SALTS_PROCESS_OUTPUT_LIMIT_EXCEEDED) {
    ++process->output_exhausted;
    result=MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  if (!input_ok || closed!=SALTS_OK ||
      child_result.state!=SALTS_PROCESS_EXITED || child_result.exit_code!=0) {
    ++process->crashed;
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  response_size=read_stdout_all(child,response,PROCESS_RESPONSE_SIZE+capture_limit+1u);
  if (response_size<PROCESS_RESPONSE_SIZE ||
      memcmp(response, RESPONSE_MAGIC, sizeof(RESPONSE_MAGIC)) != 0 ||
      mesh_mgmt_wire_read_u16(response + 4u) != 1u ||
      mesh_mgmt_wire_read_u16(response + 6u) !=
          (capture_limit?PROCESS_CAPTURE_OUTPUT_FLAG:0u) ||
      mesh_mgmt_wire_read_u32(response + 12u) != PROCESS_OUTPUT_SIZE ||
      !hmac_sha256(key, response, PROCESS_RESPONSE_HMAC_OFFSET,
                   expected_hmac) ||
      !digest_equal(expected_hmac, response + PROCESS_RESPONSE_HMAC_OFFSET) ||
      !decode_output(response + 16u, out)) {
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  runner_code=(int32_t)mesh_mgmt_wire_read_u32(response+8u);
  if (runner_code>MESH_MGMT_EXECUTION_RUNNER_OK ||
      runner_code<MESH_MGMT_EXECUTION_RUNNER_SANDBOX_FAILED ||
      out->open_handles || out->stderr_bytes ||
      out->stdout_bytes>policy->limits.stdout_bytes ||
      out->stdout_bytes>MESH_MGMT_EXECUTION_OUTPUT_DIGEST_MAX_BYTES_V1 ||
      out->stdout_bytes>out->copied_guest_bytes ||
      (out->stdout_bytes &&
       (!(policy->capabilities&MESH_MGMT_EXECUTION_OUTPUT_CAPABILITIES_V1) ||
        (request->output_mode!=MESH_MGMT_EXECUTION_OUTPUT_DIGEST &&
         request->output_mode!=MESH_MGMT_EXECUTION_OUTPUT_M3_OBJECT) ||
        runner_code!=MESH_MGMT_EXECUTION_RUNNER_OK || out->guest_exit_code!=0 ||
        zero_bytes(out->stdout_digest,32u))) ||
      out->host_calls>policy->limits.host_calls ||
      out->copied_guest_bytes>policy->limits.copied_guest_bytes ||
      (policy->capabilities==MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1 &&
       (out->host_calls || out->copied_guest_bytes)) ||
      (out->copied_guest_bytes && !out->host_calls) ||
      (runner_code==MESH_MGMT_EXECUTION_RUNNER_OK && out->invocations!=1u)) {
    memset(out,0,sizeof(*out));
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  /* Parent checks canonical empty digest whenever no output was committed.
   * Capture additionally verifies bytes against the HMAC-bound digest. */
  uint8_t empty_digest[32];
  unsigned int digest_size=0u;
  if (EVP_Digest("",0u,empty_digest,&digest_size,EVP_sha256(),NULL)!=1 ||
      digest_size!=32u ||
      (!out->stdout_bytes && !zero_bytes(out->stdout_digest,32u) &&
       !digest_equal(out->stdout_digest,empty_digest)) ||
      (!zero_bytes(out->stderr_digest,32u) &&
       !digest_equal(out->stderr_digest,empty_digest)) ||
      (runner_code==MESH_MGMT_EXECUTION_RUNNER_OK &&
       (zero_bytes(out->stdout_digest,32u) || zero_bytes(out->stderr_digest,32u)))) {
    memset(out,0,sizeof(*out));
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  const size_t payload_size=response_size-PROCESS_RESPONSE_SIZE;
  if (capture_limit) {
    uint8_t actual_digest[32];
    if (out->stdout_bytes>capture_limit ||
        payload_size!=(size_t)out->stdout_bytes ||
        (payload_size &&
         (EVP_Digest(response+PROCESS_RESPONSE_SIZE,payload_size,actual_digest,
                     &digest_size,EVP_sha256(),NULL)!=1 || digest_size!=32u ||
          !digest_equal(actual_digest,out->stdout_digest)))) {
      memset(out,0,sizeof(*out));
      result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
      goto cleanup;
    }
    if (payload_size) memcpy(io->output_capture,response+PROCESS_RESPONSE_SIZE,payload_size);
  } else if (payload_size) {
    memset(out,0,sizeof(*out));
    result=MESH_MGMT_EXECUTION_RUNNER_CHILD_FAILED;
    goto cleanup;
  }
  if (runner_code==MESH_MGMT_EXECUTION_RUNNER_OK) ++process->succeeded;
  if (runner_code==MESH_MGMT_EXECUTION_RUNNER_SANDBOX_FAILED) ++process->rejected_sandbox;
  result=(mesh_mgmt_execution_runner_result_t)runner_code;
cleanup:
  if (child) process_destroy(child);
  if (response && response!=fixed_response) {
    OPENSSL_cleanse(response,PROCESS_RESPONSE_SIZE+capture_limit+1u);
    free(response);
  }
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(expected_hmac, sizeof(expected_hmac));
  return result;
}

static int parse_hex(const char *text, uint8_t *output, size_t size) {
  size_t index;
  if (!text || strlen(text) != size * 2u) return 0;
  for (index = 0u; index < size; ++index) {
    unsigned int value;
    if (sscanf(text + index * 2u, "%2x", &value) != 1) return 0;
    output[index] = (uint8_t)value;
  }
  return 1;
}

static int worker_write_all(const uint8_t *bytes,size_t size) {
  while (size) {
    ssize_t written=write(STDOUT_FILENO,bytes,size);
    if (written<0 && errno==EINTR) continue;
    if (written<=0) return 0;
    bytes+=(size_t)written;
    size-=(size_t)written;
  }
  return 1;
}

int mesh_mgmt_execution_process_worker_main_v1(int argc, char **argv) {
  mesh_mgmt_execution_runner_v1_t runner;
  mesh_mgmt_execution_deployment_v1_t deployment;
  mesh_mgmt_execution_request_v1_t request;
  mesh_mgmt_execution_effective_policy_v1_t policy;
  mesh_mgmt_execution_runner_output_v1_t output;
  uint8_t key[32];
  uint8_t frame[PROCESS_REQUEST_HEADER_SIZE + MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1];
  uint8_t response[PROCESS_RESPONSE_SIZE];
  uint8_t hmac[32];
  uint32_t request_size;
  uint8_t *object_bytes=NULL;
  size_t object_size=0u;
  uint8_t *output_bytes=NULL;
  size_t capture_limit=0u;
  uint16_t flags=0u;
  mesh_mgmt_execution_runner_io_v1_t object_io={0};
  uint64_t now_ms;
  unsigned long long generation,address_space;
  char extra;
  int runner_code;
  int exit_code = 1;
#ifdef _WIN32
  (void)_setmode(_fileno(stdin), _O_BINARY);
  (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
  if (mesh_mgmt_execution_linux_close_inherited_v1()!=0)
    return 2;
  if (argc==3 && strcmp(argv[1],"--mesh-execution-worker-probe-v1")==0) {
    if (sscanf(argv[2],"%llu%c",&address_space,&extra)!=1 ||
        fgetc(stdin)!=EOF || ferror(stdin) ||
        mesh_mgmt_execution_linux_limit_v1((uint64_t)address_space,1000u)!=0 ||
        mesh_mgmt_execution_linux_sandbox_enter_v1(NULL)!=0 ||
        write(STDOUT_FILENO,PROBE_MAGIC,sizeof(PROBE_MAGIC))!=(ssize_t)sizeof(PROBE_MAGIC))
      return 3;
    return 0;
  }
  if (argc!=7 || strcmp(argv[1],"--mesh-execution-worker-v1")!=0 ||
      sscanf(argv[4],"%llu%c",&generation,&extra)!=1 || !generation ||
      sscanf(argv[6],"%llu%c",&address_space,&extra)!=1)
    return 2;
  memset(&deployment, 0, sizeof(deployment));
  if (!parse_hex(argv[3], deployment.deployment_id,
                 sizeof(deployment.deployment_id)) ||
      !parse_hex(argv[5], deployment.module_digest,
                 sizeof(deployment.module_digest)))
    return 2;
  deployment.generation = (uint64_t)generation;
  deployment.module_path = argv[2];
  if (fread(key, 1u, sizeof(key), stdin) != sizeof(key) ||
      fread(frame, 1u, PROCESS_REQUEST_HEADER_SIZE, stdin) !=
          PROCESS_REQUEST_HEADER_SIZE ||
      memcmp(frame, REQUEST_MAGIC, sizeof(REQUEST_MAGIC)) != 0 ||
      mesh_mgmt_wire_read_u16(frame + 4u) != 1u ||
      mesh_mgmt_wire_read_u16(frame + 6u)>PROCESS_CAPTURE_OUTPUT_FLAG)
    goto cleanup;
  request_size = mesh_mgmt_wire_read_u32(frame + 8u);
  if (request_size == 0u ||
      request_size > MESH_MGMT_EXECUTION_REQUEST_CANONICAL_MAX_SIZE_V1 ||
      fread(frame + PROCESS_REQUEST_HEADER_SIZE, 1u, request_size, stdin) !=
          request_size ||
      !request_hmac(key, frame, frame + PROCESS_REQUEST_HEADER_SIZE,
                    request_size, hmac) ||
      !digest_equal(hmac, frame + PROCESS_REQUEST_HMAC_OFFSET) ||
      mesh_mgmt_execution_request_decode_canonical_v1(
          frame + PROCESS_REQUEST_HEADER_SIZE, request_size, &request) !=
          MESH_MGMT_EXECUTION_RESULT_OK)
    goto cleanup;
  memset(&policy, 0, sizeof(policy));
  policy.capabilities = mesh_mgmt_wire_read_u32(frame + 12u);
  now_ms = mesh_mgmt_wire_read_u64(frame + 80u);
  if (!decode_limits(frame+16u,&policy.limits) || !now_ms ||
      request.deadline_ms<=now_ms ||
      mesh_mgmt_execution_linux_limit_v1((uint64_t)address_space,
          policy.limits.timeout_ms)!=0 ||
      mesh_mgmt_execution_runner_validate_input_v1(&request,&policy)!=MESH_MGMT_EXECUTION_RUNNER_OK)
    goto cleanup;
  flags=mesh_mgmt_wire_read_u16(frame+6u);
  if (flags&PROCESS_CAPTURE_OUTPUT_FLAG) {
    if (!(policy.capabilities&MESH_MGMT_EXECUTION_OUTPUT_CAPABILITIES_V1) ||
        !policy.limits.stdout_bytes ||
        policy.limits.stdout_bytes>PROCESS_MAX_FRAME_BYTES-PROCESS_RESPONSE_SIZE)
      goto cleanup;
    capture_limit=(size_t)policy.limits.stdout_bytes;
    output_bytes=malloc(capture_limit);
    if (!output_bytes) goto cleanup;
    object_io.output_capture=output_bytes;
    object_io.output_capture_capacity=capture_limit;
  }
  /* The authenticated request already commits exact object length and
   * SHA-256. Apply OS limits before allocating/receiving its bounded bytes. */
  if (policy.capabilities&MESH_MGMT_EXECUTION_CAP_OBJECT_READ) {
    object_size=(size_t)request.input_length;
    object_bytes=malloc(object_size);
    if (!object_bytes || fread(object_bytes,1u,object_size,stdin)!=object_size)
      goto cleanup;
    object_io.object_input=object_bytes;
    object_io.object_input_size=object_size;
  }
  if (fgetc(stdin)!=EOF || ferror(stdin) ||
      mesh_mgmt_execution_runner_validate_object_v1(&request,&policy,&object_io)!=MESH_MGMT_EXECUTION_RUNNER_OK ||
      mesh_mgmt_execution_runner_init_v1(&runner,1u)!=MESH_MGMT_EXECUTION_RUNNER_OK)
    goto cleanup;
  if (mesh_mgmt_execution_runner_register_v1(&runner, &deployment) !=
      MESH_MGMT_EXECUTION_RUNNER_OK) {
    mesh_mgmt_execution_runner_destroy_v1(&runner);
    goto cleanup;
  }
  memset(&output, 0, sizeof(output));
  runner_code=mesh_mgmt_execution_runner_run_guarded_v1(
      &runner,&request,&policy,now_ms,&object_io,
      mesh_mgmt_execution_linux_sandbox_enter_v1,NULL,&output);
  mesh_mgmt_execution_runner_destroy_v1(&runner);
  memset(response, 0, sizeof(response));
  memcpy(response, RESPONSE_MAGIC, sizeof(RESPONSE_MAGIC));
  mesh_mgmt_wire_write_u16(response + 4u, 1u);
  mesh_mgmt_wire_write_u16(response+6u,flags);
  mesh_mgmt_wire_write_u32(response + 8u, (uint32_t)runner_code);
  mesh_mgmt_wire_write_u32(response + 12u, PROCESS_OUTPUT_SIZE);
  if (encode_output(&output, response + 16u) != PROCESS_OUTPUT_SIZE ||
      !hmac_sha256(key, response, PROCESS_RESPONSE_HMAC_OFFSET,
                   response + PROCESS_RESPONSE_HMAC_OFFSET) ||
      !worker_write_all(response,sizeof(response)) ||
      (capture_limit && !worker_write_all(output_bytes,(size_t)output.stdout_bytes)))
    goto cleanup;
  exit_code = 0;
cleanup:
  if (output_bytes) {
    OPENSSL_cleanse(output_bytes,capture_limit);
    free(output_bytes);
  }
  if (object_bytes) {
    OPENSSL_cleanse(object_bytes,object_size);
    free(object_bytes);
  }
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(hmac, sizeof(hmac));
  return exit_code;
}

void mesh_mgmt_execution_process_destroy_v1(
    mesh_mgmt_execution_process_v1_t *process) {
  if (process) memset(process, 0, sizeof(*process));
}
