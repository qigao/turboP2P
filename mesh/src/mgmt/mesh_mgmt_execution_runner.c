#include "mesh_mgmt_execution_runner.h"

#include <core/clock.h>
#include <crypto/sha256.h>
#include <crypto/symmetric.h>
#include <file/fs.h>
#if defined(TURBO_P2P_ENABLE_WASM_EXECUTION) && TURBO_P2P_ENABLE_WASM_EXECUTION
#include <turbowasm.h>
#include <wasi.h>
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MESH_MGMT_EXECUTION_RUNNER_HASH_CHUNK (16u * 1024u)

struct mesh_mgmt_execution_deployment_entry_v1_s {
  uint8_t deployment_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint64_t generation;
  uint8_t module_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  char module_path[SALTS_FS_MAX_PATH];
  mesh_mgmt_execution_deployment_runtime_v1_t runtime;
  uint8_t occupied;
};

#if defined(TURBO_P2P_ENABLE_WASM_EXECUTION) && TURBO_P2P_ENABLE_WASM_EXECUTION
typedef struct {
  const mesh_mgmt_execution_runner_io_v1_t *io;
  const uint8_t *stdin_data;
  size_t stdin_size;
  size_t stdin_offset;
  uint64_t max_stdout_bytes;
  uint64_t max_stderr_bytes;
  uint64_t max_host_calls;
  uint64_t max_copied_bytes;
  salts_crypto_sha256_ctx_t stdout_hash;
  salts_crypto_sha256_ctx_t stderr_hash;
  uint64_t stdout_bytes;
  uint64_t stderr_bytes;
  uint64_t host_calls;
  uint64_t copied_guest_bytes;
  uint64_t deadline_monotonic_ms;
  int32_t proc_exit_code;
  uint8_t proc_exited;
  uint8_t limit_exceeded;
} runner_io_context_t;
#endif

int mesh_mgmt_execution_runner_wasm_enabled_v1(void) {
#if defined(TURBO_P2P_ENABLE_WASM_EXECUTION) && TURBO_P2P_ENABLE_WASM_EXECUTION
  return 1;
#else
  return 0;
#endif
}

static int bytes_are_zero(const uint8_t *bytes, size_t size) {
  size_t index;

  for (index = 0u; index < size; ++index) {
    if (bytes[index] != 0u)
      return 0;
  }
  return 1;
}

static int path_is_absolute(const char *path) {
  if (!path || path[0] == '\0')
    return 0;
  if (path[0] == '/')
    return 1;
  if ((path[0] == '\\' && path[1] == '\\') ||
      (isalpha((unsigned char)path[0]) && path[1] == ':' &&
       (path[2] == '/' || path[2] == '\\')))
    return 1;
  return 0;
}

static const mesh_mgmt_execution_deployment_entry_v1_t *find_deployment(
    const mesh_mgmt_execution_runner_v1_t *runner,
    const uint8_t deployment_id[MESH_MGMT_EXECUTION_ID_SIZE],
    uint64_t generation) {
  size_t index;

  for (index = 0u; index < runner->capacity; ++index) {
    const mesh_mgmt_execution_deployment_entry_v1_t *entry =
        &runner->entries[index];
    if (entry->occupied && entry->generation == generation &&
        memcmp(entry->deployment_id, deployment_id,
               MESH_MGMT_EXECUTION_ID_SIZE) == 0)
      return entry;
  }
  return NULL;
}

#if defined(TURBO_P2P_ENABLE_WASM_EXECUTION) && TURBO_P2P_ENABLE_WASM_EXECUTION
static void copy_status_error(turbowasm_status status, turbowasm_trap trap,
                              mesh_mgmt_execution_runner_output_v1_t *out) {
  const char *text =
      trap != TURBOWASM_TRAP_NONE ? turbowasm_trap_string(trap)
                                  : turbowasm_status_string(status);
  if (!text)
    return;
  (void)snprintf(out->error_text, sizeof(out->error_text), "%s", text);
}

static bool runner_should_interrupt(void *context) {
  runner_io_context_t *io = (runner_io_context_t *)context;
  if (!io)
    return true;
  if (io->limit_exceeded)
    return true;
  if (io->deadline_monotonic_ms != 0u &&
      monotonic_ms() >= io->deadline_monotonic_ms)
    return true;
  return false;
}

static uint32_t runner_wasi_fd_read(void *context, uint32_t fd,
                                    const turbowasm_wasi_buffer *buffers,
                                    size_t buffer_count, uint32_t *out_read) {
  runner_io_context_t *io = (runner_io_context_t *)context;
  size_t index;
  uint32_t total = 0u;

  if (!io || !out_read)
    return TURBOWASM_WASI_ERRNO_INVAL;
  *out_read = 0u;
  if (io->host_calls >= io->max_host_calls) {
    io->limit_exceeded = 1u;
    return TURBOWASM_WASI_ERRNO_NOMEM;
  }
  io->host_calls++;
  if (fd != 0u)
    return TURBOWASM_WASI_ERRNO_BADF;
  for (index = 0u; index < buffer_count && io->stdin_offset < io->stdin_size;
       ++index) {
    size_t remaining = io->stdin_size - io->stdin_offset;
    size_t chunk = buffers[index].size < remaining ? buffers[index].size
                                                   : remaining;
    if (chunk == 0u)
      continue;
    if (chunk > io->max_copied_bytes - io->copied_guest_bytes) {
      io->limit_exceeded = 1u;
      return TURBOWASM_WASI_ERRNO_NOMEM;
    }
    memcpy(buffers[index].data, io->stdin_data + io->stdin_offset, chunk);
    io->stdin_offset += chunk;
    io->copied_guest_bytes += chunk;
    total += (uint32_t)chunk;
  }
  *out_read = total;
  return TURBOWASM_WASI_ERRNO_SUCCESS;
}

static uint32_t runner_wasi_fd_write(
    void *context, uint32_t fd, const turbowasm_wasi_const_buffer *buffers,
    size_t buffer_count, uint32_t *out_written) {
  runner_io_context_t *io = (runner_io_context_t *)context;
  size_t index;
  uint32_t total = 0u;

  if (!io || !out_written)
    return TURBOWASM_WASI_ERRNO_INVAL;
  *out_written = 0u;
  if (io->host_calls >= io->max_host_calls) {
    io->limit_exceeded = 1u;
    return TURBOWASM_WASI_ERRNO_NOMEM;
  }
  io->host_calls++;
  if (fd != 1u && fd != 2u)
    return TURBOWASM_WASI_ERRNO_BADF;
  for (index = 0u; index < buffer_count; ++index) {
    const uint8_t *data = buffers[index].data;
    size_t size = buffers[index].size;
    if (size == 0u)
      continue;
    if (size > io->max_copied_bytes - io->copied_guest_bytes) {
      io->limit_exceeded = 1u;
      return TURBOWASM_WASI_ERRNO_NOMEM;
    }
    if (fd == 1u) {
      if (size > io->max_stdout_bytes - io->stdout_bytes) {
        io->limit_exceeded = 1u;
        return TURBOWASM_WASI_ERRNO_FBIG;
      }
      if (salts_crypto_sha256_update(&io->stdout_hash, data, size) !=
          SALTS_CRYPTO_OK)
        return TURBOWASM_WASI_ERRNO_IO;
      io->stdout_bytes += size;
      if (io->io && io->io->write_stdout &&
          io->io->write_stdout(data, size, io->io->user_data) != 0)
        return TURBOWASM_WASI_ERRNO_IO;
    } else {
      if (size > io->max_stderr_bytes - io->stderr_bytes) {
        io->limit_exceeded = 1u;
        return TURBOWASM_WASI_ERRNO_FBIG;
      }
      if (salts_crypto_sha256_update(&io->stderr_hash, data, size) !=
          SALTS_CRYPTO_OK)
        return TURBOWASM_WASI_ERRNO_IO;
      io->stderr_bytes += size;
      if (io->io && io->io->write_stderr &&
          io->io->write_stderr(data, size, io->io->user_data) != 0)
        return TURBOWASM_WASI_ERRNO_IO;
    }
    io->copied_guest_bytes += size;
    total += (uint32_t)size;
  }
  *out_written = total;
  return TURBOWASM_WASI_ERRNO_SUCCESS;
}

static void runner_wasi_proc_exit(void *context, turbowasm_instance *caller,
                                  uint32_t exit_code) {
  runner_io_context_t *io = (runner_io_context_t *)context;
  (void)caller;
  if (!io)
    return;
  io->proc_exit_code = (int32_t)exit_code;
  io->proc_exited = 1u;
}

static mesh_mgmt_execution_runner_result_t finish_output_hashes(
    runner_io_context_t *context,
    mesh_mgmt_execution_runner_output_v1_t *out) {
  if (salts_crypto_sha256_final(&context->stdout_hash, out->stdout_digest) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_final(&context->stderr_hash, out->stderr_digest) !=
          SALTS_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
  out->stdout_bytes = context->stdout_bytes;
  out->stderr_bytes = context->stderr_bytes;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}

static mesh_mgmt_execution_runner_result_t read_module_bytes(
    const char *module_path, uint32_t max_module_bytes, uint8_t **out_bytes,
    size_t *out_size, uint8_t out_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE]) {
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  uint8_t *bytes = NULL;
  size_t total = 0u;
  int read_size;
  mesh_mgmt_execution_runner_result_t result = MESH_MGMT_EXECUTION_RUNNER_IO;

  *out_bytes = NULL;
  *out_size = 0u;
  if (fs_stat(module_path, &stat) != 0 || !stat.is_file)
    return MESH_MGMT_EXECUTION_RUNNER_IO;
  if (stat.size == 0u || stat.size > max_module_bytes || stat.size > SIZE_MAX)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  bytes = (uint8_t *)malloc((size_t)stat.size);
  if (!bytes)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  file = fs_open(module_path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE)
    goto cleanup;
  while (total < (size_t)stat.size) {
    read_size = fs_read(file, (char *)bytes + total, (size_t)stat.size - total);
    if (read_size <= 0)
      goto cleanup;
    total += (size_t)read_size;
  }
  {
    uint8_t extra;
    if (fs_read(file, (char *)&extra, 1u) != 0)
      goto cleanup;
  }
  if (fs_close(file) != 0) {
    file = SALTS_INVALID_FILE;
    goto cleanup;
  }
  file = SALTS_INVALID_FILE;
  if (salts_crypto_sha256(bytes, total, out_digest) != SALTS_CRYPTO_OK) {
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }
  *out_bytes = bytes;
  *out_size = total;
  return MESH_MGMT_EXECUTION_RUNNER_OK;

cleanup:
  if (file != SALTS_INVALID_FILE)
    (void)fs_close(file);
  free(bytes);
  return result;
}
#endif /* TURBO_P2P_ENABLE_WASM_EXECUTION */

mesh_mgmt_execution_runner_result_t
mesh_mgmt_execution_runner_module_digest_v1(
    const char *module_path, uint32_t max_module_bytes,
    uint8_t out_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    uint64_t *out_module_bytes) {
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  salts_crypto_sha256_ctx_t hash;
  uint8_t buffer[MESH_MGMT_EXECUTION_RUNNER_HASH_CHUNK];
  uint64_t total = 0u;
  int read_size;
  mesh_mgmt_execution_runner_result_t result =
      MESH_MGMT_EXECUTION_RUNNER_IO;

  if (!module_path || !out_digest || max_module_bytes == 0u)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (!path_is_absolute(module_path) ||
      strlen(module_path) >= SALTS_FS_MAX_PATH)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_DEPLOYMENT;
  if (fs_stat(module_path, &stat) != 0 || !stat.is_file)
    return MESH_MGMT_EXECUTION_RUNNER_IO;
  if (stat.size == 0u || stat.size > max_module_bytes)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;

  if (salts_crypto_sha256_init(&hash) != SALTS_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  file = fs_open(module_path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE)
    goto cleanup;

  while ((read_size = fs_read(file, (char *)buffer, sizeof(buffer))) > 0) {
    total += (uint64_t)read_size;
    if (total > max_module_bytes ||
        salts_crypto_sha256_update(&hash, buffer, (size_t)read_size) !=
            SALTS_CRYPTO_OK) {
      result = MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
      goto cleanup;
    }
  }
  if (read_size < 0 || total != stat.size)
    goto cleanup;
  if (salts_crypto_sha256_final(&hash, out_digest) != SALTS_CRYPTO_OK)
    goto cleanup;
  if (out_module_bytes)
    *out_module_bytes = total;
  result = MESH_MGMT_EXECUTION_RUNNER_OK;

cleanup:
  if (file != SALTS_INVALID_FILE && fs_close(file) != 0)
    result = MESH_MGMT_EXECUTION_RUNNER_IO;
  return result;
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_runner_init_v1(
    mesh_mgmt_execution_runner_v1_t *runner, size_t capacity) {
  if (!runner)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(runner, 0, sizeof(*runner));
  if (capacity == 0u ||
      capacity > MESH_MGMT_EXECUTION_RUNNER_MAX_DEPLOYMENTS)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  runner->entries = (mesh_mgmt_execution_deployment_entry_v1_t *)calloc(
      capacity, sizeof(*runner->entries));
  if (!runner->entries)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  runner->capacity = capacity;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}

void mesh_mgmt_execution_runner_destroy_v1(
    mesh_mgmt_execution_runner_v1_t *runner) {
  if (!runner)
    return;
  free(runner->entries);
  memset(runner, 0, sizeof(*runner));
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_runner_register_v1(
    mesh_mgmt_execution_runner_v1_t *runner,
    const mesh_mgmt_execution_deployment_v1_t *deployment) {
  mesh_mgmt_execution_deployment_entry_v1_t *free_entry = NULL;
  size_t path_size;
  size_t index;

  if (!runner || !runner->entries || !deployment || !deployment->module_path)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  path_size = strlen(deployment->module_path);
  if (bytes_are_zero(deployment->deployment_id,
                     MESH_MGMT_EXECUTION_ID_SIZE) ||
      deployment->generation == 0u ||
      bytes_are_zero(deployment->module_digest,
                     MESH_MGMT_EXECUTION_DIGEST_SIZE) ||
      (deployment->runtime != MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1 &&
       deployment->runtime !=
           MESH_MGMT_EXECUTION_DEPLOYMENT_NATIVE_PROCESS_V1) ||
      !path_is_absolute(deployment->module_path) || path_size == 0u ||
      path_size >= SALTS_FS_MAX_PATH)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_DEPLOYMENT;

  for (index = 0u; index < runner->capacity; ++index) {
    mesh_mgmt_execution_deployment_entry_v1_t *entry =
        &runner->entries[index];
    if (!entry->occupied) {
      if (!free_entry)
        free_entry = entry;
      continue;
    }
    if (entry->generation == deployment->generation &&
        memcmp(entry->deployment_id, deployment->deployment_id,
               MESH_MGMT_EXECUTION_ID_SIZE) == 0) {
      if (memcmp(entry->module_digest, deployment->module_digest,
                 MESH_MGMT_EXECUTION_DIGEST_SIZE) == 0 &&
          entry->runtime == deployment->runtime &&
          strcmp(entry->module_path, deployment->module_path) == 0)
        return MESH_MGMT_EXECUTION_RUNNER_OK;
      return MESH_MGMT_EXECUTION_RUNNER_CONFLICT;
    }
  }

  if (!free_entry)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  memcpy(free_entry->deployment_id, deployment->deployment_id,
         MESH_MGMT_EXECUTION_ID_SIZE);
  free_entry->generation = deployment->generation;
  memcpy(free_entry->module_digest, deployment->module_digest,
         MESH_MGMT_EXECUTION_DIGEST_SIZE);
  free_entry->runtime = deployment->runtime;
  memcpy(free_entry->module_path, deployment->module_path, path_size + 1u);
  free_entry->occupied = 1u;
  runner->count += 1u;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_runner_resolve_v1(
    const mesh_mgmt_execution_runner_v1_t *runner,
    const uint8_t deployment_id[MESH_MGMT_EXECUTION_ID_SIZE],
    uint64_t generation, mesh_mgmt_execution_deployment_v1_t *out_deployment,
    char *module_path, size_t module_path_capacity) {
  const mesh_mgmt_execution_deployment_entry_v1_t *entry;
  size_t path_size;
  if (!runner || !runner->entries || !deployment_id || generation == 0u ||
      !out_deployment || !module_path)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  entry = find_deployment(runner, deployment_id, generation);
  if (!entry) return MESH_MGMT_EXECUTION_RUNNER_NOT_FOUND;
  path_size = strlen(entry->module_path) + 1u;
  if (module_path_capacity < path_size)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  memset(out_deployment, 0, sizeof(*out_deployment));
  memcpy(out_deployment->deployment_id, entry->deployment_id,
         sizeof(out_deployment->deployment_id));
  out_deployment->generation = entry->generation;
  memcpy(out_deployment->module_digest, entry->module_digest,
         sizeof(out_deployment->module_digest));
  out_deployment->runtime = entry->runtime;
  memcpy(module_path, entry->module_path, path_size);
  out_deployment->module_path = module_path;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}

#if defined(TURBO_P2P_ENABLE_WASM_EXECUTION) && TURBO_P2P_ENABLE_WASM_EXECUTION
static int find_entry_export(const turbowasm_module *module,
                             uint32_t *out_function_index) {
  size_t count = turbowasm_module_export_count(module);
  size_t index;
  uint32_t start_index = UINT32_MAX;

  for (index = 0u; index < count; ++index) {
    const turbowasm_export_desc *exp = turbowasm_module_export_at(module, index);
    if (!exp || exp->kind != TURBOWASM_EXTERN_FUNCTION)
      continue;
    if (exp->name.size == 10u &&
        memcmp(exp->name.bytes, "turbo_main", 10u) == 0) {
      *out_function_index = exp->item_index;
      return 1;
    }
    if (exp->name.size == 6u && memcmp(exp->name.bytes, "_start", 6u) == 0) {
      start_index = exp->item_index;
    }
  }
  if (start_index != UINT32_MAX) {
    *out_function_index = start_index;
    return 1;
  }
  return 0;
}

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_runner_run_v1(
    const mesh_mgmt_execution_runner_v1_t *runner,
    const mesh_mgmt_execution_request_v1_t *request,
    const mesh_mgmt_execution_effective_policy_v1_t *effective_policy,
    uint64_t now_ms, const mesh_mgmt_execution_runner_io_v1_t *io,
    mesh_mgmt_execution_runner_output_v1_t *out) {
  const mesh_mgmt_execution_deployment_entry_v1_t *deployment;
  turbowasm_runtime_config runtime_config;
  turbowasm_wasi_preview1_config wasi_config;
  turbowasm_execution_options exec_options;
  turbowasm_module module = {0};
  turbowasm_wasi_preview1 wasi = {0};
  turbowasm_linker linker = {0};
  turbowasm_instance instance = {0};
  turbowasm_trap trap = TURBOWASM_TRAP_NONE;
  turbowasm_status status = TURBOWASM_OK;
  turbowasm_value call_results[1];
  size_t result_count = 0u;
  uint32_t entry_index = 0u;
  uint8_t *module_bytes = NULL;
  size_t module_size = 0u;
  runner_io_context_t io_context;
  uint8_t digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  mesh_mgmt_execution_runner_result_t result =
      MESH_MGMT_EXECUTION_RUNNER_RUNTIME;

  if (!runner || !runner->entries || !request || !effective_policy || !out)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  if (mesh_mgmt_execution_request_validate_v1(request, now_ms) !=
      MESH_MGMT_EXECUTION_OK)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if ((request->input_kind != MESH_MGMT_EXECUTION_INPUT_NONE &&
       request->input_kind != MESH_MGMT_EXECUTION_INPUT_INLINE) ||
      (request->output_mode != MESH_MGMT_EXECUTION_OUTPUT_NONE &&
       request->output_mode != MESH_MGMT_EXECUTION_OUTPUT_DIGEST))
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (effective_policy->capabilities !=
      MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1)
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (request->inline_input_size > effective_policy->limits.input_bytes)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;

  deployment =
      find_deployment(runner, request->deployment_id,
                      request->deployment_generation);
  if (!deployment)
    return MESH_MGMT_EXECUTION_RUNNER_NOT_FOUND;
  if (deployment->runtime != MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1)
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (salts_crypto_equal(deployment->module_digest, request->package_digest,
                         MESH_MGMT_EXECUTION_DIGEST_SIZE) != SALTS_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;

  result = read_module_bytes(deployment->module_path,
                             effective_policy->limits.module_bytes,
                             &module_bytes, &module_size, digest);
  if (result != MESH_MGMT_EXECUTION_RUNNER_OK)
    return result;
  if (salts_crypto_equal(digest, deployment->module_digest,
                         MESH_MGMT_EXECUTION_DIGEST_SIZE) != SALTS_CRYPTO_OK) {
    free(module_bytes);
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
  }

  memset(&io_context, 0, sizeof(io_context));
  io_context.io = io;
  io_context.stdin_data =
      request->input_kind == MESH_MGMT_EXECUTION_INPUT_INLINE
          ? request->inline_input
          : NULL;
  io_context.stdin_size = request->inline_input_size;
  io_context.max_stdout_bytes = effective_policy->limits.stdout_bytes;
  io_context.max_stderr_bytes = effective_policy->limits.stderr_bytes;
  io_context.max_host_calls = effective_policy->limits.host_calls;
  io_context.max_copied_bytes = effective_policy->limits.copied_guest_bytes;
  io_context.deadline_monotonic_ms =
      effective_policy->limits.timeout_ms != 0u
          ? monotonic_ms() + effective_policy->limits.timeout_ms
          : 0u;
  if (salts_crypto_sha256_init(&io_context.stdout_hash) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_init(&io_context.stderr_hash) != SALTS_CRYPTO_OK) {
    result = MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
    goto cleanup;
  }

  turbowasm_runtime_config_init(&runtime_config);
  runtime_config.limits.max_module_bytes =
      effective_policy->limits.module_bytes;
  runtime_config.limits.max_linear_memory_bytes =
      effective_policy->limits.linear_memory_bytes;

  status = turbowasm_module_load_borrowed_with_config(
      &module, module_bytes, module_size, &runtime_config);
  if (status != TURBOWASM_OK) {
    out->runtime_code = (int32_t)status;
    out->runtime_stage = 1;
    out->modules_rejected = 1u;
    copy_status_error(status, TURBOWASM_TRAP_NONE, out);
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }
  out->modules_loaded = 1u;

  if (!find_entry_export(&module, &entry_index)) {
    out->runtime_code = (int32_t)TURBOWASM_INVALID_ARGUMENT;
    out->runtime_stage = 2;
    (void)snprintf(out->error_text, sizeof(out->error_text),
                   "missing turbo_main or _start export");
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }

  memset(&wasi_config, 0, sizeof(wasi_config));
  wasi_config.allow_fd_read = true;
  wasi_config.fd_read = runner_wasi_fd_read;
  wasi_config.fd_read_context = &io_context;
  wasi_config.allow_fd_write = true;
  wasi_config.fd_write = runner_wasi_fd_write;
  wasi_config.fd_write_context = &io_context;
  wasi_config.allow_proc_exit = true;
  wasi_config.proc_exit = runner_wasi_proc_exit;
  wasi_config.proc_exit_context = &io_context;

  status = turbowasm_wasi_preview1_init(&wasi, &wasi_config);
  if (status != TURBOWASM_OK) {
    out->runtime_code = (int32_t)status;
    out->runtime_stage = 2;
    copy_status_error(status, TURBOWASM_TRAP_NONE, out);
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }
  status = turbowasm_linker_init_with_config(&linker, &runtime_config);
  if (status != TURBOWASM_OK ||
      (status = turbowasm_wasi_preview1_define(&wasi, &linker)) !=
          TURBOWASM_OK) {
    out->runtime_code = (int32_t)status;
    out->runtime_stage = 2;
    copy_status_error(status, TURBOWASM_TRAP_NONE, out);
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }

  memset(&exec_options, 0, sizeof(exec_options));
  exec_options.fuel = effective_policy->limits.control_flow_steps;
  exec_options.has_fuel_limit = effective_policy->limits.control_flow_steps != 0u;
  exec_options.should_interrupt = runner_should_interrupt;
  exec_options.interrupt_context = &io_context;

  status = turbowasm_instance_create_linked_with_options(
      &instance, &module, &linker, &exec_options, &trap);
  if (status != TURBOWASM_OK) {
    out->runtime_code = (int32_t)status;
    out->runtime_stage = 3;
    copy_status_error(status, trap, out);
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
    goto cleanup;
  }

  memset(call_results, 0, sizeof(call_results));
  trap = TURBOWASM_TRAP_NONE;
  out->invocations = 1u;
  status = turbowasm_instance_invoke_with_options(
      &instance, entry_index, NULL, 0u, call_results, 1u, &result_count, &trap,
      &exec_options);
  out->host_calls = io_context.host_calls;
  out->copied_guest_bytes = io_context.copied_guest_bytes;

  result = finish_output_hashes(&io_context, out);
  if (result != MESH_MGMT_EXECUTION_RUNNER_OK)
    goto cleanup;

  if (status == TURBOWASM_INTERRUPTED && io_context.proc_exited) {
    out->runtime_code = 0;
    out->runtime_stage = 4;
    out->guest_exit_code = io_context.proc_exit_code;
    result = MESH_MGMT_EXECUTION_RUNNER_OK;
  } else if (status == TURBOWASM_OK) {
    out->runtime_code = 0;
    out->runtime_stage = 4;
    out->guest_exit_code =
        (result_count == 1u && call_results[0].kind == TURBOWASM_VALUE_I32)
            ? call_results[0].as.i32
            : 0;
    result = MESH_MGMT_EXECUTION_RUNNER_OK;
  } else {
    out->runtime_code = (int32_t)status;
    out->runtime_stage = 4;
    copy_status_error(status, trap, out);
    result = MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
  }

cleanup:
  if (instance.impl)
    turbowasm_instance_destroy(&instance);
  if (linker.impl)
    turbowasm_linker_destroy(&linker);
  if (wasi.impl)
    turbowasm_wasi_preview1_destroy(&wasi);
  if (module.impl)
    turbowasm_module_destroy(&module);
  free(module_bytes);
  return result;
}
#else
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_runner_run_v1(
    const mesh_mgmt_execution_runner_v1_t *runner,
    const mesh_mgmt_execution_request_v1_t *request,
    const mesh_mgmt_execution_effective_policy_v1_t *effective_policy,
    uint64_t now_ms, const mesh_mgmt_execution_runner_io_v1_t *io,
    mesh_mgmt_execution_runner_output_v1_t *out) {
  const mesh_mgmt_execution_deployment_entry_v1_t *deployment;
  (void)io;

  if (!runner || !runner->entries || !request || !effective_policy || !out)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  if (mesh_mgmt_execution_request_validate_v1(request, now_ms) !=
      MESH_MGMT_EXECUTION_OK)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if ((request->input_kind != MESH_MGMT_EXECUTION_INPUT_NONE &&
       request->input_kind != MESH_MGMT_EXECUTION_INPUT_INLINE) ||
      (request->output_mode != MESH_MGMT_EXECUTION_OUTPUT_NONE &&
       request->output_mode != MESH_MGMT_EXECUTION_OUTPUT_DIGEST))
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (effective_policy->capabilities !=
      MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1)
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (request->inline_input_size > effective_policy->limits.input_bytes)
    return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;

  deployment =
      find_deployment(runner, request->deployment_id,
                      request->deployment_generation);
  if (!deployment)
    return MESH_MGMT_EXECUTION_RUNNER_NOT_FOUND;
  if (deployment->runtime != MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1)
    return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  if (salts_crypto_equal(deployment->module_digest, request->package_digest,
                         MESH_MGMT_EXECUTION_DIGEST_SIZE) != SALTS_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;

  (void)snprintf(out->error_text, sizeof(out->error_text),
                 "wasm execution backend disabled at build time");
  return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
}
#endif /* TURBO_P2P_ENABLE_WASM_EXECUTION */
