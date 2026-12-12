#include "mesh_product_controller_backend_worker.h"

#include "mesh_mgmt_crypto.h"

#include <core/clock.h>

#include <stdlib.h>
#include <string.h>

enum {
  BACKEND_WORKER_QUEUE_CAPACITY_V1 = 1,
  BACKEND_WORKER_JOB_QUERY_V1 = 1,
  BACKEND_WORKER_JOB_NETWORK_V1,
  BACKEND_WORKER_JOB_RESOURCE_V1,
  BACKEND_WORKER_JOB_OPERATION_V1,
  BACKEND_WORKER_JOB_WATCH_V1
};

static int config_valid(const mesh_product_controller_backend_worker_config_v1_t *config) {
  return config && config->max_request_bytes > 0u &&
         config->max_response_bytes > 0u && config->call_timeout_ms > 0u &&
         !config->backend.store && config->backend.authorize &&
         config->backend.domain_query && config->backend.realtime_ms &&
         config->backend.resolve_mesh;
}

static void worker_wait_ms(const mesh_product_controller_backend_worker_v1_t *worker,
                           uint32_t wait_ms) {
  if (worker->config.wait_ms)
    worker->config.wait_ms(worker->config.wait_context, wait_ms);
  else
    sleep_ms(wait_ms);
}

static int copy_text(char *output, size_t capacity, const char *input, int required) {
  size_t size;
  if (!output || capacity == 0u || (!input && required))
    return 0;
  if (!input) {
    output[0] = '\0';
    return 1;
  }
  size = strlen(input);
  if (size == 0u || size >= capacity)
    return 0;
  memcpy(output, input, size + 1u);
  return 1;
}

static mesh_control_result_t store_result(mesh_product_store_result_v1_t result) {
  switch (result) {
  case MESH_PRODUCT_STORE_OK:
    return MESH_CONTROL_OK;
  case MESH_PRODUCT_STORE_INVALID_ARG:
    return MESH_CONTROL_INVALID_ARG;
  case MESH_PRODUCT_STORE_CONFLICT:
  case MESH_PRODUCT_STORE_FENCED:
    return MESH_CONTROL_CONFLICT;
  case MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  case MESH_PRODUCT_STORE_NOT_FOUND:
    return MESH_CONTROL_EMPTY;
  case MESH_PRODUCT_STORE_UNKNOWN_COMMIT:
    return MESH_CONTROL_UNKNOWN_COMMIT;
  default:
    return MESH_CONTROL_INVALID_STATE;
  }
}

static void clear_job_locked(mesh_product_controller_backend_worker_v1_t *worker) {
  size_t document_wipe = worker->document_size < worker->config.max_request_bytes
                             ? worker->document_size
                             : worker->config.max_request_bytes;
  size_t response_wipe = worker->response_size < worker->config.max_response_bytes
                             ? worker->response_size
                             : worker->config.max_response_bytes;
  mesh_mgmt_crypto_wipe(worker->document, document_wipe);
  mesh_mgmt_crypto_wipe(worker->response, response_wipe);
  memset(worker->mesh, 0, sizeof(worker->mesh));
  memset(worker->actor, 0, sizeof(worker->actor));
  memset(worker->request_id, 0, sizeof(worker->request_id));
  memset(worker->resource_id, 0, sizeof(worker->resource_id));
  worker->query_kind = 0;
  worker->page_limit = 0u;
  worker->drain_timeout_ms = 0u;
  worker->after_cursor = 0u;
  worker->watch_deadline_ms = 0u;
  worker->document_size = 0u;
  worker->response_size = 0u;
  worker->response_cursor = 0u;
  worker->result = MESH_CONTROL_INVALID_STATE;
  worker->response_terminal = 0u;
  worker->no_event = 0u;
  worker->job_kind = 0u;
  worker->state = MESH_PRODUCT_BACKEND_WORKER_IDLE_V1;
}

static void run_job(void *context) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  mesh_control_result_t result = MESH_CONTROL_INVALID_STATE;
  size_t response_size = 0u;
  uint64_t response_cursor = 0u;
  uint8_t response_terminal = 0u;
  uint8_t no_event = 0u;
  if (!worker)
    return;
  switch (worker->job_kind) {
  case BACKEND_WORKER_JOB_QUERY_V1:
    result = mesh_product_controller_backend_query_v1(
        &worker->backend, worker->query_kind, worker->mesh,
        worker->resource_id[0] ? worker->resource_id : NULL, worker->page_limit, worker->response,
        worker->config.max_response_bytes, &response_size);
    break;
  case BACKEND_WORKER_JOB_NETWORK_V1: {
    mesh_product_network_request_v1_t request;
    memset(&request, 0, sizeof(request));
    request.kind = worker->query_kind;
    request.actor_certificate_sha256 = worker->actor;
    request.request_id = worker->request_id;
    request.network = worker->resource_id[0] ? worker->resource_id : NULL;
    request.document = (const char *)worker->document;
    request.document_size = worker->document_size;
    request.drain_timeout_ms = worker->drain_timeout_ms;
    request.deadline_ms = worker->watch_deadline_ms;
    result = mesh_product_controller_backend_network_v1(
        &worker->backend, worker->mesh, &request, worker->response,
        worker->config.max_response_bytes, &response_size);
    break;
  }
  case BACKEND_WORKER_JOB_RESOURCE_V1: {
    mesh_product_resource_request_v1_t request;
    memset(&request, 0, sizeof(request));
    request.kind = worker->query_kind;
    request.actor_certificate_sha256 = worker->actor;
    request.request_id = worker->request_id;
    request.resource_id = worker->resource_id[0] ? worker->resource_id : NULL;
    request.document = (const char *)worker->document;
    request.document_size = worker->document_size;
    request.deadline_ms = worker->watch_deadline_ms;
    result = mesh_product_controller_backend_resource_v1(
        &worker->backend, worker->mesh, &request, worker->response,
        worker->config.max_response_bytes, &response_size);
    break;
  }
  case BACKEND_WORKER_JOB_OPERATION_V1: {
    mesh_product_operation_request_v1_t request;
    memset(&request, 0, sizeof(request));
    request.kind = worker->query_kind;
    request.actor_certificate_sha256 = worker->actor;
    request.request_id = worker->request_id;
    request.operation_id = worker->resource_id;
    request.document = (const char *)worker->document;
    request.document_size = worker->document_size;
    request.deadline_ms = worker->watch_deadline_ms;
    result = mesh_product_controller_backend_operation_v1(
        &worker->backend, worker->mesh, &request, worker->response,
        worker->config.max_response_bytes, &response_size);
    break;
  }
  case BACKEND_WORKER_JOB_WATCH_V1: {
    mesh_product_store_result_v1_t watch_result = mesh_product_controller_store_watch_event_v1(
        &worker->store, worker->mesh, worker->resource_id, worker->after_cursor, worker->response,
        worker->config.max_response_bytes, &response_size, &response_cursor, &response_terminal);
    if (watch_result == MESH_PRODUCT_STORE_NO_EVENT) {
      result = MESH_CONTROL_OK;
      no_event = 1u;
    } else {
      result = store_result(watch_result);
    }
    break;
  }
  default:
    result = MESH_CONTROL_INVALID_STATE;
    break;
  }
  sync_mutex_lock(&worker->mutex);
  worker->counters.completed++;
  if (worker->state == MESH_PRODUCT_BACKEND_WORKER_ABANDONED_V1) {
    worker->response_size = response_size;
    clear_job_locked(worker);
  } else if (worker->state == MESH_PRODUCT_BACKEND_WORKER_RUNNING_V1) {
    worker->result = result;
    worker->response_size = response_size;
    worker->response_cursor = response_cursor;
    worker->response_terminal = response_terminal;
    worker->no_event = no_event;
    worker->state = MESH_PRODUCT_BACKEND_WORKER_DONE_V1;
  } else {
    worker->faulted = 1u;
  }
  sync_mutex_unlock(&worker->mutex);
}

static uint64_t call_deadline(const mesh_product_controller_backend_worker_v1_t *worker,
                              uint64_t requested_deadline_ms) {
  uint64_t now_ms = monotonic_ms();
  uint64_t cap = now_ms > UINT64_MAX - worker->config.call_timeout_ms
                     ? UINT64_MAX
                     : now_ms + worker->config.call_timeout_ms;
  return requested_deadline_ms && requested_deadline_ms < cap ? requested_deadline_ms : cap;
}

static mesh_control_result_t submit_job(mesh_product_controller_backend_worker_v1_t *worker,
                                        uint8_t job_kind, mesh_product_query_kind_v1_t query_kind,
                                        const char *mesh, const char *actor, const char *request_id,
                                        const char *resource_id, const void *document,
                                        size_t document_size, uint32_t page_limit,
                                        uint32_t drain_timeout_ms, uint64_t after_cursor,
                                        uint64_t requested_deadline_ms) {
  int submit_result;
  if (!worker || !worker->initialized || !mesh ||
      document_size > worker->config.max_request_bytes || (document_size > 0u && !document))
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&worker->mutex);
  if (!worker->accepting || worker->stopped || worker->faulted) {
    sync_mutex_unlock(&worker->mutex);
    return MESH_CONTROL_CLOSED;
  }
  if (worker->state != MESH_PRODUCT_BACKEND_WORKER_IDLE_V1) {
    worker->counters.backpressure++;
    sync_mutex_unlock(&worker->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if (!copy_text(worker->mesh, sizeof(worker->mesh), mesh, 1) ||
      !copy_text(worker->actor, sizeof(worker->actor), actor, actor != NULL) ||
      !copy_text(worker->request_id, sizeof(worker->request_id), request_id, request_id != NULL) ||
      !copy_text(worker->resource_id, sizeof(worker->resource_id), resource_id,
                 resource_id != NULL)) {
    clear_job_locked(worker);
    sync_mutex_unlock(&worker->mutex);
    return MESH_CONTROL_INVALID_ARG;
  }
  if (document_size > 0u)
    memcpy(worker->document, document, document_size);
  worker->document_size = document_size;
  worker->job_kind = job_kind;
  worker->query_kind = query_kind;
  worker->page_limit = page_limit;
  worker->drain_timeout_ms = drain_timeout_ms;
  worker->after_cursor = after_cursor;
  worker->watch_deadline_ms = requested_deadline_ms;
  worker->state = MESH_PRODUCT_BACKEND_WORKER_RUNNING_V1;
  sync_mutex_unlock(&worker->mutex);
  {
    threadpool_task_t task = {run_job, NULL, NULL, worker};
    submit_result = threadpool_try_submit_task(worker->pool, &task);
  }
  if (submit_result != SALTS_OK) {
    sync_mutex_lock(&worker->mutex);
    clear_job_locked(worker);
    worker->counters.backpressure++;
    sync_mutex_unlock(&worker->mutex);
    return threadpool_is_accepting(worker->pool) ? MESH_CONTROL_RESOURCE_EXHAUSTED
                                                 : MESH_CONTROL_CLOSED;
  }
  sync_mutex_lock(&worker->mutex);
  worker->counters.submitted++;
  sync_mutex_unlock(&worker->mutex);
  return MESH_CONTROL_OK;
}

static int query_kind_is_mutation(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_NETWORK_APPLY ||
         kind == MESH_PRODUCT_QUERY_NETWORK_DELETE ||
         kind == MESH_PRODUCT_QUERY_ARTIFACT_APPLY ||
         kind == MESH_PRODUCT_QUERY_ARTIFACT_DELETE ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_APPLY ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_APPLY ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_STOP ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_DELETE ||
         kind == MESH_PRODUCT_QUERY_OPERATION_CANCEL;
}

static mesh_control_result_t await_job(mesh_product_controller_backend_worker_v1_t *worker,
                                       uint64_t deadline_ms, char *output, size_t output_capacity,
                                       size_t *out_size, uint64_t *out_cursor,
                                       uint8_t *out_terminal, uint8_t *out_no_event) {
  mesh_control_result_t result;
  if (out_size)
    *out_size = 0u;
  if (out_cursor)
    *out_cursor = 0u;
  if (out_terminal)
    *out_terminal = 0u;
  if (out_no_event)
    *out_no_event = 0u;
  if (!worker || !output || output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  for (;;) {
    size_t required;
    sync_mutex_lock(&worker->mutex);
    if (worker->state == MESH_PRODUCT_BACKEND_WORKER_DONE_V1) {
      result = worker->result;
      required = worker->response_size;
      *out_size = required;
      if (out_cursor)
        *out_cursor = worker->response_cursor;
      if (out_terminal)
        *out_terminal = worker->response_terminal;
      if (out_no_event)
        *out_no_event = worker->no_event;
      if (required > output_capacity) {
        result = MESH_CONTROL_RESOURCE_EXHAUSTED;
      } else if (required > 0u) {
        memcpy(output, worker->response, required);
      }
      clear_job_locked(worker);
      sync_mutex_unlock(&worker->mutex);
      return result;
    }
    if (worker->state != MESH_PRODUCT_BACKEND_WORKER_RUNNING_V1) {
      sync_mutex_unlock(&worker->mutex);
      return MESH_CONTROL_INVALID_STATE;
    }
    if (monotonic_ms() >= deadline_ms) {
      int is_mutation = query_kind_is_mutation(worker->query_kind);
      worker->state = MESH_PRODUCT_BACKEND_WORKER_ABANDONED_V1;
      worker->counters.timed_out++;
      sync_mutex_unlock(&worker->mutex);
      return is_mutation ? MESH_CONTROL_UNKNOWN_COMMIT : MESH_CONTROL_TIMEOUT;
    }
    sync_mutex_unlock(&worker->mutex);
    worker_wait_ms(worker, 1u);
  }
}

mesh_control_result_t mesh_product_controller_backend_worker_init_v1(
    mesh_product_controller_backend_worker_v1_t *worker,
    const mesh_product_controller_backend_worker_config_v1_t *config) {
  mesh_product_controller_backend_config_v1_t backend_config;
  threadpool_lf_config_t pool_config;
  mesh_product_store_result_v1_t store_result_value;
  mesh_control_result_t result;
  if (!worker || worker->initialized || !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  memset(worker, 0, sizeof(*worker));
  worker->config = *config;
  worker->document = (uint8_t *)calloc(1u, config->max_request_bytes);
  worker->response = (char *)calloc(1u, config->max_response_bytes);
  if (!worker->document || !worker->response) {
    mesh_product_controller_backend_worker_destroy_v1(worker);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  sync_mutex_init(&worker->mutex);
  worker->mutex_initialized = 1u;
  store_result_value = mesh_product_controller_store_open_v1(&worker->store, &config->store);
  if (store_result_value != MESH_PRODUCT_STORE_OK) {
    mesh_product_controller_backend_worker_destroy_v1(worker);
    return MESH_CONTROL_INVALID_STATE;
  }
  backend_config = config->backend;
  backend_config.store = &worker->store;
  backend_config.wait_ms = config->wait_ms;
  backend_config.wait_context = config->wait_context;
  result = mesh_product_controller_backend_init_v1(&worker->backend, &backend_config);
  if (result != MESH_CONTROL_OK) {
    mesh_product_controller_backend_worker_destroy_v1(worker);
    return result;
  }
  memset(&pool_config, 0, sizeof(pool_config));
  pool_config.struct_size = sizeof(pool_config);
  pool_config.version = SALTS_THREADPOOL_LF_VERSION;
  pool_config.num_threads = 1;
  pool_config.queue_capacity = BACKEND_WORKER_QUEUE_CAPACITY_V1;
  pool_config.max_batch = 1u;
  if (threadpool_create_leader_followers(&pool_config, &worker->pool) != SALTS_OK ||
      !worker->pool) {
    mesh_product_controller_backend_worker_destroy_v1(worker);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  worker->accepting = 1u;
  worker->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_backend_worker_authorize_v1(
    void *context, const char *peer_certificate_sha256, const char *mesh,
    mesh_product_query_kind_v1_t query_kind) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  uint8_t accepting;
  if (!worker || !worker->initialized)
    return MESH_CONTROL_CLOSED;
  sync_mutex_lock(&worker->mutex);
  accepting = worker->accepting;
  sync_mutex_unlock(&worker->mutex);
  if (!accepting)
    return MESH_CONTROL_CLOSED;
  return mesh_product_controller_backend_authorize_v1(&worker->backend, peer_certificate_sha256,
                                                      mesh, query_kind);
}

mesh_control_result_t mesh_product_controller_backend_worker_query_v1(
    void *context, mesh_product_query_kind_v1_t query_kind, const char *mesh,
    const char *resource_id, uint32_t page_limit, char *output, size_t output_capacity,
    size_t *out_size) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  mesh_control_result_t result =
      submit_job(worker, BACKEND_WORKER_JOB_QUERY_V1, query_kind, mesh, NULL, NULL, resource_id,
                 NULL, 0u, page_limit, 0u, 0u, 0u);
  if (result != MESH_CONTROL_OK)
    return result;
  return await_job(worker, call_deadline(worker, 0u), output, output_capacity, out_size, NULL, NULL,
                   NULL);
}

mesh_control_result_t mesh_product_controller_backend_worker_network_v1(
    void *context, const char *mesh, const mesh_product_network_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  mesh_control_result_t result;
  if (!request)
    return MESH_CONTROL_INVALID_ARG;
  result = submit_job(worker, BACKEND_WORKER_JOB_NETWORK_V1, request->kind, mesh,
                      request->actor_certificate_sha256, request->request_id, request->network,
                      request->document, request->document_size, 0u, request->drain_timeout_ms, 0u,
                      request->deadline_ms);
  if (result != MESH_CONTROL_OK)
    return result;
  return await_job(worker, call_deadline(worker, request->deadline_ms), output, output_capacity,
                   out_size, NULL, NULL, NULL);
}

mesh_control_result_t mesh_product_controller_backend_worker_resource_v1(
    void *context, const char *mesh, const mesh_product_resource_request_v1_t *request,
    char *output, size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  mesh_control_result_t result;
  if (!request)
    return MESH_CONTROL_INVALID_ARG;
  result = submit_job(worker, BACKEND_WORKER_JOB_RESOURCE_V1, request->kind, mesh,
                      request->actor_certificate_sha256, request->request_id, request->resource_id,
                      request->document, request->document_size, 0u, 0u, 0u, request->deadline_ms);
  if (result != MESH_CONTROL_OK)
    return result;
  return await_job(worker, call_deadline(worker, request->deadline_ms), output, output_capacity,
                   out_size, NULL, NULL, NULL);
}

mesh_control_result_t mesh_product_controller_backend_worker_operation_v1(
    void *context, const char *mesh, const mesh_product_operation_request_v1_t *request,
    char *output, size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  mesh_control_result_t result;
  if (!request)
    return MESH_CONTROL_INVALID_ARG;
  result = submit_job(worker, BACKEND_WORKER_JOB_OPERATION_V1, request->kind, mesh,
                      request->actor_certificate_sha256, request->request_id, request->operation_id,
                      request->document, request->document_size, 0u, 0u, 0u, request->deadline_ms);
  if (result != MESH_CONTROL_OK)
    return result;
  return await_job(worker, call_deadline(worker, request->deadline_ms), output, output_capacity,
                   out_size, NULL, NULL, NULL);
}

mesh_control_result_t mesh_product_controller_backend_worker_watch_v1(
    void *context, const char *mesh, const char *operation_id, uint64_t after_cursor,
    uint64_t deadline_ms, char *output, size_t output_capacity, size_t *out_size,
    uint64_t *out_cursor, uint8_t *out_terminal) {
  mesh_product_controller_backend_worker_v1_t *worker =
      (mesh_product_controller_backend_worker_v1_t *)context;
  for (;;) {
    mesh_control_result_t result;
    uint8_t no_event = 0u;
    uint64_t now_ms;
    uint64_t step_deadline_ms;
    uint64_t wait_ms;
    result =
        submit_job(worker, BACKEND_WORKER_JOB_WATCH_V1, MESH_PRODUCT_QUERY_OPERATION_WATCH, mesh,
                   NULL, NULL, operation_id, NULL, 0u, 0u, 0u, after_cursor, deadline_ms);
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
      now_ms = monotonic_ms();
      if (now_ms >= deadline_ms)
        return MESH_CONTROL_RESOURCE_EXHAUSTED;
      wait_ms = deadline_ms - now_ms;
      if (wait_ms > worker->config.backend.watch_poll_ms)
        wait_ms = worker->config.backend.watch_poll_ms;
      worker_wait_ms(worker, (uint32_t)wait_ms);
      continue;
    }
    if (result != MESH_CONTROL_OK)
      return result;
    step_deadline_ms = call_deadline(worker, deadline_ms);
    result = await_job(worker, step_deadline_ms, output, output_capacity,
                       out_size, out_cursor, out_terminal, &no_event);
    if (result == MESH_CONTROL_TIMEOUT && step_deadline_ms < deadline_ms)
      return MESH_CONTROL_INVALID_STATE;
    if (result != MESH_CONTROL_OK || !no_event)
      return result;
    now_ms = monotonic_ms();
    if (now_ms >= deadline_ms)
      return MESH_CONTROL_TIMEOUT;
    wait_ms = deadline_ms - now_ms;
    if (wait_ms > worker->config.backend.watch_poll_ms)
      wait_ms = worker->config.backend.watch_poll_ms;
    worker_wait_ms(worker, (uint32_t)wait_ms);
  }
}

mesh_control_result_t mesh_product_controller_backend_worker_get_stats_v1(
    mesh_product_controller_backend_worker_v1_t *worker,
    mesh_product_controller_backend_worker_stats_v1_t *out_stats) {
  if (!worker || !worker->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&worker->mutex);
  *out_stats = worker->counters;
  out_stats->accepting = worker->accepting;
  out_stats->busy = worker->state != MESH_PRODUCT_BACKEND_WORKER_IDLE_V1;
  out_stats->stopped = worker->stopped;
  out_stats->faulted = worker->faulted;
  sync_mutex_unlock(&worker->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_backend_worker_stop_v1(
    mesh_product_controller_backend_worker_v1_t *worker) {
  if (!worker || !worker->initialized)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&worker->mutex);
  worker->accepting = 0u;
  if (worker->state != MESH_PRODUCT_BACKEND_WORKER_IDLE_V1) {
    sync_mutex_unlock(&worker->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  sync_mutex_unlock(&worker->mutex);
  if (!worker->pool_stopped) {
    (void)threadpool_shutdown_with_policy(worker->pool,
                                          SALTS_THREADPOOL_SHUTDOWN_DRAIN);
    (void)threadpool_wait_status(worker->pool);
    worker->pool_stopped = 1u;
  }
  sync_mutex_lock(&worker->mutex);
  worker->stopped = 1u;
  sync_mutex_unlock(&worker->mutex);
  return MESH_CONTROL_OK;
}

void mesh_product_controller_backend_worker_destroy_v1(
    mesh_product_controller_backend_worker_v1_t *worker) {
  if (!worker || (worker->initialized && !worker->stopped))
    return;
  if (worker->pool) {
    (void)threadpool_shutdown_with_policy(worker->pool,
                                          SALTS_THREADPOOL_SHUTDOWN_DRAIN);
    (void)threadpool_wait_status(worker->pool);
    threadpool_destroy(worker->pool);
  }
  mesh_product_controller_backend_destroy_v1(&worker->backend);
  mesh_product_controller_store_close_v1(&worker->store);
  if (worker->document) {
    mesh_mgmt_crypto_wipe(worker->document, worker->config.max_request_bytes);
    free(worker->document);
  }
  if (worker->response) {
    mesh_mgmt_crypto_wipe(worker->response, worker->config.max_response_bytes);
    free(worker->response);
  }
  if (worker->mutex_initialized)
    sync_mutex_destroy(&worker->mutex);
  memset(worker, 0, sizeof(*worker));
}
