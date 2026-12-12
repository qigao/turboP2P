#include "mesh_product_intent_service.h"

#include "mesh_mgmt_crypto.h"

#include <stdlib.h>
#include <string.h>

enum { INTENT_SERVICE_WORKER_QUEUE_CAPACITY_V1 = 1 };

static int bytes_zero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t aggregate = 0u;
  if (!bytes)
    return 1;
  for (index = 0u; index < size; ++index)
    aggregate |= bytes[index];
  return aggregate == 0u;
}

static int config_valid(const mesh_product_intent_service_config_v1_t *config) {
  size_t index;
  if (!config || !config->store || !config->store->initialized || !config->now_ms ||
      !config->random_bytes || !config->target_node_ids || config->target_count == 0u ||
      config->target_count > MESH_PRODUCT_INTENT_SERVICE_MAX_TARGETS_V1 ||
      !config->owner_target_active || !config->owner_author ||
      !config->owner_submit_frame || !config->owner_take_submit ||
      bytes_zero(config->origin_node_id, sizeof(config->origin_node_id)) ||
      bytes_zero(config->controller_session_id, sizeof(config->controller_session_id)) ||
      config->principal_epoch == 0u || config->incarnation == 0u ||
      config->certificate_serial == 0u || config->command_lifetime_ms == 0u ||
      config->job_lease_ms == 0u || config->job_lease_ms > config->store->config.max_job_lease_ms ||
      config->lease_renew_margin_ms == 0u ||
      config->lease_renew_margin_ms >= config->job_lease_ms || config->offline_retry_ms == 0u)
    return 0;
  for (index = 0u; index < config->target_count; ++index) {
    const uint8_t *node = config->target_node_ids + index * MESH_CONTROL_NODE_ID_SIZE;
    size_t previous;
    if (bytes_zero(node, MESH_CONTROL_NODE_ID_SIZE))
      return 0;
    for (previous = 0u; previous < index; ++previous)
      if (memcmp(node, config->target_node_ids + previous * MESH_CONTROL_NODE_ID_SIZE,
                 MESH_CONTROL_NODE_ID_SIZE) == 0)
        return 0;
  }
  return 1;
}

static void mark_faulted(mesh_product_intent_service_v1_t *service) {
  sync_mutex_lock(&service->mutex);
  service->faulted = 1u;
  sync_mutex_unlock(&service->mutex);
}

static mesh_control_result_t receipt_store_result(
    mesh_product_store_result_v1_t result) {
  switch (result) {
  case MESH_PRODUCT_STORE_OK:
    return MESH_CONTROL_OK;
  case MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  case MESH_PRODUCT_STORE_CONFLICT:
    return MESH_CONTROL_CONFLICT;
  case MESH_PRODUCT_STORE_FENCED:
    return MESH_CONTROL_STALE_EPOCH;
  case MESH_PRODUCT_STORE_NOT_FOUND:
    return MESH_CONTROL_EMPTY;
  case MESH_PRODUCT_STORE_INVALID_ARG:
    return MESH_CONTROL_INVALID_ARG;
  case MESH_PRODUCT_STORE_IO:
  case MESH_PRODUCT_STORE_UNKNOWN_COMMIT:
    return MESH_CONTROL_UNKNOWN_COMMIT;
  default:
    return MESH_CONTROL_INVALID_STATE;
  }
}

static mesh_control_result_t
bridge_target_active(void *context, const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]) {
  mesh_product_intent_service_v1_t *service = (mesh_product_intent_service_v1_t *)context;
  size_t index;
  mesh_control_result_t result = MESH_CONTROL_EMPTY;
  if (!service || !target_node_id)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&service->mutex);
  for (index = 0u; index < service->config.target_count; ++index) {
    if (memcmp(service->target_node_ids + index * MESH_CONTROL_NODE_ID_SIZE, target_node_id,
               MESH_CONTROL_NODE_ID_SIZE) == 0) {
      result = service->target_active[index] ? MESH_CONTROL_OK : MESH_CONTROL_EMPTY;
      break;
    }
  }
  sync_mutex_unlock(&service->mutex);
  return result;
}

static mesh_control_result_t bridge_author(void *context,
                                           const mesh_control_intent_author_request_v1_t *request,
                                           uint64_t *out_author_token) {
  mesh_product_intent_service_v1_t *service = (mesh_product_intent_service_v1_t *)context;
  if (!service || !request || !out_author_token ||
      request->document_size > service->bridge_document_capacity ||
      (request->document_size > 0u && !request->document))
    return MESH_CONTROL_INVALID_ARG;
  *out_author_token = 0u;
  sync_mutex_lock(&service->mutex);
  if (service->bridge_request_ready || service->author_completion_ready) {
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  service->next_bridge_token++;
  if (service->next_bridge_token == 0u)
    service->next_bridge_token++;
  service->bridge_request = *request;
  if (request->document_size > 0u) {
    memcpy(service->bridge_document, request->document, request->document_size);
    service->bridge_request.document = service->bridge_document;
  } else {
    service->bridge_request.document = NULL;
  }
  service->bridge_request_token = service->next_bridge_token;
  service->bridge_request_ready = 1u;
  service->counters.bridge_submitted++;
  *out_author_token = service->bridge_request_token;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

static mesh_control_result_t bridge_take_author(
    void *context, uint64_t *out_author_token,
    mesh_control_result_t *out_author_result, uint8_t *frame,
    size_t frame_capacity, size_t *out_frame_size) {
  mesh_product_intent_service_v1_t *service =
      (mesh_product_intent_service_v1_t *)context;
  if (!service || !out_author_token || !out_author_result || !frame ||
      !out_frame_size)
    return MESH_CONTROL_INVALID_ARG;
  *out_author_token = 0u;
  *out_author_result = MESH_CONTROL_INVALID_STATE;
  *out_frame_size = 0u;
  sync_mutex_lock(&service->mutex);
  if (!service->author_completion_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_EMPTY;
  }
  if (service->author_completion_result == MESH_CONTROL_OK &&
      (service->bridge_frame_size == 0u ||
       service->bridge_frame_size > frame_capacity)) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if (service->author_completion_result == MESH_CONTROL_OK) {
    memcpy(frame, service->bridge_frame, service->bridge_frame_size);
    *out_frame_size = service->bridge_frame_size;
  }
  *out_author_token = service->author_completion_token;
  *out_author_result = service->author_completion_result;
  mesh_mgmt_crypto_wipe(service->bridge_frame,
                        service->bridge_frame_capacity);
  service->bridge_frame_size = 0u;
  service->author_completion_token = 0u;
  service->author_completion_result = MESH_CONTROL_INVALID_STATE;
  service->author_completion_ready = 0u;
  service->counters.bridge_completed++;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

static mesh_control_result_t bridge_submit_frame(
    void *context, const uint8_t *frame, size_t frame_size,
    uint64_t *out_submit_token) {
  mesh_product_intent_service_v1_t *service =
      (mesh_product_intent_service_v1_t *)context;
  if (!service || !frame || frame_size == 0u ||
      frame_size > service->bridge_frame_capacity || !out_submit_token)
    return MESH_CONTROL_INVALID_ARG;
  *out_submit_token = 0u;
  sync_mutex_lock(&service->mutex);
  if (service->bridge_frame_ready || service->completion_ready ||
      service->runtime_submit_token != 0u ||
      service->author_completion_ready) {
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  service->next_bridge_token++;
  if (service->next_bridge_token == 0u)
    service->next_bridge_token++;
  memcpy(service->bridge_frame, frame, frame_size);
  service->bridge_frame_size = frame_size;
  service->runtime_bridge_token = service->next_bridge_token;
  service->bridge_frame_ready = 1u;
  service->counters.bridge_submitted++;
  *out_submit_token = service->runtime_bridge_token;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

static mesh_control_result_t bridge_take_submit(void *context, uint64_t *out_submit_token,
                                                mesh_control_result_t *out_durable_result) {
  mesh_product_intent_service_v1_t *service = (mesh_product_intent_service_v1_t *)context;
  if (!service || !out_submit_token || !out_durable_result)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&service->mutex);
  if (!service->completion_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_EMPTY;
  }
  *out_submit_token = service->completion_token;
  *out_durable_result = service->completion_result;
  service->completion_token = 0u;
  service->completion_result = MESH_CONTROL_INVALID_STATE;
  service->completion_ready = 0u;
  service->counters.bridge_completed++;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

static void service_worker_run(void *context) {
  mesh_product_intent_service_v1_t *service = (mesh_product_intent_service_v1_t *)context;
  mesh_control_result_t result;
  size_t progress = 0u;
  uint8_t stop_requested;
  uint8_t persist_receipt = 0u;
  uint8_t persist_observation = 0u;
  uint64_t receipt_token = 0u;
  uint64_t received_at_ms = 0u;
  mesh_control_controller_durable_receipt_v1_t receipt;
  mesh_control_controller_durable_observation_v1_t observation;
  uint64_t observation_token = 0u;
  uint64_t observation_received_at_ms = 0u;
  mesh_product_intent_dispatcher_stats_v1_t dispatcher_stats;
  if (!service)
    return;
  memset(&receipt, 0, sizeof(receipt));
  memset(&observation, 0, sizeof(observation));
  sync_mutex_lock(&service->mutex);
  stop_requested = service->stop_requested;
  if (service->receipt_request_ready &&
      !service->receipt_completion_ready) {
    receipt = service->receipt_request;
    receipt_token = service->receipt_request_token;
    received_at_ms = service->receipt_received_at_ms;
    persist_receipt = 1u;
  } else if (service->observation_request_ready &&
             !service->observation_completion_ready) {
    observation = service->observation_request;
    observation_token = service->observation_request_token;
    observation_received_at_ms = service->observation_received_at_ms;
    persist_observation = 1u;
  }
  sync_mutex_unlock(&service->mutex);
  if (persist_receipt) {
    mesh_product_store_apply_receipt_v2_t apply;
    mesh_product_delivery_view_v2_t delivery;
    mesh_product_operation_view_v1_t operation;
    mesh_product_store_result_v1_t store_result;
    memset(&apply, 0, sizeof(apply));
    memcpy(apply.authenticated_node_id, receipt.node_id,
           sizeof(apply.authenticated_node_id));
    apply.receipt = receipt.receipt;
    apply.received_at_ms = received_at_ms;
    store_result = mesh_product_controller_store_apply_receipt_v2(
        service->config.store, &apply, &delivery, &operation);
    sync_mutex_lock(&service->mutex);
    if (!service->receipt_request_ready ||
        service->receipt_request_token != receipt_token ||
        service->receipt_completion_ready) {
      service->faulted = 1u;
      result = MESH_CONTROL_UNKNOWN_COMMIT;
    } else {
      memset(&service->receipt_request, 0,
             sizeof(service->receipt_request));
      service->receipt_received_at_ms = 0u;
      service->receipt_request_ready = 0u;
      service->receipt_completion_token = receipt_token;
      service->receipt_completion_result =
          receipt_store_result(store_result);
      service->receipt_completion_ready = 1u;
      service->counters.receipt_completed++;
      result = MESH_CONTROL_OK;
      progress = 1u;
    }
    sync_mutex_unlock(&service->mutex);
    goto complete;
  }
  if (persist_observation) {
    mesh_product_store_apply_observation_v3_t apply;
    mesh_product_terminal_observation_view_v3_t terminal;
    mesh_product_operation_view_v1_t operation;
    mesh_product_store_result_v1_t store_result;
    memset(&apply, 0, sizeof(apply));
    memcpy(apply.authenticated_node_id, observation.node_id,
           sizeof(apply.authenticated_node_id));
    apply.observation = observation.observation;
    apply.received_at_ms = observation_received_at_ms;
    if (apply.observation.kind == MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT)
      store_result = mesh_product_controller_store_apply_observation_v3(
          service->config.store, &apply, NULL, NULL);
    else
      store_result = mesh_product_controller_store_apply_observation_v3(
          service->config.store, &apply, &terminal, &operation);
    sync_mutex_lock(&service->mutex);
    if (!service->observation_request_ready ||
        service->observation_request_token != observation_token ||
        service->observation_completion_ready) {
      service->faulted = 1u;
      result = MESH_CONTROL_UNKNOWN_COMMIT;
    } else {
      memset(&service->observation_request, 0,
             sizeof(service->observation_request));
      service->observation_received_at_ms = 0u;
      service->observation_request_ready = 0u;
      service->observation_completion_token = observation_token;
      service->observation_completion_result =
          receipt_store_result(store_result);
      service->observation_completion_ready = 1u;
      service->counters.observation_completed++;
      result = MESH_CONTROL_OK;
      progress = 1u;
    }
    sync_mutex_unlock(&service->mutex);
    goto complete;
  }
  if (stop_requested && service->dispatcher.accepting) {
    result = mesh_product_intent_dispatcher_stop_v1(&service->dispatcher);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_RESOURCE_EXHAUSTED)
      goto complete;
  }
  if (stop_requested && service->dispatcher.claimed_job.job_id == 0u) {
    result = MESH_CONTROL_OK;
    sync_mutex_lock(&service->mutex);
    service->dispatcher_stopped = 1u;
    sync_mutex_unlock(&service->mutex);
  } else {
    result = mesh_product_intent_dispatcher_poll_v1(&service->dispatcher, &progress);
  }

complete:
  memset(&dispatcher_stats, 0, sizeof(dispatcher_stats));
  if (mesh_product_intent_dispatcher_get_stats_v1(&service->dispatcher, &dispatcher_stats) !=
      MESH_CONTROL_OK)
    result = MESH_CONTROL_INVALID_STATE;
  sync_mutex_lock(&service->mutex);
  service->worker_result = result;
  service->worker_progress = progress;
  service->worker_busy = 0u;
  service->worker_completion_ready = 1u;
  service->counters.worker_completed++;
  service->counters.dispatcher = dispatcher_stats;
  if (service->dispatcher.faulted || result == MESH_CONTROL_INVALID_STATE)
    service->faulted = 1u;
  sync_mutex_unlock(&service->mutex);
}

static void clear_bridge_request(mesh_product_intent_service_v1_t *service) {
  mesh_mgmt_crypto_wipe(service->bridge_document, service->bridge_document_capacity);
  memset(&service->bridge_request, 0, sizeof(service->bridge_request));
  service->bridge_request_ready = 0u;
  service->bridge_request_token = 0u;
}

static void clear_bridge_frame(mesh_product_intent_service_v1_t *service) {
  mesh_mgmt_crypto_wipe(service->bridge_frame,
                        service->bridge_frame_capacity);
  service->bridge_frame_size = 0u;
  service->bridge_frame_ready = 0u;
}

static mesh_control_result_t refresh_targets(mesh_product_intent_service_v1_t *service,
                                             size_t *out_progress) {
  size_t index = service->target_refresh_index;
  const uint8_t *node = service->target_node_ids + index * MESH_CONTROL_NODE_ID_SIZE;
  mesh_control_result_t result =
      service->config.owner_target_active(service->config.owner_context, node);
  uint8_t active;
  if (result != MESH_CONTROL_OK && result != MESH_CONTROL_EMPTY &&
      result != MESH_CONTROL_PROVIDER_UNAVAILABLE)
    return result;
  active = (uint8_t)(result == MESH_CONTROL_OK);
  sync_mutex_lock(&service->mutex);
  if (service->target_active[index] != active) {
    service->target_active[index] = active;
    (*out_progress)++;
  }
  sync_mutex_unlock(&service->mutex);
  service->target_refresh_index = (index + 1u) % service->config.target_count;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t finish_runtime_submit(mesh_product_intent_service_v1_t *service,
                                                   size_t *out_progress) {
  uint64_t submit_token = 0u;
  mesh_control_result_t durable_result = MESH_CONTROL_INVALID_STATE;
  mesh_control_result_t result = service->config.owner_take_submit(service->config.owner_context,
                                                                   &submit_token, &durable_result);
  if (result == MESH_CONTROL_EMPTY)
    return MESH_CONTROL_OK;
  if (result != MESH_CONTROL_OK || submit_token != service->runtime_submit_token) {
    mark_faulted(service);
    return result == MESH_CONTROL_OK ? MESH_CONTROL_UNKNOWN_COMMIT : result;
  }
  sync_mutex_lock(&service->mutex);
  if (service->completion_ready) {
    service->counters.bridge_backpressure++;
    service->faulted = 1u;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  service->completion_token = service->runtime_bridge_token;
  service->completion_result = durable_result;
  service->completion_ready = 1u;
  service->runtime_submit_token = 0u;
  service->runtime_bridge_token = 0u;
  sync_mutex_unlock(&service->mutex);
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t start_runtime_author(
    mesh_product_intent_service_v1_t *service, size_t *out_progress) {
  uint64_t bridge_token;
  size_t frame_size = 0u;
  mesh_control_result_t result;
  sync_mutex_lock(&service->mutex);
  if (!service->bridge_request_ready || service->author_completion_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  bridge_token = service->bridge_request_token;
  sync_mutex_unlock(&service->mutex);
  result = service->config.owner_author(
      service->config.owner_context, &service->bridge_request,
      service->bridge_frame, service->bridge_frame_capacity, &frame_size);
  if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
    sync_mutex_lock(&service->mutex);
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  sync_mutex_lock(&service->mutex);
  if (!service->bridge_request_ready ||
      service->bridge_request_token != bridge_token) {
    sync_mutex_unlock(&service->mutex);
    mark_faulted(service);
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  clear_bridge_request(service);
  if (result == MESH_CONTROL_OK &&
      (frame_size == 0u || frame_size > service->bridge_frame_capacity))
    result = MESH_CONTROL_INVALID_STATE;
  service->bridge_frame_size = result == MESH_CONTROL_OK ? frame_size : 0u;
  service->author_completion_token = bridge_token;
  service->author_completion_result = result;
  service->author_completion_ready = 1u;
  sync_mutex_unlock(&service->mutex);
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t start_runtime_submit(
    mesh_product_intent_service_v1_t *service, size_t *out_progress) {
  uint64_t runtime_token = 0u;
  uint64_t bridge_token;
  size_t frame_size;
  mesh_control_result_t result;
  sync_mutex_lock(&service->mutex);
  if (!service->bridge_frame_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  bridge_token = service->runtime_bridge_token;
  frame_size = service->bridge_frame_size;
  sync_mutex_unlock(&service->mutex);
  result = service->config.owner_submit_frame(
      service->config.owner_context, service->bridge_frame, frame_size,
      &runtime_token);
  if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
    sync_mutex_lock(&service->mutex);
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  sync_mutex_lock(&service->mutex);
  if (!service->bridge_frame_ready ||
      service->runtime_bridge_token != bridge_token) {
    sync_mutex_unlock(&service->mutex);
    mark_faulted(service);
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  clear_bridge_frame(service);
  if (result == MESH_CONTROL_OK && runtime_token != 0u) {
    service->runtime_submit_token = runtime_token;
    sync_mutex_unlock(&service->mutex);
    (*out_progress)++;
    return MESH_CONTROL_OK;
  }
  if (service->completion_ready) {
    service->faulted = 1u;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  service->completion_token = bridge_token;
  service->completion_result = result == MESH_CONTROL_OK ? MESH_CONTROL_INVALID_STATE : result;
  service->completion_ready = 1u;
  service->runtime_bridge_token = 0u;
  sync_mutex_unlock(&service->mutex);
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t schedule_worker(mesh_product_intent_service_v1_t *service,
                                             size_t *out_progress) {
  threadpool_task_t task = {service_worker_run, NULL, NULL, service};
  int submit_result;
  sync_mutex_lock(&service->mutex);
  if (service->worker_busy || service->worker_completion_ready || service->dispatcher_stopped ||
      service->faulted) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  service->worker_busy = 1u;
  sync_mutex_unlock(&service->mutex);
  submit_result = threadpool_try_submit_task(service->pool, &task);
  if (submit_result != SALTS_OK) {
    sync_mutex_lock(&service->mutex);
    service->worker_busy = 0u;
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return threadpool_is_accepting(service->pool) ? MESH_CONTROL_RESOURCE_EXHAUSTED
                                                  : MESH_CONTROL_CLOSED;
  }
  sync_mutex_lock(&service->mutex);
  service->counters.worker_submitted++;
  sync_mutex_unlock(&service->mutex);
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_intent_service_init_v1(mesh_product_intent_service_v1_t *service,
                                    const mesh_product_intent_service_config_v1_t *config) {
  mesh_product_intent_dispatcher_config_v1_t dispatcher_config;
  threadpool_lf_config_t pool_config;
  size_t target_bytes;
  mesh_control_result_t result;
  if (!service || service->initialized || !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  memset(service, 0, sizeof(*service));
  target_bytes = config->target_count * MESH_CONTROL_NODE_ID_SIZE;
  service->target_node_ids = (uint8_t *)malloc(target_bytes);
  service->target_active = (uint8_t *)calloc(config->target_count, 1u);
  service->bridge_document_capacity = config->store->config.max_job_bytes;
  service->bridge_document = (uint8_t *)calloc(1u, service->bridge_document_capacity);
  service->bridge_frame_capacity = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  service->bridge_frame = (uint8_t *)calloc(1u, service->bridge_frame_capacity);
  if (!service->target_node_ids || !service->target_active ||
      !service->bridge_document || !service->bridge_frame) {
    mesh_product_intent_service_destroy_v1(service);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  memcpy(service->target_node_ids, config->target_node_ids, target_bytes);
  service->config = *config;
  service->config.target_node_ids = service->target_node_ids;
  sync_mutex_init(&service->mutex);
  service->mutex_initialized = 1u;
  memset(&dispatcher_config, 0, sizeof(dispatcher_config));
  dispatcher_config.store = config->store;
  dispatcher_config.now_ms = config->now_ms;
  dispatcher_config.now_context = config->now_context;
  dispatcher_config.random_bytes = config->random_bytes;
  dispatcher_config.random_context = config->random_context;
  dispatcher_config.target_active = bridge_target_active;
  dispatcher_config.target_active_context = service;
  dispatcher_config.author = bridge_author;
  dispatcher_config.take_author = bridge_take_author;
  dispatcher_config.submit_frame = bridge_submit_frame;
  dispatcher_config.take_submit = bridge_take_submit;
  dispatcher_config.submit_context = service;
  memcpy(dispatcher_config.origin_node_id, config->origin_node_id,
         sizeof(dispatcher_config.origin_node_id));
  memcpy(dispatcher_config.controller_session_id, config->controller_session_id,
         sizeof(dispatcher_config.controller_session_id));
  dispatcher_config.principal_epoch = config->principal_epoch;
  dispatcher_config.incarnation = config->incarnation;
  dispatcher_config.certificate_serial = config->certificate_serial;
  dispatcher_config.command_lifetime_ms = config->command_lifetime_ms;
  dispatcher_config.job_lease_ms = config->job_lease_ms;
  dispatcher_config.lease_renew_margin_ms = config->lease_renew_margin_ms;
  dispatcher_config.offline_retry_ms = config->offline_retry_ms;
  result = mesh_product_intent_dispatcher_init_v1(&service->dispatcher, &dispatcher_config);
  if (result != MESH_CONTROL_OK) {
    mesh_product_intent_service_destroy_v1(service);
    return result;
  }
  memset(&pool_config, 0, sizeof(pool_config));
  pool_config.struct_size = sizeof(pool_config);
  pool_config.version = SALTS_THREADPOOL_LF_VERSION;
  pool_config.num_threads = 1;
  pool_config.queue_capacity = INTENT_SERVICE_WORKER_QUEUE_CAPACITY_V1;
  pool_config.max_batch = 1u;
  if (threadpool_create_leader_followers(&pool_config, &service->pool) != SALTS_OK ||
      !service->pool) {
    mesh_product_intent_service_destroy_v1(service);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  service->accepting = 1u;
  service->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_service_poll_v1(mesh_product_intent_service_v1_t *service,
                                                          size_t *out_progress) {
  mesh_control_result_t result;
  uint8_t unavailable;
  if (out_progress)
    *out_progress = 0u;
  if (!service || !service->initialized || !out_progress)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&service->mutex);
  unavailable = (uint8_t)(service->stopped || service->faulted);
  sync_mutex_unlock(&service->mutex);
  if (unavailable)
    return MESH_CONTROL_INVALID_STATE;
  result = refresh_targets(service, out_progress);
  if (result != MESH_CONTROL_OK)
    return result;
  result = start_runtime_author(service, out_progress);
  if (result != MESH_CONTROL_OK)
    return result;
  if (service->runtime_submit_token != 0u) {
    result = finish_runtime_submit(service, out_progress);
    if (result != MESH_CONTROL_OK)
      return result;
  } else {
    result = start_runtime_submit(service, out_progress);
    if (result != MESH_CONTROL_OK)
      return result;
  }
  sync_mutex_lock(&service->mutex);
  if (service->worker_completion_ready) {
    result = service->worker_result;
    *out_progress += service->worker_progress + 1u;
    service->worker_completion_ready = 0u;
    service->worker_result = MESH_CONTROL_OK;
    service->worker_progress = 0u;
    sync_mutex_unlock(&service->mutex);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_RESOURCE_EXHAUSTED)
      return result;
  } else {
    sync_mutex_unlock(&service->mutex);
  }
  return schedule_worker(service, out_progress);
}

mesh_control_result_t mesh_product_intent_service_submit_receipt_v2(
    mesh_product_intent_service_v1_t *service,
    const mesh_control_controller_durable_receipt_v1_t *receipt,
    uint64_t received_at_ms, uint64_t *out_request_token) {
  if (!service || !service->initialized || !receipt || received_at_ms == 0u ||
      !out_request_token || bytes_zero(receipt->node_id, sizeof(receipt->node_id)))
    return MESH_CONTROL_INVALID_ARG;
  *out_request_token = 0u;
  sync_mutex_lock(&service->mutex);
  if (!service->accepting || service->faulted) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_CLOSED;
  }
  if (service->receipt_request_ready || service->receipt_completion_ready) {
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  service->next_bridge_token++;
  if (service->next_bridge_token == 0u)
    service->next_bridge_token++;
  service->receipt_request = *receipt;
  service->receipt_received_at_ms = received_at_ms;
  service->receipt_request_token = service->next_bridge_token;
  service->receipt_request_ready = 1u;
  service->counters.receipt_submitted++;
  *out_request_token = service->receipt_request_token;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_service_take_receipt_v2(
    mesh_product_intent_service_v1_t *service, uint64_t *out_request_token,
    mesh_control_result_t *out_result) {
  if (!service || !service->initialized || !out_request_token || !out_result)
    return MESH_CONTROL_INVALID_ARG;
  *out_request_token = 0u;
  *out_result = MESH_CONTROL_INVALID_STATE;
  sync_mutex_lock(&service->mutex);
  if (!service->receipt_completion_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_EMPTY;
  }
  *out_request_token = service->receipt_completion_token;
  *out_result = service->receipt_completion_result;
  service->receipt_request_token = 0u;
  service->receipt_completion_token = 0u;
  service->receipt_completion_result = MESH_CONTROL_INVALID_STATE;
  service->receipt_completion_ready = 0u;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_service_submit_observation_v3(
    mesh_product_intent_service_v1_t *service,
    const mesh_control_controller_durable_observation_v1_t *observation,
    uint64_t received_at_ms, uint64_t *out_request_token) {
  if (!service || !service->initialized || !observation ||
      received_at_ms == 0u || !out_request_token ||
      bytes_zero(observation->node_id, sizeof(observation->node_id)) ||
      bytes_zero(observation->message_id, sizeof(observation->message_id)))
    return MESH_CONTROL_INVALID_ARG;
  *out_request_token = 0u;
  sync_mutex_lock(&service->mutex);
  if (!service->accepting || service->faulted) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_CLOSED;
  }
  if (service->observation_request_ready ||
      service->observation_completion_ready) {
    service->counters.bridge_backpressure++;
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  service->next_bridge_token++;
  if (service->next_bridge_token == 0u)
    service->next_bridge_token++;
  service->observation_request = *observation;
  service->observation_received_at_ms = received_at_ms;
  service->observation_request_token = service->next_bridge_token;
  service->observation_request_ready = 1u;
  service->counters.observation_submitted++;
  *out_request_token = service->observation_request_token;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_service_take_observation_v3(
    mesh_product_intent_service_v1_t *service, uint64_t *out_request_token,
    mesh_control_result_t *out_result) {
  if (!service || !service->initialized || !out_request_token || !out_result)
    return MESH_CONTROL_INVALID_ARG;
  *out_request_token = 0u;
  *out_result = MESH_CONTROL_INVALID_STATE;
  sync_mutex_lock(&service->mutex);
  if (!service->observation_completion_ready) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_EMPTY;
  }
  *out_request_token = service->observation_completion_token;
  *out_result = service->observation_completion_result;
  service->observation_request_token = 0u;
  service->observation_completion_token = 0u;
  service->observation_completion_result = MESH_CONTROL_INVALID_STATE;
  service->observation_completion_ready = 0u;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_intent_service_get_stats_v1(mesh_product_intent_service_v1_t *service,
                                         mesh_product_intent_service_stats_v1_t *out_stats) {
  if (!service || !service->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&service->mutex);
  *out_stats = service->counters;
  out_stats->accepting = service->accepting;
  out_stats->worker_busy = service->worker_busy;
  out_stats->request_ready = service->bridge_request_ready;
  out_stats->author_completion_ready = service->author_completion_ready;
  out_stats->frame_ready = service->bridge_frame_ready;
  out_stats->runtime_submit_pending = (uint8_t)(service->runtime_submit_token != 0u);
  out_stats->completion_ready = service->completion_ready;
  out_stats->receipt_request_ready = service->receipt_request_ready;
  out_stats->receipt_completion_ready = service->receipt_completion_ready;
  out_stats->observation_request_ready = service->observation_request_ready;
  out_stats->observation_completion_ready =
      service->observation_completion_ready;
  out_stats->stopped = service->stopped;
  out_stats->faulted = service->faulted;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_intent_service_stop_v1(mesh_product_intent_service_v1_t *service) {
  uint8_t drained;
  if (!service || !service->initialized)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&service->mutex);
  if (service->stopped) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_OK;
  }
  if (service->faulted) {
    sync_mutex_unlock(&service->mutex);
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  service->accepting = 0u;
  service->stop_requested = 1u;
  drained = (uint8_t)(service->dispatcher_stopped && !service->worker_busy &&
                      !service->worker_completion_ready && !service->bridge_request_ready &&
                      !service->author_completion_ready && !service->bridge_frame_ready &&
                      service->runtime_submit_token == 0u && !service->completion_ready &&
                      !service->receipt_request_ready &&
                      !service->receipt_completion_ready &&
                      !service->observation_request_ready &&
                      !service->observation_completion_ready);
  sync_mutex_unlock(&service->mutex);
  if (!drained)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  if (!service->pool_stopped) {
    (void)threadpool_shutdown_with_policy(service->pool,
                                          SALTS_THREADPOOL_SHUTDOWN_DRAIN);
    (void)threadpool_wait_status(service->pool);
    service->pool_stopped = 1u;
  }
  sync_mutex_lock(&service->mutex);
  service->stopped = 1u;
  sync_mutex_unlock(&service->mutex);
  return MESH_CONTROL_OK;
}

void mesh_product_intent_service_destroy_v1(mesh_product_intent_service_v1_t *service) {
  if (!service || (service->initialized && !service->stopped))
    return;
  if (service->pool) {
    (void)threadpool_shutdown_with_policy(service->pool,
                                          SALTS_THREADPOOL_SHUTDOWN_DRAIN);
    (void)threadpool_wait_status(service->pool);
    threadpool_destroy(service->pool);
  }
  if (service->dispatcher.initialized)
    mesh_product_intent_dispatcher_destroy_v1(&service->dispatcher);
  if (service->bridge_document) {
    mesh_mgmt_crypto_wipe(service->bridge_document, service->bridge_document_capacity);
    free(service->bridge_document);
  }
  if (service->bridge_frame) {
    mesh_mgmt_crypto_wipe(service->bridge_frame,
                          service->bridge_frame_capacity);
    free(service->bridge_frame);
  }
  free(service->target_active);
  free(service->target_node_ids);
  if (service->mutex_initialized)
    sync_mutex_destroy(&service->mutex);
  memset(service, 0, sizeof(*service));
}
