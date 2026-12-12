#include "mesh_product_controller_service.h"

#include "mesh_mgmt_crypto.h"
#include <core/tlog.h>

#include <stdatomic.h>
#include <string.h>

cmeta_component_empty(mesh_product_controller_iris_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
product_api_bean_create(void *provider_context,
                        const cmeta_data_desc *config_data,
                        const void *config_value,
                        const salts_configurator_dependency *dependencies,
                        size_t dependency_count,
                        cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance) return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             mesh_product_controller_iris_data_desc_v1(), NULL);
}

static int config_valid(const mesh_product_controller_service_config_v1_t *config) {
  const mesh_product_controller_iris_config_v1_t *api;
  const mesh_product_intent_service_config_v1_t *intent;
  if (!config || !config->management_private_key ||
      config->backend_call_timeout_ms == 0u ||
      config->controller.submit_policy.submitter_tls_certificate_sha256 ||
      config->controller.extra_component_count != 0u ||
      config->controller.extra_controller_count != 0u ||
      config->backend.store ||
      config->backend.wait_ms || !config->backend.authorize || !config->backend.domain_query ||
      !config->backend.realtime_ms ||
      !config->backend.resolve_mesh || !config->placement_plan)
    return 0;
  api = &config->api;
  if (api->authorize || api->query || api->plan || api->network || api->resource ||
      api->operation || api->watch || api->context)
    return 0;
  intent = &config->intent;
  if (intent->store || intent->owner_target_active || intent->owner_author ||
      intent->owner_submit_frame || intent->owner_take_submit ||
      intent->owner_context)
    return 0;
  if (!api->max_plan_request_bytes || !api->plan_timeout_ms)
    return 0;
  return 1;
}

static mesh_control_result_t service_authorize(void *context, const char *peer_certificate_sha256,
                                               const char *mesh,
                                               mesh_product_query_kind_v1_t query_kind) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_authorize_v1(
      &service->backend_worker, peer_certificate_sha256, mesh, query_kind);
}

static mesh_control_result_t service_query(void *context, mesh_product_query_kind_v1_t query_kind,
                                           const char *mesh, const char *resource_id,
                                           uint32_t page_limit, char *output,
                                           size_t output_capacity, size_t *out_size) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_query_v1(&service->backend_worker, query_kind, mesh,
                                                         resource_id, page_limit, output,
                                                         output_capacity, out_size);
}

static mesh_control_result_t service_plan(void *context, const char *mesh,
                                          const mesh_product_placement_plan_v1_t *request,
                                          char *output, size_t output_capacity, size_t *out_size) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  if (!service->placement_plan)
    return MESH_CONTROL_UNSUPPORTED;
  return service->placement_plan(service->placement_plan_context, mesh, request, output,
                                 output_capacity, out_size);
}

static mesh_control_result_t service_network(void *context, const char *mesh,
                                             const mesh_product_network_request_v1_t *request,
                                             char *output, size_t output_capacity,
                                             size_t *out_size) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_network_v1(&service->backend_worker, mesh, request,
                                                           output, output_capacity, out_size);
}

static mesh_control_result_t service_resource(void *context, const char *mesh,
                                              const mesh_product_resource_request_v1_t *request,
                                              char *output, size_t output_capacity,
                                              size_t *out_size) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_resource_v1(&service->backend_worker, mesh, request,
                                                            output, output_capacity, out_size);
}

static mesh_control_result_t service_operation(void *context, const char *mesh,
                                               const mesh_product_operation_request_v1_t *request,
                                               char *output, size_t output_capacity,
                                               size_t *out_size) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_operation_v1(
      &service->backend_worker, mesh, request, output, output_capacity, out_size);
}

static mesh_control_result_t service_watch(void *context, const char *mesh,
                                           const char *operation_id, uint64_t after_cursor,
                                           uint64_t deadline_ms, char *output,
                                           size_t output_capacity, size_t *out_size,
                                           uint64_t *out_cursor, uint8_t *out_terminal) {
  mesh_product_controller_service_v1_t *service = (mesh_product_controller_service_v1_t *)context;
  return mesh_product_controller_backend_worker_watch_v1(
      &service->backend_worker, mesh, operation_id, after_cursor, deadline_ms, output,
      output_capacity, out_size, out_cursor, out_terminal);
}

static void destroy_members(mesh_product_controller_service_v1_t *service) {
  if (service->intent.initialized)
    mesh_product_intent_service_destroy_v1(&service->intent);
  mesh_product_intent_runtime_adapter_destroy_v1(&service->runtime_adapter);
  if (service->controller.initialized) {
    if (!service->controller.stopped)
      (void)mesh_control_controller_runtime_stop_v1(&service->controller);
    if (service->controller.stopped)
      mesh_control_controller_runtime_destroy_v1(&service->controller);
  }
  if (service->api.initialized)
    mesh_product_controller_iris_destroy_v1(&service->api);
  if (service->backend_worker.initialized)
    mesh_product_controller_backend_worker_destroy_v1(&service->backend_worker);
  mesh_product_controller_store_close_v1(&service->dispatcher_store);
  mesh_mgmt_crypto_wipe(&service->pending_receipt_value, sizeof(service->pending_receipt_value));
  mesh_mgmt_crypto_wipe(&service->pending_observation_value,
                        sizeof(service->pending_observation_value));
}

mesh_control_result_t
mesh_product_controller_service_init_v1(mesh_product_controller_service_v1_t *service,
                                        const mesh_product_controller_service_config_v1_t *config,
                                        size_t *out_recovered_controller_claims) {
  mesh_control_controller_runtime_config_v1_t controller_config;
  mesh_product_controller_backend_worker_config_v1_t backend_worker_config;
  mesh_product_controller_iris_config_v1_t api_config;
  mesh_product_intent_service_config_v1_t intent_config;
  mesh_control_result_t result;
  mesh_product_store_result_v1_t store_result;
  if (!service || service->initialized || !out_recovered_controller_claims || !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  *out_recovered_controller_claims = 0u;
  memset(service, 0, sizeof(*service));
  service->placement_plan = config->placement_plan;
  service->placement_plan_context = config->placement_plan_context;
  store_result = mesh_product_controller_store_open_v1(&service->dispatcher_store, &config->store);
  if (store_result != MESH_PRODUCT_STORE_OK) {
    destroy_members(service);
    memset(service, 0, sizeof(*service));
    return MESH_CONTROL_INVALID_STATE;
  }

  memset(&backend_worker_config, 0, sizeof(backend_worker_config));
  backend_worker_config.store = config->store;
  backend_worker_config.backend = config->backend;
  backend_worker_config.max_request_bytes = config->api.max_network_request_bytes;
  if (backend_worker_config.max_request_bytes < config->api.max_resource_request_bytes)
    backend_worker_config.max_request_bytes = config->api.max_resource_request_bytes;
  if (backend_worker_config.max_request_bytes < config->api.max_operation_request_bytes)
    backend_worker_config.max_request_bytes = config->api.max_operation_request_bytes;
  backend_worker_config.max_response_bytes = config->api.max_response_bytes;
  backend_worker_config.call_timeout_ms = config->backend_call_timeout_ms;
  result = mesh_product_controller_backend_worker_init_v1(&service->backend_worker,
                                                          &backend_worker_config);
  if (result != MESH_CONTROL_OK)
    goto failed;

  api_config = config->api;
  api_config.authorize = service_authorize;
  api_config.query = service_query;
  api_config.plan = service_plan;
  api_config.network = service_network;
  api_config.resource = service_resource;
  api_config.operation = service_operation;
  api_config.watch = service_watch;
  api_config.context = service;
  result = mesh_product_controller_iris_init_v1(&service->api, &api_config);
  if (result != MESH_CONTROL_OK)
    goto failed;

  memset(&service->api_provider, 0, sizeof(service->api_provider));
  service->api_provider.struct_size = sizeof(service->api_provider);
  service->api_provider.abi_version =
      SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  service->api_provider.component =
      cmeta_component_meta(mesh_product_controller_iris_component);
  service->api_provider.provider_context = &service->api;
  service->api_provider.create = product_api_bean_create;
  service->api_component.provider = &service->api_provider;
  service->api_component.config_data = NULL;
  service->api_component.config_value = NULL;
  result = mesh_product_controller_iris_controller_v1(
      &service->api, "mesh_product_controller_iris_component",
      &service->api_controller);
  if (result != MESH_CONTROL_OK)
    goto failed;

  controller_config = config->controller;
  controller_config.extra_components = &service->api_component;
  controller_config.extra_component_count = 1u;
  controller_config.extra_controllers = &service->api_controller;
  controller_config.extra_controller_count = 1u;
  result = mesh_control_controller_runtime_init_v1(&service->controller, &controller_config,
                                                   out_recovered_controller_claims);
  if (result != MESH_CONTROL_OK)
    goto failed;

  result = mesh_product_intent_runtime_adapter_init_v1(
      &service->runtime_adapter, &service->controller, config->management_private_key);
  if (result != MESH_CONTROL_OK)
    goto failed;

  intent_config = config->intent;
  intent_config.store = &service->dispatcher_store;
  intent_config.owner_target_active = mesh_product_intent_runtime_target_active_v1;
  intent_config.owner_author = mesh_product_intent_runtime_author_v1;
  intent_config.owner_submit_frame =
      mesh_product_intent_runtime_submit_frame_v1;
  intent_config.owner_take_submit = mesh_product_intent_runtime_take_submit_v1;
  intent_config.owner_context = &service->runtime_adapter;
  result = mesh_product_intent_service_init_v1(&service->intent, &intent_config);
  if (result != MESH_CONTROL_OK)
    goto failed;

  service->initialized = 1u;
  return MESH_CONTROL_OK;

failed:
  if (service->api.initialized)
    (void)mesh_product_controller_iris_close_v1(&service->api);
  if (service->backend_worker.initialized)
    (void)mesh_product_controller_backend_worker_stop_v1(&service->backend_worker);
  destroy_members(service);
  memset(service, 0, sizeof(*service));
  return result;
}

static mesh_control_result_t persist_receipt(mesh_product_controller_service_v1_t *service,
                                             size_t *out_progress) {
  uint64_t completion_token = 0u;
  uint64_t now_ms;
  mesh_control_result_t persist_result = MESH_CONTROL_INVALID_STATE;
  mesh_control_result_t result;
  if (!service->pending_receipt) {
    result = mesh_control_controller_runtime_try_take_durable_receipt_v1(
        &service->controller, &service->pending_receipt_value);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_EMPTY)
      return result;
    if (result == MESH_CONTROL_EMPTY)
      return MESH_CONTROL_OK;
    service->pending_receipt = 1u;
    service->receipts_taken++;
    (*out_progress)++;
  }
  if (service->pending_receipt_token == 0u) {
    now_ms = service->intent.config.now_ms(service->intent.config.now_context);
    if (now_ms == 0u)
      return MESH_CONTROL_INVALID_STATE;
    result = mesh_product_intent_service_submit_receipt_v2(
        &service->intent, &service->pending_receipt_value, now_ms,
        &service->pending_receipt_token);
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
      service->receipt_backpressure++;
      return MESH_CONTROL_OK;
    }
    if (result != MESH_CONTROL_OK)
      return result;
    (*out_progress)++;
  }
  result = mesh_product_intent_service_take_receipt_v2(
      &service->intent, &completion_token, &persist_result);
  if (result == MESH_CONTROL_EMPTY)
    return MESH_CONTROL_OK;
  if (result != MESH_CONTROL_OK ||
      completion_token != service->pending_receipt_token) {
    service->faulted = 1u;
    return result == MESH_CONTROL_OK ? MESH_CONTROL_UNKNOWN_COMMIT : result;
  }
  service->pending_receipt_token = 0u;
  if (persist_result == MESH_CONTROL_RESOURCE_EXHAUSTED ||
      persist_result == MESH_CONTROL_UNKNOWN_COMMIT) {
    service->receipt_backpressure++;
    return MESH_CONTROL_OK;
  }
  if (persist_result == MESH_CONTROL_CONFLICT ||
      persist_result == MESH_CONTROL_STALE_EPOCH ||
      persist_result == MESH_CONTROL_EMPTY ||
      persist_result == MESH_CONTROL_INVALID_ARG ||
      persist_result == MESH_CONTROL_UNAUTHORIZED) {
    TLOG_WARNF("Quarantining/rejecting agent receipt (result={})", (int)persist_result);
    result = mesh_control_controller_runtime_reject_durable_receipt_v1(
        &service->controller, &service->pending_receipt_value, MESH_CONTROL_CONFLICT);
    if (result != MESH_CONTROL_OK) {
      service->faulted = 1u;
      return result;
    }
    mesh_mgmt_crypto_wipe(&service->pending_receipt_value, sizeof(service->pending_receipt_value));
    service->pending_receipt = 0u;
    service->receipts_rejected++;
    (*out_progress)++;
    return MESH_CONTROL_OK;
  }
  if (persist_result != MESH_CONTROL_OK) {
    service->faulted = 1u;
    return MESH_CONTROL_INVALID_STATE;
  }
  result = mesh_control_controller_runtime_accept_durable_receipt_v1(
      &service->controller, &service->pending_receipt_value);
  if (result != MESH_CONTROL_OK) {
    service->faulted = 1u;
    return result;
  }
  mesh_mgmt_crypto_wipe(&service->pending_receipt_value, sizeof(service->pending_receipt_value));
  service->pending_receipt = 0u;
  service->receipts_persisted++;
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t persist_observation(
    mesh_product_controller_service_v1_t *service, size_t *out_progress) {
  uint64_t completion_token = 0u;
  uint64_t now_ms;
  mesh_control_result_t persist_result = MESH_CONTROL_INVALID_STATE;
  mesh_control_result_t result;
  if (!service->pending_observation) {
    result = mesh_control_controller_runtime_try_take_durable_observation_v1(
        &service->controller, &service->pending_observation_value);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_EMPTY)
      return result;
    if (result == MESH_CONTROL_EMPTY)
      return MESH_CONTROL_OK;
    service->pending_observation = 1u;
    service->observations_taken++;
    (*out_progress)++;
  }
  if (service->pending_observation_token == 0u) {
    now_ms = service->intent.config.now_ms(service->intent.config.now_context);
    if (now_ms == 0u)
      return MESH_CONTROL_INVALID_STATE;
    result = mesh_product_intent_service_submit_observation_v3(
        &service->intent, &service->pending_observation_value, now_ms,
        &service->pending_observation_token);
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
      service->observation_backpressure++;
      return MESH_CONTROL_OK;
    }
    if (result != MESH_CONTROL_OK)
      return result;
    (*out_progress)++;
  }
  result = mesh_product_intent_service_take_observation_v3(
      &service->intent, &completion_token, &persist_result);
  if (result == MESH_CONTROL_EMPTY)
    return MESH_CONTROL_OK;
  if (result != MESH_CONTROL_OK ||
      completion_token != service->pending_observation_token) {
    service->faulted = 1u;
    return result == MESH_CONTROL_OK ? MESH_CONTROL_UNKNOWN_COMMIT : result;
  }
  service->pending_observation_token = 0u;
  if (persist_result == MESH_CONTROL_RESOURCE_EXHAUSTED ||
      persist_result == MESH_CONTROL_UNKNOWN_COMMIT) {
    service->observation_backpressure++;
    return MESH_CONTROL_OK;
  }
  if (persist_result == MESH_CONTROL_CONFLICT ||
      persist_result == MESH_CONTROL_STALE_EPOCH ||
      persist_result == MESH_CONTROL_EMPTY ||
      persist_result == MESH_CONTROL_INVALID_ARG ||
      persist_result == MESH_CONTROL_UNAUTHORIZED) {
    TLOG_WARNF("Rejecting/fencing agent observation (result={})", (int)persist_result);
    result = mesh_control_controller_runtime_reject_durable_observation_v1(
        &service->controller, &service->pending_observation_value, MESH_CONTROL_CONFLICT);
    if (result != MESH_CONTROL_OK) {
      service->faulted = 1u;
      return result;
    }
    mesh_mgmt_crypto_wipe(&service->pending_observation_value,
                          sizeof(service->pending_observation_value));
    service->pending_observation = 0u;
    service->observations_rejected++;
    (*out_progress)++;
    return MESH_CONTROL_OK;
  }
  if (persist_result != MESH_CONTROL_OK) {
    service->faulted = 1u;
    return MESH_CONTROL_INVALID_STATE;
  }
  result = mesh_control_controller_runtime_accept_durable_observation_v1(
      &service->controller, &service->pending_observation_value);
  if (result != MESH_CONTROL_OK) {
    service->faulted = 1u;
    return result;
  }
  mesh_mgmt_crypto_wipe(&service->pending_observation_value,
                        sizeof(service->pending_observation_value));
  service->pending_observation = 0u;
  service->observations_persisted++;
  (*out_progress)++;
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_controller_service_poll_v1(mesh_product_controller_service_v1_t *service,
                                        size_t *out_progress) {
  mesh_control_result_t result;
  size_t progress = 0u;
  if (out_progress)
    *out_progress = 0u;
  if (!service || !service->initialized || !out_progress || service->stopped)
    return MESH_CONTROL_INVALID_ARG;
  if (service->faulted)
    return MESH_CONTROL_INVALID_STATE;
  result = mesh_control_controller_runtime_poll_v1(&service->controller, &progress);
  if (result != MESH_CONTROL_OK)
    goto faulted;
  *out_progress += progress;
  result = persist_receipt(service, out_progress);
  if (result != MESH_CONTROL_OK)
    goto faulted;
  result = persist_observation(service, out_progress);
  if (result != MESH_CONTROL_OK)
    goto faulted;
  if (!service->intent_stopped) {
    progress = 0u;
    result = mesh_product_intent_service_poll_v1(&service->intent, &progress);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_RESOURCE_EXHAUSTED &&
        result != MESH_CONTROL_UNKNOWN_COMMIT)
      goto faulted;
    *out_progress += progress;
  }
  return result;

faulted:
  service->faulted = 1u;
  return result;
}

mesh_control_result_t mesh_product_controller_service_get_stats_v1(
    mesh_product_controller_service_v1_t *service,
    mesh_product_controller_service_stats_v1_t *out_stats) {
  if (!service || !service->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_stats, 0, sizeof(*out_stats));
  if (mesh_product_controller_iris_get_stats_v1(&service->api, &out_stats->api) !=
          MESH_CONTROL_OK ||
      mesh_product_controller_backend_worker_get_stats_v1(
          &service->backend_worker, &out_stats->backend_worker) != MESH_CONTROL_OK ||
      mesh_product_intent_service_get_stats_v1(&service->intent, &out_stats->intent) !=
          MESH_CONTROL_OK)
    return MESH_CONTROL_INVALID_STATE;
  out_stats->receipts_taken = service->receipts_taken;
  out_stats->receipts_persisted = service->receipts_persisted;
  out_stats->receipts_rejected = service->receipts_rejected;
  out_stats->receipt_backpressure = service->receipt_backpressure;
  out_stats->observations_taken = service->observations_taken;
  out_stats->observations_persisted = service->observations_persisted;
  out_stats->observations_rejected = service->observations_rejected;
  out_stats->observation_backpressure = service->observation_backpressure;
  out_stats->pending_receipt = service->pending_receipt;
  out_stats->pending_observation = service->pending_observation;
  out_stats->stopping = service->stopping;
  out_stats->stopped = service->stopped;
  out_stats->faulted = service->faulted;
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_controller_service_stop_v1(mesh_product_controller_service_v1_t *service) {
  mesh_product_controller_iris_stats_v1_t api_stats;
  mesh_control_result_t result;
  if (!service || !service->initialized)
    return MESH_CONTROL_INVALID_ARG;
  if (service->stopped)
    return MESH_CONTROL_OK;
  service->stopping = 1u;
  if (!service->api_closed) {
    result = mesh_product_controller_iris_close_v1(&service->api);
    if (result != MESH_CONTROL_OK)
      return result;
    service->api_closed = 1u;
  }
  if (!service->controller_ingress_closed) {
    result = mesh_control_controller_runtime_close_ingress_v1(&service->controller);
    if (result != MESH_CONTROL_OK)
      return result;
    service->controller_ingress_closed = 1u;
  }
  if (service->pending_receipt || service->pending_receipt_token != 0u ||
      service->controller.session.durable_receipt_ready ||
      service->pending_observation ||
      service->pending_observation_token != 0u ||
      service->controller.session.durable_observation_ready ||
      atomic_load_explicit(&service->controller.iris.active_callbacks,
                           memory_order_acquire) != 0u)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  if (!service->intent_stopped) {
    result = mesh_product_intent_service_stop_v1(&service->intent);
    if (result == MESH_CONTROL_OK)
      service->intent_stopped = 1u;
    else if (result != MESH_CONTROL_RESOURCE_EXHAUSTED)
      return result;
  }
  if (mesh_product_controller_iris_get_stats_v1(&service->api, &api_stats) != MESH_CONTROL_OK)
    return MESH_CONTROL_INVALID_STATE;
  if (!service->intent_stopped || api_stats.active_callbacks != 0u)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  if (!service->backend_worker_stopped) {
    result = mesh_product_controller_backend_worker_stop_v1(&service->backend_worker);
    if (result != MESH_CONTROL_OK)
      return result;
    service->backend_worker_stopped = 1u;
  }
  result = mesh_control_controller_runtime_stop_v1(&service->controller);
  if (result != MESH_CONTROL_OK)
    return result;
  service->stopped = 1u;
  return MESH_CONTROL_OK;
}

void mesh_product_controller_service_destroy_v1(mesh_product_controller_service_v1_t *service) {
  if (!service || (service->initialized && !service->stopped))
    return;
  destroy_members(service);
  memset(service, 0, sizeof(*service));
}
