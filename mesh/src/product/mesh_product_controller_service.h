#ifndef MESH_PRODUCT_CONTROLLER_SERVICE_H
#define MESH_PRODUCT_CONTROLLER_SERVICE_H

#include "mesh_control_controller_runtime.h"
#include "mesh_product_controller_backend_worker.h"
#include "mesh_product_intent_runtime_adapter.h"
#include "mesh_product_intent_service.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Production composition inputs. The embedded configs are copied by their
 * owning components. Pointer-backed certificate, store-path and callback
 * dependencies must remain valid until stop completes.
 *
 * controller.submit_policy must disable the legacy northbound submit route.
 * backend.store/coro_context, api callbacks/context and intent
 * store/owner callbacks/context are supplied by this composition and must be
 * NULL in the input to avoid ambiguous ownership.
 */
typedef struct {
  mesh_control_controller_runtime_config_v1_t controller;
  mesh_product_controller_store_config_v1_t store;
  mesh_product_controller_backend_config_v1_t backend;
  mesh_product_controller_iris_config_v1_t api;
  mesh_product_intent_service_config_v1_t intent;
  /** Required authoritative immutable-inventory planner. */
  mesh_product_controller_plan_fn placement_plan;
  void *placement_plan_context;
  const uint8_t *management_private_key;
  uint32_t backend_call_timeout_ms;
} mesh_product_controller_service_config_v1_t;

typedef struct {
  mesh_product_controller_iris_stats_v1_t api;
  mesh_product_controller_backend_worker_stats_v1_t backend_worker;
  mesh_product_intent_service_stats_v1_t intent;
  uint64_t receipts_taken;
  uint64_t receipts_persisted;
  uint64_t receipts_rejected;
  uint64_t receipt_backpressure;
  uint64_t observations_taken;
  uint64_t observations_persisted;
  uint64_t observations_rejected;
  uint64_t observation_backpressure;
  uint8_t pending_receipt;
  uint8_t pending_observation;
  uint8_t stopping;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_controller_service_stats_v1_t;

/**
 * Single-owner composition root. The API and dispatcher use separate SQLite
 * connections to the same database file: the database is the sole fact
 * source, while each connection remains thread-confined. All methods must be
 * called by the CoroNet owner thread.
 */
typedef struct {
  mesh_control_controller_runtime_v1_t controller;
  mesh_product_controller_store_v1_t dispatcher_store;
  mesh_product_controller_backend_worker_v1_t backend_worker;
  mesh_product_controller_iris_v1_t api;
  salts_configurator_provider_binding api_provider;
  salts_configurator_deployment api_component;
  chttp_controller api_controller;
  mesh_product_intent_runtime_adapter_v1_t runtime_adapter;
  mesh_product_intent_service_v1_t intent;
  mesh_product_controller_plan_fn placement_plan;
  void *placement_plan_context;
  mesh_control_controller_durable_receipt_v1_t pending_receipt_value;
  mesh_control_controller_durable_observation_v1_t pending_observation_value;
  uint64_t pending_receipt_token;
  uint64_t receipts_taken;
  uint64_t receipts_persisted;
  uint64_t receipts_rejected;
  uint64_t receipt_backpressure;
  uint64_t pending_observation_token;
  uint64_t observations_taken;
  uint64_t observations_persisted;
  uint64_t observations_rejected;
  uint64_t observation_backpressure;
  uint8_t initialized;
  uint8_t pending_receipt;
  uint8_t pending_observation;
  uint8_t api_closed;
  uint8_t controller_ingress_closed;
  uint8_t backend_worker_stopped;
  uint8_t intent_stopped;
  uint8_t stopping;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_controller_service_v1_t;

mesh_control_result_t
mesh_product_controller_service_init_v1(mesh_product_controller_service_v1_t *service,
                                        const mesh_product_controller_service_config_v1_t *config,
                                        size_t *out_recovered_controller_claims);

/** Advances CoroNet, one durable receipt and one bounded intent action. */
mesh_control_result_t
mesh_product_controller_service_poll_v1(mesh_product_controller_service_v1_t *service,
                                        size_t *out_progress);

mesh_control_result_t
mesh_product_controller_service_get_stats_v1(mesh_product_controller_service_v1_t *service,
                                             mesh_product_controller_service_stats_v1_t *out_stats);

/** Requests drain. Keep polling and calling stop until this returns OK. */
mesh_control_result_t
mesh_product_controller_service_stop_v1(mesh_product_controller_service_v1_t *service);

/** Requires a successful stop; otherwise owned state is retained. */
void mesh_product_controller_service_destroy_v1(mesh_product_controller_service_v1_t *service);

#ifdef __cplusplus
}
#endif

#endif
