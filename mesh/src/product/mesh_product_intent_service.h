#ifndef MESH_PRODUCT_INTENT_SERVICE_H
#define MESH_PRODUCT_INTENT_SERVICE_H

#include "mesh_control_controller_session.h"
#include "mesh_product_intent_dispatcher.h"

#include <threads/thread_pool.h>
#include <threads/threads.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { MESH_PRODUCT_INTENT_SERVICE_MAX_TARGETS_V1 = 4096 };

typedef mesh_control_result_t (*mesh_product_intent_owner_author_fn)(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint8_t *frame, size_t frame_capacity, size_t *out_frame_size);

typedef struct {
  mesh_product_controller_store_v1_t *store;
  mesh_product_dispatcher_now_fn now_ms;
  void *now_context;
  mesh_product_dispatcher_random_fn random_bytes;
  void *random_context;

  /** Immutable packed array: target_count records of NODE_ID_SIZE bytes. */
  const uint8_t *target_node_ids;
  size_t target_count;

  /**
   * Owner-thread callbacks; never invoked by the persistence worker. Signing
   * has no outbox side effect. owner_submit_frame receives only the exact
   * frame already committed by the Product store.
   */
  mesh_product_dispatcher_target_active_fn owner_target_active;
  mesh_product_intent_owner_author_fn owner_author;
  mesh_product_dispatcher_submit_frame_fn owner_submit_frame;
  mesh_product_dispatcher_take_submit_fn owner_take_submit;
  void *owner_context;

  uint8_t origin_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t controller_session_id[MESH_CONTROL_ID_SIZE];
  uint64_t principal_epoch;
  uint64_t incarnation;
  uint64_t certificate_serial;
  uint64_t command_lifetime_ms;
  uint64_t job_lease_ms;
  uint64_t lease_renew_margin_ms;
  uint64_t offline_retry_ms;
} mesh_product_intent_service_config_v1_t;

typedef struct {
  mesh_product_intent_dispatcher_stats_v1_t dispatcher;
  uint64_t worker_submitted;
  uint64_t worker_completed;
  uint64_t bridge_submitted;
  uint64_t bridge_completed;
  uint64_t bridge_backpressure;
  uint64_t receipt_submitted;
  uint64_t receipt_completed;
  uint64_t observation_submitted;
  uint64_t observation_completed;
  uint8_t accepting;
  uint8_t worker_busy;
  uint8_t request_ready;
  uint8_t author_completion_ready;
  uint8_t frame_ready;
  uint8_t runtime_submit_pending;
  uint8_t completion_ready;
  uint8_t receipt_request_ready;
  uint8_t receipt_completion_ready;
  uint8_t observation_request_ready;
  uint8_t observation_completion_ready;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_intent_service_stats_v1_t;

/**
 * Bounded owner/worker bridge.
 *
 * The worker exclusively owns dispatcher and Product-store calls. The caller
 * of poll is the sole owner of online-session snapshots, signing and durable
 * outbox callbacks. Exactly one copied author request and one completion may
 * be retained. The configured Product store must not be used elsewhere until
 * this service has stopped and been destroyed.
 */
typedef struct {
  mesh_product_intent_service_config_v1_t config;
  mesh_product_intent_dispatcher_v1_t dispatcher;
  threadpool_t *pool;
  sync_mutex_t mutex;
  mesh_control_intent_author_request_v1_t bridge_request;
  uint8_t *bridge_document;
  uint8_t *bridge_frame;
  uint8_t *target_node_ids;
  uint8_t *target_active;
  size_t bridge_document_capacity;
  size_t bridge_frame_capacity;
  size_t bridge_frame_size;
  uint64_t next_bridge_token;
  uint64_t bridge_request_token;
  uint64_t author_completion_token;
  uint64_t runtime_submit_token;
  uint64_t runtime_bridge_token;
  uint64_t completion_token;
  mesh_control_result_t completion_result;
  mesh_control_result_t author_completion_result;
  mesh_control_result_t worker_result;
  mesh_control_controller_durable_receipt_v1_t receipt_request;
  uint64_t receipt_received_at_ms;
  uint64_t receipt_request_token;
  uint64_t receipt_completion_token;
  mesh_control_result_t receipt_completion_result;
  mesh_control_controller_durable_observation_v1_t observation_request;
  uint64_t observation_received_at_ms;
  uint64_t observation_request_token;
  uint64_t observation_completion_token;
  mesh_control_result_t observation_completion_result;
  size_t worker_progress;
  size_t target_refresh_index;
  mesh_product_intent_service_stats_v1_t counters;
  uint8_t mutex_initialized;
  uint8_t initialized;
  uint8_t accepting;
  uint8_t stop_requested;
  uint8_t dispatcher_stopped;
  uint8_t pool_stopped;
  uint8_t worker_busy;
  uint8_t worker_completion_ready;
  uint8_t bridge_request_ready;
  uint8_t author_completion_ready;
  uint8_t bridge_frame_ready;
  uint8_t completion_ready;
  uint8_t receipt_request_ready;
  uint8_t receipt_completion_ready;
  uint8_t observation_request_ready;
  uint8_t observation_completion_ready;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_intent_service_v1_t;

mesh_control_result_t
mesh_product_intent_service_init_v1(mesh_product_intent_service_v1_t *service,
                                    const mesh_product_intent_service_config_v1_t *config);

/**
 * Nonblocking owner-thread pump. It refreshes online snapshots, moves at most
 * one signing/outbox completion, and schedules at most one worker action.
 */
mesh_control_result_t mesh_product_intent_service_poll_v1(mesh_product_intent_service_v1_t *service,
                                                          size_t *out_progress);

/** Copies one receipt into the bounded owner-to-worker persistence slot. */
mesh_control_result_t mesh_product_intent_service_submit_receipt_v2(
    mesh_product_intent_service_v1_t *service,
    const mesh_control_controller_durable_receipt_v1_t *receipt,
    uint64_t received_at_ms, uint64_t *out_request_token);

/** Takes the exact Product-store persistence outcome for one receipt token. */
mesh_control_result_t mesh_product_intent_service_take_receipt_v2(
    mesh_product_intent_service_v1_t *service, uint64_t *out_request_token,
    mesh_control_result_t *out_result);

mesh_control_result_t mesh_product_intent_service_submit_observation_v3(
    mesh_product_intent_service_v1_t *service,
    const mesh_control_controller_durable_observation_v1_t *observation,
    uint64_t received_at_ms, uint64_t *out_request_token);

mesh_control_result_t mesh_product_intent_service_take_observation_v3(
    mesh_product_intent_service_v1_t *service, uint64_t *out_request_token,
    mesh_control_result_t *out_result);

mesh_control_result_t
mesh_product_intent_service_get_stats_v1(mesh_product_intent_service_v1_t *service,
                                         mesh_product_intent_service_stats_v1_t *out_stats);

/** Requests drain. Keep polling until this returns OK. */
mesh_control_result_t
mesh_product_intent_service_stop_v1(mesh_product_intent_service_v1_t *service);

/** Requires a successful stop; otherwise retained state is left intact. */
void mesh_product_intent_service_destroy_v1(mesh_product_intent_service_v1_t *service);

#ifdef __cplusplus
}
#endif

#endif
