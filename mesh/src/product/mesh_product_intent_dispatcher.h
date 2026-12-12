#ifndef MESH_PRODUCT_INTENT_DISPATCHER_H
#define MESH_PRODUCT_INTENT_DISPATCHER_H

#include "mesh_product_controller_store.h"
#include "mesh_product_intent_job.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t (*mesh_product_dispatcher_now_fn)(void *context);
typedef int (*mesh_product_dispatcher_random_fn)(
    void *context, uint8_t *output, size_t output_size);

/** Nonblocking lookup against an immutable online-session snapshot. */
typedef mesh_control_result_t (*mesh_product_dispatcher_target_active_fn)(
    void *context,
    const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]);

/** Copies one request to the owner for signing only; no outbox side effect. */
typedef mesh_control_result_t (*mesh_product_dispatcher_author_fn)(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint64_t *out_author_token);

/** Returns one exact signed frame into caller-owned bounded storage. */
typedef mesh_control_result_t (*mesh_product_dispatcher_take_author_fn)(
    void *context, uint64_t *out_author_token,
    mesh_control_result_t *out_author_result, uint8_t *frame,
    size_t frame_capacity, size_t *out_frame_size);

/** Copies an already PREPARED exact frame to the owner for outbox submission. */
typedef mesh_control_result_t (*mesh_product_dispatcher_submit_frame_fn)(
    void *context, const uint8_t *frame, size_t frame_size,
    uint64_t *out_submit_token);

/**
 * EMPTY means persistence is still pending. OK returns the authoritative
 * durable result for one submit token in out_durable_result.
 */
typedef mesh_control_result_t (*mesh_product_dispatcher_take_submit_fn)(
    void *context, uint64_t *out_submit_token,
    mesh_control_result_t *out_durable_result);

typedef struct {
  mesh_product_controller_store_v1_t *store;
  mesh_product_dispatcher_now_fn now_ms;
  void *now_context;
  mesh_product_dispatcher_random_fn random_bytes;
  void *random_context;
  mesh_product_dispatcher_target_active_fn target_active;
  void *target_active_context;
  mesh_product_dispatcher_author_fn author;
  mesh_product_dispatcher_take_author_fn take_author;
  mesh_product_dispatcher_submit_frame_fn submit_frame;
  mesh_product_dispatcher_take_submit_fn take_submit;
  void *submit_context;
  uint8_t origin_node_id[MESH_CONTROL_NODE_ID_SIZE];
  /** Stable Controller replay session, distinct from the agent pull session. */
  uint8_t controller_session_id[MESH_CONTROL_ID_SIZE];
  uint64_t principal_epoch;
  uint64_t incarnation;
  uint64_t certificate_serial;
  uint64_t command_lifetime_ms;
  uint64_t job_lease_ms;
  uint64_t lease_renew_margin_ms;
  uint64_t offline_retry_ms;
} mesh_product_intent_dispatcher_config_v1_t;

typedef struct {
  uint64_t claimed;
  uint64_t authored;
  uint64_t prepared;
  uint64_t recovered;
  uint64_t submitted;
  uint64_t durable;
  uint64_t expired;
  uint64_t released;
  uint64_t renewed;
  uint64_t offline;
  uint64_t corrupt;
  uint64_t backpressure;
  uint8_t waiting_submit;
  uint8_t waiting_author;
  uint8_t prepared_frame;
  uint8_t faulted;
} mesh_product_intent_dispatcher_stats_v1_t;

/**
 * Single-owner, nonblocking orchestration state. Store calls are synchronous;
 * poll must run on a Controller worker, never an Iris/CoroNet I/O callback.
 */
typedef struct {
  mesh_product_intent_dispatcher_config_v1_t config;
  mesh_product_job_view_v1_t claimed_job;
  mesh_control_intent_author_request_v1_t author_request;
  mesh_product_delivery_view_v2_t delivery;
  uint8_t *payload;
  uint8_t *frame;
  size_t payload_capacity;
  size_t frame_capacity;
  size_t frame_size;
  uint64_t author_token;
  uint64_t submit_token;
  uint64_t next_attempt_at_ms;
  mesh_product_intent_dispatcher_stats_v1_t counters;
  uint8_t initialized;
  uint8_t accepting;
  uint8_t waiting_author;
  uint8_t author_ready;
  uint8_t prepared_frame;
  uint8_t waiting_submit;
  uint8_t outbox_durable;
  uint8_t faulted;
} mesh_product_intent_dispatcher_v1_t;

mesh_control_result_t mesh_product_intent_dispatcher_init_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher,
    const mesh_product_intent_dispatcher_config_v1_t *config);

/** Advances at most one claim, submit completion, renewal or retry action. */
mesh_control_result_t mesh_product_intent_dispatcher_poll_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher, size_t *out_progress);

mesh_control_result_t mesh_product_intent_dispatcher_get_stats_v1(
    const mesh_product_intent_dispatcher_v1_t *dispatcher,
    mesh_product_intent_dispatcher_stats_v1_t *out_stats);

/** Stops new claims; every claimed delivery stage must still be polled. */
mesh_control_result_t mesh_product_intent_dispatcher_stop_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher);

/** Requires no claimed job or delivery with an unresolved persistence outcome. */
void mesh_product_intent_dispatcher_destroy_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher);

#ifdef __cplusplus
}
#endif

#endif
