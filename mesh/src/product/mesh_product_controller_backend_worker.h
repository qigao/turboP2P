#ifndef MESH_PRODUCT_CONTROLLER_BACKEND_WORKER_H
#define MESH_PRODUCT_CONTROLLER_BACKEND_WORKER_H

#include "mesh_product_controller_backend.h"

#include <threads/thread_pool.h>
#include <threads/threads.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  mesh_product_controller_store_config_v1_t store;
  mesh_product_controller_backend_config_v1_t backend;
  mesh_product_controller_backend_wait_fn wait_ms;
  void *wait_context;
  size_t max_request_bytes;
  size_t max_response_bytes;
  uint32_t call_timeout_ms;
} mesh_product_controller_backend_worker_config_v1_t;

typedef struct {
  uint64_t submitted;
  uint64_t completed;
  uint64_t timed_out;
  uint64_t backpressure;
  uint8_t accepting;
  uint8_t busy;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_controller_backend_worker_stats_v1_t;

typedef enum {
  MESH_PRODUCT_BACKEND_WORKER_IDLE_V1 = 0,
  MESH_PRODUCT_BACKEND_WORKER_RUNNING_V1,
  MESH_PRODUCT_BACKEND_WORKER_DONE_V1,
  MESH_PRODUCT_BACKEND_WORKER_ABANDONED_V1
} mesh_product_backend_worker_state_v1_t;

/**
 * One-slot bridge from Product Iris coroutines to a synchronous SQLite owner.
 * All borrowed request data is copied before the coroutine yields. Timed-out
 * callers abandon only their result; the worker retains owned buffers until
 * the database call completes. Query/mutation/watch entry points must run in
 * a managed coroutine on owner_context because they cooperatively yield while
 * waiting. The injected authorize callback runs on the owner thread; domain
 * query, mesh resolution and realtime callbacks run on the worker thread, so
 * distinct mutable callback contexts require caller-provided synchronization.
 */
typedef struct {
  mesh_product_controller_store_v1_t store;
  mesh_product_controller_backend_v1_t backend;
  mesh_product_controller_backend_worker_config_v1_t config;
  threadpool_t *pool;
  sync_mutex_t mutex;
  uint8_t *document;
  char *response;
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char actor[MESH_PRODUCT_STORE_CERTIFICATE_CAPACITY_V1];
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  mesh_product_query_kind_v1_t query_kind;
  uint32_t page_limit;
  uint32_t drain_timeout_ms;
  uint64_t after_cursor;
  uint64_t watch_deadline_ms;
  size_t document_size;
  size_t response_size;
  uint64_t response_cursor;
  mesh_control_result_t result;
  uint8_t response_terminal;
  uint8_t no_event;
  uint8_t job_kind;
  mesh_product_backend_worker_state_v1_t state;
  mesh_product_controller_backend_worker_stats_v1_t counters;
  uint8_t mutex_initialized;
  uint8_t initialized;
  uint8_t pool_stopped;
  uint8_t accepting;
  uint8_t stopped;
  uint8_t faulted;
} mesh_product_controller_backend_worker_v1_t;

mesh_control_result_t mesh_product_controller_backend_worker_init_v1(
    mesh_product_controller_backend_worker_v1_t *worker,
    const mesh_product_controller_backend_worker_config_v1_t *config);

mesh_control_result_t mesh_product_controller_backend_worker_authorize_v1(
    void *context, const char *peer_certificate_sha256, const char *mesh,
    mesh_product_query_kind_v1_t query_kind);

mesh_control_result_t mesh_product_controller_backend_worker_query_v1(
    void *context, mesh_product_query_kind_v1_t query_kind, const char *mesh,
    const char *resource_id, uint32_t page_limit, char *output, size_t output_capacity,
    size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_worker_network_v1(
    void *context, const char *mesh, const mesh_product_network_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_worker_resource_v1(
    void *context, const char *mesh, const mesh_product_resource_request_v1_t *request,
    char *output, size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_worker_operation_v1(
    void *context, const char *mesh, const mesh_product_operation_request_v1_t *request,
    char *output, size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_worker_watch_v1(
    void *context, const char *mesh, const char *operation_id, uint64_t after_cursor,
    uint64_t deadline_ms, char *output, size_t output_capacity, size_t *out_size,
    uint64_t *out_cursor, uint8_t *out_terminal);

mesh_control_result_t mesh_product_controller_backend_worker_get_stats_v1(
    mesh_product_controller_backend_worker_v1_t *worker,
    mesh_product_controller_backend_worker_stats_v1_t *out_stats);

/** Stops admission. Existing caller/worker completion must drain first. */
mesh_control_result_t
mesh_product_controller_backend_worker_stop_v1(mesh_product_controller_backend_worker_v1_t *worker);

/** Requires successful stop. */
void mesh_product_controller_backend_worker_destroy_v1(
    mesh_product_controller_backend_worker_v1_t *worker);

#ifdef __cplusplus
}
#endif

#endif
