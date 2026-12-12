#ifndef MESH_PRODUCT_CONTROLLER_BACKEND_H
#define MESH_PRODUCT_CONTROLLER_BACKEND_H

#include "mesh_product_controller_iris.h"
#include "mesh_product_controller_store.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t (*mesh_product_controller_backend_now_fn)(void *context);
typedef void (*mesh_product_controller_backend_wait_fn)(void *context,
                                                        uint32_t wait_ms);

/** Resolve a product mesh name to its authoritative binary mesh identity. */
typedef mesh_control_result_t (*mesh_product_controller_resolve_mesh_fn)(
    void *context, const char *mesh,
    uint8_t out_mesh_id[MESH_CONTROL_DIGEST_SIZE]);

typedef struct {
  mesh_product_controller_store_v1_t *store;
  /** Optional wait callback for watch polling; NULL uses Salts sleep_ms(). */
  mesh_product_controller_backend_wait_fn wait_ms;
  void *wait_context;
  mesh_product_controller_authorize_fn authorize;
  void *authorize_context;
  /** Optional source for Node and other derived domain queries. */
  mesh_product_controller_query_fn domain_query;
  void *domain_query_context;
  mesh_product_controller_backend_now_fn realtime_ms;
  void *realtime_context;
  /** Required by resource mutations; NULL leaves that callback unsupported. */
  mesh_product_controller_resolve_mesh_fn resolve_mesh;
  void *resolve_mesh_context;
  uint32_t max_list_items;
  uint32_t watch_poll_ms;
} mesh_product_controller_backend_config_v1_t;

/**
 * Single-owner adapter joining the Product Controller HTTP boundary to the
 * authoritative store. Watch waits on the caller's worker thread via wait_ms
 * (or Salts sleep_ms) without retaining HTTP request buffers.
 */
typedef struct {
  mesh_product_controller_backend_config_v1_t config;
  uint8_t initialized;
} mesh_product_controller_backend_v1_t;

mesh_control_result_t mesh_product_controller_backend_init_v1(
    mesh_product_controller_backend_v1_t *backend,
    const mesh_product_controller_backend_config_v1_t *config);

mesh_control_result_t mesh_product_controller_backend_authorize_v1(
    void *context, const char *peer_certificate_sha256, const char *mesh,
    mesh_product_query_kind_v1_t query_kind);

mesh_control_result_t mesh_product_controller_backend_query_v1(
    void *context, mesh_product_query_kind_v1_t query_kind,
    const char *mesh, const char *resource_id, uint32_t page_limit,
    char *output, size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_operation_v1(
    void *context, const char *mesh,
    const mesh_product_operation_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size);

/** Strictly compile and atomically commit typed resource mutations. */
mesh_control_result_t mesh_product_controller_backend_resource_v1(
    void *context, const char *mesh,
    const mesh_product_resource_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size);

/** Network PLAN/APPLY adapter sharing the same canonical mutation pipeline. */
mesh_control_result_t mesh_product_controller_backend_network_v1(
    void *context, const char *mesh,
    const mesh_product_network_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_product_controller_backend_watch_v1(
    void *context, const char *mesh, const char *operation_id,
    uint64_t after_cursor, uint64_t deadline_ms, char *output,
    size_t output_capacity, size_t *out_size, uint64_t *out_cursor,
    uint8_t *out_terminal);

void mesh_product_controller_backend_destroy_v1(
    mesh_product_controller_backend_v1_t *backend);

#ifdef __cplusplus
}
#endif

#endif
