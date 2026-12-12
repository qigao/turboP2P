#ifndef MESH_PRODUCT_RESOURCE_COMPILER_H
#define MESH_PRODUCT_RESOURCE_COMPILER_H

#include "mesh_control_primitives.h"
#include "mesh_product_controller_store.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint64_t generation;
  size_t document_size;
} mesh_product_compiled_resource_v1_t;

/**
 * Strict V1 apply schema:
 * {"schema_version":1,"resource_id":"...","target_node_id":"<64 hex>",
 *  "generation":N,"document_hex":"<canonical resource bytes>"}
 *
 * The compiler decodes the canonical binary document and rechecks its typed
 * resource digest, generation and (for Network) managed target. JSON never
 * becomes the southbound wire format.
 */
mesh_control_result_t mesh_product_resource_compile_apply_json_v1(
    mesh_control_resource_kind_v1_t resource_kind, const char *json,
    size_t json_size, uint8_t *document, size_t document_capacity,
    mesh_product_compiled_resource_v1_t *out_resource);

#ifdef __cplusplus
}
#endif

#endif
