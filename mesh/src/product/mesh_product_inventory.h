#ifndef MESH_PRODUCT_INVENTORY_H
#define MESH_PRODUCT_INVENTORY_H

#include "mesh_product_controller_iris.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  MESH_PRODUCT_INVENTORY_ID_CAPACITY_V1 = 129,
  MESH_PRODUCT_INVENTORY_MAX_NODES_V1 = 4096,
  MESH_PRODUCT_INVENTORY_MAX_TAGS_V1 = 65536,
  MESH_PRODUCT_INVENTORY_MAX_CAPABILITIES_V1 = 65536,
  MESH_PRODUCT_INVENTORY_MAX_STRING_BYTES_V1 = 16 * 1024 * 1024
};

typedef struct {
  const char *key;
  const char *value;
} mesh_product_inventory_tag_config_v1_t;

/** Immutable Controller-authored metadata; none of these fields comes from HELLO. */
typedef struct {
  uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE];
  const char *node_name;
  const char *region;
  const char *role;
  const char *platform;
  const char *arch;
  const mesh_product_inventory_tag_config_v1_t *tags;
  size_t tag_count;
  const char *const *capabilities;
  size_t capability_count;
  uint64_t identity_policy_generation;
} mesh_product_inventory_node_config_v1_t;

typedef struct {
  const char *mesh;
  uint64_t inventory_generation;
  const mesh_product_inventory_node_config_v1_t *nodes;
  size_t node_count;
  size_t node_capacity;
  size_t tag_capacity;
  size_t capability_capacity;
  size_t string_byte_capacity;
  size_t max_plan_targets;
} mesh_product_inventory_config_v1_t;

typedef struct {
  uint64_t inventory_generation;
  uint64_t session_generation;
  size_t nodes;
  size_t online_nodes;
  size_t tags;
  size_t capabilities;
  size_t string_bytes;
} mesh_product_inventory_stats_v1_t;

struct mesh_product_inventory_impl_v1;

/**
 * Immutable metadata plus a mutex-protected derived online snapshot. init
 * copies all configuration. query/plan may run on Product workers while
 * set_online runs on the Controller owner. destroy requires all calls quiescent.
 */
typedef struct {
  struct mesh_product_inventory_impl_v1 *impl;
} mesh_product_inventory_v1_t;

mesh_control_result_t
mesh_product_inventory_init_v1(mesh_product_inventory_v1_t *inventory,
                               const mesh_product_inventory_config_v1_t *config);

/** Update only the derived session view; unknown nodes fail closed. */
mesh_control_result_t
mesh_product_inventory_set_online_v1(mesh_product_inventory_v1_t *inventory,
                                     const uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE],
                                     uint8_t online);

/** Product backend domain_query callback for nodes list/get. */
mesh_control_result_t mesh_product_inventory_query_v1(void *context,
                                                      mesh_product_query_kind_v1_t query_kind,
                                                      const char *mesh, const char *resource_id,
                                                      uint32_t page_limit, char *output,
                                                      size_t output_capacity, size_t *out_size);

/** Product Iris placement_plan callback over one immutable generation. */
mesh_control_result_t
mesh_product_inventory_plan_v1(void *context, const char *mesh,
                               const mesh_product_placement_plan_v1_t *request, char *output,
                               size_t output_capacity, size_t *out_size);

mesh_control_result_t
mesh_product_inventory_get_stats_v1(mesh_product_inventory_v1_t *inventory,
                                    mesh_product_inventory_stats_v1_t *out_stats);

void mesh_product_inventory_destroy_v1(mesh_product_inventory_v1_t *inventory);

#ifdef __cplusplus
}
#endif

#endif
