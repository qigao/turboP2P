#ifndef MESH_PRODUCT_INTENT_RUNTIME_ADAPTER_H
#define MESH_PRODUCT_INTENT_RUNTIME_ADAPTER_H

#include "mesh_control_controller_runtime.h"
#include "mesh_product_intent_dispatcher.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Owner-thread adapter from Product intent dispatch to the authenticated
 * Controller session/outbox. It owns a copy of the management signing key and
 * wipes that copy on destroy. It performs no Product-store access.
 *
 * This adapter exclusively consumes the runtime submit-completion stream.
 * Initialization therefore fails while the runtime northbound durable-submit
 * route is enabled; a future multi-producer composition must add explicit
 * completion routing instead of allowing consumers to race.
 */
typedef struct {
  mesh_control_controller_runtime_v1_t *runtime;
  uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE];
  uint8_t initialized;
} mesh_product_intent_runtime_adapter_v1_t;

mesh_control_result_t mesh_product_intent_runtime_adapter_init_v1(
    mesh_product_intent_runtime_adapter_v1_t *adapter,
    mesh_control_controller_runtime_v1_t *runtime,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE]);

mesh_control_result_t mesh_product_intent_runtime_target_active_v1(
    void *context, const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]);

mesh_control_result_t mesh_product_intent_runtime_author_v1(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint8_t *frame, size_t frame_capacity, size_t *out_frame_size);

mesh_control_result_t mesh_product_intent_runtime_submit_frame_v1(
    void *context, const uint8_t *frame, size_t frame_size,
    uint64_t *out_submit_token);

mesh_control_result_t
mesh_product_intent_runtime_take_submit_v1(void *context, uint64_t *out_submit_token,
                                           mesh_control_result_t *out_durable_result);

void mesh_product_intent_runtime_adapter_destroy_v1(
    mesh_product_intent_runtime_adapter_v1_t *adapter);

#ifdef __cplusplus
}
#endif

#endif
