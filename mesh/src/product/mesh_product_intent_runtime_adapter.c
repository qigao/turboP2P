#include "mesh_product_intent_runtime_adapter.h"

#include "mesh_control_mmp.h"
#include "mesh_mgmt_crypto.h"

#include <string.h>

static int bytes_zero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t aggregate = 0u;
  if (!bytes)
    return 1;
  for (index = 0u; index < size; ++index)
    aggregate |= bytes[index];
  return aggregate == 0u;
}

static mesh_control_result_t outbox_result(mesh_control_durable_outbox_result_t result) {
  switch (result) {
  case MESH_CONTROL_DURABLE_OUTBOX_OK:
    return MESH_CONTROL_OK;
  case MESH_CONTROL_DURABLE_OUTBOX_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  case MESH_CONTROL_DURABLE_OUTBOX_CONFLICT:
    return MESH_CONTROL_CONFLICT;
  case MESH_CONTROL_DURABLE_OUTBOX_FENCED:
    return MESH_CONTROL_STALE_EPOCH;
  case MESH_CONTROL_DURABLE_OUTBOX_IO:
    return MESH_CONTROL_UNKNOWN_COMMIT;
  default:
    return MESH_CONTROL_INVALID_STATE;
  }
}

mesh_control_result_t mesh_product_intent_runtime_adapter_init_v1(
    mesh_product_intent_runtime_adapter_v1_t *adapter,
    mesh_control_controller_runtime_v1_t *runtime,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE]) {
  if (!adapter || adapter->initialized || !runtime || !runtime->initialized || runtime->stopped ||
      runtime->submit_policy.submitter_tls_certificate_sha256 || !private_key ||
      bytes_zero(private_key, MESH_MGMT_ED25519_PRIVATE_KEY_SIZE))
    return MESH_CONTROL_INVALID_ARG;
  memset(adapter, 0, sizeof(*adapter));
  adapter->runtime = runtime;
  memcpy(adapter->private_key, private_key, sizeof(adapter->private_key));
  adapter->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_runtime_target_active_v1(
    void *context, const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]) {
  mesh_product_intent_runtime_adapter_v1_t *adapter =
      (mesh_product_intent_runtime_adapter_v1_t *)context;
  if (!adapter || !adapter->initialized)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_runtime_target_active_v1(adapter->runtime, target_node_id);
}

mesh_control_result_t mesh_product_intent_runtime_author_v1(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint8_t *frame, size_t frame_capacity, size_t *out_frame_size) {
  mesh_product_intent_runtime_adapter_v1_t *adapter =
      (mesh_product_intent_runtime_adapter_v1_t *)context;
  if (!adapter || !adapter->initialized || !request || !frame ||
      frame_capacity == 0u || !out_frame_size)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_intent_author_build_v1(
      request, adapter->private_key, frame, frame_capacity, out_frame_size);
}

mesh_control_result_t mesh_product_intent_runtime_submit_frame_v1(
    void *context, const uint8_t *frame, size_t frame_size,
    uint64_t *out_submit_token) {
  mesh_product_intent_runtime_adapter_v1_t *adapter =
      (mesh_product_intent_runtime_adapter_v1_t *)context;
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t envelope;
  mesh_control_durable_outbox_message_v1_t message;
  const uint8_t *body = NULL;
  size_t body_size = 0u;
  if (!adapter || !adapter->initialized || !frame || frame_size == 0u ||
      frame_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 || !out_submit_token ||
      mesh_mgmt_envelope_verify_v1(frame, frame_size, &verified) !=
          MESH_MGMT_ENVELOPE_OK ||
      verified.frame.kind != MESH_MGMT_KIND_CONTROL_FRAME ||
      mesh_control_mmp_payload_decode_v1(&verified, &envelope, &body,
                                         &body_size) != MESH_CONTROL_MMP_OK ||
      envelope.schema_version != MESH_CONTROL_SCHEMA_V1 ||
      envelope.kind != MESH_CONTROL_MESSAGE_INTENT || body_size == 0u)
    return MESH_CONTROL_INVALID_ARG;
  memset(&message, 0, sizeof(message));
  memcpy(message.target_node_id, envelope.target_node_id,
         sizeof(message.target_node_id));
  memcpy(message.message_id, envelope.message_id, sizeof(message.message_id));
  memcpy(message.request_id, envelope.request_id, sizeof(message.request_id));
  message.sequence = envelope.sequence;
  message.payload = frame;
  message.payload_size = frame_size;
  message.created_at_ms = envelope.issued_at_ms;
  return mesh_control_controller_runtime_try_submit_v1(
      adapter->runtime, &message, out_submit_token);
}

mesh_control_result_t
mesh_product_intent_runtime_take_submit_v1(void *context, uint64_t *out_submit_token,
                                           mesh_control_result_t *out_durable_result) {
  mesh_product_intent_runtime_adapter_v1_t *adapter =
      (mesh_product_intent_runtime_adapter_v1_t *)context;
  mesh_control_controller_submit_completion_v1_t completion;
  mesh_control_result_t result;
  if (!adapter || !adapter->initialized || !out_submit_token || !out_durable_result)
    return MESH_CONTROL_INVALID_ARG;
  *out_submit_token = 0u;
  *out_durable_result = MESH_CONTROL_INVALID_STATE;
  result = mesh_control_controller_runtime_try_take_submit_v1(adapter->runtime, &completion);
  if (result != MESH_CONTROL_OK)
    return result;
  *out_submit_token = completion.request_token;
  *out_durable_result = outbox_result(completion.store_result);
  return MESH_CONTROL_OK;
}

void mesh_product_intent_runtime_adapter_destroy_v1(
    mesh_product_intent_runtime_adapter_v1_t *adapter) {
  if (!adapter)
    return;
  mesh_mgmt_crypto_wipe(adapter->private_key, sizeof(adapter->private_key));
  memset(adapter, 0, sizeof(*adapter));
}
