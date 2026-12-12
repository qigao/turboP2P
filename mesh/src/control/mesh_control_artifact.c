#include "mesh_control_artifact.h"

#include "mesh_mgmt_wire.h"

#include <string.h>

static const uint8_t MESH_CONTROL_ARTIFACT_MAGIC_V1[4] = {'T', 'C', 'A', '1'};
static const uint8_t MESH_CONTROL_DEPLOYMENT_MAGIC_V1[4] = {'T', 'C', 'D', '1'};

static int bytes_zero(const uint8_t *bytes, size_t size) {
  uint8_t value = 0u;
  size_t index;
  if (!bytes) return 1;
  for (index = 0u; index < size; ++index) value |= bytes[index];
  return value == 0u;
}

static int name_valid(const uint8_t *bytes, size_t size, size_t capacity) {
  size_t index;
  if (!bytes || size == 0u || size > capacity) return 0;
  for (index = 0u; index < size; ++index) {
    uint8_t ch = bytes[index];
    if (ch < 0x20u || ch == 0x7fu || ch == '\\') return 0;
  }
  for (index = size; index < capacity; ++index)
    if (bytes[index] != 0u) return 0;
  return 1;
}

static int segment_safe(const uint8_t *bytes, size_t size) {
  if (size == 0u) return 0;
  if (size == 1u && bytes[0] == '.') return 0;
  if (size == 2u && bytes[0] == '.' && bytes[1] == '.') return 0;
  return 1;
}

static int bucket_valid(const uint8_t *bytes, size_t size, size_t capacity) {
  return name_valid(bytes, size, capacity) && memchr(bytes, '/', size) == NULL &&
         memchr(bytes, ':', size) == NULL && segment_safe(bytes, size);
}

static int object_key_valid(const uint8_t *bytes, size_t size,
                            size_t capacity) {
  size_t start = 0u;
  size_t index;
  if (!name_valid(bytes, size, capacity)) return 0;
  if (bytes[0] == '/' || bytes[size - 1u] == '/' ||
      memchr(bytes, ':', size) != NULL)
    return 0;
  for (index = 0u; index <= size; ++index) {
    if (index == size || bytes[index] == '/') {
      if (!segment_safe(bytes + start, index - start)) return 0;
      start = index + 1u;
    }
  }
  return 1;
}

static int runtime_valid(uint16_t runtime) {
  return runtime == MESH_CONTROL_ARTIFACT_WASM_V1 ||
         runtime == MESH_CONTROL_ARTIFACT_NATIVE_V1;
}

static int artifact_valid(const mesh_control_artifact_document_v1_t *document,
                          int require_signature) {
  return document && document->schema_version == MESH_CONTROL_SCHEMA_V1 &&
         runtime_valid(document->runtime) && document->flags == 0u &&
         !bytes_zero(document->artifact_id, sizeof(document->artifact_id)) &&
         !bytes_zero(document->tenant_id, sizeof(document->tenant_id)) &&
         !bytes_zero(document->object_digest,
                     sizeof(document->object_digest)) &&
         document->object_size != 0u &&
         !bytes_zero(document->module_digest,
                     sizeof(document->module_digest)) &&
         memcmp(document->object_digest, document->module_digest,
                MESH_CONTROL_DIGEST_SIZE) == 0 &&
         !bytes_zero(document->publisher_key_id,
                     sizeof(document->publisher_key_id)) &&
         bucket_valid(document->bucket, document->bucket_size,
                      sizeof(document->bucket)) &&
         object_key_valid(document->object_key, document->object_key_size,
                          sizeof(document->object_key)) &&
         (!require_signature ||
          !bytes_zero(document->signature, sizeof(document->signature)));
}

static void artifact_encode_body(
    const mesh_control_artifact_document_v1_t *document,
    uint8_t output[MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1]) {
  memset(output, 0, MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1);
  memcpy(output, MESH_CONTROL_ARTIFACT_MAGIC_V1, 4u);
  mesh_mgmt_wire_write_u16(output + 4u, document->schema_version);
  mesh_mgmt_wire_write_u16(output + 6u, document->runtime);
  mesh_mgmt_wire_write_u32(output + 8u, document->flags);
  memcpy(output + 12u, document->artifact_id, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 44u, document->tenant_id,
         MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1);
  memcpy(output + 60u, document->object_digest, MESH_CONTROL_DIGEST_SIZE);
  mesh_mgmt_wire_write_u64(output + 92u, document->object_size);
  memcpy(output + 100u, document->module_digest, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 132u, document->publisher_key_id,
         MESH_CONTROL_DIGEST_SIZE);
  mesh_mgmt_wire_write_u16(output + 164u, document->bucket_size);
  mesh_mgmt_wire_write_u16(output + 166u, document->object_key_size);
  memcpy(output + 168u, document->bucket, sizeof(document->bucket));
  memcpy(output + 232u, document->object_key, sizeof(document->object_key));
}

mesh_control_result_t mesh_control_artifact_document_encode_v1(
    const mesh_control_artifact_document_v1_t *document, uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  if (!out_size) return MESH_CONTROL_INVALID_ARG;
  *out_size = 0u;
  if (!artifact_valid(document, 1)) return MESH_CONTROL_INVALID_ARG;
  *out_size = MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1;
  if (!output || output_capacity < MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  artifact_encode_body(document, output);
  memcpy(output + MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1, document->signature,
         sizeof(document->signature));
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_artifact_document_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_artifact_document_v1_t *out_document) {
  if (!input || !out_document ||
      input_size != MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_document, 0, sizeof(*out_document));
  if (memcmp(input, MESH_CONTROL_ARTIFACT_MAGIC_V1, 4u) != 0)
    return MESH_CONTROL_INVALID_ARG;
  out_document->schema_version = mesh_mgmt_wire_read_u16(input + 4u);
  out_document->runtime = mesh_mgmt_wire_read_u16(input + 6u);
  out_document->flags = mesh_mgmt_wire_read_u32(input + 8u);
  memcpy(out_document->artifact_id, input + 12u, MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->tenant_id, input + 44u,
         MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1);
  memcpy(out_document->object_digest, input + 60u,
         MESH_CONTROL_DIGEST_SIZE);
  out_document->object_size = mesh_mgmt_wire_read_u64(input + 92u);
  memcpy(out_document->module_digest, input + 100u,
         MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->publisher_key_id, input + 132u,
         MESH_CONTROL_DIGEST_SIZE);
  out_document->bucket_size = mesh_mgmt_wire_read_u16(input + 164u);
  out_document->object_key_size = mesh_mgmt_wire_read_u16(input + 166u);
  memcpy(out_document->bucket, input + 168u, sizeof(out_document->bucket));
  memcpy(out_document->object_key, input + 232u,
         sizeof(out_document->object_key));
  memcpy(out_document->signature,
         input + MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1,
         sizeof(out_document->signature));
  if (!artifact_valid(out_document, 1)) {
    memset(out_document, 0, sizeof(*out_document));
    return MESH_CONTROL_INVALID_ARG;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_artifact_document_sign_v1(
    mesh_control_artifact_document_v1_t *document,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE]) {
  uint8_t body[MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1];
  if (!private_key || !artifact_valid(document, 0))
    return MESH_CONTROL_INVALID_ARG;
  artifact_encode_body(document, body);
  if (mesh_mgmt_ed25519_sign(private_key, body, sizeof(body),
                             document->signature) != MESH_MGMT_CRYPTO_OK) {
    memset(document->signature, 0, sizeof(document->signature));
    return MESH_CONTROL_INVALID_STATE;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_artifact_document_verify_v1(
    const mesh_control_artifact_document_v1_t *document,
    const uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE]) {
  uint8_t body[MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1];
  if (!public_key || !artifact_valid(document, 1))
    return MESH_CONTROL_INVALID_ARG;
  artifact_encode_body(document, body);
  return mesh_mgmt_ed25519_verify(public_key, body, sizeof(body),
                                  document->signature) ==
                 MESH_MGMT_CRYPTO_OK
             ? MESH_CONTROL_OK
             : MESH_CONTROL_UNAUTHORIZED;
}

static int deployment_valid(
    const mesh_control_deployment_document_v1_t *document) {
  return document && document->schema_version == MESH_CONTROL_SCHEMA_V1 &&
         runtime_valid(document->runtime) && document->flags == 0u &&
         document->reserved == 0u && document->generation != 0u &&
         document->required_capabilities != 0u &&
         !bytes_zero(document->deployment_resource_id,
                     sizeof(document->deployment_resource_id)) &&
         !bytes_zero(document->execution_deployment_id,
                     sizeof(document->execution_deployment_id)) &&
         !bytes_zero(document->artifact_id, sizeof(document->artifact_id)) &&
         !bytes_zero(document->provider_id, sizeof(document->provider_id)) &&
         !bytes_zero(document->module_digest,
                     sizeof(document->module_digest)) &&
         !bytes_zero(document->config_digest,
                     sizeof(document->config_digest)) &&
         !bytes_zero(document->network_policy_digest,
                     sizeof(document->network_policy_digest));
}

mesh_control_result_t mesh_control_deployment_document_encode_v1(
    const mesh_control_deployment_document_v1_t *document, uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  if (!out_size) return MESH_CONTROL_INVALID_ARG;
  *out_size = 0u;
  if (!deployment_valid(document)) return MESH_CONTROL_INVALID_ARG;
  *out_size = MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1;
  if (!output || output_capacity < MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memset(output, 0, MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1);
  memcpy(output, MESH_CONTROL_DEPLOYMENT_MAGIC_V1, 4u);
  mesh_mgmt_wire_write_u16(output + 4u, document->schema_version);
  mesh_mgmt_wire_write_u16(output + 6u, document->runtime);
  mesh_mgmt_wire_write_u32(output + 8u, document->flags);
  mesh_mgmt_wire_write_u32(output + 12u, document->reserved);
  memcpy(output + 16u, document->deployment_resource_id,
         MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 48u, document->execution_deployment_id,
         MESH_CONTROL_ID_SIZE);
  memcpy(output + 64u, document->artifact_id, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 96u, document->provider_id, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 128u, document->module_digest, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 160u, document->config_digest, MESH_CONTROL_DIGEST_SIZE);
  memcpy(output + 192u, document->network_policy_digest,
         MESH_CONTROL_DIGEST_SIZE);
  mesh_mgmt_wire_write_u64(output + 224u, document->generation);
  mesh_mgmt_wire_write_u64(output + 232u,
                           document->required_capabilities);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_deployment_document_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_deployment_document_v1_t *out_document) {
  if (!input || !out_document ||
      input_size != MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_document, 0, sizeof(*out_document));
  if (memcmp(input, MESH_CONTROL_DEPLOYMENT_MAGIC_V1, 4u) != 0)
    return MESH_CONTROL_INVALID_ARG;
  out_document->schema_version = mesh_mgmt_wire_read_u16(input + 4u);
  out_document->runtime = mesh_mgmt_wire_read_u16(input + 6u);
  out_document->flags = mesh_mgmt_wire_read_u32(input + 8u);
  out_document->reserved = mesh_mgmt_wire_read_u32(input + 12u);
  memcpy(out_document->deployment_resource_id, input + 16u,
         MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->execution_deployment_id, input + 48u,
         MESH_CONTROL_ID_SIZE);
  memcpy(out_document->artifact_id, input + 64u, MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->provider_id, input + 96u, MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->module_digest, input + 128u,
         MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->config_digest, input + 160u,
         MESH_CONTROL_DIGEST_SIZE);
  memcpy(out_document->network_policy_digest, input + 192u,
         MESH_CONTROL_DIGEST_SIZE);
  out_document->generation = mesh_mgmt_wire_read_u64(input + 224u);
  out_document->required_capabilities =
      mesh_mgmt_wire_read_u64(input + 232u);
  if (!deployment_valid(out_document)) {
    memset(out_document, 0, sizeof(*out_document));
    return MESH_CONTROL_INVALID_ARG;
  }
  return MESH_CONTROL_OK;
}
