#ifndef MESH_CONTROL_ARTIFACT_H
#define MESH_CONTROL_ARTIFACT_H

#include "mesh_control_primitives.h"
#include "mesh_mgmt_crypto.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1 16u
#define MESH_CONTROL_ARTIFACT_BUCKET_CAPACITY_V1 64u
#define MESH_CONTROL_ARTIFACT_OBJECT_KEY_CAPACITY_V1 256u
#define MESH_CONTROL_ARTIFACT_SIGNED_SIZE_V1 488u
#define MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1 552u
#define MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1 240u

typedef enum {
  MESH_CONTROL_ARTIFACT_WASM_V1 = MESH_CONTROL_FUNCTION_WASM,
  MESH_CONTROL_ARTIFACT_NATIVE_V1 = MESH_CONTROL_FUNCTION_NATIVE
} mesh_control_artifact_runtime_v1_t;

/**
 * Immutable M3 artifact descriptor. bucket/object_key name the committed M3
 * object; object_digest/object_size pin its M3 identity, while module_digest
 * pins the exact executable bytes consumed by the runtime. The publisher
 * signature covers every field except signature itself.
 */
typedef struct {
  uint16_t schema_version;
  uint16_t runtime;
  uint32_t flags;
  uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t tenant_id[MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1];
  uint8_t object_digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t object_size;
  uint8_t module_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t publisher_key_id[MESH_CONTROL_DIGEST_SIZE];
  uint16_t bucket_size;
  uint16_t object_key_size;
  uint8_t bucket[MESH_CONTROL_ARTIFACT_BUCKET_CAPACITY_V1];
  uint8_t object_key[MESH_CONTROL_ARTIFACT_OBJECT_KEY_CAPACITY_V1];
  uint8_t signature[MESH_MGMT_ED25519_SIGNATURE_SIZE];
} mesh_control_artifact_document_v1_t;

/**
 * Node-local deployment intent. It contains no source URL or host path: the
 * staging provider resolves artifact_id through its verified artifact catalog
 * and chooses the managed activation path itself.
 */
typedef struct {
  uint16_t schema_version;
  uint16_t runtime;
  uint32_t flags;
  uint32_t reserved;
  uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t execution_deployment_id[MESH_CONTROL_ID_SIZE];
  uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t provider_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t module_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t config_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t network_policy_digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t generation;
  uint64_t required_capabilities;
} mesh_control_deployment_document_v1_t;

mesh_control_result_t mesh_control_artifact_document_encode_v1(
    const mesh_control_artifact_document_v1_t *document, uint8_t *output,
    size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_control_artifact_document_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_artifact_document_v1_t *out_document);

/** Signs the canonical 488-byte artifact body and replaces signature. */
mesh_control_result_t mesh_control_artifact_document_sign_v1(
    mesh_control_artifact_document_v1_t *document,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE]);

mesh_control_result_t mesh_control_artifact_document_verify_v1(
    const mesh_control_artifact_document_v1_t *document,
    const uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE]);

mesh_control_result_t mesh_control_deployment_document_encode_v1(
    const mesh_control_deployment_document_v1_t *document, uint8_t *output,
    size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_control_deployment_document_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_deployment_document_v1_t *out_document);

#ifdef __cplusplus
}
#endif

#endif
