#include "mesh_control_artifact.h"
#include "tinytest.h"

#include <string.h>

static const uint8_t TEST_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

static void fill_artifact(mesh_control_artifact_document_v1_t *artifact) {
  static const uint8_t bucket[] = "programs";
  static const uint8_t object_key[] = "video/indexer-v3.wasm";
  memset(artifact, 0, sizeof(*artifact));
  artifact->schema_version = MESH_CONTROL_SCHEMA_V1;
  artifact->runtime = MESH_CONTROL_ARTIFACT_WASM_V1;
  memset(artifact->artifact_id, 0x11, sizeof(artifact->artifact_id));
  memset(artifact->tenant_id, 0x22, sizeof(artifact->tenant_id));
  memset(artifact->object_digest, 0x33, sizeof(artifact->object_digest));
  artifact->object_size = 4096u;
  memcpy(artifact->module_digest, artifact->object_digest,
         sizeof(artifact->module_digest));
  memset(artifact->publisher_key_id, 0x55,
         sizeof(artifact->publisher_key_id));
  artifact->bucket_size = (uint16_t)(sizeof(bucket) - 1u);
  artifact->object_key_size = (uint16_t)(sizeof(object_key) - 1u);
  memcpy(artifact->bucket, bucket, artifact->bucket_size);
  memcpy(artifact->object_key, object_key, artifact->object_key_size);
}

static void fill_deployment(
    mesh_control_deployment_document_v1_t *deployment) {
  memset(deployment, 0, sizeof(*deployment));
  deployment->schema_version = MESH_CONTROL_SCHEMA_V1;
  deployment->runtime = MESH_CONTROL_ARTIFACT_WASM_V1;
  memset(deployment->deployment_resource_id, 0x61,
         sizeof(deployment->deployment_resource_id));
  memset(deployment->execution_deployment_id, 0x62,
         sizeof(deployment->execution_deployment_id));
  memset(deployment->artifact_id, 0x11, sizeof(deployment->artifact_id));
  memset(deployment->provider_id, 0x63, sizeof(deployment->provider_id));
  memset(deployment->module_digest, 0x44,
         sizeof(deployment->module_digest));
  memset(deployment->config_digest, 0x64,
         sizeof(deployment->config_digest));
  memset(deployment->network_policy_digest, 0x65,
         sizeof(deployment->network_policy_digest));
  deployment->generation = 7u;
  deployment->required_capabilities = 3u;
}

spec("mesh control artifact and deployment documents") {
  it("round trips a publisher-signed immutable artifact") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_artifact_document_v1_t decoded;
    uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
    uint8_t wire[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
    size_t wire_size = 0u;
    fill_artifact(&artifact);
    check_equal(mesh_mgmt_ed25519_public_from_private(TEST_PRIVATE_KEY,
                                                       public_key),
                 MESH_MGMT_CRYPTO_OK);
    check_equal(mesh_control_artifact_document_sign_v1(&artifact,
                                                        TEST_PRIVATE_KEY),
                 MESH_CONTROL_OK);
    check_equal(mesh_control_artifact_document_encode_v1(
                     &artifact, wire, sizeof(wire), &wire_size),
                 MESH_CONTROL_OK);
    check_equal(wire_size, sizeof(wire));
    check_equal(mesh_control_artifact_document_decode_v1(
                     wire, wire_size, &decoded),
                 MESH_CONTROL_OK);
    check_equal(&decoded, &artifact, sizeof(artifact));
    check_equal(mesh_control_artifact_document_verify_v1(&decoded,
                                                          public_key),
                 MESH_CONTROL_OK);
  }

  it("rejects signature and canonical padding tampering") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_artifact_document_v1_t decoded;
    uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
    uint8_t wire[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
    size_t wire_size = 0u;
    fill_artifact(&artifact);
    check_equal(mesh_mgmt_ed25519_public_from_private(TEST_PRIVATE_KEY,
                                                       public_key),
                 MESH_MGMT_CRYPTO_OK);
    check_equal(mesh_control_artifact_document_sign_v1(&artifact,
                                                        TEST_PRIVATE_KEY),
                 MESH_CONTROL_OK);
    artifact.signature[0] ^= 1u;
    check_equal(mesh_control_artifact_document_verify_v1(&artifact,
                                                          public_key),
                 MESH_CONTROL_UNAUTHORIZED);
    artifact.signature[0] ^= 1u;
    check_equal(mesh_control_artifact_document_encode_v1(
                     &artifact, wire, sizeof(wire), &wire_size),
                 MESH_CONTROL_OK);
    wire[168u + artifact.bucket_size] = 1u;
    check_equal(mesh_control_artifact_document_decode_v1(
                     wire, wire_size, &decoded),
                 MESH_CONTROL_INVALID_ARG);
  }

  it("round trips an exact deployment activation") {
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_deployment_document_v1_t decoded;
    uint8_t wire[MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1];
    size_t wire_size = 0u;
    fill_deployment(&deployment);
    check_equal(mesh_control_deployment_document_encode_v1(
                     &deployment, wire, sizeof(wire), &wire_size),
                 MESH_CONTROL_OK);
    check_equal(wire_size, sizeof(wire));
    check_equal(mesh_control_deployment_document_decode_v1(
                     wire, wire_size, &decoded),
                 MESH_CONTROL_OK);
    check_equal(&decoded, &deployment, sizeof(deployment));
    wire[12u] = 1u;
    check_equal(mesh_control_deployment_document_decode_v1(
                     wire, wire_size, &decoded),
                 MESH_CONTROL_INVALID_ARG);
  }
}
