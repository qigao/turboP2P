#include "mesh_control_artifact_registry.h"
#include "tinytest.h"

#include <crypto/sha256.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t TEST_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const uint8_t MODULE_BYTES[] = "valid staged wasm bytes";

typedef struct {
  char *root;
  char registry_path[SALTS_FS_MAX_PATH];
  char activation_root[SALTS_FS_MAX_PATH];
  mesh_control_artifact_publisher_v1_t publisher;
  mesh_control_artifact_registry_config_v1_t config;
  mesh_control_artifact_registry_v1_t registry;
} registry_fixture_v1_t;

static registry_fixture_v1_t fixture;

static void sha256(const uint8_t *bytes, size_t size,
                   uint8_t digest[MESH_CONTROL_DIGEST_SIZE]) {
  check_equal(salts_crypto_sha256(bytes, size, digest), SALTS_CRYPTO_OK);
}

static void fill_artifact(mesh_control_artifact_document_v1_t *artifact) {
  memset(artifact, 0, sizeof(*artifact));
  artifact->schema_version = MESH_CONTROL_SCHEMA_V1;
  artifact->runtime = MESH_CONTROL_ARTIFACT_WASM_V1;
  memset(artifact->artifact_id, 0x11, sizeof(artifact->artifact_id));
  memset(artifact->tenant_id, 0x22, sizeof(artifact->tenant_id));
  artifact->object_size = sizeof(MODULE_BYTES) - 1u;
  sha256(MODULE_BYTES, sizeof(MODULE_BYTES) - 1u, artifact->module_digest);
  memcpy(artifact->object_digest, artifact->module_digest,
         sizeof(artifact->object_digest));
  memcpy(artifact->publisher_key_id, fixture.publisher.key_id,
         sizeof(artifact->publisher_key_id));
  artifact->bucket_size = 8u;
  artifact->object_key_size = sizeof("indexer.wasm") - 1u;
  memcpy(artifact->bucket, "programs", artifact->bucket_size);
  memcpy(artifact->object_key, "indexer.wasm", artifact->object_key_size);
  check_equal(mesh_control_artifact_document_sign_v1(artifact,
                                                       TEST_PRIVATE_KEY),
               MESH_CONTROL_OK);
}

static void fill_deployment(
    mesh_control_deployment_document_v1_t *deployment,
    const mesh_control_artifact_document_v1_t *artifact) {
  memset(deployment, 0, sizeof(*deployment));
  deployment->schema_version = MESH_CONTROL_SCHEMA_V1;
  deployment->runtime = artifact->runtime;
  memset(deployment->deployment_resource_id, 0x61,
         sizeof(deployment->deployment_resource_id));
  memset(deployment->execution_deployment_id, 0x62,
         sizeof(deployment->execution_deployment_id));
  memcpy(deployment->artifact_id, artifact->artifact_id,
         sizeof(deployment->artifact_id));
  memset(deployment->provider_id, 0x63, sizeof(deployment->provider_id));
  memcpy(deployment->module_digest, artifact->module_digest,
         sizeof(deployment->module_digest));
  memset(deployment->config_digest, 0x64,
         sizeof(deployment->config_digest));
  memset(deployment->network_policy_digest, 0x65,
         sizeof(deployment->network_policy_digest));
  deployment->generation = 7u;
  deployment->required_capabilities = 3u;
}

static void setup_fixture(void) {
  memset(&fixture, 0, sizeof(fixture));
  fixture.root = tt_make_temp_dir("mesh-artifact-registry");
  check_not_null(fixture.root);
  check_equal(fs_path_join(fixture.registry_path,
                                  sizeof(fixture.registry_path), fixture.root,
                                  "registry.bin"),
               0);
  check_equal(fs_path_join(fixture.activation_root,
                                  sizeof(fixture.activation_root), fixture.root,
                                  "active"),
               0);
  memset(fixture.publisher.key_id, 0x55,
         sizeof(fixture.publisher.key_id));
  check_equal(mesh_mgmt_ed25519_public_from_private(
                   TEST_PRIVATE_KEY, fixture.publisher.public_key),
               MESH_MGMT_CRYPTO_OK);
  fixture.config.path = fixture.registry_path;
  fixture.config.activation_root = fixture.activation_root;
  fixture.config.artifact_capacity = 4u;
  fixture.config.deployment_capacity = 4u;
  fixture.config.max_artifact_bytes = 1024u * 1024u;
  fixture.config.trusted_publishers = &fixture.publisher;
  fixture.config.trusted_publisher_count = 1u;
  check_equal(mesh_control_artifact_registry_open_v1(&fixture.registry,
                                                       &fixture.config),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);
}

static void teardown_fixture(void) {
  mesh_control_artifact_registry_close_v1(&fixture.registry);
  check_null(fixture.registry.impl);
  if (fixture.root) {
    check_equal(tt_remove_tree(fixture.root), 0);
    free(fixture.root);
  }
  memset(&fixture, 0, sizeof(fixture));
}

spec("durable artifact and deployment registry") {
  before_each() { setup_fixture(); }
  after_each() { teardown_fixture(); }

  it("verifies publisher and atomically activates across restart") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_active_deployment_v1_t active;
    mesh_control_function_spec_v1_t spec;
    mesh_control_artifact_registry_stats_v1_t stats;
    char module_path[SALTS_FS_MAX_PATH];
    fill_artifact(&artifact);
    fill_deployment(&deployment, &artifact);
    check_equal(mesh_control_artifact_registry_put_artifact_v1(
                     &fixture.registry, &artifact),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(mesh_control_artifact_registry_activation_path_v1(
                     &fixture.registry, deployment.runtime,
                     deployment.module_digest, module_path,
                     sizeof(module_path)),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(tt_write_file(module_path, MODULE_BYTES,
                               sizeof(MODULE_BYTES) - 1u),
                 0);
    check_equal(mesh_control_artifact_registry_activate_v1(
                     &fixture.registry, &deployment, module_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    memset(&spec, 0, sizeof(spec));
    spec.schema_version = MESH_CONTROL_SCHEMA_V1;
    spec.runtime = deployment.runtime;
    spec.desired_state = MESH_CONTROL_FUNCTION_STAGED;
    spec.flags = MESH_CONTROL_FUNCTION_FLAG_PRESTAGED;
    memset(spec.function_id, 0x71, sizeof(spec.function_id));
    memcpy(spec.provider_id, deployment.provider_id, sizeof(spec.provider_id));
    memcpy(spec.artifact_digest, deployment.module_digest,
           sizeof(spec.artifact_digest));
    memcpy(spec.config_digest, deployment.config_digest,
           sizeof(spec.config_digest));
    memcpy(spec.network_policy_digest, deployment.network_policy_digest,
           sizeof(spec.network_policy_digest));
    spec.generation = deployment.generation;
    spec.required_capabilities = deployment.required_capabilities;
    spec.limits.memory_bytes = 1u;
    spec.limits.cpu_time_ms = 1u;
    spec.limits.input_bytes = 1u;
    spec.limits.output_bytes = 2u;
    spec.limits.concurrency = 1u;
    spec.limits.host_calls = 1u;
    check_equal(mesh_control_artifact_registry_resolve_function_v1(
                     &fixture.registry, &spec, &active),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(active.module_path, module_path);
    mesh_control_artifact_registry_close_v1(&fixture.registry);
    check_equal(mesh_control_artifact_registry_open_v1(&fixture.registry,
                                                         &fixture.config),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(mesh_control_artifact_registry_get_deployment_v1(
                     &fixture.registry, deployment.deployment_resource_id,
                     &active),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(active.module_path, module_path);
    check_equal(mesh_control_artifact_registry_get_stats_v1(
                     &fixture.registry, &stats),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(stats.artifact_count, 1u);
    check_equal(stats.deployment_count, 1u);
  }

  it("rejects untrusted artifacts and leaves activation unchanged on mismatch") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_artifact_registry_stats_v1_t stats;
    char module_path[SALTS_FS_MAX_PATH];
    fill_artifact(&artifact);
    artifact.signature[0] ^= 1u;
    check_equal(mesh_control_artifact_registry_put_artifact_v1(
                     &fixture.registry, &artifact),
                 MESH_CONTROL_ARTIFACT_REGISTRY_UNAUTHORIZED);
    artifact.signature[0] ^= 1u;
    check_equal(mesh_control_artifact_registry_put_artifact_v1(
                     &fixture.registry, &artifact),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    fill_deployment(&deployment, &artifact);
    check_equal(mesh_control_artifact_registry_activation_path_v1(
                     &fixture.registry, deployment.runtime,
                     deployment.module_digest, module_path,
                     sizeof(module_path)),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(tt_write_file(module_path, "tampered", 8u), 0);
    check_equal(mesh_control_artifact_registry_activate_v1(
                     &fixture.registry, &deployment, module_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY);
    check_equal(mesh_control_artifact_registry_get_stats_v1(
                     &fixture.registry, &stats),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(stats.artifact_count, 1u);
    check_equal(stats.deployment_count, 0u);
  }

  it("activates staged downloads and persists deployment tombstones across restart") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_deployment_document_v1_t deployment;
    char module_path[SALTS_FS_MAX_PATH];
    char stage_path[SALTS_FS_MAX_PATH];
    int written;
    fill_artifact(&artifact);
    fill_deployment(&deployment, &artifact);
    check_equal(mesh_control_artifact_registry_put_artifact_v1(
                     &fixture.registry, &artifact),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(mesh_control_artifact_registry_activation_path_v1(
                     &fixture.registry, deployment.runtime,
                     deployment.module_digest, module_path,
                     sizeof(module_path)),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    written = snprintf(stage_path, sizeof(stage_path), "%s.stage", module_path);
    check_true(written > 0 && (size_t)written < sizeof(stage_path));
    check_equal(tt_write_file(stage_path, "tampered", 8u), 0);
    check_equal(mesh_control_artifact_registry_activate_staged_v1(
                     &fixture.registry, &deployment, stage_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY);
    check_equal(tt_write_file(stage_path, MODULE_BYTES,
                               sizeof(MODULE_BYTES) - 1u),
                 0);
    check_equal(mesh_control_artifact_registry_activate_staged_v1(
                     &fixture.registry, &deployment, stage_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(mesh_control_artifact_registry_deactivate_v1(
                     &fixture.registry, deployment.deployment_resource_id,
                     deployment.generation),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    mesh_control_artifact_registry_close_v1(&fixture.registry);
    check_equal(mesh_control_artifact_registry_open_v1(&fixture.registry,
                                                         &fixture.config),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(mesh_control_artifact_registry_activate_v1(
                     &fixture.registry, &deployment, module_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_STALE);
    deployment.generation++;
    check_equal(mesh_control_artifact_registry_activate_v1(
                     &fixture.registry, &deployment, module_path),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
  }
}
