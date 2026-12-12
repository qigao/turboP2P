#include "mesh_control_artifact_provider.h"
#include "tinytest.h"

#include <core/clock.h>
#include <crypto/sha256.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <stdlib.h>
#include <string.h>

static const uint8_t TEST_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const uint8_t MODULE_BYTES[] = "downloaded verified wasm";

typedef struct {
  uint8_t digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t size;
  uint8_t corrupt_identity;
  size_t starts;
} fake_fetch_v1_t;

typedef struct {
  char *root;
  char registry_path[SALTS_FS_MAX_PATH];
  char activation_root[SALTS_FS_MAX_PATH];
  mesh_control_artifact_publisher_v1_t publisher;
  mesh_control_artifact_registry_v1_t registry;
  mesh_control_artifact_provider_v1_t provider;
  mesh_control_artifact_provider_descriptor_v1_t descriptor;
  fake_fetch_v1_t fetch;
} provider_fixture_v1_t;

static provider_fixture_v1_t fixture;

static void sha256(const uint8_t *bytes, size_t size,
                   uint8_t digest[MESH_CONTROL_DIGEST_SIZE]) {
  check_equal(salts_crypto_sha256(bytes, size, digest), SALTS_CRYPTO_OK);
}

static mesh_control_artifact_fetch_result_v1_t fake_fetch_start(
    void *context,
    const uint8_t tenant_id[MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
    size_t object_key_size, const char *output_path,
    mesh_control_artifact_fetch_complete_fn complete, void *user_data) {
  fake_fetch_v1_t *fetch = (fake_fetch_v1_t *)context;
  uint8_t reported[MESH_CONTROL_DIGEST_SIZE];
  (void)tenant_id;
  (void)bucket;
  (void)bucket_size;
  (void)object_key;
  (void)object_key_size;
  if (!fetch || !output_path || !complete)
    return MESH_CONTROL_ARTIFACT_FETCH_INVALID_ARG;
  fetch->starts++;
  if (tt_write_file(output_path, MODULE_BYTES, sizeof(MODULE_BYTES) - 1u) != 0)
    return MESH_CONTROL_ARTIFACT_FETCH_UNAVAILABLE;
  memcpy(reported, fetch->digest, sizeof(reported));
  if (fetch->corrupt_identity) reported[0] ^= 1u;
  complete(MESH_CONTROL_ARTIFACT_FETCH_OK, reported, fetch->size,
           output_path, user_data);
  return MESH_CONTROL_ARTIFACT_FETCH_OK;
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
  artifact->bucket_size = sizeof("programs") - 1u;
  artifact->object_key_size = sizeof("worker.wasm") - 1u;
  memcpy(artifact->bucket, "programs", artifact->bucket_size);
  memcpy(artifact->object_key, "worker.wasm", artifact->object_key_size);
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
  memset(deployment->config_digest, 0x64, sizeof(deployment->config_digest));
  memset(deployment->network_policy_digest, 0x65,
         sizeof(deployment->network_policy_digest));
  deployment->generation = 7u;
  deployment->required_capabilities = 1u;
}

static void setup_fixture(void) {
  mesh_control_artifact_registry_config_v1_t registry_config;
  mesh_control_artifact_provider_config_v1_t provider_config;
  memset(&fixture, 0, sizeof(fixture));
  fixture.root = tt_make_temp_dir("mesh-artifact-provider");
  check_not_null(fixture.root);
  check_equal(fs_path_join(fixture.registry_path,
                           sizeof(fixture.registry_path), fixture.root,
                           "registry.bin"),
              0);
  check_equal(fs_path_join(fixture.activation_root,
                           sizeof(fixture.activation_root), fixture.root,
                           "active"),
              0);
  memset(fixture.publisher.key_id, 0x55, sizeof(fixture.publisher.key_id));
  check_equal(mesh_mgmt_ed25519_public_from_private(
                   TEST_PRIVATE_KEY, fixture.publisher.public_key),
               MESH_MGMT_CRYPTO_OK);
  memset(&registry_config, 0, sizeof(registry_config));
  registry_config.path = fixture.registry_path;
  registry_config.activation_root = fixture.activation_root;
  registry_config.artifact_capacity = 4u;
  registry_config.deployment_capacity = 4u;
  registry_config.max_artifact_bytes = 1024u * 1024u;
  registry_config.trusted_publishers = &fixture.publisher;
  registry_config.trusted_publisher_count = 1u;
  check_equal(mesh_control_artifact_registry_open_v1(&fixture.registry,
                                                       &registry_config),
               MESH_CONTROL_ARTIFACT_REGISTRY_OK);
  memset(&provider_config, 0, sizeof(provider_config));
  provider_config.registry = &fixture.registry;
  provider_config.fetch.context = &fixture.fetch;
  provider_config.fetch.start = fake_fetch_start;
  check_equal(mesh_control_artifact_provider_init_v1(
                   &fixture.provider, &provider_config, &fixture.descriptor),
               MESH_CONTROL_OK);
}

static void teardown_fixture(void) {
  if (fixture.provider.impl) {
    fixture.descriptor.ops.close(fixture.descriptor.context);
    mesh_control_artifact_provider_destroy_v1(&fixture.provider);
  }
  mesh_control_artifact_registry_close_v1(&fixture.registry);
  if (fixture.root) {
    check_equal(tt_remove_tree(fixture.root), 0);
    free(fixture.root);
  }
  memset(&fixture, 0, sizeof(fixture));
}

static int wait_completion(
    mesh_control_artifact_provider_completion_v1_t *completion) {
  uint64_t started = monotonic_ms();
  while (monotonic_ms() - started < 5000u) {
    mesh_control_result_t result =
        fixture.descriptor.ops.try_peek_completion(fixture.descriptor.context,
                                                    completion);
    if (result == MESH_CONTROL_OK) return 1;
    if (result != MESH_CONTROL_EMPTY) return 0;
    sleep_ms(1u);
  }
  return 0;
}

static void submit_apply(uint16_t kind, const uint8_t *resource_id,
                         uint64_t epoch, uint8_t operation_byte,
                         const uint8_t *document, size_t document_size,
                         uint16_t expected_completion) {
  mesh_control_artifact_provider_request_v1_t request;
  mesh_control_artifact_provider_completion_v1_t completion;
  memset(&request, 0, sizeof(request));
  request.operation.resource_kind = kind;
  request.operation.action = MESH_CONTROL_DESIRED_APPLY;
  request.operation.desired_epoch = epoch;
  memset(request.operation.operation_id, operation_byte,
         sizeof(request.operation.operation_id));
  memcpy(request.operation.resource_id, resource_id,
         sizeof(request.operation.resource_id));
  request.document = document;
  request.document_size = document_size;
  check_equal(fixture.descriptor.ops.validate(fixture.descriptor.context,
                                               &request),
               MESH_CONTROL_OK);
  check_equal(fixture.descriptor.ops.try_start(fixture.descriptor.context,
                                                &request),
               MESH_CONTROL_OK);
  check_true(wait_completion(&completion));
  check_equal(completion.state, expected_completion);
  check_equal(fixture.descriptor.ops.ack_completion(
                   fixture.descriptor.context, completion.operation_id),
               MESH_CONTROL_OK);
}

spec("M3 artifact staging provider") {
  before_each() { setup_fixture(); }
  after_each() { teardown_fixture(); }

  it("verifies publisher then downloads and atomically activates deployment") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_active_deployment_v1_t active;
    uint8_t artifact_bytes[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
    uint8_t deployment_bytes[MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1];
    size_t artifact_size = 0u;
    size_t deployment_size = 0u;
    fill_artifact(&artifact);
    fill_deployment(&deployment, &artifact);
    memcpy(fixture.fetch.digest, artifact.object_digest,
           sizeof(fixture.fetch.digest));
    fixture.fetch.size = artifact.object_size;
    check_equal(mesh_control_artifact_document_encode_v1(
                     &artifact, artifact_bytes, sizeof(artifact_bytes),
                     &artifact_size),
                 MESH_CONTROL_OK);
    check_equal(mesh_control_deployment_document_encode_v1(
                     &deployment, deployment_bytes, sizeof(deployment_bytes),
                     &deployment_size),
                 MESH_CONTROL_OK);
    submit_apply(MESH_CONTROL_RESOURCE_ARTIFACT, artifact.artifact_id, 1u,
                 0x71, artifact_bytes, artifact_size,
                 MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED);
    submit_apply(MESH_CONTROL_RESOURCE_DEPLOYMENT,
                 deployment.deployment_resource_id, deployment.generation,
                 0x72, deployment_bytes, deployment_size,
                 MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED);
    check_equal(fixture.fetch.starts, 1u);
    check_equal(mesh_control_artifact_registry_get_deployment_v1(
                     &fixture.registry, deployment.deployment_resource_id,
                     &active),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(active.document.module_digest, artifact.module_digest,
                 sizeof(artifact.module_digest));
  }

  it("rejects an M3 object identity mismatch before registry activation") {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_artifact_registry_stats_v1_t stats;
    uint8_t artifact_bytes[MESH_CONTROL_ARTIFACT_DOCUMENT_SIZE_V1];
    uint8_t deployment_bytes[MESH_CONTROL_DEPLOYMENT_DOCUMENT_SIZE_V1];
    size_t artifact_size = 0u;
    size_t deployment_size = 0u;
    char module_path[SALTS_FS_MAX_PATH];
    fill_artifact(&artifact);
    fill_deployment(&deployment, &artifact);
    memcpy(fixture.fetch.digest, artifact.object_digest,
           sizeof(fixture.fetch.digest));
    fixture.fetch.size = artifact.object_size;
    fixture.fetch.corrupt_identity = 1u;
    check_equal(mesh_control_artifact_document_encode_v1(
                     &artifact, artifact_bytes, sizeof(artifact_bytes),
                     &artifact_size),
                 MESH_CONTROL_OK);
    check_equal(mesh_control_deployment_document_encode_v1(
                     &deployment, deployment_bytes, sizeof(deployment_bytes),
                     &deployment_size),
                 MESH_CONTROL_OK);
    submit_apply(MESH_CONTROL_RESOURCE_ARTIFACT, artifact.artifact_id, 1u,
                 0x81, artifact_bytes, artifact_size,
                 MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED);
    submit_apply(MESH_CONTROL_RESOURCE_DEPLOYMENT,
                 deployment.deployment_resource_id, deployment.generation,
                 0x82, deployment_bytes, deployment_size,
                 MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
    check_equal(mesh_control_artifact_registry_get_stats_v1(
                     &fixture.registry, &stats),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_equal(stats.deployment_count, 0u);
    check_equal(mesh_control_artifact_registry_activation_path_v1(
                     &fixture.registry, deployment.runtime,
                     deployment.module_digest, module_path,
                     sizeof(module_path)),
                 MESH_CONTROL_ARTIFACT_REGISTRY_OK);
    check_true(fs_access(module_path, SALTS_FS_ACCESS_EXISTS) != 0);
    fixture.fetch.corrupt_identity = 0u;
    submit_apply(MESH_CONTROL_RESOURCE_DEPLOYMENT,
                 deployment.deployment_resource_id, deployment.generation,
                 0x83, deployment_bytes, deployment_size,
                 MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED);
    check_equal(fixture.fetch.starts, 2u);
  }
}
