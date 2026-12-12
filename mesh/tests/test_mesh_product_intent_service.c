#include "mesh_control_document.h"
#include "mesh_product_intent_service.h"
#include "tinytest.h"

#include <core/uuid.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char TEST_CERTIFICATE[] =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char TEST_REQUEST[] = "018f1f9a-7b6c-7000-8000-000000000081";
static const uint8_t TEST_PRIVATE_KEY[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};

typedef struct {
  mesh_product_intent_job_v1_t job;
} service_job_builder_v1_t;

typedef struct {
  atomic_uint_fast64_t now_ms;
  uint64_t runtime_token;
  uint64_t captured_sequence;
  uint64_t captured_expiry;
  size_t submits;
  size_t authors;
  size_t submit_attempts;
  size_t submit_backpressure_remaining;
  uint8_t active;
  uint8_t durable_ready;
  uint8_t captured_document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  size_t captured_document_size;
} service_fixture_v1_t;

static void cleanup_database(const char *path) {
  char sidecar[1024];
  (void)remove(path);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
  (void)remove(sidecar);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
  (void)remove(sidecar);
}

static void make_store_config(mesh_product_controller_store_config_v1_t *config, const char *path) {
  memset(config, 0, sizeof(*config));
  config->path = path;
  config->max_document_bytes = 4096u;
  config->max_job_bytes = 1024u;
  config->max_event_bytes = 1024u;
  config->max_resources = 8u;
  config->max_operations = 8u;
  config->max_events = 16u;
  config->max_audit_entries = 16u;
  config->max_jobs = 8u;
  config->max_deliveries = 8u;
  config->max_prepared_delivery_bytes = 64u * 1024u;
  config->max_database_bytes = 2u * 1024u * 1024u;
  config->busy_timeout_ms = 1000u;
  config->max_job_lease_ms = 1000u;
}

static size_t make_function_document(uint8_t *output, size_t capacity) {
  mesh_control_function_spec_v1_t spec;
  size_t output_size = 0u;
  memset(&spec, 0, sizeof(spec));
  spec.schema_version = MESH_CONTROL_SCHEMA_V1;
  spec.runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  spec.desired_state = MESH_CONTROL_FUNCTION_RUNNING;
  memset(spec.function_id, 0x31, sizeof(spec.function_id));
  memset(spec.provider_id, 0x32, sizeof(spec.provider_id));
  memset(spec.config_digest, 0x33, sizeof(spec.config_digest));
  memset(spec.network_policy_digest, 0x34, sizeof(spec.network_policy_digest));
  spec.generation = 8u;
  spec.limits.memory_bytes = 1024u * 1024u;
  spec.limits.cpu_time_ms = 1000u;
  spec.limits.input_bytes = 4096u;
  spec.limits.output_bytes = 4096u;
  spec.limits.concurrency = 1u;
  spec.limits.host_calls = 8u;
  check_equal(mesh_control_function_document_encode_v1(&spec, output, capacity, &output_size),
               MESH_CONTROL_OK);
  return output_size;
}

static mesh_product_store_result_v1_t build_job(void *context, uint64_t sequence,
                                                uint64_t previous_generation, uint8_t *output,
                                                size_t output_capacity, size_t *out_size) {
  service_job_builder_v1_t *builder = (service_job_builder_v1_t *)context;
  mesh_control_result_t result;
  builder->job.sequence = sequence;
  builder->job.precondition_generation = previous_generation;
  result = mesh_product_intent_job_encode_v1(&builder->job, output, output_capacity, out_size);
  return result == MESH_CONTROL_OK                   ? MESH_PRODUCT_STORE_OK
         : result == MESH_CONTROL_RESOURCE_EXHAUSTED ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                                                     : MESH_PRODUCT_STORE_INVALID_ARG;
}

static void seed_job(mesh_product_controller_store_v1_t *store, const uint8_t *document,
                     size_t document_size, const uint8_t target[MESH_CONTROL_NODE_ID_SIZE]) {
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_operation_view_v1_t operation;
  service_job_builder_v1_t builder;
  uuid_t request_uuid;
  memset(&builder, 0, sizeof(builder));
  check_equal(uuid_parse_text(TEST_REQUEST, request_uuid), 0);
  builder.job.action = MESH_CONTROL_DESIRED_APPLY;
  builder.job.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  memcpy(builder.job.request_id, request_uuid, sizeof(builder.job.request_id));
  memset(builder.job.mesh_id, 0x22, sizeof(builder.job.mesh_id));
  memcpy(builder.job.target_node_id, target, sizeof(builder.job.target_node_id));
  memset(builder.job.resource_id, 0x31, sizeof(builder.job.resource_id));
  builder.job.generation = 8u;
  builder.job.document = document;
  builder.job.document_size = document_size;
  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = "production";
  mutation.request_id = TEST_REQUEST;
  mutation.operation_id = "operation-81";
  mutation.actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  mutation.action = MESH_CONTROL_DESIRED_APPLY;
  mutation.resource_id = "edge-cache";
  memset(mutation.resource_digest, 0x31, sizeof(mutation.resource_digest));
  mutation.generation = 8u;
  mutation.document = document;
  mutation.document_size = document_size;
  memcpy(mutation.target_node_id, target, sizeof(mutation.target_node_id));
  mutation.created_at_ms = 900u;
  mutation.build_job = build_job;
  mutation.build_job_context = &builder;
  check_equal(mesh_product_controller_store_commit_v1(store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
}

static uint64_t test_now(void *context) {
  return atomic_load_explicit(&((service_fixture_v1_t *)context)->now_ms, memory_order_relaxed);
}

static int test_random(void *context, uint8_t *output, size_t output_size) {
  (void)context;
  memset(output, 0x71, output_size);
  return 0;
}

static mesh_control_result_t
owner_target_active(void *context, const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]) {
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  return fixture->active && target_node_id[0] == 0x46u ? MESH_CONTROL_OK : MESH_CONTROL_EMPTY;
}

static mesh_control_result_t owner_author(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint8_t *frame, size_t frame_capacity, size_t *out_frame_size) {
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  if (!request || !frame || !out_frame_size ||
      request->document_size > sizeof(fixture->captured_document))
    return MESH_CONTROL_INVALID_ARG;
  fixture->authors++;
  fixture->captured_sequence = request->sequence;
  fixture->captured_expiry = request->expires_at_ms;
  memcpy(fixture->captured_document, request->document, request->document_size);
  fixture->captured_document_size = request->document_size;
  return mesh_control_intent_author_build_v1(
      request, TEST_PRIVATE_KEY, frame, frame_capacity, out_frame_size);
}

static mesh_control_result_t owner_submit_frame(void *context,
                                                const uint8_t *frame,
                                                size_t frame_size,
                                                uint64_t *out_submit_token) {
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  if (!frame || frame_size == 0u || !out_submit_token)
    return MESH_CONTROL_INVALID_ARG;
  fixture->submit_attempts++;
  if (fixture->submit_backpressure_remaining > 0u) {
    fixture->submit_backpressure_remaining--;
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  fixture->submits++;
  fixture->runtime_token++;
  *out_submit_token = fixture->runtime_token;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t owner_take_submit(void *context, uint64_t *out_submit_token,
                                               mesh_control_result_t *out_durable_result) {
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  if (!fixture->durable_ready)
    return MESH_CONTROL_EMPTY;
  fixture->durable_ready = 0u;
  *out_submit_token = fixture->runtime_token;
  *out_durable_result = MESH_CONTROL_OK;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t pump_until_durable(mesh_product_intent_service_v1_t *service,
                                                mesh_product_intent_service_stats_v1_t *stats) {
  size_t attempt;
  for (attempt = 0u; attempt < 4000u; ++attempt) {
    size_t progress = 0u;
    mesh_control_result_t result = mesh_product_intent_service_poll_v1(service, &progress);
    if (result != MESH_CONTROL_OK && result != MESH_CONTROL_RESOURCE_EXHAUSTED)
      return result;
    if (mesh_product_intent_service_get_stats_v1(service, stats) != MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_STATE;
    if (stats->dispatcher.durable == 1u)
      return MESH_CONTROL_OK;
    if (progress == 0u)
      sleep_ms(1u);
  }
  return MESH_CONTROL_TIMEOUT;
}

static void test_worker_isolates_store_and_bridges_owner_submission(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t store_config;
  mesh_product_intent_service_v1_t service = {0};
  mesh_product_intent_service_config_v1_t config;
  mesh_product_intent_service_stats_v1_t stats;
  service_fixture_v1_t fixture = {0};
  mesh_product_job_view_v1_t job;
  mesh_control_controller_durable_receipt_v1_t durable_receipt;
  mesh_product_operation_view_v1_t operation;
  uuid_t request_uuid;
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t payload[1024];
  uint8_t target[MESH_CONTROL_NODE_ID_SIZE];
  size_t document_size = make_function_document(document, sizeof(document));
  size_t attempt;
  uint64_t receipt_token = 0u;
  uint64_t completion_token = 0u;
  mesh_control_result_t receipt_result = MESH_CONTROL_INVALID_STATE;
  char *path = tt_make_temp_file("mesh-product-intent-service", ".db");

  check_not_null(path);
  if (!path)
    return;
  cleanup_database(path);
  make_store_config(&store_config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &store_config), MESH_PRODUCT_STORE_OK);
  memset(target, 0x46, sizeof(target));
  seed_job(&store, document, document_size, target);
  memset(&config, 0, sizeof(config));
  atomic_init(&fixture.now_ms, 1000u);
  config.store = &store;
  config.now_ms = test_now;
  config.now_context = &fixture;
  config.random_bytes = test_random;
  config.random_context = &fixture;
  config.target_node_ids = target;
  config.target_count = 1u;
  config.owner_target_active = owner_target_active;
  config.owner_author = owner_author;
  config.owner_submit_frame = owner_submit_frame;
  config.owner_take_submit = owner_take_submit;
  config.owner_context = &fixture;
  memset(config.origin_node_id, 0x51, sizeof(config.origin_node_id));
  memset(config.controller_session_id, 0x52, sizeof(config.controller_session_id));
  config.principal_epoch = 3u;
  config.incarnation = 4u;
  config.certificate_serial = 5u;
  config.command_lifetime_ms = 500u;
  config.job_lease_ms = 100u;
  config.lease_renew_margin_ms = 50u;
  config.offline_retry_ms = 10u;
  check_equal(mesh_product_intent_service_init_v1(&service, &config), MESH_CONTROL_OK);

  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    check_equal(mesh_product_intent_service_poll_v1(&service, &progress), MESH_CONTROL_OK);
    check_equal(mesh_product_intent_service_get_stats_v1(&service, &stats), MESH_CONTROL_OK);
    if (stats.dispatcher.offline == 1u)
      break;
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  check_equal(fixture.submits, 0u);

  fixture.active = 1u;
  fixture.submit_backpressure_remaining = 2u;
  atomic_store_explicit(&fixture.now_ms, 1010u, memory_order_relaxed);
  for (attempt = 0u; attempt < 2000u && fixture.submits == 0u; ++attempt) {
    size_t progress = 0u;
    check_equal(mesh_product_intent_service_poll_v1(&service, &progress), MESH_CONTROL_OK);
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  check_equal(fixture.submits, 1u);
  check_equal(fixture.authors, 1u);
  check_equal(fixture.submit_attempts, 3u);
  check_equal(fixture.captured_sequence, 1u);
  check_equal(fixture.captured_expiry, 1510u);
  check_equal(fixture.captured_document, document, document_size);

  fixture.durable_ready = 1u;
  check_equal(pump_until_durable(&service, &stats), MESH_CONTROL_OK);
  check_equal(stats.dispatcher.claimed, 2u);
  check_equal(stats.dispatcher.offline, 1u);
  check_equal(stats.dispatcher.durable, 1u);
  check_equal(stats.bridge_submitted, 2u);
  check_equal(stats.bridge_completed, 2u);
  check_equal(stats.bridge_backpressure, 2u);
  memset(&durable_receipt, 0, sizeof(durable_receipt));
  memset(durable_receipt.node_id, 0x46, sizeof(durable_receipt.node_id));
  durable_receipt.receipt.flags = MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  durable_receipt.receipt.operation.state = MESH_CONTROL_OPERATION_ACCEPTED;
  durable_receipt.receipt.operation.resource_kind =
      MESH_CONTROL_RESOURCE_FUNCTION;
  durable_receipt.receipt.operation.action = MESH_CONTROL_DESIRED_APPLY;
  memset(durable_receipt.receipt.operation.operation_id, 0x71,
         sizeof(durable_receipt.receipt.operation.operation_id));
  memset(durable_receipt.receipt.operation.message_id, 0x71,
         sizeof(durable_receipt.receipt.operation.message_id));
  check_equal(uuid_parse_text(TEST_REQUEST, request_uuid), 0);
  memcpy(durable_receipt.receipt.operation.request_id, request_uuid,
         sizeof(durable_receipt.receipt.operation.request_id));
  memset(durable_receipt.receipt.operation.resource_id, 0x31,
         sizeof(durable_receipt.receipt.operation.resource_id));
  durable_receipt.receipt.operation.desired_epoch = 8u;
  durable_receipt.receipt.durable_through_index = 1u;
  durable_receipt.receipt.state_generation = 1u;
  check_equal(mesh_product_intent_service_submit_receipt_v2(
                   &service, &durable_receipt, 1020u, &receipt_token),
               MESH_CONTROL_OK);
  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    check_equal(mesh_product_intent_service_poll_v1(&service, &progress),
                 MESH_CONTROL_OK);
    if (mesh_product_intent_service_take_receipt_v2(
            &service, &completion_token, &receipt_result) == MESH_CONTROL_OK)
      break;
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  check_equal(completion_token, receipt_token);
  check_equal(receipt_result, MESH_CONTROL_OK);
  check_equal(mesh_product_controller_store_get_operation_v1(
                   &store, "production", "operation-81", &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.cursor, 2u);
  check_equal(mesh_product_intent_service_stop_v1(&service), MESH_CONTROL_RESOURCE_EXHAUSTED);
  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    check_equal(mesh_product_intent_service_poll_v1(&service, &progress), MESH_CONTROL_OK);
    if (mesh_product_intent_service_stop_v1(&service) == MESH_CONTROL_OK)
      break;
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  mesh_product_intent_service_destroy_v1(&service);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 1200u, 100u, payload,
                                                          sizeof(payload), &job),
               MESH_PRODUCT_STORE_NOT_FOUND);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

spec("Product intent owner/worker service") {
  it("keeps SQLite on one worker and bridges one bounded durable submit") {
    test_worker_isolates_store_and_bridges_owner_submission();
  }
}
