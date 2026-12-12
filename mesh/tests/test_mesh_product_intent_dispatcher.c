#include "mesh_control_document.h"
#include "mesh_product_intent_dispatcher.h"
#include "tinytest.h"

#include <core/uuid.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char TEST_CERTIFICATE[] =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char TEST_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000071";
static const uint8_t TEST_PRIVATE_KEY[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};

typedef struct {
  mesh_product_intent_job_v1_t job;
} job_builder_v1_t;

typedef struct {
  uint64_t now_ms;
  uint64_t token;
  uint64_t captured_sequence;
  uint64_t captured_issued_at_ms;
  uint64_t captured_expires_at_ms;
  uint64_t captured_precondition;
  uint8_t captured_session_id[MESH_CONTROL_ID_SIZE];
  uint8_t captured_document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t signed_frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t captured_document_size;
  size_t signed_frame_size;
  size_t authors;
  size_t submits;
  size_t random_calls;
  uint8_t active;
  uint8_t author_ready;
  uint8_t completion_ready;
  mesh_control_result_t durable_result;
} dispatcher_fixture_v1_t;

static void cleanup_database(const char *path) {
  char sidecar[1024];
  (void)remove(path);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
  (void)remove(sidecar);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
  (void)remove(sidecar);
}

static void make_store_config(
    mesh_product_controller_store_config_v1_t *config, const char *path) {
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
  memset(spec.network_policy_digest, 0x34,
         sizeof(spec.network_policy_digest));
  spec.generation = 7u;
  spec.limits.memory_bytes = 1024u * 1024u;
  spec.limits.cpu_time_ms = 1000u;
  spec.limits.input_bytes = 4096u;
  spec.limits.output_bytes = 4096u;
  spec.limits.concurrency = 1u;
  spec.limits.host_calls = 8u;
  check_equal(mesh_control_function_document_encode_v1(
                   &spec, output, capacity, &output_size),
               MESH_CONTROL_OK);
  return output_size;
}

static mesh_product_store_result_v1_t build_job(
    void *context, uint64_t sequence, uint64_t previous_generation,
    uint8_t *output, size_t output_capacity, size_t *out_size) {
  job_builder_v1_t *builder = (job_builder_v1_t *)context;
  mesh_control_result_t result;
  builder->job.sequence = sequence;
  builder->job.precondition_generation = previous_generation;
  result = mesh_product_intent_job_encode_v1(
      &builder->job, output, output_capacity, out_size);
  return result == MESH_CONTROL_OK
             ? MESH_PRODUCT_STORE_OK
             : result == MESH_CONTROL_RESOURCE_EXHAUSTED
                   ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                   : MESH_PRODUCT_STORE_INVALID_ARG;
}

static uint64_t now_ms(void *context) {
  return ((dispatcher_fixture_v1_t *)context)->now_ms;
}

static int random_bytes(void *context, uint8_t *output, size_t output_size) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  memset(output, (int)(0x71u + fixture->random_calls), output_size);
  fixture->random_calls++;
  return 0;
}

static mesh_control_result_t target_active(
    void *context,
    const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE]) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  return fixture->active && target_node_id[0] == 0x46u
             ? MESH_CONTROL_OK
             : MESH_CONTROL_EMPTY;
}

static mesh_control_result_t author(
    void *context, const mesh_control_intent_author_request_v1_t *request,
    uint64_t *out_author_token) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  if (!request || !out_author_token ||
      request->document_size > sizeof(fixture->captured_document))
    return MESH_CONTROL_INVALID_ARG;
  fixture->authors++;
  fixture->token++;
  fixture->captured_sequence = request->sequence;
  fixture->captured_issued_at_ms = request->issued_at_ms;
  fixture->captured_expires_at_ms = request->expires_at_ms;
  fixture->captured_precondition = request->precondition_epoch;
  memcpy(fixture->captured_session_id, request->session_id,
         sizeof(fixture->captured_session_id));
  memcpy(fixture->captured_document, request->document,
         request->document_size);
  fixture->captured_document_size = request->document_size;
  check_equal(mesh_control_intent_author_build_v1(
                   request, TEST_PRIVATE_KEY, fixture->signed_frame,
                   sizeof(fixture->signed_frame), &fixture->signed_frame_size),
               MESH_CONTROL_OK);
  fixture->author_ready = 1u;
  *out_author_token = fixture->token;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t take_author(
    void *context, uint64_t *out_author_token,
    mesh_control_result_t *out_author_result, uint8_t *frame,
    size_t frame_capacity, size_t *out_frame_size) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  if (!fixture->author_ready) return MESH_CONTROL_EMPTY;
  if (!out_author_token || !out_author_result || !frame || !out_frame_size ||
      fixture->signed_frame_size > frame_capacity)
    return MESH_CONTROL_INVALID_ARG;
  memcpy(frame, fixture->signed_frame, fixture->signed_frame_size);
  *out_frame_size = fixture->signed_frame_size;
  *out_author_token = fixture->token;
  *out_author_result = MESH_CONTROL_OK;
  fixture->author_ready = 0u;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t submit_frame(void *context, const uint8_t *frame,
                                          size_t frame_size,
                                          uint64_t *out_submit_token) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  if (!frame || !out_submit_token || frame_size != fixture->signed_frame_size ||
      memcmp(frame, fixture->signed_frame, frame_size) != 0)
    return MESH_CONTROL_INVALID_ARG;
  fixture->submits++;
  fixture->token++;
  *out_submit_token = fixture->token;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t take_submit(
    void *context, uint64_t *out_submit_token,
    mesh_control_result_t *out_durable_result) {
  dispatcher_fixture_v1_t *fixture =
      (dispatcher_fixture_v1_t *)context;
  if (!fixture->completion_ready) return MESH_CONTROL_EMPTY;
  fixture->completion_ready = 0u;
  *out_submit_token = fixture->token;
  *out_durable_result = fixture->durable_result;
  return MESH_CONTROL_OK;
}

static void seed_job(mesh_product_controller_store_v1_t *store,
                     const uint8_t *document, size_t document_size) {
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_operation_view_v1_t operation;
  job_builder_v1_t builder;
  uuid_t request_uuid;
  memset(&builder, 0, sizeof(builder));
  check_equal(uuid_parse_text(TEST_REQUEST, request_uuid), 0);
  builder.job.action = MESH_CONTROL_DESIRED_APPLY;
  builder.job.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  memcpy(builder.job.request_id, request_uuid,
         sizeof(builder.job.request_id));
  memset(builder.job.mesh_id, 0x22, sizeof(builder.job.mesh_id));
  memset(builder.job.target_node_id, 0x46,
         sizeof(builder.job.target_node_id));
  memset(builder.job.resource_id, 0x31, sizeof(builder.job.resource_id));
  builder.job.generation = 7u;
  builder.job.document = document;
  builder.job.document_size = document_size;
  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = "production";
  mutation.request_id = TEST_REQUEST;
  mutation.operation_id = "operation-71";
  mutation.actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  mutation.action = MESH_CONTROL_DESIRED_APPLY;
  mutation.resource_id = "edge-cache";
  memset(mutation.resource_digest, 0x31,
         sizeof(mutation.resource_digest));
  mutation.generation = 7u;
  mutation.document = document;
  mutation.document_size = document_size;
  memset(mutation.target_node_id, 0x46,
         sizeof(mutation.target_node_id));
  mutation.created_at_ms = 900u;
  mutation.build_job = build_job;
  mutation.build_job_context = &builder;
  check_equal(mesh_product_controller_store_commit_v1(
                   store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
}

static void test_dispatches_only_online_and_waits_for_durable_submit(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t store_config;
  mesh_product_intent_dispatcher_v1_t dispatcher = {0};
  mesh_product_intent_dispatcher_config_v1_t config;
  mesh_product_intent_dispatcher_stats_v1_t stats;
  dispatcher_fixture_v1_t fixture = {0};
  mesh_product_job_view_v1_t job;
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t payload[1024];
  size_t document_size = make_function_document(document, sizeof(document));
  size_t progress = 0u;
  char *path = tt_make_temp_file("mesh-product-dispatcher", ".db");

  check_not_null(path);
  if (!path) return;
  cleanup_database(path);
  make_store_config(&store_config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &store_config),
               MESH_PRODUCT_STORE_OK);
  seed_job(&store, document, document_size);
  memset(&config, 0, sizeof(config));
  config.store = &store;
  config.now_ms = now_ms;
  config.now_context = &fixture;
  config.random_bytes = random_bytes;
  config.random_context = &fixture;
  config.target_active = target_active;
  config.target_active_context = &fixture;
  config.author = author;
  config.take_author = take_author;
  config.submit_frame = submit_frame;
  config.take_submit = take_submit;
  config.submit_context = &fixture;
  memset(config.origin_node_id, 0x51, sizeof(config.origin_node_id));
  memset(config.controller_session_id, 0x52,
         sizeof(config.controller_session_id));
  config.principal_epoch = 3u;
  config.incarnation = 4u;
  config.certificate_serial = 5u;
  config.command_lifetime_ms = 500u;
  config.job_lease_ms = 100u;
  config.lease_renew_margin_ms = 50u;
  config.offline_retry_ms = 10u;
  check_equal(mesh_product_intent_dispatcher_init_v1(&dispatcher, &config),
               MESH_CONTROL_OK);

  fixture.now_ms = 1000u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  check_equal(fixture.submits, 0u);
  fixture.active = 1u;
  fixture.now_ms = 1005u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 0u);
  fixture.now_ms = 1010u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  check_equal(fixture.authors, 1u);
  check_equal(fixture.submits, 0u);
  check_equal(fixture.captured_sequence, 1u);
  check_equal(fixture.captured_issued_at_ms, 1010u);
  check_equal(fixture.captured_expires_at_ms, 1510u);
  check_equal(fixture.captured_precondition, 0u);
  check_equal(fixture.captured_session_id[0], 0x52u);
  check_equal(fixture.captured_document, document, document_size);

  fixture.now_ms = 1011u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  fixture.now_ms = 1012u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  check_equal(fixture.submits, 1u);

  fixture.completion_ready = 1u;
  fixture.durable_result = MESH_CONTROL_OK;
  fixture.now_ms = 1060u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  fixture.now_ms = 1061u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(progress, 1u);
  check_equal(mesh_product_controller_store_claim_job_v1(
                   &store, 1200u, 100u, payload, sizeof(payload), &job),
               MESH_PRODUCT_STORE_NOT_FOUND);
  check_equal(mesh_product_intent_dispatcher_get_stats_v1(&dispatcher,
                                                            &stats),
               MESH_CONTROL_OK);
  check_equal(stats.claimed, 2u);
  check_equal(stats.offline, 1u);
  check_equal(stats.released, 1u);
  check_equal(stats.submitted, 1u);
  check_equal(stats.authored, 1u);
  check_equal(stats.prepared, 1u);
  check_equal(stats.renewed, 1u);
  check_equal(stats.durable, 1u);
  check_false(stats.waiting_submit);
  check_equal(mesh_product_intent_dispatcher_stop_v1(&dispatcher),
               MESH_CONTROL_OK);
  mesh_product_intent_dispatcher_destroy_v1(&dispatcher);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

static void test_restart_replays_prepared_frame_without_reauthoring(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t store_config;
  mesh_product_intent_dispatcher_v1_t first = {0};
  mesh_product_intent_dispatcher_v1_t recovered = {0};
  mesh_product_intent_dispatcher_config_v1_t config;
  dispatcher_fixture_v1_t fixture = {0};
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t exact_frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t document_size = make_function_document(document, sizeof(document));
  size_t exact_frame_size;
  size_t progress = 0u;
  char *path = tt_make_temp_file("mesh-product-dispatcher-restart", ".db");

  check_not_null(path);
  if (!path) return;
  cleanup_database(path);
  make_store_config(&store_config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &store_config),
               MESH_PRODUCT_STORE_OK);
  seed_job(&store, document, document_size);
  memset(&config, 0, sizeof(config));
  config.store = &store;
  config.now_ms = now_ms;
  config.now_context = &fixture;
  config.random_bytes = random_bytes;
  config.random_context = &fixture;
  config.target_active = target_active;
  config.target_active_context = &fixture;
  config.author = author;
  config.take_author = take_author;
  config.submit_frame = submit_frame;
  config.take_submit = take_submit;
  config.submit_context = &fixture;
  memset(config.origin_node_id, 0x51, sizeof(config.origin_node_id));
  memset(config.controller_session_id, 0x52,
         sizeof(config.controller_session_id));
  config.principal_epoch = 3u;
  config.incarnation = 4u;
  config.certificate_serial = 5u;
  config.command_lifetime_ms = 500u;
  config.job_lease_ms = 100u;
  config.lease_renew_margin_ms = 50u;
  config.offline_retry_ms = 10u;
  fixture.active = 1u;
  fixture.now_ms = 1000u;
  check_equal(mesh_product_intent_dispatcher_init_v1(&first, &config),
               MESH_CONTROL_OK);
  check_equal(mesh_product_intent_dispatcher_poll_v1(&first, &progress),
               MESH_CONTROL_OK);
  fixture.now_ms = 1001u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&first, &progress),
               MESH_CONTROL_OK);
  check_true(first.prepared_frame);
  check_equal(fixture.authors, 1u);
  exact_frame_size = first.frame_size;
  memcpy(exact_frame, first.frame, exact_frame_size);

  /* Simulate process loss: in-memory ownership disappears without release. */
  free(first.payload);
  free(first.frame);
  memset(&first, 0, sizeof(first));
  mesh_product_controller_store_close_v1(&store);

  check_equal(mesh_product_controller_store_open_v1(&store, &store_config),
               MESH_PRODUCT_STORE_OK);
  config.store = &store;
  fixture.active = 0u;
  fixture.now_ms = 1200u;
  check_equal(mesh_product_intent_dispatcher_init_v1(&recovered, &config),
               MESH_CONTROL_OK);
  check_equal(mesh_product_intent_dispatcher_poll_v1(&recovered, &progress),
               MESH_CONTROL_OK);
  check_true(recovered.prepared_frame);
  check_equal(fixture.authors, 1u);
  check_equal(recovered.frame_size, exact_frame_size);
  check_equal(recovered.frame, exact_frame, exact_frame_size);
  fixture.now_ms = 1201u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&recovered, &progress),
               MESH_CONTROL_OK);
  check_equal(fixture.submits, 1u);
  fixture.completion_ready = 1u;
  fixture.durable_result = MESH_CONTROL_OK;
  fixture.now_ms = 1202u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&recovered, &progress),
               MESH_CONTROL_OK);
  check_equal(mesh_product_intent_dispatcher_stop_v1(&recovered),
               MESH_CONTROL_OK);
  mesh_product_intent_dispatcher_destroy_v1(&recovered);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

static void test_expired_prepared_frame_releases_job_before_reauthoring(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t store_config;
  mesh_product_intent_dispatcher_v1_t dispatcher = {0};
  mesh_product_intent_dispatcher_config_v1_t config;
  mesh_product_intent_dispatcher_stats_v1_t stats;
  mesh_product_delivery_view_v2_t expired_delivery;
  dispatcher_fixture_v1_t fixture = {0};
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t first_message_id[MESH_CONTROL_ID_SIZE];
  size_t document_size = make_function_document(document, sizeof(document));
  size_t recovered_size = 0u;
  size_t progress = 0u;
  char *path = tt_make_temp_file("mesh-product-dispatcher-expiry", ".db");

  check_not_null(path);
  if (!path) return;
  cleanup_database(path);
  make_store_config(&store_config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &store_config),
               MESH_PRODUCT_STORE_OK);
  seed_job(&store, document, document_size);
  memset(&config, 0, sizeof(config));
  config.store = &store;
  config.now_ms = now_ms;
  config.now_context = &fixture;
  config.random_bytes = random_bytes;
  config.random_context = &fixture;
  config.target_active = target_active;
  config.target_active_context = &fixture;
  config.author = author;
  config.take_author = take_author;
  config.submit_frame = submit_frame;
  config.take_submit = take_submit;
  config.submit_context = &fixture;
  memset(config.origin_node_id, 0x51, sizeof(config.origin_node_id));
  memset(config.controller_session_id, 0x52,
         sizeof(config.controller_session_id));
  config.principal_epoch = 3u;
  config.incarnation = 4u;
  config.certificate_serial = 5u;
  config.command_lifetime_ms = 500u;
  config.job_lease_ms = 600u;
  config.lease_renew_margin_ms = 50u;
  config.offline_retry_ms = 10u;
  fixture.active = 1u;
  fixture.now_ms = 1000u;
  check_equal(mesh_product_intent_dispatcher_init_v1(&dispatcher, &config),
               MESH_CONTROL_OK);
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  fixture.now_ms = 1001u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_true(dispatcher.prepared_frame);
  memcpy(first_message_id, dispatcher.delivery.message_id,
         sizeof(first_message_id));

  fixture.now_ms = 1500u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_false(dispatcher.prepared_frame);
  check_equal(dispatcher.claimed_job.job_id, 0u);

  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  fixture.now_ms = 1501u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_true(dispatcher.prepared_frame);
  check_equal(fixture.authors, 2u);
  check_equal(dispatcher.delivery.attempt, 2u);
  check_true(memcmp(first_message_id, dispatcher.delivery.message_id,
                    sizeof(first_message_id)) != 0);
  check_equal(mesh_product_controller_store_get_delivery_frame_v2(
                   &store, first_message_id, dispatcher.frame,
                   dispatcher.frame_capacity, &recovered_size,
                   &expired_delivery),
               MESH_PRODUCT_STORE_CONFLICT);

  fixture.now_ms = 1502u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  fixture.completion_ready = 1u;
  fixture.durable_result = MESH_CONTROL_OK;
  fixture.now_ms = 1503u;
  check_equal(mesh_product_intent_dispatcher_poll_v1(&dispatcher, &progress),
               MESH_CONTROL_OK);
  check_equal(mesh_product_intent_dispatcher_get_stats_v1(&dispatcher, &stats),
               MESH_CONTROL_OK);
  check_equal(stats.expired, 1u);
  check_equal(stats.authored, 2u);
  check_equal(mesh_product_intent_dispatcher_stop_v1(&dispatcher),
               MESH_CONTROL_OK);
  mesh_product_intent_dispatcher_destroy_v1(&dispatcher);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

spec("Product Controller intent dispatcher") {
  describe("online-gated durable authoring") {
    it("retries offline targets, renews ownership and completes after fsync") {
      test_dispatches_only_online_and_waits_for_durable_submit();
    }
    it("replays the exact PREPARED frame after restart without reauthoring") {
      test_restart_replays_prepared_frame_without_reauthoring();
    }
    it("retires an expired PREPARED frame before reauthoring the job") {
      test_expired_prepared_frame_releases_job_before_reauthoring();
    }
  }
}
