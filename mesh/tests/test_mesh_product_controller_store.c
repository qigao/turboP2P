#include "mesh_control_intent_author.h"
#include "mesh_product_controller_store.h"
#include "mesh_product_intent_job.h"
#include "tinytest.h"

#include <core/uuid.h>
#include <sqlite3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char TEST_CERTIFICATE[] =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const uint8_t TEST_PRIVATE_KEY[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};

typedef struct {
  size_t calls;
  uint64_t last_sequence;
  uint64_t previous_generation;
} job_builder_capture_v1_t;

typedef struct {
  mesh_product_intent_job_v1_t job;
} delivery_job_builder_v2_t;

static void cleanup_database(const char *path) {
  char sidecar[1024];
  (void)remove(path);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
  (void)remove(sidecar);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
  (void)remove(sidecar);
}

static void make_config(mesh_product_controller_store_config_v1_t *config, const char *path) {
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
  config->max_job_lease_ms = 10000u;
}

static mesh_product_store_result_v1_t build_job(void *context, uint64_t sequence,
                                                uint64_t previous_generation, uint8_t *output,
                                                size_t output_capacity, size_t *out_size) {
  job_builder_capture_v1_t *capture = (job_builder_capture_v1_t *)context;
  int written;
  if (!capture || !output || !out_size)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  written = snprintf((char *)output, output_capacity, "intent:%llu", (unsigned long long)sequence);
  if (written <= 0 || (size_t)written >= output_capacity)
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  capture->calls += 1u;
  capture->last_sequence = sequence;
  capture->previous_generation = previous_generation;
  *out_size = (size_t)written;
  return MESH_PRODUCT_STORE_OK;
}

static mesh_product_store_result_v1_t build_delivery_job_v2(void *context, uint64_t sequence,
                                                            uint64_t previous_generation,
                                                            uint8_t *output, size_t output_capacity,
                                                            size_t *out_size) {
  delivery_job_builder_v2_t *builder = (delivery_job_builder_v2_t *)context;
  mesh_control_result_t result;
  if (!builder)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  builder->job.sequence = sequence;
  builder->job.precondition_generation = previous_generation;
  result = mesh_product_intent_job_encode_v1(&builder->job, output, output_capacity, out_size);
  return result == MESH_CONTROL_OK                   ? MESH_PRODUCT_STORE_OK
         : result == MESH_CONTROL_RESOURCE_EXHAUSTED ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                                                     : MESH_PRODUCT_STORE_INVALID_ARG;
}

static size_t make_delivery_function_document(mesh_control_function_spec_v1_t *spec,
                                              uint8_t *document, size_t capacity) {
  size_t size = 0u;
  memset(spec, 0, sizeof(*spec));
  spec->schema_version = MESH_CONTROL_SCHEMA_V1;
  spec->runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  spec->desired_state = MESH_CONTROL_FUNCTION_RUNNING;
  memset(spec->function_id, 0x31, sizeof(spec->function_id));
  memset(spec->provider_id, 0x32, sizeof(spec->provider_id));
  memset(spec->config_digest, 0x33, sizeof(spec->config_digest));
  memset(spec->network_policy_digest, 0x34, sizeof(spec->network_policy_digest));
  spec->generation = 7u;
  spec->limits.memory_bytes = 1024u * 1024u;
  spec->limits.cpu_time_ms = 1000u;
  spec->limits.input_bytes = 4096u;
  spec->limits.output_bytes = 4096u;
  spec->limits.concurrency = 1u;
  spec->limits.host_calls = 8u;
  check_equal(mesh_control_function_document_encode_v1(spec, document, capacity, &size),
               MESH_CONTROL_OK);
  return size;
}

static void make_mutation(mesh_product_store_mutation_v1_t *mutation,
                          job_builder_capture_v1_t *capture, const char *request_id,
                          const char *operation_id, const char *resource_id, uint64_t generation,
                          const char *document) {
  memset(mutation, 0, sizeof(*mutation));
  mutation->mesh = "production";
  mutation->request_id = request_id;
  mutation->operation_id = operation_id;
  mutation->actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation->resource_kind = MESH_CONTROL_RESOURCE_NETWORK;
  mutation->action = MESH_CONTROL_DESIRED_APPLY;
  mutation->resource_id = resource_id;
  mutation->resource_digest[0] = 0x24u;
  mutation->generation = generation;
  mutation->document = (const uint8_t *)document;
  mutation->document_size = strlen(document);
  mutation->target_node_id[0] = 0x42u;
  mutation->created_at_ms = 1000u + generation;
  mutation->build_job = build_job;
  mutation->build_job_context = capture;
}

static void test_atomic_commit_replay_persistence_and_job_fencing(void) {
  static const char REQUEST_ONE[] = "018f1f9a-7b6c-7000-8000-000000000001";
  static const char REQUEST_TWO[] = "018f1f9a-7b6c-7000-8000-000000000002";
  static const char REQUEST_CANCEL[] = "018f1f9a-7b6c-7000-8000-000000000003";
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t config;
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_store_cancel_v1_t cancel;
  mesh_product_operation_view_v1_t operation;
  mesh_product_resource_view_v1_t resource;
  mesh_product_resource_view_v1_t resources[2];
  mesh_product_job_view_v1_t job;
  job_builder_capture_v1_t capture = {0};
  uint8_t payload[64];
  uint8_t desired_document[4096];
  char event[1024] = {0};
  size_t event_size = 0u;
  size_t resource_count = 0u;
  uint64_t renewed_expires_at_ms = 0u;
  uint64_t cursor = 0u;
  uint8_t terminal = 0u;
  char *path = tt_make_temp_file("mesh-product-controller", ".db");

  check_not_null(path);
  if (!path)
    return;
  cleanup_database(path);
  make_config(&config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);

  make_mutation(&mutation, &capture, REQUEST_ONE, "operation-1", "network-a", 1u,
                "{\"kind\":\"Network\",\"generation\":1}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  check_false(operation.replayed);
  check_equal(operation.sequence, 1u);
  check_equal(operation.cursor, 1u);
  check_equal(operation.state, MESH_CONTROL_OPERATION_ACCEPTED);
  check_equal(capture.calls, 1u);
  check_equal(capture.last_sequence, 1u);
  check_equal(capture.previous_generation, 0u);
  check_equal(mesh_product_controller_store_get_resource_v1(
                   &store, "production", MESH_CONTROL_RESOURCE_NETWORK, "network-a",
                   desired_document, sizeof(desired_document), &resource),
               MESH_PRODUCT_STORE_OK);
  check_equal(resource.generation, 1u);
  check_equal(resource.resource_digest[0], 0x24u);
  check_equal(resource.target_node_id[0], 0x42u);
  check_equal(resource.document_size, strlen("{\"kind\":\"Network\",\"generation\":1}"));
  check_equal(mesh_product_controller_store_list_resources_v1(&store, "production",
                                                               MESH_CONTROL_RESOURCE_NETWORK, 2u,
                                                               resources, 2u, &resource_count),
               MESH_PRODUCT_STORE_OK);
  check_equal(resource_count, 1u);
  check_equal(resources[0].resource_id, "network-a");
  check_equal(resources[0].generation, 1u);
  check_equal(resources[0].document_size, resource.document_size);

  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  check_true(operation.replayed);
  check_equal(operation.operation_id, "operation-1");
  check_equal(capture.calls, 1u);

  mutation.document = (const uint8_t *)"{\"different\":true}";
  mutation.document_size = strlen((const char *)mutation.document);
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_CONFLICT);
  check_equal(capture.calls, 1u);

  make_mutation(&mutation, &capture, REQUEST_TWO, "operation-2", "network-a", 2u,
                "{\"kind\":\"Network\",\"generation\":2}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.sequence, 2u);
  check_equal(capture.calls, 2u);
  check_equal(capture.previous_generation, 1u);

  memset(&cancel, 0, sizeof(cancel));
  cancel.mesh = "production";
  cancel.request_id = REQUEST_CANCEL;
  cancel.operation_id = "operation-2";
  cancel.actor_certificate_sha256 = TEST_CERTIFICATE;
  cancel.created_at_ms = 1500u;
  check_equal(mesh_product_controller_store_cancel_v1(&store, &cancel, &operation),
               MESH_PRODUCT_STORE_OK);
  check_true(operation.cancel_requested);
  check_true(operation.terminal);
  check_equal(operation.state, MESH_CONTROL_OPERATION_INTERRUPTED);
  check_equal(mesh_product_controller_store_cancel_v1(&store, &cancel, &operation),
               MESH_PRODUCT_STORE_OK);
  check_true(operation.replayed);
  check_equal(mesh_product_controller_store_get_request_v1(&store, "production", REQUEST_CANCEL,
                                                            &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.operation_id, "operation-2");

  check_equal(mesh_product_controller_store_watch_event_v1(&store, "production", "operation-1", 0u,
                                                            event, sizeof(event), &event_size,
                                                            &cursor, &terminal),
               MESH_PRODUCT_STORE_OK);
  check_equal(cursor, 1u);
  check_false(terminal);
  check_true(event_size > 0u);
  check_not_null(strstr(event, "\"state\":\"accepted\""));

  check_equal(mesh_product_controller_store_append_event_v1(
                   &store, "production", "operation-1", MESH_CONTROL_OPERATION_RUNNING,
                   "{\"state\":\"running\"}", 19u, 2000u, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.cursor, 2u);
  check_equal(mesh_product_controller_store_append_event_v1(
                   &store, "production", "operation-1", MESH_CONTROL_OPERATION_ACCEPTED,
                   "{\"state\":\"accepted\"}", 20u, 2001u, &operation),
               MESH_PRODUCT_STORE_CONFLICT);

  memset(payload, 0, sizeof(payload));
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 3000u, 100u, payload,
                                                          sizeof(payload), &job),
               MESH_PRODUCT_STORE_OK);
  check_equal(job.sequence, 1u);
  check_equal(payload, "intent:1", 8u);
  check_equal(mesh_product_controller_store_complete_job_v1(&store, job.job_id,
                                                             job.lease_generation + 1u, 3100u),
               MESH_PRODUCT_STORE_FENCED);
  check_equal(
      mesh_product_controller_store_release_job_v1(&store, job.job_id, job.lease_generation),
      MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 3200u, 100u, payload,
                                                          sizeof(payload), &job),
               MESH_PRODUCT_STORE_OK);
  check_equal(job.sequence, 1u);
  check_equal(job.lease_generation, 2u);
  check_equal(mesh_product_controller_store_renew_job_v1(&store, job.job_id, job.lease_generation,
                                                          3250u, 100u, &renewed_expires_at_ms),
               MESH_PRODUCT_STORE_OK);
  check_equal(renewed_expires_at_ms, 3350u);
  check_equal(mesh_product_controller_store_renew_job_v1(&store, job.job_id,
                                                          job.lease_generation + 1u, 3260u, 100u,
                                                          &renewed_expires_at_ms),
               MESH_PRODUCT_STORE_FENCED);
  check_equal(mesh_product_controller_store_complete_job_v1(&store, job.job_id,
                                                             job.lease_generation, 3340u),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 3400u, 100u, payload,
                                                          sizeof(payload), &job),
               MESH_PRODUCT_STORE_NOT_FOUND);

  mesh_product_controller_store_close_v1(&store);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);
  check_equal(
      mesh_product_controller_store_get_request_v1(&store, "production", REQUEST_TWO, &operation),
      MESH_PRODUCT_STORE_OK);
  check_equal(operation.operation_id, "operation-2");
  check_equal(operation.sequence, 2u);
  check_equal(operation.state, MESH_CONTROL_OPERATION_INTERRUPTED);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

static void test_capacity_and_invalid_input_fail_closed(void) {
  static const char REQUEST_ONE[] = "018f1f9a-7b6c-7000-8000-000000000011";
  static const char REQUEST_TWO[] = "018f1f9a-7b6c-7000-8000-000000000012";
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t config;
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_operation_view_v1_t operation;
  job_builder_capture_v1_t capture = {0};
  char *path = tt_make_temp_file("mesh-product-capacity", ".db");

  check_not_null(path);
  if (!path)
    return;
  cleanup_database(path);
  make_config(&config, path);
  config.max_resources = 1u;
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);
  make_mutation(&mutation, &capture, REQUEST_ONE, "operation-11", "network-a", 1u, "{}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  make_mutation(&mutation, &capture, REQUEST_TWO, "operation-12", "network-b", 1u, "{}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED);
  mutation.request_id = "not-a-uuid";
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_INVALID_ARG);
  mutation.request_id = "018F1F9A-7B6C-7000-8000-000000000012";
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_INVALID_ARG);
  check_equal(capture.calls, 1u);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

static void test_delivery_barrier_replays_exact_frame_and_binds_receipt(void) {
  static const char REQUEST_ID[] = "018f1f9a-7b6c-7000-8000-000000000021";
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t config;
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_store_prepare_delivery_v2_t prepare_delivery;
  mesh_product_store_apply_receipt_v2_t apply_receipt;
  mesh_product_store_apply_observation_v3_t apply_observation;
  mesh_product_delivery_view_v2_t delivery;
  mesh_product_operation_view_v1_t operation;
  mesh_product_terminal_observation_view_v3_t terminal;
  mesh_product_provider_observation_view_v3_t providers[2];
  mesh_product_job_view_v1_t claimed;
  mesh_control_function_spec_v1_t spec;
  mesh_control_intent_author_request_v1_t author;
  delivery_job_builder_v2_t builder;
  uuid_t request_uuid;
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t job_payload[MESH_PRODUCT_INTENT_JOB_MAX_SIZE_V1];
  uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  uint8_t recovered[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  uint8_t correct_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t wrong_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t document_size;
  size_t frame_size = 0u;
  size_t recovered_size = 0u;
  size_t provider_count = 0u;
  char *path = tt_make_temp_file("mesh-product-delivery-v2", ".db");

  check_not_null(path);
  if (!path)
    return;
  cleanup_database(path);
  make_config(&config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);
  document_size = make_delivery_function_document(&spec, document, sizeof(document));
  memset(&builder, 0, sizeof(builder));
  builder.job.action = MESH_CONTROL_DESIRED_APPLY;
  builder.job.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  check_equal(uuid_parse_text(REQUEST_ID, request_uuid), 0);
  memcpy(builder.job.request_id, request_uuid, sizeof(builder.job.request_id));
  memset(builder.job.mesh_id, 0x43, sizeof(builder.job.mesh_id));
  memset(builder.job.target_node_id, 0x46, sizeof(builder.job.target_node_id));
  memcpy(builder.job.resource_id, spec.function_id, sizeof(builder.job.resource_id));
  builder.job.generation = spec.generation;
  builder.job.document = document;
  builder.job.document_size = document_size;

  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = "production";
  mutation.request_id = REQUEST_ID;
  mutation.operation_id = "operation-delivery-1";
  mutation.actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  mutation.action = MESH_CONTROL_DESIRED_APPLY;
  mutation.resource_id = "function-delivery-1";
  memcpy(mutation.resource_digest, spec.function_id, sizeof(mutation.resource_digest));
  mutation.generation = spec.generation;
  mutation.document = document;
  mutation.document_size = document_size;
  memcpy(mutation.target_node_id, builder.job.target_node_id, sizeof(mutation.target_node_id));
  mutation.created_at_ms = 1000u;
  mutation.build_job = build_delivery_job_v2;
  mutation.build_job_context = &builder;
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 2000u, 5000u, job_payload,
                                                          sizeof(job_payload), &claimed),
               MESH_PRODUCT_STORE_OK);

  memset(&author, 0, sizeof(author));
  author.action = builder.job.action;
  author.resource_kind = builder.job.resource_kind;
  memset(author.message_id, 0x41, sizeof(author.message_id));
  memcpy(author.request_id, builder.job.request_id, sizeof(author.request_id));
  memcpy(author.mesh_id, builder.job.mesh_id, sizeof(author.mesh_id));
  memset(author.origin_node_id, 0x44, sizeof(author.origin_node_id));
  memset(author.session_id, 0x45, sizeof(author.session_id));
  memcpy(author.target_node_id, builder.job.target_node_id, sizeof(author.target_node_id));
  memcpy(author.resource_id, builder.job.resource_id, sizeof(author.resource_id));
  author.epoch = builder.job.generation;
  author.sequence = claimed.sequence;
  author.precondition_epoch = builder.job.precondition_generation;
  author.issued_at_ms = 2500u;
  author.expires_at_ms = 6000u;
  author.principal_epoch = 3u;
  author.incarnation = 5u;
  author.certificate_serial = 11u;
  author.document = document;
  author.document_size = document_size;
  check_equal(mesh_control_intent_author_build_v1(&author, TEST_PRIVATE_KEY, frame, sizeof(frame),
                                                   &frame_size),
               MESH_CONTROL_OK);

  memset(&prepare_delivery, 0, sizeof(prepare_delivery));
  prepare_delivery.job_id = claimed.job_id;
  prepare_delivery.lease_generation = claimed.lease_generation;
  memcpy(prepare_delivery.message_id, author.message_id, sizeof(prepare_delivery.message_id));
  memcpy(prepare_delivery.resource_digest, author.resource_id,
         sizeof(prepare_delivery.resource_digest));
  prepare_delivery.signed_frame = frame;
  prepare_delivery.signed_frame_size = frame_size;
  prepare_delivery.issued_at_ms = author.issued_at_ms;
  prepare_delivery.expires_at_ms = author.expires_at_ms;
  prepare_delivery.created_at_ms = 2501u;
  check_equal(
      mesh_product_controller_store_prepare_delivery_v2(&store, &prepare_delivery, &delivery),
      MESH_PRODUCT_STORE_OK);
  check_equal(delivery.state, MESH_PRODUCT_DELIVERY_PREPARED_V2);
  check_equal(delivery.signed_frame_size, frame_size);
  check_equal(mesh_product_controller_store_get_job_delivery_frame_v2(
                   &store, claimed.job_id, recovered, sizeof(recovered), &recovered_size, &delivery),
               MESH_PRODUCT_STORE_OK);
  check_equal(recovered_size, frame_size);
  check_equal(recovered, frame, frame_size);

  mesh_product_controller_store_close_v1(&store);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);
  memset(recovered, 0, sizeof(recovered));
  check_equal(mesh_product_controller_store_get_delivery_frame_v2(&store, author.message_id,
                                                                   recovered, sizeof(recovered),
                                                                   &recovered_size, &delivery),
               MESH_PRODUCT_STORE_OK);
  check_equal(recovered, frame, frame_size);
  check_equal(
      mesh_product_controller_store_prepare_delivery_v2(&store, &prepare_delivery, &delivery),
      MESH_PRODUCT_STORE_OK);

  memcpy(correct_digest, delivery.signed_frame_digest, sizeof(correct_digest));
  memcpy(wrong_digest, correct_digest, sizeof(wrong_digest));
  wrong_digest[0] ^= 0xffu;
  check_equal(
      mesh_product_controller_store_mark_delivery_outbox_durable_v2(
          &store, author.message_id, wrong_digest, claimed.lease_generation, 3000u, &delivery),
      MESH_PRODUCT_STORE_CONFLICT);
  check_equal(
      mesh_product_controller_store_mark_delivery_outbox_durable_v2(
          &store, author.message_id, correct_digest, claimed.lease_generation, 3000u, &delivery),
      MESH_PRODUCT_STORE_OK);
  check_equal(delivery.state, MESH_PRODUCT_DELIVERY_OUTBOX_DURABLE_V2);
  check_equal(
      mesh_product_controller_store_prepare_delivery_v2(&store, &prepare_delivery, &delivery),
      MESH_PRODUCT_STORE_CONFLICT);
  check_equal(mesh_product_controller_store_get_delivery_frame_v2(&store, author.message_id,
                                                                   recovered, sizeof(recovered),
                                                                   &recovered_size, &delivery),
               MESH_PRODUCT_STORE_CONFLICT);

  memset(&apply_receipt, 0, sizeof(apply_receipt));
  memcpy(apply_receipt.authenticated_node_id, author.target_node_id,
         sizeof(apply_receipt.authenticated_node_id));
  apply_receipt.receipt.flags = MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  apply_receipt.receipt.operation.state = MESH_CONTROL_OPERATION_ACCEPTED;
  apply_receipt.receipt.operation.resource_kind = author.resource_kind;
  apply_receipt.receipt.operation.action = author.action;
  memcpy(apply_receipt.receipt.operation.operation_id, author.message_id,
         sizeof(author.message_id));
  memcpy(apply_receipt.receipt.operation.message_id, author.message_id, sizeof(author.message_id));
  memcpy(apply_receipt.receipt.operation.request_id, author.request_id, sizeof(author.request_id));
  memcpy(apply_receipt.receipt.operation.resource_id, author.resource_id,
         sizeof(author.resource_id));
  apply_receipt.receipt.operation.desired_epoch = author.epoch;
  apply_receipt.receipt.durable_through_index = 10u;
  apply_receipt.receipt.state_generation = 3u;
  apply_receipt.receipt.checkpoint_base_index = 2u;
  apply_receipt.received_at_ms = 3500u;
  check_equal(
      mesh_product_controller_store_apply_receipt_v2(&store, &apply_receipt, &delivery, &operation),
      MESH_PRODUCT_STORE_OK);
  check_equal(delivery.state, MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2);
  check_equal(operation.cursor, 2u);
  check_equal(operation.state, MESH_CONTROL_OPERATION_ACCEPTED);
  check_equal(
      mesh_product_controller_store_apply_receipt_v2(&store, &apply_receipt, &delivery, &operation),
      MESH_PRODUCT_STORE_OK);
  check_equal(operation.cursor, 2u);
  apply_receipt.receipt.durable_through_index++;
  check_equal(
      mesh_product_controller_store_apply_receipt_v2(&store, &apply_receipt, &delivery, &operation),
      MESH_PRODUCT_STORE_CONFLICT);

  memset(&apply_observation, 0, sizeof(apply_observation));
  memcpy(apply_observation.authenticated_node_id, author.target_node_id,
         sizeof(apply_observation.authenticated_node_id));
  apply_observation.received_at_ms = 3600u;
  apply_observation.observation.kind =
      MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT;
  apply_observation.observation.value.provider.generation = 1u;
  apply_observation.observation.value.provider.observed_at_ms = 3550u;
  memcpy(apply_observation.observation.value.provider.provider_id,
         spec.provider_id, sizeof(spec.provider_id));
  apply_observation.observation.value.provider.runtime =
      MESH_CONTROL_FUNCTION_NATIVE;
  apply_observation.observation.value.provider.availability =
      MESH_CONTROL_PROVIDER_AVAILABLE_V1;
  apply_observation.observation.value.provider.capabilities = 0x15u;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, NULL, NULL),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_list_providers_v3(
                   &store, "production", 2u, providers, 2u,
                   &provider_count),
               MESH_PRODUCT_STORE_OK);
  check_equal(provider_count, 1u);
  check_equal(providers[0].node_id, author.target_node_id,
               sizeof(providers[0].node_id));
  check_equal(providers[0].provider_id, spec.provider_id,
               sizeof(providers[0].provider_id));
  apply_observation.observation.value.provider.generation = 0u;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, NULL, NULL),
               MESH_PRODUCT_STORE_INVALID_ARG);
  apply_observation.observation.value.provider.generation = 1u;
  apply_observation.observation.value.provider.observed_at_ms = 3551u;
  apply_observation.received_at_ms = 3601u;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, NULL, NULL),
               MESH_PRODUCT_STORE_OK);
  apply_observation.observation.value.provider.observed_at_ms = 3550u;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, NULL, NULL),
               MESH_PRODUCT_STORE_FENCED);
  apply_observation.observation.value.provider.observed_at_ms = 3551u;
  apply_observation.observation.value.provider.capabilities ^= 1u;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, NULL, NULL),
               MESH_PRODUCT_STORE_CONFLICT);

  memset(&apply_observation, 0, sizeof(apply_observation));
  memcpy(apply_observation.authenticated_node_id, author.target_node_id,
         sizeof(apply_observation.authenticated_node_id));
  apply_observation.received_at_ms = 3700u;
  apply_observation.observation.kind =
      MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL;
  apply_observation.observation.value.terminal.generation = 1u;
  apply_observation.observation.value.terminal.observed_at_ms = 3650u;
  memcpy(apply_observation.observation.value.terminal.operation.operation_id,
         author.message_id, sizeof(author.message_id));
  memcpy(apply_observation.observation.value.terminal.operation.message_id,
         author.message_id, sizeof(author.message_id));
  memcpy(apply_observation.observation.value.terminal.operation.request_id,
         author.request_id, sizeof(author.request_id));
  memcpy(apply_observation.observation.value.terminal.operation.resource_id,
         author.resource_id, sizeof(author.resource_id));
  apply_observation.observation.value.terminal.operation.resource_kind =
      author.resource_kind;
  apply_observation.observation.value.terminal.operation.action = author.action;
  apply_observation.observation.value.terminal.operation.state =
      MESH_CONTROL_OPERATION_SUCCEEDED;
  apply_observation.observation.value.terminal.operation.desired_epoch =
      author.epoch;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, &terminal, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.state, MESH_CONTROL_OPERATION_SUCCEEDED);
  check_true(operation.terminal);
  check_equal(operation.cursor, 3u);
  check_equal(mesh_product_controller_store_get_function_status_v3(
                   &store, "production", "function-delivery-1", &terminal),
               MESH_PRODUCT_STORE_OK);
  check_equal(terminal.state, MESH_CONTROL_OPERATION_SUCCEEDED);
  check_equal(terminal.message_id, author.message_id,
               sizeof(terminal.message_id));
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, &terminal, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.cursor, 3u);
  apply_observation.observation.value.terminal.operation.state =
      MESH_CONTROL_OPERATION_FAILED;
  check_equal(mesh_product_controller_store_apply_observation_v3(
                   &store, &apply_observation, &terminal, &operation),
               MESH_PRODUCT_STORE_CONFLICT);

  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

static void test_migrates_v1_database_to_observation_schema_v3(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t config;
  sqlite3 *database = NULL;
  sqlite3_stmt *statement = NULL;
  int version = 0;
  int table_count = 0;
  char *path = tt_make_temp_file("mesh-product-store-migration", ".db");
  check_not_null(path);
  if (!path) return;
  cleanup_database(path);
  make_config(&config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &config),
               MESH_PRODUCT_STORE_OK);
  mesh_product_controller_store_close_v1(&store);
  check_equal(sqlite3_open_v2(path, &database,
                               SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
  check_equal(sqlite3_exec(database,
                            "DROP TABLE operation_deliveries;"
                            "DROP TABLE execution_observations;"
                            "DROP TABLE provider_observations;"
                            "PRAGMA user_version=1;",
                            NULL, NULL, NULL), SQLITE_OK);
  check_equal(sqlite3_close_v2(database), SQLITE_OK);
  database = NULL;

  check_equal(mesh_product_controller_store_open_v1(&store, &config),
               MESH_PRODUCT_STORE_OK);
  mesh_product_controller_store_close_v1(&store);
  check_equal(sqlite3_open_v2(path, &database,
                               SQLITE_OPEN_READONLY, NULL), SQLITE_OK);
  check_equal(sqlite3_prepare_v2(database, "PRAGMA user_version;", -1,
                                  &statement, NULL), SQLITE_OK);
  check_equal(sqlite3_step(statement), SQLITE_ROW);
  version = sqlite3_column_int(statement, 0);
  sqlite3_finalize(statement);
  statement = NULL;
  check_equal(version, 3);
  check_equal(sqlite3_prepare_v2(
                   database,
                   "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                   "AND name='operation_deliveries';",
                   -1, &statement, NULL), SQLITE_OK);
  check_equal(sqlite3_step(statement), SQLITE_ROW);
  table_count = sqlite3_column_int(statement, 0);
  check_equal(table_count, 1);
  sqlite3_finalize(statement);
  statement = NULL;
  check_equal(sqlite3_prepare_v2(
                   database,
                   "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                   "AND name IN ('provider_observations','execution_observations');",
                   -1, &statement, NULL), SQLITE_OK);
  check_equal(sqlite3_step(statement), SQLITE_ROW);
  table_count = sqlite3_column_int(statement, 0);
  check_equal(table_count, 2);
  sqlite3_finalize(statement);
  check_equal(sqlite3_close_v2(database), SQLITE_OK);
  cleanup_database(path);
  free(path);
}

static void test_hardening_deferral_prepared_receipt_and_migration_gate(void) {
  static const char REQUEST_A[] = "018f1f9a-7b6c-7000-8000-000000000031";
  static const char REQUEST_B[] = "018f1f9a-7b6c-7000-8000-000000000032";
  static const char REQUEST_C[] = "018f1f9a-7b6c-7000-8000-000000000033";
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t config;
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_store_prepare_delivery_v2_t prepare_delivery;
  mesh_product_store_apply_receipt_v2_t apply_receipt;
  mesh_product_store_apply_observation_v3_t apply_observation;
  mesh_product_delivery_view_v2_t delivery;
  mesh_product_operation_view_v1_t operation;
  mesh_product_job_view_v1_t job_a;
  mesh_product_job_view_v1_t job_b;
  mesh_control_function_spec_v1_t spec;
  mesh_control_intent_author_request_v1_t author;
  delivery_job_builder_v2_t builder;
  job_builder_capture_v1_t capture = {0};
  uuid_t request_uuid;
  sqlite3 *database = NULL;
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t job_payload[MESH_PRODUCT_INTENT_JOB_MAX_SIZE_V1];
  uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t document_size;
  size_t frame_size = 0u;
  char *path = tt_make_temp_file("mesh-product-store-hardening", ".db");
  check_not_null(path);
  if (!path)
    return;
  cleanup_database(path);
  make_config(&config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_OK);

  make_mutation(&mutation, &capture, REQUEST_A, "operation-defer-1", "network-a", 1u, "{}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  make_mutation(&mutation, &capture, REQUEST_B, "operation-defer-2", "network-b", 1u, "{}");
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);

  check_equal(mesh_product_controller_store_claim_job_v1(&store, 1000u, 500u, job_payload,
                                                          sizeof(job_payload), &job_a),
               MESH_PRODUCT_STORE_OK);
  check_equal(job_a.operation_id, "operation-defer-1");
  check_equal(mesh_product_controller_store_release_job_after_v1(
                   &store, job_a.job_id, job_a.lease_generation, 5000u),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 1100u, 500u, job_payload,
                                                          sizeof(job_payload), &job_b),
               MESH_PRODUCT_STORE_OK);
  check_equal(job_b.operation_id, "operation-defer-2");
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, job_b.job_id, job_b.lease_generation, 1150u),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 5000u, 500u, job_payload,
                                                          sizeof(job_payload), &job_a),
               MESH_PRODUCT_STORE_OK);
  check_equal(job_a.operation_id, "operation-defer-1");
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, job_a.job_id, job_a.lease_generation, 5050u),
               MESH_PRODUCT_STORE_OK);

  document_size = make_delivery_function_document(&spec, document, sizeof(document));
  memset(&builder, 0, sizeof(builder));
  builder.job.action = MESH_CONTROL_DESIRED_APPLY;
  builder.job.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  check_equal(uuid_parse_text(REQUEST_C, request_uuid), 0);
  memcpy(builder.job.request_id, request_uuid, sizeof(builder.job.request_id));
  memset(builder.job.mesh_id, 0x43, sizeof(builder.job.mesh_id));
  memset(builder.job.target_node_id, 0x46, sizeof(builder.job.target_node_id));
  memcpy(builder.job.resource_id, spec.function_id, sizeof(builder.job.resource_id));
  builder.job.generation = spec.generation;
  builder.job.document = document;
  builder.job.document_size = document_size;
  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = "production";
  mutation.request_id = REQUEST_C;
  mutation.operation_id = "operation-prepared-receipt";
  mutation.actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  mutation.action = MESH_CONTROL_DESIRED_APPLY;
  mutation.resource_id = "function-prepared-1";
  memcpy(mutation.resource_digest, spec.function_id, sizeof(mutation.resource_digest));
  mutation.generation = spec.generation;
  mutation.document = document;
  mutation.document_size = document_size;
  memcpy(mutation.target_node_id, builder.job.target_node_id, sizeof(mutation.target_node_id));
  mutation.created_at_ms = 6000u;
  mutation.build_job = build_delivery_job_v2;
  mutation.build_job_context = &builder;
  check_equal(mesh_product_controller_store_commit_v1(&store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_controller_store_claim_job_v1(&store, 6100u, 5000u, job_payload,
                                                          sizeof(job_payload), &job_a),
               MESH_PRODUCT_STORE_OK);

  memset(&author, 0, sizeof(author));
  author.action = builder.job.action;
  author.resource_kind = builder.job.resource_kind;
  memset(author.message_id, 0x71, sizeof(author.message_id));
  memcpy(author.request_id, builder.job.request_id, sizeof(author.request_id));
  memcpy(author.mesh_id, builder.job.mesh_id, sizeof(author.mesh_id));
  memset(author.origin_node_id, 0x44, sizeof(author.origin_node_id));
  memset(author.session_id, 0x45, sizeof(author.session_id));
  memcpy(author.target_node_id, builder.job.target_node_id, sizeof(author.target_node_id));
  memcpy(author.resource_id, builder.job.resource_id, sizeof(author.resource_id));
  author.epoch = builder.job.generation;
  author.sequence = job_a.sequence;
  author.precondition_epoch = builder.job.precondition_generation;
  author.issued_at_ms = 6200u;
  author.expires_at_ms = 9000u;
  author.principal_epoch = 3u;
  author.incarnation = 5u;
  author.certificate_serial = 11u;
  author.document = document;
  author.document_size = document_size;
  check_equal(mesh_control_intent_author_build_v1(&author, TEST_PRIVATE_KEY, frame, sizeof(frame),
                                                   &frame_size),
               MESH_CONTROL_OK);
  memset(&prepare_delivery, 0, sizeof(prepare_delivery));
  prepare_delivery.job_id = job_a.job_id;
  prepare_delivery.lease_generation = job_a.lease_generation;
  memcpy(prepare_delivery.message_id, author.message_id, sizeof(prepare_delivery.message_id));
  memcpy(prepare_delivery.resource_digest, author.resource_id,
         sizeof(prepare_delivery.resource_digest));
  prepare_delivery.signed_frame = frame;
  prepare_delivery.signed_frame_size = frame_size;
  prepare_delivery.issued_at_ms = author.issued_at_ms;
  prepare_delivery.expires_at_ms = author.expires_at_ms;
  prepare_delivery.created_at_ms = 6201u;
  check_equal(
      mesh_product_controller_store_prepare_delivery_v2(&store, &prepare_delivery, &delivery),
      MESH_PRODUCT_STORE_OK);

  memset(&apply_receipt, 0, sizeof(apply_receipt));
  memcpy(apply_receipt.authenticated_node_id, author.target_node_id,
         sizeof(apply_receipt.authenticated_node_id));
  apply_receipt.receipt.flags = MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  apply_receipt.receipt.operation.state = MESH_CONTROL_OPERATION_ACCEPTED;
  apply_receipt.receipt.operation.resource_kind = author.resource_kind;
  apply_receipt.receipt.operation.action = author.action;
  memcpy(apply_receipt.receipt.operation.operation_id, author.message_id,
         sizeof(author.message_id));
  memcpy(apply_receipt.receipt.operation.message_id, author.message_id, sizeof(author.message_id));
  memcpy(apply_receipt.receipt.operation.request_id, author.request_id, sizeof(author.request_id));
  memcpy(apply_receipt.receipt.operation.resource_id, author.resource_id,
         sizeof(author.resource_id));
  apply_receipt.receipt.operation.desired_epoch = author.epoch;
  apply_receipt.receipt.durable_through_index = 1u;
  apply_receipt.receipt.state_generation = 1u;
  apply_receipt.received_at_ms = 1u;
  check_equal(
      mesh_product_controller_store_apply_receipt_v2(&store, &apply_receipt, &delivery, &operation),
      MESH_PRODUCT_STORE_OK);
  check_equal(delivery.state, MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2);

  memset(&apply_observation, 0, sizeof(apply_observation));
  memcpy(apply_observation.authenticated_node_id, author.target_node_id,
         sizeof(apply_observation.authenticated_node_id));
  apply_observation.received_at_ms = UINT64_MAX;
  apply_observation.observation.kind = MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT;
  apply_observation.observation.value.provider.generation = 1u;
  apply_observation.observation.value.provider.observed_at_ms = 6500u;
  memcpy(apply_observation.observation.value.provider.provider_id, spec.provider_id,
         sizeof(spec.provider_id));
  apply_observation.observation.value.provider.runtime = MESH_CONTROL_FUNCTION_NATIVE;
  apply_observation.observation.value.provider.availability = MESH_CONTROL_PROVIDER_AVAILABLE_V1;
  check_equal(mesh_product_controller_store_apply_observation_v3(&store, &apply_observation, NULL,
                                                                  NULL),
               MESH_PRODUCT_STORE_INVALID_ARG);

  mesh_product_controller_store_close_v1(&store);
  check_equal(sqlite3_open_v2(path, &database, SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
  check_equal(sqlite3_exec(database,
                            "UPDATE intent_jobs SET state=2 WHERE job_id=1;"
                            "DROP TABLE operation_deliveries;"
                            "DROP TABLE execution_observations;"
                            "DROP TABLE provider_observations;"
                            "PRAGMA user_version=1;",
                            NULL, NULL, NULL),
               SQLITE_OK);
  check_equal(sqlite3_close_v2(database), SQLITE_OK);
  check_equal(mesh_product_controller_store_open_v1(&store, &config), MESH_PRODUCT_STORE_CONFLICT);
  cleanup_database(path);
  free(path);
}

spec("Product Controller authoritative store") {
  describe("atomic desired-state and durable job ownership") {
    it("commits, replays and fences durable jobs across restart") {
      test_atomic_commit_replay_persistence_and_job_fencing();
    }
    it("enforces hard capacities and rejects invalid mutations") {
      test_capacity_and_invalid_input_fail_closed();
    }
    it("binds durable delivery, receipt and terminal observations") {
      test_delivery_barrier_replays_exact_frame_and_binds_receipt();
    }
    it("migrates a V1 database through the observation schema without data rewrite") {
      test_migrates_v1_database_to_observation_schema_v3();
    }
    it("defers offline jobs, promotes PREPARED receipts and gates claimed V1 migrations") {
      test_hardening_deferral_prepared_receipt_and_migration_gate();
    }
  }
}
