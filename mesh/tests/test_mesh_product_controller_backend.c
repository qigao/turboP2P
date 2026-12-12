#include "mesh_product_controller_backend.h"
#include "mesh_control_document.h"
#include "mesh_mgmt_wire.h"
#include "mesh_product_intent_job.h"
#include "tinytest.h"

#include <core/clock.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char TEST_CERTIFICATE[] =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char TEST_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000021";
static const char TEST_CANCEL_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000022";
static const char TEST_RESOURCE_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000023";
static const char TEST_STOP_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000024";
static const char TEST_DELETE_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000025";
static const char TEST_NETWORK_REQUEST[] =
    "018f1f9a-7b6c-7000-8000-000000000026";

typedef struct {
  size_t calls;
} authorization_capture_v1_t;

typedef struct {
  mesh_product_controller_backend_v1_t *backend;
  mesh_control_result_t result;
  uint8_t done;
} watch_timeout_capture_v1_t;

static void watch_timeout_task(watch_timeout_capture_v1_t *capture) {
  char output[1024];
  size_t output_size = 0u;
  uint64_t cursor = 2u;
  uint8_t terminal = 0u;
  capture->result = mesh_product_controller_backend_watch_v1(
      capture->backend, "production", "operation-21", 2u,
      monotonic_ms() + 25u, output, sizeof(output), &output_size,
      &cursor, &terminal);
  capture->done = 1u;
}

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
  config->max_job_lease_ms = 10000u;
}

static mesh_product_store_result_v1_t build_job(
    void *context, uint64_t sequence, uint64_t previous_generation,
    uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  int written;
  (void)context;
  (void)previous_generation;
  written = snprintf((char *)output, output_capacity, "intent:%llu",
                     (unsigned long long)sequence);
  if (written <= 0 || (size_t)written >= output_capacity)
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  *out_size = (size_t)written;
  return MESH_PRODUCT_STORE_OK;
}

static mesh_control_result_t authorize(
    void *context, const char *peer_certificate_sha256, const char *mesh,
    mesh_product_query_kind_v1_t query_kind) {
  authorization_capture_v1_t *capture =
      (authorization_capture_v1_t *)context;
  if (!capture || strcmp(peer_certificate_sha256, TEST_CERTIFICATE) != 0 ||
      strcmp(mesh, "production") != 0 || query_kind == 0)
    return MESH_CONTROL_UNAUTHORIZED;
  capture->calls += 1u;
  return MESH_CONTROL_OK;
}

static uint64_t test_realtime_ms(void *context) {
  (void)context;
  return 2000u;
}

static mesh_control_result_t resolve_mesh(
    void *context, const char *mesh,
    uint8_t out_mesh_id[MESH_CONTROL_DIGEST_SIZE]) {
  (void)context;
  if (!mesh || strcmp(mesh, "production") != 0 || !out_mesh_id)
    return MESH_CONTROL_EMPTY;
  memset(out_mesh_id, 0x22, MESH_CONTROL_DIGEST_SIZE);
  return MESH_CONTROL_OK;
}

static void encode_hex(const uint8_t *input, size_t input_size, char *output,
                       size_t output_capacity) {
  static const char HEX[] = "0123456789abcdef";
  size_t index;
  check_true(output_capacity >= input_size * 2u + 1u);
  if (output_capacity < input_size * 2u + 1u) return;
  for (index = 0u; index < input_size; ++index) {
    output[index * 2u] = HEX[input[index] >> 4u];
    output[index * 2u + 1u] = HEX[input[index] & 0x0fu];
  }
  output[input_size * 2u] = '\0';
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

static size_t make_network_document(uint8_t *output, size_t capacity) {
  mesh_control_network_document_v1_t document;
  size_t output_size = 0u;
  memset(&document, 0, sizeof(document));
  document.schema_version = MESH_CONTROL_SCHEMA_V1;
  document.lifecycle = MESH_CONTROL_NETWORK_ACTIVE_V1;
  document.attach_mode = MESH_CONTROL_NETWORK_USERSPACE_V1;
  memset(document.network_uid, 0x45, sizeof(document.network_uid));
  memset(document.mesh_id, 0x22, sizeof(document.mesh_id));
  memset(document.managed_node_id, 0x46,
         sizeof(document.managed_node_id));
  document.generation = 1u;
  document.policy_epoch = 1u;
  document.route_epoch = 1u;
  document.key_epoch = 1u;
  document.ipv4_address = 0x0a640001u;
  document.ipv4_prefix = 24u;
  document.mtu = 1280u;
  memcpy(document.name, "backbone", sizeof("backbone"));
  memset(document.policy_digest, 0x47, sizeof(document.policy_digest));
  memset(document.address_pool_digest, 0x48,
         sizeof(document.address_pool_digest));
  memset(document.dns_digest, 0x49, sizeof(document.dns_digest));
  memcpy(document.membership_ticket, "MTK1", 4u);
  mesh_mgmt_wire_write_u16(document.membership_ticket + 4u, 1u);
  mesh_mgmt_wire_write_u16(document.membership_ticket + 6u,
                           MESH_CONTROL_NETWORK_TICKET_SIZE_V1);
  memcpy(document.membership_ticket + 8u, document.mesh_id,
         sizeof(document.mesh_id));
  memcpy(document.membership_ticket + 40u, document.network_uid,
         sizeof(document.network_uid));
  memcpy(document.membership_ticket + 72u, document.managed_node_id,
         sizeof(document.managed_node_id));
  mesh_mgmt_wire_write_u64(document.membership_ticket + 136u,
                           document.generation);
  mesh_mgmt_wire_write_u64(document.membership_ticket + 152u,
                           document.key_epoch);
  mesh_mgmt_wire_write_u64(document.membership_ticket + 160u,
                           document.policy_epoch);
  mesh_mgmt_wire_write_u32(document.membership_ticket + 168u,
                           document.ipv4_address);
  document.membership_ticket[172u] = document.ipv4_prefix;
  document.membership_ticket[236u] = 1u;
  check_equal(mesh_control_network_document_encode_v1(
                   &document, output, capacity, &output_size),
               MESH_CONTROL_OK);
  return output_size;
}

static void seed_operation(mesh_product_controller_store_v1_t *store) {
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_operation_view_v1_t operation;
  static const char document[] = "{\"generation\":1}";
  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = "production";
  mutation.request_id = TEST_REQUEST;
  mutation.operation_id = "operation-21";
  mutation.actor_certificate_sha256 = TEST_CERTIFICATE;
  mutation.resource_kind = MESH_CONTROL_RESOURCE_NETWORK;
  mutation.action = MESH_CONTROL_DESIRED_APPLY;
  mutation.resource_id = "network-a";
  mutation.resource_digest[0] = 0x24u;
  mutation.generation = 1u;
  mutation.document = (const uint8_t *)document;
  mutation.document_size = sizeof(document) - 1u;
  mutation.target_node_id[0] = 0x42u;
  mutation.created_at_ms = 1000u;
  mutation.build_job = build_job;
  check_equal(mesh_product_controller_store_commit_v1(
                   store, &mutation, &operation),
               MESH_PRODUCT_STORE_OK);
}

static void test_iris_operations_use_the_authoritative_store(void) {
  mesh_product_controller_store_v1_t store = {0};
  mesh_product_controller_store_config_v1_t store_config;
  mesh_product_controller_backend_v1_t backend = {0};
  mesh_product_controller_backend_config_v1_t backend_config;
  mesh_product_controller_iris_v1_t iris = {0};
  mesh_product_controller_iris_config_v1_t iris_config;
  mesh_product_operation_view_v1_t operation;
  authorization_capture_v1_t authorization = {0};
  watch_timeout_capture_v1_t watch_timeout = {0};
  char output[4096] = {0};
  char resource_json[2048];
  char network_json[2048];
  char function_hex[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1 * 2u + 1u];
  char target_hex[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char network_hex[MESH_CONTROL_NETWORK_DOCUMENT_BASE_SIZE_V1 * 2u + 1u];
  uint8_t function_document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t network_document[MESH_CONTROL_NETWORK_DOCUMENT_BASE_SIZE_V1];
  uint8_t job_payload[1024];
  mesh_product_job_view_v1_t claimed_job;
  mesh_product_intent_job_v1_t decoded_job;
  size_t function_document_size;
  size_t network_document_size;
  size_t output_size = 0u;
  uint64_t cursor = 0u;
  uint8_t terminal = 0u;
  char *path = tt_make_temp_file("mesh-product-backend", ".db");
  static const char cancel_body[] = "{\"schema_version\":1}";
  static const char action_body[] = "{\"schema_version\":1}";

  check_not_null(path);
  if (!path) return;
  cleanup_database(path);
  make_store_config(&store_config, path);
  check_equal(mesh_product_controller_store_open_v1(&store, &store_config),
               MESH_PRODUCT_STORE_OK);
  seed_operation(&store);
  {
    mesh_product_store_apply_observation_v3_t apply;
    memset(&apply, 0, sizeof(apply));
    apply.authenticated_node_id[0] = 0x42u;
    apply.received_at_ms = 1100u;
    apply.observation.kind = MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT;
    apply.observation.value.provider.generation = 9u;
    apply.observation.value.provider.observed_at_ms = 1090u;
    memset(apply.observation.value.provider.provider_id, 0x39,
           sizeof(apply.observation.value.provider.provider_id));
    apply.observation.value.provider.runtime = MESH_CONTROL_FUNCTION_NATIVE;
    apply.observation.value.provider.availability =
        MESH_CONTROL_PROVIDER_AVAILABLE_V1;
    apply.observation.value.provider.capabilities = 3u;
    check_equal(mesh_product_controller_store_apply_observation_v3(
                     &store, &apply, NULL, NULL),
                 MESH_PRODUCT_STORE_OK);
  }
  memset(&backend_config, 0, sizeof(backend_config));
  backend_config.store = &store;
  backend_config.authorize = authorize;
  backend_config.authorize_context = &authorization;
  backend_config.realtime_ms = test_realtime_ms;
  backend_config.resolve_mesh = resolve_mesh;
  backend_config.max_list_items = 8u;
  backend_config.watch_poll_ms = 10u;
  check_equal(mesh_product_controller_backend_init_v1(
                   &backend, &backend_config),
               MESH_CONTROL_OK);

  memset(&iris_config, 0, sizeof(iris_config));
  iris_config.authorize = mesh_product_controller_backend_authorize_v1;
  iris_config.query = mesh_product_controller_backend_query_v1;
  iris_config.operation = mesh_product_controller_backend_operation_v1;
  iris_config.resource = mesh_product_controller_backend_resource_v1;
  iris_config.network = mesh_product_controller_backend_network_v1;
  iris_config.watch = mesh_product_controller_backend_watch_v1;
  iris_config.context = &backend;
  iris_config.max_response_bytes = sizeof(output);
  iris_config.max_page_items = 8u;
  iris_config.max_operation_request_bytes = 1024u;
  iris_config.operation_timeout_ms = 1000u;
  iris_config.max_resource_request_bytes = 4096u;
  iris_config.resource_timeout_ms = 1000u;
  iris_config.max_network_request_bytes = 4096u;
  iris_config.network_timeout_ms = 1000u;
  iris_config.max_watch_event_bytes = 1024u;
  iris_config.max_watch_events = 8u;
  iris_config.watch_timeout_ms = 1000u;
  check_equal(mesh_product_controller_iris_init_v1(&iris, &iris_config),
              MESH_CONTROL_OK);

  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE,
                   MESH_PRODUCT_QUERY_OPERATION_GET, "production",
                   "operation-21", 0u, output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"operation_id\":\"operation-21\""));
  check_not_null(strstr(output, "\"state\":\"accepted\""));

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE,
                   MESH_PRODUCT_QUERY_OPERATIONS_LIST, "production", NULL,
                   8u, output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"count\":1"));

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE,
                   MESH_PRODUCT_QUERY_FUNCTION_CATALOG, "production", NULL,
                   8u, output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"generation\":9"));
  check_not_null(strstr(output, "\"providers\""));
  check_null(strstr(output, "\"resources\""));

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_operation_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_OPERATION_CANCEL, TEST_CANCEL_REQUEST,
                   "operation-21", cancel_body, sizeof(cancel_body) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"cancel_requested\":true"));
  check_not_null(strstr(output, "\"state\":\"interrupted\""));
  check_equal(mesh_product_controller_store_get_request_v1(
                   &store, "production", TEST_CANCEL_REQUEST, &operation),
               MESH_PRODUCT_STORE_OK);
  check_true(operation.terminal);

  function_document_size = make_function_document(
      function_document, sizeof(function_document));
  memset(target_node_id, 0x46, sizeof(target_node_id));
  encode_hex(function_document, function_document_size, function_hex,
             sizeof(function_hex));
  encode_hex(target_node_id, sizeof(target_node_id), target_hex,
             sizeof(target_hex));
  check_true(snprintf(
                 resource_json, sizeof(resource_json),
                 "{\"schema_version\":1,\"resource_id\":\"edge-cache\","
                 "\"target_node_id\":\"%s\",\"generation\":7,"
                 "\"document_hex\":\"%s\"}",
                 target_hex, function_hex) > 0);
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_PLAN, TEST_RESOURCE_REQUEST,
                   NULL, resource_json, strlen(resource_json), output,
                   sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"valid\":true"));
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_APPLY, TEST_RESOURCE_REQUEST,
                   NULL, resource_json, strlen(resource_json), output,
                   sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"resource_id\":\"edge-cache\""));
  check_not_null(strstr(output, "\"state\":\"accepted\""));
  check_equal(mesh_product_controller_store_get_request_v1(
                   &store, "production", TEST_RESOURCE_REQUEST, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.resource_kind, MESH_CONTROL_RESOURCE_FUNCTION);
  check_equal(operation.generation, 7u);
  check_equal(mesh_product_controller_store_claim_job_v1(
                   &store, 3000u, 1000u, job_payload, sizeof(job_payload),
                   &claimed_job),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_intent_job_decode_v1(
                   job_payload, claimed_job.payload_size, &decoded_job),
               MESH_CONTROL_OK);
  check_equal(decoded_job.sequence, operation.sequence);
  check_equal(decoded_job.generation, 7u);
  check_equal(decoded_job.precondition_generation, 0u);
  check_equal(decoded_job.mesh_id[0], 0x22u);
  check_equal(decoded_job.target_node_id[0], 0x46u);
  check_equal(decoded_job.resource_id[0], 0x31u);
  check_equal(decoded_job.document, function_document,
               function_document_size);
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, claimed_job.job_id, claimed_job.lease_generation,
                   3001u),
               MESH_PRODUCT_STORE_OK);

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_STOP, TEST_STOP_REQUEST,
                   "edge-cache", action_body, sizeof(action_body) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_equal(mesh_product_controller_store_get_request_v1(
                   &store, "production", TEST_STOP_REQUEST, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.generation, 8u);
  check_equal(mesh_product_controller_store_claim_job_v1(
                   &store, 4000u, 1000u, job_payload, sizeof(job_payload),
                   &claimed_job),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_intent_job_decode_v1(
                   job_payload, claimed_job.payload_size, &decoded_job),
               MESH_CONTROL_OK);
  check_equal(decoded_job.action, MESH_CONTROL_DESIRED_APPLY);
  check_equal(decoded_job.generation, 8u);
  check_equal(decoded_job.precondition_generation, 7u);
  {
    mesh_control_function_spec_v1_t stopped;
    check_equal(mesh_control_function_document_decode_v1(
                     decoded_job.document, decoded_job.document_size,
                     &stopped),
                 MESH_CONTROL_OK);
    check_equal(stopped.desired_state, MESH_CONTROL_FUNCTION_STOPPED);
    check_equal(stopped.generation, 8u);
  }
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, claimed_job.job_id, claimed_job.lease_generation,
                   4001u),
               MESH_PRODUCT_STORE_OK);

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_DELETE, TEST_DELETE_REQUEST,
                   "edge-cache", action_body, sizeof(action_body) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_equal(mesh_product_controller_store_get_request_v1(
                   &store, "production", TEST_DELETE_REQUEST, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.generation, 9u);
  check_equal(mesh_product_controller_store_claim_job_v1(
                   &store, 5000u, 1000u, job_payload, sizeof(job_payload),
                   &claimed_job),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_intent_job_decode_v1(
                   job_payload, claimed_job.payload_size, &decoded_job),
               MESH_CONTROL_OK);
  check_equal(decoded_job.action, MESH_CONTROL_DESIRED_DELETE);
  check_equal(decoded_job.generation, 9u);
  check_equal(decoded_job.precondition_generation, 8u);
  check_true(decoded_job.document == NULL);
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, claimed_job.job_id, claimed_job.lease_generation,
                   5001u),
               MESH_PRODUCT_STORE_OK);

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_STOP, TEST_STOP_REQUEST,
                   "edge-cache", action_body, sizeof(action_body) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"generation\":8"));
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_resource_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_FUNCTION_DELETE, TEST_DELETE_REQUEST,
                   "edge-cache", action_body, sizeof(action_body) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"generation\":9"));

  network_document_size = make_network_document(
      network_document, sizeof(network_document));
  encode_hex(network_document, network_document_size, network_hex,
             sizeof(network_hex));
  check_true(snprintf(
                 network_json, sizeof(network_json),
                 "{\"schema_version\":1,\"resource_id\":\"backbone\","
                 "\"target_node_id\":\"%s\",\"generation\":1,"
                 "\"document_hex\":\"%s\"}",
                 target_hex, network_hex) > 0);
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_network_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_NETWORK_PLAN, TEST_NETWORK_REQUEST,
                   NULL, network_json, strlen(network_json), output,
                   sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"resource_kind\":\"network\""));
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_network_json_v1(
                   &iris, TEST_CERTIFICATE, "production",
                   MESH_PRODUCT_QUERY_NETWORK_APPLY, TEST_NETWORK_REQUEST,
                   NULL, network_json, strlen(network_json), output,
                   sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_equal(mesh_product_controller_store_get_request_v1(
                   &store, "production", TEST_NETWORK_REQUEST, &operation),
               MESH_PRODUCT_STORE_OK);
  check_equal(operation.resource_kind, MESH_CONTROL_RESOURCE_NETWORK);
  check_equal(operation.generation, 1u);
  check_equal(mesh_product_controller_store_claim_job_v1(
                   &store, 6000u, 1000u, job_payload, sizeof(job_payload),
                   &claimed_job),
               MESH_PRODUCT_STORE_OK);
  check_equal(mesh_product_intent_job_decode_v1(
                   job_payload, claimed_job.payload_size, &decoded_job),
               MESH_CONTROL_OK);
  check_equal(decoded_job.resource_kind, MESH_CONTROL_RESOURCE_NETWORK);
  check_equal(decoded_job.generation, 1u);
  check_equal(decoded_job.precondition_generation, 0u);
  check_equal(decoded_job.document, network_document,
               network_document_size);
  check_equal(mesh_product_controller_store_complete_job_v1(
                   &store, claimed_job.job_id, claimed_job.lease_generation,
                   6001u),
               MESH_PRODUCT_STORE_OK);

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE, MESH_PRODUCT_QUERY_NETWORK_GET,
                   "production", "backbone", 0u, output, sizeof(output),
                   &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"resource_id\":\"backbone\""));
  check_not_null(strstr(output, "\"document_hex\":\"54434e31"));
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE,
                   MESH_PRODUCT_QUERY_NETWORKS_LIST, "production", NULL, 8u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"count\":2"));
  check_not_null(strstr(output, "\"resource_id\":\"backbone\""));
  check_not_null(strstr(output, "\"resource_id\":\"network-a\""));
  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_query_v1(
                   &iris, TEST_CERTIFICATE, MESH_PRODUCT_QUERY_FUNCTION_GET,
                   "production", "edge-cache", 0u, output, sizeof(output),
                   &output_size),
               MESH_CONTROL_OK);
  output[output_size] = '\0';
  check_not_null(strstr(output, "\"deleted\":true"));
  check_not_null(strstr(output, "\"document_hex\":\"\""));

  memset(output, 0, sizeof(output));
  check_equal(mesh_product_controller_iris_watch_event_v1(
                   &iris, TEST_CERTIFICATE, "production", "operation-21", 1u,
                   monotonic_ms() + 1000u, output, sizeof(output),
                   &output_size, &cursor, &terminal),
               MESH_CONTROL_OK);
  check_equal(cursor, 2u);
  check_true(terminal);
  check_equal(authorization.calls, 16u);

  watch_timeout.backend = &backend;
  watch_timeout_task(&watch_timeout);
  check_true(watch_timeout.done);
  check_equal(watch_timeout.result, MESH_CONTROL_TIMEOUT);

  mesh_product_controller_iris_destroy_v1(&iris);
  mesh_product_controller_backend_destroy_v1(&backend);
  mesh_product_controller_store_close_v1(&store);
  cleanup_database(path);
  free(path);
}

spec("Product Controller store backend") {
  describe("Iris operation integration") {
    it("queries, cancels and watches the authoritative operation journal") {
      test_iris_operations_use_the_authoritative_store();
    }
  }
}
