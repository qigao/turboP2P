#include "mesh_control_document.h"
#include "mesh_control_mmp.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_product_controller_service.h"
#include "tinytest.h"

#include <threads/threads.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_NOW_MS UINT64_C(1786690000000)

static const char TEST_CERTIFICATE[] =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char TEST_MUTATION_REQUEST_ID[] = "018f1f9a-7b6c-7000-8000-000000000091";
static const uint8_t TEST_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

typedef struct {
  char ca[SALTS_FS_MAX_PATH];
  char server_cert[SALTS_FS_MAX_PATH];
  char server_key[SALTS_FS_MAX_PATH];
  char client_cert[SALTS_FS_MAX_PATH];
} test_paths_v1_t;

typedef struct {
  mesh_product_controller_service_v1_t *service;
  char output[256];
  size_t output_size;
  mesh_control_result_t result;
  atomic_bool done;
} query_task_v1_t;

typedef struct {
  mesh_product_controller_service_v1_t *service;
  const char *document;
  size_t document_size;
  char output[512];
  size_t output_size;
  mesh_control_result_t result;
  atomic_bool done;
} mutation_task_v1_t;

typedef struct {
  atomic_uint_fast64_t query_count;
  atomic_uint_fast64_t query_delay_ms;
  uint64_t plan_count;
} service_fixture_v1_t;

static uint64_t test_now(void *context) {
  (void)context;
  return TEST_NOW_MS;
}

static int test_random(void *context, uint8_t *output, size_t output_size) {
  (void)context;
  memset(output, 0x71, output_size);
  return 0;
}

static void fill_bytes(uint8_t *output, size_t size, uint8_t seed) {
  size_t index;
  for (index = 0u; index < size; ++index)
    output[index] = (uint8_t)(seed + index);
}

static size_t make_agent_hello(
    const mesh_control_controller_runtime_identity_config_v1_t *identity,
    const mesh_certificate_leaf_v1_t *certificate,
    const uint8_t session_id[MESH_CONTROL_ID_SIZE], uint64_t request_token,
    uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  mesh_control_agent_sync_message_v1_t message;
  mesh_control_agent_sync_hello_v1_t hello;
  uint8_t payload[MESH_CONTROL_AGENT_SYNC_HELLO_PAYLOAD_SIZE_V1];
  size_t payload_size = 0u;
  size_t output_size = 0u;
  memset(&message, 0, sizeof(message));
  memset(&hello, 0, sizeof(hello));
  message.kind = MESH_CONTROL_AGENT_SYNC_HELLO;
  memcpy(message.node_id, identity->node_id, sizeof(message.node_id));
  memcpy(message.session_id, session_id, sizeof(message.session_id));
  message.request_token = request_token;
  message.sent_at_ms = TEST_NOW_MS;
  message.payload = payload;
  message.payload_size = sizeof(payload);
  hello.certificate_serial = certificate->serial;
  hello.not_before_ms = TEST_NOW_MS - 10u;
  hello.expires_at_ms = TEST_NOW_MS + 1000u;
  fill_bytes(hello.nonce, sizeof(hello.nonce), 0x90u);
  memcpy(hello.tls_certificate_sha256, certificate->certificate_sha256,
         sizeof(hello.tls_certificate_sha256));
  memcpy(hello.management_public_key, identity->management_public_key,
         sizeof(hello.management_public_key));
  check_equal(mesh_control_agent_sync_hello_sign_v1(
                  &message, TEST_PRIVATE_KEY, &hello),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(mesh_control_agent_sync_hello_encode_v1(
                  &hello, payload, sizeof(payload), &payload_size),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(payload_size, sizeof(payload));
  check_equal(mesh_control_agent_sync_encode_v1(
                  &message, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                  &output_size),
              MESH_CONTROL_AGENT_SYNC_OK);
  return output_size;
}

static size_t make_agent_sync(
    mesh_control_agent_sync_kind_v1_t kind,
    const mesh_control_controller_runtime_identity_config_v1_t *identity,
    const uint8_t session_id[MESH_CONTROL_ID_SIZE], uint64_t session_generation,
    uint64_t request_token, uint64_t lease_generation,
    const uint8_t message_id[MESH_CONTROL_ID_SIZE], const uint8_t *payload,
    size_t payload_size, uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  mesh_control_agent_sync_message_v1_t message;
  size_t output_size = 0u;
  memset(&message, 0, sizeof(message));
  message.kind = kind;
  memcpy(message.node_id, identity->node_id, sizeof(message.node_id));
  memcpy(message.session_id, session_id, sizeof(message.session_id));
  message.session_generation = session_generation;
  message.request_token = request_token;
  message.lease_generation = lease_generation;
  message.sent_at_ms = TEST_NOW_MS;
  if (message_id)
    memcpy(message.message_id, message_id, sizeof(message.message_id));
  message.payload = payload;
  message.payload_size = payload_size;
  check_equal(mesh_control_agent_sync_encode_v1(
                  &message, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                  &output_size),
              MESH_CONTROL_AGENT_SYNC_OK);
  return output_size;
}

static mesh_control_result_t await_service_response(
    mesh_product_controller_service_v1_t *service, uint8_t *output,
    size_t *out_size) {
  size_t attempt;
  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    mesh_control_result_t result =
        mesh_product_controller_service_poll_v1(service, &progress);
    if (result != MESH_CONTROL_OK &&
        result != MESH_CONTROL_RESOURCE_EXHAUSTED)
      return result;
    result = mesh_control_controller_session_try_take_response_v1(
        &service->controller.session, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
        out_size);
    if (result != MESH_CONTROL_EMPTY)
      return result;
    if (progress == 0u)
      sleep_ms(1u);
  }
  return MESH_CONTROL_TIMEOUT;
}

static void cert_path(char output[SALTS_FS_MAX_PATH], const char *name) {
  (void)snprintf(output, SALTS_FS_MAX_PATH, "%s/%s", MESH_TEST_CERTIFICATE_DIR, name);
}

static void make_paths(test_paths_v1_t *paths) {
  cert_path(paths->ca, "ca.pem");
  cert_path(paths->server_cert, "server-current-cert.pem");
  cert_path(paths->server_key, "server-current-key.pem");
  cert_path(paths->client_cert, "client-current-cert.pem");
}

static void cleanup_database(const char *path) {
  char sidecar[1024];
  (void)remove(path);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
  (void)remove(sidecar);
  (void)snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
  (void)remove(sidecar);
}

static void cleanup_outbox(const char *path) {
  char sidecar[1024];
  (void)remove(path);
  (void)snprintf(sidecar, sizeof(sidecar), "%s.lock", path);
  (void)remove(sidecar);
  (void)snprintf(sidecar, sizeof(sidecar), "%s.tmp", path);
  (void)remove(sidecar);
}

static mesh_control_result_t authorize_all(void *context, const char *peer_certificate_sha256,
                                           const char *mesh,
                                           mesh_product_query_kind_v1_t query_kind) {
  (void)context;
  (void)query_kind;
  return peer_certificate_sha256 && mesh ? MESH_CONTROL_OK : MESH_CONTROL_INVALID_ARG;
}

static mesh_control_result_t domain_query(void *context, mesh_product_query_kind_v1_t query_kind,
                                          const char *mesh, const char *resource_id,
                                          uint32_t page_limit, char *output, size_t output_capacity,
                                          size_t *out_size) {
  static const char body[] = "{\"generation\":1,\"items\":[],\"next_cursor\":null}";
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  (void)resource_id;
  if (query_kind != MESH_PRODUCT_QUERY_NODES_LIST || !mesh || page_limit == 0u)
    return MESH_CONTROL_INVALID_ARG;
  atomic_fetch_add_explicit(&fixture->query_count, 1u, memory_order_relaxed);
  sleep_ms((uint32_t)atomic_load_explicit(&fixture->query_delay_ms, memory_order_relaxed));
  *out_size = sizeof(body) - 1u;
  if (*out_size > output_capacity)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memcpy(output, body, *out_size);
  return MESH_CONTROL_OK;
}

static mesh_control_result_t resolve_mesh(void *context, const char *mesh,
                                          uint8_t out_mesh_id[MESH_CONTROL_DIGEST_SIZE]) {
  (void)context;
  if (!mesh || strcmp(mesh, "production") != 0)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_mesh_id, 0x22, MESH_CONTROL_DIGEST_SIZE);
  return MESH_CONTROL_OK;
}

static mesh_control_result_t plan_placement(void *context, const char *mesh,
                                            const mesh_product_placement_plan_v1_t *request,
                                            char *output, size_t output_capacity,
                                            size_t *out_size) {
  static const char body[] = "{\"inventory_generation\":1,\"target_count\":0}";
  service_fixture_v1_t *fixture = (service_fixture_v1_t *)context;
  if (!mesh || !request || !request->selector_program)
    return MESH_CONTROL_INVALID_ARG;
  fixture->plan_count++;
  *out_size = sizeof(body) - 1u;
  if (*out_size > output_capacity)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memcpy(output, body, *out_size);
  return MESH_CONTROL_OK;
}

static void query_task(void *context) {
  query_task_v1_t *task = (query_task_v1_t *)context;
  task->result = mesh_product_controller_iris_query_v1(
      &task->service->api, TEST_CERTIFICATE, MESH_PRODUCT_QUERY_NODES_LIST, "production", NULL, 8u,
      task->output, sizeof(task->output), &task->output_size);
  atomic_store_explicit(&task->done, true, memory_order_release);
}

static void mutation_task(void *context) {
  mutation_task_v1_t *task = (mutation_task_v1_t *)context;
  task->result = mesh_product_controller_iris_resource_json_v1(
      &task->service->api, TEST_CERTIFICATE, "production", MESH_PRODUCT_QUERY_FUNCTION_APPLY,
      TEST_MUTATION_REQUEST_ID, NULL, task->document, task->document_size, task->output,
      sizeof(task->output), &task->output_size);
  atomic_store_explicit(&task->done, true, memory_order_release);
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
  spec.generation = 7u;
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

static void encode_hex(const uint8_t *input, size_t input_size, char *output,
                       size_t output_capacity) {
  static const char digits[] = "0123456789abcdef";
  size_t index;
  check_true(output_capacity >= input_size * 2u + 1u);
  if (output_capacity < input_size * 2u + 1u)
    return;
  for (index = 0u; index < input_size; ++index) {
    output[index * 2u] = digits[input[index] >> 4u];
    output[index * 2u + 1u] = digits[input[index] & 0x0fu];
  }
  output[input_size * 2u] = '\0';
}

static void configure(mesh_product_controller_service_config_v1_t *config,
                      mesh_control_controller_runtime_identity_config_v1_t *identity,
                      const test_paths_v1_t *paths, const char *outbox_path,
                      const char *database_path, service_fixture_v1_t *fixture) {
  size_t index;
  memset(config, 0, sizeof(*config));
  memset(identity, 0, sizeof(*identity));
  memset(identity->node_id, 0x41, sizeof(identity->node_id));
  check_equal(
      mesh_mgmt_ed25519_public_from_private(TEST_PRIVATE_KEY, identity->management_public_key),
      MESH_MGMT_CRYPTO_OK);
  identity->certificate.ca_file = paths->ca;
  identity->certificate.role = MESH_CERTIFICATE_ROLE_CLIENT_V1;
  identity->certificate.current.certificate_file = paths->client_cert;
  identity->certificate.certificate_only = 1u;
  identity->certificate.policy_generation = 1u;
  identity->certificate.now_ms = TEST_NOW_MS;
  identity->identity_policy_generation = 1u;

  config->controller.host = "127.0.0.1";
  config->controller.port = 0u;
  config->controller.server_certificate.ca_file = paths->ca;
  config->controller.server_certificate.role = MESH_CERTIFICATE_ROLE_SERVER_V1;
  config->controller.server_certificate.current.certificate_file = paths->server_cert;
  config->controller.server_certificate.current.private_key_file = paths->server_key;
  config->controller.server_certificate.policy_generation = 1u;
  config->controller.server_certificate.now_ms = TEST_NOW_MS;
  config->controller.agent_client_ca_file = paths->ca;
  config->controller.identities = identity;
  config->controller.identity_count = 1u;
  config->controller.identity_capacity = 2u;
  config->controller.now_ms = test_now;
  config->controller.session.outbox.path = outbox_path;
  config->controller.session.outbox.entry_capacity = 8u;
  config->controller.session.outbox.session_capacity = 4u;
  config->controller.session.outbox.byte_capacity = 256u * 1024u;
  config->controller.session.outbox.max_payload_size = MESH_CONTROL_AGENT_SYNC_MAX_PAYLOAD_V1;
  config->controller.session.outbox.max_claim_lease_ms = 2000u;
  config->controller.session.outbox.ack_retention_ms = 1000u;
  for (index = 0u; index < sizeof(config->controller.session.outbox.authentication_key); ++index)
    config->controller.session.outbox.authentication_key[index] = (uint8_t)(0xa0u + index);
  config->controller.session.session_capacity = 4u;
  config->controller.session.claim_lease_ms = 1000u;
  config->controller.session.maximum_clock_skew_ms = 100u;
  config->controller.session.maximum_hello_lifetime_ms = 2000u;
  config->controller.persistence_timeout_ms = 2000u;
  config->controller.shutdown_drain_timeout_ms = 2000u;

  config->store.path = database_path;
  config->store.max_document_bytes = 4096u;
  config->store.max_job_bytes = 1024u;
  config->store.max_event_bytes = 1024u;
  config->store.max_resources = 8u;
  config->store.max_operations = 8u;
  config->store.max_events = 16u;
  config->store.max_audit_entries = 16u;
  config->store.max_jobs = 8u;
  config->store.max_deliveries = 8u;
  config->store.max_prepared_delivery_bytes = 64u * 1024u;
  config->store.max_database_bytes = 2u * 1024u * 1024u;
  config->store.busy_timeout_ms = 1000u;
  config->store.max_job_lease_ms = 1000u;

  config->backend.authorize = authorize_all;
  config->backend.authorize_context = fixture;
  config->backend.domain_query = domain_query;
  config->backend.domain_query_context = fixture;
  config->backend.realtime_ms = test_now;
  config->backend.realtime_context = fixture;
  config->backend.resolve_mesh = resolve_mesh;
  config->backend.resolve_mesh_context = fixture;
  config->backend.max_list_items = 8u;
  config->backend.watch_poll_ms = 1u;

  config->api.max_response_bytes = 4096u;
  config->api.max_page_items = 8u;
  config->api.max_plan_request_bytes = 4096u;
  config->api.plan_timeout_ms = 1000u;
  config->api.max_network_request_bytes = 4096u;
  config->api.network_timeout_ms = 1000u;
  config->api.max_resource_request_bytes = 4096u;
  config->api.resource_timeout_ms = 1000u;
  config->api.max_operation_request_bytes = 4096u;
  config->api.operation_timeout_ms = 1000u;
  config->api.max_watch_event_bytes = 1024u;
  config->api.max_watch_events = 8u;
  config->api.watch_timeout_ms = 1000u;

  config->intent.now_ms = test_now;
  config->intent.now_context = fixture;
  config->intent.random_bytes = test_random;
  config->intent.random_context = fixture;
  config->intent.target_node_ids = identity->node_id;
  config->intent.target_count = 1u;
  memset(config->intent.origin_node_id, 0x51, sizeof(config->intent.origin_node_id));
  memset(config->intent.controller_session_id, 0x52, sizeof(config->intent.controller_session_id));
  config->intent.principal_epoch = 3u;
  config->intent.incarnation = 4u;
  config->intent.certificate_serial = 5u;
  config->intent.command_lifetime_ms = 500u;
  config->intent.job_lease_ms = 100u;
  config->intent.lease_renew_margin_ms = 50u;
  config->intent.offline_retry_ms = 10u;

  config->placement_plan = plan_placement;
  config->placement_plan_context = fixture;
  config->management_private_key = TEST_PRIVATE_KEY;
  config->backend_call_timeout_ms = 1000u;
}

static void test_composes_api_worker_dispatcher_and_controller(void) {
  mesh_product_controller_service_v1_t service = {0};
  mesh_product_controller_service_config_v1_t config;
  mesh_control_controller_runtime_identity_config_v1_t identity;
  mesh_product_controller_service_stats_v1_t stats;
  service_fixture_v1_t fixture;
  test_paths_v1_t paths;
  query_task_v1_t query;
  query_task_v1_t slow_query;
  query_task_v1_t busy_query;
  query_task_v1_t recovered_query;
  mutation_task_v1_t mutation;
  mesh_product_controller_store_v1_t verify_store = {0};
  mesh_product_operation_view_v1_t operation;
  mesh_control_agent_sync_message_v1_t agent_response;
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t command_envelope;
  mesh_control_intent_view_v1_t command_intent;
  mesh_control_receipt_v1_t receipt;
  mesh_control_observation_v1_t observation;
  mesh_product_terminal_observation_view_v3_t terminal;
  uint8_t function_document[1024];
  uint8_t agent_frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  uint8_t receipt_bytes[MESH_CONTROL_RECEIPT_SIZE_V1];
  uint8_t observation_bytes[MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1];
  uint8_t provider_message_id[MESH_CONTROL_ID_SIZE];
  uint8_t agent_session_id[MESH_CONTROL_ID_SIZE];
  char function_hex[sizeof(function_document) * 2u + 1u];
  char target_hex[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char resource_json[4096];
  size_t function_document_size;
  size_t agent_frame_size = 0u;
  size_t receipt_size = 0u;
  size_t observation_size = 0u;
  size_t response_size = 0u;
  size_t command_body_size = 0u;
  const uint8_t *command_body = NULL;
  uint64_t agent_session_generation = 0u;
  int resource_json_size;
  char plan_output[256];
  size_t plan_output_size = 0u;
  size_t recovered = 0u;
  size_t attempt;
  char *outbox_path = tt_make_temp_file("mesh-product-service", ".bin");
  char *database_path = tt_make_temp_file("mesh-product-service", ".db");

  check_not_null(outbox_path);
  check_not_null(database_path);
  if (!outbox_path || !database_path)
    goto cleanup;
  cleanup_outbox(outbox_path);
  cleanup_database(database_path);
  memset(&fixture, 0, sizeof(fixture));
  atomic_init(&fixture.query_count, 0u);
  atomic_init(&fixture.query_delay_ms, 0u);
  make_paths(&paths);
  configure(&config, &identity, &paths, outbox_path, database_path, &fixture);
  check_equal(mesh_product_controller_service_init_v1(&service, &config, &recovered),
              MESH_CONTROL_OK);
  check_equal(recovered, 0u);
  check_true(service.controller.initialized);
  check_true(service.controller.app_started);
  check_true(service.controller.bound_port > 0u);
  check_true(service.backend_worker.initialized);
  check_true(service.intent.initialized);
  check_true(service.api.initialized);
  check_true(service.backend_worker.store.database != service.dispatcher_store.database);
  fill_bytes(agent_session_id, sizeof(agent_session_id), 0x35u);
  agent_frame_size = make_agent_hello(
      &identity, &service.controller.client_certificates[0].current,
      agent_session_id, 51u, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_HELLO_ACK);
  agent_session_generation = agent_response.session_generation;
  check_not_equal(agent_session_generation, 0u);
  check_equal(mesh_control_controller_session_target_active_v1(
                  &service.controller.session, identity.node_id),
              MESH_CONTROL_OK);

  {
    sync_thread_t th = NULL;
    memset(&query, 0, sizeof(query));
    query.service = &service;
    atomic_init(&query.done, false);
    check_equal(sync_thread_create(&th, query_task, &query), 0);
    for (attempt = 0u; attempt < 2000u && !atomic_load_explicit(&query.done, memory_order_acquire); ++attempt) {
      size_t progress = 0u;
      mesh_control_result_t result = mesh_product_controller_service_poll_v1(&service, &progress);
      check_true(result == MESH_CONTROL_OK || result == MESH_CONTROL_RESOURCE_EXHAUSTED);
      if (progress == 0u)
        sleep_ms(1u);
    }
    check_equal(sync_thread_join(&th), 0);
    sync_thread_destroy(&th);
  }
  check_true(atomic_load_explicit(&query.done, memory_order_acquire));
  check_equal(query.result, MESH_CONTROL_OK);
  check_equal(query.output, "{\"generation\":1,\"items\":[],\"next_cursor\":null}");
  check_equal(atomic_load_explicit(&fixture.query_count, memory_order_relaxed), 1u);

  service.backend_worker.config.call_timeout_ms = 10u;
  atomic_store_explicit(&fixture.query_delay_ms, 80u, memory_order_relaxed);
  {
    sync_thread_t th = NULL;
    memset(&slow_query, 0, sizeof(slow_query));
    slow_query.service = &service;
    atomic_init(&slow_query.done, false);
    check_equal(sync_thread_create(&th, query_task, &slow_query), 0);
    for (attempt = 0u; attempt < 2000u && !atomic_load_explicit(&slow_query.done, memory_order_acquire); ++attempt) {
      size_t progress = 0u;
      (void)mesh_product_controller_service_poll_v1(&service, &progress);
      sleep_ms(1u);
    }
    check_equal(sync_thread_join(&th), 0);
    sync_thread_destroy(&th);
  }
  check_true(atomic_load_explicit(&slow_query.done, memory_order_acquire));
  check_equal(slow_query.result, MESH_CONTROL_TIMEOUT);

  {
    sync_thread_t th = NULL;
    memset(&busy_query, 0, sizeof(busy_query));
    busy_query.service = &service;
    atomic_init(&busy_query.done, false);
    check_equal(sync_thread_create(&th, query_task, &busy_query), 0);
    for (attempt = 0u; attempt < 2000u && !atomic_load_explicit(&busy_query.done, memory_order_acquire); ++attempt) {
      size_t progress = 0u;
      (void)mesh_product_controller_service_poll_v1(&service, &progress);
      sleep_ms(1u);
    }
    check_equal(sync_thread_join(&th), 0);
    sync_thread_destroy(&th);
  }
  check_true(atomic_load_explicit(&busy_query.done, memory_order_acquire));
  check_equal(busy_query.result, MESH_CONTROL_RESOURCE_EXHAUSTED);

  for (attempt = 0u; attempt < 2000u; ++attempt) {
    check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats), MESH_CONTROL_OK);
    if (!stats.backend_worker.busy)
      break;
    sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  service.backend_worker.config.call_timeout_ms = 1000u;
  atomic_store_explicit(&fixture.query_delay_ms, 0u, memory_order_relaxed);
  {
    sync_thread_t th = NULL;
    memset(&recovered_query, 0, sizeof(recovered_query));
    recovered_query.service = &service;
    atomic_init(&recovered_query.done, false);
    check_equal(sync_thread_create(&th, query_task, &recovered_query), 0);
    for (attempt = 0u; attempt < 2000u && !atomic_load_explicit(&recovered_query.done, memory_order_acquire); ++attempt) {
      size_t progress = 0u;
      (void)mesh_product_controller_service_poll_v1(&service, &progress);
      if (progress == 0u)
        sleep_ms(1u);
    }
    check_equal(sync_thread_join(&th), 0);
    sync_thread_destroy(&th);
  }
  check_true(atomic_load_explicit(&recovered_query.done, memory_order_acquire));
  check_equal(recovered_query.result, MESH_CONTROL_OK);

  check_equal(mesh_product_controller_iris_plan_v1(
                  &service.api, TEST_CERTIFICATE, "production", "release:web-v42", 1u,
                  "region == \"eu\"", 14u, plan_output, sizeof(plan_output), &plan_output_size),
              MESH_CONTROL_OK);
  check_equal(fixture.plan_count, 1u);
  check_true(plan_output_size > 0u);

  function_document_size = make_function_document(function_document, sizeof(function_document));
  encode_hex(function_document, function_document_size, function_hex, sizeof(function_hex));
  encode_hex(identity.node_id, sizeof(identity.node_id), target_hex, sizeof(target_hex));
  resource_json_size = snprintf(resource_json, sizeof(resource_json),
                                "{\"schema_version\":1,\"resource_id\":\"edge-cache\","
                                "\"target_node_id\":\"%s\",\"generation\":7,"
                                "\"document_hex\":\"%s\"}",
                                target_hex, function_hex);
  check_true(resource_json_size > 0);
  check_true((size_t)resource_json_size < sizeof(resource_json));
  {
    sync_thread_t th = NULL;
    memset(&mutation, 0, sizeof(mutation));
    mutation.service = &service;
    mutation.document = resource_json;
    mutation.document_size = (size_t)resource_json_size;
    atomic_init(&mutation.done, false);
    check_equal(sync_thread_create(&th, mutation_task, &mutation), 0);
    for (attempt = 0u; attempt < 2000u && !atomic_load_explicit(&mutation.done, memory_order_acquire); ++attempt) {
      size_t progress = 0u;
      mesh_control_result_t result = mesh_product_controller_service_poll_v1(&service, &progress);
      check_true(result == MESH_CONTROL_OK || result == MESH_CONTROL_RESOURCE_EXHAUSTED);
      if (progress == 0u)
        sleep_ms(1u);
    }
    check_equal(sync_thread_join(&th), 0);
    sync_thread_destroy(&th);
  }
  check_true(atomic_load_explicit(&mutation.done, memory_order_acquire));
  check_equal(mutation.result, MESH_CONTROL_OK);
  check_not_null(strstr(mutation.output, "\"state\":\"accepted\""));
  check_not_null(strstr(mutation.output, "\"resource_id\":\"edge-cache\""));

  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    mesh_control_result_t result = mesh_product_controller_service_poll_v1(&service, &progress);
    check_true(result == MESH_CONTROL_OK || result == MESH_CONTROL_RESOURCE_EXHAUSTED);
    check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats), MESH_CONTROL_OK);
    if (stats.intent.dispatcher.durable >= 1u)
      break;
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  check_equal(stats.intent.dispatcher.offline, 0u);
  check_equal(stats.intent.dispatcher.durable, 1u);

  agent_frame_size = make_agent_sync(
      MESH_CONTROL_AGENT_SYNC_CLAIM_REQUEST, &identity, agent_session_id,
      agent_session_generation, 52u, 0u, NULL, NULL, 0u, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_COMMAND);
  check_not_equal(agent_response.lease_generation, 0u);
  check_equal(mesh_mgmt_envelope_verify_v1(
                  agent_response.payload, agent_response.payload_size,
                  &verified),
              MESH_MGMT_ENVELOPE_OK);
  check_equal(mesh_control_mmp_payload_decode_v1(
                  &verified, &command_envelope, &command_body,
                  &command_body_size),
              MESH_CONTROL_MMP_OK);
  check_true(command_body_size > 0u);
  check_equal(mesh_control_intent_decode_v1(
                  command_body, command_body_size, &command_intent),
              MESH_CONTROL_OK);

  memset(&receipt, 0, sizeof(receipt));
  receipt.flags = MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  receipt.operation.state = MESH_CONTROL_OPERATION_ACCEPTED;
  receipt.operation.resource_kind = command_envelope.resource_kind;
  receipt.operation.action = command_intent.action;
  memcpy(receipt.operation.operation_id, command_envelope.message_id,
         sizeof(receipt.operation.operation_id));
  memcpy(receipt.operation.message_id, command_envelope.message_id,
         sizeof(receipt.operation.message_id));
  memcpy(receipt.operation.request_id, command_envelope.request_id,
         sizeof(receipt.operation.request_id));
  memcpy(receipt.operation.resource_id, command_envelope.resource_id,
         sizeof(receipt.operation.resource_id));
  receipt.operation.desired_epoch = command_envelope.epoch;
  receipt.durable_through_index = 1u;
  receipt.state_generation = 1u;
  check_equal(mesh_control_receipt_encode_v1(
                  &receipt, receipt_bytes, sizeof(receipt_bytes),
                  &receipt_size),
              MESH_CONTROL_OK);
  agent_frame_size = make_agent_sync(
      MESH_CONTROL_AGENT_SYNC_RECEIPT, &identity, agent_session_id,
      agent_session_generation, 53u, agent_response.lease_generation,
      command_envelope.message_id, receipt_bytes, receipt_size, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(mesh_control_controller_session_try_take_response_v1(
                  &service.controller.session, agent_frame,
                  sizeof(agent_frame), &response_size),
              MESH_CONTROL_EMPTY);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_HEARTBEAT);
  check_equal(agent_response.status, MESH_CONTROL_OK);
  check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats),
              MESH_CONTROL_OK);
  check_equal(stats.receipts_taken, 1u);
  check_equal(stats.receipts_persisted, 1u);
  check_false(stats.pending_receipt);

  memset(&observation, 0, sizeof(observation));
  observation.kind = MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT;
  observation.value.provider.generation = 1u;
  observation.value.provider.observed_at_ms = TEST_NOW_MS;
  memset(observation.value.provider.provider_id, 0x32,
         sizeof(observation.value.provider.provider_id));
  observation.value.provider.runtime = MESH_CONTROL_FUNCTION_NATIVE;
  observation.value.provider.availability =
      MESH_CONTROL_PROVIDER_AVAILABLE_V1;
  observation.value.provider.capabilities = 3u;
  fill_bytes(provider_message_id, sizeof(provider_message_id), 0x75u);
  check_equal(mesh_control_observation_encode_v1(
                  &observation, observation_bytes,
                  sizeof(observation_bytes), &observation_size),
              MESH_CONTROL_OK);
  agent_frame_size = make_agent_sync(
      MESH_CONTROL_AGENT_SYNC_OBSERVATION, &identity, agent_session_id,
      agent_session_generation, 54u, 0u, provider_message_id,
      observation_bytes, observation_size, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_HEARTBEAT);

  memset(&observation, 0, sizeof(observation));
  observation.kind = MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL;
  observation.value.terminal.generation = command_envelope.epoch;
  observation.value.terminal.observed_at_ms = TEST_NOW_MS;
  observation.value.terminal.operation = receipt.operation;
  observation.value.terminal.operation.state = MESH_CONTROL_OPERATION_SUCCEEDED;
  check_equal(mesh_control_observation_encode_v1(
                  &observation, observation_bytes,
                  sizeof(observation_bytes), &observation_size),
              MESH_CONTROL_OK);
  agent_frame_size = make_agent_sync(
      MESH_CONTROL_AGENT_SYNC_OBSERVATION, &identity, agent_session_id,
      agent_session_generation, 55u, 0u, command_envelope.message_id,
      observation_bytes, observation_size, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_HEARTBEAT);
  check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats),
              MESH_CONTROL_OK);
  check_equal(stats.observations_taken, 2u);
  check_equal(stats.observations_persisted, 2u);
  check_false(stats.pending_observation);

  observation.value.terminal.operation.state = MESH_CONTROL_OPERATION_FAILED;
  check_equal(mesh_control_observation_encode_v1(
                  &observation, observation_bytes,
                  sizeof(observation_bytes), &observation_size),
              MESH_CONTROL_OK);
  agent_frame_size = make_agent_sync(
      MESH_CONTROL_AGENT_SYNC_OBSERVATION, &identity, agent_session_id,
      agent_session_generation, 56u, 0u, command_envelope.message_id,
      observation_bytes, observation_size, agent_frame);
  check_equal(mesh_control_controller_session_receive_v1(
                  &service.controller.session,
                  service.controller.client_certificates[0]
                      .current.certificate_sha256,
                  agent_frame, agent_frame_size, TEST_NOW_MS),
              MESH_CONTROL_OK);
  check_equal(await_service_response(&service, agent_frame, &response_size),
              MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                  agent_frame, response_size, &agent_response),
              MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(agent_response.kind, MESH_CONTROL_AGENT_SYNC_HEARTBEAT);
  check_equal(agent_response.status, MESH_CONTROL_CONFLICT);
  check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats),
              MESH_CONTROL_OK);
  check_equal(stats.observations_rejected, 1u);
  check_false(stats.faulted);
  check_false(stats.pending_observation);

  check_equal(mesh_product_controller_service_get_stats_v1(&service, &stats), MESH_CONTROL_OK);
  check_equal(stats.backend_worker.submitted, 4u);
  check_equal(stats.backend_worker.completed, 4u);
  check_equal(stats.backend_worker.timed_out, 1u);
  check_equal(stats.backend_worker.backpressure, 1u);
  check_equal(stats.api.active_callbacks, 0u);

  check_equal(mesh_product_controller_service_stop_v1(&service), MESH_CONTROL_RESOURCE_EXHAUSTED);
  for (attempt = 0u; attempt < 2000u; ++attempt) {
    size_t progress = 0u;
    mesh_control_result_t result = mesh_product_controller_service_poll_v1(&service, &progress);
    check_true(result == MESH_CONTROL_OK || result == MESH_CONTROL_RESOURCE_EXHAUSTED);
    if (mesh_product_controller_service_stop_v1(&service) == MESH_CONTROL_OK)
      break;
    if (progress == 0u)
      sleep_ms(1u);
  }
  check_true(attempt < 2000u);
  mesh_product_controller_service_destroy_v1(&service);
  check_false(service.initialized);

  check_equal(mesh_product_controller_store_open_v1(&verify_store, &config.store),
              MESH_PRODUCT_STORE_OK);
  memset(&operation, 0, sizeof(operation));
  check_equal(mesh_product_controller_store_get_request_v1(&verify_store, "production",
                                                           TEST_MUTATION_REQUEST_ID, &operation),
              MESH_PRODUCT_STORE_OK);
  check_equal(operation.resource_kind, MESH_CONTROL_RESOURCE_FUNCTION);
  check_equal(operation.state, MESH_CONTROL_OPERATION_SUCCEEDED);
  check_equal(operation.generation, 7u);
  check_equal(operation.cursor, 3u);
  check_equal(operation.resource_id, "edge-cache");
  check_equal(mesh_product_controller_store_get_function_status_v3(
                  &verify_store, "production", "edge-cache", &terminal),
              MESH_PRODUCT_STORE_OK);
  check_equal(terminal.state, MESH_CONTROL_OPERATION_SUCCEEDED);
  mesh_product_controller_store_close_v1(&verify_store);

cleanup:
  mesh_product_controller_store_close_v1(&verify_store);
  if (service.initialized && !service.stopped) {
    for (attempt = 0u; attempt < 2000u && !service.stopped; ++attempt) {
      size_t progress = 0u;
      (void)mesh_product_controller_service_stop_v1(&service);
      (void)mesh_product_controller_service_poll_v1(&service, &progress);
    }
    mesh_product_controller_service_destroy_v1(&service);
  }
  if (outbox_path) {
    cleanup_outbox(outbox_path);
    free(outbox_path);
  }
  if (database_path) {
    cleanup_database(database_path);
    free(database_path);
  }
}

spec("Product Controller production composition") {
  it("isolates API SQLite and dispatcher SQLite behind bounded workers") {
    test_composes_api_worker_dispatcher_and_controller();
  }
}
