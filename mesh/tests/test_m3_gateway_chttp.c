#include "m3_gateway_test_http.h"
#include "tinytest.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  TEST_IO_TIMEOUT_MS = 5000,
  TEST_MAX_OBJECT_BYTES = 1024,
  TEST_MAX_CHUNK_BYTES = 512,
  TEST_MAX_MANIFEST_BYTES = 512
};

static const uint8_t BUCKET[] = "objects";
static const uint8_t PAYLOAD[] = {'o', 'b', 0u, 0xffu, 'j'};
static const uint8_t TENANT[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {1u};
static const char NOT_FOUND[] = "object not found";
typedef struct {
  m3_gateway_chttp_v1_t gateway;
  gateway_http_client http;
} gateway_fixture;

static m3_chunk_cid_v1_t put_object(m3_namespace_local_store_v1_t *names,
    m3_chunk_store_v1_t *cas, uint64_t index, const uint8_t *tenant, const char *key,
    const uint8_t *bytes, size_t size) {
  m3_chunk_cid_v1_t cid = {0}, manifest_cid = {0};
  uint8_t manifest[TEST_MAX_MANIFEST_BYTES];
  size_t manifest_size = 0u;
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(bytes, size, &cid));
  check_equal(M3_CHUNK_STORE_OK, m3_object_prepare_local_v1(cas, &cid, bytes, size,
      TEST_MAX_OBJECT_BYTES, size, NULL, &manifest_cid));
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_read_range_v1(cas, &manifest_cid, 0u,
      (size_t)manifest_cid.size, manifest, &manifest_size));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_apply_put_v1(names, index, tenant,
      BUCKET, sizeof(BUCKET) - 1u, (const uint8_t *)key, strlen(key), manifest, manifest_size));
  return cid;
}

static void open_gateway(gateway_fixture *fixture, const m3_gateway_chttp_config_v1_t *config) {
  check_equal(SALTS_OK, m3_gateway_chttp_start_v1(&fixture->gateway, config));
  uint16_t port = 0u;
  check_equal(SALTS_OK, m3_gateway_chttp_port_v1(&fixture->gateway, &port));
  check_true(port != 0u);
  check_equal(SALTS_OK, gateway_http_client_open(&fixture->http, port,
      TEST_MAX_OBJECT_BYTES + 1u, TEST_MAX_OBJECT_BYTES, TEST_IO_TIMEOUT_MS));
}

static void close_gateway(gateway_fixture *fixture) {
  check_equal(SALTS_OK, gateway_http_client_close(&fixture->http));
  check_equal(SALTS_OK, m3_gateway_chttp_close_v1(&fixture->gateway, TEST_IO_TIMEOUT_MS));
}

static void expect_response(gateway_fixture *fixture, const gateway_request *request,
    unsigned status, const void *body, size_t size) {
  chttp_response response = {0};
  const int result = gateway_http_request(&fixture->http, request, &response);
  if (status == 413u && result == SALTS_EPROTO) {
    /* H1 can terminate the upload at framing admission before exposing 413. */
    check_equal(response.status_code, 0u);
  } else {
    check_equal(result, SALTS_OK);
    check_equal(response.status_code, status);
  }
  if (body || status == 200u)
    check_equal(size, response.body_size);
  if (body)
    check_true(response.body && response.body_size == size && memcmp(response.body, body, size) == 0);
  chttp_response_destroy(&response);
}

static void expect_get(gateway_fixture *fixture, const m3_sigv4_credential_v1_t *credential,
    const char *target, const char *signed_target, unsigned status, const void *body, size_t size) {
  const gateway_request request = {.method = CHTTP_METHOD_GET, .target = target,
      .signed_target = signed_target, .credential = signed_target ? credential : NULL,
      .payload_hash = EMPTY_PAYLOAD_SHA256};
  expect_response(fixture, &request, status, body, size);
}

static void expect_put(gateway_fixture *fixture, const m3_sigv4_credential_v1_t *credential,
    const char *target, const void *body, size_t size, const char *hash,
    unsigned status, const char *message) {
  char calculated_hash[2u*M3_CHUNK_CID_DIGEST_SIZE + 1u];
  if (!hash) {
    check_equal(gateway_test_payload_hash(body, size, calculated_hash), M3_CHUNK_STORE_OK);
    hash = calculated_hash;
  }
  const gateway_request request = {.method = CHTTP_METHOD_PUT, .target = target,
      .signed_target = target, .credential = credential, .payload_hash = hash,
      .body = body, .body_size = size};
  expect_response(fixture, &request, status, message, message ? strlen(message) : 0u);
}

static void init_namespace(m3_namespace_local_store_v1_t *names, size_t capacity) {
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_init_v1(names, capacity,
      32u, 64u, TEST_MAX_MANIFEST_BYTES, TEST_MAX_OBJECT_BYTES, 4u));
}

static void test_local_signed_get(void) {
  static const uint8_t other_tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {2u};
  static const uint8_t absent_bytes[] = {1u, 4u, 9u};
  char *root = tt_make_temp_dir("m3-gateway-get");
  check_not_null(root);
  m3_namespace_local_store_v1_t namespace_store = {0};
  m3_chunk_store_v1_t cas = {0};
  init_namespace(&namespace_store, 3u);
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));
  (void)put_object(&namespace_store, &cas, 1u, TENANT, "present", PAYLOAD, sizeof(PAYLOAD));
  (void)put_object(&namespace_store, &cas, 2u, other_tenant, "foreign", PAYLOAD, sizeof(PAYLOAD));
  const m3_chunk_cid_v1_t absent = put_object(&namespace_store, &cas, 3u, TENANT, "missing",
      absent_bytes, sizeof(absent_bytes));
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_delete_v1(&cas, &absent));

  m3_sigv4_credential_v1_t credential = {
    .access_key = "m3-integration-test", .region = "us-east-1", .service = "s3"
  };
  check_equal(1, RAND_bytes(credential.secret_key, (int)sizeof(credential.secret_key)));
  m3_gateway_chttp_config_v1_t config = {
    .host = "127.0.0.1", .tls = &GATEWAY_TEST_SERVER_TLS, .read_credential = &credential,
    .namespace_store = &namespace_store, .cas = &cas,
    .max_object_bytes = TEST_MAX_OBJECT_BYTES, .read_timeout_ms = 3000u
  };
  memcpy(config.tenant_id, TENANT, sizeof(config.tenant_id));
  gateway_fixture fixture = {0};
  open_gateway(&fixture, &config);
  const char denied[] = "object read denied";
  const char unavailable[] = "object unavailable on this store";
  expect_get(&fixture, &credential, "/objects/present",
      "/objects/present", 200u, PAYLOAD, sizeof(PAYLOAD));
  expect_get(&fixture, &credential, "/objects/present",
      NULL, 403u, denied, sizeof(denied) - 1u);
  expect_get(&fixture, &credential, "/objects/present",
      "/objects/missing", 403u, denied, sizeof(denied) - 1u);
  expect_get(&fixture, &credential, "/objects/foreign",
      "/objects/foreign", 404u, NOT_FOUND, sizeof(NOT_FOUND) - 1u);
  expect_get(&fixture, &credential, "/objects/missing",
      "/objects/missing", 503u, unavailable, sizeof(unavailable) - 1u);
  expect_put(&fixture, &credential, "/objects/present", NULL, 0u, EMPTY_PAYLOAD_SHA256, 405u, NULL);
  close_gateway(&fixture);

  config.namespace_store = NULL;
  config.cas = NULL;
  config.mesh_read_owner_generation = 1u;
  open_gateway(&fixture, &config);
  const m3_namespace_lookup_adapter_v1_t lookup = m3_namespace_local_store_adapter_v1(&namespace_store);
  expect_get(&fixture, NULL, "/objects/present", NULL, 403u, denied, sizeof(denied) - 1u);
  check_equal(m3_gateway_chttp_poll_local_read_v1(&fixture.gateway, &lookup, &cas), SALTS_ENOENT);
  const struct {const char *target; unsigned status; const void *body; size_t size;} reads[] = {
      {"/objects/present", 200u, PAYLOAD, sizeof(PAYLOAD)},
      {"/objects/foreign", 404u, NOT_FOUND, sizeof(NOT_FOUND) - 1u},
      {"/objects/missing", 503u, unavailable, sizeof(unavailable) - 1u}};
  for (size_t i = 0u; i < sizeof(reads) / sizeof(reads[0]); ++i) {
    gateway_http_job job = {.request = {.method = CHTTP_METHOD_GET, .target = reads[i].target,
        .signed_target = reads[i].target, .credential = &credential, .payload_hash = EMPTY_PAYLOAD_SHA256},
        .max_response_bytes = TEST_MAX_OBJECT_BYTES, .timeout_ms = TEST_IO_TIMEOUT_MS};
    check_equal(m3_gateway_chttp_port_v1(&fixture.gateway, &job.port), SALTS_OK);
    sync_thread_t worker = {0};
    check_equal(sync_thread_create(&worker, gateway_http_job_run, &job), 0);
    const int result = gateway_test_poll_local_read(&fixture.gateway, &lookup, &cas);
    check_equal(sync_thread_join(&worker), 0);
    sync_thread_destroy(&worker);
    check_equal(result, SALTS_OK);
    check_equal(job.result, SALTS_OK);
    check_equal(job.close_result, SALTS_OK);
    check_equal(job.response.status_code, reads[i].status);
    check_equal(job.response.body_size, reads[i].size);
    check_not_null(job.response.body);
    check_equal(job.response.body, reads[i].body, reads[i].size);
    chttp_response_destroy(&job.response);
  }
  close_gateway(&fixture);
  OPENSSL_cleanse(credential.secret_key, sizeof(credential.secret_key));
  m3_namespace_local_store_destroy_v1(&namespace_store);
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
}

static void test_local_signed_put(void) {
  static const char uploaded[] = "/objects/uploaded";
  static const char failed[] = "/objects/failed";
  static const char too_large[] = "/objects/too-large";
  static const uint8_t multi_chunk[TEST_MAX_OBJECT_BYTES] = {
    0xffu, [TEST_MAX_CHUNK_BYTES] = 0x42u, [TEST_MAX_OBJECT_BYTES - 1u] = 0xffu
  };
  static const uint8_t rejected[] = "rejected bytes";
  static const uint8_t oversized[TEST_MAX_OBJECT_BYTES + 1u] = {0};
  enum { NAMESPACE_CAPACITY = 4 };
  char *root = tt_make_temp_dir("m3-gateway-put");
  check_not_null(root);
  m3_namespace_local_store_v1_t names = {0};
  m3_chunk_store_v1_t cas = {0};
  init_namespace(&names, NAMESPACE_CAPACITY);
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_CHUNK_BYTES));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_load_v1(&names, root, NAMESPACE_CAPACITY));
  m3_sigv4_credential_v1_t reader = {
    .access_key = "m3-integration-reader", .region = "us-east-1", .service = "s3"
  };
  m3_sigv4_credential_v1_t writer = {
    .access_key = "m3-integration-writer", .region = "us-east-1", .service = "s3"
  };
  check_equal(1, RAND_bytes(reader.secret_key, (int)sizeof(reader.secret_key)));
  check_equal(1, RAND_bytes(writer.secret_key, (int)sizeof(writer.secret_key)));
  m3_gateway_chttp_config_v1_t config = {
    .host = "127.0.0.1", .tls = &GATEWAY_TEST_SERVER_TLS, .read_credential = &reader,
    .write_credential = &writer, .namespace_store = &names, .cas = &cas,
    .max_object_bytes = TEST_MAX_OBJECT_BYTES, .read_timeout_ms = 3000u
  };
  memcpy(config.tenant_id, TENANT, sizeof(config.tenant_id));
  gateway_fixture fixture = {0};
  open_gateway(&fixture, &config);
  expect_put(&fixture, &reader, uploaded, rejected, sizeof(rejected), NULL, 403u, "object write denied");
  expect_put(&fixture, &writer, uploaded, rejected, sizeof(rejected), EMPTY_PAYLOAD_SHA256,
      400u, "object digest mismatch");
  expect_put(&fixture, &writer, too_large, oversized, sizeof(oversized), NULL, 413u, NULL);
  expect_put(&fixture, &writer, uploaded, multi_chunk, sizeof(multi_chunk), NULL, 200u, NULL);
  /* Named lookup requires a committed local index, supplied by the first PUT. */
  expect_get(&fixture, &reader, too_large, too_large, 404u, NOT_FOUND, sizeof(NOT_FOUND) - 1u);
  expect_get(&fixture, &reader, uploaded, uploaded, 200u, multi_chunk, sizeof(multi_chunk));
  expect_put(&fixture, &writer, uploaded, PAYLOAD, sizeof(PAYLOAD), NULL, 200u, NULL);
  expect_put(&fixture, &writer, "/objects/empty", NULL, 0u, EMPTY_PAYLOAD_SHA256, 200u, NULL);
  expect_get(&fixture, &reader, "/objects/empty", "/objects/empty", 200u, NULL, 0u);
  close_gateway(&fixture);
  check_equal(3u, names.applied_index);
  check_equal(2u, names.count);
  m3_chunk_cid_v1_t rejected_cid = {0};
  uint8_t rejected_copy[sizeof(rejected)];
  size_t read = 0u;
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(rejected, sizeof(rejected), &rejected_cid));
  check_equal(M3_CHUNK_STORE_NOT_FOUND, m3_chunk_store_read_range_v1(
      &cas, &rejected_cid, 0u, sizeof(rejected), rejected_copy, &read));

  /* Block the existing namespace staging path while the service is stopped. */
  char blocked_path[SALTS_FS_MAX_PATH];
  check_equal(0, fs_path_join(blocked_path, sizeof(blocked_path), root, "namespace.bin.tmp"));
  check_equal(0, fs_mkdir(blocked_path, 0700));
  open_gateway(&fixture, &config);
  expect_put(&fixture, &writer, uploaded, multi_chunk, sizeof(multi_chunk), NULL,
      503u, "object namespace commit failed");
  expect_put(&fixture, &writer, failed, multi_chunk, sizeof(multi_chunk), NULL,
      503u, "object namespace commit failed");
  expect_get(&fixture, &reader, uploaded, uploaded, 200u, PAYLOAD, sizeof(PAYLOAD));
  expect_get(&fixture, &reader, failed, failed, 404u, NOT_FOUND, sizeof(NOT_FOUND) - 1u);
  close_gateway(&fixture);
  check_equal(3u, names.applied_index);
  check_equal(2u, names.count);
  check_equal(0, fs_rmdir(blocked_path));

  m3_namespace_local_store_destroy_v1(&names);
  m3_chunk_store_close_v1(&cas);
  init_namespace(&names, NAMESPACE_CAPACITY);
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_CHUNK_BYTES));
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_load_v1(&names, root, NAMESPACE_CAPACITY));
  check_equal(3u, names.applied_index);
  check_equal(2u, names.count);
  open_gateway(&fixture, &config);
  expect_get(&fixture, &reader, uploaded, uploaded, 200u, PAYLOAD, sizeof(PAYLOAD));
  expect_get(&fixture, &reader, failed, failed, 404u, NOT_FOUND, sizeof(NOT_FOUND) - 1u);
  close_gateway(&fixture);

  cas.faulted = 1u;
  open_gateway(&fixture, &config);
  expect_put(&fixture, &writer, uploaded, multi_chunk, sizeof(multi_chunk), NULL,
      503u, "object storage commit unknown");
  close_gateway(&fixture);
  check_equal(3u, names.applied_index);
  OPENSSL_cleanse(reader.secret_key, sizeof(reader.secret_key));
  OPENSSL_cleanse(writer.secret_key, sizeof(writer.secret_key));
  m3_namespace_local_store_destroy_v1(&names);
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
}

static void test_mesh_read_detaches_and_drains(void) {
  static const char target[] = "/objects/held";
  m3_sigv4_credential_v1_t reader = {
    .access_key = "m3-handoff-reader", .region = "us-east-1", .service = "s3"
  };
  check_equal(1, RAND_bytes(reader.secret_key, (int)sizeof(reader.secret_key)));
  m3_gateway_chttp_config_v1_t config = {
    .host = "127.0.0.1", .tls = &GATEWAY_TEST_SERVER_TLS, .read_credential = &reader,
    .max_object_bytes = TEST_MAX_OBJECT_BYTES
  };
  memcpy(config.tenant_id, TENANT, sizeof(config.tenant_id));
  m3_gateway_chttp_v1_t gateway = {0};
  m3_gateway_mesh_read_ticket_v1_t previous = {0};
  const uint32_t transport_timeout_ms = chttp_application_config_default().http.network.read_timeout_ms;
  for (uint64_t generation = 1u; generation <= 2u; ++generation) {
    const bool close_first = generation == 2u;
    config.mesh_read_owner_generation = generation;
    /* The HTTP client must receive the gateway's 504 even when the owner
     * wait outlasts CHttp's default network read timeout. */
    config.read_timeout_ms = close_first ? 30000u : transport_timeout_ms + 1000u;
    check_equal(SALTS_OK, m3_gateway_chttp_start_v1(&gateway, &config));
    gateway_http_job job = {
      .request = {.method = CHTTP_METHOD_GET, .target = target, .signed_target = target,
          .credential = &reader, .payload_hash = EMPTY_PAYLOAD_SHA256},
      .max_response_bytes = TEST_MAX_OBJECT_BYTES, .timeout_ms = config.read_timeout_ms + TEST_IO_TIMEOUT_MS
    };
    check_equal(SALTS_OK, m3_gateway_chttp_port_v1(&gateway, &job.port));
    sync_thread_t worker = {0};
    check_equal(0, sync_thread_create(&worker, gateway_http_job_run, &job));
    m3_gateway_mesh_read_work_v1_t work = {0};
    check_equal(SALTS_OK, gateway_test_wait_claim(&gateway, &work));
    check_equal(TENANT, work.name.tenant_id, sizeof(TENANT));
    check_equal(BUCKET, work.name.bucket, sizeof(BUCKET) - 1u);
    check_equal("held", work.name.object_key, 4u);
    check_equal(TEST_MAX_OBJECT_BYTES, work.max_bytes);
    m3_gateway_read_result_v1_t cancelled = {.result = M3_OBJECT_TRANSFER_CANCELLED};
    if (close_first) {
      check_equal(work.ticket.generation, previous.generation);
      check_equal(SALTS_ENOENT,
          m3_gateway_mesh_read_complete_v1(&gateway.read_handoff, previous, &cancelled));
      check_equal(SALTS_EBUSY, m3_gateway_chttp_close_v1(&gateway, TEST_IO_TIMEOUT_MS));
    }
    check_equal(0, sync_thread_join(&worker));
    sync_thread_destroy(&worker);
    check_equal(SALTS_OK, job.close_result);
    if (close_first) {
      check_true(job.result != SALTS_OK || job.response.status_code == 503u);
    } else {
      check_equal(SALTS_OK, job.result);
      check_equal(504u, job.response.status_code);
      chttp_response_destroy(&job.response);
      gateway_http_job_run(&job);
      check_equal(SALTS_OK, job.result);
      check_equal(503u, job.response.status_code);
      check_equal(SALTS_EBUSY, m3_gateway_chttp_close_v1(&gateway, TEST_IO_TIMEOUT_MS));
    }
    chttp_response_destroy(&job.response);
    bool requested = false;
    check_equal(SALTS_OK, m3_gateway_mesh_read_cancel_requested_v1(
        &gateway.read_handoff, work.ticket, &requested));
    check_true(requested);
    check_equal("held", work.name.object_key, 4u);
    check_equal(SALTS_ECANCELED,
        m3_gateway_mesh_read_complete_v1(&gateway.read_handoff, work.ticket, &cancelled));
    check_equal(M3_OBJECT_TRANSFER_CANCELLED, cancelled.result);
    check_equal(SALTS_ENOENT,
        m3_gateway_mesh_read_complete_v1(&gateway.read_handoff, work.ticket, &cancelled));
    previous = work.ticket;
    check_equal(SALTS_OK, m3_gateway_chttp_close_v1(&gateway, TEST_IO_TIMEOUT_MS));
  }
  OPENSSL_cleanse(reader.secret_key, sizeof(reader.secret_key));
}

spec("M3 signed local Object gateway over TLS") {
  it("authorizes a tenant and serves only a complete verified local Object") {
    test_local_signed_get();
  }
  it("commits signed PUTs through CAS and preserves the namespace on failure") {
    test_local_signed_put();
  }
  it("keeps the original Mesh claim after HTTP timeout or close") {
    test_mesh_read_detaches_and_drains();
  }
}
