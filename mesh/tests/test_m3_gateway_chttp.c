#include "m3_gateway_chttp.h"
#include "tinytest.h"

#include <http_client/http.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
  TEST_IO_TIMEOUT_MS = 5000,
  TEST_MAX_OBJECT_BYTES = 1024,
  TEST_MAX_CHUNK_BYTES = 512,
  TEST_MAX_MANIFEST_BYTES = 512
};

static const char EMPTY_PAYLOAD_SHA256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
static const uint8_t BUCKET[] = "objects";
static const uint8_t PAYLOAD[] = {'o', 'b', 0u, 0xffu, 'j'};
static const uint8_t TENANT[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {1u};
static const char NOT_FOUND[] = "object not found";
static const char *const H1[] = {"http/1.1"};
static const cnet_tls_server_config SERVER_TLS = {
  .size = sizeof(SERVER_TLS), .cert_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-cert.pem",
  .key_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-key.pem",
  .client_auth = CNET_TLS_CLIENT_AUTH_NONE, .alpn_protocols = H1, .alpn_protocol_count = 1u
};

typedef struct {
  m3_gateway_chttp_v1_t gateway;
  chttp_client client;
  chttp_tls_profile tls;
  char authority[32];
  char uri[40];
} gateway_fixture;

typedef struct {
  chttp_method method;
  const char *target;
  const char *signed_target;
  const m3_sigv4_credential_v1_t *credential;
  const char *payload_hash;
  const void *body;
  size_t body_size;
} gateway_request;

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

static void init_http_client(chttp_client *client) {
  const chttp_client_config config = {
    .network = {
      .backend =
#if defined(_WIN32)
          NATIVE_IO_BACKEND_IOCP,
#elif defined(__linux__)
          NATIVE_IO_BACKEND_EPOLL,
#else
          NATIVE_IO_BACKEND_KQUEUE,
#endif
      .connection_capacity = 1u, .command_capacity = 32u, .event_capacity = 32u,
      .request_capacity = 16u, .completion_batch_capacity = 8u,
      .max_send_bytes = 128u * 1024u, .receive_buffer_bytes = 16u * 1024u,
      .command_buffer_bytes = 512u * 1024u, .event_buffer_bytes = 512u * 1024u,
      .connect_timeout_ms = TEST_IO_TIMEOUT_MS, .write_timeout_ms = TEST_IO_TIMEOUT_MS,
      .tls_handshake_timeout_ms = TEST_IO_TIMEOUT_MS, .tls_io_buffer_bytes = CNET_TLS_MIN_IO_BUFFER_BYTES
    },
    .request_capacity = 1u, .max_start_line_bytes = 2048u,
    .max_header_count = 32u, .max_header_bytes = 4096u,
    .max_request_body_bytes = TEST_MAX_OBJECT_BYTES + 1u,
    .max_response_body_bytes = TEST_MAX_OBJECT_BYTES,
    .max_informational_responses = 2u
  };
  check_equal(SALTS_OK, chttp_client_init(client, &config));
}

static void open_gateway(gateway_fixture *fixture, const m3_gateway_chttp_config_v1_t *config) {
  const cnet_tls_client_config client_config = {
    .size = sizeof(client_config), .ca_file = M3_GATEWAY_TEST_TLS_DIR "/ca.pem",
    .server_name = "localhost", .alpn_protocols = H1, .alpn_protocol_count = 1u
  };
  check_equal(SALTS_OK, m3_gateway_chttp_start_v1(&fixture->gateway, config));
  uint16_t port = 0u;
  check_equal(SALTS_OK, m3_gateway_chttp_port_v1(&fixture->gateway, &port));
  check_true(port != 0u);
  snprintf(fixture->authority, sizeof(fixture->authority), "127.0.0.1:%u", (unsigned)port);
  snprintf(fixture->uri, sizeof(fixture->uri), "tls://%s", fixture->authority);
  check_equal(SALTS_OK, chttp_tls_profile_init(&fixture->tls, &client_config));
  init_http_client(&fixture->client);
}

static void close_gateway(gateway_fixture *fixture) {
  check_equal(SALTS_OK, chttp_client_destroy(&fixture->client, TEST_IO_TIMEOUT_MS));
  check_equal(SALTS_OK, chttp_tls_profile_destroy(&fixture->tls));
  check_equal(SALTS_OK, m3_gateway_chttp_close_v1(&fixture->gateway, TEST_IO_TIMEOUT_MS));
}

static void expect_response(gateway_fixture *fixture, const gateway_request *request,
    unsigned status, const void *body, size_t size) {
  const time_t epoch = time(NULL);
  const struct tm *utc = gmtime(&epoch);
  char date[17], authorization[512];
  check_not_null(utc);
  check_equal(16u, strftime(date, sizeof(date), "%Y%m%dT%H%M%SZ", utc));
  const chttp_header headers[] = {
    {"x-amz-date", date}, {"x-amz-content-sha256", request->payload_hash},
    {"Authorization", authorization}
  };
  const m3_sigv4_credential_v1_t *credential = request->credential;
  if (credential) {
    const char *method = request->method == CHTTP_METHOD_PUT ? "PUT" : "GET";
    check_equal(M3_SIGV4_OK, m3_sigv4_sign_request_v1(method, request->signed_target, NULL,
        request->payload_hash, credential->secret_key, credential->access_key,
        credential->region, credential->service, fixture->authority, date,
        authorization, sizeof(authorization)));
  }
  const chttp_options options = {
    .connection_uri = fixture->uri, .authority = fixture->authority,
    .target = request->target, .tls = &fixture->tls,
    .timeout_ms = TEST_IO_TIMEOUT_MS, .protocol = CHTTP_HTTP_1_1,
    .headers = headers, .header_count = credential ? 3u : 2u,
    .body = request->body, .body_size = request->body_size
  };
  chttp_response response = {0};
  chttp_error error = {0};
  const int result = request->method == CHTTP_METHOD_PUT ?
      chttp_put(&fixture->client, &options, &response, &error) :
      chttp_get(&fixture->client, &options, &response, &error);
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
    m3_chunk_cid_v1_t cid = {0};
    check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(body, size, &cid));
    for (size_t i = 0u; i < sizeof(cid.digest); ++i)
      snprintf(calculated_hash + 2u*i, 3u, "%02x", (unsigned)cid.digest[i]);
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
    .host = "127.0.0.1", .tls = &SERVER_TLS, .read_credential = &credential,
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
    .host = "127.0.0.1", .tls = &SERVER_TLS, .read_credential = &reader,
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

spec("M3 signed local Object gateway over TLS") {
  it("authorizes a tenant and serves only a complete verified local Object") {
    test_local_signed_get();
  }
  it("commits signed PUTs through CAS and preserves the namespace on failure") {
    test_local_signed_put();
  }
}
