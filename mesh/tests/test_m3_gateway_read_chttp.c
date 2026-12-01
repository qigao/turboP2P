#include "m3_gateway_read_chttp.h"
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
  TEST_MAX_MANIFEST_BYTES = 512
};

static const char EMPTY_PAYLOAD_SHA256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
static const uint8_t BUCKET[] = "objects";
static const uint8_t PAYLOAD[] = {'o', 'b', 0u, 0xffu, 'j'};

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
    .max_request_body_bytes = 1u, .max_response_body_bytes = TEST_MAX_OBJECT_BYTES,
    .max_informational_responses = 2u
  };
  check_equal(SALTS_OK, chttp_client_init(client, &config));
}

static void expect_get(chttp_client *client, const chttp_tls_profile *tls,
    const char *uri, const char *host, const m3_sigv4_credential_v1_t *credential,
    const char *target, const char *signed_target, unsigned status, const void *body, size_t size) {
  const time_t epoch = time(NULL);
  const struct tm *utc = gmtime(&epoch);
  char date[17], authorization[512];
  check_not_null(utc);
  check_equal(16u, strftime(date, sizeof(date), "%Y%m%dT%H%M%SZ", utc));
  const chttp_header headers[] = {
    {"x-amz-date", date}, {"x-amz-content-sha256", EMPTY_PAYLOAD_SHA256},
    {"Authorization", authorization}
  };
  if (signed_target) {
    check_equal(M3_SIGV4_OK, m3_sigv4_sign_request_v1("GET", signed_target, NULL,
        EMPTY_PAYLOAD_SHA256, credential->secret_key, credential->access_key,
        credential->region, credential->service, host, date, authorization, sizeof(authorization)));
  }
  const chttp_options options = {
    .connection_uri = uri, .authority = host, .target = target, .tls = tls,
    .timeout_ms = TEST_IO_TIMEOUT_MS, .protocol = CHTTP_HTTP_1_1,
    .headers = headers, .header_count = signed_target ? 3u : 2u
  };
  chttp_response response = {0};
  chttp_error error = {0};
  check_equal(SALTS_OK, chttp_get(client, &options, &response, &error));
  check_equal(status, response.status_code);
  check_equal(size, response.body_size);
  check_true(response.body && response.body_size == size && memcmp(response.body, body, size) == 0);
  chttp_response_destroy(&response);
}

static void test_local_signed_get(void) {
  static const char ca[] = M3_GATEWAY_TEST_TLS_DIR "/ca.pem";
  static const char *const h1[] = {"http/1.1"};
  static const uint8_t tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {1u};
  static const uint8_t other_tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE] = {2u};
  static const uint8_t absent_bytes[] = {1u, 4u, 9u};
  char *root = tt_make_temp_dir("m3-gateway-get");
  check_not_null(root);
  m3_namespace_local_store_v1_t namespace_store = {0};
  m3_chunk_store_v1_t cas = {0};
  check_equal(M3_NAMESPACE_LOCAL_OK, m3_namespace_local_store_init_v1(&namespace_store, 3u,
      32u, 64u, TEST_MAX_MANIFEST_BYTES, TEST_MAX_OBJECT_BYTES, 4u));
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_open_v1(&cas, root, TEST_MAX_OBJECT_BYTES));
  (void)put_object(&namespace_store, &cas, 1u, tenant, "present", PAYLOAD, sizeof(PAYLOAD));
  (void)put_object(&namespace_store, &cas, 2u, other_tenant, "foreign", PAYLOAD, sizeof(PAYLOAD));
  const m3_chunk_cid_v1_t absent = put_object(&namespace_store, &cas, 3u, tenant, "missing",
      absent_bytes, sizeof(absent_bytes));
  check_equal(M3_CHUNK_STORE_OK, m3_chunk_store_delete_v1(&cas, &absent));

  m3_sigv4_credential_v1_t credential = {
    .access_key = "m3-integration-test", .region = "us-east-1", .service = "s3"
  };
  check_equal(1, RAND_bytes(credential.secret_key, (int)sizeof(credential.secret_key)));
  const cnet_tls_server_config server_tls = {
    .size = sizeof(server_tls), .cert_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-cert.pem",
    .key_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-key.pem",
    .client_auth = CNET_TLS_CLIENT_AUTH_NONE, .alpn_protocols = h1, .alpn_protocol_count = 1u
  };
  m3_gateway_read_chttp_config_v1_t config = {
    .host = "127.0.0.1", .tls = &server_tls, .credential = &credential,
    .namespace_store = &namespace_store, .cas = &cas,
    .max_object_bytes = TEST_MAX_OBJECT_BYTES, .read_timeout_ms = 3000u
  };
  memcpy(config.tenant_id, tenant, sizeof(config.tenant_id));
  m3_gateway_read_chttp_v1_t gateway = {0};
  check_equal(SALTS_OK, m3_gateway_read_chttp_start_v1(&gateway, &config));
  uint16_t port = 0u;
  check_equal(SALTS_OK, m3_gateway_read_chttp_port_v1(&gateway, &port));
  check_true(port != 0u);
  char host[32], uri[40];
  snprintf(host, sizeof(host), "127.0.0.1:%u", (unsigned)port);
  snprintf(uri, sizeof(uri), "tls://%s", host);

  const cnet_tls_client_config client_config = {
    .size = sizeof(client_config), .ca_file = ca, .server_name = "localhost",
    .alpn_protocols = h1, .alpn_protocol_count = 1u
  };
  chttp_tls_profile client_tls = {0};
  check_equal(SALTS_OK, chttp_tls_profile_init(&client_tls, &client_config));
  chttp_client client = {0};
  init_http_client(&client);
  const char denied[] = "object read denied", not_found[] = "object not found";
  const char unavailable[] = "object unavailable on this store";
  expect_get(&client, &client_tls, uri, host, &credential, "/objects/present",
      "/objects/present", 200u, PAYLOAD, sizeof(PAYLOAD));
  expect_get(&client, &client_tls, uri, host, &credential, "/objects/present",
      NULL, 403u, denied, sizeof(denied) - 1u);
  expect_get(&client, &client_tls, uri, host, &credential, "/objects/present",
      "/objects/missing", 403u, denied, sizeof(denied) - 1u);
  expect_get(&client, &client_tls, uri, host, &credential, "/objects/foreign",
      "/objects/foreign", 404u, not_found, sizeof(not_found) - 1u);
  expect_get(&client, &client_tls, uri, host, &credential, "/objects/missing",
      "/objects/missing", 503u, unavailable, sizeof(unavailable) - 1u);
  check_equal(SALTS_OK, chttp_client_destroy(&client, TEST_IO_TIMEOUT_MS));
  check_equal(SALTS_OK, chttp_tls_profile_destroy(&client_tls));
  check_equal(SALTS_OK, m3_gateway_read_chttp_close_v1(&gateway, TEST_IO_TIMEOUT_MS));
  OPENSSL_cleanse(credential.secret_key, sizeof(credential.secret_key));
  m3_namespace_local_store_destroy_v1(&namespace_store);
  m3_chunk_store_close_v1(&cas);
  check_equal(0, tt_remove_tree(root));
  free(root);
}

spec("M3 signed local Object GET over TLS") {
  it("authorizes a tenant and serves only a complete verified local Object") {
    test_local_signed_get();
  }
}
