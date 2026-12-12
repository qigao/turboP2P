#include <tinytest.h>

#include "m3_gateway.h"
#include "mesh_release.h"

#include <chttp_app/app.h>
#include <cmeta/component.h>
#include <cmeta/configurator.h>
#include <crypto/sha256.h>
#include <crypto/symmetric.h>
#include <http_client/http.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* End-to-end HTTP smoke over CHttp::App + CHttp::Client: signed S3 requests
 * drive the real handler path (SigV4 auth -> chunk store -> namespace ->
 * CHttp reply) including Range 206, HLS playlist, release listing/files,
 * redirects, ListObjects, DELETE, and tampered-signature rejection. */

cmeta_component_empty(m3_gateway_test_http_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
m3_gateway_test_bean_create(void *provider_context,
                            const cmeta_data_desc *config_data,
                            const void *config_value,
                            const salts_configurator_dependency *dependencies,
                            size_t dependency_count,
                            cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance)
    return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             m3_gateway_data_desc_v1(), NULL);
}

static void to_hex(const uint8_t *in, size_t len, char *out) {
  static const char HEX[] = "0123456789abcdef";
  for (size_t i = 0u; i < len; i++) {
    out[i * 2u] = HEX[in[i] >> 4u];
    out[i * 2u + 1u] = HEX[in[i] & 0x0Fu];
  }
  out[len * 2u] = '\0';
}

static void sha256_hex(const void *data, size_t len, char *out) {
  static const uint8_t empty = 0u;
  uint8_t digest[32];
  check_equal(salts_crypto_sha256(len > 0u ? data : &empty, len, digest),
              SALTS_CRYPTO_OK);
  to_hex(digest, sizeof(digest), out);
}

static void hmac_sha256(const void *key, size_t key_len, const void *data,
                        size_t data_len, uint8_t out[32]) {
  size_t out_len = 0u;
  check_equal(salts_crypto_hmac(SALTS_CRYPTO_SHA256, key, key_len, data,
                                data_len, out, 32u, &out_len),
              SALTS_CRYPTO_OK);
  check_equal(out_len, (size_t)32u);
}

static void client_sign(const char *method, const char *uri, const char *query,
                        const char *amzdate, const char *payload_hash,
                        const uint8_t secret[32], const char *access_key,
                        const char *region, const char *service,
                        const char *host, char *authorization_out, size_t cap) {
  char canonical_request[2048];
  char string_to_sign[2048];
  char scope[128];
  uint8_t cr_digest[32];
  char cr_hex[65];
  uint8_t k1[32], k2[32], k3[32], k4[32];
  uint8_t sig[32];
  char sig_hex[65];
  char date[9];

  memcpy(date, amzdate, 8u);
  date[8] = '\0';

  snprintf(canonical_request, sizeof(canonical_request),
           "%s\n%s\n%s\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n\n"
           "host;x-amz-content-sha256;x-amz-date\n%s",
           method, uri, query ? query : "", host, payload_hash, amzdate,
           payload_hash);
  check_equal(salts_crypto_sha256(canonical_request, strlen(canonical_request),
                                  cr_digest),
              SALTS_CRYPTO_OK);
  to_hex(cr_digest, sizeof(cr_digest), cr_hex);

  snprintf(scope, sizeof(scope), "%s/%s/%s/aws4_request", date, region, service);
  snprintf(string_to_sign, sizeof(string_to_sign),
           "AWS4-HMAC-SHA256\n%s\n%s\n%s", amzdate, scope, cr_hex);

  {
    uint8_t buf[36];
    memcpy(buf, "AWS4", 4u);
    memcpy(buf + 4u, secret, 32u);
    hmac_sha256(buf, sizeof(buf), date, 8u, k1);
    hmac_sha256(k1, 32u, region, strlen(region), k2);
    hmac_sha256(k2, 32u, service, strlen(service), k3);
    hmac_sha256(k3, 32u, "aws4_request", 12u, k4);
  }
  hmac_sha256(k4, 32u, string_to_sign, strlen(string_to_sign), sig);
  to_hex(sig, sizeof(sig), sig_hex);

  snprintf(authorization_out, cap,
           "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;"
           "x-amz-content-sha256;x-amz-date, Signature=%s",
           access_key, scope, sig_hex);
}

static void amzdate_now(char *out, size_t cap) {
  time_t now = time(NULL);
  struct tm gmt;
#if defined(_WIN32)
  gmtime_s(&gmt, &now);
#else
  gmtime_r(&now, &gmt);
#endif
  strftime(out, cap, "%Y%m%dT%H%M%SZ", &gmt);
}

static void fill_credential(m3_sigv4_credential_v1_t *cred) {
  memset(cred, 0, sizeof(*cred));
  strcpy(cred->access_key, "AKIDEXAMPLE");
  cred->region = "us-east-1";
  cred->service = "s3";
  cred->clock_skew_seconds = 900;
  for (int i = 0; i < 32; i++) {
    cred->secret_key[i] = (uint8_t)(0x60 + i);
  }
}

static int response_body_contains(const chttp_response *resp,
                                  const char *needle) {
  size_t needle_len;
  const char *haystack;

  if (!resp || !resp->body || !needle)
    return 0;
  needle_len = strlen(needle);
  if (needle_len == 0u || resp->body_size < needle_len)
    return 0;
  haystack = (const char *)resp->body;
  for (size_t i = 0u; i + needle_len <= resp->body_size; i++) {
    if (memcmp(haystack + i, needle, needle_len) == 0)
      return 1;
  }
  return 0;
}

static void send_signed_request(chttp_client *client, const char *conn_uri,
                                const char *host, const char *method_name,
                                chttp_method method, const char *sign_uri,
                                const char *target,
                                const m3_sigv4_credential_v1_t *cred,
                                const void *body, size_t body_len,
                                const char *extra_name, const char *extra_value,
                                int tamper_sig, chttp_response *out_resp) {
  char amzdate[32];
  char auth[512];
  char payload_hex[65];
  chttp_header headers[4];
  size_t header_count = 3u;
  chttp_options options;
  chttp_error err;
  int rc;

  memset(out_resp, 0, sizeof(*out_resp));
  memset(&err, 0, sizeof(err));
  sha256_hex(body, body_len, payload_hex);
  amzdate_now(amzdate, sizeof(amzdate));
  client_sign(method_name, sign_uri, NULL, amzdate, payload_hex,
              cred->secret_key, cred->access_key, cred->region, cred->service,
              host, auth, sizeof(auth));
  if (tamper_sig) {
    auth[60] = (auth[60] == '0') ? '1' : '0';
  }
  headers[0].name = "Authorization";
  headers[0].value = auth;
  headers[1].name = "x-amz-date";
  headers[1].value = amzdate;
  headers[2].name = "x-amz-content-sha256";
  headers[2].value = payload_hex;
  if (extra_name && extra_value) {
    headers[3].name = extra_name;
    headers[3].value = extra_value;
    header_count = 4u;
  }

  memset(&options, 0, sizeof(options));
  options.connection_uri = conn_uri;
  options.authority = host;
  options.target = target;
  options.headers = headers;
  options.header_count = header_count;
  options.body = body;
  options.body_size = body_len;
  options.timeout_ms = 10000u;
  options.protocol = CHTTP_HTTP_1_1;

  switch (method) {
  case CHTTP_METHOD_PUT:
    rc = chttp_put(client, &options, out_resp, &err);
    break;
  case CHTTP_METHOD_GET:
    rc = chttp_get(client, &options, out_resp, &err);
    break;
  case CHTTP_METHOD_HEAD:
    rc = chttp_head(client, &options, out_resp, &err);
    break;
  case CHTTP_METHOD_DELETE:
    rc = chttp_delete(client, &options, out_resp, &err);
    break;
  default:
    rc = SALTS_EINVAL;
    break;
  }
  check_equal(rc, SALTS_OK);
}

static void test_gateway_http_roundtrip(void) {
  m3_gateway_t gateway;
  m3_sigv4_credential_v1_t credential;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_controller controller;
  chttp_application app = {NULL};
  chttp_application_config app_cfg;
  chttp_client client = {NULL};
  chttp_client_config client_cfg;
  chttp_response resp;
  char *store = tt_make_temp_dir("m3-gw-http");
  uint16_t bound_port = 0u;
  char conn_uri[64];
  char host[64];
  const char *payload = "hello m3 http";
  size_t payload_len = strlen(payload);
  char k_release_digest_hex[65] = {0};

  check_not_null(store);
  fill_credential(&credential);
  memset(&gateway, 0, sizeof(gateway));
  check_equal(0, m3_gateway_init_v1(&gateway, store, UINT64_C(1024) * 1024,
                                    &credential, 1024u));

  memset(&provider, 0, sizeof(provider));
  provider.struct_size = sizeof(provider);
  provider.abi_version = SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  provider.component = cmeta_component_meta(m3_gateway_test_http_component);
  provider.provider_context = &gateway;
  provider.create = m3_gateway_test_bean_create;

  memset(&deployment, 0, sizeof(deployment));
  deployment.provider = &provider;

  check_equal(0, m3_gateway_export_controller_v1(
                     &gateway, "m3_gateway_test_http_component", &controller));

  app_cfg = chttp_application_config_default();
  app_cfg.http.host = "127.0.0.1";
  app_cfg.http.port = 0u;
  app_cfg.http.route_capacity = 32u;
  app_cfg.http.max_route_param_count = 8u;
  app_cfg.http.max_route_param_bytes = 4096u;
  app_cfg.http.max_request_body_bytes = 256u * 1024u;
  app_cfg.http.max_response_body_bytes = 256u * 1024u;
  app_cfg.http.network.max_send_bytes = 512u * 1024u;
  app_cfg.workers.reply_bytes = 512u * 1024u;
  app_cfg.workers.retained_bytes = app_cfg.workers.reply_bytes * 8u;
  app_cfg.components = &deployment;
  app_cfg.component_count = 1u;
  app_cfg.controllers = &controller;
  app_cfg.controller_count = 1u;

  check_equal(chttp_application_init(&app, &app_cfg), SALTS_OK);
  check_equal(chttp_application_start(&app), SALTS_OK);
  check_equal(chttp_application_port(&app, &bound_port), SALTS_OK);
  check_true(bound_port != 0u);

  snprintf(conn_uri, sizeof(conn_uri), "tcp://127.0.0.1:%u", (unsigned)bound_port);
  snprintf(host, sizeof(host), "127.0.0.1:%u", (unsigned)bound_port);

  memset(&client_cfg, 0, sizeof(client_cfg));
  client_cfg.network.backend = app_cfg.http.network.backend;
  client_cfg.network.connection_capacity = 4u;
  client_cfg.network.command_capacity = 16u;
  client_cfg.network.request_capacity = 16u;
  client_cfg.network.completion_batch_capacity = 16u;
  client_cfg.network.event_capacity = 64u;
  client_cfg.network.receive_buffer_bytes = 64u * 1024u;
  client_cfg.network.max_send_bytes = 288u * 1024u;
  client_cfg.network.connect_timeout_ms = 5000u;
  client_cfg.network.read_timeout_ms = 5000u;
  client_cfg.network.write_timeout_ms = 5000u;
  client_cfg.request_capacity = 4u;
  client_cfg.max_start_line_bytes = 4096u;
  client_cfg.max_header_count = 64u;
  client_cfg.max_header_bytes = 16384u;
  client_cfg.max_request_body_bytes = 256u * 1024u;
  client_cfg.max_response_body_bytes = 256u * 1024u;
  client_cfg.max_informational_responses = 4u;
  check_equal(chttp_client_init(&client, &client_cfg), SALTS_OK);

  /* PUT /bkt/obj */
  send_signed_request(&client, conn_uri, host, "PUT", CHTTP_METHOD_PUT,
                      "/bkt/obj", "/bkt/obj", &credential, payload, payload_len,
                      NULL, NULL, 0, &resp);
  check_equal(resp.status_code, 200u);
  check_not_null(chttp_response_header(&resp, "ETag"));
  chttp_response_destroy(&resp);

  /* GET /bkt/obj */
  send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                      "/bkt/obj", "/bkt/obj", &credential, "", 0u, NULL, NULL,
                      0, &resp);
  check_equal(resp.status_code, 200u);
  check_equal(resp.body_size, payload_len);
  check_equal(resp.body, payload, payload_len);
  chttp_response_destroy(&resp);

  /* HEAD /bkt/obj */
  send_signed_request(&client, conn_uri, host, "HEAD", CHTTP_METHOD_HEAD,
                      "/bkt/obj", "/bkt/obj", &credential, "", 0u, NULL, NULL,
                      0, &resp);
  check_equal(resp.status_code, 200u);
  check_not_null(chttp_response_header(&resp, "ETag"));
  chttp_response_destroy(&resp);

  /* GET /bkt/obj/playlist.m3u8 -> HLS media playlist from the manifest */
  send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                      "/bkt/obj", "/bkt/obj/playlist.m3u8", &credential, "", 0u,
                      NULL, NULL, 0, &resp);
  check_equal(resp.status_code, 200u);
  check_true(response_body_contains(&resp, "#EXTM3U"));
  check_true(response_body_contains(&resp, "#EXT-X-BYTERANGE:"));
  chttp_response_destroy(&resp);

  /* PUT a release manifest object, then GET /bkt/rel/release.txt -> listing */
  {
    mesh_release_v1_t release;
    mesh_release_entry_v1_t entry;
    uint8_t rel_bytes[1024];
    size_t rel_len = 0u;
    uint8_t rel_digest[32];

    check_equal(MESH_RELEASE_OK, mesh_release_init_v1(&release, "app-1.0", 1u));
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.path, sizeof(entry.path), "%s", "tool.bin");
    snprintf(entry.object_key, sizeof(entry.object_key), "%s", "rel/tool");
    entry.size = 42u;
    memset(entry.object_cid, 0x11, sizeof(entry.object_cid));
    check_equal(MESH_RELEASE_OK, mesh_release_add_v1(&release, &entry));
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.path, sizeof(entry.path), "%s", "config.json");
    snprintf(entry.object_key, sizeof(entry.object_key), "%s", "rel/config.json");
    entry.size = 7u;
    memset(entry.object_cid, 0x22, sizeof(entry.object_cid));
    check_equal(MESH_RELEASE_OK, mesh_release_add_v1(&release, &entry));
    check_equal(MESH_RELEASE_OK,
                mesh_release_encode_v1(&release, rel_bytes, sizeof(rel_bytes),
                                       &rel_len));
    check_equal(MESH_RELEASE_OK, mesh_release_digest_v1(&release, rel_digest));
    to_hex(rel_digest, sizeof(rel_digest), k_release_digest_hex);

    send_signed_request(&client, conn_uri, host, "PUT", CHTTP_METHOD_PUT,
                        "/bkt/rel", "/bkt/rel", &credential, rel_bytes, rel_len,
                        NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 200u);
    chttp_response_destroy(&resp);

    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel", "/bkt/rel/release.txt", &credential, "", 0u,
                        NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 200u);
    check_true(response_body_contains(
        &resp, "RELEASE app-1.0 version=1 files=2 digest="));
    check_true(response_body_contains(&resp, "tool.bin rel/tool 42 "));
    check_true(response_body_contains(&resp, "config.json rel/config.json 7 "));
    chttp_response_destroy(&resp);
  }

  /* PUT release file objects, then download through GET /bkt/rel/<path> */
  {
    static const char k_tool_body[] =
        "012345678901234567890123456789012345678901"; /* 42 bytes */
    static const char k_config_body[] = "config!";   /* 7 bytes */

    send_signed_request(&client, conn_uri, host, "PUT", CHTTP_METHOD_PUT,
                        "/rel/tool", "/rel/tool", &credential, k_tool_body,
                        sizeof(k_tool_body) - 1u, NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 200u);
    chttp_response_destroy(&resp);

    send_signed_request(&client, conn_uri, host, "PUT", CHTTP_METHOD_PUT,
                        "/rel/config.json", "/rel/config.json", &credential,
                        k_config_body, sizeof(k_config_body) - 1u, NULL, NULL,
                        0, &resp);
    check_equal(resp.status_code, 200u);
    chttp_response_destroy(&resp);

    /* Full-file download via the release route. */
    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel/tool.bin", "/bkt/rel/tool.bin", &credential,
                        "", 0u, NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 200u);
    check_equal(resp.body_size, sizeof(k_tool_body) - 1u);
    check_equal(resp.body, k_tool_body, sizeof(k_tool_body) - 1u);
    chttp_response_destroy(&resp);

    /* Range download through the release route (Range is not signed). */
    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel/tool.bin", "/bkt/rel/tool.bin", &credential,
                        "", 0u, "Range", "bytes=10-19", 0, &resp);
    check_equal(resp.status_code, 206u);
    check_equal(resp.body_size, (size_t)10u);
    check_equal(resp.body, k_tool_body + 10, (size_t)10u);
    chttp_response_destroy(&resp);

    /* Missing release path -> 404. */
    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel/missing.bin", "/bkt/rel/missing.bin",
                        &credential, "", 0u, NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 404u);
    chttp_response_destroy(&resp);
  }

  /* Release entry point: ?listing=1 and ?redirect=<segment> */
  {
    const char *hdr;

    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel", "/bkt/rel?listing=1", &credential, "", 0u,
                        NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 200u);
    check_true(response_body_contains(
        &resp, "RELEASE app-1.0 version=1 files=2 digest="));
    check_true(response_body_contains(&resp, "tool.bin rel/tool 42 "));
    hdr = chttp_response_header(&resp, "X-M3-Release-Digest");
    check_not_null(hdr);
    check_equal(hdr, k_release_digest_hex);
    chttp_response_destroy(&resp);

    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel", "/bkt/rel?redirect=release.txt", &credential,
                        "", 0u, NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 302u);
    hdr = chttp_response_header(&resp, "Location");
    check_not_null(hdr);
    check_equal(hdr, "/bkt/rel/release.txt");
    chttp_response_destroy(&resp);

    send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                        "/bkt/rel", "/bkt/rel?redirect=../x", &credential, "",
                        0u, NULL, NULL, 0, &resp);
    check_equal(resp.status_code, 400u);
    chttp_response_destroy(&resp);
  }

  /* ListObjects (GET /bkt) */
  send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET, "/bkt",
                      "/bkt", &credential, "", 0u, NULL, NULL, 0, &resp);
  check_equal(resp.status_code, 200u);
  check_true(response_body_contains(&resp, "<Key>obj</Key>"));
  chttp_response_destroy(&resp);

  /* DELETE /bkt/obj */
  send_signed_request(&client, conn_uri, host, "DELETE", CHTTP_METHOD_DELETE,
                      "/bkt/obj", "/bkt/obj", &credential, "", 0u, NULL, NULL,
                      0, &resp);
  check_equal(resp.status_code, 204u);
  chttp_response_destroy(&resp);

  /* GET after delete -> 404 */
  send_signed_request(&client, conn_uri, host, "GET", CHTTP_METHOD_GET,
                      "/bkt/obj", "/bkt/obj", &credential, "", 0u, NULL, NULL,
                      0, &resp);
  check_equal(resp.status_code, 404u);
  chttp_response_destroy(&resp);

  /* Tampered signature -> 403 */
  send_signed_request(&client, conn_uri, host, "PUT", CHTTP_METHOD_PUT,
                      "/bkt/obj", "/bkt/obj", &credential, payload, payload_len,
                      NULL, NULL, 1, &resp);
  check_equal(resp.status_code, 403u);
  chttp_response_destroy(&resp);

  check_equal(chttp_client_destroy(&client, 5000u), SALTS_OK);
  check_equal(chttp_application_close(&app, 5000u), SALTS_OK);
  m3_gateway_destroy_v1(&gateway);
  check_equal(tt_remove_tree(store), 0);
  free(store);
}

spec("m3 gateway http") {
  describe("S3 gateway over CHttp::App") {
    it("round-trips signed PUT/GET/HEAD/Range/Playlist/Release/List/DELETE") {
      test_gateway_http_roundtrip();
    }
  }
}
