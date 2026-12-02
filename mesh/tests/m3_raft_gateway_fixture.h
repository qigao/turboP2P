#ifndef M3_RAFT_GATEWAY_FIXTURE_H
#define M3_RAFT_GATEWAY_FIXTURE_H

#include "m3_gateway_test_http.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <tinytest.h>

typedef struct {
  m3_gateway_chttp_v1_t gateway;
  m3_chunk_store_v1_t cas;
  m3_sigv4_credential_v1_t reader, writer;
  char payload_hash[2u * M3_CHUNK_CID_DIGEST_SIZE + 1u];
  gateway_http_job job;
  sync_thread_t worker;
  bool running;
} raft_gateway_fixture_t;

static void raft_gateway_open(raft_gateway_fixture_t *f, const char *root,
    const uint8_t tenant[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE], m3_namespace_raft_adapter_v1_t *writer) {
  check_equal(m3_chunk_store_open_v1(&f->cas, root, 1024u), M3_CHUNK_STORE_OK);
  f->reader = (m3_sigv4_credential_v1_t){.access_key = "gateway-raft-reader",
      .region = "us-east-1", .service = "s3"};
  check_equal(RAND_bytes(f->reader.secret_key, (int)sizeof(f->reader.secret_key)), 1);
  m3_gateway_chttp_config_v1_t config = {.host = "127.0.0.1", .tls = &GATEWAY_TEST_SERVER_TLS,
      .read_credential = &f->reader, .max_object_bytes = 1024u, .read_timeout_ms = 2000u,
      .mesh_read_owner_generation = 1u};
  if (writer) {
    f->writer = (m3_sigv4_credential_v1_t){.access_key = "gateway-raft-writer",
        .region = "us-east-1", .service = "s3"};
    check_equal(RAND_bytes(f->writer.secret_key, (int)sizeof(f->writer.secret_key)), 1);
    config.write_credential = &f->writer;
    config.raft_writer = writer;
    config.cas = &f->cas;
  }
  memcpy(config.tenant_id, tenant, sizeof(config.tenant_id));
  check_equal(m3_gateway_chttp_start_v1(&f->gateway, &config), SALTS_OK);
  f->job = (gateway_http_job){.max_response_bytes = 1024u,
      .timeout_ms = 2u * GATEWAY_TEST_IO_TIMEOUT_MS};
  check_equal(m3_gateway_chttp_port_v1(&f->gateway, &f->job.port), SALTS_OK);
}

static size_t raft_gateway_manifest(raft_gateway_fixture_t *f, const uint8_t *body, size_t size,
    uint8_t *bytes, size_t capacity) {
  m3_chunk_cid_v1_t cid, manifest;
  check_equal(m3_chunk_cid_calculate_v1(body, size, &cid), M3_CHUNK_STORE_OK);
  check_equal(m3_object_prepare_local_v1(&f->cas, &cid, body, size, size, size, NULL, &manifest),
      M3_CHUNK_STORE_OK);
  check_true(manifest.size <= capacity);
  size_t read = 0u;
  check_equal(m3_chunk_store_read_range_v1(&f->cas, &manifest, 0u, (size_t)manifest.size,
      bytes, &read), M3_CHUNK_STORE_OK);
  check_equal(read, manifest.size);
  return read;
}

static void raft_gateway_begin_get(raft_gateway_fixture_t *f,
    const m3_namespace_lookup_adapter_v1_t *lookup) {
  f->job.request = (gateway_request){.method = CHTTP_METHOD_GET, .target = "/objects/head",
      .signed_target = "/objects/head", .credential = &f->reader, .payload_hash = EMPTY_PAYLOAD_SHA256};
  check_equal(sync_thread_create(&f->worker, gateway_http_job_run, &f->job), 0);
  f->running = true;
  check_equal(gateway_test_poll_local_read(&f->gateway, lookup, &f->cas), SALTS_EBUSY);
}

static void raft_gateway_begin_put(raft_gateway_fixture_t *f, const uint8_t *bytes, size_t size,
    const m3_sigv4_credential_v1_t *credential, const char *hash) {
  check_equal(gateway_test_payload_hash(bytes, size, f->payload_hash), M3_CHUNK_STORE_OK);
  f->job.request = (gateway_request){.method = CHTTP_METHOD_PUT, .target = "/objects/head",
      .signed_target = "/objects/head", .credential = credential, .body = bytes, .body_size = size,
      .payload_hash = hash ? hash : f->payload_hash};
  check_equal(sync_thread_create(&f->worker, gateway_http_job_run, &f->job), 0);
  f->running = true;
}

static int raft_gateway_poll_put(raft_gateway_fixture_t *f) {
  const uint64_t deadline = monotonic_ms() + GATEWAY_TEST_IO_TIMEOUT_MS;
  do {
    const int status = m3_gateway_chttp_poll_raft_put_v1(&f->gateway);
    if (status != SALTS_ENOENT) return status;
    sleep_ms(1u);
  } while (monotonic_ms() < deadline);
  return SALTS_ETIMEDOUT;
}

static void raft_gateway_join(raft_gateway_fixture_t *f) {
  if (f->running) {
    check_equal(sync_thread_join(&f->worker), 0);
    sync_thread_destroy(&f->worker);
    f->running = false;
  }
}

static void raft_gateway_expect(raft_gateway_fixture_t *f, unsigned status,
    const void *body, size_t size) {
  raft_gateway_join(f);
  check_equal(f->job.result, SALTS_OK);
  check_equal(f->job.close_result, SALTS_OK);
  check_equal(f->job.response.status_code, status);
  check_equal(f->job.response.body_size, size);
  if (size) {
    check_not_null(f->job.response.body);
    check_equal(f->job.response.body, body, size);
  }
  chttp_response_destroy(&f->job.response);
}

/* The enclosing fixture closes the Raft adapters first, settling any lookup left by a failed test. */
static void raft_gateway_close(raft_gateway_fixture_t *f) {
  int status = m3_gateway_chttp_close_v1(&f->gateway, GATEWAY_TEST_IO_TIMEOUT_MS);
  if (status == SALTS_EBUSY) {
    check_equal(m3_gateway_chttp_poll_local_read_v1(&f->gateway, NULL, NULL), SALTS_ECANCELED);
    status = m3_gateway_chttp_close_v1(&f->gateway, GATEWAY_TEST_IO_TIMEOUT_MS);
  }
  raft_gateway_join(f);
  chttp_response_destroy(&f->job.response);
  check_equal(status, SALTS_OK);
  m3_chunk_store_close_v1(&f->cas);
  OPENSSL_cleanse(f->reader.secret_key, sizeof(f->reader.secret_key));
  OPENSSL_cleanse(f->writer.secret_key, sizeof(f->writer.secret_key));
}

#endif
