#include <tinytest.h>

#include "mesh_mgmt_coronet_adapter.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <file/fs.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_IO_TIMEOUT_MS 5000u
#define TEST_PENDING_RESULT -1000

static native_io_backend_kind test_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void init_client_cfg(cnet_client_config *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->backend = test_io_backend();
  cfg->connection_capacity = 4u;
  cfg->command_capacity = 16u;
  cfg->request_capacity = 16u;
  cfg->completion_batch_capacity = 16u;
  cfg->event_capacity = 32u;
  cfg->max_send_bytes = 65536u;
  cfg->receive_buffer_bytes = 65536u;
  cfg->connect_timeout_ms = TEST_IO_TIMEOUT_MS;
  cfg->read_timeout_ms = TEST_IO_TIMEOUT_MS;
  cfg->write_timeout_ms = TEST_IO_TIMEOUT_MS;
  cfg->tls_io_buffer_bytes = 65536u;
  cfg->tls_handshake_timeout_ms = TEST_IO_TIMEOUT_MS;
}

static size_t encode_test_frame(uint8_t *output, size_t capacity) {
  mesh_mgmt_frame_input_t input;
  uint8_t signature[MESH_MGMT_SIGNATURE_SIZE];
  size_t output_len = 0u;

  memset(&input, 0, sizeof(input));
  memset(signature, 0x5au, sizeof(signature));
  input.major = MESH_MGMT_MAJOR_V1;
  input.minor = MESH_MGMT_MINOR_V1;
  input.kind = MESH_MGMT_KIND_ERROR;
  input.signature = signature;
  if (mesh_mgmt_frame_encode(&input, output, capacity, &output_len) !=
      MESH_MGMT_CODEC_OK) {
    return 0u;
  }
  return output_len;
}

typedef struct {
  cnet_listener *listener;
  cnet_tls_server *tls_server;
  uint8_t frame[128];
  size_t frame_len;
  int server_result;
} mgmt_cnet_server_ctx_t;

static int server_thread_fn(void *arg) {
  mgmt_cnet_server_ctx_t *ctx = (mgmt_cnet_server_ctx_t *)arg;
  cnet_client server_client = {NULL};
  cnet_client_config cfg;
  mesh_cnet_conn_v1_t conn;
  cnet_observer obs;
  cnet_connection handle = {0};
  mesh_mgmt_transport_v1_t transport;
  mesh_mgmt_transport_receipt_v1_t receipt;
  mesh_mgmt_transport_result_t result = MESH_MGMT_TRANSPORT_IO_FAILED;
  int ready = 0;

  init_client_cfg(&cfg);
  memset(&transport, 0, sizeof(transport));
  memset(&receipt, 0, sizeof(receipt));
  mesh_cnet_conn_init_v1(&conn, &server_client);
  mesh_cnet_conn_set_timeout_v1(&conn, TEST_IO_TIMEOUT_MS);

  if (cnet_client_init(&server_client, &cfg) != SALTS_OK) {
    ctx->server_result = MESH_MGMT_TRANSPORT_IO_FAILED;
    return 0;
  }
  if (cnet_listener_wait(ctx->listener, TEST_IO_TIMEOUT_MS, &ready) !=
          SALTS_OK ||
      !ready) {
    goto cleanup;
  }
  obs = mesh_cnet_conn_observer_v1(&conn);
  if (cnet_listener_accept_tls(ctx->listener, &server_client, ctx->tls_server,
                               &obs, &handle) != SALTS_OK) {
    goto cleanup;
  }
  mesh_cnet_conn_attach_v1(&conn, handle);
  if (mesh_cnet_conn_wait_connected_v1(&conn, TEST_IO_TIMEOUT_MS) != SALTS_OK)
    goto cleanup;

  result = mesh_mgmt_transport_init_coronet_v1(&transport, &conn);
  if (result == MESH_MGMT_TRANSPORT_OK)
    result = mesh_mgmt_transport_receive_v1(&transport, &receipt);
  if (result == MESH_MGMT_TRANSPORT_OK &&
      (receipt.frame_len != ctx->frame_len ||
       memcmp(receipt.frame, ctx->frame, ctx->frame_len) != 0)) {
    result = MESH_MGMT_TRANSPORT_INVALID_FRAME;
  }
  if (result == MESH_MGMT_TRANSPORT_OK)
    result = mesh_mgmt_transport_send_v1(&transport, receipt.frame,
                                         receipt.frame_len);
  if (result == MESH_MGMT_TRANSPORT_OK)
    result = mesh_mgmt_transport_commit_v1(&transport, &receipt);

cleanup:
  mesh_mgmt_transport_destroy_v1(&transport);
  if (handle.slot != 0u || handle.generation != 0u)
    (void)cnet_close(&server_client, handle);
  (void)cnet_client_stop(&server_client, 1000u);
  (void)cnet_client_destroy(&server_client);
  mesh_cnet_conn_destroy_v1(&conn);
  ctx->server_result = (int)result;
  return 0;
}

static void test_tls13_loopback_carries_one_framed_mmp_exchange(void) {
  char ca_path[SALTS_FS_MAX_PATH];
  char cert_path[SALTS_FS_MAX_PATH];
  char key_path[SALTS_FS_MAX_PATH];
  char uri[64];
  cnet_tls_server_config srv_tls_cfg;
  cnet_tls_client_config cli_tls_cfg;
  cnet_tls_server tls_server = {NULL};
  cnet_listener listener = {NULL};
  cnet_listener_config listener_cfg;
  cnet_client client = {NULL};
  cnet_client_config client_cfg;
  cnet_connect_options connect_opts;
  cnet_connection handle = {0};
  mesh_cnet_conn_v1_t conn;
  mesh_mgmt_transport_v1_t transport;
  mesh_mgmt_transport_receipt_v1_t receipt;
  mgmt_cnet_server_ctx_t server_ctx;
  thrd_t server_thread;
  uint16_t port = 0u;
  int thread_rc = 0;

  snprintf(ca_path, sizeof(ca_path), "%s/ca.pem", MESH_TEST_CERTIFICATE_DIR);
  snprintf(cert_path, sizeof(cert_path), "%s/server-current-cert.pem",
           MESH_TEST_CERTIFICATE_DIR);
  snprintf(key_path, sizeof(key_path), "%s/server-current-key.pem",
           MESH_TEST_CERTIFICATE_DIR);

  memset(&server_ctx, 0, sizeof(server_ctx));
  server_ctx.server_result = TEST_PENDING_RESULT;
  server_ctx.frame_len =
      encode_test_frame(server_ctx.frame, sizeof(server_ctx.frame));
  check_greater(server_ctx.frame_len, 0u);

  memset(&srv_tls_cfg, 0, sizeof(srv_tls_cfg));
  srv_tls_cfg.size = sizeof(srv_tls_cfg);
  srv_tls_cfg.cert_file = cert_path;
  srv_tls_cfg.key_file = key_path;
  srv_tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  check_equal(cnet_tls_server_init(&tls_server, &srv_tls_cfg), SALTS_OK);

  memset(&listener_cfg, 0, sizeof(listener_cfg));
  listener_cfg.backend = test_io_backend();
  listener_cfg.host = "127.0.0.1";
  listener_cfg.port = 0u;
  listener_cfg.backlog = 8u;
  check_equal(cnet_listener_init(&listener, &listener_cfg), SALTS_OK);
  check_equal(cnet_listener_port(&listener, &port), SALTS_OK);
  check_true(port != 0u);

  server_ctx.listener = &listener;
  server_ctx.tls_server = &tls_server;
  check_equal(thrd_create(&server_thread, server_thread_fn, &server_ctx),
              thrd_success);

  init_client_cfg(&client_cfg);
  check_equal(cnet_client_init(&client, &client_cfg), SALTS_OK);
  mesh_cnet_conn_init_v1(&conn, &client);
  mesh_cnet_conn_set_timeout_v1(&conn, TEST_IO_TIMEOUT_MS);

  memset(&cli_tls_cfg, 0, sizeof(cli_tls_cfg));
  cli_tls_cfg.size = sizeof(cli_tls_cfg);
  cli_tls_cfg.ca_file = ca_path;
  cli_tls_cfg.server_name = "localhost";
  cli_tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;

  snprintf(uri, sizeof(uri), "tls://127.0.0.1:%u", (unsigned)port);
  memset(&connect_opts, 0, sizeof(connect_opts));
  connect_opts.uri = uri;
  connect_opts.observer = mesh_cnet_conn_observer_v1(&conn);
  connect_opts.tls = &cli_tls_cfg;
  check_equal(cnet_connect(&client, &connect_opts, &handle), SALTS_OK);
  mesh_cnet_conn_attach_v1(&conn, handle);
  check_equal(mesh_cnet_conn_wait_connected_v1(&conn, TEST_IO_TIMEOUT_MS),
              SALTS_OK);

  memset(&transport, 0, sizeof(transport));
  memset(&receipt, 0, sizeof(receipt));
  check_equal(mesh_mgmt_transport_init_coronet_v1(&transport, &conn),
              MESH_MGMT_TRANSPORT_OK);
  check_equal(mesh_mgmt_transport_send_v1(&transport, server_ctx.frame,
                                          server_ctx.frame_len),
              MESH_MGMT_TRANSPORT_OK);
  check_equal(mesh_mgmt_transport_receive_v1(&transport, &receipt),
              MESH_MGMT_TRANSPORT_OK);
  check_equal(receipt.frame_len, server_ctx.frame_len);
  check_equal(receipt.frame, server_ctx.frame, server_ctx.frame_len);
  check_equal(mesh_mgmt_transport_commit_v1(&transport, &receipt),
              MESH_MGMT_TRANSPORT_OK);
  mesh_mgmt_transport_destroy_v1(&transport);

  (void)cnet_close(&client, handle);
  (void)cnet_client_stop(&client, 1000u);
  (void)cnet_client_destroy(&client);
  mesh_cnet_conn_destroy_v1(&conn);

  check_equal(thrd_join(server_thread, &thread_rc), thrd_success);
  check_equal(server_ctx.server_result, MESH_MGMT_TRANSPORT_OK);

  (void)cnet_listener_close(&listener);
  (void)cnet_listener_destroy(&listener);
  (void)cnet_tls_server_destroy(&tls_server);
}

static void test_raw_tcp_socket_is_rejected_before_transport_state(void) {
  cnet_listener listener = {NULL};
  cnet_listener_config listener_cfg;
  cnet_client client = {NULL};
  cnet_client_config client_cfg;
  cnet_connect_options connect_opts;
  cnet_connection client_handle = {0};
  cnet_connection server_handle = {0};
  mesh_cnet_conn_v1_t client_conn;
  mesh_cnet_conn_v1_t server_conn;
  cnet_observer server_obs;
  mesh_mgmt_transport_v1_t transport;
  uint16_t port = 0u;
  char uri[64];
  int ready = 0;

  memset(&listener_cfg, 0, sizeof(listener_cfg));
  listener_cfg.backend = test_io_backend();
  listener_cfg.host = "127.0.0.1";
  listener_cfg.port = 0u;
  listener_cfg.backlog = 8u;
  check_equal(cnet_listener_init(&listener, &listener_cfg), SALTS_OK);
  check_equal(cnet_listener_port(&listener, &port), SALTS_OK);

  init_client_cfg(&client_cfg);
  check_equal(cnet_client_init(&client, &client_cfg), SALTS_OK);
  mesh_cnet_conn_init_v1(&client_conn, &client);
  mesh_cnet_conn_init_v1(&server_conn, &client);

  snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%u", (unsigned)port);
  memset(&connect_opts, 0, sizeof(connect_opts));
  connect_opts.uri = uri;
  connect_opts.observer = mesh_cnet_conn_observer_v1(&client_conn);
  check_equal(cnet_connect(&client, &connect_opts, &client_handle), SALTS_OK);
  mesh_cnet_conn_attach_v1(&client_conn, client_handle);

  {
    uint64_t deadline = monotonic_ms() + TEST_IO_TIMEOUT_MS;
    while (!ready && monotonic_ms() < deadline) {
      size_t events = 0u;
      (void)cnet_client_poll(&client, 10u, &events);
      check_equal(cnet_listener_wait(&listener, 10u, &ready), SALTS_OK);
    }
  }
  check_true(ready != 0);
  server_obs = mesh_cnet_conn_observer_v1(&server_conn);
  check_equal(cnet_listener_accept(&listener, &client, &server_obs,
                                   &server_handle),
              SALTS_OK);
  mesh_cnet_conn_attach_v1(&server_conn, server_handle);
  check_equal(mesh_cnet_conn_wait_connected_v1(&client_conn, TEST_IO_TIMEOUT_MS),
              SALTS_OK);

  memset(&transport, 0, sizeof(transport));
  check_equal(mesh_mgmt_transport_init_coronet_v1(&transport, &client_conn),
              MESH_MGMT_TRANSPORT_SECURE_CHANNEL_REQUIRED);
  check_false(transport.initialized);

  (void)cnet_close(&client, client_handle);
  (void)cnet_close(&client, server_handle);
  (void)cnet_client_stop(&client, 1000u);
  (void)cnet_client_destroy(&client);
  mesh_cnet_conn_destroy_v1(&client_conn);
  mesh_cnet_conn_destroy_v1(&server_conn);
  (void)cnet_listener_close(&listener);
  (void)cnet_listener_destroy(&listener);
}

spec("mesh management CNet transport") {
  describe("secure socket boundary") {
    it("exchanges a framed MMP message over a real TLS 1.3 loopback") {
      test_tls13_loopback_carries_one_framed_mmp_exchange();
    }
    it("rejects raw TCP before allocating transport state") {
      test_raw_tcp_socket_is_rejected_before_transport_state();
    }
  }
}
