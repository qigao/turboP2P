#include <tinytest.h>

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <memory/buffer.h>
#include <native_io.h>
#include <turboraft/raft_peer_handshake.h>
#include <turboraft/raft_transport.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Single-process CNet mTLS 1.3 peer handshake with TurboRaft HELLO/ACK:
 * mutual certificate verification is required so both sides authenticate the
 * peer leaf SHA-256 fingerprint before completing the Raft handshake exchange. */

#ifndef M3_TEST_TLS_DIR
#define M3_TEST_TLS_DIR "mesh/tests/data/m3tls"
#endif

static const char k_node1_fp[] =
    "sha256:11c0853faa8a07687488fef5a144c0186cb119993e9ec5a746857959960167b6";
static const char k_node2_fp[] =
    "sha256:55f7ec0868bd21e5c17723f1bd6854ef3ae3314f72c6e0ffa460f4ef8caa9a77";

typedef struct {
  cnet_client *client;
  cnet_connection conn;
  int has_conn;
  tr_raft_node_id_t local_node_id;
  tr_raft_node_id_t expected_peer_node_id;
  const char *expected_peer_fp;
  tr_raft_handshake_exchange_t *exchange;
  tr_raft_handshake_result_t result;
  int done;
  int failed;
  int closed;
} tls_hs_side_t;

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void free_heap_bytes(void *data, void *user_data) {
  (void)user_data;
  free(data);
}

static int send_copied(cnet_client *client, cnet_connection conn,
                       const uint8_t *data, size_t size) {
  uint8_t *copy = (uint8_t *)malloc(size);
  mem_buffer_t *buf;
  int rc;
  if (!copy) return SALTS_ENOMEM;
  memcpy(copy, data, size);
  buf = mem_wrap_external(copy, size, free_heap_bytes, NULL);
  if (!buf) {
    free(copy);
    return SALTS_ENOMEM;
  }
  mem_set_used(buf, size);
  rc = cnet_send_buffer(client, conn, buf);
  mem_buffer_release(buf);
  return rc;
}

static void fill_raft_handshake_config(tr_raft_handshake_config_t *config,
                                       tr_raft_node_id_t node_id) {
  memset(config, 0, sizeof(*config));
  memset(&config->cluster_id, 0x4d, sizeof(config->cluster_id));
  config->local_node_id = node_id;
  memset(&config->process_incarnation, (int)(0x30u + node_id),
         sizeof(config->process_incarnation));
  config->config_epoch = 1u;
  config->wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  config->wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  config->wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  config->wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  config->max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE;
  config->max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES;
}

static void side_on_send(void *user, cnet_connection conn, size_t size) {
  (void)user;
  (void)conn;
  (void)size;
}

static void side_on_state(void *user, cnet_connection conn,
                          cnet_connection_state state,
                          const cnet_error *error) {
  tls_hs_side_t *side = (tls_hs_side_t *)user;
  (void)error;
  if (!side) return;
  side->conn = conn;
  side->has_conn = 1;

  if (state == CNET_CONNECTION_CONNECTED) {
    char hex_buf[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
    char fp_buf[96];
    tr_raft_handshake_config_t hs_cfg;
    uint8_t hello[TR_RAFT_HANDSHAKE_PACKET_SIZE];
    size_t hello_size = 0u;

    memset(hex_buf, 0, sizeof(hex_buf));
    if (cnet_tls_peer_certificate_sha256(side->client, conn, hex_buf) != SALTS_OK) {
      side->failed = 1;
      side->done = 1;
      (void)cnet_close(side->client, conn);
      return;
    }
    snprintf(fp_buf, sizeof(fp_buf), "sha256:%s", hex_buf);
    if (strcmp(fp_buf, side->expected_peer_fp) != 0) {
      side->failed = 1;
      side->done = 1;
      (void)cnet_close(side->client, conn);
      return;
    }

    fill_raft_handshake_config(&hs_cfg, side->local_node_id);
    if (tr_raft_handshake_exchange_create(&hs_cfg, side->expected_peer_node_id,
                                          &side->exchange) != SALTS_OK ||
        tr_raft_handshake_exchange_start(side->exchange, hello, sizeof(hello),
                                         &hello_size) != SALTS_OK ||
        send_copied(side->client, conn, hello, hello_size) != SALTS_OK ||
        cnet_receive(side->client, conn, 8u) != SALTS_OK) {
      side->failed = 1;
      side->done = 1;
      (void)cnet_close(side->client, conn);
      return;
    }
  } else if (state == CNET_CONNECTION_CLOSED ||
             state == CNET_CONNECTION_FAILED) {
    side->closed = 1;
    if (!side->done) {
      side->failed = 1;
      side->done = 1;
    }
  }
}

static void side_on_receive(void *user, cnet_connection conn,
                            const cnet_receive_view *view) {
  tls_hs_side_t *side = (tls_hs_side_t *)user;
  size_t consumed = 0u;
  uint8_t reply[TR_RAFT_HANDSHAKE_PACKET_SIZE];
  size_t reply_size = 0u;
  tr_raft_handshake_exchange_state_t ex_state = TR_RAFT_HANDSHAKE_EXCHANGE_NEW;

  if (!side || !side->exchange || !view || side->done) return;
  if (tr_raft_handshake_exchange_feed(side->exchange,
                                      (const uint8_t *)view->data, view->size,
                                      &consumed, reply, sizeof(reply),
                                      &reply_size) != SALTS_OK) {
    side->failed = 1;
    side->done = 1;
    (void)cnet_close(side->client, conn);
    return;
  }
  if (reply_size > 0u) {
    if (send_copied(side->client, conn, reply, reply_size) != SALTS_OK) {
      side->failed = 1;
      side->done = 1;
      (void)cnet_close(side->client, conn);
      return;
    }
  }
  (void)tr_raft_handshake_exchange_get_state(side->exchange, &ex_state);
  if (ex_state == TR_RAFT_HANDSHAKE_EXCHANGE_COMPLETE) {
    if (tr_raft_handshake_exchange_get_result(side->exchange, &side->result) != SALTS_OK ||
        !side->result.complete) {
      side->failed = 1;
    }
    side->done = 1;
  } else if (ex_state == TR_RAFT_HANDSHAKE_EXCHANGE_FAULTED) {
    side->failed = 1;
    side->done = 1;
    (void)cnet_close(side->client, conn);
  }
  if (!side->done) {
    (void)cnet_receive(side->client, conn, 1u);
  }
}

static void test_tls_handshake_completes(void) {
  char ca_path[256];
  char node1_cert[256];
  char node1_key[256];
  char node2_cert[256];
  char node2_key[256];
  cnet_client_config cnet_cfg;
  cnet_client server_cnet;
  cnet_client client_cnet;
  cnet_listener_config l_cfg;
  cnet_listener listener;
  cnet_tls_server_config server_tls_cfg;
  cnet_tls_server server_tls;
  cnet_tls_client_config client_tls_cfg;
  cnet_tls_client client_tls;
  cnet_connect_options connect_opts;
  cnet_observer server_obs;
  cnet_observer client_obs;
  tls_hs_side_t server_side;
  tls_hs_side_t client_side;
  cnet_connection client_conn = {0};
  int accepted = 0;
  uint64_t deadline;

  snprintf(ca_path, sizeof(ca_path), "%s/m3ca.crt", M3_TEST_TLS_DIR);
  snprintf(node1_cert, sizeof(node1_cert), "%s/node1.crt", M3_TEST_TLS_DIR);
  snprintf(node1_key, sizeof(node1_key), "%s/node1.key", M3_TEST_TLS_DIR);
  snprintf(node2_cert, sizeof(node2_cert), "%s/node2.crt", M3_TEST_TLS_DIR);
  snprintf(node2_key, sizeof(node2_key), "%s/node2.key", M3_TEST_TLS_DIR);

  memset(&server_cnet, 0, sizeof(server_cnet));
  memset(&client_cnet, 0, sizeof(client_cnet));
  memset(&listener, 0, sizeof(listener));
  memset(&server_tls, 0, sizeof(server_tls));
  memset(&client_tls, 0, sizeof(client_tls));
  memset(&cnet_cfg, 0, sizeof(cnet_cfg));
  cnet_cfg.backend = default_io_backend();
  cnet_cfg.connection_capacity = 8u;
  cnet_cfg.command_capacity = 64u;
  cnet_cfg.request_capacity = 64u;
  cnet_cfg.completion_batch_capacity = 32u;
  cnet_cfg.event_capacity = 64u;
  cnet_cfg.max_send_bytes = TR_RAFT_TRANSPORT_MAX_PACKET_SIZE;
  cnet_cfg.receive_buffer_bytes = 65536u;
  cnet_cfg.tls_io_buffer_bytes = 65536u;
  cnet_cfg.connect_timeout_ms = 5000u;
  cnet_cfg.write_timeout_ms = 5000u;
  cnet_cfg.tls_handshake_timeout_ms = 5000u;
  check_equal(SALTS_OK, cnet_client_init(&server_cnet, &cnet_cfg));
  check_equal(SALTS_OK, cnet_client_init(&client_cnet, &cnet_cfg));

  memset(&server_tls_cfg, 0, sizeof(server_tls_cfg));
  server_tls_cfg.size = sizeof(server_tls_cfg);
  server_tls_cfg.cert_file = node1_cert;
  server_tls_cfg.key_file = node1_key;
  server_tls_cfg.ca_file = ca_path;
  server_tls_cfg.client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED;
  server_tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  server_tls_cfg.minimum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  server_tls_cfg.maximum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  check_equal(SALTS_OK, cnet_tls_server_init(&server_tls, &server_tls_cfg));

  memset(&client_tls_cfg, 0, sizeof(client_tls_cfg));
  client_tls_cfg.size = sizeof(client_tls_cfg);
  client_tls_cfg.cert_file = node2_cert;
  client_tls_cfg.key_file = node2_key;
  client_tls_cfg.ca_file = ca_path;
  client_tls_cfg.server_name = "localhost";
  client_tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  client_tls_cfg.minimum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  client_tls_cfg.maximum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  check_equal(SALTS_OK, cnet_tls_client_init(&client_tls, &client_tls_cfg));

  memset(&l_cfg, 0, sizeof(l_cfg));
  l_cfg.backend = default_io_backend();
  l_cfg.host = "127.0.0.1";
  l_cfg.port = 18443u;
  l_cfg.backlog = 8u;
  check_equal(SALTS_OK, cnet_listener_init(&listener, &l_cfg));

  memset(&server_side, 0, sizeof(server_side));
  server_side.client = &server_cnet;
  server_side.local_node_id = 1u;
  server_side.expected_peer_node_id = 2u;
  server_side.expected_peer_fp = k_node2_fp;

  memset(&client_side, 0, sizeof(client_side));
  client_side.client = &client_cnet;
  client_side.local_node_id = 2u;
  client_side.expected_peer_node_id = 1u;
  client_side.expected_peer_fp = k_node1_fp;

  memset(&server_obs, 0, sizeof(server_obs));
  server_obs.user = &server_side;
  server_obs.on_state = side_on_state;
  server_obs.on_receive = side_on_receive;
  server_obs.on_send = side_on_send;

  memset(&client_obs, 0, sizeof(client_obs));
  client_obs.user = &client_side;
  client_obs.on_state = side_on_state;
  client_obs.on_receive = side_on_receive;
  client_obs.on_send = side_on_send;

  memset(&connect_opts, 0, sizeof(connect_opts));
  connect_opts.uri = "tls://127.0.0.1:18443";
  connect_opts.observer = client_obs;
  connect_opts.tls_client = &client_tls;
  check_equal(SALTS_OK, cnet_connect(&client_cnet, &connect_opts, &client_conn));

  deadline = monotonic_ms() + 10000u;
  while (monotonic_ms() < deadline && (!server_side.done || !client_side.done)) {
    size_t events = 0u;
    (void)cnet_client_poll(&client_cnet, 1u, &events);
    if (!accepted) {
      cnet_connection server_conn = {0};
      int rc = cnet_listener_accept_tls(&listener, &server_cnet, &server_tls,
                                        &server_obs, &server_conn);
      if (rc == SALTS_OK) {
        accepted = 1;
      }
    }
    (void)cnet_client_poll(&server_cnet, 5u, &events);
  }

  check_equal(1, accepted);
  check_equal(0, server_side.failed);
  check_equal(0, client_side.failed);
  check_equal(1, server_side.done);
  check_equal(1, client_side.done);
  check_equal(1, server_side.result.complete);
  check_equal(1, client_side.result.complete);
  check_equal(2u, server_side.result.peer_node_id);
  check_equal(1u, client_side.result.peer_node_id);

  if (server_side.has_conn && !server_side.closed) {
    (void)cnet_close(&server_cnet, server_side.conn);
  }
  if (client_side.has_conn && !client_side.closed) {
    (void)cnet_close(&client_cnet, client_side.conn);
  }
  deadline = monotonic_ms() + 2000u;
  while (monotonic_ms() < deadline && (!server_side.closed || !client_side.closed)) {
    size_t events = 0u;
    (void)cnet_client_poll(&server_cnet, 5u, &events);
    (void)cnet_client_poll(&client_cnet, 5u, &events);
  }

  if (server_side.exchange) tr_raft_handshake_exchange_destroy(server_side.exchange);
  if (client_side.exchange) tr_raft_handshake_exchange_destroy(client_side.exchange);
  (void)cnet_listener_close(&listener);
  cnet_listener_destroy(&listener);
  cnet_tls_client_destroy(&client_tls);
  cnet_tls_server_destroy(&server_tls);
  cnet_client_destroy(&client_cnet);
  cnet_client_destroy(&server_cnet);
}

spec("m3 raft tls handshake") {
  describe("CNet mTLS 1.3 + TurboRaft peer handshake") {
    it("completes HELLO/ACK with verified leaf SHA-256 fingerprint pinning (mTLS)") {
      test_tls_handshake_completes();
    }
  }
}
