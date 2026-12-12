#include <tinytest.h>

#include "mesh_stream_kcp_adapter.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <string.h>

/* P7: bind mesh_stream_live to a real CNet KCP packet endpoint with
 * CNET_KCP_SECURITY_PSK_V1 + Reed-Solomon FEC. The live FEC group maps to
 * cnet_kcp_fec_config and the session io is bridged to cnet_packet_send /
 * cnet_packet_poll. */

#define TEST_PSK_SIZE CNET_KCP_PSK_BYTES
#define TEST_BLOCK 64u
#define TEST_BLOCKS 6u
#define TEST_RECV_TIMEOUT_MS 20u
#define TEST_RUN_TIMEOUT_MS 10000u

static const uint8_t TEST_PSK[TEST_PSK_SIZE] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a, 0x79, 0x88,
    0x97, 0xa6, 0xb5, 0xc4, 0xd3, 0xe2, 0xf1, 0x01};

static native_io_backend_kind test_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void fill_block(uint8_t *out, size_t len, uint64_t id) {
  for (size_t i = 0u; i < len; i++)
    out[i] = (uint8_t)(id * 29u + i * 11u + (i >> 3u));
}

static void make_live_config(mesh_stream_live_config_v1_t *config) {
  memset(config, 0, sizeof(*config));
  for (size_t i = 0u; i < MESH_STREAM_LIVE_STREAM_ID_SIZE; i++)
    config->stream_id[i] = (uint8_t)(0x30u + i);
  config->window_groups = 8u;
  config->skip_gap_groups = 2u;
  config->max_block_bytes = TEST_BLOCK;
  config->fec_data_shards = 2u;
  config->fec_parity_shards = 1u;
  config->join_seq = 0u;
}

static void init_kcp_endpoint_cfg(cnet_packet_endpoint_config *cfg,
                                  const cnet_kcp_fec_config *fec,
                                  const cnet_packet_observer *observer) {
  size_t max_dgram = 2048u;

  *cfg = (cnet_packet_endpoint_config)CNET_PACKET_ENDPOINT_CONFIG_INIT;
  cfg->protocol = CNET_PACKET_KCP;
  cfg->session_capacity = 4u;
  cfg->datagram.backend = test_io_backend();
  cfg->datagram.host = "127.0.0.1";
  cfg->datagram.port = 0u;
  cfg->datagram.send_capacity = 64u;
  cfg->datagram.request_capacity = 128u;
  cfg->datagram.completion_batch_capacity = 32u;
  if (fec && fec->backend == CNET_KCP_FEC_REED_SOLOMON &&
      (size_t)fec->max_payload_bytes + CNET_KCP_SECURE_RECORD_OVERHEAD + 64u >
          max_dgram) {
    max_dgram = (size_t)fec->max_payload_bytes +
                CNET_KCP_SECURE_RECORD_OVERHEAD + 64u;
  }
  cfg->datagram.max_datagram_bytes = max_dgram;
  cfg->datagram.receive_buffer_bytes = max_dgram * 2u;
  cfg->kcp.mtu = 1200u;
  cfg->kcp.interval_ms = 10u;
  cfg->kcp.fast_resend = 2u;
  cfg->kcp.no_congestion_window = true;
  cfg->security.mode = CNET_KCP_SECURITY_PSK_V1;
  memcpy(cfg->security.pre_shared_key, TEST_PSK, TEST_PSK_SIZE);
  if (fec && fec->backend == CNET_KCP_FEC_REED_SOLOMON)
    cfg->security.fec = *fec;
  if (observer)
    cfg->observer = *observer;
}

typedef struct {
  cnet_packet_endpoint *endpoint;
  cnet_packet_session session;
  int session_open;
  int session_closed;
  mesh_stream_kcp_io_t *kcp_io;
  uint8_t got[TEST_BLOCKS][TEST_BLOCK];
  uint64_t seqs[TEST_BLOCKS];
  size_t lens[TEST_BLOCKS];
  size_t delivered;
  int ok;
  int done;
} kcp_server_state_t;

static int server_on_admit(void *user, cnet_packet_endpoint *endpoint,
                           cnet_packet_protocol protocol,
                           const cnet_datagram_peer *peer,
                           uint32_t conversation) {
  (void)user;
  (void)endpoint;
  (void)protocol;
  (void)peer;
  (void)conversation;
  return SALTS_OK;
}

static void server_on_state(void *user, cnet_packet_endpoint *endpoint,
                            cnet_packet_session session,
                            cnet_packet_session_state state,
                            const cnet_datagram_peer *peer,
                            uint32_t conversation) {
  kcp_server_state_t *st = (kcp_server_state_t *)user;

  (void)endpoint;
  (void)peer;
  (void)conversation;
  if (state == CNET_PACKET_SESSION_OPEN) {
    st->session = session;
    st->session_open = 1;
  } else if (state == CNET_PACKET_SESSION_CLOSED) {
    st->session_closed = 1;
    if (st->kcp_io)
      mesh_stream_kcp_adapter_io_on_closed_v1(st->kcp_io, SALTS_OK);
  }
}

static void server_on_receive(void *user, cnet_packet_endpoint *endpoint,
                              cnet_packet_session session,
                              const cnet_receive_view *view) {
  kcp_server_state_t *st = (kcp_server_state_t *)user;

  (void)endpoint;
  (void)session;
  if (st->kcp_io && view && view->data && view->size > 0u)
    mesh_stream_kcp_adapter_io_on_receive_v1(st->kcp_io, view->data,
                                             view->size);
}

static void server_on_error(void *user, cnet_packet_endpoint *endpoint,
                            cnet_packet_session session, int status) {
  kcp_server_state_t *st = (kcp_server_state_t *)user;

  (void)endpoint;
  (void)session;
  if (st->kcp_io)
    mesh_stream_kcp_adapter_io_on_closed_v1(st->kcp_io, status);
}

static int server_thread_fn(void *arg) {
  kcp_server_state_t *st = (kcp_server_state_t *)arg;
  mesh_stream_live_config_v1_t config;
  mesh_stream_live_io_v1_t io;
  mesh_stream_live_t *rx = NULL;
  uint64_t deadline = monotonic_ms() + TEST_RUN_TIMEOUT_MS;

  while (!st->session_open && monotonic_ms() < deadline) {
    size_t events = 0u;
    (void)cnet_packet_poll(st->endpoint, 5u, &events);
  }
  if (!st->session_open) {
    st->ok = 0;
    st->done = 1;
    return 0;
  }
  if (mesh_stream_kcp_adapter_io_create_v1(
          st->endpoint, st->session, TEST_RECV_TIMEOUT_MS,
          TEST_BLOCK + MESH_STREAM_LIVE_FRAME_HEADER_SIZE, &st->kcp_io) !=
      MESH_STREAM_KCP_ADAPTER_OK) {
    st->ok = 0;
    st->done = 1;
    return 0;
  }
  if (mesh_stream_kcp_adapter_io_live_io_v1(st->kcp_io, &io) !=
      MESH_STREAM_KCP_ADAPTER_OK) {
    mesh_stream_kcp_adapter_io_destroy_v1(st->kcp_io);
    st->kcp_io = NULL;
    st->ok = 0;
    st->done = 1;
    return 0;
  }
  make_live_config(&config);
  rx = mesh_stream_live_create(MESH_STREAM_LIVE_ROLE_RECEIVER, &config, &io);
  if (!rx) {
    mesh_stream_kcp_adapter_io_destroy_v1(st->kcp_io);
    st->kcp_io = NULL;
    st->ok = 0;
    st->done = 1;
    return 0;
  }

  while (monotonic_ms() < deadline) {
    size_t len = 0u;
    uint64_t seq = 0u;
    mesh_stream_live_result_t rc = mesh_stream_live_receiver_pump(
        rx, st->got[st->delivered], TEST_BLOCK, &len, &seq);

    if (rc == MESH_STREAM_LIVE_END)
      break;
    if (rc == MESH_STREAM_LIVE_AGAIN)
      continue;
    if (rc != MESH_STREAM_LIVE_OK || st->delivered >= TEST_BLOCKS) {
      st->ok = 0;
      break;
    }
    st->seqs[st->delivered] = seq;
    st->lens[st->delivered] = len;
    st->delivered++;
  }

  mesh_stream_live_destroy(rx);
  mesh_stream_kcp_adapter_io_destroy_v1(st->kcp_io);
  st->kcp_io = NULL;
  st->done = 1;
  return 0;
}

typedef struct {
  int open;
  int closed;
  mesh_stream_kcp_io_t *kcp_io;
} kcp_client_state_t;

static void client_on_state(void *user, cnet_packet_endpoint *endpoint,
                            cnet_packet_session session,
                            cnet_packet_session_state state,
                            const cnet_datagram_peer *peer,
                            uint32_t conversation) {
  kcp_client_state_t *st = (kcp_client_state_t *)user;

  (void)endpoint;
  (void)session;
  (void)peer;
  (void)conversation;
  if (state == CNET_PACKET_SESSION_OPEN)
    st->open = 1;
  else if (state == CNET_PACKET_SESSION_CLOSED)
    st->closed = 1;
}

static void client_on_receive(void *user, cnet_packet_endpoint *endpoint,
                              cnet_packet_session session,
                              const cnet_receive_view *view) {
  kcp_client_state_t *st = (kcp_client_state_t *)user;

  (void)endpoint;
  (void)session;
  if (st->kcp_io && view && view->data && view->size > 0u)
    mesh_stream_kcp_adapter_io_on_receive_v1(st->kcp_io, view->data,
                                             view->size);
}

/* ---- fec config mapping ---- */

static void test_fec_config_mapping(void) {
  mesh_stream_live_config_v1_t live;
  cnet_kcp_fec_config fec;

  /* No live FEC -> disabled transport FEC. */
  make_live_config(&live);
  live.fec_data_shards = 0u;
  live.fec_parity_shards = 0u;
  check_equal(MESH_STREAM_KCP_ADAPTER_OK,
              mesh_stream_kcp_adapter_fec_config_v1(&live, &fec));
  check_equal(fec.backend, CNET_KCP_FEC_NONE);

  /* Live FEC 2+1 -> Reed-Solomon with the same shards and block payload. */
  make_live_config(&live);
  check_equal(MESH_STREAM_KCP_ADAPTER_OK,
              mesh_stream_kcp_adapter_fec_config_v1(&live, &fec));
  check_equal(fec.backend, CNET_KCP_FEC_REED_SOLOMON);
  check_equal(fec.data_shards, 2u);
  check_equal(fec.parity_shards, 1u);
  check_equal(fec.max_payload_bytes, TEST_BLOCK);
  check_equal(fec.receive_group_count, 16u);

  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_fec_config_v1(NULL, &fec));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_fec_config_v1(&live, NULL));

  /* Parity without data is invalid. */
  make_live_config(&live);
  live.fec_data_shards = 0u;
  live.fec_parity_shards = 1u;
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_fec_config_v1(&live, &fec));
}

/* ---- KCP FEC binding on a real CNet packet endpoint ---- */

static void test_kcp_fec_socket_binding(void) {
  mesh_stream_live_config_v1_t live;
  cnet_kcp_fec_config fec;
  cnet_packet_endpoint endpoint = {NULL};
  cnet_packet_endpoint_config cfg;
  cnet_packet_observer obs;
  uint16_t port = 0u;

  make_live_config(&live);
  live.max_block_bytes = 1248u;
  check_equal(MESH_STREAM_KCP_ADAPTER_OK,
              mesh_stream_kcp_adapter_fec_config_v1(&live, &fec));
  check_equal(fec.backend, CNET_KCP_FEC_REED_SOLOMON);
  check_equal(fec.data_shards, 2u);
  check_equal(fec.parity_shards, 1u);

  memset(&obs, 0, sizeof(obs));
  obs.on_admit = server_on_admit;
  obs.on_receive = server_on_receive;
  init_kcp_endpoint_cfg(&cfg, &fec, &obs);
  check_equal(cnet_packet_endpoint_init(&endpoint, &cfg), SALTS_OK);
  check_equal(cnet_packet_endpoint_port(&endpoint, &port), SALTS_OK);
  check_true(port != 0u);
  check_equal(cnet_packet_endpoint_stop(&endpoint, 1000u), SALTS_OK);
  check_equal(cnet_packet_endpoint_destroy(&endpoint), SALTS_OK);
}

/* ---- live session over a real CNet KCP loopback ---- */

static void test_kcp_live_loopback(void) {
  cnet_packet_endpoint server = {NULL};
  cnet_packet_endpoint client = {NULL};
  cnet_packet_endpoint_config server_cfg;
  cnet_packet_endpoint_config client_cfg;
  cnet_packet_observer server_obs;
  cnet_packet_observer client_obs;
  kcp_server_state_t srv_state;
  kcp_client_state_t cli_state;
  cnet_datagram_peer server_peer;
  cnet_packet_session client_session = {0};
  mesh_stream_live_config_v1_t live_config;
  mesh_stream_live_io_v1_t io;
  mesh_stream_live_t *tx = NULL;
  thrd_t server_thread;
  uint16_t server_port = 0u;
  uint8_t block[TEST_BLOCK];
  uint64_t seq = 0u;
  uint64_t deadline;
  int thread_rc = 0;

  memset(&srv_state, 0, sizeof(srv_state));
  srv_state.endpoint = &server;
  srv_state.ok = 1;

  memset(&server_obs, 0, sizeof(server_obs));
  server_obs.on_admit = server_on_admit;
  server_obs.on_state = server_on_state;
  server_obs.on_receive = server_on_receive;
  server_obs.on_error = server_on_error;
  server_obs.user = &srv_state;
  init_kcp_endpoint_cfg(&server_cfg, NULL, &server_obs);
  check_equal(cnet_packet_endpoint_init(&server, &server_cfg), SALTS_OK);
  check_equal(cnet_packet_endpoint_port(&server, &server_port), SALTS_OK);
  check_true(server_port != 0u);

  check_equal(thrd_create(&server_thread, server_thread_fn, &srv_state),
              thrd_success);

  memset(&cli_state, 0, sizeof(cli_state));
  memset(&client_obs, 0, sizeof(client_obs));
  client_obs.on_state = client_on_state;
  client_obs.on_receive = client_on_receive;
  client_obs.user = &cli_state;
  init_kcp_endpoint_cfg(&client_cfg, NULL, &client_obs);
  check_equal(cnet_packet_endpoint_init(&client, &client_cfg), SALTS_OK);

  memset(&server_peer, 0, sizeof(server_peer));
  server_peer.family = CNET_DATAGRAM_ADDRESS_IPV4;
  server_peer.port = server_port;
  server_peer.address[0] = 127u;
  server_peer.address[1] = 0u;
  server_peer.address[2] = 0u;
  server_peer.address[3] = 1u;

  check_equal(cnet_packet_session_open(&client, &server_peer, 0u,
                                       &client_session),
              SALTS_OK);
  deadline = monotonic_ms() + TEST_RUN_TIMEOUT_MS;
  while (!cli_state.open && monotonic_ms() < deadline) {
    size_t events = 0u;
    (void)cnet_packet_poll(&client, 5u, &events);
  }
  check_equal(cli_state.open, 1);

  check_equal(mesh_stream_kcp_adapter_io_create_v1(
                  &client, client_session, TEST_RECV_TIMEOUT_MS,
                  TEST_BLOCK + MESH_STREAM_LIVE_FRAME_HEADER_SIZE,
                  &cli_state.kcp_io),
              MESH_STREAM_KCP_ADAPTER_OK);
  check_equal(mesh_stream_kcp_adapter_io_live_io_v1(cli_state.kcp_io, &io),
              MESH_STREAM_KCP_ADAPTER_OK);

  make_live_config(&live_config);
  tx = mesh_stream_live_create(MESH_STREAM_LIVE_ROLE_SENDER, &live_config, &io);
  check_not_null(tx);
  for (size_t i = 0u; i < TEST_BLOCKS; i++) {
    fill_block(block, TEST_BLOCK, i);
    check_equal(mesh_stream_live_sender_produce(tx, block, TEST_BLOCK, &seq),
                MESH_STREAM_LIVE_OK);
  }
  check_equal(mesh_stream_live_sender_finish(tx), MESH_STREAM_LIVE_OK);
  mesh_stream_live_destroy(tx);

  deadline = monotonic_ms() + TEST_RUN_TIMEOUT_MS;
  while (!srv_state.done && monotonic_ms() < deadline) {
    size_t events = 0u;
    (void)cnet_packet_poll(&client, 5u, &events);
  }

  check_equal(thrd_join(server_thread, &thread_rc), thrd_success);
  check_equal(srv_state.ok, 1);
  check_equal(srv_state.done, 1);
  check_equal(srv_state.delivered, TEST_BLOCKS);
  {
    /* 2 data + 1 parity groups: delivered data seqs are 0,1,3,4,6,7. */
    static const uint64_t exp_seqs[TEST_BLOCKS] = {0u, 1u, 3u, 4u, 6u, 7u};

    for (size_t i = 0u; i < srv_state.delivered; i++) {
      check_equal(srv_state.seqs[i], exp_seqs[i]);
      check_equal(srv_state.lens[i], TEST_BLOCK);
      fill_block(block, TEST_BLOCK,
                 (srv_state.seqs[i] / 3u) * 2u + (srv_state.seqs[i] % 3u));
      check_equal(srv_state.got[i], block, TEST_BLOCK);
    }
  }

  mesh_stream_kcp_adapter_io_destroy_v1(cli_state.kcp_io);
  (void)cnet_packet_session_close(&client, client_session);
  (void)cnet_packet_endpoint_stop(&client, 1000u);
  (void)cnet_packet_endpoint_destroy(&client);
  (void)cnet_packet_endpoint_stop(&server, 1000u);
  (void)cnet_packet_endpoint_destroy(&server);
}

/* ---- invalid args ---- */

static void test_invalid_args(void) {
  mesh_stream_live_io_v1_t io;
  mesh_stream_kcp_io_t *kcp_io = (mesh_stream_kcp_io_t *)&io;
  cnet_packet_endpoint fake_ep = {NULL};
  cnet_packet_session valid_sess = {1u, 1u};
  cnet_packet_session zero_sess = {0u, 0u};

  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_create_v1(NULL, valid_sess, 30u, 128u,
                                                   &kcp_io));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_create_v1(&fake_ep, zero_sess, 30u,
                                                   128u, &kcp_io));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_create_v1(&fake_ep, valid_sess, 0u,
                                                   128u, &kcp_io));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_create_v1(&fake_ep, valid_sess, 30u,
                                                   0u, &kcp_io));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_create_v1(&fake_ep, valid_sess, 30u,
                                                   128u, NULL));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_live_io_v1(NULL, &io));
  check_equal(MESH_STREAM_KCP_ADAPTER_INVALID_ARG,
              mesh_stream_kcp_adapter_io_live_io_v1(kcp_io, NULL));
  mesh_stream_kcp_adapter_io_destroy_v1(NULL);
}

spec("mesh stream kcp adapter") {
  describe("KCP transport binding") {
    it("maps live FEC groups to the KCP Reed-Solomon config") {
      test_fec_config_mapping();
    }
    it("applies the mapped FEC config to a real KCP packet endpoint") {
      test_kcp_fec_socket_binding();
    }
    it("carries a live session over a CNet KCP loopback") {
      test_kcp_live_loopback();
    }
    it("rejects invalid arguments") {
      test_invalid_args();
    }
  }
}
