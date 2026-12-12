#include <tinytest.h>

#include "mesh_stream_coronet_adapter.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <file/fs.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_FRAME_MAX 128u
#define TEST_IO_TIMEOUT_MS 5000u
#define TEST_SEND_HWM 256u
#define TEST_STREAM_EPOCH 31u
#define TEST_AUTH_NOW_MS 1000u
#define TEST_PENDING_RESULT -1000

static const uint8_t TEST_PAYLOAD[] = {1u, 2u, 3u, 4u, 5u, 6u};
static const uint8_t REASON_NORMAL[] = {0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0x00u};
static const uint8_t INITIATOR_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};
static const uint8_t RESPONDER_PRIVATE_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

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

typedef struct {
  cnet_listener *listener;
  cnet_tls_server *tls_server;
  mesh_stream_transport_config_v1_t config;
  mesh_stream_bind_store_v1_t bind_store;
  mesh_stream_bind_ticket_v1_t bind_ticket;
  mesh_stream_coronet_authorization_v1_t server_authorization;
  mesh_stream_coronet_authorization_v1_t client_authorization;
  uint8_t open_frame[96];
  size_t open_frame_len;
  uint8_t first_data_frame[64];
  size_t first_data_frame_len;
  uint8_t terminal_frames[128];
  size_t terminal_frames_len;
  int server_result;
  int accept_valid;
  int window_valid;
  size_t event_count;
  size_t data_bytes;
  mesh_stream_channel_state_t final_channel_state;
} cnet_stream_test_state_t;

static void fill_bytes(uint8_t *bytes, size_t length, uint8_t first) {
  for (size_t i = 0u; i < length; i++)
    bytes[i] = (uint8_t)(first + i);
}

static void write_u16(uint8_t *bytes, uint16_t value) {
  bytes[0] = (uint8_t)(value >> 8u);
  bytes[1] = (uint8_t)value;
}

static void write_u64(uint8_t *bytes, uint64_t value) {
  for (size_t i = 0u; i < sizeof(value); i++)
    bytes[i] = (uint8_t)(value >> (56u - i * 8u));
}

static void fill_stream_id(uint8_t stream_id[MESH_STREAM_ID_SIZE]) {
  for (size_t i = 0u; i < MESH_STREAM_ID_SIZE; i++)
    stream_id[i] = (uint8_t)(0x20u + i);
}

static mesh_stream_transport_config_v1_t test_config(void) {
  mesh_stream_transport_config_v1_t config;

  memset(&config, 0, sizeof(config));
  fill_stream_id(config.receiver.stream_id);
  config.receiver.stream_epoch = TEST_STREAM_EPOCH;
  config.receiver.max_frame_size = TEST_FRAME_MAX;
  config.receiver.initial_receive_window = 8u;
  config.receiver.max_receive_window = 16u;
  config.receiver.max_total_size = 100u;
  config.receiver.allowed_class_mask = MESH_STREAM_CLASS_MEDIA_MASK;
  config.window_update_threshold = 4u;
  config.receive_timeout_ms = TEST_IO_TIMEOUT_MS;
  config.send_high_watermark = TEST_SEND_HWM;
  return config;
}

static mesh_stream_channel_admission_v1_t test_admission(void) {
  mesh_stream_channel_admission_v1_t admission;

  memset(&admission, 0, sizeof(admission));
  for (size_t i = 0u; i < sizeof(admission.remote_peer_id); i++)
    admission.remote_peer_id[i] = (uint8_t)(0x40u + i);
  admission.generation = TEST_STREAM_EPOCH;
  fill_stream_id(admission.stream_id);
  admission.stream_epoch = TEST_STREAM_EPOCH;
  return admission;
}

static mesh_stream_coronet_authorization_v1_t
test_forged_authorization(const mesh_stream_channel_admission_v1_t *admission) {
  mesh_stream_coronet_authorization_v1_t authorization;

  memset(&authorization, 0, sizeof(authorization));
  authorization.ticket.issued_at_ms = TEST_AUTH_NOW_MS - 1u;
  authorization.ticket.expires_at_ms = TEST_AUTH_NOW_MS + 1u;
  memcpy(authorization.ticket.claims.responder_node_id, admission->remote_peer_id,
         sizeof(admission->remote_peer_id));
  memcpy(authorization.ticket.claims.stream_id, admission->stream_id,
         sizeof(admission->stream_id));
  authorization.ticket.claims.stream_epoch = admission->stream_epoch;
  authorization.ticket.claims.admission_generation = admission->generation;
  memset(authorization.channel_binding, 0xa5, sizeof(authorization.channel_binding));
  authorization.local_role = MESH_STREAM_CORONET_ROLE_INITIATOR;
  authorization.authenticated = 1u;
  return authorization;
}

static int prepare_bind_ticket(cnet_stream_test_state_t *state) {
  mesh_stream_bind_store_config_v1_t store_config = {1u, 5000u};
  mesh_stream_bind_claims_v1_t claims;

  memset(&claims, 0, sizeof(claims));
  fill_bytes(claims.mesh_id_hash, sizeof(claims.mesh_id_hash), 0x10u);
  fill_bytes(claims.initiator_node_id, sizeof(claims.initiator_node_id), 0x40u);
  fill_bytes(claims.responder_node_id, sizeof(claims.responder_node_id), 0x80u);
  fill_stream_id(claims.stream_id);
  claims.stream_epoch = TEST_STREAM_EPOCH;
  claims.admission_generation = TEST_STREAM_EPOCH;
  if (mesh_mgmt_ed25519_public_from_private(INITIATOR_PRIVATE_KEY,
                                            claims.initiator_principal_key) !=
          MESH_MGMT_CRYPTO_OK ||
      mesh_mgmt_ed25519_public_from_private(RESPONDER_PRIVATE_KEY,
                                            claims.responder_principal_key) !=
          MESH_MGMT_CRYPTO_OK) {
    return -1;
  }
  if (mesh_stream_bind_store_init_v1(&state->bind_store, &store_config) !=
      MESH_STREAM_BIND_OK) {
    return -1;
  }
  return mesh_stream_bind_ticket_issue_v1(&state->bind_store, &claims,
                                          TEST_AUTH_NOW_MS, 1000u,
                                          &state->bind_ticket) ==
                 MESH_STREAM_BIND_OK
             ? 0
             : -1;
}

static size_t encode_frame(const mesh_stream_transport_config_v1_t *config,
                           uint8_t type, uint8_t flags, uint64_t sequence,
                           uint64_t offset, const uint8_t *metadata,
                           size_t metadata_len, const uint8_t *payload,
                           size_t payload_len, uint8_t *output,
                           size_t capacity) {
  mesh_stream_frame_input_t input;
  size_t output_len = 0u;

  memset(&input, 0, sizeof(input));
  input.type = type;
  input.flags = flags;
  memcpy(input.stream_id, config->receiver.stream_id, sizeof(input.stream_id));
  input.stream_epoch = config->receiver.stream_epoch;
  input.sequence = sequence;
  input.offset = offset;
  input.metadata = metadata;
  input.metadata_len = metadata_len;
  input.payload = payload;
  input.payload_len = payload_len;
  if (mesh_stream_frame_encode(&input, config->receiver.max_frame_size, output,
                               capacity, &output_len) != MESH_STREAM_CODEC_OK) {
    return 0u;
  }
  return output_len;
}

static int prepare_wire(cnet_stream_test_state_t *state) {
  uint8_t open_metadata[32];
  size_t cursor = 0u;

  write_u16(open_metadata, 1u);
  write_u16(open_metadata + 2u, 1u);
  open_metadata[4] = MESH_STREAM_CLASS_MEDIA;
  write_u16(open_metadata + 5u, 2u);
  write_u16(open_metadata + 7u, 8u);
  write_u64(open_metadata + 9u, 12u);

  state->open_frame_len =
      encode_frame(&state->config, MESH_STREAM_FRAME_OPEN, 0u, 0u, 0u,
                   open_metadata, 17u, NULL, 0u, state->open_frame,
                   sizeof(state->open_frame));
  state->first_data_frame_len = encode_frame(
      &state->config, MESH_STREAM_FRAME_DATA, 0u, 1u, 0u, NULL, 0u,
      TEST_PAYLOAD, sizeof(TEST_PAYLOAD), state->first_data_frame,
      sizeof(state->first_data_frame));
  cursor += encode_frame(
      &state->config, MESH_STREAM_FRAME_DATA, MESH_STREAM_FLAG_END_STREAM, 2u,
      6u, NULL, 0u, TEST_PAYLOAD, sizeof(TEST_PAYLOAD),
      state->terminal_frames + cursor, sizeof(state->terminal_frames) - cursor);
  cursor += encode_frame(
      &state->config, MESH_STREAM_FRAME_CLOSE, 0u, 3u, 12u, REASON_NORMAL,
      sizeof(REASON_NORMAL), NULL, 0u, state->terminal_frames + cursor,
      sizeof(state->terminal_frames) - cursor);
  state->terminal_frames_len = cursor;
  return state->open_frame_len != 0u && state->first_data_frame_len != 0u &&
                 state->terminal_frames_len != 0u
             ? 0
             : -1;
}

static int receive_exact(mesh_cnet_conn_v1_t *conn, uint8_t *out, size_t need) {
  return mesh_cnet_conn_recv_exact_v1(conn, out, need) == SALTS_OK ? 0 : -1;
}

static int receive_control(mesh_cnet_conn_v1_t *conn,
                           const mesh_stream_transport_config_v1_t *config,
                           uint8_t expected_type, uint64_t expected_sequence,
                           uint64_t expected_offset) {
  uint8_t frame[MESH_STREAM_FIXED_HEADER_SIZE];
  mesh_stream_frame_view_t view;
  size_t consumed = 0u;
  size_t required = 0u;

  if (receive_exact(conn, frame, sizeof(frame)) != 0)
    return -1;
  if (mesh_stream_frame_decode(frame, sizeof(frame),
                               config->receiver.max_frame_size, &view,
                               &consumed, &required) != MESH_STREAM_CODEC_OK ||
      consumed != sizeof(frame) || view.type != expected_type ||
      view.sequence != expected_sequence || view.offset != expected_offset ||
      view.metadata_len != 0u || view.payload_len != 0u) {
    return -2;
  }
  return 0;
}

static int accept_application_event(void *context,
                                    const mesh_stream_receive_event_v1_t *event) {
  cnet_stream_test_state_t *state = (cnet_stream_test_state_t *)context;

  state->event_count++;
  if (event->frame.type == MESH_STREAM_FRAME_DATA) {
    if (event->frame.payload_len != sizeof(TEST_PAYLOAD) ||
        memcmp(event->frame.payload, TEST_PAYLOAD, sizeof(TEST_PAYLOAD)) != 0) {
      return -1;
    }
    state->data_bytes += event->frame.payload_len;
  }
  return 0;
}

static int secure_server_thread_fn(void *arg) {
  cnet_stream_test_state_t *state = (cnet_stream_test_state_t *)arg;
  cnet_client server_client = {NULL};
  cnet_client_config cfg;
  mesh_cnet_conn_v1_t conn;
  cnet_observer obs;
  cnet_connection handle = {0};
  uint8_t init_frame[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept_frame[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t confirm_frame[MESH_STREAM_BIND_CONFIRM_SIZE];
  mesh_stream_registry_v1_t registry;
  mesh_stream_registry_config_v1_t reg_cfg = {2u, 2u, 1u};
  mesh_stream_channel_admission_v1_t admission = test_admission();
  mesh_stream_channel_handle_v1_t ch_handle = {0};
  int ready = 0;
  int rc = -1;

  init_client_cfg(&cfg);
  memset(&registry, 0, sizeof(registry));
  mesh_cnet_conn_init_v1(&conn, &server_client);
  mesh_cnet_conn_set_timeout_v1(&conn, TEST_IO_TIMEOUT_MS);

  if (cnet_client_init(&server_client, &cfg) != SALTS_OK)
    goto done;
  if (cnet_listener_wait(state->listener, TEST_IO_TIMEOUT_MS, &ready) !=
          SALTS_OK ||
      !ready) {
    goto cleanup;
  }
  obs = mesh_cnet_conn_observer_v1(&conn);
  if (cnet_listener_accept_tls(state->listener, &server_client,
                               state->tls_server, &obs, &handle) != SALTS_OK) {
    goto cleanup;
  }
  mesh_cnet_conn_attach_v1(&conn, handle);
  if (mesh_cnet_conn_wait_connected_v1(&conn, TEST_IO_TIMEOUT_MS) != SALTS_OK)
    goto cleanup;

  if (receive_exact(&conn, init_frame, sizeof(init_frame)) != 0)
    goto cleanup;
  if (mesh_stream_bind_responder_accept_coronet_v1(
          &state->bind_store, init_frame, sizeof(init_frame),
          RESPONDER_PRIVATE_KEY, &conn, TEST_AUTH_NOW_MS, accept_frame) !=
      MESH_STREAM_BIND_OK) {
    goto cleanup;
  }
  if (receive_exact(&conn, confirm_frame, sizeof(confirm_frame)) != 0)
    goto cleanup;
  if (mesh_stream_bind_responder_finish_coronet_v1(
          &state->bind_store, confirm_frame, sizeof(confirm_frame), &conn,
          TEST_AUTH_NOW_MS, &state->server_authorization) !=
      MESH_STREAM_BIND_OK) {
    goto cleanup;
  }

  if (mesh_stream_registry_init_v1(&registry, &reg_cfg) !=
      MESH_STREAM_REGISTRY_OK) {
    goto cleanup;
  }
  if (mesh_stream_registry_open_coronet_v1(
          &registry, &admission, &state->config, &state->server_authorization,
          TEST_AUTH_NOW_MS, &conn, accept_application_event, state,
          &ch_handle) != MESH_STREAM_REGISTRY_OK) {
    goto cleanup;
  }

  {
    mesh_stream_registry_channel_info_v1_t info;
    memset(&info, 0, sizeof(info));
    while (mesh_stream_registry_query_channel_v1(&registry, ch_handle, &info) ==
               MESH_STREAM_REGISTRY_OK &&
           info.state == MESH_STREAM_CHANNEL_READY) {
      size_t frames = 0u;
      mesh_stream_registry_result_t prc =
          mesh_stream_registry_pump_once_v1(&registry, ch_handle, &frames);
      if (prc != MESH_STREAM_REGISTRY_OK)
        goto cleanup;
    }
    state->final_channel_state = info.state;
  }
  (void)mesh_stream_registry_release_v1(&registry, ch_handle);
  rc = 0;

cleanup:
  mesh_stream_registry_destroy_v1(&registry);
  if (handle.slot != 0u || handle.generation != 0u)
    (void)cnet_close(&server_client, handle);
  (void)cnet_client_stop(&server_client, 1000u);
  (void)cnet_client_destroy(&server_client);
  mesh_cnet_conn_destroy_v1(&conn);
done:
  state->server_result = rc;
  return 0;
}

static void test_tls_bind_authorizes_registry_stream(void) {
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
  cnet_stream_test_state_t state;
  mesh_stream_bind_initiator_v1_t initiator;
  uint8_t init_frame[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept_frame[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t confirm_frame[MESH_STREAM_BIND_CONFIRM_SIZE];
  thrd_t server_thread;
  uint16_t port = 0u;
  int thread_rc = 0;

  snprintf(ca_path, sizeof(ca_path), "%s/ca.pem", MESH_TEST_CERTIFICATE_DIR);
  snprintf(cert_path, sizeof(cert_path), "%s/server-current-cert.pem",
           MESH_TEST_CERTIFICATE_DIR);
  snprintf(key_path, sizeof(key_path), "%s/server-current-key.pem",
           MESH_TEST_CERTIFICATE_DIR);

  memset(&state, 0, sizeof(state));
  state.config = test_config();
  state.server_result = TEST_PENDING_RESULT;
  check_equal(prepare_bind_ticket(&state), 0);
  check_equal(prepare_wire(&state), 0);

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

  state.listener = &listener;
  state.tls_server = &tls_server;
  check_equal(thrd_create(&server_thread, secure_server_thread_fn, &state),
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

  memset(&initiator, 0, sizeof(initiator));
  check_equal(mesh_stream_bind_initiator_start_coronet_v1(
                  &initiator, &state.bind_ticket, INITIATOR_PRIVATE_KEY, &conn,
                  init_frame),
              MESH_STREAM_BIND_OK);
  check_equal(receive_exact(&conn, accept_frame, sizeof(accept_frame)), 0);
  check_equal(mesh_stream_bind_initiator_confirm_coronet_v1(
                  &initiator, accept_frame, sizeof(accept_frame),
                  INITIATOR_PRIVATE_KEY, &conn, confirm_frame,
                  &state.client_authorization),
              MESH_STREAM_BIND_OK);

  check_equal(
      mesh_cnet_conn_send_v1(&conn, state.open_frame, state.open_frame_len),
      SALTS_OK);
  state.accept_valid =
      receive_control(&conn, &state.config, MESH_STREAM_FRAME_ACCEPT, 0u, 8u) ==
      0;
  check_equal(state.accept_valid, 1);

  check_equal(mesh_cnet_conn_send_v1(&conn, state.first_data_frame,
                                     state.first_data_frame_len),
              SALTS_OK);
  state.window_valid =
      receive_control(&conn, &state.config, MESH_STREAM_FRAME_WINDOW_UPDATE, 1u,
                      12u) == 0;
  check_equal(state.window_valid, 1);

  check_equal(mesh_cnet_conn_send_v1(&conn, state.terminal_frames,
                                     state.terminal_frames_len),
              SALTS_OK);

  check_equal(thrd_join(server_thread, &thread_rc), thrd_success);
  check_equal(state.server_result, 0);
  check_equal(state.server_authorization.authenticated, 1);
  check_equal(state.client_authorization.authenticated, 1);
  check_equal(state.server_authorization.channel_binding,
              state.client_authorization.channel_binding,
              MESH_STREAM_BIND_CHANNEL_BINDING_SIZE);
  check_equal(state.event_count, 4u);
  check_equal(state.data_bytes, 12u);
  check_equal(state.final_channel_state, MESH_STREAM_CHANNEL_CLOSED);

  (void)cnet_close(&client, handle);
  (void)cnet_client_stop(&client, 1000u);
  (void)cnet_client_destroy(&client);
  mesh_cnet_conn_destroy_v1(&conn);
  (void)cnet_listener_close(&listener);
  (void)cnet_listener_destroy(&listener);
  (void)cnet_tls_server_destroy(&tls_server);
  mesh_stream_coronet_authorization_clear_v1(&state.client_authorization);
  mesh_stream_coronet_authorization_clear_v1(&state.server_authorization);
  mesh_stream_bind_store_destroy_v1(&state.bind_store);
}

static void open_raw_tcp_pair(cnet_listener *listener, cnet_client *client,
                              mesh_cnet_conn_v1_t *client_conn,
                              mesh_cnet_conn_v1_t *server_conn,
                              cnet_connection *client_handle,
                              cnet_connection *server_handle) {
  cnet_listener_config listener_cfg;
  cnet_client_config client_cfg;
  cnet_connect_options connect_opts;
  cnet_observer server_obs;
  uint16_t port = 0u;
  char uri[64];
  int ready = 0;

  memset(&listener_cfg, 0, sizeof(listener_cfg));
  listener_cfg.backend = test_io_backend();
  listener_cfg.host = "127.0.0.1";
  listener_cfg.port = 0u;
  listener_cfg.backlog = 8u;
  check_equal(cnet_listener_init(listener, &listener_cfg), SALTS_OK);
  check_equal(cnet_listener_port(listener, &port), SALTS_OK);

  init_client_cfg(&client_cfg);
  check_equal(cnet_client_init(client, &client_cfg), SALTS_OK);
  mesh_cnet_conn_init_v1(client_conn, client);
  mesh_cnet_conn_init_v1(server_conn, client);

  snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%u", (unsigned)port);
  memset(&connect_opts, 0, sizeof(connect_opts));
  connect_opts.uri = uri;
  connect_opts.observer = mesh_cnet_conn_observer_v1(client_conn);
  check_equal(cnet_connect(client, &connect_opts, client_handle), SALTS_OK);
  mesh_cnet_conn_attach_v1(client_conn, *client_handle);

  {
    uint64_t deadline = monotonic_ms() + TEST_IO_TIMEOUT_MS;
    while (!ready && monotonic_ms() < deadline) {
      size_t events = 0u;
      (void)cnet_client_poll(client, 10u, &events);
      check_equal(cnet_listener_wait(listener, 10u, &ready), SALTS_OK);
    }
  }
  check_true(ready != 0);
  server_obs = mesh_cnet_conn_observer_v1(server_conn);
  check_equal(cnet_listener_accept(listener, client, &server_obs, server_handle),
              SALTS_OK);
  mesh_cnet_conn_attach_v1(server_conn, *server_handle);
  check_equal(mesh_cnet_conn_wait_connected_v1(client_conn, TEST_IO_TIMEOUT_MS),
              SALTS_OK);
}

static void close_raw_tcp_pair(cnet_listener *listener, cnet_client *client,
                               mesh_cnet_conn_v1_t *client_conn,
                               mesh_cnet_conn_v1_t *server_conn,
                               cnet_connection client_handle,
                               cnet_connection server_handle) {
  (void)cnet_close(client, client_handle);
  (void)cnet_close(client, server_handle);
  (void)cnet_client_stop(client, 1000u);
  (void)cnet_client_destroy(client);
  mesh_cnet_conn_destroy_v1(client_conn);
  mesh_cnet_conn_destroy_v1(server_conn);
  (void)cnet_listener_close(listener);
  (void)cnet_listener_destroy(listener);
}

static void test_raw_tcp_cannot_enter_mesh_stream_registry(void) {
  cnet_listener listener = {NULL};
  cnet_client client = {NULL};
  mesh_cnet_conn_v1_t client_conn;
  mesh_cnet_conn_v1_t server_conn;
  cnet_connection client_handle = {0};
  cnet_connection server_handle = {0};
  mesh_stream_registry_v1_t registry;
  mesh_stream_registry_config_v1_t reg_cfg = {2u, 2u, 1u};
  mesh_stream_channel_admission_v1_t admission = test_admission();
  mesh_stream_transport_config_v1_t cfg = test_config();
  mesh_stream_coronet_authorization_v1_t forged =
      test_forged_authorization(&admission);
  mesh_stream_channel_handle_v1_t ch_handle = {0};
  cnet_stream_test_state_t state;

  memset(&state, 0, sizeof(state));
  memset(&registry, 0, sizeof(registry));
  open_raw_tcp_pair(&listener, &client, &client_conn, &server_conn,
                    &client_handle, &server_handle);

  check_equal(mesh_stream_registry_init_v1(&registry, &reg_cfg),
              MESH_STREAM_REGISTRY_OK);
  check_equal(mesh_stream_registry_open_coronet_v1(
                  &registry, &admission, &cfg, &forged, TEST_AUTH_NOW_MS,
                  &client_conn, accept_application_event, &state, &ch_handle),
              MESH_STREAM_REGISTRY_AUTH_REQUIRED);
  check_equal(registry.occupied_channels, 0u);
  mesh_stream_registry_destroy_v1(&registry);

  close_raw_tcp_pair(&listener, &client, &client_conn, &server_conn,
                     client_handle, server_handle);
}

static void test_raw_tcp_cannot_create_bind_or_transport(void) {
  cnet_listener listener = {NULL};
  cnet_client client = {NULL};
  mesh_cnet_conn_v1_t client_conn;
  mesh_cnet_conn_v1_t server_conn;
  cnet_connection client_handle = {0};
  cnet_connection server_handle = {0};
  cnet_stream_test_state_t state;
  mesh_stream_bind_initiator_v1_t initiator;
  mesh_stream_transport_v1_t transport;
  mesh_stream_transport_config_v1_t cfg = test_config();
  uint8_t init_frame[MESH_STREAM_BIND_INIT_SIZE];

  memset(&state, 0, sizeof(state));
  memset(&initiator, 0, sizeof(initiator));
  memset(&transport, 0, sizeof(transport));
  check_equal(prepare_bind_ticket(&state), 0);
  open_raw_tcp_pair(&listener, &client, &client_conn, &server_conn,
                    &client_handle, &server_handle);

  check_equal(mesh_stream_bind_initiator_start_coronet_v1(
                  &initiator, &state.bind_ticket, INITIATOR_PRIVATE_KEY,
                  &client_conn, init_frame),
              MESH_STREAM_BIND_TLS_REQUIRED);
  check_equal(mesh_stream_transport_init_coronet_v1(
                  &transport, &cfg, &client_conn, accept_application_event,
                  &state),
              MESH_STREAM_TRANSPORT_SECURE_CHANNEL_REQUIRED);
  check_equal(transport.state, MESH_STREAM_TRANSPORT_UNINITIALIZED);

  close_raw_tcp_pair(&listener, &client, &client_conn, &server_conn,
                     client_handle, server_handle);
  mesh_stream_bind_store_destroy_v1(&state.bind_store);
}

spec("mesh stream CNet integration") {
  describe("secure transport boundary") {
    it("admits a registry stream only after TLS-bound mutual authentication") {
      test_tls_bind_authorizes_registry_stream();
    }
    it("rejects raw TCP before a registry channel is admitted") {
      test_raw_tcp_cannot_enter_mesh_stream_registry();
    }
    it("rejects raw TCP before bind or transport state is created") {
      test_raw_tcp_cannot_create_bind_or_transport();
    }
  }
}
