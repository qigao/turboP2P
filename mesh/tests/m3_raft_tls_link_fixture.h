#ifndef M3_RAFT_TLS_LINK_FIXTURE_H
#define M3_RAFT_TLS_LINK_FIXTURE_H

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/fmt.h>
#include <tinytest.h>
#include <turboraft/raft_transport.h>
#include <string.h>

enum { LINK_LEADER, LINK_FOLLOWER, LINK_ENDS };
enum { LINK_GROUP = 1, LINK_TIMEOUT_MS = 5000, LINK_CHUNK_BYTES = 32 };

typedef struct {
  cnet_client client;
  cnet_connection connection;
  bool connected;
  int error;
  size_t sent, remaining;
  tr_raft_handshake_exchange_t *exchange;
  uint8_t handshake_reply[TR_RAFT_HANDSHAKE_PACKET_SIZE];
  size_t reply_size;
  tr_raft_transport_session_t *session;
  tr_raft_transport_payload_t received;
  tr_raft_index_t last_append_index, last_match_index;
  uint8_t chunk[LINK_CHUNK_BYTES];
} raft_link_end_t;

typedef struct {
  raft_link_end_t ends[LINK_ENDS];
  cnet_listener listener;
  cnet_tls_server tls;
  bool accepted;
  uint8_t wire[TR_RAFT_TRANSPORT_MAX_PACKET_SIZE];
} raft_link_t;

static void link_state(void *context, cnet_connection connection, cnet_connection_state state,
    const cnet_error *error) {
  (void)connection;
  raft_link_end_t *end = context;
  if (state == CNET_CONNECTION_CONNECTED)
    end->connected = true;
  if (state == CNET_CONNECTION_FAILED || state == CNET_CONNECTION_CLOSED) {
    end->connected = false;
    end->error = error && error->status != SALTS_OK ? error->status : SALTS_ESHUTDOWN;
  }
}

static void link_sent(void *context, cnet_connection connection, size_t bytes) {
  (void)connection;
  ((raft_link_end_t *)context)->sent += bytes;
}

static int link_payload(void *context, const tr_raft_transport_payload_t *payload) {
  raft_link_end_t *end = context;
  if (payload->group_id != LINK_GROUP || end->received.kind != 0)
    return SALTS_EPROTO;
  end->received = *payload;
  switch (payload->kind) {
  case TR_RAFT_WIRE_PAYLOAD_RAFT: {
    const tr_raft_message_t *message = &payload->data.raft;
    if (message->type == TR_RAFT_MSG_APPEND_REQUEST && message->entry_count)
      end->last_append_index = message->entries[message->entry_count - 1u].index;
    if (message->type == TR_RAFT_MSG_APPEND_RESPONSE && message->granted)
      end->last_match_index = message->match_index;
    return SALTS_OK;
  }
  case TR_RAFT_WIRE_PAYLOAD_SNAPSHOT_ACK:
    return SALTS_OK;
  case TR_RAFT_WIRE_PAYLOAD_SNAPSHOT_CHUNK: {
    const tr_raft_snapshot_chunk_t *chunk = &payload->data.snapshot_chunk;
    if (chunk->data_length > sizeof(end->chunk))
      return SALTS_ENOSPC;
    memcpy(end->chunk, chunk->data, chunk->data_length);
    end->received.data.snapshot_chunk.data = end->chunk;
    return SALTS_OK;
  }
  default:
    return SALTS_EPROTO;
  }
}

static void link_receive(void *context, cnet_connection connection, const cnet_receive_view *view) {
  raft_link_end_t *end = context;
  if (view->kind != CNET_MESSAGE_BYTES || !view->size || view->size > end->remaining) {
    end->error = SALTS_EPROTO;
    return;
  }
  if (end->session) {
    end->error = tr_raft_transport_feed(end->session, view->data, view->size);
  } else {
    size_t consumed = 0;
    end->error = tr_raft_handshake_exchange_feed(end->exchange, view->data, view->size, &consumed,
        end->handshake_reply, sizeof(end->handshake_reply), &end->reply_size);
    if (end->error == SALTS_OK && consumed != view->size)
      end->error = SALTS_EPROTO;
  }
  end->remaining -= view->size;
  if (end->remaining && end->error == SALTS_OK)
    end->error = cnet_receive(&end->client, connection, 1u);
}

static cnet_observer link_observer(raft_link_end_t *end) {
  return (cnet_observer){.user = end, .on_state = link_state, .on_receive = link_receive,
      .on_send = link_sent};
}

static void link_poll(raft_link_t *link, uint64_t deadline) {
  check_true(monotonic_ms() < deadline);
  size_t events = 0u;
  raft_link_end_t *dialer = &link->ends[LINK_LEADER], *acceptor = &link->ends[LINK_FOLLOWER];
  check_equal(cnet_client_poll(&dialer->client, 1u, &events), SALTS_OK);
  if (!link->accepted) {
    int ready = 0;
    check_equal(cnet_listener_wait(&link->listener, 0u, &ready), SALTS_OK);
    if (ready) {
      cnet_observer observer = link_observer(acceptor);
      check_equal(cnet_listener_accept_tls(&link->listener, &acceptor->client, &link->tls,
          &observer, &acceptor->connection), SALTS_OK);
      link->accepted = true;
    }
  }
  check_equal(cnet_client_poll(&acceptor->client, 1u, &events), SALTS_OK);
  check_equal(dialer->error, SALTS_OK);
  check_equal(acceptor->error, SALTS_OK);
}

/* One write at a time lets the test drop a specific ACK and observe its durable effects. */
static void link_send(raft_link_t *link, size_t source, const uint8_t *bytes, size_t size) {
  raft_link_end_t *from = &link->ends[source], *to = &link->ends[1u - source];
  check_greater(size, 0u);
  to->remaining = size;
  from->sent = 0u;
  check_equal(cnet_receive(&to->client, to->connection, 1u), SALTS_OK);
  mem_buffer_t *buffer = mem_get_buffer(mem_global(), size);
  check_not_null(buffer);
  memcpy(mem_buffer_data(buffer), bytes, size);
  mem_set_used(buffer, size);
  int result = cnet_send_buffer(&from->client, from->connection, buffer);
  mem_buffer_release(buffer);
  check_equal(result, SALTS_OK);
  uint64_t deadline = monotonic_ms() + LINK_TIMEOUT_MS;
  while (to->remaining || from->sent < size)
    link_poll(link, deadline);
  check_equal(from->sent, size);
}

static void link_negotiate(raft_link_t *link, const tr_raft_node_id_t ids[LINK_ENDS]) {
  static const char *const peer_digests[LINK_ENDS] = {
      "b8a72062af4690ea8066fb14191c988f4b80fd4d72c164bd976a505cb72ee742",
      "36f828b7dfeeeb70c1088ab417e6a473dbe7f8c479513894ef7a620f7c164eac"};
  const tr_raft_cluster_id_t cluster_id = {.bytes = {0x4d}};
  uint8_t hello[LINK_ENDS][TR_RAFT_HANDSHAKE_PACKET_SIZE];
  size_t sizes[LINK_ENDS];
  for (size_t i = 0; i < LINK_ENDS; ++i) {
    raft_link_end_t *end = &link->ends[i];
    char digest[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
    check_equal(cnet_tls_peer_certificate_sha256(&end->client, end->connection, digest), SALTS_OK);
    check_equal(strcmp(digest, peer_digests[i]), 0);
    tr_raft_handshake_config_t config = {.cluster_id = cluster_id, .local_node_id = ids[i],
        .process_incarnation = {.bytes = {(uint8_t)ids[i]}}, .config_epoch = 1u,
        .wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR, .wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR,
        .wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR, .wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR,
        .max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE,
        .max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES};
    check_equal(tr_raft_handshake_exchange_create(&config, ids[1u - i], &end->exchange), SALTS_OK);
    check_equal(tr_raft_handshake_exchange_start(end->exchange, hello[i], sizeof(hello[i]), &sizes[i]),
        SALTS_OK);
  }
  for (size_t i = 0; i < LINK_ENDS; ++i)
    link_send(link, i, hello[i], sizes[i]);
  /* Receiving an ACK updates reply_size, so preserve both HELLO replies before sending either. */
  for (size_t i = 0; i < LINK_ENDS; ++i) {
    check_equal(link->ends[i].reply_size, sizeof(hello[i]));
    memcpy(hello[i], link->ends[i].handshake_reply, sizeof(hello[i]));
  }
  for (size_t i = 0; i < LINK_ENDS; ++i)
    link_send(link, i, hello[i], sizeof(hello[i]));
  for (size_t i = 0; i < LINK_ENDS; ++i) {
    raft_link_end_t *end = &link->ends[i];
    tr_raft_handshake_result_t negotiated;
    check_equal(tr_raft_handshake_exchange_get_result(end->exchange, &negotiated), SALTS_OK);
    const tr_raft_transport_session_config_t transport = {.cluster_id = cluster_id,
        .local_node_id = ids[i], .peer_node_id = ids[1u - i], .first_outbound_message_id = 1u,
        .handshake = &negotiated, .on_payload = link_payload, .payload_context = end};
    check_equal(tr_raft_transport_session_create(&transport, &end->session), SALTS_OK);
  }
}

static void link_open(raft_link_t *link, tr_raft_node_id_t leader, tr_raft_node_id_t follower) {
  cnet_client_config config = {
#ifdef _WIN32
      .backend = NATIVE_IO_BACKEND_IOCP,
#elif defined(__linux__)
      .backend = NATIVE_IO_BACKEND_EPOLL,
#else
      .backend = NATIVE_IO_BACKEND_KQUEUE,
#endif
      .connection_capacity = 2u, .command_capacity = 16u, .request_capacity = 8u,
      .completion_batch_capacity = 8u, .event_capacity = 16u,
      .max_send_bytes = sizeof(link->wire), .receive_buffer_bytes = 64u,
      .connect_timeout_ms = LINK_TIMEOUT_MS, .write_timeout_ms = LINK_TIMEOUT_MS,
      .read_timeout_ms = LINK_TIMEOUT_MS, .tls_handshake_timeout_ms = LINK_TIMEOUT_MS,
      .tls_io_buffer_bytes = CNET_TLS_MIN_IO_BUFFER_BYTES};
  const cnet_listener_config listener = {config.backend, "127.0.0.1", 0u, 2u};
  const cnet_tls_server_config server = {.size = sizeof(server),
      .cert_file = M3_RAFT_TLS_DIR "/server-current-cert.pem",
      .key_file = M3_RAFT_TLS_DIR "/server-current-key.pem",
      .ca_file = M3_RAFT_TLS_DIR "/ca.pem", .client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED};
  const cnet_tls_client_config client = {.size = sizeof(client),
      .cert_file = M3_RAFT_TLS_DIR "/client-current-cert.pem",
      .key_file = M3_RAFT_TLS_DIR "/client-current-key.pem",
      .ca_file = M3_RAFT_TLS_DIR "/ca.pem", .server_name = "localhost"};
  check_equal(cnet_tls_server_init(&link->tls, &server), SALTS_OK);
  for (size_t i = 0; i < LINK_ENDS; ++i)
    check_equal(cnet_client_init(&link->ends[i].client, &config), SALTS_OK);
  check_equal(cnet_listener_init(&link->listener, &listener), SALTS_OK);
  uint16_t port = 0;
  check_equal(cnet_listener_port(&link->listener, &port), SALTS_OK);
  char uri[32];
  check_greater(fmt(uri, sizeof(uri), "tls://127.0.0.1:{}", (unsigned)port), 0);
  raft_link_end_t *dialer = &link->ends[LINK_LEADER];
  cnet_connect_options options = {.uri = uri, .observer = link_observer(dialer), .tls = &client};
  check_equal(cnet_connect(&dialer->client, &options, &dialer->connection), SALTS_OK);
  uint64_t deadline = monotonic_ms() + LINK_TIMEOUT_MS;
  while (!dialer->connected || !link->ends[LINK_FOLLOWER].connected)
    link_poll(link, deadline);
  const tr_raft_node_id_t ids[LINK_ENDS] = {leader, follower};
  link_negotiate(link, ids);
}

static const tr_raft_transport_payload_t *link_deliver(raft_link_t *link, size_t source,
    const tr_raft_transport_payload_t *payload) {
  raft_link_end_t *to = &link->ends[1u - source];
  to->received.kind = 0;
  size_t size = 0;
  check_equal(tr_raft_transport_encode_payload(link->ends[source].session, payload, link->wire,
      sizeof(link->wire), &size), SALTS_OK);
  link_send(link, source, link->wire, size);
  check_equal(to->received.kind, payload->kind);
  return &to->received;
}

static void link_close(raft_link_t *link) {
  for (size_t i = 0; i < LINK_ENDS; ++i) {
    raft_link_end_t *end = &link->ends[i];
    if (end->client.impl) {
      check_equal(cnet_client_stop(&end->client, LINK_TIMEOUT_MS), SALTS_OK);
      check_equal(cnet_client_destroy(&end->client), SALTS_OK);
    }
    tr_raft_handshake_exchange_destroy(end->exchange);
    check_equal(tr_raft_transport_session_destroy(end->session), SALTS_OK);
  }
  if (link->listener.impl) {
    check_equal(cnet_listener_close(&link->listener), SALTS_OK);
    check_equal(cnet_listener_destroy(&link->listener), SALTS_OK);
  }
  if (link->tls.impl)
    check_equal(cnet_tls_server_destroy(&link->tls), SALTS_OK);
  memset(link, 0, sizeof(*link));
}

#endif
