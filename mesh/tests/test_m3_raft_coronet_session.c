#include <tinytest.h>

#include <core/error_codes.h>
#include <turboraft/raft_peer_handshake.h>
#include <turboraft/raft_transport.h>

#include <string.h>

/* Verify the TurboRaft transport session layer (length-prefixed frames + wire
 * v6 codec + group payload callback) in deterministic socket-less mode. Frames
 * are directional: a packet encoded by session A (local=1/peer=2) must be fed
 * into session B (local=2/peer=1), matching the transport's from/to checks. */

#define TEST_GROUP_ID 1u

typedef struct {
  int received;
  tr_raft_group_id_t group_id;
  tr_raft_message_t message;
} session_capture_t;

static int capture_payload(void *context,
                           const tr_raft_transport_payload_t *payload) {
  session_capture_t *capture = (session_capture_t *)context;

  if (!capture || !payload || payload->kind != TR_RAFT_WIRE_PAYLOAD_RAFT) {
    return SALTS_EINVAL;
  }
  capture->received = 1;
  capture->group_id = payload->group_id;
  capture->message = payload->data.raft;
  return SALTS_OK;
}

static void make_message(tr_raft_message_t *message, tr_raft_node_id_t from,
                         tr_raft_node_id_t to, uint64_t term, uint64_t index,
                         const uint8_t *payload, size_t payload_size) {
  memset(message, 0, sizeof(*message));
  message->type = TR_RAFT_MSG_APPEND_REQUEST;
  message->from = from;
  message->to = to;
  message->term = term;
  message->previous_log_index = index - 1u;
  message->entry_count = 1u;
  message->entries[0].index = index;
  message->entries[0].term = term;
  message->entries[0].command_id = 42u;
  message->entries[0].data_length = payload_size;
  if (payload_size > 0u) {
    memcpy(message->entries[0].data, payload, payload_size);
  }
}

static void fill_cluster_id(tr_raft_cluster_id_t *cluster_id) {
  memset(cluster_id, 0x4d, sizeof(*cluster_id));
}

static void negotiate_handshake_pair(tr_raft_handshake_result_t *out_a,
                                     tr_raft_handshake_result_t *out_b) {
  tr_raft_handshake_config_t cfg_a;
  tr_raft_handshake_config_t cfg_b;
  tr_raft_handshake_message_t hello_a;
  tr_raft_handshake_message_t hello_b;
  tr_raft_handshake_message_t ack_a;
  tr_raft_handshake_message_t ack_b;

  memset(&cfg_a, 0, sizeof(cfg_a));
  memset(&cfg_b, 0, sizeof(cfg_b));
  fill_cluster_id(&cfg_a.cluster_id);
  fill_cluster_id(&cfg_b.cluster_id);
  cfg_a.local_node_id = 1u;
  cfg_b.local_node_id = 2u;
  memset(&cfg_a.process_incarnation, 0x11, sizeof(cfg_a.process_incarnation));
  memset(&cfg_b.process_incarnation, 0x22, sizeof(cfg_b.process_incarnation));
  cfg_a.config_epoch = 1u;
  cfg_b.config_epoch = 1u;
  cfg_a.wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg_a.wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg_a.wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg_a.wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg_a.max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE;
  cfg_a.max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES;
  cfg_b.wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg_b.wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg_b.wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg_b.wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg_b.max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE;
  cfg_b.max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES;

  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg_a, &hello_a));
  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg_b, &hello_b));
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg_a, 2u, &hello_b,
                                                     &ack_a, out_a));
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg_b, 1u, &hello_a,
                                                     &ack_b, out_b));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(out_a, &ack_b));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(out_b, &ack_a));
  check_equal(1, out_a->complete);
  check_equal(1, out_b->complete);
}

static void configure_session(tr_raft_transport_session_config_t *config,
                              tr_raft_node_id_t local, tr_raft_node_id_t peer,
                              const tr_raft_handshake_result_t *handshake,
                              session_capture_t *capture) {
  memset(config, 0, sizeof(*config));
  fill_cluster_id(&config->cluster_id);
  config->local_node_id = local;
  config->peer_node_id = peer;
  config->first_outbound_message_id = 1u;
  config->handshake = handshake;
  config->on_payload = capture_payload;
  config->payload_context = capture;
}

static void test_session_encode_feed_roundtrip(void) {
  tr_raft_handshake_result_t hs_a;
  tr_raft_handshake_result_t hs_b;
  tr_raft_transport_session_config_t config_a;
  tr_raft_transport_session_config_t config_b;
  tr_raft_transport_session_t *session_a = NULL;
  tr_raft_transport_session_t *session_b = NULL;
  session_capture_t capture_a;
  session_capture_t capture_b;
  tr_raft_message_t original;
  tr_raft_message_t message;
  uint8_t payload[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
  uint8_t packet[TR_RAFT_TRANSPORT_MAX_PACKET_SIZE];
  size_t packet_size = 0u;

  memset(&capture_a, 0, sizeof(capture_a));
  memset(&capture_b, 0, sizeof(capture_b));
  negotiate_handshake_pair(&hs_a, &hs_b);
  make_message(&original, 1u, 2u, 7u, 3u, payload, sizeof(payload));
  configure_session(&config_a, 1u, 2u, &hs_a, &capture_a);
  configure_session(&config_b, 2u, 1u, &hs_b, &capture_b);

  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_a, &session_a));
  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_b, &session_b));
  check_not_null(session_a);
  check_not_null(session_b);
  check_equal(SALTS_OK, tr_raft_transport_encode(session_a, TEST_GROUP_ID, &original,
                                                  packet, sizeof(packet), &packet_size));
  check_true(packet_size > 0u);

  check_equal(SALTS_OK, tr_raft_transport_feed(session_b, packet, packet_size));
  check_equal(1, capture_b.received);
  check_equal(0, capture_a.received);
  check_equal(TEST_GROUP_ID, capture_b.group_id);
  message = capture_b.message;
  check_equal(original.type, message.type);
  check_equal(original.from, message.from);
  check_equal(original.to, message.to);
  check_equal(original.term, message.term);
  check_equal(original.entry_count, message.entry_count);
  check_equal(original.entries[0].index, message.entries[0].index);
  check_equal(original.entries[0].command_id, message.entries[0].command_id);
  check_equal(original.entries[0].data_length, message.entries[0].data_length);
  check_equal(original.entries[0].data, message.entries[0].data, sizeof(payload));

  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_b));
  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_a));
}

static void test_session_split_stream_decodes_frame(void) {
  tr_raft_handshake_result_t hs_a;
  tr_raft_handshake_result_t hs_b;
  tr_raft_transport_session_config_t config_a;
  tr_raft_transport_session_config_t config_b;
  tr_raft_transport_session_t *session_a = NULL;
  tr_raft_transport_session_t *session_b = NULL;
  session_capture_t capture_a;
  tr_raft_message_t original;
  uint8_t payload[4] = {0xaa, 0xbb, 0xcc, 0xdd};
  uint8_t packet[TR_RAFT_TRANSPORT_MAX_PACKET_SIZE];
  size_t packet_size = 0u;

  memset(&capture_a, 0, sizeof(capture_a));
  negotiate_handshake_pair(&hs_a, &hs_b);
  make_message(&original, 2u, 1u, 5u, 1u, payload, sizeof(payload));
  configure_session(&config_a, 1u, 2u, &hs_a, &capture_a);
  configure_session(&config_b, 2u, 1u, &hs_b, &capture_a);

  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_a, &session_a));
  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_b, &session_b));
  check_equal(SALTS_OK, tr_raft_transport_encode(session_b, TEST_GROUP_ID, &original,
                                                  packet, sizeof(packet), &packet_size));
  for (size_t i = 0u; i < packet_size; i++) {
    check_equal(SALTS_OK, tr_raft_transport_feed(session_a, packet + i, 1u));
  }
  check_equal(1, capture_a.received);
  check_equal(original.entries[0].command_id, capture_a.message.entries[0].command_id);
  check_equal(original.entries[0].data, capture_a.message.entries[0].data, sizeof(payload));
  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_a));
  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_b));
}

static void test_cross_session_delivery(void) {
  tr_raft_handshake_result_t hs_a;
  tr_raft_handshake_result_t hs_b;
  tr_raft_transport_session_config_t config_a;
  tr_raft_transport_session_config_t config_b;
  tr_raft_transport_session_t *session_a = NULL;
  tr_raft_transport_session_t *session_b = NULL;
  session_capture_t capture_a;
  session_capture_t capture_b;
  tr_raft_message_t original;
  tr_raft_message_t reply;
  uint8_t payload[3] = {0xde, 0xad, 0xbe};
  uint8_t packet[TR_RAFT_TRANSPORT_MAX_PACKET_SIZE];
  size_t packet_size = 0u;

  memset(&capture_a, 0, sizeof(capture_a));
  memset(&capture_b, 0, sizeof(capture_b));
  negotiate_handshake_pair(&hs_a, &hs_b);
  make_message(&original, 1u, 2u, 11u, 4u, payload, sizeof(payload));
  configure_session(&config_a, 1u, 2u, &hs_a, &capture_a);
  configure_session(&config_b, 2u, 1u, &hs_b, &capture_b);

  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_a, &session_a));
  check_equal(SALTS_OK, tr_raft_transport_session_create(&config_b, &session_b));
  check_equal(SALTS_OK, tr_raft_transport_encode(session_a, TEST_GROUP_ID, &original,
                                                  packet, sizeof(packet), &packet_size));
  check_equal(SALTS_OK, tr_raft_transport_feed(session_b, packet, packet_size));
  check_equal(1, capture_b.received);
  check_equal(1u, capture_b.message.from);
  check_equal(2u, capture_b.message.to);
  check_equal(original.entries[0].data_length, capture_b.message.entries[0].data_length);

  make_message(&reply, 2u, 1u, 11u, 5u, payload, sizeof(payload));
  check_equal(SALTS_OK, tr_raft_transport_encode(session_b, TEST_GROUP_ID, &reply,
                                                  packet, sizeof(packet), &packet_size));
  check_equal(SALTS_OK, tr_raft_transport_feed(session_a, packet, packet_size));
  check_equal(1, capture_a.received);
  check_equal(2u, capture_a.message.from);
  check_equal(1u, capture_a.message.to);

  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_b));
  check_equal(SALTS_OK, tr_raft_transport_session_destroy(session_a));
}

spec("m3 raft transport session") {
  describe("TurboRaft transport session frame protocol") {
    it("encodes and decodes a length-prefixed frame") { test_session_encode_feed_roundtrip(); }
    it("reassembles a frame from a byte-split stream") {
      test_session_split_stream_decodes_frame();
    }
    it("delivers a message across two peer sessions") { test_cross_session_delivery(); }
  }
}
