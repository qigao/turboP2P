#include <tinytest.h>

#include <core/error_codes.h>
#include <turboraft/raft_cnet_peer.h>
#include <turboraft/raft_peer_handshake.h>
#include <turboraft/raft_transport.h>

#include <string.h>

/* Verify TurboRaft 0.3.4 peer handshake identity binding and CNet peer adapter
 * configuration validation (fail-closed on mismatched authenticated node id,
 * cluster id, incomplete handshake, or invalid bounded queue limits). */

static int dummy_on_payload(void *context,
                            const tr_raft_transport_payload_t *payload) {
  (void)context;
  (void)payload;
  return SALTS_OK;
}

static void fill_handshake_config(tr_raft_handshake_config_t *cfg,
                                  tr_raft_node_id_t node_id,
                                  uint8_t cluster_fill) {
  memset(cfg, 0, sizeof(*cfg));
  memset(&cfg->cluster_id, cluster_fill, sizeof(cfg->cluster_id));
  cfg->local_node_id = node_id;
  memset(&cfg->process_incarnation, (int)(0x10u + node_id),
         sizeof(cfg->process_incarnation));
  cfg->config_epoch = 1u;
  cfg->wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg->wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  cfg->wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg->wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  cfg->max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE;
  cfg->max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES;
}

static void test_handshake_identity_and_cluster_validation(void) {
  tr_raft_handshake_config_t cfg1;
  tr_raft_handshake_config_t cfg2;
  tr_raft_handshake_config_t cfg_wrong_cluster;
  tr_raft_handshake_message_t hello1;
  tr_raft_handshake_message_t hello2;
  tr_raft_handshake_message_t hello_wrong_cluster;
  tr_raft_handshake_message_t ack1;
  tr_raft_handshake_message_t ack2;
  tr_raft_handshake_result_t res1;
  tr_raft_handshake_result_t res2;

  fill_handshake_config(&cfg1, 1u, 0x3cu);
  fill_handshake_config(&cfg2, 2u, 0x3cu);
  fill_handshake_config(&cfg_wrong_cluster, 2u, 0x99u);

  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg1, &hello1));
  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg2, &hello2));
  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg_wrong_cluster,
                                                     &hello_wrong_cluster));

  /* Reject if authenticated TLS peer id disagrees with claimed HELLO node_id. */
  check_not_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg1, 3u, &hello2,
                                                        &ack1, &res1));
  /* Reject if cluster_id differs. */
  check_not_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg1, 2u,
                                                        &hello_wrong_cluster,
                                                        &ack1, &res1));
  /* Succeed when authenticated peer id and cluster match. */
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg1, 2u, &hello2,
                                                     &ack1, &res1));
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg2, 1u, &hello1,
                                                     &ack2, &res2));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(&res1, &ack2));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(&res2, &ack1));
  check_equal(SALTS_OK, tr_raft_handshake_result_validate(&res1, &cfg1.cluster_id,
                                                           1u, 2u));
  check_equal(SALTS_OK, tr_raft_handshake_result_validate(&res2, &cfg2.cluster_id,
                                                           2u, 1u));
}

static void test_cnet_peer_config_validation(void) {
  cnet_client_config cnet_cfg;
  cnet_client client;
  tr_raft_handshake_config_t cfg1;
  tr_raft_handshake_config_t cfg2;
  tr_raft_handshake_message_t hello1;
  tr_raft_handshake_message_t hello2;
  tr_raft_handshake_message_t ack1;
  tr_raft_handshake_message_t ack2;
  tr_raft_handshake_result_t res1;
  tr_raft_handshake_result_t res2;
  tr_raft_cnet_peer_config_t peer_cfg;
  tr_raft_cnet_peer_t *peer = NULL;
  tr_raft_cnet_peer_status_t status;

  memset(&client, 0, sizeof(client));
  memset(&cnet_cfg, 0, sizeof(cnet_cfg));
#if defined(_WIN32)
  cnet_cfg.backend = NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  cnet_cfg.backend = NATIVE_IO_BACKEND_KQUEUE;
#else
  cnet_cfg.backend = NATIVE_IO_BACKEND_EPOLL;
#endif
  cnet_cfg.connection_capacity = 8u;
  cnet_cfg.command_capacity = 64u;
  cnet_cfg.request_capacity = 64u;
  cnet_cfg.completion_batch_capacity = 32u;
  cnet_cfg.event_capacity = 64u;
  cnet_cfg.max_send_bytes = TR_RAFT_TRANSPORT_MAX_PACKET_SIZE;
  cnet_cfg.receive_buffer_bytes = 65536u;
  check_equal(SALTS_OK, cnet_client_init(&client, &cnet_cfg));

  fill_handshake_config(&cfg1, 1u, 0x5au);
  fill_handshake_config(&cfg2, 2u, 0x5au);
  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg1, &hello1));
  check_equal(SALTS_OK, tr_raft_handshake_make_hello(&cfg2, &hello2));
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg1, 2u, &hello2,
                                                     &ack1, &res1));
  check_equal(SALTS_OK, tr_raft_handshake_negotiate(&cfg2, 1u, &hello1,
                                                     &ack2, &res2));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(&res1, &ack2));
  check_equal(SALTS_OK, tr_raft_handshake_validate_ack(&res2, &ack1));

  memset(&peer_cfg, 0, sizeof(peer_cfg));
  peer_cfg.client = &client;
  peer_cfg.transport.cluster_id = cfg1.cluster_id;
  peer_cfg.transport.local_node_id = 1u;
  peer_cfg.transport.peer_node_id = 2u;
  peer_cfg.transport.first_outbound_message_id = 1u;
  peer_cfg.transport.handshake = &res1;
  peer_cfg.transport.on_payload = dummy_on_payload;
  peer_cfg.outbound_limits.total_item_capacity = 16u;
  peer_cfg.outbound_limits.total_data_bytes = 64u * 1024u;
  peer_cfg.outbound_limits.max_active_groups = 4u;
  peer_cfg.outbound_limits.per_group_item_capacity = 8u;
  peer_cfg.outbound_limits.per_group_data_bytes = 32u * 1024u;

  /* Reject NULL client. */
  peer_cfg.client = NULL;
  check_not_equal(SALTS_OK, tr_raft_cnet_peer_create(&peer_cfg, &peer));
  peer_cfg.client = &client;

  /* Reject missing handshake. */
  peer_cfg.transport.handshake = NULL;
  check_not_equal(SALTS_OK, tr_raft_cnet_peer_create(&peer_cfg, &peer));
  peer_cfg.transport.handshake = &res1;

  /* Reject zero queue limits. */
  peer_cfg.outbound_limits.total_item_capacity = 0u;
  check_not_equal(SALTS_OK, tr_raft_cnet_peer_create(&peer_cfg, &peer));
  peer_cfg.outbound_limits.total_item_capacity = 16u;

  /* Valid config succeeds and reports clean status. */
  check_equal(SALTS_OK, tr_raft_cnet_peer_create(&peer_cfg, &peer));
  check_not_null(peer);
  memset(&status, 0, sizeof(status));
  check_equal(SALTS_OK, tr_raft_cnet_peer_get_status(peer, &status));
  check_equal(0u, status.queued_payload_count);
  check_equal(0, status.write_pending);
  check_equal(SALTS_OK, tr_raft_cnet_peer_destroy(peer));

  cnet_client_destroy(&client);
}

spec("m3 raft cnet transport") {
  describe("TurboRaft CNet peer & handshake validation") {
    it("enforces peer identity and cluster binding during handshake") {
      test_handshake_identity_and_cluster_validation();
    }
    it("validates CNet peer configuration and bounded queue limits") {
      test_cnet_peer_config_validation();
    }
  }
}
