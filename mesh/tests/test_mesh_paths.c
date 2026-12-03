#if defined(__linux__) && defined(MESH_TEST_ROUTED_OBJECT) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <tinytest.h>
#include <turbo_mesh.h>
#include <turbo_mesh_multi_network.h>
#include <turbo_mesh_delivery.h>
#ifdef MESH_TEST_ROUTING
#include <turbo_mesh_routing.h>
#endif
#ifdef MESH_TEST_ROUTED_MANAGEMENT
#include "mesh_mgmt_association.h"
#include "mesh_stream_mgmt_ticket.h"
#include "mesh_service_stream_control.h"
#include "mesh_service_access.h"
#include "mesh_mgmt_service_publisher.h"
#include "mesh_mgmt_service_catalog.h"
#include "mesh_multi_network_internal.h"
#ifdef MESH_TEST_ROUTED_OBJECT
#include "m3_chunk_stream.h"
#include "m3_repair_batch.h"
#include "m3_repair_remote.h"
#include "m3_repair_control.h"
#include "m3_namespace_local_store.h"
#include "m3_object_snapshot.h"
#include "m3_object_transfer.h"
#include "m3_chunk_stream_sender.h"
#include "m3_object_pull_client.h"
#include "m3_object_named_read.h"
#include "m3_gateway_pull_fixture.h"
#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#endif
#endif
#ifdef MESH_TEST_ROUTED_STREAM
#include "mesh_transport_endpoint_registry.h"
#include "mesh_test_service_certificate.h"
#include "mesh_test_service_scope.h"
#include <core/clock.h>
#endif
#include <crypto/sha256.h>
#include "mesh_mgmt_crypto.h"
#include <stdlib.h>
#include <p2p.h>
#include "mesh_path_optimizer.h"
#include "mesh_test_security.h"
#include "mesh_protocol_attachment.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <threads/threads.h>

typedef struct {
    int packet_received_count;
} mesh_packet_counter_t;

static void on_packet_received_counting(const uint8_t *data, size_t len, void *user_data) {
    mesh_packet_counter_t *counter = (mesh_packet_counter_t *)user_data;

    (void)data;
    if (counter) {
        counter->packet_received_count++;
        printf("[TEST] Packet received: %zu bytes (count: %d)\n",
               len, counter->packet_received_count);
    }
}

static void mesh_test_build_ipv4_packet(uint8_t *packet, size_t len,
                                        uint8_t src_a, uint8_t src_b,
                                        uint8_t src_c, uint8_t src_d,
                                        uint8_t dst_a, uint8_t dst_b,
                                        uint8_t dst_c, uint8_t dst_d) {
    memset(packet, 0, len);
    packet[0] = 0x45;
    packet[8] = 64;
    packet[9] = 1;
    packet[12] = src_a;
    packet[13] = src_b;
    packet[14] = src_c;
    packet[15] = src_d;
    packet[16] = dst_a;
    packet[17] = dst_b;
    packet[18] = dst_c;
    packet[19] = dst_d;
}

static void mesh_test_build_tcp_packet(uint8_t *packet, size_t len,
                                       uint8_t src_a, uint8_t src_b,
                                       uint8_t src_c, uint8_t src_d,
                                       uint8_t dst_a, uint8_t dst_b,
                                       uint8_t dst_c, uint8_t dst_d,
                                       uint16_t src_port,
                                       uint16_t dst_port) {
    mesh_test_build_ipv4_packet(packet, len,
                                src_a, src_b, src_c, src_d,
                                dst_a, dst_b, dst_c, dst_d);
    if (len < 24) {
        return;
    }
    packet[9] = 6;
    packet[20] = (uint8_t)(src_port >> 8);
    packet[21] = (uint8_t)(src_port & 0xff);
    packet[22] = (uint8_t)(dst_port >> 8);
    packet[23] = (uint8_t)(dst_port & 0xff);
}

static int mesh_test_hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void mesh_test_bytes_to_hex(const uint8_t *bytes, size_t len, char *out, size_t out_len) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0;

    if (!out || out_len == 0) {
        return;
    }

    if (!bytes || out_len < (len * 2 + 1)) {
        out[0] = '\0';
        return;
    }

    for (i = 0; i < len; i++) {
        out[i * 2] = hex[(bytes[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[bytes[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int mesh_test_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    size_t hex_len = 0;
    size_t i = 0;

    if (!hex || !out) {
        return 0;
    }

    hex_len = strlen(hex);
    if (hex_len != out_len * 2) {
        return 0;
    }

    for (i = 0; i < out_len; i++) {
        int hi = mesh_test_hex_value(hex[i * 2]);
        int lo = mesh_test_hex_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }

    return 1;
}

static int mesh_test_node_id_from_secret_hex(const char *secret_hex, char *node_id_hex, size_t node_id_hex_size) {
    uint8_t secret[P2P_KEY_SIZE] = {0};
    uint8_t public_key[P2P_KEY_SIZE] = {0};

    if (!mesh_test_hex_to_bytes(secret_hex, secret, sizeof(secret))) {
        return 0;
    }

    if (p2p_public_key_from_private_key(secret, public_key) != P2P_OK) {
        return 0;
    }

    mesh_test_bytes_to_hex(public_key, sizeof(public_key), node_id_hex, node_id_hex_size);
    return node_id_hex[0] != '\0';
}

static int mesh_test_find_peer_info(mesh_network_t *mesh, const char *virtual_ip,
                                    mesh_peer_info_t *info) {
    mesh_peer_info_t current;
    int peer_count = mesh_get_peer_count(mesh);

    for (int i = 0; i < peer_count; i++) {
        if (mesh_get_peer_info(mesh, i, &current) != MESH_OK) {
            continue;
        }

        if (strcmp(current.virtual_ip, virtual_ip) == 0) {
            if (info) {
                *info = current;
            }
            return 1;
        }
    }

    return 0;
}

static void mesh_test_stop_destroy(mesh_network_t **mesh_ptr) {
    if (!mesh_ptr || !*mesh_ptr) {
        return;
    }

    check_equal(MESH_OK, mesh_stop(*mesh_ptr));
    check_equal(MESH_OK, mesh_destroy(*mesh_ptr));
    *mesh_ptr = NULL;
}

static void mesh_test_poll_many(mesh_network_t **nodes, int node_count,
                                int iterations, int timeout_ms, int sleep_between_ms) {
    for (int i = 0; i < iterations; i++) {
        for (int j = 0; j < node_count; j++) {
            if (nodes[j]) {
                mesh_poll(nodes[j], timeout_ms);
            }
        }
        if (sleep_between_ms > 0) {
            sleep_ms(sleep_between_ms);
        }
    }
}

static int mesh_test_find_route(mesh_network_t *mesh, const char *dest_ip,
                                mesh_route_info_t *route_info) {
    mesh_route_info_t current;
    int route_count = mesh_get_route_count(mesh);

    for (int i = 0; i < route_count; i++) {
        if (mesh_get_route_info(mesh, i, &current) != MESH_OK) {
            continue;
        }

        if (strcmp(current.dest_ip, dest_ip) == 0) {
            if (route_info) {
                *route_info = current;
            }
            return 1;
        }
    }

    return 0;
}

static int mesh_test_wait_for_min_peers(mesh_network_t **nodes, int node_count,
                                        int expected_per_node, int iterations) {
    for (int i = 0; i < iterations; i++) {
        int ready = 1;

        mesh_test_poll_many(nodes, node_count, 1, 100, 50);
        for (int j = 0; j < node_count; j++) {
            if (!nodes[j]) {
                continue;
            }
            if (mesh_get_peer_count(nodes[j]) < expected_per_node) {
                ready = 0;
            }
        }

        if (ready) {
            return 1;
        }
    }

    return 0;
}

static int mesh_test_wait_for_peer_pair(mesh_network_t **nodes,
                                        const char *node0_peer_ip,
                                        const char *node1_peer_ip,
                                        int iterations) {
    mesh_peer_info_t node0_peer = {0};
    mesh_peer_info_t node1_peer = {0};

    if (!nodes || !nodes[0] || !nodes[1] || !node0_peer_ip || !node1_peer_ip) {
        return 0;
    }

    for (int i = 0; i < iterations; i++) {
        mesh_test_poll_many(nodes, 2, 1, 100, 50);
        if (mesh_test_find_peer_info(nodes[0], node0_peer_ip, &node0_peer) &&
            mesh_test_find_peer_info(nodes[1], node1_peer_ip, &node1_peer) &&
            node0_peer.is_connected && node1_peer.is_connected) {
            return 1;
        }
    }

    return 0;
}

typedef struct {
    mesh_network_t *mesh;
    p2p_peer_t *peer;
    unsigned started, stopped, messages;
    uint8_t value;
    int retain_on_stop;
} protocol_probe_t;

static int protocol_probe_start(void *context) {
    protocol_probe_t *p=context;
    ++p->started;
    return MESH_OK;
}
static int protocol_probe_stop(void *context) {
    protocol_probe_t *p=context;
    if (p->retain_on_stop) return MESH_ERR_BUSY;
    ++p->stopped;
    p->peer=NULL;
    return MESH_OK;
}
static int protocol_probe_connected(void *context,p2p_peer_t *peer) {
    protocol_probe_t *p=context;
    p->peer=peer;
    return MESH_OK;
}
static void protocol_probe_disconnected(void *context,p2p_peer_t *peer) {
    protocol_probe_t *p=context;
    if (p->peer==peer) p->peer=NULL;
}
static int protocol_probe_message(void *context,p2p_node_t *node,p2p_peer_t *peer,
                                  const void *bytes,size_t length) {
    protocol_probe_t *p=context;
    check(node == mesh_protocol_borrow_p2p_node_v1(p->mesh));
    check(peer == p->peer);
    check_equal(MESH_ERR_BUSY,mesh_protocol_detach_v1(p->mesh,p));
    ++p->messages;
    if (length!=5u) return MESH_ERR_INVALID_ARG;
    p->value=((const uint8_t *)bytes)[4];
    return MESH_OK;
}
static mesh_protocol_attachment_v1_t protocol_probe_config(protocol_probe_t *p,
                                                           const char prefix[4]) {
    mesh_protocol_attachment_v1_t a={
        .context=p,.start=protocol_probe_start,.stop=protocol_probe_stop,
        .on_peer_connected=protocol_probe_connected,
        .on_peer_disconnected=protocol_probe_disconnected,
        .on_message=protocol_probe_message};
    memcpy(a.prefix,prefix,4u);
    return a;
}

static void test_protocol_attachment_real_path(void) {
    const char *bootstrap[]={"127.0.0.1:20991"};
    mesh_config_t c1,c2;
    mesh_packet_counter_t received={0};
    mesh_config_init(&c1);
    c1.virtual_ip="10.42.9.11";
    c1.listen_port=20991;
    check(mesh_test_security_configure(&c1,0));
    c1.on_packet_received=on_packet_received_counting;
    c1.user_data=&received;
    mesh_config_init(&c2);
    c2.virtual_ip="10.42.9.12";
    c2.listen_port=20992;
    c2.bootstrap_peers=bootstrap;
    c2.bootstrap_count=1;
    check(mesh_test_security_configure(&c2,1));
    mesh_network_t *nodes[2]={mesh_create(&c1),mesh_create(&c2)};
    check_not_null(nodes[0]);
    check_not_null(nodes[1]);
    protocol_probe_t first={.mesh=nodes[0]},second={.mesh=nodes[0]},sender={.mesh=nodes[1]};
    mesh_protocol_attachment_v1_t a=protocol_probe_config(&first,"TPA1");
    mesh_protocol_attachment_v1_t b=protocol_probe_config(&second,"TPA2");
    mesh_protocol_attachment_v1_t s=protocol_probe_config(&sender,"TPA1");
    mesh_protocol_attachment_v1_t collision=protocol_probe_config(&second,"TPA1");
    mesh_protocol_attachment_v1_t reserved=protocol_probe_config(&second,"TMF2");
    if (!nodes[0] || !nodes[1]) goto cleanup;
    check_equal(MESH_OK,mesh_protocol_attach_v1(nodes[0],&a));
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_protocol_attach_v1(nodes[0],&collision));
    check_equal(MESH_ERR_INVALID_ARG,mesh_protocol_attach_v1(nodes[0],&reserved));
    check_equal(MESH_OK,mesh_protocol_attach_v1(nodes[0],&b));
    check_equal(MESH_OK,mesh_protocol_attach_v1(nodes[1],&s));
    check_equal(MESH_OK,mesh_start(nodes[0]));
    sleep_ms(300);
    check_equal(MESH_OK,mesh_start(nodes[1]));
    if (!mesh_test_wait_for_peer_pair(nodes,c2.virtual_ip,c1.virtual_ip,80)) {
        check(0);
        goto cleanup;
    }
    check_not_null(sender.peer);
    if (!sender.peer) goto cleanup;
    p2p_node_t *underlay=mesh_protocol_borrow_p2p_node_v1(nodes[1]);
    check_equal(MESH_ERR_BUSY,mesh_protocol_attach_v1(nodes[0],&a));
    const uint8_t one[]={'T','P','A','1',17};
    const uint8_t two[]={'T','P','A','2',29};
    uint8_t malformed[60];
    mesh_test_build_ipv4_packet(malformed,sizeof(malformed),10,42,9,12,10,42,9,11);
    memcpy(malformed,"TPA1",4u);
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,one,sizeof(one)));
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,two,sizeof(two)));
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,malformed,sizeof(malformed)));
    for (int i=0;i<80 && (first.messages<2u || second.messages<1u);++i)
        mesh_test_poll_many(nodes,2,1,100,20);
    check_equal(2u,first.messages);
    check_equal(1u,second.messages);
    check_equal(17u,first.value);
    check_equal(29u,second.value);
    check_equal(0,received.packet_received_count);
    first.retain_on_stop=1;
    check_equal(MESH_ERR_BUSY,mesh_protocol_detach_v1(nodes[0],&first));
    check_equal(0u,first.stopped);
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,one,sizeof(one)));
    for (int i=0;i<80 && first.messages<3u;++i)
        mesh_test_poll_many(nodes,2,1,100,20);
    check_equal(3u,first.messages);
    first.retain_on_stop=0;
    check_equal(MESH_OK,mesh_protocol_detach_v1(nodes[0],&first));
    check_equal(1u,first.stopped);
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,malformed,sizeof(malformed)));
    check_equal(P2P_OK,p2p_send_message(underlay,sender.peer,P2P_MSG_CUSTOM,two,sizeof(two)));
    uint8_t packet[60];
    mesh_test_build_ipv4_packet(packet,sizeof(packet),10,42,9,12,10,42,9,11);
    check_equal(MESH_OK,mesh_send_packet(nodes[1],packet,sizeof(packet)));
    for (int i=0;i<80 && (second.messages<2u || received.packet_received_count<1);++i)
        mesh_test_poll_many(nodes,2,1,100,20);
    check_equal(3u,first.messages);
    check_equal(2u,second.messages);
    check_equal(1,received.packet_received_count);
cleanup:
    mesh_test_stop_destroy(&nodes[1]);
    mesh_test_stop_destroy(&nodes[0]);
    check_equal(1u,first.started);
    check_equal(1u,second.started);
    check_equal(1u,sender.started);
    check_equal(1u,first.stopped);
    check_equal(1u,second.stopped);
    check_equal(1u,sender.stopped);
}

static void test_ice_runtime_lifecycle(void) {
    mesh_config_t config;
    mesh_ice_config_t ice_config = {NULL, 0, 1};
    mesh_diag_info_t diagnostics = {0};
    mesh_config_init(&config);
    config.virtual_ip = "10.42.0.199";
    config.listen_port = 20999;
    check(mesh_test_security_configure(&config, 0));
    mesh_network_t *mesh = mesh_create(&config);
    check_not_null(mesh);
    if (!mesh) return;
    check_equal(MESH_OK, mesh_ice_setup(mesh, &ice_config));
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(mesh));
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(mesh));
    check_equal(MESH_OK, mesh_get_diag_info(mesh, &diagnostics));
    check_equal(0, diagnostics.ice_enabled);
    check_equal(0, diagnostics.ice_peer_count);
    check_equal(MESH_OK, mesh_ice_disable(mesh));
    check_equal(MESH_OK, mesh_ice_disable(mesh));
    check_equal(MESH_OK, mesh_stop(mesh));
    check_equal(MESH_OK, mesh_stop(mesh));
    check_equal(MESH_ERR_CLOSED, mesh_start(mesh));
    check_equal(MESH_ERR_CLOSED, mesh_poll(mesh, 0));
    check_equal(MESH_OK, mesh_destroy(mesh));

    config.enable_ice = 1;
    mesh = mesh_create(&config);
    check(mesh == NULL);
    if (mesh) mesh_destroy(mesh);
    check_equal(MESH_ERR_INVALID_ARG, mesh_ice_enable(NULL));
}

static void test_ice_rejected_two_nodes_keep_p2p(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20891"};
    mesh_ice_config_t ice_config = {NULL, 0, 1};
    mesh_config_t cfg1, cfg2;
    mesh_network_t *node1 = NULL, *node2 = NULL;
    mesh_network_t *nodes[2] = {NULL};
    mesh_peer_info_t peer1 = {0}, peer2 = {0};
    mesh_diag_info_t diag1 = {0}, diag2 = {0};
    mesh_packet_counter_t received = {0};
    uint8_t packet[60];
    int ready = 0, sent = 0;

    mesh_config_init(&cfg1);
    cfg1.virtual_ip = "10.42.9.11";
    cfg1.virtual_prefix = 16;
    cfg1.listen_port = 20891;
    check(mesh_test_security_configure(&cfg1, 0));
    cfg1.on_packet_received = on_packet_received_counting;
    cfg1.user_data = &received;

    mesh_config_init(&cfg2);
    cfg2.virtual_ip = "10.42.9.12";
    cfg2.virtual_prefix = 16;
    cfg2.listen_port = 20892;
    cfg2.bootstrap_peers = bootstrap_peers;
    cfg2.bootstrap_count = 1;
    check(mesh_test_security_configure(&cfg2, 1));
    mesh_test_build_ipv4_packet(packet, sizeof(packet), 10, 42, 9, 12, 10, 42, 9, 11);

    node1 = mesh_create(&cfg1);
    node2 = mesh_create(&cfg2);
    check_not_null(node1);
    check_not_null(node2);
    if (!node1 || !node2) goto cleanup;
    if (mesh_start(node1) != MESH_OK) goto cleanup;
    sleep_ms(300);
    if (mesh_start(node2) != MESH_OK) goto cleanup;
    nodes[0] = node1;
    nodes[1] = node2;
    for (int i = 0; i < 80; ++i) {
        mesh_test_poll_many(nodes, 2, 1, 100, 40);
        if (mesh_get_peer_count(node1) == 1 && mesh_get_peer_count(node2) == 1 &&
            mesh_get_peer_info(node1, 0, &peer1) == MESH_OK &&
            mesh_get_peer_info(node2, 0, &peer2) == MESH_OK &&
            peer1.is_connected && peer2.is_connected &&
            strcmp(peer1.virtual_ip, cfg2.virtual_ip) == 0 &&
            strcmp(peer2.virtual_ip, cfg1.virtual_ip) == 0) {
            ready = 1;
            break;
        }
    }
    if (!ready) goto cleanup;
    check_equal(MESH_OK, mesh_ice_setup(node1, &ice_config));
    check_equal(MESH_OK, mesh_ice_setup(node2, &ice_config));
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(node1));
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(node2));
    sent = mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK;
    for (int i = 0; sent && received.packet_received_count == 0 && i < 50; ++i)
        mesh_test_poll_many(nodes, 2, 1, 100, 20);

    check_equal(MESH_OK, mesh_get_peer_info(node1, 0, &peer1));
    check_equal(MESH_OK, mesh_get_peer_info(node2, 0, &peer2));
    check_equal(0, (peer1.capabilities | peer2.capabilities |
                      peer1.negotiated_capabilities | peer2.negotiated_capabilities) &
                     MESH_CAP_SELECTED_PAIR_IP);
    check_equal(MESH_OK, mesh_get_diag_info(node1, &diag1));
    check_equal(MESH_OK, mesh_get_diag_info(node2, &diag2));
    check_equal(0, diag1.ice_enabled);
    check_equal(0, diag2.ice_enabled);
    check_equal(0, diag1.ice_peer_count);
    check_equal(0, diag2.ice_peer_count);
    check_equal(0, diag1.ice_auth_messages_tx);
    check_equal(0, diag2.ice_auth_messages_tx);
cleanup:
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&node1);
    check(ready);
    check(sent);
    check(received.packet_received_count > 0);
}

static void test_routed_ice_fails_closed_without_end_to_end_identity(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20801"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_diag_info_t diag2 = {0};
    mesh_diag_info_t diag3 = {0};
    mesh_route_info_t route_info = {0};
    mesh_peer_info_t leader_peer_after = {0};
    mesh_peer_info_t direct_peer_after = {0};
    mesh_packet_counter_t node3_packets = {0};
    uint8_t packet[60];
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int peers_ready = 0;
    int relay_ready = 0;
    int kick_send_ok = 0;
    int ice_connected = 0;
    int direct_peer_ready = 0;
    int leader_peer_found = 0;
    int routed_signaling_seen = 0;
    int direct_send_ok = 0;
    int direct_packet_delivered = 0;
    int direct_selected_pair_cap_negotiated = 0;
    int relay_bytes_stayed_zero = 0;

    printf("\n[TEST] test_routed_ice_fails_closed_without_end_to_end_identity\n");

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 8, 2,
                                10, 42, 8, 3);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.8.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20801;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(300);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.8.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20802;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2_cfg.ice_allow_loopback = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(node2));

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.8.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20803;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3_cfg.ice_allow_loopback = 1;
    node3_cfg.on_packet_received = on_packet_received_counting;
    node3_cfg.user_data = &node3_packets;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);
    check_equal(MESH_ERR_UNSUPPORTED, mesh_ice_enable(node3));

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    if (leader_started && node2_started && node3_started) {
        peers_ready = mesh_test_wait_for_min_peers(nodes, 3, 1, 60);
    }

    for (int i = 0; peers_ready && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_route(node2, "10.42.8.3", &route_info) &&
            strcmp(route_info.next_hop_virtual_ip, "10.42.8.1") == 0 &&
            route_info.hop_count == 1) {
            relay_ready = 1;
            break;
        }
    }

    if (relay_ready) {
        kick_send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);
    }

    memset(&diag2, 0, sizeof(diag2));
    memset(&diag3, 0, sizeof(diag3));
    for (int i = 0; kick_send_ok && i < 20; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        mesh_get_diag_info(node2, &diag2);
        mesh_get_diag_info(node3, &diag3);
        routed_signaling_seen = (diag2.ice_auth_messages_tx > 0 &&
                                 diag2.ice_candidate_messages_tx > 0 &&
                                 diag3.ice_auth_messages_rx > 0 &&
                                 diag3.ice_candidate_messages_rx > 0);
        ice_connected = (diag2.ice_connected_peer_count >= 1 &&
                         diag3.ice_connected_peer_count >= 1);
        direct_peer_ready = mesh_test_find_peer_info(node2, "10.42.8.3", &direct_peer_after) &&
                            direct_peer_after.is_connected &&
                            strcmp(direct_peer_after.real_ip, "127.0.0.1:20803") != 0;
        direct_selected_pair_cap_negotiated =
            direct_peer_ready &&
            ((direct_peer_after.capabilities & MESH_CAP_SELECTED_PAIR_IP) != 0) &&
            ((direct_peer_after.negotiated_capabilities & MESH_CAP_SELECTED_PAIR_IP) != 0);
        if (routed_signaling_seen && ice_connected && direct_peer_ready &&
            direct_selected_pair_cap_negotiated) {
            break;
        }
    }

    if (direct_peer_ready) {
        mesh_reset_stats(node2);
        node3_packets.packet_received_count = 0;
        direct_send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);
        for (int i = 0; direct_send_ok && i < 40; i++) {
            mesh_test_poll_many(nodes, 3, 1, 100, 50);
            if (node3_packets.packet_received_count > 0) {
                direct_packet_delivered = 1;
                break;
            }
        }
        leader_peer_found = mesh_test_find_peer_info(node2, "10.42.8.1", &leader_peer_after);
        relay_bytes_stayed_zero = leader_peer_found && ((int)leader_peer_after.bytes_tx == 0);
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(peers_ready);
    check(relay_ready);
    check(kick_send_ok);
    check_false(routed_signaling_seen);
    check_false(ice_connected);
    check_false(direct_peer_ready);
    check_false(direct_selected_pair_cap_negotiated);
    check_false(direct_send_ok);
    check_false(direct_packet_delivered);
    check_false(leader_peer_found);
    check_false(relay_bytes_stayed_zero);
    check_equal(0, diag2.ice_auth_messages_tx);
    check_equal(0, diag2.ice_candidate_messages_tx);
    check_equal(0, diag3.ice_auth_messages_rx);
    check_equal(0, diag3.ice_candidate_messages_rx);
}

static void test_direct_path_preferred_over_relay(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20701"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_route_info_t route_info = {0};
    mesh_peer_info_t direct_peer_before = {0};
    mesh_peer_info_t leader_peer_after = {0};
    mesh_peer_info_t direct_peer_after = {0};
    mesh_path_trace_record_v1_t trace_records[MESH_PATH_TRACE_PAGE_MAX] = {0};
    mesh_path_trace_page_v1_t trace_page = {0};
    mesh_packet_counter_t node3_packets = {0};
    uint8_t packet[60];
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int peers_ready = 0;
    int relay_ready = 0;
    int direct_connect_started = 0;
    int direct_ready = 0;
    int direct_send_ok = 0;
    int direct_packet_delivered = 0;
    int fallback_route_ready = 0;
    int fallback_send_ok = 0;
    int leader_peer_found = 0;
    int direct_peer_found = 0;
    int relay_bytes_stayed_zero = 0;
    int leader_peer_found_after_fallback = 0;
    int relay_bytes_after_fallback = 0;
    int direct_peer_gone = 0;
    int trace_exported = 0;
    int trace_destination_found = 0;
    int trace_authenticated_metric_found = 0;

    printf("\n[TEST] test_direct_path_preferred_over_relay\n");

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 7, 2,
                                10, 42, 7, 3);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.7.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20701;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.advertise_ip = "127.0.0.1";
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.7.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20702;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.7.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20703;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3_cfg.advertise_ip = "127.0.0.1";
    node3_cfg.on_packet_received = on_packet_received_counting;
    node3_cfg.user_data = &node3_packets;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    if (leader_started && node2_started && node3_started) {
        peers_ready = mesh_test_wait_for_min_peers(nodes, 3, 1, 60);
    }

    for (int i = 0; peers_ready && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_route(node2, "10.42.7.3", &route_info) &&
            strcmp(route_info.next_hop_virtual_ip, "10.42.7.1") == 0 &&
            route_info.hop_count == 1) {
            relay_ready = 1;
            break;
        }
    }

    for (int attempt = 0; relay_ready && attempt < 40; attempt++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        trace_exported =
            mesh_get_path_trace_v1(node2, 0, trace_records,
                                   MESH_PATH_TRACE_PAGE_MAX,
                                   &trace_page) == MESH_OK &&
            trace_page.returned_count > 0;
        for (uint32_t i = 0; i < trace_page.returned_count; i++) {
            const mesh_path_trace_record_v1_t *record = &trace_records[i];
            if (strcmp(record->dest_ip, "10.42.7.3") != 0) {
                continue;
            }
            trace_destination_found =
                record->version == MESH_PATH_TRACE_API_VERSION_V1;
            if (((record->current_metric_provenance |
                  record->recommended_metric_provenance) &
                 MESH_PATH_TRACE_METRIC_AUTHENTICATED_STREAM) != 0u) {
                trace_authenticated_metric_found = 1;
            }
        }
        if (trace_exported && trace_destination_found &&
            trace_authenticated_metric_found) {
            break;
        }
    }

    if (relay_ready) {
        direct_connect_started = (mesh_connect_peer(node2, "10.42.7.3") == MESH_OK);
    }

    for (int i = 0; direct_connect_started && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_peer_info(node2, "10.42.7.3", &direct_peer_before) &&
            strcmp(direct_peer_before.real_ip, "127.0.0.1:20703") == 0 &&
            direct_peer_before.is_connected) {
            direct_ready = 1;
            break;
        }
    }

    if (direct_ready) {
        leader_peer_found = mesh_test_find_peer_info(node2, "10.42.7.1", &leader_peer_after);
        mesh_reset_stats(node2);
        node3_packets.packet_received_count = 0;
        direct_send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);

        for (int i = 0; direct_send_ok && i < 20; i++) {
            mesh_test_poll_many(nodes, 3, 1, 100, 50);
            if (node3_packets.packet_received_count > 0) {
                break;
            }
        }

        leader_peer_found = mesh_test_find_peer_info(node2, "10.42.7.1", &leader_peer_after);
        direct_peer_found = mesh_test_find_peer_info(node2, "10.42.7.3", &direct_peer_after);
        direct_packet_delivered = (node3_packets.packet_received_count > 0);
        relay_bytes_stayed_zero = leader_peer_found && ((int)leader_peer_after.bytes_tx == 0);
    }

    if (direct_ready) {
        mesh_disconnect_peer(node2, mesh_find_peer(node2, "10.42.7.3"));

        for (int i = 0; i < 40; i++) {
            mesh_test_poll_many(nodes, 3, 1, 100, 50);
            if (!mesh_find_peer(node2, "10.42.7.3") &&
                mesh_test_find_route(node2, "10.42.7.3", &route_info) &&
                strcmp(route_info.next_hop_virtual_ip, "10.42.7.1") == 0) {
                fallback_route_ready = 1;
                break;
            }
        }
    }

    if (fallback_route_ready) {
        direct_peer_gone = (mesh_find_peer(node2, "10.42.7.3") == NULL);
        mesh_reset_stats(node2);
        node3_packets.packet_received_count = 0;
        fallback_send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);

        for (int i = 0; fallback_send_ok && i < 20; i++) {
            mesh_test_poll_many(nodes, 3, 1, 100, 50);
            if (node3_packets.packet_received_count > 0) {
                break;
            }
        }

        leader_peer_found_after_fallback = mesh_test_find_peer_info(node2, "10.42.7.1",
                                                                    &leader_peer_after);
        relay_bytes_after_fallback = leader_peer_found_after_fallback &&
                                     (leader_peer_after.bytes_tx > 0);
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(peers_ready);
    check(relay_ready);
    check(direct_connect_started);
    check(direct_ready);
    check(direct_send_ok);
    check(direct_packet_delivered);
    check(leader_peer_found);
    check(direct_peer_found);
    check(direct_peer_after.bytes_tx > 0);
    check(relay_bytes_stayed_zero);
    check(fallback_route_ready);
    check(direct_peer_gone);
    check(fallback_send_ok);
    check(node3_packets.packet_received_count > 0);
    check(leader_peer_found_after_fallback);
    check(relay_bytes_after_fallback);
    check(trace_exported);
    check(trace_destination_found);
    check(trace_authenticated_metric_found);
    check_false(trace_page.gap_detected);
    check_equal("127.0.0.1:20703", direct_peer_before.real_ip);
    check(direct_peer_before.is_connected);
    check_equal("10.42.7.1", route_info.next_hop_virtual_ip);
}

static void test_pinned_route_overrides_direct_path(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20711"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_route_info_t route_info = {0};
    mesh_route_rule_info_t rule_info = {0};
    mesh_peer_info_t leader_peer_after = {0};
    mesh_peer_info_t direct_peer_after = {0};
    mesh_packet_counter_t node3_packets = {0};
    mesh_route_rule_t node2_rules[] = {
        {"10.42.11.3/32", "10.42.11.1", MESH_ROUTE_RULE_PINNED},
    };
    uint8_t packet[60];
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int peers_ready = 0;
    int relay_ready = 0;
    int direct_connect_started = 0;
    int direct_ready = 0;
    int rule_count_ok = 0;
    int rule_info_ok = 0;
    int pinned_send_ok = 0;
    int pinned_packet_delivered = 0;
    int leader_peer_found = 0;
    int direct_peer_found = 0;
    int pinned_used = 0;
    int direct_unused = 0;
    int leader_stopped = 0;
    int direct_still_ready = 0;
    int pinned_fail_no_fallback = 0;

    printf("\n[TEST] test_pinned_route_overrides_direct_path\n");

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 11, 2,
                                10, 42, 11, 3);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.11.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20711;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.advertise_ip = "127.0.0.1";
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.11.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20712;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2_cfg.route_rules = node2_rules;
    node2_cfg.route_rule_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.11.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20713;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3_cfg.advertise_ip = "127.0.0.1";
    node3_cfg.on_packet_received = on_packet_received_counting;
    node3_cfg.user_data = &node3_packets;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    if (leader_started && node2_started && node3_started) {
        peers_ready = mesh_test_wait_for_min_peers(nodes, 3, 1, 60);
    }

    for (int i = 0; peers_ready && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_route(node2, "10.42.11.3", &route_info) &&
            strcmp(route_info.next_hop_virtual_ip, "10.42.11.1") == 0 &&
            route_info.hop_count == 1) {
            relay_ready = 1;
            break;
        }
    }

    if (relay_ready) {
        direct_connect_started = (mesh_connect_peer(node2, "10.42.11.3") == MESH_OK);
    }

    for (int i = 0; direct_connect_started && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_peer_info(node2, "10.42.11.3", &direct_peer_after) &&
            strcmp(direct_peer_after.real_ip, "127.0.0.1:20713") == 0 &&
            direct_peer_after.is_connected) {
            direct_ready = 1;
            break;
        }
    }

    rule_count_ok = (mesh_get_route_rule_count(node2) == 1);
    if (rule_count_ok && mesh_get_route_rule_info(node2, 0, &rule_info) == MESH_OK) {
        rule_info_ok = 1;
    }

    if (direct_ready) {
        mesh_reset_stats(node2);
        node3_packets.packet_received_count = 0;
        pinned_send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);

        for (int i = 0; pinned_send_ok && i < 20; i++) {
            mesh_test_poll_many(nodes, 3, 1, 100, 50);
            if (node3_packets.packet_received_count > 0) {
                pinned_packet_delivered = 1;
                break;
            }
        }

        leader_peer_found = mesh_test_find_peer_info(node2, "10.42.11.1", &leader_peer_after);
        direct_peer_found = mesh_test_find_peer_info(node2, "10.42.11.3", &direct_peer_after);
        pinned_used = leader_peer_found && (leader_peer_after.bytes_tx > 0);
        direct_unused = direct_peer_found && ((int)direct_peer_after.bytes_tx == 0);
    }

    if (direct_ready) {
        mesh_test_stop_destroy(&leader);
        nodes[0] = NULL;
        leader_stopped = 1;

        for (int i = 0; i < 40; i++) {
            mesh_test_poll_many(&nodes[1], 2, 1, 100, 50);
            if (!mesh_find_peer(node2, "10.42.11.1") &&
                mesh_test_find_peer_info(node2, "10.42.11.3", &direct_peer_after) &&
                direct_peer_after.is_connected) {
                direct_still_ready = 1;
                break;
            }
        }
    }

    if (direct_still_ready) {
        mesh_reset_stats(node2);
        node3_packets.packet_received_count = 0;
        pinned_fail_no_fallback =
            (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_ERR_NOT_FOUND);
        mesh_test_poll_many(&nodes[1], 2, 4, 100, 50);
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(peers_ready);
    check(relay_ready);
    check(direct_connect_started);
    check(direct_ready);
    check(rule_count_ok);
    check(rule_info_ok);
    check_equal("10.42.11.3/32", rule_info.dest_cidr);
    check_equal("10.42.11.1", rule_info.next_hop_virtual_ip);
    check_equal(MESH_ROUTE_RULE_PINNED, rule_info.flags);
    check(pinned_send_ok);
    check(pinned_packet_delivered);
    check(leader_peer_found);
    check(direct_peer_found);
    check(pinned_used);
    check(direct_unused);
    check(leader_stopped);
    check(direct_still_ready);
    check(pinned_fail_no_fallback);
    check_equal(0, node3_packets.packet_received_count);
}

static void test_non_mesh_pinned_route_requires_explicit_egress_role(void) {
    mesh_network_t *node = NULL;
    mesh_route_rule_info_t rule_info = {0};
    mesh_stats_t stats = {0};
    mesh_route_rule_t rules[] = {
        {"0.0.0.0/0", "10.42.12.1", MESH_ROUTE_RULE_PINNED},
    };
    uint8_t packet[60];
    int send_ret = 0;

    printf("\n[TEST] test_non_mesh_pinned_route_requires_explicit_egress_role\n");

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 12, 2,
                                8, 8, 8, 8);

    mesh_config_t cfg;
    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.12.2";
    cfg.virtual_prefix = 16;
    cfg.listen_port = 20742;
    cfg.route_rules = rules;
    cfg.route_rule_count = 1;

    node = mesh_create(&cfg);
    check_not_null(node);
    check_equal(1, mesh_get_route_rule_count(node));
    check_equal(MESH_OK, mesh_get_route_rule_info(node, 0, &rule_info));
    check_equal("0.0.0.0/0", rule_info.dest_cidr);
    check_equal("10.42.12.1", rule_info.next_hop_virtual_ip);

    send_ret = mesh_send_packet(node, packet, sizeof(packet));
    check_equal(MESH_ERR_NOT_FOUND, send_ret);
    check_equal(MESH_OK, mesh_get_stats(node, &stats));
    check_equal(0, (int)stats.packets_tx);

    mesh_destroy(node);
}

static void test_non_mesh_pinned_route_uses_local_egress_role(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20781"};
    const char *router_egress[] = {"192.168.50.0/24"};
    const char *router_egress_allow[] = {"10.42.12.2/32", "10.42.12.3/32"};
    mesh_route_rule_t client_rules[] = {
        {"0.0.0.0/0", "10.42.12.1", MESH_ROUTE_RULE_PINNED},
    };
    mesh_network_t *router = NULL;
    mesh_network_t *client = NULL;
    mesh_network_t *nodes[2] = {NULL};
    mesh_packet_counter_t router_packets = {0};
    mesh_peer_info_t router_peer_info = {0};
    mesh_peer_info_t client_peer_info = {0};
    mesh_local_egress_info_t egress_info = {0};
    mesh_local_egress_allow_info_t egress_allow_info = {0};
    uint8_t allowed_packet[60];
    uint8_t denied_packet[60];
    uint8_t source_denied_packet[60];
    uint8_t impersonated_allowed_source_packet[60];
    int router_started = 0;
    int client_started = 0;
    int peers_ready = 0;
    int getter_ok = 0;
    int denied_send_ok = 0;
    int denied_dropped = 0;
    int source_denied_send_ok = 0;
    int source_denied_dropped = 0;
    int impersonated_source_send_ok = 0;
    int impersonated_source_dropped = 0;
    int allowed_send_ok = 0;
    int allowed_delivered = 0;

    printf("\n[TEST] test_non_mesh_pinned_route_uses_local_egress_role\n");

    mesh_test_build_ipv4_packet(denied_packet, sizeof(denied_packet),
                                10, 42, 12, 2,
                                203, 0, 113, 10);
    mesh_test_build_ipv4_packet(allowed_packet, sizeof(allowed_packet),
                                10, 42, 12, 2,
                                192, 168, 50, 10);
    mesh_test_build_ipv4_packet(source_denied_packet, sizeof(source_denied_packet),
                                10, 42, 99, 9,
                                192, 168, 50, 20);
    mesh_test_build_ipv4_packet(impersonated_allowed_source_packet,
                                sizeof(impersonated_allowed_source_packet),
                                10, 42, 12, 3,
                                192, 168, 50, 30);

    mesh_config_t router_cfg;
    mesh_config_init(&router_cfg);
    router_cfg.virtual_ip = "10.42.12.1";
    router_cfg.virtual_prefix = 16;
    router_cfg.listen_port = 20781;
    check(mesh_test_security_configure(&router_cfg, 0));
    router_cfg.local_egress_cidrs = router_egress;
    router_cfg.local_egress_count = 1;
    router_cfg.local_egress_allow_cidrs = router_egress_allow;
    router_cfg.local_egress_allow_count = 2;
    router_cfg.on_packet_received = on_packet_received_counting;
    router_cfg.user_data = &router_packets;
    router = mesh_create(&router_cfg);
    check_not_null(router);
    router_started = (mesh_start(router) == MESH_OK);
    if (router_started) {
        sleep_ms(500);
    }

    mesh_config_t client_cfg;
    mesh_config_init(&client_cfg);
    client_cfg.virtual_ip = "10.42.12.2";
    client_cfg.virtual_prefix = 16;
    client_cfg.listen_port = 20782;
    check(mesh_test_security_configure(&client_cfg, 1));
    client_cfg.bootstrap_peers = bootstrap_peers;
    client_cfg.bootstrap_count = 1;
    client_cfg.route_rules = client_rules;
    client_cfg.route_rule_count = 1;
    client = mesh_create(&client_cfg);
    check_not_null(client);
    client_started = (mesh_start(client) == MESH_OK);

    nodes[0] = router;
    nodes[1] = client;

    for (int i = 0; router_started && client_started && i < 60; i++) {
        mesh_test_poll_many(nodes, 2, 1, 100, 50);
        if (mesh_test_find_peer_info(router, "10.42.12.2", &router_peer_info) &&
            mesh_test_find_peer_info(client, "10.42.12.1", &client_peer_info) &&
            router_peer_info.is_connected && client_peer_info.is_connected) {
            peers_ready = 1;
            break;
        }
    }

    if (router) {
        getter_ok = (mesh_get_local_egress_count(router) == 1 &&
                     mesh_get_local_egress_info(router, 0, &egress_info) == MESH_OK &&
                     strcmp(egress_info.cidr, "192.168.50.0/24") == 0 &&
                     mesh_get_local_egress_info(router, 1, &egress_info) == MESH_ERR_INVALID_ARG &&
                     mesh_get_local_egress_allow_count(router) == 2 &&
                     mesh_get_local_egress_allow_info(router, 0, &egress_allow_info) == MESH_OK &&
                     strcmp(egress_allow_info.cidr, "10.42.12.2/32") == 0 &&
                     mesh_get_local_egress_allow_info(router, 1, &egress_allow_info) == MESH_OK &&
                     strcmp(egress_allow_info.cidr, "10.42.12.3/32") == 0 &&
                     mesh_get_local_egress_allow_info(router, 2, &egress_allow_info) ==
                         MESH_ERR_INVALID_ARG);
    }

    if (peers_ready) {
        denied_send_ok = (mesh_send_packet(client, denied_packet, sizeof(denied_packet)) == MESH_OK);
        mesh_test_poll_many(nodes, 2, 10, 100, 20);
        denied_dropped = (router_packets.packet_received_count == 0);

        source_denied_send_ok =
            (mesh_send_packet(client, source_denied_packet, sizeof(source_denied_packet)) == MESH_OK);
        mesh_test_poll_many(nodes, 2, 10, 100, 20);
        source_denied_dropped = (router_packets.packet_received_count == 0);

        impersonated_source_send_ok =
            (mesh_send_packet(client, impersonated_allowed_source_packet,
                              sizeof(impersonated_allowed_source_packet)) == MESH_OK);
        mesh_test_poll_many(nodes, 2, 10, 100, 20);
        impersonated_source_dropped = (router_packets.packet_received_count == 0);

        allowed_send_ok = (mesh_send_packet(client, allowed_packet, sizeof(allowed_packet)) == MESH_OK);
        for (int i = 0; allowed_send_ok && i < 20; i++) {
            mesh_test_poll_many(nodes, 2, 1, 100, 20);
            if (router_packets.packet_received_count > 0) {
                allowed_delivered = 1;
                break;
            }
        }
    }

    mesh_test_stop_destroy(&client);
    mesh_test_stop_destroy(&router);

    check(router_started);
    check(client_started);
    check(peers_ready);
    check(getter_ok);
    check(denied_send_ok);
    check(denied_dropped);
    check(source_denied_send_ok);
    check(source_denied_dropped);
    check(impersonated_source_send_ok);
    check(impersonated_source_dropped);
    check(allowed_send_ok);
    check(allowed_delivered);
}

static void test_peer_admission_allowlist(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20721"};
    const char *leader_allow_cidrs[] = {"10.42.14.2/32"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_peer_info_t leader_peer_info;
    mesh_peer_info_t node2_peer_info;
    mesh_peer_allow_info_t allow_info = {0};
    uint8_t packet[60];
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int allow_getter_ok = 0;
    int allow_invalid_index_rejected = 0;
    int leader_protocol_policy_disabled = 0;
    int allowed_connected = 0;
    int denied_rejected = 0;
    int leader_only_has_allowed_peer = 0;
    int denied_connect_blocked = 0;
    int denied_send_blocked = 0;

    printf("\n[TEST] test_peer_admission_allowlist\n");

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 14, 1,
                                10, 42, 14, 3);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.14.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20721;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.peer_allow_cidrs = leader_allow_cidrs;
    leader_cfg.peer_allow_count = 1;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    if (leader) {
        allow_getter_ok = (mesh_get_peer_allow_count(leader) == 1 &&
                           mesh_get_peer_allow_info(leader, 0, &allow_info) == MESH_OK &&
                           strcmp(allow_info.cidr, "10.42.14.2/32") == 0);
        allow_invalid_index_rejected =
            (mesh_get_peer_allow_info(leader, 1, &allow_info) == MESH_ERR_INVALID_ARG);
        leader_protocol_policy_disabled = (mesh_get_peer_protocol_major(leader) == 0);
    }
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.14.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20722;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.14.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20723;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    for (int i = 0; leader_started && node2_started && node3_started && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);

        if (mesh_test_find_peer_info(leader, "10.42.14.2", &leader_peer_info) &&
            mesh_test_find_peer_info(node2, "10.42.14.1", &node2_peer_info) &&
            leader_peer_info.is_connected && node2_peer_info.is_connected) {
            allowed_connected = 1;
        }

        if (!mesh_test_find_peer_info(leader, "10.42.14.3", NULL) &&
            mesh_get_peer_count(node3) == 0) {
            denied_rejected = 1;
        }

        if (allowed_connected && denied_rejected) {
            break;
        }
    }

    if (allowed_connected && denied_rejected) {
        for (int i = 0; i < 20; i++) {
            mesh_test_poll_many(nodes, 3, 1, 50, 20);
            if (!mesh_test_find_peer_info(leader, "10.42.14.3", NULL) &&
                mesh_get_peer_count(leader) == 1) {
                leader_only_has_allowed_peer = 1;
                break;
            }
        }
    }

    if (allowed_connected) {
        denied_connect_blocked = (mesh_connect_peer(leader, "10.42.14.3") == MESH_ERR_NOT_FOUND);
        denied_send_blocked = (mesh_send_packet(leader, packet, sizeof(packet)) == MESH_ERR_NOT_FOUND);
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(allow_getter_ok);
    check(allow_invalid_index_rejected);
    check(leader_protocol_policy_disabled);
    check(allowed_connected);
    check(denied_rejected);
    check(leader_only_has_allowed_peer);
    check(denied_connect_blocked);
    check(denied_send_blocked);
    check_equal("10.42.14.2", leader_peer_info.virtual_ip);
    check_equal("10.42.14.1", node2_peer_info.virtual_ip);
}

static void test_peer_admission_blocks_learned_routes(void) {
    const char *node2_bootstrap_peers[] = {"127.0.0.1:20731"};
    const char *node3_bootstrap_peers[] = {"127.0.0.1:20732"};
    const char *leader_allow_cidrs[] = {"10.42.15.2/32"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_peer_info_t leader_node2_info;
    mesh_peer_info_t node2_leader_info;
    mesh_peer_info_t node2_node3_info;
    mesh_peer_info_t node3_node2_info;
    uint8_t packet[60];
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int leader_node2_connected = 0;
    int node2_node3_connected = 0;
    int topology_ready = 0;
    int denied_route_seen = 0;
    int learned_route_blocked = 0;
    int denied_send_blocked = 0;

    printf("\n[TEST] test_peer_admission_blocks_learned_routes\n");

    memset(&leader_node2_info, 0, sizeof(leader_node2_info));
    memset(&node2_leader_info, 0, sizeof(node2_leader_info));
    memset(&node2_node3_info, 0, sizeof(node2_node3_info));
    memset(&node3_node2_info, 0, sizeof(node3_node2_info));

    mesh_test_build_ipv4_packet(packet, sizeof(packet),
                                10, 42, 15, 1,
                                10, 42, 15, 3);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.15.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20731;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.peer_allow_cidrs = leader_allow_cidrs;
    leader_cfg.peer_allow_count = 1;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.15.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20732;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = node2_bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);
    if (node2_started) {
        sleep_ms(300);
    }

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.15.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20733;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = node3_bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    for (int i = 0; leader_started && node2_started && node3_started && i < 120; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);

        leader_node2_connected =
            mesh_test_find_peer_info(leader, "10.42.15.2", &leader_node2_info) &&
            mesh_test_find_peer_info(node2, "10.42.15.1", &node2_leader_info) &&
            leader_node2_info.is_connected &&
            node2_leader_info.is_connected;
        node2_node3_connected =
            mesh_test_find_peer_info(node2, "10.42.15.3", &node2_node3_info) &&
            mesh_test_find_peer_info(node3, "10.42.15.2", &node3_node2_info) &&
            node2_node3_info.is_connected &&
            node3_node2_info.is_connected;

        if (leader_node2_connected && node2_node3_connected) {
            topology_ready = 1;
            break;
        }
    }

    for (int i = 0; topology_ready && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        if (mesh_test_find_route(leader, "10.42.15.3", NULL)) {
            denied_route_seen = 1;
            break;
        }
    }

    if (topology_ready) {
        learned_route_blocked = !denied_route_seen &&
                                !mesh_test_find_route(leader, "10.42.15.3", NULL);
        denied_send_blocked = (mesh_send_packet(leader, packet, sizeof(packet)) == MESH_ERR_NOT_FOUND);
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(topology_ready);
    check(leader_node2_connected);
    check(node2_node3_connected);
    check(learned_route_blocked);
    check(denied_send_blocked);
    check_equal("10.42.15.2", leader_node2_info.virtual_ip);
    check_equal("10.42.15.1", node2_leader_info.virtual_ip);
    check_equal("10.42.15.3", node2_node3_info.virtual_ip);
    check_equal("10.42.15.2", node3_node2_info.virtual_ip);
}

static void test_peer_admission_rejects_duplicate_virtual_ip(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20741"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_peer_info_t leader_peer_before;
    mesh_peer_info_t leader_peer_after;
    mesh_peer_info_t node2_peer_info;
    mesh_diag_info_t leader_diag_before;
    mesh_diag_info_t leader_diag_after;
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int first_peer_connected = 0;
    int duplicate_attempt_seen = 0;
    int duplicate_disconnect_seen = 0;
    int existing_peer_retained = 0;
    int leader_kept_single_peer = 0;
    int duplicate_rejected = 0;

    printf("\n[TEST] test_peer_admission_rejects_duplicate_virtual_ip\n");

    memset(&leader_peer_before, 0, sizeof(leader_peer_before));
    memset(&leader_peer_after, 0, sizeof(leader_peer_after));
    memset(&node2_peer_info, 0, sizeof(node2_peer_info));
    memset(&leader_diag_before, 0, sizeof(leader_diag_before));
    memset(&leader_diag_after, 0, sizeof(leader_diag_after));

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.16.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20741;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.16.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20742;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;

    for (int i = 0; leader_started && node2_started && i < 80; i++) {
        mesh_test_poll_many(nodes, 2, 1, 100, 50);

        if (mesh_test_find_peer_info(leader, "10.42.16.2", &leader_peer_before) &&
            mesh_test_find_peer_info(node2, "10.42.16.1", &node2_peer_info) &&
            leader_peer_before.is_connected &&
            node2_peer_info.is_connected &&
            mesh_get_peer_count(leader) == 1) {
            first_peer_connected = 1;
            break;
        }
    }

    if (first_peer_connected) {
        mesh_get_diag_info(leader, &leader_diag_before);
    }

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.16.2";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20743;
    check(mesh_test_security_configure(&node3_cfg, 2));
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[2] = node3;

    for (int i = 0; first_peer_connected && node3_started && i < 120; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);
        mesh_get_diag_info(leader, &leader_diag_after);

        duplicate_attempt_seen =
            leader_diag_after.peer_connect_events > leader_diag_before.peer_connect_events;
        duplicate_disconnect_seen =
            leader_diag_after.peer_disconnect_events > leader_diag_before.peer_disconnect_events;
        leader_kept_single_peer = (mesh_get_peer_count(leader) == 1);
        existing_peer_retained =
            mesh_test_find_peer_info(leader, "10.42.16.2", &leader_peer_after) &&
            leader_peer_after.is_connected &&
            strcmp(leader_peer_after.real_ip, leader_peer_before.real_ip) == 0;
        duplicate_rejected = duplicate_attempt_seen &&
                             duplicate_disconnect_seen &&
                             leader_kept_single_peer &&
                             mesh_get_peer_count(node3) == 0;

        if (existing_peer_retained && duplicate_rejected) {
            break;
        }
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(first_peer_connected);
    check(duplicate_attempt_seen);
    check(duplicate_disconnect_seen);
    check(existing_peer_retained);
    check(leader_kept_single_peer);
    check(duplicate_rejected);
    check_equal("10.42.16.2", leader_peer_before.virtual_ip);
    check_equal("10.42.16.2", leader_peer_after.virtual_ip);
    check_equal("10.42.16.1", node2_peer_info.virtual_ip);
}

static void test_peer_admission_identity_allowlist(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20751"};
    const char *leader_secret =
        "0102030405060708090a0b0c0d0e0f10"
        "1112131415161718191a1b1c1d1e1f20";
    const char *node2_secret =
        "202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f";
    const char *node3_secret =
        "404142434445464748494a4b4c4d4e4f"
        "505152535455565758595a5b5c5d5e5f";
    char leader_id[65] = {0};
    char node2_id[65] = {0};
    const char *leader_allow_node_ids[1] = {node2_id};
    const char *node2_allow_node_ids[1] = {leader_id};
    const char *node3_allow_node_ids[1] = {leader_id};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *node3 = NULL;
    mesh_network_t *nodes[3] = {NULL};
    mesh_peer_info_t leader_peer_info;
    mesh_peer_info_t node2_peer_info;
    mesh_peer_allow_node_info_t allow_node_info = {0};
    int leader_started = 0;
    int node2_started = 0;
    int node3_started = 0;
    int allow_node_getter_ok = 0;
    int allowed_connected = 0;
    int denied_rejected = 0;
    int leader_only_has_allowed_peer = 0;

    printf("\n[TEST] test_peer_admission_identity_allowlist\n");

    check(mesh_test_node_id_from_secret_hex(leader_secret, leader_id, sizeof(leader_id)));
    check(mesh_test_node_id_from_secret_hex(node2_secret, node2_id, sizeof(node2_id)));

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.18.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20751;
    leader_cfg.identity_secret_hex = leader_secret;
    leader_cfg.peer_allow_node_ids = leader_allow_node_ids;
    leader_cfg.peer_allow_node_id_count = 1;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    if (leader) {
        allow_node_getter_ok =
            (mesh_get_peer_allow_node_id_count(leader) == 1 &&
             mesh_get_peer_allow_node_info(leader, 0, &allow_node_info) == MESH_OK &&
             strcmp(allow_node_info.node_id, node2_id) == 0 &&
             mesh_get_peer_allow_node_info(leader, 1, &allow_node_info) == MESH_ERR_INVALID_ARG);
    }
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.18.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20752;
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2_cfg.identity_secret_hex = node2_secret;
    node2_cfg.peer_allow_node_ids = node2_allow_node_ids;
    node2_cfg.peer_allow_node_id_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    mesh_config_t node3_cfg;
    mesh_config_init(&node3_cfg);
    node3_cfg.virtual_ip = "10.42.18.3";
    node3_cfg.virtual_prefix = 16;
    node3_cfg.listen_port = 20753;
    node3_cfg.bootstrap_peers = bootstrap_peers;
    node3_cfg.bootstrap_count = 1;
    node3_cfg.identity_secret_hex = node3_secret;
    node3_cfg.peer_allow_node_ids = node3_allow_node_ids;
    node3_cfg.peer_allow_node_id_count = 1;
    node3 = mesh_create(&node3_cfg);
    check_not_null(node3);
    node3_started = (mesh_start(node3) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    nodes[2] = node3;

    for (int i = 0; leader_started && node2_started && node3_started && i < 80; i++) {
        mesh_test_poll_many(nodes, 3, 1, 100, 50);

        if (mesh_test_find_peer_info(leader, "10.42.18.2", &leader_peer_info) &&
            mesh_test_find_peer_info(node2, "10.42.18.1", &node2_peer_info) &&
            leader_peer_info.is_connected && node2_peer_info.is_connected) {
            allowed_connected = 1;
        }

        if (!mesh_test_find_peer_info(leader, "10.42.18.3", NULL) &&
            mesh_get_peer_count(node3) == 0) {
            denied_rejected = 1;
        }

        if (allowed_connected && denied_rejected) {
            break;
        }
    }

    if (allowed_connected && denied_rejected) {
        for (int i = 0; i < 20; i++) {
            mesh_test_poll_many(nodes, 3, 1, 50, 20);
            if (!mesh_test_find_peer_info(leader, "10.42.18.3", NULL) &&
                mesh_get_peer_count(leader) == 1) {
                leader_only_has_allowed_peer = 1;
                break;
            }
        }
    }

    mesh_test_stop_destroy(&node3);
    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(node3_started);
    check(allow_node_getter_ok);
    check(allowed_connected);
    check(denied_rejected);
    check(leader_only_has_allowed_peer);
    check_equal("10.42.18.2", leader_peer_info.virtual_ip);
    check_equal("10.42.18.1", node2_peer_info.virtual_ip);
    check_equal(node2_id, leader_peer_info.node_id);
    check_equal(leader_id, node2_peer_info.node_id);
    check_equal(MESH_PROTOCOL_MAJOR, leader_peer_info.protocol_major);
    check_equal(MESH_PROTOCOL_MINOR, leader_peer_info.protocol_minor);
    check_equal(MESH_CAP_LOCAL_DEFAULT, leader_peer_info.capabilities);
    check_equal(MESH_CAP_LOCAL_DEFAULT, leader_peer_info.negotiated_capabilities);
    check_equal(MESH_PROTOCOL_MAJOR, node2_peer_info.protocol_major);
    check_equal(MESH_PROTOCOL_MINOR, node2_peer_info.protocol_minor);
    check_equal(MESH_CAP_LOCAL_DEFAULT, node2_peer_info.capabilities);
    check_equal(MESH_CAP_LOCAL_DEFAULT, node2_peer_info.negotiated_capabilities);
}

static void test_peer_admission_protocol_major(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:20761"};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *nodes[2] = {NULL};
    int leader_started = 0;
    int node2_started = 0;
    int protocol_policy_getter_ok = 0;
    int rejected = 0;

    printf("\n[TEST] test_peer_admission_protocol_major\n");

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.19.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 20761;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.peer_protocol_major = MESH_PROTOCOL_MAJOR + 1;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    if (leader) {
        protocol_policy_getter_ok =
            (mesh_get_peer_protocol_major(leader) == MESH_PROTOCOL_MAJOR + 1);
    }
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.19.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 20762;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;

    for (int i = 0; leader_started && node2_started && i < 60; i++) {
        mesh_test_poll_many(nodes, 2, 1, 100, 50);
        if (mesh_get_peer_count(leader) == 0 &&
            mesh_get_peer_count(node2) == 0 &&
            !mesh_test_find_peer_info(leader, "10.42.19.2", NULL) &&
            !mesh_test_find_peer_info(node2, "10.42.19.1", NULL)) {
            rejected = 1;
            break;
        }
    }

    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(protocol_policy_getter_ok);
    check(rejected);
}

static void test_packet_policy_filters_by_direction_and_port(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:21731"};
    mesh_packet_policy_rule_t leader_policy[] = {
        {
            "10.42.21.2/32",
            "10.42.21.1/32",
            6,
            0,
            0,
            443,
            443,
            MESH_PACKET_POLICY_IN,
            1,
        },
    };
    mesh_packet_policy_rule_t node2_policy[] = {
        {
            "10.42.21.2/32",
            "10.42.21.1/32",
            6,
            0,
            0,
            22,
            22,
            MESH_PACKET_POLICY_OUT,
            1,
        },
        {
            "10.42.21.2/32",
            "10.42.21.1/32",
            6,
            0,
            0,
            443,
            443,
            MESH_PACKET_POLICY_OUT,
            1,
        },
        {
            "10.42.21.2/32",
            "10.42.21.1/32",
            6,
            0,
            0,
            0,
            0,
            MESH_PACKET_POLICY_OUT,
            0,
        },
    };
    uint8_t denied_out_packet[60];
    uint8_t denied_in_packet[60];
    uint8_t allowed_packet[60];
    mesh_packet_counter_t leader_counter = {0};
    mesh_packet_policy_info_t policy_info = {0};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *nodes[2] = {NULL, NULL};
    int leader_started = 0;
    int node2_started = 0;
    int peers_ready = 0;
    int getter_ok = 0;
    int denied_out_send_blocked = 0;
    int denied_in_send_ok = 0;
    int denied_in_not_delivered = 0;
    int allowed_send_ok = 0;
    int allowed_delivered = 0;

    printf("\n[TEST] test_packet_policy_filters_by_direction_and_port\n");

    mesh_test_build_tcp_packet(denied_out_packet, sizeof(denied_out_packet),
                               10, 42, 21, 2,
                               10, 42, 21, 1,
                               50000, 25);
    mesh_test_build_tcp_packet(denied_in_packet, sizeof(denied_in_packet),
                               10, 42, 21, 2,
                               10, 42, 21, 1,
                               50001, 22);
    mesh_test_build_tcp_packet(allowed_packet, sizeof(allowed_packet),
                               10, 42, 21, 2,
                               10, 42, 21, 1,
                               50002, 443);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.21.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 21731;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.packet_policy_rules = leader_policy;
    leader_cfg.packet_policy_rule_count = 1;
    leader_cfg.on_packet_received = on_packet_received_counting;
    leader_cfg.user_data = &leader_counter;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    if (leader) {
        getter_ok =
            (mesh_get_packet_policy_count(leader) == 1 &&
             mesh_get_packet_policy_info(leader, 0, &policy_info) == MESH_OK &&
             strcmp(policy_info.src_cidr, "10.42.21.2/32") == 0 &&
             strcmp(policy_info.dst_cidr, "10.42.21.1/32") == 0 &&
             policy_info.ip_proto == 6 &&
             policy_info.dst_port_start == 443 &&
             policy_info.dst_port_end == 443 &&
             policy_info.directions == MESH_PACKET_POLICY_IN &&
             policy_info.allow == 1 &&
             mesh_get_packet_policy_info(leader, 1, &policy_info) == MESH_ERR_INVALID_ARG);
    }
    leader_started = (mesh_start(leader) == MESH_OK);
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.21.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 21732;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2_cfg.packet_policy_rules = node2_policy;
    node2_cfg.packet_policy_rule_count = 3;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    node2_started = (mesh_start(node2) == MESH_OK);

    nodes[0] = leader;
    nodes[1] = node2;
    peers_ready = mesh_test_wait_for_peer_pair(nodes, "10.42.21.2", "10.42.21.1", 40);

    if (peers_ready) {
        denied_out_send_blocked =
            (mesh_send_packet(node2, denied_out_packet, sizeof(denied_out_packet)) != MESH_OK);
        mesh_test_poll_many(nodes, 2, 10, 20, 20);

        denied_in_send_ok =
            (mesh_send_packet(node2, denied_in_packet, sizeof(denied_in_packet)) == MESH_OK);
        mesh_test_poll_many(nodes, 2, 20, 20, 20);
        denied_in_not_delivered = (leader_counter.packet_received_count == 0);

        allowed_send_ok =
            (mesh_send_packet(node2, allowed_packet, sizeof(allowed_packet)) == MESH_OK);
        for (int i = 0; i < 30 && leader_counter.packet_received_count < 1; i++) {
            mesh_test_poll_many(nodes, 2, 1, 20, 20);
        }
        allowed_delivered = (leader_counter.packet_received_count == 1);
    }

    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(peers_ready);
    check(getter_ok);
    check(denied_out_send_blocked);
    check(denied_in_send_ok);
    check(denied_in_not_delivered);
    check(allowed_send_ok);
    check(allowed_delivered);
}

static void test_packet_policy_empty_configuration_remains_permissive(void) {
    const char *bootstrap_peers[] = {"127.0.0.1:21741"};
    uint8_t packet[60];
    mesh_packet_counter_t leader_counter = {0};
    mesh_network_t *leader = NULL;
    mesh_network_t *node2 = NULL;
    mesh_network_t *nodes[2] = {NULL, NULL};
    int leader_started = 0;
    int node2_started = 0;
    int peers_ready = 0;
    int policy_empty = 0;
    int send_ok = 0;
    int delivered = 0;

    printf("\n[TEST] test_packet_policy_empty_configuration_remains_permissive\n");

    mesh_test_build_tcp_packet(packet, sizeof(packet),
                               10, 42, 22, 2,
                               10, 42, 22, 1,
                               50000, 8443);

    mesh_config_t leader_cfg;
    mesh_config_init(&leader_cfg);
    leader_cfg.virtual_ip = "10.42.22.1";
    leader_cfg.virtual_prefix = 16;
    leader_cfg.listen_port = 21741;
    check(mesh_test_security_configure(&leader_cfg, 0));
    leader_cfg.on_packet_received = on_packet_received_counting;
    leader_cfg.user_data = &leader_counter;
    leader = mesh_create(&leader_cfg);
    check_not_null(leader);
    if (leader) {
        leader_started = (mesh_start(leader) == MESH_OK);
    }
    if (leader_started) {
        sleep_ms(500);
    }

    mesh_config_t node2_cfg;
    mesh_config_init(&node2_cfg);
    node2_cfg.virtual_ip = "10.42.22.2";
    node2_cfg.virtual_prefix = 16;
    node2_cfg.listen_port = 21742;
    check(mesh_test_security_configure(&node2_cfg, 1));
    node2_cfg.bootstrap_peers = bootstrap_peers;
    node2_cfg.bootstrap_count = 1;
    node2 = mesh_create(&node2_cfg);
    check_not_null(node2);
    if (node2) {
        node2_started = (mesh_start(node2) == MESH_OK);
    }

    nodes[0] = leader;
    nodes[1] = node2;
    policy_empty = (mesh_get_packet_policy_count(leader) == 0 &&
                    mesh_get_packet_policy_count(node2) == 0);
    peers_ready = mesh_test_wait_for_peer_pair(nodes, "10.42.22.2", "10.42.22.1", 40);

    if (peers_ready) {
        send_ok = (mesh_send_packet(node2, packet, sizeof(packet)) == MESH_OK);
        for (int i = 0; send_ok && i < 30 && leader_counter.packet_received_count < 1; i++) {
            mesh_test_poll_many(nodes, 2, 1, 20, 20);
        }
        delivered = (leader_counter.packet_received_count == 1);
    }

    mesh_test_stop_destroy(&node2);
    mesh_test_stop_destroy(&leader);

    check(leader_started);
    check(node2_started);
    check(peers_ready);
    check(policy_empty);
    check(send_ok);
    check(delivered);
}

static void test_mesh_identity_secret_config_validation(void) {
    mesh_config_t cfg;
    mesh_network_t *mesh = NULL;
    char node_id[65] = {0};
    char expected_node_id[65] = {0};

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.17.1";
    cfg.listen_port = 21701;
    cfg.identity_secret_hex =
        "0102030405060708090a0b0c0d0e0f10"
        "1112131415161718191a1b1c1d1e1f20";
    check(mesh_test_node_id_from_secret_hex(cfg.identity_secret_hex,
                                            expected_node_id,
                                            sizeof(expected_node_id)));

    mesh = mesh_create(&cfg);
    check_not_null(mesh);
    check_equal(MESH_OK, mesh_get_node_id(mesh, node_id, sizeof(node_id)));
    check_equal(expected_node_id, node_id);
    mesh_destroy(mesh);

    cfg.identity_secret_hex = "not-a-64-byte-hex-secret";
    mesh = mesh_create(&cfg);
    check_null(mesh);

    cfg.identity_secret_hex = NULL;
    cfg.peer_allow_node_ids = (const char *[]){
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    };
    cfg.peer_allow_node_id_count = 1;
    cfg.peer_protocol_major = MESH_PROTOCOL_MAJOR;
    mesh = mesh_create(&cfg);
    check_not_null(mesh);
    mesh_destroy(mesh);

    cfg.peer_allow_node_ids = (const char *[]){ "not-a-64-byte-node-id" };
    cfg.peer_allow_node_id_count = 1;
    mesh = mesh_create(&cfg);
    check_null(mesh);

    cfg.peer_allow_node_ids = NULL;
    cfg.peer_allow_node_id_count = 0;
    cfg.peer_protocol_major = UINT16_MAX + 1u;
    mesh = mesh_create(&cfg);
    check_null(mesh);
}

static void test_mesh_config_rejects_incomplete_counted_arrays(void) {
    const char *invalid_bootstrap[] = {NULL};
    mesh_config_t cfg;

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.bootstrap_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.bootstrap_peers = invalid_bootstrap;
    cfg.bootstrap_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.ice_stun_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.route_rule_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.local_egress_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.local_egress_allow_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.magic_dns_record_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.peer_allow_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.peer_allow_node_id_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.packet_policy_rule_count = 1;
    check_null(mesh_create(&cfg));

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.23.1";
    cfg.peer_allow_count = -1;
    check_null(mesh_create(&cfg));
}

static void test_magic_dns_static_records(void) {
    mesh_magic_dns_record_t records[] = {
        {"Router", "10.42.20.1"},
        {"laptop", "10.42.20.2"},
        {"db.mesh.test", "10.42.20.3"},
    };
    mesh_magic_dns_info_t info = {0};
    mesh_config_t cfg;
    mesh_network_t *mesh = NULL;
    char resolved_ip[16] = {0};
    char resolved_name[128] = {0};

    mesh_config_init(&cfg);
    cfg.virtual_ip = "10.42.20.1";
    cfg.virtual_prefix = 16;
    cfg.listen_port = 21721;
    cfg.magic_dns_domain = "mesh.test";
    cfg.magic_dns_records = records;
    cfg.magic_dns_record_count = 3;

    mesh = mesh_create(&cfg);
    check_not_null(mesh);
    check_equal(3, mesh_get_magic_dns_count(mesh));
    check_equal(MESH_OK, mesh_get_magic_dns_info(mesh, 0, &info));
    check_equal("router", info.name);
    check_equal("10.42.20.1", info.virtual_ip);
    check_equal(MESH_ERR_INVALID_ARG, mesh_get_magic_dns_info(mesh, 3, &info));

    check_equal(MESH_OK, mesh_resolve_magic_dns(mesh, "router", resolved_ip, sizeof(resolved_ip)));
    check_equal("10.42.20.1", resolved_ip);
    check_equal(MESH_OK,
                 mesh_resolve_magic_dns(mesh, "LAPTOP.mesh.test.", resolved_ip, sizeof(resolved_ip)));
    check_equal("10.42.20.2", resolved_ip);
    check_equal(MESH_OK, mesh_resolve_magic_dns(mesh, "db", resolved_ip, sizeof(resolved_ip)));
    check_equal("10.42.20.3", resolved_ip);
    check_equal(MESH_ERR_NOT_FOUND,
                 mesh_resolve_magic_dns(mesh, "missing", resolved_ip, sizeof(resolved_ip)));
    check_equal(MESH_ERR_INVALID_ARG,
                 mesh_resolve_magic_dns(mesh, "bad_name", resolved_ip, sizeof(resolved_ip)));

    check_equal(MESH_OK,
                 mesh_reverse_magic_dns(mesh, "10.42.20.2", resolved_name, sizeof(resolved_name)));
    check_equal("laptop.mesh.test", resolved_name);
    check_equal(MESH_OK,
                 mesh_reverse_magic_dns(mesh, "10.42.20.3", resolved_name, sizeof(resolved_name)));
    check_equal("db.mesh.test", resolved_name);
    check_equal(MESH_ERR_NOT_FOUND,
                 mesh_reverse_magic_dns(mesh, "10.42.20.99", resolved_name, sizeof(resolved_name)));
    mesh_destroy(mesh);

    records[0].name = "bad_name";
    mesh = mesh_create(&cfg);
    check_null(mesh);

    records[0].name = "router";
    records[0].virtual_ip = "192.0.2.1";
    mesh = mesh_create(&cfg);
    check_null(mesh);
}

static void test_path_metric_recommends_lower_bounded_cost(void) {
    mesh_path_metric_candidate_t candidates[] = {
        {
            MESH_PATH_METRIC_KIND_DIRECT,
            1,
            1,
            120,
            20,
            0,
            0,
            0,
            0,
            0,
        },
        {
            MESH_PATH_METRIC_KIND_LEARNED,
            1,
            1,
            10,
            2,
            0,
            0,
            0,
            1,
            1,
        },
    };
    mesh_path_metric_observation_t observation =
        mesh_path_metric_observe(candidates, 2,
                                 MESH_PATH_METRIC_KIND_DIRECT, 0);

    check_true(observation.recommended_available);
    check_equal(observation.recommended_kind, MESH_PATH_METRIC_KIND_LEARNED);
    check_true(observation.differs);
    check_equal(observation.current_cost, 1140);
    check_equal(observation.recommended_cost, 688);
}

static void test_path_metric_penalizes_unknown_measurements(void) {
    mesh_path_metric_candidate_t candidates[] = {
        {
            MESH_PATH_METRIC_KIND_DIRECT,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        },
        {
            MESH_PATH_METRIC_KIND_LEARNED,
            1,
            1,
            1000,
            100,
            0,
            0,
            0,
            1,
            1,
        },
    };
    mesh_path_metric_observation_t observation =
        mesh_path_metric_observe(candidates, 2,
                                 MESH_PATH_METRIC_KIND_DIRECT, 0);

    check_equal(observation.recommended_kind, MESH_PATH_METRIC_KIND_LEARNED);
    check_true(observation.recommended_cost < observation.current_cost);
    check_true(observation.differs);
}

static void test_path_metric_distinguishes_learned_next_hop_identity(void) {
    mesh_path_metric_candidate_t candidates[] = {
        {
            .kind = MESH_PATH_METRIC_KIND_LEARNED,
            .eligible = 1,
            .available_metrics = MESH_PATH_METRIC_AVAILABLE_RTT,
            .srtt_ms = 100,
            .rttvar_ms = 10,
            .hop_count = 1,
            .tie_break = 0x0A2A0102u,
            .identity = 0x0A2A0102u,
        },
        {
            .kind = MESH_PATH_METRIC_KIND_LEARNED,
            .eligible = 1,
            .available_metrics = MESH_PATH_METRIC_AVAILABLE_RTT,
            .srtt_ms = 10,
            .rttvar_ms = 2,
            .hop_count = 1,
            .tie_break = 0x0A2A0103u,
            .identity = 0x0A2A0103u,
        },
    };
    mesh_path_metric_observation_t observation = mesh_path_metric_observe(
        candidates, 2, MESH_PATH_METRIC_KIND_LEARNED, 0x0A2A0102u);

    check_equal(observation.current_kind, MESH_PATH_METRIC_KIND_LEARNED);
    check_equal(observation.current_identity, 0x0A2A0102u);
    check_equal(observation.recommended_kind, MESH_PATH_METRIC_KIND_LEARNED);
    check_equal(observation.recommended_identity, 0x0A2A0103u);
    check_equal(observation.current_cost, 1440);
    check_equal(observation.recommended_cost, 688);
    check_true(observation.differs);
}

static void test_path_metric_preserves_authenticated_stream_provenance(void) {
    mesh_path_metric_candidate_t candidates[] = {
        {
            .kind = MESH_PATH_METRIC_KIND_DIRECT,
            .eligible = 1,
            .available_metrics = MESH_PATH_METRIC_AVAILABLE_RTT,
            .srtt_ms = 100,
            .rttvar_ms = 10,
            .identity = 0x0A2A0110u,
            .metric_provenance =
                MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM,
        },
        {
            .kind = MESH_PATH_METRIC_KIND_LEARNED,
            .eligible = 1,
            .available_metrics = MESH_PATH_METRIC_AVAILABLE_RTT,
            .srtt_ms = 10,
            .rttvar_ms = 2,
            .hop_count = 1,
            .identity = 0x0A2A0111u,
            .metric_provenance =
                MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM,
        },
    };
    mesh_path_metric_observation_t observation = mesh_path_metric_observe(
        candidates, 2, MESH_PATH_METRIC_KIND_DIRECT, 0x0A2A0110u);

    check_equal(observation.current_metric_provenance,
                  MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM);
    check_equal(observation.recommended_metric_provenance,
                  MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM);
}

static void test_path_metric_scores_only_available_measurements(void) {
    mesh_path_metric_candidate_t candidate = {
        MESH_PATH_METRIC_KIND_DIRECT,
        1,
        MESH_PATH_METRIC_AVAILABLE_RTT,
        10,
        2,
        MESH_PATH_METRIC_MAX_LOSS_PPM,
        MESH_PATH_METRIC_MAX_RTT_MS,
        0,
        0,
        0,
    };
    uint32_t cost = 0;

    check(mesh_path_metric_candidate_cost(&candidate, &cost));
    check_equal(188, cost);
}

static void test_path_metric_keeps_unavailable_policy_fail_closed(void) {
    mesh_path_metric_candidate_t candidates[] = {
        {
            MESH_PATH_METRIC_KIND_POLICY,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        },
        {
            MESH_PATH_METRIC_KIND_DIRECT,
            1,
            1,
            1,
            1,
            0,
            0,
            0,
            0,
            1,
        },
    };
    mesh_path_metric_observation_t observation =
        mesh_path_metric_observe(candidates, 2,
                                 MESH_PATH_METRIC_KIND_POLICY, 0);

    check_true(observation.policy_forced);
    check_false(observation.recommended_available);
    check_equal(observation.recommended_kind, MESH_PATH_METRIC_KIND_POLICY);
    check_equal(observation.recommended_cost, MESH_PATH_METRIC_INFINITY);
    check_false(observation.differs);
}

static void test_path_metric_cost_saturates_without_overflow(void) {
    mesh_path_metric_candidate_t candidate = {
        MESH_PATH_METRIC_KIND_DIRECT,
        1,
        MESH_PATH_METRIC_AVAILABLE_ALL,
        MESH_PATH_METRIC_MAX_RTT_MS,
        MESH_PATH_METRIC_MAX_RTT_MS,
        MESH_PATH_METRIC_MAX_LOSS_PPM,
        MESH_PATH_METRIC_MAX_RTT_MS,
        UINT32_MAX,
        MESH_PATH_METRIC_MAX_HOPS,
        0,
    };
    uint32_t cost = 0;

    check_true(mesh_path_metric_candidate_cost(&candidate, &cost));
    check_equal(cost, MESH_PATH_METRIC_MAX_FINITE);
}

static mesh_path_metric_observation_t mesh_test_metric_observation(
    mesh_path_metric_kind_t current_kind,
    mesh_path_metric_kind_t recommended_kind,
    uint32_t current_cost,
    uint32_t recommended_cost) {
    mesh_path_metric_observation_t observation;

    memset(&observation, 0, sizeof(observation));
    observation.current_kind = current_kind;
    observation.recommended_kind = recommended_kind;
    observation.current_cost = current_cost;
    observation.recommended_cost = recommended_cost;
    observation.recommended_available = 1;
    observation.differs = current_kind != recommended_kind;
    return observation;
}

static void test_path_hysteresis_requires_sustained_improvement(void) {
    mesh_path_hysteresis_state_t state = {0};
    mesh_path_metric_observation_t observation = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_DIRECT,
        MESH_PATH_METRIC_KIND_LEARNED,
        2000,
        1000);
    mesh_path_hysteresis_result_t result;
    const uint64_t started_ms = 1000;

    result = mesh_path_hysteresis_observe(&state, &observation, started_ms);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_true(result.suppressed);
    check_false(result.switch_ready);

    result = mesh_path_hysteresis_observe(
        &state, &observation,
        started_ms + MESH_PATH_HYSTERESIS_WINDOW_MS - 1);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_true(result.suppressed);
    check_false(result.switch_ready);

    result = mesh_path_hysteresis_observe(
        &state, &observation,
        started_ms + MESH_PATH_HYSTERESIS_WINDOW_MS);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_READY);
    check_false(result.suppressed);
    check_true(result.switch_ready);
}

static void test_path_hysteresis_rejects_small_improvements(void) {
    mesh_path_hysteresis_state_t state = {0};
    mesh_path_metric_observation_t absolute_gain_too_small =
        mesh_test_metric_observation(
            MESH_PATH_METRIC_KIND_DIRECT,
            MESH_PATH_METRIC_KIND_LEARNED,
            1000,
            850);
    mesh_path_metric_observation_t relative_gain_too_small =
        mesh_test_metric_observation(
            MESH_PATH_METRIC_KIND_DIRECT,
            MESH_PATH_METRIC_KIND_LEARNED,
            4000,
            3700);
    mesh_path_hysteresis_result_t result;

    result = mesh_path_hysteresis_observe(
        &state, &absolute_gain_too_small, 1000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_INSUFFICIENT_GAIN);
    check_true(result.suppressed);
    check_false(state.pending);

    result = mesh_path_hysteresis_observe(
        &state, &relative_gain_too_small, 2000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_INSUFFICIENT_GAIN);
    check_true(result.suppressed);
    check_false(state.pending);
}

static void test_path_hysteresis_resets_when_recommendation_changes(void) {
    mesh_path_hysteresis_state_t state = {0};
    mesh_path_metric_observation_t learned = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_DIRECT,
        MESH_PATH_METRIC_KIND_LEARNED,
        2000,
        1000);
    mesh_path_metric_observation_t direct = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_LEARNED,
        MESH_PATH_METRIC_KIND_DIRECT,
        2000,
        1000);
    mesh_path_hysteresis_result_t result;

    result = mesh_path_hysteresis_observe(&state, &learned, 1000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_equal(state.pending_kind, MESH_PATH_METRIC_KIND_LEARNED);

    result = mesh_path_hysteresis_observe(
        &state, &direct, 1000 + MESH_PATH_HYSTERESIS_WINDOW_MS);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_true(result.suppressed);
    check_false(result.switch_ready);
    check_equal(state.pending_kind, MESH_PATH_METRIC_KIND_DIRECT);
    check_equal(state.pending_since_ms,
                  1000 + MESH_PATH_HYSTERESIS_WINDOW_MS);

    result = mesh_path_hysteresis_observe(&state, &direct, 5000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_true(result.suppressed);
    check_false(result.switch_ready);
    check_equal(state.pending_since_ms, 5000);
}

static void test_path_hysteresis_tracks_current_and_recommended_identity(void) {
    mesh_path_hysteresis_state_t state = {0};
    mesh_path_metric_observation_t observation = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_LEARNED,
        MESH_PATH_METRIC_KIND_LEARNED,
        2000,
        1000);
    mesh_path_hysteresis_result_t result;

    observation.current_identity = 0x0A2A0101u;
    observation.recommended_identity = 0x0A2A0102u;
    observation.differs = 1;
    result = mesh_path_hysteresis_observe(&state, &observation, 1000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_equal(state.pending_identity, 0x0A2A0102u);

    observation.recommended_identity = 0x0A2A0103u;
    result = mesh_path_hysteresis_observe(
        &state, &observation, 1000 + MESH_PATH_HYSTERESIS_WINDOW_MS);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_false(result.switch_ready);
    check_equal(state.pending_identity, 0x0A2A0103u);
    check_equal(state.pending_since_ms,
                  1000 + MESH_PATH_HYSTERESIS_WINDOW_MS);

    observation.current_identity = 0x0A2A0104u;
    result = mesh_path_hysteresis_observe(
        &state, &observation, 1000 + 2 * MESH_PATH_HYSTERESIS_WINDOW_MS);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_WINDOW);
    check_false(result.switch_ready);
    check_equal(state.pending_current_identity, 0x0A2A0104u);
    check_equal(state.pending_since_ms,
                  1000 + 2 * MESH_PATH_HYSTERESIS_WINDOW_MS);
}

static void test_path_hysteresis_bypasses_window_only_for_hard_failure(void) {
    mesh_path_hysteresis_state_t state = {0};
    mesh_path_metric_observation_t observation = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_DIRECT,
        MESH_PATH_METRIC_KIND_LEARNED,
        MESH_PATH_METRIC_INFINITY,
        1000);
    mesh_path_hysteresis_result_t result =
        mesh_path_hysteresis_observe(&state, &observation, 1000);

    check_equal(result.reason, MESH_PATH_HYSTERESIS_HARD_FAIL);
    check_true(result.switch_ready);
    check_true(result.hard_fail);
    check_false(result.suppressed);
    check_false(state.pending);

    observation.policy_forced = 1;
    observation.recommended_available = 0;
    result = mesh_path_hysteresis_observe(&state, &observation, 2000);
    check_equal(result.reason, MESH_PATH_HYSTERESIS_POLICY);
    check_false(result.switch_ready);
    check_false(result.hard_fail);
}

static mesh_path_observer_candidate_t *mesh_test_observer_candidate_find(
    mesh_path_observer_entry_t *entry,
    uint32_t next_hop_ip) {
    size_t candidate_index = 0;

    if (!entry) {
        return NULL;
    }
    for (candidate_index = 0;
         candidate_index < MESH_PATH_OBSERVER_NEXT_HOP_LIMIT;
         candidate_index++) {
        if (entry->candidates[candidate_index].in_use &&
            entry->candidates[candidate_index].next_hop_ip == next_hop_ip) {
            return &entry->candidates[candidate_index];
        }
    }
    return NULL;
}

static void test_path_observer_retains_multiple_next_hops_without_churn(void) {
    mesh_path_observer_store_t store = {0};
    mesh_path_observer_entry_t *entry = NULL;
    mesh_path_observer_candidate_t *candidate = NULL;
    mesh_path_observer_update_t update;

    update = mesh_path_observer_upsert(&store, 0x0A2A0101u,
                                       0x0A2A0102u, 3, 1000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    check_equal(store.count, 1);
    check_equal(store.candidate_count, 1);
    entry = &store.entries[0];
    entry->hysteresis.pending = 1;
    entry->hysteresis.pending_kind = MESH_PATH_METRIC_KIND_LEARNED;
    entry->hysteresis.pending_identity = 0x0A2A0102u;
    entry->hysteresis.pending_since_ms = 1000;
    candidate = mesh_test_observer_candidate_find(entry, 0x0A2A0102u);
    check_not_null(candidate);

    update = mesh_path_observer_upsert(&store, 0x0A2A0101u,
                                       0x0A2A0102u, 3, 2000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_REFRESHED);
    check_true(entry->hysteresis.pending);
    check_equal(candidate->expires_at_ms, 62000);

    update = mesh_path_observer_upsert(&store, 0x0A2A0101u,
                                       0x0A2A0102u, 4, 2500, 60000);
    check_equal(update, MESH_PATH_OBSERVER_IGNORED);
    check_equal(candidate->hop_count, 3);
    check_true(entry->hysteresis.pending);
    check_equal(candidate->expires_at_ms, 62000);

    update = mesh_path_observer_upsert(&store, 0x0A2A0101u,
                                       0x0A2A0103u, 3, 3000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    check_equal(entry->candidate_count, 2);
    check_equal(store.candidate_count, 2);
    check_not_null(mesh_test_observer_candidate_find(entry, 0x0A2A0102u));
    check_not_null(mesh_test_observer_candidate_find(entry, 0x0A2A0103u));
    check_true(entry->hysteresis.pending);

    update = mesh_path_observer_upsert(&store, 0x0A2A0101u,
                                       0x0A2A0104u, 2, 4000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    check_equal(entry->candidate_count, 3);
    check_equal(store.candidate_count, 3);
}

static void test_path_observer_bounds_and_replaces_per_destination(void) {
    mesh_path_observer_store_t store = {0};
    mesh_path_observer_entry_t *entry = NULL;
    mesh_path_observer_update_t update;
    size_t i = 0;
    const uint32_t hops[MESH_PATH_OBSERVER_NEXT_HOP_LIMIT] = {4, 4, 3, 2};

    for (i = 0; i < MESH_PATH_OBSERVER_NEXT_HOP_LIMIT; i++) {
        update = mesh_path_observer_upsert(
            &store, 0x0A2A0301u, 0x0A2A0310u + (uint32_t)i,
            hops[i], 1000 + (uint64_t)i, 60000);
        check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    }
    entry = mesh_path_observer_find(&store, 0x0A2A0301u);
    check_not_null(entry);
    check_equal(entry->candidate_count,
                  MESH_PATH_OBSERVER_NEXT_HOP_LIMIT);
    check_equal(store.candidate_count,
                  MESH_PATH_OBSERVER_NEXT_HOP_LIMIT);

    update = mesh_path_observer_upsert(&store, 0x0A2A0301u,
                                       0x0A2A0320u, 4, 2000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_FULL);
    check_equal(store.capacity_drops, 1);
    check_equal(store.per_destination_drops, 1);
    check_null(mesh_test_observer_candidate_find(entry, 0x0A2A0320u));

    entry->hysteresis.pending = 1;
    entry->hysteresis.pending_kind = MESH_PATH_METRIC_KIND_LEARNED;
    entry->hysteresis.pending_identity = 0x0A2A0310u;
    update = mesh_path_observer_upsert(&store, 0x0A2A0301u,
                                       0x0A2A0321u, 1, 3000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_REPLACED);
    check_null(mesh_test_observer_candidate_find(entry, 0x0A2A0310u));
    check_not_null(mesh_test_observer_candidate_find(entry, 0x0A2A0321u));
    check_false(entry->hysteresis.pending);
    check_equal(entry->candidate_count,
                  MESH_PATH_OBSERVER_NEXT_HOP_LIMIT);
}

static void test_path_observer_enforces_destination_capacity(void) {
    mesh_path_observer_store_t store = {0};
    mesh_path_observer_update_t update = MESH_PATH_OBSERVER_INVALID;
    size_t i = 0;

    for (i = 0; i < MESH_PATH_OBSERVER_LIMIT; i++) {
        update = mesh_path_observer_upsert(
            &store, 0x0A2B0001u + (uint32_t)i,
            0x0A2C0001u + (uint32_t)i, 1, 1000, 60000);
        check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    }

    check_equal(store.count, MESH_PATH_OBSERVER_LIMIT);
    check_equal(store.candidate_count, MESH_PATH_OBSERVER_LIMIT);
    update = mesh_path_observer_upsert(&store, 0x0A2D0001u,
                                       0x0A2E0001u, 1, 1000, 60000);
    check_equal(update, MESH_PATH_OBSERVER_FULL);
    check_equal(store.count, MESH_PATH_OBSERVER_LIMIT);
    check_equal(store.candidate_count, MESH_PATH_OBSERVER_LIMIT);
    check_equal(store.capacity_drops, 1);
}

static void test_path_observer_expires_and_reuses_entries(void) {
    mesh_path_observer_store_t store = {0};
    mesh_path_observer_entry_t *entry = NULL;
    mesh_path_observer_candidate_t *candidate = NULL;
    mesh_path_observer_update_t update;

    update = mesh_path_observer_upsert(&store, 0x0A2A0201u,
                                       0x0A2A0202u, 1, 1000, 5000);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    update = mesh_path_observer_upsert(&store, 0x0A2A0201u,
                                       0x0A2A0203u, 2, 1000, 10000);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    check_equal(mesh_path_observer_expire(&store, 5999), 0);
    check_equal(store.count, 1);
    check_equal(store.candidate_count, 2);
    check_equal(mesh_path_observer_expire(&store, 6000), 1);
    check_equal(store.count, 1);
    check_equal(store.candidate_count, 1);
    check_equal(store.expirations, 1);
    entry = mesh_path_observer_find(&store, 0x0A2A0201u);
    check_not_null(entry);
    check_null(mesh_test_observer_candidate_find(entry, 0x0A2A0202u));
    check_not_null(mesh_test_observer_candidate_find(entry, 0x0A2A0203u));
    check_equal(mesh_path_observer_expire(&store, 11000), 1);
    check_equal(store.count, 0);
    check_equal(store.candidate_count, 0);
    check_equal(store.expirations, 2);

    update = mesh_path_observer_upsert(&store, 0x0A2A0204u,
                                       0x0A2A0205u, 2, 12000, UINT64_MAX);
    check_equal(update, MESH_PATH_OBSERVER_INSERTED);
    check_equal(store.count, 1);
    check_equal(store.candidate_count, 1);
    entry = mesh_path_observer_find(&store, 0x0A2A0204u);
    check_not_null(entry);
    candidate = mesh_test_observer_candidate_find(entry, 0x0A2A0205u);
    check_not_null(candidate);
    check_equal(candidate->expires_at_ms, UINT64_MAX);
}

static void test_path_observer_snapshots_identity_aware_diagnostics(void) {
    mesh_path_observer_store_t store = {0};
    mesh_path_observer_entry_t *entry = NULL;
    mesh_path_observer_diagnostic_t snapshot;
    mesh_path_metric_observation_t observation = mesh_test_metric_observation(
        MESH_PATH_METRIC_KIND_LEARNED,
        MESH_PATH_METRIC_KIND_LEARNED,
        2000,
        1000);
    mesh_path_hysteresis_result_t hysteresis = {
        MESH_PATH_HYSTERESIS_READY, 0, 1, 0
    };

    check_equal(mesh_path_observer_upsert(
                     &store, 0x0A2A0401u, 0x0A2A0402u,
                     2, 1000, 60000),
                 MESH_PATH_OBSERVER_INSERTED);
    entry = mesh_path_observer_find(&store, 0x0A2A0401u);
    check_not_null(entry);
    observation.current_identity = 0x0A2A0402u;
    observation.recommended_identity = 0x0A2A0403u;
    observation.differs = 1;
    mesh_path_observer_record_diagnostic(
        entry, &observation, &hysteresis, 3, 5000);

    check_true(mesh_path_observer_diagnostic_snapshot(
        &store, 0x0A2A0401u, &snapshot));
    check_true(snapshot.valid);
    check_equal(snapshot.current_identity, 0x0A2A0402u);
    check_equal(snapshot.recommended_identity, 0x0A2A0403u);
    check_equal(snapshot.candidate_count, 3);
    check_equal(snapshot.observed_at_ms, 5000);
    check_equal(snapshot.hysteresis_reason, MESH_PATH_HYSTERESIS_READY);
    check_true(snapshot.switch_ready);

    check_equal(mesh_path_observer_upsert(
                     &store, 0x0A2A0401u, 0x0A2A0402u,
                     2, 6000, 60000),
                 MESH_PATH_OBSERVER_REFRESHED);
    check_false(mesh_path_observer_diagnostic_snapshot(
        &store, 0x0A2A0401u, &snapshot));
    check_false(snapshot.valid);
}

static void test_path_trace_records_only_semantic_changes(void) {
    mesh_path_trace_store_t store = {0};
    mesh_path_trace_store_t saturated_store = {.next_sequence = UINT64_MAX};
    mesh_path_observer_diagnostic_t baseline = {0};
    mesh_path_observer_diagnostic_t saturated_baseline = {0};
    mesh_path_observer_diagnostic_t diagnostic = {
        .current_kind = MESH_PATH_METRIC_KIND_DIRECT,
        .recommended_kind = MESH_PATH_METRIC_KIND_LEARNED,
        .current_identity = 0x0A2A0501u,
        .recommended_identity = 0x0A2A0502u,
        .current_cost = 2000,
        .recommended_cost = 1000,
        .current_metric_provenance =
            MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM,
        .recommended_metric_provenance =
            MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM,
        .candidate_count = 2,
        .observed_at_ms = 1000,
        .hysteresis_reason = MESH_PATH_HYSTERESIS_WINDOW,
        .recommended_available = 1,
        .differs = 1,
        .valid = 1,
    };
    mesh_path_trace_record_t records[2] = {0};

    check_true(mesh_path_trace_append_if_changed(
        &store, 0x0A2A0503u, &diagnostic, &baseline));
    diagnostic.observed_at_ms = 2000;
    check_false(mesh_path_trace_append_if_changed(
        &store, 0x0A2A0503u, &diagnostic, &baseline));
    check_equal(store.count, 1);

    diagnostic.recommended_cost = 900;
    diagnostic.hysteresis_reason = MESH_PATH_HYSTERESIS_READY;
    diagnostic.switch_ready = 1;
    check_true(mesh_path_trace_append_if_changed(
        &store, 0x0A2A0503u, &diagnostic, &baseline));
    check_equal(mesh_path_trace_snapshot(&store, records, 2), 2);
    check_equal(records[0].sequence, 1);
    check_equal(records[1].sequence, 2);
    check_equal(records[1].diagnostic.observed_at_ms, 2000);
    check_equal(records[1].diagnostic.recommended_metric_provenance,
                  MESH_PATH_METRIC_PROVENANCE_AUTHENTICATED_STREAM);
    check_true(records[1].diagnostic.switch_ready);

    check_true(mesh_path_trace_append_if_changed(
        &saturated_store, 0x0A2A0503u, &diagnostic, &saturated_baseline));
    diagnostic.recommended_cost = 800;
    check_false(mesh_path_trace_append_if_changed(
        &saturated_store, 0x0A2A0503u, &diagnostic, &saturated_baseline));
    check_equal(saturated_store.count, 1);
    check_equal(saturated_store.records[0].sequence, UINT64_MAX);
}

static void test_path_trace_bounds_and_snapshots_newest_window(void) {
    mesh_path_trace_store_t store = {0};
    mesh_path_observer_diagnostic_t baseline = {0};
    mesh_path_observer_diagnostic_t diagnostic = {
        .current_kind = MESH_PATH_METRIC_KIND_DIRECT,
        .recommended_kind = MESH_PATH_METRIC_KIND_DIRECT,
        .recommended_available = 1,
        .valid = 1,
    };
    mesh_path_trace_record_t records[4] = {0};
    mesh_path_trace_record_t page_records[4] = {0};
    mesh_path_trace_page_t page = {0};
    const size_t total = MESH_PATH_TRACE_LIMIT + 3u;
    size_t i = 0;

    for (i = 0; i < total; i++) {
        diagnostic.current_cost = (uint32_t)i;
        diagnostic.recommended_cost = (uint32_t)i;
        diagnostic.observed_at_ms = 1000u + (uint64_t)i;
        check_true(mesh_path_trace_append_if_changed(
            &store, 0x0A2A0601u, &diagnostic, &baseline));
    }

    check_equal(store.count, MESH_PATH_TRACE_LIMIT);
    check_equal(store.overwrites, 3);
    check_equal(mesh_path_trace_snapshot(&store, records, 4), 4);
    check_equal(records[0].sequence, (uint64_t)total - 3u);
    check_equal(records[3].sequence, (uint64_t)total);
    check_equal(records[0].diagnostic.current_cost,
                  (uint32_t)total - 4u);
    check_equal(records[3].diagnostic.current_cost,
                  (uint32_t)total - 1u);

    check_equal(mesh_path_trace_snapshot_after(
                      &store, 0, page_records, 4, &page),
                  4);
    check_false(page.gap_detected);
    check_true(page.has_more);
    check_equal(page.oldest_sequence, 4);
    check_equal(page.latest_sequence, (uint64_t)total);
    check_equal(page_records[0].sequence, 4);
    check_equal(page.next_after_sequence, 7);

    check_equal(mesh_path_trace_snapshot_after(
                      &store, 1, page_records, 4, &page),
                  4);
    check_true(page.gap_detected);
    check_equal(page_records[0].sequence, 4);

    check_equal(mesh_path_trace_snapshot_after(
                      &store, (uint64_t)total - 2u,
                      page_records, 4, &page),
                  2);
    check_false(page.gap_detected);
    check_false(page.has_more);
    check_equal(page_records[0].sequence, (uint64_t)total - 1u);
    check_equal(page_records[1].sequence, (uint64_t)total);
    check_equal(page.next_after_sequence, (uint64_t)total);
}

static void test_path_trace_public_v1_validates_and_returns_empty_page(void) {
    mesh_config_t config;
    mesh_network_t *mesh = NULL;
    mesh_path_trace_record_v1_t record;
    mesh_path_trace_page_v1_t page;

    mesh_config_init(&config);
    config.virtual_ip = "10.42.23.1";
    config.virtual_prefix = 16;
    config.listen_port = 21991;
    mesh = mesh_create(&config);
    check_not_null(mesh);

    memset(&record, 0xFF, sizeof(record));
    memset(&page, 0xFF, sizeof(page));
    check_equal(mesh_get_path_trace_v1(NULL, 0, &record, 1, &page),
                 MESH_ERR_INVALID_ARG);
    check_equal(mesh_get_path_trace_v1(mesh, 0, NULL, 1, &page),
                 MESH_ERR_INVALID_ARG);
    check_equal(mesh_get_path_trace_v1(
                     mesh, 0, &record, MESH_PATH_TRACE_PAGE_MAX + 1u, &page),
                 MESH_ERR_INVALID_ARG);
    check_equal(mesh_get_path_trace_v1(mesh, 0, &record, 1, NULL),
                 MESH_ERR_INVALID_ARG);

    check_equal(mesh_get_path_trace_v1(mesh, 0, &record, 1, &page),
                 MESH_OK);
    check_equal(page.version, MESH_PATH_TRACE_API_VERSION_V1);
    check_equal(page.returned_count, 0);
    check_false(page.has_more);
    check_false(page.gap_detected);
    check_equal(page.next_after_sequence, 0);
    check_equal(record.version, 0);

    check_equal(mesh_get_path_trace_v1(mesh, 7, NULL, 0, &page),
                 MESH_OK);
    check_equal(page.next_after_sequence, 7);
    mesh_destroy(mesh);
}

static void test_path_observer_rejects_invalid_observations(void) {
    mesh_path_observer_store_t store = {0};

    check_equal(mesh_path_observer_upsert(NULL, 1, 2, 1, 1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(&store, 0, 2, 1, 1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(&store, 1, 0, 1, 1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(&store, 1, 1, 1, 1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(&store, 1, 2, 0, 1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(
                     &store, 1, 2, MESH_PATH_METRIC_MAX_HOPS + 1u,
                     1000, 60000),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(mesh_path_observer_upsert(&store, 1, 2, 1, 1000, 0),
                 MESH_PATH_OBSERVER_INVALID);
    check_equal(store.count, 0);
}

/* This gate is linked only against Mesh, with MeshVpn OFF in CI.
 * Exercise a real Fabric path and the new atomic upper-protocol factory
 * contract; the separate VPN test covers actual enrollment and IP routing. */
typedef struct {
    uint32_t id;
    unsigned prepared,retired,received;
    int fail;
} fabric_core_factory_probe_t;
typedef struct {
    fabric_core_factory_probe_t *probe;
} fabric_core_context_t;
static const uint8_t core_payload[]={0x45u,0u,0xfeu,0x00u,0x82u};
static int core_authorize(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *payload,size_t len,void *context) {
    (void)network;(void)direction;(void)remote;(void)context;
    return len==sizeof(core_payload) && memcmp(payload,core_payload,len)==0;
}
static void core_receive(mesh_network_t *network,const uint8_t remote[32],
    const uint8_t *payload,size_t len,void *context) {
    (void)network;(void)remote;
    fabric_core_context_t *c=context;
    check_equal(sizeof(core_payload),len);
    check_equal(core_payload,payload,len);
    c->probe->received++;
}
static void core_retire(mesh_network_t *network,void *context) {
    fabric_core_context_t *c=context;
    check_equal(MESH_ERR_BUSY,mesh_network_unregister_protocol_v1(network,c->probe->id));
    c->probe->retired++;
    free(c);
}
static int core_prepare(const mesh_network_spec_v2_t *spec,const mesh_network_issuer_v1_t *issuer,
    const void *config,mesh_fabric_protocol_v1_t *out) {
    fabric_core_factory_probe_t *p=(fabric_core_factory_probe_t *)config;
    check_equal(spec->local_membership.issuer_key_id,issuer->key_id,32u);
    check_equal(spec->generation,spec->local_membership.network_generation);
    if(p->fail) return MESH_ERR_UNAUTHORIZED;
    fabric_core_context_t *c=calloc(1,sizeof(*c));
    if(!c) return MESH_ERR_NO_MEMORY;
    c->probe=p;
    p->prepared++;
    *out=(mesh_fabric_protocol_v1_t){.protocol_id=p->id,.major=1u,
        .authorize=core_authorize,.receive=core_receive,.context=c,.retire=core_retire};
    return MESH_OK;
}
typedef struct { unsigned calls; int status,current; uint64_t generation; } fabric_core_terminal_t;
static void core_terminal(void *context,const mesh_fabric_send_terminal_v1_t *terminal) {
    fabric_core_terminal_t *p=context;
    p->calls++;
    p->status=terminal->native_status;
    p->current=terminal->admission_current;
    p->generation=terminal->link.generation;
}
static int core_wait_links(mesh_fabric_t *left,mesh_fabric_t *right,mesh_network_t *a,mesh_network_t *b,
    const uint8_t lkey[32],const uint8_t rkey[32],mesh_fabric_member_link_v1_t *link) {
    for(size_t round=0;round<500u;++round) {
        if(mesh_fabric_poll_v2(left,0)!=MESH_OK || mesh_fabric_poll_v2(right,0)!=MESH_OK) return 0;
        mesh_fabric_member_link_v1_t other;
        if(mesh_network_get_member_link_v1(a,rkey,link)==MESH_OK &&
           mesh_network_get_member_link_v1(b,lkey,&other)==MESH_OK &&
           link->state==MESH_FABRIC_MEMBER_READY && other.state==MESH_FABRIC_MEMBER_READY) return 1;
        sleep_ms(2);
    }
    return 0;
}
static void core_sign_member(mesh_network_spec_v2_t *spec,const uint8_t member[32],
    const uint8_t mesh_id[32],const mesh_network_issuer_v1_t *issuer,const uint8_t seed[32]) {
    mesh_network_membership_ticket_v1_t *t=&spec->local_membership;
    memset(t,0,sizeof(*t));
    memcpy(t->mesh_id,mesh_id,32u);
    t->network_uid=spec->network_uid;
    memcpy(t->membership_id,member,sizeof(t->membership_id));
    memcpy(t->managed_node_id,member,32u);
    check_equal(MESH_OK,mesh_network_public_key_digest_v1(member,t->node_public_key_digest));
    t->network_generation=spec->generation; t->membership_generation=spec->generation;
    t->node_key_epoch=1u; t->policy_epoch=spec->policy_epoch;
    const uint64_t now=(uint64_t)time(NULL);
    t->issued_at_unix_s=now-1u; t->not_before_unix_s=now-1u; t->not_after_unix_s=now+3600u;
    memcpy(t->issuer_key_id,issuer->key_id,32u);
    check_equal(MESH_OK,mesh_network_membership_ticket_sign_v1(t,seed));
}
#ifdef MESH_TEST_ROUTING
static int routing_member_order(const void *a,const void *b) {
    return memcmp(((const mesh_routing_member_v1_t *)a)->member_id,
                  ((const mesh_routing_member_v1_t *)b)->member_id,32u);
}
static int routing_edge_order(const void *a,const void *b) {
    const mesh_routing_edge_v1_t *x=a,*y=b;
    if(x->from!=y->from) return x->from<y->from?-1:1;
    return x->to==y->to?0:(x->to<y->to?-1:1);
}
static uint16_t routing_index(const mesh_routing_topology_v1_t *t,const uint8_t id[32]) {
    for(uint16_t i=0;i<t->member_count;++i)
        if(!memcmp(t->members[i].member_id,id,32u)) return i;
    abort();
}
static void routing_record(mesh_routing_member_v1_t *out,const mesh_network_membership_ticket_v1_t *m,
    mesh_network_t *network,uint8_t transit,const uint8_t signing_seed[32]) {
    size_t limit=0u;
    check_equal(MESH_OK,mesh_network_get_frame_limit_v1(network,&limit));
    out->frame_limit=(uint32_t)limit;
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(signing_seed,out->signing_public_key));
    memcpy(out->member_id,m->managed_node_id,32u);
    memcpy(out->membership_id,m->membership_id,16u);
    out->membership_generation=m->membership_generation;
    out->node_key_epoch=m->node_key_epoch;
    out->transit=transit;
}
static void routing_edge(mesh_routing_topology_v1_t *t,const uint8_t a[32],const uint8_t b[32],uint32_t metric) {
    t->edges[t->edge_count++]=(mesh_routing_edge_v1_t){routing_index(t,a),routing_index(t,b),metric};
}
static void routing_sort_edges(mesh_routing_topology_v1_t *t) {
    qsort(t->edges,t->edge_count,sizeof(t->edges[0]),routing_edge_order);
}
static int routing_apply(mesh_routing_t *r,const mesh_routing_topology_v1_t *t,const uint8_t seed[32]) {
    uint8_t wire[MESH_ROUTING_TOPOLOGY_MAX_WIRE]; size_t n=0;
    int rc=mesh_routing_topology_sign_v1(t,seed,wire,sizeof(wire),&n);
    return rc==MESH_OK?mesh_routing_apply_topology_v1(r,wire,n):rc;
}
/* Real READY A-B Fabric link; C/D/E are authority-signed remote topology
 * records, not fabricated Fabric links. This qualifies calculation, not DATA. */
static mesh_routing_t *test_routing_topology(mesh_network_t *ln,mesh_network_t *rn,const uint8_t lk[32],
    const uint8_t rk[32],const mesh_fabric_member_link_v1_t *link,const uint8_t seed[32]) {
    mesh_fabric_membership_proof_v1_t l={0},b={0};
    check_equal(MESH_OK,mesh_network_get_local_proof_v1(ln,&l));
    check_equal(MESH_OK,mesh_network_get_member_proof_v1(ln,rk,link->generation,&b));
    uint8_t a_sign[32],b_sign[32]; memset(a_sign,0x81,32u); memset(b_sign,0x82,32u);
    mesh_routing_t *r=NULL;
    check_equal(MESH_OK,mesh_routing_create_v1(ln,a_sign,NULL,0u,&r));
    mesh_routing_t *receiver=NULL;
    check_equal(MESH_OK,mesh_routing_create_v1(rn,b_sign,NULL,0u,&receiver));
    mesh_routing_topology_v1_t t={0};
    memcpy(t.mesh_id,l.member.mesh_id,32u); t.network_uid=l.member.network_uid;
    t.network_generation=l.member.network_generation; t.policy_epoch=l.member.policy_epoch;
    memcpy(t.issuer_key_id,l.issuer.key_id,32u);
    t.sequence=1u; t.not_before_unix_s=(uint64_t)time(NULL)-1u;
    t.not_after_unix_s=t.not_before_unix_s+300u;
    t.member_count=5u;
    routing_record(&t.members[0],&l.member,ln,0u,a_sign);
    routing_record(&t.members[1],&b.member,rn,1u,b_sign);
    check_equal(MESH_OK,mesh_routing_get_incarnation_v1(r,t.members[0].incarnation));
    check_equal(MESH_OK,mesh_routing_get_incarnation_v1(receiver,t.members[1].incarnation));
    uint8_t c[32],d[32],e[32]; memset(c,0xc1,32u); memset(d,0xd2,32u); memset(e,0xe3,32u);
    for(size_t i=2u;i<5u;++i) {
        mesh_routing_member_v1_t *m=&t.members[i];
        memcpy(m->member_id,i==2u?c:(i==3u?d:e),32u);
        memcpy(m->membership_id,m->member_id,16u); m->membership_generation=1u;
        m->node_key_epoch=1u; m->transit=(uint8_t)(i!=4u);
        memset(m->incarnation,(int)(0xb1u+i),32u);
        m->frame_limit=256u;
        uint8_t key[32]; memset(key,(int)(0x81u+i),32u);
        check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(key,m->signing_public_key));
    }
    qsort(t.members,t.member_count,sizeof(t.members[0]),routing_member_order);
    routing_edge(&t,lk,rk,2u); routing_edge(&t,rk,c,3u); routing_edge(&t,rk,d,3u);
    routing_edge(&t,c,e,5u); routing_edge(&t,d,e,5u);
    routing_edge(&t,lk,e,1u); /* lower-cost non-adjacent first hop must not win */
    routing_edge(&t,c,rk,1u); /* cyclic graph does not create cyclic route */
    routing_sort_edges(&t);
    mesh_routing_route_v1_t route={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_routing_lookup_v1(r,e,&route));
    check_equal(MESH_OK,routing_apply(r,&t,seed));
    check_equal(MESH_OK,mesh_routing_lookup_v1(r,e,&route));
    check_equal(10u,route.total_metric); check_equal(4u,route.member_count);
    check_equal(1u,route.topology_sequence); check_equal(link->generation,route.first_hop.generation);
    check_equal(lk,route.members[0],32u); check_equal(rk,route.members[1],32u);
    check_equal(c,route.members[2],32u); check_equal(e,route.members[3],32u);
    check_equal(MESH_OK,mesh_routing_check_transit_v1(r,1u,rk));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_routing_check_transit_v1(r,1u,lk));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_routing_check_transit_v1(r,1u,e));
    check_equal(MESH_ERR_STALE_EPOCH,routing_apply(r,&t,seed));
    /* Same authenticated topology on B, with real A-B adjacency. No
     * synthetic link or network send is substituted for the later MRP wire
     * integration; here qualify production DATA authentication/admission. */
    check_equal(MESH_OK,routing_apply(receiver,&t,seed));
    uint8_t data[512],saved[512]; size_t data_len=0,saved_len=0;
    const uint8_t opaque[]={0x00,0x92,0x80,0xff};
    mesh_routing_data_view_v1_t view={0};
    check_equal(MESH_OK,mesh_routing_encode_data_v1(r,&route,31u,1u,0u,opaque,sizeof(opaque),
        data,sizeof(data),&data_len));
    check_equal(MESH_ERR_NOT_FOUND,mesh_routing_admit_data_v1(receiver,lk,data,data_len,&view));
    mesh_routing_route_v1_t direct_route={0};
    check_equal(MESH_OK,mesh_routing_lookup_v1(r,rk,&direct_route));
    /* A signed roster cannot replace the local source signing key. */
    mesh_routing_topology_v1_t wrong_key=t;
    wrong_key.sequence=2u;
    uint8_t other_seed[32]={0x77};
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(other_seed,
        wrong_key.members[routing_index(&wrong_key,lk)].signing_public_key));
    check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r,&wrong_key,seed));
    mesh_routing_topology_v1_t inflated=t;
    inflated.sequence=2u;
    ++inflated.members[routing_index(&inflated,lk)].frame_limit;
    check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r,&inflated,seed));
    check_equal(MESH_OK,mesh_routing_encode_data_v1(r,&direct_route,31u,1u,0u,opaque,sizeof(opaque),
        data,sizeof(data),&data_len));
    memcpy(saved,data,data_len); saved_len=data_len;
    data[data_len-65u]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_routing_admit_data_v1(receiver,lk,data,data_len,&view));
    check_equal(MESH_ERR_INVALID_ARG,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len-1u,&view));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_routing_admit_data_v1(receiver,rk,saved,saved_len,&view));
    check_equal(MESH_OK,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len,&view));
    check_equal(lk,view.source,32u); check_equal(rk,view.destination,32u);
    check_equal(31u,view.protocol_id); check_equal(1u,view.major);
    check_equal(0u,view.hops_remaining); check_equal(sizeof(opaque),view.payload_length);
    check_equal(opaque,view.payload,sizeof(opaque));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len,&view));
    /* Same origin and topology: a newer packet can precede an older one. */
    check_equal(MESH_OK,mesh_routing_encode_data_v1(r,&direct_route,31u,1u,0u,opaque,sizeof(opaque),
        saved,sizeof(saved),&saved_len));
    check_equal(MESH_OK,mesh_routing_encode_data_v1(r,&direct_route,31u,1u,0u,opaque,sizeof(opaque),
        data,sizeof(data),&data_len));
    check_equal(MESH_OK,mesh_routing_admit_data_v1(receiver,lk,data,data_len,&view));
    check_equal(MESH_OK,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len,&view));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len,&view));

    t.sequence=2u;
    uint8_t wire[MESH_ROUTING_TOPOLOGY_MAX_WIRE],wrong_seed[32]={0}; size_t n=0;
    check_equal(MESH_OK,mesh_routing_topology_sign_v1(&t,seed,wire,sizeof(wire),&n));
    wire[n-1u]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_routing_apply_topology_v1(r,wire,n));
    check_equal(MESH_ERR_INVALID_ARG,mesh_routing_apply_topology_v1(r,wire,n-1u));
    check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r,&t,wrong_seed));
    t.network_uid.bytes[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r,&t,seed));
    t.network_uid.bytes[0]^=1u;
    t.policy_epoch++;
    check_equal(MESH_ERR_STALE_EPOCH,routing_apply(r,&t,seed));
    t.policy_epoch--;
    uint64_t start=t.not_before_unix_s,end=t.not_after_unix_s;
    t.not_before_unix_s=start-10u; t.not_after_unix_s=start-1u;
    check_equal(MESH_ERR_STALE_EPOCH,routing_apply(r,&t,seed));
    t.not_before_unix_s=start; t.not_after_unix_s=end;
    check_equal(MESH_OK,mesh_routing_lookup_v1(r,e,&route));
    check_equal(1u,route.topology_sequence);

    t.members[routing_index(&t,c)].transit=0u;
    check_equal(MESH_OK,routing_apply(r,&t,seed));
    check_equal(MESH_OK,routing_apply(receiver,&t,seed));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_admit_data_v1(receiver,lk,saved,saved_len,&view));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_encode_data_v1(r,&direct_route,31u,1u,0u,opaque,sizeof(opaque),
        data,sizeof(data),&data_len));
    check_equal(MESH_OK,mesh_routing_destroy_v1(receiver));
    check_equal(MESH_OK,mesh_routing_lookup_v1(r,e,&route));
    check_equal(d,route.members[2],32u);
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_check_transit_v1(r,1u,rk));
    t.sequence=3u; t.members[routing_index(&t,rk)].transit=0u;
    check_equal(MESH_OK,routing_apply(r,&t,seed));
    check_equal(MESH_ERR_NOT_FOUND,mesh_routing_lookup_v1(r,e,&route));
    check_equal(MESH_OK,mesh_routing_lookup_v1(r,rk,&route)); /* non-transit endpoint */
    t.sequence=4u; t.edge_count=0u;
    check_equal(MESH_OK,routing_apply(r,&t,seed));
    check_equal(MESH_ERR_NOT_FOUND,mesh_routing_lookup_v1(r,rk,&route));
    return r;
}
#endif

static void test_core_protocol_factory_transaction(void) {
    uint8_t ls[32],rs[32],lk[32],rk[32],mesh_id[32],seed[32];
    memset(ls,0x11,sizeof(ls)); memset(rs,0x22,sizeof(rs)); memset(seed,0x73,sizeof(seed));
    check_equal(P2P_OK,p2p_public_key_from_private_key(ls,lk));
    check_equal(P2P_OK,p2p_public_key_from_private_key(rs,rk));
    char lh[65],rh[65];
    mesh_test_bytes_to_hex(lk,32u,lh,sizeof(lh)); mesh_test_bytes_to_hex(rk,32u,rh,sizeof(rh));
    const char *trusted[]={lh,rh};
    const char *bootstrap[]={"127.0.0.1:23994"};
    mesh_network_issuer_v1_t issuer={0};
    memset(issuer.key_id,0x71,sizeof(issuer.key_id));
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(seed,issuer.public_key));
    check_equal(SALTS_CRYPTO_OK,salts_crypto_sha256("fabric-core",11u,mesh_id));

    mesh_fabric_config_v2_t lc,rc;
    mesh_fabric_config_init_v2(&lc); mesh_fabric_config_init_v2(&rc);
    lc.underlay.listen_port=23993; rc.underlay.listen_port=23994;
    lc.underlay.network_id="fabric-core"; rc.underlay.network_id="fabric-core";
    lc.underlay.identity_private_key=ls; rc.underlay.identity_private_key=rs;
    lc.underlay.identity_private_key_size=32u; rc.underlay.identity_private_key_size=32u;
    lc.underlay.peer_allow_node_ids=trusted; rc.underlay.peer_allow_node_ids=trusted;
    lc.underlay.peer_allow_node_id_count=2; rc.underlay.peer_allow_node_id_count=2;
    lc.underlay.bootstrap_peers=bootstrap; lc.underlay.bootstrap_count=1;
    lc.trusted_issuers=&issuer; rc.trusted_issuers=&issuer;
    lc.trusted_issuer_count=1u; rc.trusted_issuer_count=1u;
    mesh_fabric_t *left=NULL,*right=NULL;
    check_equal(MESH_OK,mesh_fabric_create_v2(&rc,&right));
    check_equal(MESH_OK,mesh_fabric_create_v2(&lc,&left));
    fabric_core_factory_probe_t a={.id=31u},b={.id=31u},failed={.id=33u,.fail=1},manual={.id=32u};
    mesh_fabric_protocol_factory_v1_t af={31u,core_prepare,&a},bf={31u,core_prepare,&b};
    mesh_network_spec_v2_t spec={0};
    spec.struct_size=sizeof(spec);
    memset(spec.network_uid.bytes,0x39,sizeof(spec.network_uid.bytes));
    spec.name="core-only"; spec.generation=1u; spec.policy_epoch=1u; spec.mtu=256u;
    spec.lifecycle=MESH_NETWORK_ACTIVE; spec.attach_mode=MESH_NETWORK_ATTACH_USERSPACE;
    spec.authorized_peer_count=1u; spec.authorized_peer_node_ids=lk;
    spec.protocols=&bf; spec.protocol_count=1u;
    core_sign_member(&spec,rk,mesh_id,&issuer,seed);
    mesh_network_t *ln=NULL,*rn=NULL;
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(right,&spec,&rn));
    spec.authorized_peer_node_ids=rk; spec.protocols=&af;
    core_sign_member(&spec,lk,mesh_id,&issuer,seed);
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(left,&spec,&ln));
    fabric_core_context_t manual_context={&manual};
    mesh_fabric_protocol_v1_t manual_desc={.protocol_id=32u,.major=1u,
        .authorize=core_authorize,.receive=core_receive,.context=&manual_context};
    check_equal(MESH_OK,mesh_network_register_protocol_v1(ln,&manual_desc));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_unregister_protocol_v1(ln,31u));
    check_equal(MESH_OK,mesh_fabric_start_v2(right));
    check_equal(MESH_OK,mesh_fabric_start_v2(left));
    mesh_fabric_member_link_v1_t old_link={0},new_link={0};
    check(core_wait_links(left,right,ln,rn,lk,rk,&old_link));
#ifdef MESH_TEST_ROUTING
    mesh_routing_t *routing=test_routing_topology(ln,rn,lk,rk,&old_link,seed);
#endif
    mesh_fabric_protocol_v1_t old_desc={0},actual={0};
    check_equal(MESH_OK,mesh_network_get_protocol_v1(ln,31u,&old_desc));
    fabric_core_terminal_t terminal={0};
    const mesh_delivery_backend_v1_t *direct=mesh_delivery_direct_backend_v1();
    check_equal(MESH_DELIVERY_DIRECT,direct->mode);
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,mesh_id,32u);
    target.network_uid=spec.network_uid;
    memcpy(target.member_id,rk,32u);
    target.protocol_id=31u; target.major=1u;
    mesh_delivery_path_v1_t original={0},rejected_path={0};
    check_equal(MESH_OK,direct->resolve(ln,&target,&original));
    check_equal(MESH_DELIVERY_DIRECT,original.mode);
    check_equal(old_link.generation,original.first_hop.generation);
    check_equal(256u,original.payload_limit);
    check_equal(0u,original.route_generation);
    check_equal(lk,original.source_member_id,32u);
    check_equal(rk,original.first_hop.remote_member_id,32u);
    check_true(original.egress_registration_generation!=0u);
    mesh_delivery_target_v1_t wrong=target;
    wrong.network_uid.bytes[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,direct->resolve(ln,&wrong,&rejected_path));
    wrong=target; wrong.mesh_id[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,direct->resolve(ln,&wrong,&rejected_path));
    wrong=target; wrong.major=2u;
    check_equal(MESH_ERR_UNSUPPORTED,direct->resolve(ln,&wrong,&rejected_path));
    wrong=target; memcpy(wrong.member_id,lk,32u);
    check_equal(MESH_ERR_UNAUTHORIZED,direct->resolve(ln,&wrong,&rejected_path));
    mesh_delivery_path_v1_t invalid=original;
    invalid.mode=MESH_DELIVERY_ROUTED;
    check_equal(MESH_ERR_INVALID_ARG,direct->send(ln,&invalid,core_payload,sizeof(core_payload),core_terminal,&terminal));
    invalid=original; invalid.first_hop.remote_member_id[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,direct->send(ln,&invalid,core_payload,sizeof(core_payload),core_terminal,&terminal));
    uint8_t oversized[257]={0};
    check_equal(MESH_ERR_INVALID_ARG,direct->send(ln,&original,oversized,sizeof(oversized),core_terminal,&terminal));
    check_equal(0u,terminal.calls);

    /* A re-registration with the same protocol/version cannot revive a
     * previously selected delivery path even on the same admitted link. */
    mesh_delivery_target_v1_t manual_target=target; manual_target.protocol_id=32u;
    mesh_delivery_path_v1_t old_manual={0},fresh_manual={0};
    check_equal(MESH_OK,direct->resolve(ln,&manual_target,&old_manual));
    check_equal(MESH_OK,mesh_network_unregister_protocol_v1(ln,32u));
    check_equal(MESH_OK,mesh_network_register_protocol_v1(ln,&manual_desc));
    check_equal(MESH_OK,direct->resolve(ln,&manual_target,&fresh_manual));
    check_equal(old_manual.first_hop.generation,fresh_manual.first_hop.generation);
    check_true(old_manual.egress_registration_generation!=fresh_manual.egress_registration_generation);
    check_equal(MESH_ERR_STALE_EPOCH,direct->send(ln,&old_manual,core_payload,sizeof(core_payload),core_terminal,&terminal));
    check_equal(0u,terminal.calls);

    spec.generation=2u; spec.policy_epoch=2u;
    core_sign_member(&spec,lk,mesh_id,&issuer,seed);
    mesh_fabric_protocol_factory_v1_t bad[2]={af,{33u,core_prepare,&failed}};
    spec.protocols=bad; spec.protocol_count=2u;
    uint64_t applied=0u;
    /* The first prepared candidate is destroyed when the second fails.
     * The installed protocol, snapshot and original link remain untouched. */
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_apply_snapshot_v2(ln,1u,&spec,&applied));
    check_equal(1u,applied);
    check_equal(2u,a.prepared); check_equal(1u,a.retired);
    check_equal(MESH_OK,mesh_network_get_protocol_v1(ln,31u,&actual));
    check(old_desc.context==actual.context);
    check_equal(MESH_OK,direct->send(ln,&original,core_payload,sizeof(core_payload),core_terminal,&terminal));
    for(size_t round=0;(terminal.calls<1u || b.received<1u) && round<500u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0)); sleep_ms(2);
    }
    check_equal(1u,terminal.calls); check_equal(P2P_OK,terminal.status); check_true(terminal.current);
    check_equal(1u,b.received);

    /* New snapshot installs a fresh owner while preserving manual entries. */
    spec.protocol_count=1u; spec.protocols=&bf; spec.authorized_peer_node_ids=lk;
    core_sign_member(&spec,rk,mesh_id,&issuer,seed);
    check_equal(MESH_OK,mesh_network_apply_snapshot_v2(rn,1u,&spec,&applied));
    spec.protocols=&af; spec.authorized_peer_node_ids=rk;
    core_sign_member(&spec,lk,mesh_id,&issuer,seed);
    check_equal(MESH_OK,mesh_network_apply_snapshot_v2(ln,1u,&spec,&applied));
    check_equal(2u,applied); check_equal(3u,a.prepared); check_equal(2u,a.retired);
    check_equal(MESH_OK,mesh_network_get_protocol_v1(ln,32u,&actual));
    check(actual.context==&manual_context);
    check(core_wait_links(left,right,ln,rn,lk,rk,&new_link));
    check_true(new_link.generation!=old_link.generation);
#ifdef MESH_TEST_ROUTING
    mesh_routing_route_v1_t stale_route={0};
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_lookup_v1(routing,rk,&stale_route));
    check_equal(MESH_OK,mesh_routing_destroy_v1(routing));
#endif
    check_equal(MESH_ERR_STALE_EPOCH,direct->send(ln,&original,core_payload,sizeof(core_payload),core_terminal,&terminal));
    mesh_delivery_path_v1_t fresh={0};
    check_equal(MESH_OK,direct->resolve(ln,&target,&fresh));
    check_equal(new_link.generation,fresh.first_hop.generation);
    check_true(fresh.egress_registration_generation!=original.egress_registration_generation);
    check_equal(MESH_OK,direct->send(ln,&fresh,core_payload,sizeof(core_payload),core_terminal,&terminal));
    for(size_t round=0;(terminal.calls<2u || b.received<2u) && round<500u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0)); sleep_ms(2);
    }
    check_equal(2u,terminal.calls); check_equal(2u,b.received);
    check_equal(P2P_OK,terminal.status); check_true(terminal.current);
    check_equal(new_link.generation,terminal.generation);
    check_equal(MESH_OK,mesh_fabric_destroy_v2(left));
    check_equal(MESH_OK,mesh_fabric_destroy_v2(right));
    check_equal(a.prepared,a.retired); check_equal(b.prepared,b.retired);
}


#ifdef MESH_TEST_ROUTING
typedef struct {
    unsigned calls;
    uint8_t source[32],destination[32],payload[512];
    uint8_t mesh_id[32],topology_digest[32];
    mesh_network_uid_t network_uid;
    size_t length;
    uint32_t protocol;
} routed_receiver_t;
static void routed_received(const mesh_routing_data_view_v1_t *view,void *context) {
    routed_receiver_t *r=context;
    ++r->calls;
    check_equal(0u,view->hops_remaining);
    memcpy(r->source,view->source,32u); memcpy(r->destination,view->destination,32u);
    memcpy(r->mesh_id,view->mesh_id,32u); memcpy(r->topology_digest,view->topology_digest,32u);
    r->network_uid=view->network_uid;
    r->protocol=view->protocol_id; r->length=view->payload_length;
    check_true(view->payload_length<=sizeof(r->payload));
    if(view->payload_length<=sizeof(r->payload)) memcpy(r->payload,view->payload,view->payload_length);
}
static int routing_ready(mesh_network_t *n,const uint8_t peer[32]) {
    mesh_fabric_member_link_v1_t link;
    return mesh_network_get_member_link_v1(n,peer,&link)==MESH_OK && link.state==MESH_FABRIC_MEMBER_READY;
}
static void routing_poll_three(mesh_fabric_t *f[3]) {
    for(size_t i=0;i<3u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(f[i],0));
    sleep_ms(2);
}
#ifdef MESH_TEST_ROUTED_STREAM
typedef struct {
    uint8_t bytes[1200];
    size_t size,opens,closes;
} routed_stream_sink_t;
static int routed_stream_consume(void *context,const mesh_stream_receive_event_v1_t *event) {
    routed_stream_sink_t *sink=context;
    if(event->frame.type==MESH_STREAM_FRAME_OPEN) {
        check_equal(MESH_STREAM_CLASS_MEDIA,event->open.stream_class);
        check_equal(1u,event->open.total_size_known);
        check_equal(1200u,event->open.total_size);
        check_equal(sizeof("application/octet-stream")-1u,event->open.content_type_len);
        check_equal("application/octet-stream",event->open.content_type,sizeof("application/octet-stream"));
        ++sink->opens;
    } else if(event->frame.type==MESH_STREAM_FRAME_CLOSE) ++sink->closes;
    else if(event->frame.type==MESH_STREAM_FRAME_DATA) {
        if(event->frame.payload_len>sizeof(sink->bytes)-sink->size) return MESH_ERR_RESOURCE_EXHAUSTED;
        memcpy(sink->bytes+sink->size,event->frame.payload,event->frame.payload_len);
        sink->size+=event->frame.payload_len;
    } else return MESH_ERR_INVALID_ARG;
    return MESH_OK;
}
static mesh_transport_endpoint_info_v1_t routed_stream_info(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h) {
    mesh_transport_endpoint_info_v1_t out={0};
    check_equal(MESH_OK,mesh_transport_endpoint_query_v1(r,h,&out));
    check_equal(MESH_OK,out.result);
    return out;
}
static void routed_stream_wait_credit(mesh_fabric_t *f[3],mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,uint64_t credit,uint64_t offset) {
    uint64_t deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        mesh_transport_endpoint_info_v1_t info=routed_stream_info(r,h);
        if(!info.pending && info.sender_state==MESH_STREAM_SESSION_ACTIVE &&
           info.send_limit==credit && info.sent_offset==offset) return;
        routing_poll_three(f);
    }
    check_true(0);
}
static void qualify_routed_stream(mesh_fabric_t *f[3],mesh_network_t *n[3],mesh_routing_t *router[3],
    uint8_t keys[3][32],uint8_t ids[3][32],mesh_routing_topology_v1_t *top,const uint8_t issuer[32]) {
    static const uint8_t principal[2][32]={{0x91},{0x92}},cert_seed[32]={0x97};
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    mesh_service_claim_v1_t claim={0};
    memcpy(claim.mesh_id_hash,top->mesh_id,32u);
    memset(claim.initiator_node_id,0x31,32u); memset(claim.responder_node_id,0x33,32u);
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(principal[0],claim.initiator_principal_key));
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(principal[1],claim.responder_principal_key));
    claim.service=test_service_scope();
    memcpy(claim.service.network_uid,top->network_uid.bytes,16u);
    claim.service.network_generation=top->network_generation; claim.service.policy_epoch=top->policy_epoch;
    uint8_t cert[2][MESH_MGMT_CERTIFICATE_V1_SIZE],cert_pub[32];
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(cert_seed,cert_pub));
    const uint64_t wall=realtime_ms();
    service_test_certificate(&claim,0,ids[0],cert_seed,1u,1u,wall-1000u,wall+60000u,cert[0]);
    service_test_certificate(&claim,1,ids[2],cert_seed,1u,2u,wall-1000u,wall+60000u,cert[1]);
    mesh_service_authority_v1_t authority[2]={0};
    mesh_transport_endpoint_registry_t *r[2]={0};
    mesh_transport_endpoint_handle_v1_t h[2]={0};
    uint64_t grant[2]={0};
    for(size_t i=0;i<2u;++i) {
        size_t member=i*2u;
        check_equal(MESH_OK,mesh_service_authority_init_v1(&authority[i],f[member],claim.mesh_id_hash,cert_pub,2u,2u));
        for(size_t j=0;j<2u;++j)
            check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority[i],cert[j],sizeof(cert[j])));
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority[i],&claim,
            mesh_delivery_direct_backend_v1(),&grant[i]));
        check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority[i],&claim,backend,&grant[i]));
        mesh_stream_registry_config_v1_t config={2u,1u,i+1u};
        check_equal(MESH_OK,mesh_transport_endpoint_registry_create_v1(n[member],&config,&r[i]));
    }
    mesh_stream_bind_claims_v1_t claims={0};
    memcpy(claims.mesh_id_hash,claim.mesh_id_hash,32u);
    memcpy(claims.initiator_node_id,claim.initiator_node_id,32u);
    memcpy(claims.responder_node_id,claim.responder_node_id,32u);
    memcpy(claims.initiator_principal_key,claim.initiator_principal_key,32u);
    memcpy(claims.responder_principal_key,claim.responder_principal_key,32u);
    claims.service=claim.service; claims.stream_id[0]=0x61u;
    claims.stream_epoch=1u; claims.admission_generation=1u;
    mesh_stream_bind_store_v1_t store={0};
    mesh_stream_bind_store_config_v1_t store_config={2u,30000u,{mesh_service_authority_authorize_v1,&authority[1]}};
    mesh_service_authorizer_v1_t requester={mesh_service_authority_authorize_v1,&authority[0]};
    mesh_stream_bind_ticket_v1_t ticket={0};
    mesh_stream_bind_requester_ticket_v1_t delivery={0};
    uint64_t now=monotonic_ms();
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&store,&store_config));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_ticket_issue_v1(&store,&claims,now,30000u,&ticket));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_requester_ticket_accept_v1(&ticket,&requester,grant[0],now,now,&delivery));
    mesh_stream_transport_config_v1_t config={0};
    memcpy(config.receiver.stream_id,claims.stream_id,MESH_STREAM_ID_SIZE); config.receiver.stream_epoch=claims.stream_epoch;
    config.receiver.max_frame_size=1024u; config.receiver.max_total_size=1200u;
    config.receiver.initial_receive_window=600u; config.receiver.max_receive_window=600u;
    config.receiver.allowed_class_mask=MESH_STREAM_CLASS_MEDIA_MASK; config.window_update_threshold=1u;
    config.receive_timeout_ms=5000u; config.send_high_watermark=1024u;
    routed_stream_sink_t sink={0};
    for(size_t i=0;i<2u;++i) {
        mesh_transport_secure_config_v1_t sec={0};
        sec.network=n[i*2u]; sec.delivery=mesh_delivery_direct_backend_v1(); sec.authority=&authority[i];
        if(i) { sec.responder_store=&store; sec.responder_ticket=&ticket; }
        else sec.requester=&delivery;
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_endpoint_provision_v1(r[i],&sec,
            keys[i*2u],principal[i],&config,i?routed_stream_consume:NULL,&sink,&h[i]));
        sec.delivery=backend;
        check_equal(MESH_OK,mesh_transport_endpoint_provision_v1(r[i],&sec,
            keys[i*2u],principal[i],&config,i?routed_stream_consume:NULL,&sink,&h[i]));
        check_equal(MESH_OK,mesh_transport_endpoint_activate_v1(r[i],h[i]));
    }
    uint64_t deadline=monotonic_ms()+5000u;
    while((routed_stream_info(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           routed_stream_info(r[1],h[1]).receiver.state!=MESH_STREAM_CHANNEL_READY) && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(r[0],h[0]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(r[1],h[1]).receiver.state);
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_MEDIA,
        .total_size_known=1u,.total_size=1200u,.content_type_len=sizeof("application/octet-stream")-1u,
        .content_type="application/octet-stream"};
    uint8_t payload[1200];
    for(size_t i=0;i<sizeof(payload);++i) payload[i]=(uint8_t)(i%251u);
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(r[0],h[0],&open));
    routed_stream_wait_credit(f,r[0],h[0],600u,0u);
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_transport_endpoint_write_v1(r[0],h[0],payload,601u,0u));
    check_equal(MESH_ERR_INVALID_ARG,mesh_transport_endpoint_finish_v1(r[0],h[0],0u));
    check_equal(0u,routed_stream_info(r[0],h[0]).sent_offset);
    check_equal(1u,routed_stream_info(r[0],h[0]).next_send_sequence);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0],payload,600u,0u));
    check_equal(MESH_ERR_BUSY,mesh_transport_endpoint_write_v1(r[0],h[0],payload+600u,600u,1u));
    /* Only A progresses: the first hop cannot publish remote receipt. */
    check_equal(MESH_OK,mesh_fabric_poll_v2(f[0],0));
    check_true(routed_stream_info(r[0],h[0]).pending);
    check_equal(0u,routed_stream_info(r[0],h[0]).sent_offset); check_equal(0u,sink.size);
    routed_stream_wait_credit(f,r[0],h[0],1200u,600u);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0],payload+600u,600u,1u));
    deadline=monotonic_ms()+5000u;
    while(routed_stream_info(r[0],h[0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(r[0],h[0]).sender_state);
    check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(r[0],h[0],0u));
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
           routed_stream_info(r[1],h[1]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(r[0],h[0]).secure_state);
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(r[1],h[1]).secure_state);
    check_equal(1u,sink.opens); check_equal(1u,sink.closes);
    check_equal(sizeof(payload),sink.size); check_equal(payload,sink.bytes,sizeof(payload));
    mesh_routing_status_v1_t relay={0};
    check_equal(MESH_OK,mesh_routing_get_status_v1(router[1],&relay));
    check_true(relay.forward_written>0u); check_equal(0u,relay.delivered_frames);
    /* An updated topology cannot revive the original service grant. */
    ++top->sequence;
    top->members[routing_index(top,ids[1])].transit=0u;
    for(size_t i=0;i<3u;++i) check_equal(MESH_OK,routing_apply(router[i],top,issuer));
    for(size_t i=0;i<2u;++i) {
        check_equal(0u,mesh_service_authority_authorize_v1(&authority[i],&claim));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority[i],grant[i]));
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority[i],&claim,backend,&grant[i]));
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(r[i],h[i]));
        check_equal(MESH_OK,mesh_transport_endpoint_registry_destroy_v1(r[i]));
    }
    mesh_stream_bind_store_destroy_v1(&store);
    for(size_t i=0;i<2u;++i) mesh_service_authority_destroy_v1(&authority[i]);
}
#endif

#ifdef MESH_TEST_ROUTED_MANAGEMENT
typedef struct {
    size_t requests,responses;
    uint8_t origin[32];
    mesh_service_stream_control_v1_t *control;
    mesh_stream_mgmt_ticket_result_t event_result;
} association_events_t;
static int association_event(void *context,const mesh_mgmt_dispatch_event_v1_t *event) {
    association_events_t *e=context;
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST) {
        mesh_stream_mgmt_ticket_request_v1_t request;
        if(mesh_stream_mgmt_ticket_request_decode_v1(event->envelope.frame.payload,
            event->envelope.frame.payload_len,&request)!=MESH_STREAM_MGMT_TICKET_OK) return -1;
        ++e->requests; memcpy(e->origin,event->envelope.header.origin_node_id,32u);
    } else if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) ++e->responses;
    if(e->control && (event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST ||
       event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED ||
       event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL ||
       event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_TERMINAL))
        e->event_result=mesh_service_stream_control_receive_v1(e->control,NULL,event);
    return 0;
}
static mesh_mgmt_association_info_v1_t association_info(mesh_mgmt_association_t *s) {
    mesh_mgmt_association_info_v1_t info={0};
    check_equal(MESH_OK,mesh_mgmt_association_query_v1(s,&info));
    return info;
}
static void pump_service_control(mesh_fabric_t *f[3],mesh_service_stream_control_v1_t control[2]) {
    routing_poll_three(f);
    for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_service_stream_control_progress_v1(&control[i]));
}
typedef struct {
    uint8_t stream_ids[2][MESH_STREAM_ID_SIZE];
    routed_stream_sink_t sinks[2];
#ifdef MESH_TEST_ROUTED_OBJECT
    m3_chunk_stream_import_v1_t *chunk;
    m3_object_pull_client_registry_v1_t *pull_clients;
    m3_repair_control_receiver_v1_t *repair_control;
#endif
} routed_service_sinks_t;
static mesh_service_stream_key_v1_t routed_control_key(const mesh_stream_mgmt_ticket_request_v1_t *request) {
    mesh_service_stream_key_v1_t key={.stream_epoch=request->stream_epoch,.admission_generation=request->admission_generation};
    memcpy(key.stream_id,request->stream_id,sizeof(key.stream_id)); return key;
}
static mesh_service_stream_info_v1_t routed_control_info(mesh_service_stream_control_v1_t *c,
    int initiator,const mesh_service_stream_key_v1_t *key) {
    mesh_service_stream_info_v1_t info={0};
    check_equal(MESH_OK,mesh_service_stream_control_query_v1(c,initiator,key,&info)); return info;
}
static void check_local_ticket_refusal(mesh_service_stream_control_v1_t *control,
    const uint8_t target[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *config,int expected) {
    mesh_service_stream_key_v1_t key=routed_control_key(request);
    mesh_transport_endpoint_handle_v1_t endpoint={0};
    check_equal(mesh_service_stream_control_start_v1(control,target,request,config,
        monotonic_ms()+request->ttl_ms),expected);
    mesh_service_stream_info_v1_t info=routed_control_info(control,1,&key);
    check_equal(info.state,MESH_SERVICE_STREAM_FAILED);
    check_false(info.native_pending);
    check_equal(mesh_service_stream_control_take_v1(control,1,&key,&endpoint),expected);
    check_null(endpoint.registry);
    check_true(mesh_service_stream_control_idle_v1(control));
}
static int routed_service_receiver(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    routed_service_sinks_t *sinks=context;
#ifdef MESH_TEST_ROUTED_OBJECT
    if (claims && sinks->repair_control && (claims->service.capabilities==M3_REPAIR_ASSIGN_CAPABILITY ||
        claims->service.capabilities==M3_REPAIR_EVIDENCE_CAPABILITY))
        return m3_repair_control_select_v1(sinks->repair_control, claims, config, event, event_context);
    if(claims && sinks->chunk)
        return m3_chunk_stream_select_receiver_v1(sinks->chunk,claims,config,event,event_context);
    if(claims && sinks->pull_clients && claims->service.capabilities==M3_CHUNK_STREAM_IMPORT_CAPABILITY)
        return m3_object_pull_client_registry_select_receiver_v1(
            sinks->pull_clients,claims,config,event,event_context);
#endif
    size_t index=0u;
    if(claims) {
        for(;index<2u;++index) if(!memcmp(claims->stream_id,sinks->stream_ids[index],MESH_STREAM_ID_SIZE)) break;
        if(index==2u) return MESH_ERR_UNAUTHORIZED;
    }
    config->receiver.max_frame_size=1024u; config->receiver.max_total_size=1200u;
    config->receiver.initial_receive_window=600u; config->receiver.max_receive_window=600u;
    config->receiver.allowed_class_mask=MESH_STREAM_CLASS_MEDIA_MASK;
    config->window_update_threshold=1u; config->receive_timeout_ms=5000u;
    config->send_high_watermark=1024u;
    *event=routed_stream_consume; *event_context=&sinks->sinks[index]; return MESH_OK;
}
static void qualify_automatic_ticket(mesh_fabric_t *f[3],mesh_network_t *n[3],
    mesh_mgmt_association_t *association[2],mesh_service_authority_v1_t authority[2],
    const mesh_service_claim_v1_t *application,const mesh_stream_mgmt_ticket_request_v1_t *message,
    const uint8_t selected_target[32],const uint8_t other_target[32],
    uint8_t keys[3][32],const uint8_t principal[2][32],association_events_t events[2],
    mesh_mgmt_association_registry_t *registry[2],const mesh_mgmt_association_config_v1_t templates[2],
    const mesh_service_claim_v1_t *management,uint64_t management_grants[2]) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    mesh_stream_bind_store_v1_t stores[2]={0};
    mesh_transport_endpoint_registry_t *r[2]={0};
    mesh_transport_endpoint_handle_v1_t h[2][2]={0}; /* endpoint, transaction */
    mesh_service_stream_control_v1_t control[2]={0};
    mesh_service_stream_config_v1_t control_cfg[2]={0};
    routed_service_sinks_t sinks={0};
    uint64_t grants[2][2]={0};
    mesh_stream_mgmt_ticket_request_v1_t messages[2]={*message,*message};
    mesh_service_claim_v1_t claims[2]={*application,*application};
    messages[1].stream_id[0]^=0x80u;
    messages[1].service.resource_digest[0]^=0x80u;
    claims[1].service=messages[1].service;
    mesh_service_stream_key_v1_t keys_by_stream[2]={routed_control_key(&messages[0]),routed_control_key(&messages[1])};
    for(size_t j=0;j<2u;++j) memcpy(sinks.stream_ids[j],messages[j].stream_id,MESH_STREAM_ID_SIZE);
    for(size_t i=0;i<2u;++i) {
        mesh_stream_bind_store_config_v1_t store_config={4u,30000u,{mesh_service_authority_authorize_v1,&authority[i]}};
        check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&stores[i],&store_config));
        mesh_stream_registry_config_v1_t registry_config={2u,2u,i+1u};
        check_equal(MESH_OK,mesh_transport_endpoint_registry_create_v1(n[i*2u],&registry_config,&r[i]));
        mesh_service_stream_config_v1_t cfg={.link={.association=association[i]},
            .network=n[i*2u],.delivery=backend,.endpoints=r[i],.authority=&authority[i],.store=&stores[i],
            .member_private_key=keys[i*2u],.principal_private_key=principal[i],
            .receiver=i?routed_service_receiver:NULL,.receiver_context=&sinks};
        control_cfg[i]=cfg;
        check_equal(MESH_OK,mesh_service_stream_control_init_v1(&control[i],&cfg,2u));
        mesh_service_stream_control_v1_t duplicate_control={0};
        check_equal(MESH_ERR_ALREADY_EXISTS,mesh_service_stream_control_init_v1(&duplicate_control,&cfg,2u));
        check_equal(MESH_ERR_BUSY,mesh_mgmt_association_destroy_v1(association[i]));
        check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(association[i]).state);
        events[i].control=&control[i];
    }
    mesh_stream_transport_config_v1_t config[2]={0};
    mesh_stream_transport_event_fn callback=NULL; void *context=NULL;
    for(size_t j=0;j<2u;++j) {
        check_equal(MESH_OK,routed_service_receiver(&sinks,NULL,&config[j],&callback,&context));
        memcpy(config[j].receiver.stream_id,messages[j].stream_id,MESH_STREAM_ID_SIZE);
        config[j].receiver.stream_epoch=messages[j].stream_epoch;
    }
    const uint8_t *target=selected_target;
    check_equal(application->responder_node_id,target,32u);
    check_local_ticket_refusal(&control[0],target,&messages[0],&config[0],MESH_ERR_UNAUTHORIZED);
    for(size_t i=0;i<2u;++i) for(size_t j=0;j<2u;++j)
        check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority[i],&claims[j],backend,&grants[i][j]));
    /* B has a live management association with A. The ticket is scoped to C. */
    check_local_ticket_refusal(&control[0],other_target,&messages[0],&config[0],MESH_ERR_NOT_FOUND);
    mesh_stream_mgmt_ticket_request_v1_t other_epoch=messages[0];
    ++other_epoch.service.policy_epoch;
    check_local_ticket_refusal(&control[0],target,&other_epoch,&config[0],MESH_ERR_UNAUTHORIZED);

    /* Keep the same A-C association and grant while changing the requested data path. */
    mesh_service_stream_config_v1_t direct_config=control_cfg[0];
    direct_config.delivery=mesh_delivery_direct_backend_v1();
    check_equal(mesh_service_stream_control_stop_v1(&control[0]),MESH_OK);
    check_equal(mesh_service_stream_control_init_v1(&control[0],&direct_config,2u),MESH_OK);
    check_local_ticket_refusal(&control[0],target,&messages[0],&config[0],MESH_ERR_UNAUTHORIZED);
    check_equal(mesh_service_stream_control_stop_v1(&control[0]),MESH_OK);
    check_equal(mesh_service_stream_control_init_v1(&control[0],&control_cfg[0],2u),MESH_OK);
    check_equal(events[1].requests,0u);
    /* Both transactions are admitted before progressing either. Only the
     * first management write can be native-pending on this association. */
    for(size_t j=0;j<2u;++j)
        check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&messages[j],&config[j],monotonic_ms()+messages[j].ttl_ms));
    check_true(routed_control_info(&control[0],1,&keys_by_stream[0]).native_pending);
    check_false(routed_control_info(&control[0],1,&keys_by_stream[1]).native_pending);
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_service_stream_control_start_v1(&control[0],target,&messages[0],&config[0],monotonic_ms()+messages[0].ttl_ms));
    mesh_stream_mgmt_ticket_request_v1_t overflow=messages[0]; ++overflow.stream_epoch;
    mesh_stream_transport_config_v1_t overflow_config=config[0]; ++overflow_config.receiver.stream_epoch;
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_service_stream_control_start_v1(&control[0],target,&overflow,&overflow_config,monotonic_ms()+overflow.ttl_ms));
    /* Cancel a queued (not signed or natively admitted) operation and
     * reuse only that slot. The first original native write stays owned. */
    check_equal(MESH_OK,mesh_service_stream_control_cancel_v1(&control[0],1,&keys_by_stream[1]));
    check_equal(MESH_ERR_CLOSED,mesh_service_stream_control_take_v1(&control[0],1,&keys_by_stream[1],&h[0][1]));
    check_true(routed_control_info(&control[0],1,&keys_by_stream[0]).native_pending);
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&messages[1],&config[1],monotonic_ms()+messages[1].ttl_ms));
    /* Regranting the same scope does not refresh an already queued
     * transaction's captured generation. The signed prepare gate must
     * reject it before native admission; the first request stays live. */
    uint64_t previous_generation=grants[0][1];
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority[0],previous_generation));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority[0],&claims[1],backend,&grants[0][1]));
    check_true(previous_generation!=grants[0][1]);
    uint64_t deadline=monotonic_ms()+5000u;
    while((routed_control_info(&control[0],1,&keys_by_stream[1]).state!=MESH_SERVICE_STREAM_FAILED ||
           events[1].requests!=1u) && monotonic_ms()<deadline) pump_service_control(f,control);
    check_equal(MESH_SERVICE_STREAM_FAILED,routed_control_info(&control[0],1,&keys_by_stream[1]).state);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_stream_control_take_v1(&control[0],1,&keys_by_stream[1],&h[0][1]));
    check_equal(1u,events[1].requests);
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&messages[1],&config[1],monotonic_ms()+messages[1].ttl_ms));
    deadline=monotonic_ms()+5000u;
    for(size_t j=0;j<2u;++j) {
        for(size_t i=0;i<2u;++i) {
            int ready=MESH_ERR_BUSY;
            while(ready==MESH_ERR_BUSY && monotonic_ms()<deadline) {
                pump_service_control(f,control);
                ready=mesh_service_stream_control_take_v1(&control[i],i==0u,&keys_by_stream[j],&h[i][j]);
                if(ready==MESH_ERR_NOT_FOUND) ready=MESH_ERR_BUSY;
            }
            check_equal(MESH_OK,ready);
        }
    }
    check_equal(MESH_STREAM_MGMT_TICKET_OK,events[1].event_result);
    check_equal(MESH_STREAM_MGMT_TICKET_OK,events[0].event_result);
    check_equal(2u,events[1].requests); check_equal(2u,events[0].responses);
    deadline=monotonic_ms()+5000u;
    for(size_t j=0;j<2u;++j) {
        while((routed_stream_info(r[0],h[0][j]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
               routed_stream_info(r[1],h[1][j]).receiver.state!=MESH_STREAM_CHANNEL_READY) && monotonic_ms()<deadline)
            pump_service_control(f,control);
        check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(r[0],h[0][j]).secure_state);
        check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(r[1],h[1][j]).receiver.state);
    }
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_MEDIA,
        .total_size_known=1u,.total_size=1200u,.content_type_len=sizeof("application/octet-stream")-1u,
        .content_type="application/octet-stream"};
    uint8_t payload[2][1200];
    for(size_t j=0;j<2u;++j) {
        for(size_t k=0;k<sizeof(payload[j]);++k) payload[j][k]=(uint8_t)((k+53u*j)%251u);
        check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(r[0],h[0][j],&open));
    }
    for(size_t j=0;j<2u;++j) routed_stream_wait_credit(f,r[0],h[0][j],600u,0u);
    for(size_t j=0;j<2u;++j) {
        check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0][j],payload[j],600u,0u));
    }
    for(size_t j=0;j<2u;++j) routed_stream_wait_credit(f,r[0],h[0][j],1200u,600u);
    /* Both real application Streams are active. Close the management plane
     * with an outstanding new request, not the already handed-off endpoints. */
    uint8_t old_binding[32],old_id[16];
    const mesh_mgmt_dispatcher_v1_t *old=mesh_mgmt_association_dispatcher_v1(association[0]);
    check_not_null(old); memcpy(old_binding,old->session.config.channel_binding,32u);
    mesh_mgmt_association_info_v1_t old_info=association_info(association[0]);
    memcpy(old_id,old_info.association_id,16u);
    mesh_stream_mgmt_ticket_request_v1_t abandoned=messages[0]; ++abandoned.stream_epoch;
    mesh_stream_transport_config_v1_t abandoned_cfg=config[0]; ++abandoned_cfg.receiver.stream_epoch;
    mesh_service_stream_key_v1_t abandoned_key=routed_control_key(&abandoned);
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&abandoned,&abandoned_cfg,monotonic_ms()+abandoned.ttl_ms));
    check_true(routed_control_info(&control[0],1,&abandoned_key).native_pending);
    for(size_t i=0;i<2u;++i) {
        mesh_mgmt_association_close_v1(association[i]);
        check_equal(MESH_ERR_BUSY,mesh_mgmt_association_destroy_v1(association[i]));
        check_equal(0u,mesh_service_authority_authorize_v1(&authority[i],management));
        for(size_t j=0;j<2u;++j)
            check_equal(grants[i][j],mesh_service_authority_authorize_v1(&authority[i],&claims[j]));
    }
    deadline=monotonic_ms()+5000u;
    int stopped=MESH_ERR_BUSY;
    while(stopped==MESH_ERR_BUSY && monotonic_ms()<deadline) {
        routing_poll_three(f);
        stopped=mesh_service_stream_control_stop_v1(&control[0]);
    }
    check_equal(MESH_OK,stopped);
    check_equal(MESH_OK,mesh_service_stream_control_stop_v1(&control[1]));
    for(size_t i=0;i<2u;++i) {
        events[i].control=NULL;
        check_equal(MESH_OK,mesh_mgmt_association_destroy_v1(association[i]));
        association[i]=NULL;
    }
    check_equal(2u,events[1].requests); /* closed peer did not dispatch the abandoned request */
    /* No Management Association exists while the rest of these two real
     * streams is delivered and gracefully closed. */
    for(size_t j=0;j<2u;++j) {
        check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0][j],payload[j]+600u,600u,1u));
    }
    deadline=monotonic_ms()+5000u;
    for(size_t j=0;j<2u;++j) {
        while(routed_stream_info(r[0],h[0][j]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED && monotonic_ms()<deadline)
            routing_poll_three(f);
        check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(r[0],h[0][j]).sender_state);
        check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(r[0],h[0][j],0u));
    }
    deadline=monotonic_ms()+5000u;
    for(size_t j=0;j<2u;++j) {
        while((routed_stream_info(r[0],h[0][j]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
               routed_stream_info(r[1],h[1][j]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) && monotonic_ms()<deadline)
            routing_poll_three(f);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(r[0],h[0][j]).secure_state);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(r[1],h[1][j]).secure_state);
        check_equal(1u,sinks.sinks[j].opens); check_equal(1u,sinks.sinks[j].closes);
        check_equal(sizeof(payload[j]),sinks.sinks[j].size);
        check_equal(payload[j],sinks.sinks[j].bytes,sizeof(payload[j]));
    }
    /* The original trusted admission policy remains installed; the old
     * association grant is gone. Create a new lifetime without regranting
     * by hand, and require an independent generation. */
    for(size_t i=0;i<2u;++i) {
        for(size_t j=0;j<2u;++j) check_equal(MESH_OK,mesh_transport_endpoint_release_v1(r[i],h[i][j]));
        uint64_t previous=management_grants[i];
        check_equal(0u,mesh_service_authority_authorize_v1(&authority[i],management));
        mesh_mgmt_association_config_v1_t fresh=templates[i];
        fresh.deadline_ms=monotonic_ms()+30000u;
        check_equal(MESH_OK,mesh_mgmt_association_create_v1(registry[i],&fresh,keys[i*2u],&association[i]));
        mesh_mgmt_association_info_v1_t info=association_info(association[i]);
        management_grants[i]=info.grant_generation;
        check_equal(templates[i].policy_generation,info.policy_generation);
        check_true(previous!=management_grants[i]);
        check_equal(management_grants[i],mesh_service_authority_authorize_v1(&authority[i],management));
        control_cfg[i].link.association=association[i];
        check_equal(MESH_OK,mesh_service_stream_control_init_v1(&control[i],&control_cfg[i],2u));
        events[i].control=&control[i];
    }
    check_equal(MESH_OK,mesh_mgmt_association_open_v1(association[0],target));
    deadline=monotonic_ms()+5000u;
    while((association_info(association[0]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED ||
           association_info(association[1]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED) && monotonic_ms()<deadline)
        pump_service_control(f,control);
    const mesh_mgmt_dispatcher_v1_t *fresh=mesh_mgmt_association_dispatcher_v1(association[0]);
    check_not_null(fresh);
    check_true(memcmp(old_binding,fresh->session.config.channel_binding,32u)!=0);
    mesh_mgmt_association_info_v1_t fresh_info=association_info(association[0]);
    check_true(memcmp(old_id,fresh_info.association_id,16u)!=0);
    /* Cancel a real issued but unclaimed transaction on the fresh
     * association. Both local controllers still own their endpoints.
     * Remote CANCELLED must follow invalidation and native cleanup. */
    /* The previous lifetime has already been checked byte-for-byte and
     * both of its endpoints released. Reset only its application sink
     * before observing this new, never-handed-off stream lifetime. */
    memset(&sinks.sinks[1],0,sizeof(sinks.sinks[1]));
    mesh_stream_mgmt_ticket_request_v1_t cancelled=messages[1]; ++cancelled.stream_epoch;
    mesh_stream_transport_config_v1_t cancel_config=config[1]; ++cancel_config.receiver.stream_epoch;
    mesh_service_stream_key_v1_t cancel_key=routed_control_key(&cancelled);
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&cancelled,&cancel_config,monotonic_ms()+cancelled.ttl_ms));
    deadline=monotonic_ms()+5000u;
    mesh_service_stream_info_v1_t incoming={0};
    while(monotonic_ms()<deadline) {
        pump_service_control(f,control);
        int rc=mesh_service_stream_control_query_v1(&control[1],0,&cancel_key,&incoming);
        check_true(rc==MESH_OK || rc==MESH_ERR_NOT_FOUND);
        if(incoming.state==MESH_SERVICE_STREAM_AVAILABLE &&
           routed_control_info(&control[0],1,&cancel_key).state==MESH_SERVICE_STREAM_AVAILABLE) break;
    }
    check_equal(MESH_SERVICE_STREAM_AVAILABLE,incoming.state);
    check_equal(MESH_SERVICE_STREAM_AVAILABLE,routed_control_info(&control[0],1,&cancel_key).state);
    uint8_t cancelled_ticket[MESH_STREAM_BIND_ID_SIZE];
    memcpy(cancelled_ticket,incoming.ticket_id,sizeof(cancelled_ticket));
    check_equal(MESH_OK,mesh_service_stream_control_cancel_v1(&control[0],1,&cancel_key));
    check_true(routed_control_info(&control[0],1,&cancel_key).terminal_pending);
    mesh_transport_endpoint_handle_v1_t cancelled_endpoint={0};
    check_equal(MESH_ERR_BUSY,mesh_service_stream_control_take_v1(&control[0],1,&cancel_key,&cancelled_endpoint));
    deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        pump_service_control(f,control);
        mesh_service_stream_info_v1_t left=routed_control_info(&control[0],1,&cancel_key);
        mesh_service_stream_info_v1_t right=routed_control_info(&control[1],0,&cancel_key);
        if(left.remote_result==MESH_STREAM_TICKET_TERMINAL_CANCELLED && !left.terminal_pending &&
           right.state==MESH_SERVICE_STREAM_FAILED && !right.terminal_pending) break;
    }
    check_equal(MESH_STREAM_TICKET_TERMINAL_CANCELLED,routed_control_info(&control[0],1,&cancel_key).remote_result);
    check_equal(MESH_ERR_CLOSED,mesh_service_stream_control_take_v1(&control[0],1,&cancel_key,&cancelled_endpoint));
    check_equal(MESH_ERR_CLOSED,mesh_service_stream_control_take_v1(&control[1],0,&cancel_key,&cancelled_endpoint));
    size_t invalidated=0u;
    for(size_t i=0;i<stores[1].capacity;++i) {
        const mesh_stream_bind_store_entry_v1_t *entry=&stores[1].entries[i];
        if(!memcmp(entry->ticket.ticket_id,cancelled_ticket,sizeof(cancelled_ticket))) {
            ++invalidated; check_equal(0u,entry->authorization_generation);
        }
    }
    check_equal(1u,invalidated);
    check_equal(0u,sinks.sinks[1].opens);
    check_equal(0u,sinks.sinks[1].closes);
    check_equal(0u,sinks.sinks[1].size);
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(association[0]).state);
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(association[1]).state);
    /* Establish a new application lifetime on a recycled endpoint slot.
     * Revoke its own grant with the management association still healthy. */
    messages[1].stream_epoch=cancelled.stream_epoch+1u;
    config[1].receiver.stream_epoch=messages[1].stream_epoch;
    keys_by_stream[1]=routed_control_key(&messages[1]);
    memset(&sinks.sinks[1],0,sizeof(sinks.sinks[1]));
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&control[0],target,&messages[1],&config[1],monotonic_ms()+messages[1].ttl_ms));
    deadline=monotonic_ms()+5000u;
    for(size_t i=0;i<2u;++i) {
        int ready=MESH_ERR_BUSY;
        while(ready==MESH_ERR_BUSY && monotonic_ms()<deadline) {
            pump_service_control(f,control);
            ready=mesh_service_stream_control_take_v1(&control[i],i==0u,&keys_by_stream[1],&h[i][1]);
            if(ready==MESH_ERR_NOT_FOUND) ready=MESH_ERR_BUSY;
        }
        check_equal(MESH_OK,ready);
    }
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(r[0],h[0][1]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           routed_stream_info(r[1],h[1][1]).receiver.state!=MESH_STREAM_CHANNEL_READY) && monotonic_ms()<deadline)
        pump_service_control(f,control);
    check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(r[0],h[0][1]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(r[1],h[1][1]).receiver.state);
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(r[0],h[0][1],&open));
    routed_stream_wait_credit(f,r[0],h[0][1],600u,0u);
    for(size_t i=0;i<2u;++i)
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority[i],grants[i][1]));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_endpoint_write_v1(r[0],h[0][1],payload[1],600u,0u));
    routing_poll_three(f);
    for(size_t i=0;i<2u;++i) {
        mesh_transport_endpoint_info_v1_t info={0};
        check_equal(MESH_OK,mesh_transport_endpoint_query_v1(r[i],h[i][1],&info));
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,info.secure_state);
        check_equal(MESH_ERR_UNAUTHORIZED,info.result);
        check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(association[i]).state);
        check_equal(management_grants[i],mesh_service_authority_authorize_v1(&authority[i],management));
        check_equal(grants[i][0],mesh_service_authority_authorize_v1(&authority[i],&claims[0]));
        uint64_t retired=grants[i][1];
        check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority[i],&claims[1],backend,&grants[i][1]));
        check_true(retired!=grants[i][1]);
    }
    check_equal(MESH_ERR_CLOSED,mesh_transport_endpoint_write_v1(r[0],h[0][1],payload[1],600u,0u));
    check_equal(0u,sinks.sinks[1].size);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_service_stream_control_stop_v1(&control[i]));
        events[i].control=NULL;
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(r[i],h[i][1]));
        check_equal(MESH_OK,mesh_transport_endpoint_registry_destroy_v1(r[i]));
        mesh_stream_bind_store_destroy_v1(&stores[i]);
        for(size_t j=0;j<2u;++j) check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority[i],grants[i][j]));
    }
}
static mesh_service_access_info_v1_t access_info(mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key) {
    mesh_service_access_info_v1_t info={0};
    check_equal(MESH_OK,mesh_service_access_query_v1(a,key,&info));
    return info;
}
static mesh_service_access_peer_info_v1_t access_peer_info(mesh_service_access_t *a,const uint8_t remote[32]) {
    mesh_service_access_peer_info_v1_t info={0};
    check_equal(MESH_OK,mesh_service_access_peer_query_v1(a,remote,&info));
    return info;
}
static void pump_access(mesh_fabric_t *f[3],mesh_service_access_t *access[3]) {
    routing_poll_three(f);
    for(size_t i=0;i<3u;++i) check_equal(MESH_OK,mesh_service_access_progress_v1(access[i]));
}
static void reclaim_access_peer(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    size_t owner,const uint8_t remote[32]) {
    uint64_t deadline=monotonic_ms()+5000u;
    int released=MESH_ERR_BUSY;
    while(released==MESH_ERR_BUSY && monotonic_ms()<deadline) {
        pump_access(f,access);
        released=mesh_service_access_release_peer_v1(access[owner],remote);
    }
    check_equal(MESH_OK,released);
    mesh_service_access_peer_info_v1_t gone={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_peer_query_v1(access[owner],remote,&gone));
}
/* Establish the real management link but cancel this particular request
 * before the signed ticket submission. This leaves an idle, authorized
 * peer without allocating or consuming a data endpoint or ticket. */
static mesh_mgmt_association_info_v1_t connect_access_without_ticket(mesh_fabric_t *f[3],
    mesh_service_access_t *access[3],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *sender,const uint8_t remote[32]) {
    mesh_service_stream_key_v1_t key=routed_control_key(request);
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],request,sender));
    uint64_t deadline=monotonic_ms()+5000u;
    for(;;) {
        mesh_service_access_info_v1_t current=access_info(access[0],&key);
        check_equal(MESH_OK,current.result);
        if(current.state==MESH_SERVICE_ACCESS_CONNECTING) {
            check_equal(remote,current.selected_owner,32u);
            break;
        }
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    check_equal(MESH_OK,mesh_service_access_cancel_v1(access[0],&key));
    mesh_transport_endpoint_handle_v1_t unused={0};
    check_equal(MESH_ERR_CLOSED,mesh_service_access_take_v1(access[0],&key,&unused));
    mesh_service_access_info_v1_t gone={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&key,&gone));
    deadline=monotonic_ms()+5000u;
    mesh_service_access_peer_info_v1_t peer=access_peer_info(access[0],remote);
    while(peer.management.state!=MESH_MGMT_ASSOCIATION_ESTABLISHED && monotonic_ms()<deadline) {
        pump_access(f,access);
        peer=access_peer_info(access[0],remote);
    }
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,peer.management.state);
    check_true(peer.management.grant_generation!=0u);
    return peer.management;
}
/* Shared discovery records span several independent ticket lifetimes. */
#define ROUTED_ACCESS_ADVERTISEMENT_TTL_MS UINT64_C(60000)
static void publish_access_scope(mesh_fabric_t *f[3],mesh_mgmt_service_publisher_v1_t *publisher,
    const mesh_service_claim_v1_t *claim,int routed) {
    uint64_t published=0u;
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_publish_scoped_cached_v1(
        publisher,&claim->service,&published));
    char key[MESH_MGMT_SCOPED_SERVICE_DHT_KEY_SIZE]; size_t key_len=0u;
    check_equal(MESH_MGMT_SERVICE_RECORD_OK,mesh_mgmt_scoped_service_dht_key_build_v1(
        claim->mesh_id_hash,claim->responder_node_id,&claim->service,key,sizeof(key),&key_len));
    p2p_node_t *relay=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[1]));
    p2p_node_t *requester=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[0]));
    check_not_null(relay); check_not_null(requester);
    uint8_t advertisement[MESH_MGMT_SERVICE_FRAME_V1_MAX]; size_t len=sizeof(advertisement);
    uint64_t deadline=monotonic_ms()+5000u;
    int cached=P2P_ERR_NOT_FOUND;
    p2p_node_t *destination=routed?relay:requester;
    while(cached==P2P_ERR_NOT_FOUND && monotonic_ms()<deadline) {
        routing_poll_three(f);
        len=sizeof(advertisement);
        cached=p2p_dht_get_cached(destination,key,advertisement,&len);
    }
    check_equal(P2P_OK,cached);
    if(routed) {
        len=sizeof(advertisement);
        check_equal(P2P_ERR_NOT_FOUND,p2p_dht_get_cached(requester,key,advertisement,&len));
    }
}
#ifdef MESH_TEST_ROUTED_OBJECT
typedef struct {
    m3_repair_batch_v1_t batch;
    m3_repair_action_v1_t actions[2];
    m3_repair_stores_v1_t stores;
    m3_object_manifest_v2_t manifest;
    m3_chunk_cid_v1_t chunks[2];
    mesh_stream_bind_claims_v1_t acquisitions[2];
    m3_chunk_receipt_v1_t issued[2];
    m3_object_manifest_placement_v1_t placements[2];
} routed_repair_batch;

static mesh_stream_bind_claims_v1_t repair_acquisition(const mesh_service_claim_v1_t *claim,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket) {
    mesh_stream_bind_claims_v1_t acquisition = {.service = claim->service,
        .stream_epoch = ticket->stream_epoch, .admission_generation = ticket->admission_generation};
    memcpy(acquisition.mesh_id_hash, claim->mesh_id_hash, sizeof(acquisition.mesh_id_hash));
    memcpy(acquisition.initiator_node_id, claim->initiator_node_id, sizeof(acquisition.initiator_node_id));
    memcpy(acquisition.initiator_principal_key, claim->initiator_principal_key, sizeof(acquisition.initiator_principal_key));
    memcpy(acquisition.responder_node_id, claim->responder_node_id, sizeof(acquisition.responder_node_id));
    memcpy(acquisition.responder_principal_key, claim->responder_principal_key, sizeof(acquisition.responder_principal_key));
    memcpy(acquisition.stream_id, ticket->stream_id, sizeof(acquisition.stream_id));
    return acquisition;
}

/* The gateway's pinned manifest initially has no placement. Dispatch from its
 * configured local CAS to a distinct authorized store and retain the target's
 * signed receipt for the independently authorized return stream. */
static void dispatch_local_repair(mesh_fabric_t *f[3], mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3], mesh_service_authority_v1_t *auth[3],
    const mesh_delivery_backend_v1_t *backend, const m3_chunk_store_v1_t *source_store,
    m3_chunk_store_v1_t *target_store, m3_chunk_stream_import_v1_t *importer,
    const m3_chunk_cid_v1_t *cid, const mesh_service_claim_v1_t *claim, uint64_t *source_grant,
    mesh_stream_mgmt_ticket_request_v1_t *ticket, mesh_stream_transport_config_v1_t stream,
    const uint8_t signer[32], const uint8_t source_bytes[1200], routed_repair_batch *repair) {
    const m3_repair_stores_v1_t stores = {.count = 2u,
        .node_ids = {claim->initiator_node_id, claim->responder_node_id}};
    m3_object_manifest_v2_t manifest = {.version = M3_OBJECT_MANIFEST_VERSION_2,
        .object_cid = *cid, .chunks = cid, .chunk_count = 1u};
    m3_repair_action_v1_t action;
    size_t count = 0u;
    check_equal(m3_repair_plan_local_v1(&manifest, &stores, claim->initiator_node_id, 1u, &action, 1u, &count), M3_REPAIR_OK);
    check_equal(count, 1u);
    check_equal(action.target_store_index, 1u);
    m3_repair_local_source_v1_t source = {.store = target_store, .max_chunk_bytes = (size_t)cid->size,
        .access = access[0], .endpoints = endpoints[0], .authority = auth[0]};
    m3_chunk_stream_sender_v1_t sender = {0};
    stream.receiver.stream_epoch = ticket->stream_epoch;
    const m3_repair_action_v1_t wrong_target = {.target_store_index = 0u};
    check_equal(m3_repair_start_local_v1(&sender, &source, &manifest, &stores, wrong_target, claim,
        *source_grant, ticket, &stream), MESH_ERR_UNAUTHORIZED);
    check_equal(mesh_service_access_check_sender_v1(access[2], auth[2], endpoints[2], claim,
        mesh_service_authority_authorize_v1(auth[2], claim)), MESH_ERR_UNAUTHORIZED);
    m3_chunk_cid_v1_t other = *cid;
    other.digest[0] ^= 1u;
    manifest.chunks = &other;
    check_equal(m3_repair_start_local_v1(&sender, &source, &manifest, &stores, action, claim,
        *source_grant, ticket, &stream), MESH_ERR_UNAUTHORIZED);
    manifest.chunks = cid;
    check_equal(m3_repair_start_local_v1(&sender, &source, &manifest, &stores, action, claim,
        *source_grant, ticket, &stream), MESH_ERR_NOT_FOUND);
    check_equal(sender.storage_result, M3_CHUNK_STORE_NOT_FOUND);
    mesh_service_stream_key_v1_t key = routed_control_key(ticket);
    mesh_service_access_info_v1_t info;
    check_equal(mesh_service_access_query_v1(access[0], &key, &info), MESH_ERR_NOT_FOUND);
    source.store = source_store;
    repair->stores = stores;
    repair->chunks[0] = repair->chunks[1] = *cid;
    /* The same bytes occur twice in the object. Only the acquisition ID
     * distinguishes the two receipts for this store and CID. */
    uint8_t object[2400];
    memcpy(object, source_bytes, 1200u);
    memcpy(object + 1200u, source_bytes, 1200u);
    repair->manifest = manifest;
    repair->manifest.chunks = repair->chunks;
    repair->manifest.chunk_count = 2u;
    check_equal(m3_chunk_cid_calculate_v1(object, sizeof(object), &repair->manifest.object_cid),
        M3_CHUNK_STORE_OK);
    mesh_stream_bind_claims_v1_t acquisition = repair_acquisition(claim, ticket);
    m3_repair_batch_v1_t *batch = &repair->batch;
    check_equal(m3_repair_batch_init_v1(batch, &source, &repair->manifest, &repair->stores,
        claim->initiator_node_id, 1u, repair->actions, 1u), M3_REPAIR_RESOURCE_EXHAUSTED);
    check_null(batch->manifest);
    for (size_t stop = 0; stop < 2u; ++stop) {
        check_equal(m3_repair_batch_init_v1(batch, &source, &repair->manifest, &repair->stores,
            claim->initiator_node_id, 1u, repair->actions, 2u), M3_REPAIR_OK);
        stream.receiver.stream_epoch = ++acquisition.stream_epoch;
        check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant, ticket->ttl_ms, &stream), MESH_OK);
        check_equal(m3_repair_batch_destroy_v1(batch), MESH_ERR_BUSY);
        int terminal = MESH_ERR_CLOSED;
        if (stop == 0u) {
            check_equal(m3_repair_batch_cancel_v1(batch, 1u), MESH_ERR_BUSY);
        } else {
            check_equal(mesh_service_authority_revoke_v1(auth[0], *source_grant), MESH_OK);
            check_equal(mesh_service_authority_grant_v1(auth[0], claim, backend, source_grant), MESH_OK);
            terminal = MESH_ERR_UNAUTHORIZED;
        }
        check_equal(m3_repair_batch_progress_v1(batch), terminal);
        check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant, ticket->ttl_ms, &stream), terminal);
        check_equal(batch->sent, 0u);
        check_equal(batch->confirmed, 0u);
        check_equal(m3_repair_batch_destroy_v1(batch), MESH_OK);
    }
    check_equal(m3_repair_batch_init_v1(batch, &source, &repair->manifest, &repair->stores,
        claim->initiator_node_id, 1u, repair->actions, 2u), M3_REPAIR_OK);
    check_equal(batch->count, 2u);
    for (size_t i = 0; i < batch->count; ++i) {
        ticket->stream_epoch = stream.receiver.stream_epoch = ++acquisition.stream_epoch;
        repair->acquisitions[i] = acquisition;
        if (i == 1u) {
            check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant - 1u, ticket->ttl_ms,
                &stream), MESH_ERR_UNAUTHORIZED);
            check_equal(batch->sent, 1u);
            check_equal(batch->sender.state, M3_CHUNK_SENDER_EMPTY);
            mesh_stream_bind_claims_v1_t reused = repair->acquisitions[0];
            reused.service.service_id[0] ^= 1u;
            check_equal(m3_repair_batch_start_next_v1(batch, &reused, *source_grant, ticket->ttl_ms,
                &stream), MESH_ERR_ALREADY_EXISTS);
        }
        key = routed_control_key(ticket);
        m3_chunk_stream_import_destroy_v1(importer);
        check_equal(m3_chunk_stream_import_init_v1(importer, target_store, auth[2], claim,
            mesh_service_authority_authorize_v1(auth[2], claim), monotonic_ms()+30000u,
            cid, source.max_chunk_bytes, &stream, ticket->admission_generation), MESH_OK);
        check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant, ticket->ttl_ms, &stream), MESH_OK);
        check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant, ticket->ttl_ms, &stream), MESH_ERR_BUSY);
        mesh_transport_endpoint_handle_v1_t incoming = {0};
        uint64_t deadline = monotonic_ms()+10000u;
        while (batch->sent == i || !incoming.registry) {
            check_true(monotonic_ms() < deadline);
            pump_access(f, access);
            if (!incoming.registry) {
                int rc = mesh_service_access_accept_v1(access[2], claim->initiator_node_id, &key, &incoming);
                check_true(rc == MESH_OK || rc == MESH_ERR_NOT_FOUND || rc == MESH_ERR_BUSY);
            }
            check_equal(m3_repair_batch_progress_v1(batch), MESH_ERR_BUSY);
        }
        int released = MESH_ERR_BUSY;
        while (released == MESH_ERR_BUSY && monotonic_ms() < deadline) {
            pump_access(f, access);
            released = mesh_transport_endpoint_release_v1(endpoints[2], incoming);
        }
        check_equal(released, MESH_OK);
        check_equal(batch->sent, i + 1u);
        check_equal(batch->confirmed, 0u);
        check_equal(importer->created, i == 0u);
        check_equal(m3_chunk_stream_import_receipt_v1(importer, signer, &repair->issued[i]), MESH_OK);
        check_equal(m3_repair_batch_start_next_v1(batch, &acquisition, *source_grant, ticket->ttl_ms, &stream),
            i == 0u ? MESH_ERR_ALREADY_EXISTS : MESH_ERR_NOT_FOUND);
    }
    check_equal(m3_repair_batch_destroy_v1(batch), MESH_ERR_BUSY);
}
/* Same authorized CID, distinct acquisition keys. Real endpoints are
 * obtained through Service Access and both native owners are drained. */
static void qualify_chunk_rejection(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],m3_chunk_stream_import_v1_t *importer,
    m3_chunk_store_v1_t *destination,mesh_service_authority_v1_t *authority,
    const m3_chunk_cid_v1_t *cid,
    const mesh_stream_mgmt_ticket_request_v1_t *original,const mesh_stream_transport_config_v1_t *original_sender,
    const mesh_service_claim_v1_t *claim,const uint8_t private_key[32],const uint8_t source[1200],int cancel) {
    mesh_stream_mgmt_ticket_request_v1_t msg=*original;
    msg.stream_epoch+=cancel?1u:2u;
    mesh_stream_transport_config_v1_t sender=*original_sender;
    sender.receiver.stream_epoch=msg.stream_epoch;
    mesh_service_stream_key_v1_t key=routed_control_key(&msg);
    m3_chunk_stream_import_destroy_v1(importer);
    check_equal(MESH_OK,m3_chunk_stream_import_init_v1(importer,destination,authority,claim,
        mesh_service_authority_authorize_v1(authority,claim),monotonic_ms()+30000u,cid,
        1200u,&sender,msg.admission_generation));
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg,&sender));
    uint64_t deadline=monotonic_ms()+5000u;
    for(;;) {
        mesh_service_access_info_v1_t current=access_info(access[0],&key);
        check_equal(MESH_OK,current.result);
        if(current.state==MESH_SERVICE_ACCESS_AVAILABLE) break;
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    mesh_transport_endpoint_handle_v1_t h[2]={0};
    check_equal(MESH_OK,mesh_service_access_take_v1(access[0],&key,&h[0]));
    int accepted=MESH_ERR_BUSY;
    deadline=monotonic_ms()+5000u;
    while((accepted==MESH_ERR_BUSY || accepted==MESH_ERR_NOT_FOUND) && monotonic_ms()<deadline) {
        pump_access(f,access);
        accepted=mesh_service_access_accept_v1(access[2],claim->initiator_node_id,&key,&h[1]);
    }
    check_equal(MESH_OK,accepted);
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(endpoints[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           routed_stream_info(endpoints[2],h[1]).receiver.state!=MESH_STREAM_CHANNEL_READY) &&
          monotonic_ms()<deadline) pump_access(f,access);
    check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(endpoints[0],h[0]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(endpoints[2],h[1]).receiver.state);
    m3_chunk_receipt_v1_t receipt={0};
    check_equal(MESH_ERR_BUSY,m3_chunk_stream_import_receipt_v1(importer,private_key,&receipt));
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_BLOB,.total_size_known=1u,
        .total_size=1200u,.content_type_len=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u,
        .content_type=M3_CHUNK_STREAM_CONTENT_TYPE};
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(endpoints[0],h[0],&open));
    routed_stream_wait_credit(f,endpoints[0],h[0],600u,0u);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0],source,600u,0u));
    routed_stream_wait_credit(f,endpoints[0],h[0],1200u,600u);
    if(cancel) {
        check_equal(MESH_OK,mesh_transport_endpoint_cancel_stream_v1(endpoints[0],h[0],7u));
    } else {
        uint8_t corrupt[600]; memcpy(corrupt,source+600u,sizeof(corrupt)); corrupt[599]^=1u;
        check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0],corrupt,sizeof(corrupt),1u));
        deadline=monotonic_ms()+5000u;
        while(routed_stream_info(endpoints[0],h[0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED &&
              monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(endpoints[0],h[0]).sender_state);
        check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(endpoints[0],h[0],0u));
    }
    deadline=monotonic_ms()+5000u;
    while(importer->state!=(cancel?M3_CHUNK_STREAM_CANCELLED:M3_CHUNK_STREAM_FAILED) &&
          monotonic_ms()<deadline) pump_access(f,access);
    check_equal(cancel?M3_CHUNK_STREAM_CANCELLED:M3_CHUNK_STREAM_FAILED,importer->state);
    check_equal(cancel?600u:1200u,importer->received);
    if(!cancel) check_equal(M3_CHUNK_STORE_DIGEST_MISMATCH,importer->storage_result);
    check_equal(0u,importer->created);
    check_equal(MESH_ERR_CLOSED,m3_chunk_stream_import_receipt_v1(importer,private_key,&receipt));
    check_equal(0u,receipt.issued_at_ms);
    uint8_t bytes[1200]; size_t got=0u;
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,sizeof(bytes),bytes,&got));
    check_equal(0u,got);
    /* CANCEL completes normally. Rejected CLOSE has no remote commit
     * assertion; close its sender explicitly if the original terminal is
     * still retained, then release only after checked native drain. */
    if(cancel) {
        deadline=monotonic_ms()+5000u;
        while((routed_stream_info(endpoints[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
               routed_stream_info(endpoints[2],h[1]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) &&
              monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_STREAM_SESSION_CANCELLED,routed_stream_info(endpoints[0],h[0]).sender_state);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[2],h[1]).secure_state);
    } else {
        mesh_transport_endpoint_info_v1_t failed={0};
        check_equal(MESH_OK,mesh_transport_endpoint_query_v1(endpoints[2],h[1],&failed));
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,failed.secure_state);
        check_true(failed.result!=MESH_OK);
        check_equal(MESH_OK,mesh_transport_endpoint_close_v1(endpoints[0],h[0]));
    }
    for(size_t i=0;i<2u;++i) {
        size_t owner=i?2u:0u;
        int released=MESH_ERR_BUSY;
        deadline=monotonic_ms()+5000u;
        while(released==MESH_ERR_BUSY && monotonic_ms()<deadline) {
            pump_access(f,access);
            released=mesh_transport_endpoint_release_v1(endpoints[owner],h[i]);
        }
        check_equal(MESH_OK,released);
    }
}
#ifdef M3_GATEWAY_HAS_RAFT
static void pin_receipt_manifest(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *context) {
    m3_namespace_lookup_response_v1_t *pin = context;
    check_equal(result, M3_NAMESPACE_LOOKUP_OK);
    check_not_null(response);
    check_equal(response->manifest_size, pin->manifest_size);
    check_equal(response->manifest_bytes, pin->manifest_bytes, pin->manifest_size);
    pin->applied_index = response->applied_index;
    pin->linearizable = response->linearizable;
}
#endif

/* Preserve every original placement when adding signed receipts to the name,
 * then compare the published manifest with its canonical bytes after reopen. */
static void commit_received_placements(const m3_object_manifest_v2_t *original,
    const m3_object_manifest_placement_v1_t *placements, size_t count) {
    char *root = tt_make_temp_dir("mesh-repair-placement");
    check_not_null(root);
    const size_t chunks = original->chunk_count;
    const size_t total = original->placement_count + count;
    const size_t limit = m3_object_manifest_encoded_size_v2(chunks, total);
    m3_object_manifest_placement_v1_t *combined = calloc(total, sizeof(*combined));
    check_not_null(combined);
    if (original->placement_count)
        memcpy(combined, original->placements, original->placement_count * sizeof(*combined));
    memcpy(combined + original->placement_count, placements, count * sizeof(*combined));
    gateway_pull_namespace ns = {0};
    check_equal(m3_namespace_local_store_init_v1(&ns.names, 1u, 1u, 1u, limit,
        original->object_cid.size, chunks), M3_NAMESPACE_LOCAL_OK);
    const m3_namespace_lookup_request_v1_t name = {.tenant_id = {1u},
        .bucket = (const uint8_t *)"b", .bucket_size = 1u, .object_key = (const uint8_t *)"k",
        .object_key_size = 1u, .require_linearizable = 1u};
    uint8_t *encoded = NULL;
    size_t size = 0u;
    check_equal(m3_object_manifest_encode_v2(original, original->object_cid.size, chunks, total,
        &encoded, &size), M3_OBJECT_MANIFEST_OK);
    uint64_t committed_index = 1u;
#ifdef M3_GATEWAY_HAS_RAFT
    gateway_pull_open_raft(&ns, root, true);
    m3_namespace_raft_command_v1_t put = {.type = M3_NAMESPACE_RAFT_COMMAND_PUT,
        .bucket = name.bucket, .bucket_size = name.bucket_size, .object_key = name.object_key,
        .object_key_size = name.object_key_size, .manifest_bytes = encoded, .manifest_size = size};
    memcpy(put.tenant_id, name.tenant_id, sizeof(name.tenant_id));
    tr_raft_operation_status_t receipt;
    check_equal(m3_namespace_raft_propose_v1(ns.raft, 1u, &put, &receipt), SALTS_OK);
    check_equal(receipt.state, TR_RAFT_OPERATION_APPLIED);
#else
    check_equal(m3_namespace_local_store_commit_put_v1(&ns.names, root, name.tenant_id,
        name.bucket, name.bucket_size, name.object_key, name.object_key_size, encoded, size),
        M3_NAMESPACE_LOCAL_OK);
#endif
    m3_object_manifest_v2_t updated = *original;
    updated.placements = combined;
    for (size_t i = 0; i < count; ++i) {
#ifdef M3_GATEWAY_HAS_RAFT
        m3_namespace_lookup_response_v1_t base = {.manifest_bytes = encoded, .manifest_size = size};
        check_equal(ns.lookup.start(ns.lookup.context, &name, pin_receipt_manifest, &base),
            M3_NAMESPACE_LOOKUP_OK);
        size_t completed = 0u;
        check_equal(m3_namespace_raft_adapter_poll_v1(ns.raft, &completed), SALTS_OK);
        check_equal(completed, 1u);
        check_equal(m3_namespace_raft_propose_placement_v1(ns.raft, i+2u, &name, &base, &placements[i],
            &receipt), SALTS_OK);
        check_equal(receipt.state, TR_RAFT_OPERATION_APPLIED);
        committed_index = receipt.index;
#endif
        m3_object_manifest_bytes_free_v2(encoded);
        updated.placement_count = original->placement_count + i + 1u;
        check_equal(m3_object_manifest_encode_v2(&updated, original->object_cid.size, chunks, total,
            &encoded, &size), M3_OBJECT_MANIFEST_OK);
#ifndef M3_GATEWAY_HAS_RAFT
        m3_namespace_committed_change_v1_t change = {.index = ++committed_index,
            .change = {.type = M3_NAMESPACE_CHANGE_UPDATE_PLACEMENT,
                .bucket = name.bucket, .bucket_size = name.bucket_size, .object_key = name.object_key,
                .object_key_size = name.object_key_size, .manifest_bytes = encoded, .manifest_size = size}};
        memcpy(change.change.tenant_id, name.tenant_id, sizeof(name.tenant_id));
        check_equal(m3_namespace_local_store_commit_batch_v1(&ns.names, root, &change, 1u), M3_NAMESPACE_LOCAL_OK);
#endif
    }
#ifdef M3_GATEWAY_HAS_RAFT
    check_equal(m3_namespace_raft_adapter_close_v1(&ns.raft), SALTS_OK);
#endif
    free(combined);
    m3_chunk_cid_v1_t expected, loaded = {0};
    check_equal(m3_chunk_cid_calculate_v1(encoded, size, &expected), M3_CHUNK_STORE_OK);
    m3_object_manifest_bytes_free_v2(encoded);
    m3_namespace_local_store_destroy_v1(&ns.names);
    check_equal(m3_namespace_local_store_init_v1(&ns.names, 1u, 1u, 1u, limit,
        original->object_cid.size, chunks), M3_NAMESPACE_LOCAL_OK);
#ifdef M3_GATEWAY_HAS_RAFT
    gateway_pull_open_raft(&ns, root, false);
#else
    check_equal(m3_namespace_local_store_load_v1(&ns.names, root, 1u), M3_NAMESPACE_LOCAL_OK);
#endif
    check_equal(m3_namespace_local_store_lookup_at_least_v1(&ns.names, committed_index, &name,
        gateway_pull_capture_manifest, &loaded), M3_NAMESPACE_LOOKUP_OK);
    check_equal(loaded.digest, expected.digest, sizeof(expected.digest));
    check_equal(loaded.size, expected.size);
#ifdef M3_GATEWAY_HAS_RAFT
    check_equal(m3_namespace_raft_adapter_close_v1(&ns.raft), SALTS_OK);
#endif
    m3_namespace_local_store_destroy_v1(&ns.names);
    check_equal(tt_remove_tree(root), 0);
    free(root);
}
/* One actual reverse delivery, either valid or a wire-authenticated
 * but signature-tampered application receipt. No direct sink injection. */
static void transfer_chunk_receipt(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],m3_chunk_stream_receipt_receiver_v1_t *receiver,
    const mesh_stream_bind_claims_v1_t *original,const m3_chunk_cid_v1_t *cid,
    const mesh_service_claim_v1_t *reverse,const uint8_t encoded[M3_CHUNK_RECEIPT_ENCODED_SIZE],int corrupt) {
    mesh_stream_mgmt_ticket_request_v1_t msg={.service=reverse->service,
        .stream_epoch=2u*original->stream_epoch+(corrupt?0u:1u),.admission_generation=1u,.ttl_ms=15000u};
    memcpy(msg.stream_id,original->stream_id,MESH_STREAM_ID_SIZE); msg.stream_id[0]^=0x80u;
    mesh_stream_transport_config_v1_t sender={0};
    memcpy(sender.receiver.stream_id,msg.stream_id,MESH_STREAM_ID_SIZE); sender.receiver.stream_epoch=msg.stream_epoch;
    sender.receiver.max_frame_size=1024u; sender.receiver.max_total_size=M3_CHUNK_RECEIPT_ENCODED_SIZE;
    sender.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    sender.receiver.initial_receive_window=M3_CHUNK_RECEIPT_ENCODED_SIZE/2u;
    sender.receiver.max_receive_window=M3_CHUNK_RECEIPT_ENCODED_SIZE/2u;
    sender.window_update_threshold=1u; sender.receive_timeout_ms=5000u; sender.send_high_watermark=1024u;
    check_equal(MESH_OK,m3_chunk_stream_receipt_receiver_init_v1(receiver,original,cid,
        &sender,msg.admission_generation,60000u));
    mesh_service_stream_key_v1_t key=routed_control_key(&msg);
    const m3_object_manifest_v2_t manifest = {.version = M3_OBJECT_MANIFEST_VERSION_2,
        .object_cid = *cid, .chunks = cid, .chunk_count = 1u};
    m3_object_manifest_placement_v1_t placement;
    check_equal(m3_chunk_stream_received_placement_v1(receiver, &manifest, 0u,
        original->responder_node_id, &placement), MESH_ERR_BUSY);
    m3_chunk_receipt_v1_t delivered={0};
    check_equal(MESH_ERR_BUSY,m3_chunk_stream_received_receipt_v1(receiver,&delivered));
    check_equal(MESH_OK,mesh_service_access_start_v1(access[2],&msg,&sender));
    uint64_t deadline=monotonic_ms()+5000u;
    for(;;) {
        mesh_service_access_info_v1_t info=access_info(access[2],&key);
        check_equal(MESH_OK,info.result);
        if(info.state==MESH_SERVICE_ACCESS_AVAILABLE) {
            check_equal(reverse->responder_node_id,info.selected_owner,32u);
            break;
        }
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    mesh_transport_endpoint_handle_v1_t h[2]={0};
    check_equal(MESH_OK,mesh_service_access_take_v1(access[2],&key,&h[0]));
    int accepted=MESH_ERR_BUSY; deadline=monotonic_ms()+5000u;
    while((accepted==MESH_ERR_BUSY || accepted==MESH_ERR_NOT_FOUND) && monotonic_ms()<deadline) {
        pump_access(f,access);
        accepted=mesh_service_access_accept_v1(access[0],reverse->initiator_node_id,&key,&h[1]);
    }
    check_equal(MESH_OK,accepted);
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(endpoints[2],h[0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           routed_stream_info(endpoints[0],h[1]).receiver.state!=MESH_STREAM_CHANNEL_READY) &&
          monotonic_ms()<deadline) pump_access(f,access);
    check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(endpoints[2],h[0]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(endpoints[0],h[1]).receiver.state);
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_BLOB,.total_size_known=1u,
        .total_size=M3_CHUNK_RECEIPT_ENCODED_SIZE,.content_type_len=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u,
        .content_type=M3_CHUNK_STREAM_CONTENT_TYPE};
    const size_t half=M3_CHUNK_RECEIPT_ENCODED_SIZE/2u;
    uint8_t wire[M3_CHUNK_RECEIPT_ENCODED_SIZE];
    memcpy(wire,encoded,sizeof(wire));
    if(corrupt) wire[sizeof(wire)-1u]^=1u;
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(endpoints[2],h[0],&open));
    routed_stream_wait_credit(f,endpoints[2],h[0],half,0u);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[2],h[0],wire,half,0u));
    routed_stream_wait_credit(f,endpoints[2],h[0],sizeof(wire),half);
    check_equal(MESH_ERR_BUSY,m3_chunk_stream_received_receipt_v1(receiver,&delivered));
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[2],h[0],wire+half,half,1u));
    deadline=monotonic_ms()+5000u;
    while(routed_stream_info(endpoints[2],h[0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED &&
          monotonic_ms()<deadline) routing_poll_three(f);
    check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(endpoints[2],h[0]).sender_state);
    check_equal(MESH_ERR_BUSY,m3_chunk_stream_received_receipt_v1(receiver,&delivered));
    check_equal(m3_chunk_stream_received_placement_v1(receiver, &manifest, 0u,
        original->responder_node_id, &placement), MESH_ERR_BUSY);
    check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(endpoints[2],h[0],0u));
    deadline=monotonic_ms()+5000u;
    while(receiver->state!=(corrupt?M3_CHUNK_RECEIPT_FAILED:M3_CHUNK_RECEIPT_VERIFIED) &&
          monotonic_ms()<deadline) pump_access(f,access);
    check_equal(corrupt?M3_CHUNK_RECEIPT_FAILED:M3_CHUNK_RECEIPT_VERIFIED,receiver->state);
    if(corrupt) {
        check_equal(M3_CHUNK_RECEIPT_AUTH_FAILED,receiver->result);
        check_equal(MESH_ERR_CLOSED,m3_chunk_stream_received_receipt_v1(receiver,&delivered));
        check_equal(0u,delivered.issued_at_ms);
        check_equal(m3_chunk_stream_received_placement_v1(receiver, &manifest, 0u,
            original->responder_node_id, &placement), MESH_ERR_CLOSED);
        check_equal(MESH_OK,mesh_transport_endpoint_close_v1(endpoints[2],h[0]));
    } else {
        check_equal(MESH_OK,m3_chunk_stream_received_receipt_v1(receiver,&delivered));
        uint8_t actual[M3_CHUNK_RECEIPT_ENCODED_SIZE]; size_t length=0u;
        check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_encode_v1(&delivered,actual,&length));
        check_equal(sizeof(actual),length);
        check_equal(encoded,actual,sizeof(actual));
        check_equal(m3_chunk_stream_received_placement_v1(receiver, &manifest, 0u,
            original->initiator_node_id, &placement), MESH_ERR_CONFLICT);
        m3_chunk_cid_v1_t other = *cid;
        other.digest[0] ^= 1u;
        m3_object_manifest_v2_t different = manifest;
        different.object_cid = other;
        different.chunks = &other;
        check_equal(m3_chunk_stream_received_placement_v1(receiver, &different, 0u,
            original->responder_node_id, &placement), MESH_ERR_CONFLICT);
        check_equal(m3_chunk_stream_received_placement_v1(receiver, &manifest, 0u,
            original->responder_node_id, &placement), MESH_OK);
        m3_chunk_cid_v1_t fingerprint;
        check_equal(m3_chunk_cid_calculate_v1(encoded, length, &fingerprint), M3_CHUNK_STORE_OK);
        check_equal(placement.receipt_digest, fingerprint.digest, sizeof(fingerprint.digest));
        check_equal(placement.store_node_id, original->responder_node_id, sizeof(placement.store_node_id));
        check_equal(placement.chunk_index, 0u);
        deadline=monotonic_ms()+5000u;
        while((routed_stream_info(endpoints[2],h[0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
               routed_stream_info(endpoints[0],h[1]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) &&
              monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[2],h[0]).secure_state);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[0],h[1]).secure_state);
    }
    for(size_t i=0;i<2u;++i) {
        int released=MESH_ERR_BUSY; deadline=monotonic_ms()+5000u;
        while(released==MESH_ERR_BUSY && monotonic_ms()<deadline) {
            pump_access(f,access);
            released=mesh_transport_endpoint_release_v1(endpoints[i?0u:2u],h[i]);
        }
        check_equal(MESH_OK,released);
    }
}
typedef struct {
    m3_chunk_stream_receipt_receiver_v1_t *receipt;
    m3_chunk_pull_registry_v1_t *pull;
} routed_object_receivers_t;
static void return_repair_receipt(mesh_fabric_t *f[3], mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3], mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3], const mesh_delivery_backend_v1_t *backend,
    const mesh_service_claim_v1_t *management, mesh_mgmt_service_publisher_v1_t *receipt_publisher,
    p2p_node_t *middle_node, m3_chunk_stream_receipt_receiver_v1_t *receiver,
    routed_repair_batch *repair, size_t index) {
    const mesh_stream_bind_claims_v1_t original = repair->acquisitions[index];
    const m3_chunk_cid_v1_t *cid = &repair->chunks[index];
    mesh_service_claim_v1_t reverse={0},reverse_management={0};
    check_equal(MESH_OK,m3_chunk_stream_receipt_claim_v1(&original,cid,&reverse));
    check_equal(original.responder_node_id,reverse.initiator_node_id,32u);
    check_equal(original.initiator_node_id,reverse.responder_node_id,32u);
    check_equal(M3_CHUNK_STREAM_RECEIPT_CAPABILITY,reverse.service.capabilities);
    check_true(memcmp(reverse.service.resource_digest,original.service.resource_digest,32u)!=0);
    reverse_management=reverse; reverse_management.service=management->service;
    uint64_t receipt_grants[2]={0},receipt_policies[2]={0};
    for(size_t i=0;i<2u;++i) {
        size_t owner=i?2u:0u;
        check_equal(0u,mesh_service_authority_authorize_v1(auth[owner],&reverse));
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[owner],&reverse_management,
            backend,monotonic_ms()+60000u,&receipt_policies[i]));
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&reverse,backend,&receipt_grants[i]));
    }
    uint64_t published=0u;
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_publish_scoped_cached_v1(
        receipt_publisher,&reverse.service,&published));
    char receipt_key[MESH_MGMT_SCOPED_SERVICE_DHT_KEY_SIZE]; size_t receipt_key_len=0u;
    check_equal(MESH_MGMT_SERVICE_RECORD_OK,mesh_mgmt_scoped_service_dht_key_build_v1(
        reverse.mesh_id_hash,reverse.responder_node_id,&reverse.service,receipt_key,sizeof(receipt_key),&receipt_key_len));
    uint8_t advertisement[MESH_MGMT_SERVICE_FRAME_V1_MAX]; size_t advertisement_len=sizeof(advertisement);
    int cached=P2P_ERR_NOT_FOUND; uint64_t deadline=monotonic_ms()+5000u;
    while(cached==P2P_ERR_NOT_FOUND && monotonic_ms()<deadline) {
        pump_access(f,access); advertisement_len=sizeof(advertisement);
        cached=p2p_dht_get_cached(middle_node,receipt_key,advertisement,&advertisement_len);
    }
    check_equal(P2P_OK,cached);
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[0],reverse.initiator_node_id));
    uint8_t encoded_receipt[M3_CHUNK_RECEIPT_ENCODED_SIZE]; size_t encoded_len=0u;
    check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_encode_v1(&repair->issued[index],encoded_receipt,&encoded_len));
    check_equal(sizeof(encoded_receipt),encoded_len);
    m3_object_manifest_placement_v1_t rejected;
    if (index == 1u) {
        transfer_chunk_receipt(f,access,endpoints,receiver,&original,cid,&reverse,encoded_receipt,1);
        check_equal(m3_repair_batch_confirm_v1(&repair->batch, index, receiver, &rejected), MESH_ERR_CLOSED);
        check_equal(repair->batch.confirmed, 0u);
    }
    transfer_chunk_receipt(f,access,endpoints,receiver,&original,cid,&reverse,encoded_receipt,0);
    check_equal(m3_repair_batch_confirm_v1(&repair->batch, 1u-index, receiver, &rejected), MESH_ERR_CONFLICT);
    check_equal(m3_repair_batch_confirm_v1(&repair->batch, index, receiver, &repair->placements[index]), MESH_OK);
    check_equal(repair->placements[index].chunk_index, index);
    check_equal(m3_repair_batch_confirm_v1(&repair->batch, index, receiver, &rejected), MESH_ERR_ALREADY_EXISTS);
    check_equal(repair->batch.confirmed, 2u-index);
    reclaim_access_peer(f,access,0u,reverse.initiator_node_id);
    reclaim_access_peer(f,access,2u,reverse.responder_node_id);
    for(size_t i=0;i<2u;++i) {
        size_t owner=i?2u:0u;
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[owner],receipt_policies[i]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],receipt_grants[i]));
    }
}
static int routed_object_receiver(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    routed_object_receivers_t *r=context;
    if(claims && claims->service.capabilities==M3_CHUNK_PULL_CAPABILITY)
        return m3_chunk_pull_registry_select_receiver_v1(r->pull,claims,config,event,event_context);
    return m3_chunk_stream_select_receipt_receiver_v1(r->receipt,claims,config,event,event_context);
}
static m3_chunk_pull_info_v1_t object_pull_info(m3_chunk_pull_registry_v1_t *registry,
    m3_chunk_pull_handle_v1_t handle) {
    m3_chunk_pull_info_v1_t info={0};
    check_equal(MESH_OK,m3_chunk_pull_registry_query_v1(registry,handle,&info));
    return info;
}
static int object_pull_progress(m3_chunk_pull_registry_v1_t *registry,m3_chunk_pull_handle_v1_t handle) {
    check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
    m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle);
    return info.state==M3_CHUNK_PULL_SERVER_DONE?info.result:MESH_ERR_BUSY;
}
static m3_object_pull_client_info_v1_t object_client_info(
    const m3_object_pull_client_registry_v1_t *clients,m3_object_pull_client_handle_v1_t handle) {
    m3_object_pull_client_info_v1_t info={0};
    check_equal(MESH_OK,m3_object_pull_client_registry_query_v1(clients,handle,&info));
    return info;
}
static int object_client_progress(m3_object_pull_client_registry_v1_t *clients,
    m3_object_pull_client_handle_v1_t handle) {
    check_equal(MESH_OK,m3_object_pull_client_registry_progress_v1(clients));
    m3_object_pull_client_info_v1_t info=object_client_info(clients,handle);
    return info.state==M3_OBJECT_PULL_DONE?info.result:MESH_ERR_BUSY;
}
static void publish_pull_scope(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_mgmt_service_publisher_v1_t *publisher,const mesh_service_claim_v1_t *pull) {
    uint64_t published=0u;
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_publish_scoped_cached_v1(
        publisher,&pull->service,&published));
    char dht_key[MESH_MGMT_SCOPED_SERVICE_DHT_KEY_SIZE]; size_t key_len=0u;
    check_equal(MESH_MGMT_SERVICE_RECORD_OK,mesh_mgmt_scoped_service_dht_key_build_v1(pull->mesh_id_hash,
        pull->responder_node_id,&pull->service,dht_key,sizeof(dht_key),&key_len));
    p2p_node_t *requester=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[1]));
    uint8_t announcement[MESH_MGMT_SERVICE_FRAME_V1_MAX]; size_t length=sizeof(announcement);
    int cached=P2P_ERR_NOT_FOUND; uint64_t deadline=monotonic_ms()+5000u;
    while(cached==P2P_ERR_NOT_FOUND && monotonic_ms()<deadline) {
        pump_access(f,access); length=sizeof(announcement);
        cached=p2p_dht_get_cached(requester,dht_key,announcement,&length);
    }
    check_equal(P2P_OK,cached);
}
/* B asks A for one CID through a real reverse acquisition. The original
 * data scope is independently authorized; no request can create grants.
 * Management remains directional: explicitly reclaim each lifetime. */
static void request_remote_cid(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3],mesh_mgmt_service_publisher_v1_t *publisher,
    m3_chunk_pull_registry_v1_t *receiver,m3_chunk_pull_handle_v1_t *handle,
    const mesh_service_claim_v1_t *data,const mesh_service_claim_v1_t *management,
    const m3_chunk_pull_request_v1_t *request,m3_object_pull_client_registry_v1_t *clients,
    m3_object_pull_client_handle_v1_t *client,m3_object_transfer_v1_t *task,m3_chunk_store_v1_t *destination,
    uint64_t client_timeout_ms) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    mesh_service_claim_v1_t pull={0},reverse_management={0};
    check_equal(MESH_OK,m3_chunk_pull_claim_v1(data,request,&pull));
    reverse_management=pull; reverse_management.service=management->service;
    mesh_stream_mgmt_ticket_request_v1_t ticket={.service=pull.service,.stream_epoch=request->delivery.stream_epoch,
        .admission_generation=request->delivery.admission_generation,.ttl_ms=15000u};
    memcpy(ticket.stream_id,request->delivery.stream_id,MESH_STREAM_ID_SIZE); ticket.stream_id[0]^=0x40u;
    mesh_stream_transport_config_v1_t stream={0};
    memcpy(stream.receiver.stream_id,ticket.stream_id,MESH_STREAM_ID_SIZE);
    stream.receiver.stream_epoch=ticket.stream_epoch;
    stream.receiver.max_frame_size=1024u; stream.receiver.max_total_size=M3_CHUNK_PULL_WIRE_SIZE;
    stream.receiver.initial_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
    stream.receiver.max_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
    stream.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    stream.window_update_threshold=1u; stream.receive_timeout_ms=5000u; stream.send_high_watermark=1024u;
    check_equal(MESH_ERR_UNAUTHORIZED,m3_chunk_pull_registry_admit_v1(receiver,data,request,
        &ticket,&stream,monotonic_ms()+30000u,handle));
    uint64_t grants[2]={0},policies[2]={0};
    for(size_t i=0;i<2u;++i) {
        size_t owner=i?2u:0u;
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&pull,backend,&grants[i]));
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[owner],&reverse_management,
            backend,monotonic_ms()+60000u,&policies[i]));
    }
    check_equal(MESH_OK,m3_chunk_pull_registry_admit_v1(receiver,data,request,
        &ticket,&stream,monotonic_ms()+30000u,handle));
    check_equal(MESH_ERR_BUSY,object_pull_progress(receiver,*handle));
    check_equal(MESH_ERR_CONFLICT,m3_chunk_pull_registry_begin_response_v1(receiver,*handle,&stream));
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_release_v1(receiver,*handle));
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_destroy_v1(receiver));
    publish_pull_scope(f,access,publisher,&pull);
    uint64_t deadline=0u;
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[0],pull.initiator_node_id));
    m3_chunk_stream_sender_v1_t sender={0};
    /* A different response epoch cannot use the original pull scope. */
    m3_chunk_pull_request_v1_t wrong=*request; ++wrong.delivery.stream_epoch;
    check_equal(MESH_ERR_UNAUTHORIZED,m3_chunk_pull_sender_start_v1(&sender,data,&wrong,
        access[2],endpoints[2],&ticket,&stream));
    check_equal(MESH_OK,m3_object_pull_client_registry_start_v1(clients,task,destination,
        data,request,&ticket,&stream,monotonic_ms()+client_timeout_ms,client));
    check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_release_v1(clients,*client));
    deadline=monotonic_ms()+5000u;
    while((object_client_info(clients,*client).state==M3_OBJECT_PULL_REQUESTING ||
           object_pull_info(receiver,*handle).state==M3_CHUNK_PULL_SERVER_REQUESTING) && monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_ERR_BUSY,object_pull_progress(receiver,*handle));
        check_equal(MESH_ERR_BUSY,object_client_progress(clients,*client));
    }
    m3_chunk_pull_info_v1_t info=object_pull_info(receiver,*handle);
    m3_object_pull_client_info_v1_t observed=object_client_info(clients,*client);
    check_equal(M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY,observed.state);
    check_equal(M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY,info.state);
    check_equal(M3_CHUNK_PULL_READY,info.request_state);
    check_equal(M3_CHUNK_PULL_WIRE_SIZE,observed.request_sent);
    check_equal(M3_CHUNK_PULL_WIRE_SIZE,info.request_received);
    check_equal(request->cid.digest,info.request.cid.digest,32u);
    check_equal(request->cid.size,info.request.cid.size);
    check_equal(request->delivery.stream_id,info.request.delivery.stream_id,MESH_STREAM_ID_SIZE);
    check_equal(request->delivery.stream_epoch,info.request.delivery.stream_epoch);
    check_equal(request->delivery.admission_generation,info.request.delivery.admission_generation);
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_release_v1(receiver,*handle));
    check_equal(MESH_OK,m3_chunk_stream_sender_destroy_v1(&sender));
    reclaim_access_peer(f,access,0u,pull.initiator_node_id);
    reclaim_access_peer(f,access,2u,pull.responder_node_id);
    for(size_t i=0;i<2u;++i) {
        size_t owner=i?2u:0u;
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[owner],policies[i]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],grants[i]));
    }
}
#if defined(__linux__)
/* Linux-only syscall-boundary fault injection in this existing test
 * executable. Do not replace Salts durable replace or the CAS API.
 * Only the armed owner thread's exact staging file or destination shard
 * is affected; every other fsync executes the real syscall. */
typedef struct {
    char staging_prefix[M3_CHUNK_STORE_PATH_MAX+68u];
    char shard[M3_CHUNK_STORE_PATH_MAX+4u];
    char published[M3_CHUNK_STORE_PATH_MAX+72u];
    char hit_path[M3_CHUNK_STORE_PATH_MAX+72u];
    int armed,after_rename,hits,published_at_fault;
} object_sync_fault_t;
static _Thread_local object_sync_fault_t object_sync_fault;
__attribute__((visibility("default"))) int fsync(int fd) {
    object_sync_fault_t *fault=&object_sync_fault;
    if(fault->armed && !fault->hits) {
        char descriptor[64],path[M3_CHUNK_STORE_PATH_MAX+72u];
        (void)snprintf(descriptor,sizeof(descriptor),"/proc/self/fd/%d",fd);
        ssize_t n=readlink(descriptor,path,sizeof(path)-1u);
        if(n>0) {
            path[n]='\0';
            size_t prefix=strlen(fault->staging_prefix);
            int match=fault->after_rename?!strcmp(path,fault->shard):
                !strncmp(path,fault->staging_prefix,prefix) &&
                strlen(path)==prefix+32u+4u && !strcmp(path+prefix+32u,".tmp");
            if(match) {
                struct stat st;
                fault->published_at_fault=stat(fault->published,&st)==0 && S_ISREG(st.st_mode);
                memcpy(fault->hit_path,path,(size_t)n+1u);
                ++fault->hits;
                errno=EIO;
                return -1;
            }
        }
    }
    return (int)syscall(SYS_fsync,fd);
}
static void arm_object_sync_fault(const m3_chunk_store_v1_t *store,
    const m3_chunk_cid_v1_t *cid,int after_rename) {
    object_sync_fault_t *fault=&object_sync_fault;
    check_true(!fault->armed);
    memset(fault,0,sizeof(*fault));
    char hex[65],tmp[M3_CHUNK_STORE_PATH_MAX],chunks[M3_CHUNK_STORE_PATH_MAX];
    mesh_test_bytes_to_hex(cid->digest,32u,hex,sizeof(hex));
    check_not_null(realpath(store->temp_path,tmp));
    check_not_null(realpath(store->chunks_path,chunks));
    int n=snprintf(fault->staging_prefix,sizeof(fault->staging_prefix),"%s/%s-",tmp,hex);
    check_true(n>0 && (size_t)n<sizeof(fault->staging_prefix));
    n=snprintf(fault->shard,sizeof(fault->shard),"%s/%.2s",chunks,hex);
    check_true(n>0 && (size_t)n<sizeof(fault->shard));
    n=snprintf(fault->published,sizeof(fault->published),"%s/%s.chunk",fault->shard,hex+2u);
    check_true(n>0 && (size_t)n<sizeof(fault->published));
    fault->after_rename=after_rename;
    fault->armed=1;
}
#endif
typedef enum {
    OBJECT_LIFETIME_NORMAL=0,
    OBJECT_LIFETIME_REGRANT,
    OBJECT_LIFETIME_DEADLINE,
    OBJECT_LIFETIME_END_REGRANT,
    OBJECT_LIFETIME_LATE_CLOSE,
    OBJECT_LIFETIME_STORAGE_IO,
    OBJECT_LIFETIME_STORAGE_UNKNOWN
} object_lifetime_case_t;
/* Transfer a response only after the authenticated remote request. */
static int transfer_object_cid(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3],mesh_mgmt_service_publisher_v1_t *publisher,
    mesh_mgmt_service_publisher_v1_t *pull_publisher,m3_chunk_pull_registry_v1_t *pull_receiver,
    const mesh_service_claim_v1_t *management,m3_object_pull_client_registry_v1_t *clients,
    m3_chunk_store_v1_t *source,m3_chunk_store_v1_t *destination,
    const m3_chunk_cid_v1_t *cid,const mesh_service_claim_v1_t *original,
    const mesh_stream_mgmt_ticket_request_v1_t *original_request,uint64_t epoch,int cancel,
    m3_chunk_store_result_t source_result,object_lifetime_case_t lifetime,m3_object_transfer_v1_t *task) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    check_true(cid->size>1u && cid->size<=1200u);
    size_t length=(size_t)cid->size,first=(length+1u)/2u,got=0u;
    uint8_t bytes[1200],verified[1200];
    check_equal(source_result,m3_chunk_store_read_range_v1(source,cid,0u,length,bytes,&got));
    check_equal(source_result==M3_CHUNK_STORE_OK?length:0u,got);
    const int end_regrant=lifetime==OBJECT_LIFETIME_END_REGRANT;
    const int late_close=lifetime==OBJECT_LIFETIME_LATE_CLOSE;
    const int interrupted=end_regrant || late_close;
    const int storage_unknown=lifetime==OBJECT_LIFETIME_STORAGE_UNKNOWN;
    const int storage_failure=storage_unknown || lifetime==OBJECT_LIFETIME_STORAGE_IO;
    const m3_chunk_store_result_t expected_storage=storage_unknown?M3_CHUNK_STORE_COMMIT_UNKNOWN:
        storage_failure?M3_CHUNK_STORE_IO:M3_CHUNK_STORE_OK;
    const int expected_result=storage_unknown?MESH_ERR_UNKNOWN_COMMIT:storage_failure?MESH_ERR_NETWORK:
        end_regrant?MESH_ERR_UNAUTHORIZED:late_close?MESH_ERR_TIMEOUT:
        source_result==M3_CHUNK_STORE_NOT_FOUND?MESH_ERR_NOT_FOUND:
        source_result==M3_CHUNK_STORE_CORRUPT?MESH_ERR_CONFLICT:cancel?MESH_ERR_CLOSED:MESH_OK;
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
    mesh_service_claim_v1_t claim=*original;
    check_equal(MESH_OK,m3_chunk_stream_scope_v1(&claim.service,cid));
    uint64_t grants[2]={0};
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],&claim));
    check_equal(0u,mesh_service_authority_authorize_v1(auth[2],&claim));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[0],&claim,backend,&grants[0]));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[2],&claim,backend,&grants[1]));
    publish_access_scope(f,publisher,&claim,0);
    mesh_stream_mgmt_ticket_request_v1_t msg=*original_request;
    msg.service=claim.service; msg.stream_epoch=epoch;
    m3_chunk_pull_request_v1_t pull={.cid=*cid,.delivery=msg};
    m3_object_pull_client_handle_v1_t client={0};
    m3_chunk_pull_handle_v1_t handle={0};
    request_remote_cid(f,access,endpoints,auth,registries,pull_publisher,pull_receiver,&handle,
        &claim,management,&pull,clients,&client,task,destination,
        lifetime==OBJECT_LIFETIME_DEADLINE?5000u:15000u);
    m3_object_pull_client_info_v1_t observed=object_client_info(clients,client);
    const uint64_t client_deadline=observed.deadline_ms;
    if(task->deadline_ms) check_equal(task->deadline_ms,client_deadline);
    if(lifetime==OBJECT_LIFETIME_REGRANT || lifetime==OBJECT_LIFETIME_DEADLINE) {
        /* Request delivered, both reverse owners reclaimed. The original
         * response is not yet admitted. Test the real local lifetime,
         * without changing a timestamp or injecting a fake terminal. */
        int expected=lifetime==OBJECT_LIFETIME_REGRANT?MESH_ERR_UNAUTHORIZED:MESH_ERR_TIMEOUT;
        if(lifetime==OBJECT_LIFETIME_REGRANT) {
            for(size_t i=0;i<2u;++i) {
                size_t owner=i?2u:0u;
                uint64_t old=grants[i];
                check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],old));
                check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&claim,backend,&grants[i]));
                check_true(old!=grants[i]);
            }
            mesh_stream_transport_config_v1_t config={0};
            check_equal(MESH_ERR_UNAUTHORIZED,m3_chunk_pull_registry_begin_response_v1(pull_receiver,handle,&config));
            check_equal(M3_CHUNK_SENDER_EMPTY,object_pull_info(pull_receiver,handle).sender_state);
            check_equal(MESH_ERR_UNAUTHORIZED,object_pull_progress(pull_receiver,handle));
        } else {
            while(monotonic_ms()<client_deadline) pump_access(f,access);
            check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_cancel_v1(pull_receiver,handle));
            check_equal(MESH_ERR_CLOSED,object_pull_progress(pull_receiver,handle));
        }
        check_equal(M3_CHUNK_PULL_SERVER_DONE,object_pull_info(pull_receiver,handle).state);
        check_equal(MESH_OK,m3_chunk_pull_registry_release_v1(pull_receiver,handle));
        check_equal(expected,object_client_progress(clients,client));
        observed=object_client_info(clients,client);
        check_equal(M3_OBJECT_PULL_DONE,observed.state);
        check_equal(M3_OBJECT_TRANSFER_DELIVERY_FAILED,observed.task_result);
        check_equal(expected,task->delivery_result);
        check_equal(expected,object_client_progress(clients,client));
        check_equal(0u,observed.accepted);
        check_equal(0u,observed.committed_at_ms);
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
        check_equal(MESH_OK,m3_object_pull_client_registry_release_v1(clients,client));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[0],grants[0]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[2],grants[1]));
        return expected;
    }
    /* Use the decoded request, not the scheduler's original mailbox, to
     * start the source-side response. The destination retains its own key. */
    uint64_t policies[2]={0};
    for(size_t i=0;i<2u;++i)
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[i?2u:0u],management,
            backend,monotonic_ms()+60000u,&policies[i]));
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[2],management->initiator_node_id));
    mesh_stream_transport_config_v1_t sender={0};
    memcpy(sender.receiver.stream_id,msg.stream_id,MESH_STREAM_ID_SIZE); sender.receiver.stream_epoch=epoch;
    sender.receiver.max_frame_size=1024u; sender.receiver.max_total_size=length;
    sender.receiver.initial_receive_window=first; sender.receiver.max_receive_window=first;
    sender.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    sender.window_update_threshold=1u;
    /* Keep the transport alive past the shorter application deadline in
     * the late-CLOSE case; do not modify either clock or deadline. */
    sender.receive_timeout_ms=late_close?20000u:5000u; sender.send_high_watermark=1024u;
    check_equal(MESH_OK,m3_object_pull_client_registry_begin_response_v1(clients,client,&sender));
    /* Response configuration is a policy template: the source owner
     * binds it to the actual verified wire request, not local test data. */
    mesh_stream_transport_config_v1_t response_template=sender;
    memset(response_template.receiver.stream_id,0,MESH_STREAM_ID_SIZE);
    response_template.receiver.stream_epoch=0u;
    response_template.receiver.max_total_size=0u;
    check_equal(MESH_OK,m3_chunk_pull_registry_begin_response_v1(pull_receiver,handle,&response_template));
    check_equal(MESH_ERR_CONFLICT,m3_chunk_pull_registry_begin_response_v1(pull_receiver,handle,&response_template));
    m3_chunk_pull_info_v1_t driver=object_pull_info(pull_receiver,handle);
    check_equal(M3_CHUNK_PULL_SERVER_RESPONDING,object_pull_info(pull_receiver,handle).state);
    check_equal(M3_CHUNK_SENDER_ACQUIRING,driver.sender_state);
    check_equal(source_result,driver.storage_result);
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_release_v1(pull_receiver,handle));
    int terminal=MESH_ERR_BUSY,client_terminal=MESH_ERR_BUSY,cancelled=0,local_cancelled=0;
    int interrupted_at_end=0,close_rejected_by_callback=0;
    int storage_armed=0;
    uint64_t deadline=late_close?client_deadline+5000u:monotonic_ms()+5000u;
    while((terminal==MESH_ERR_BUSY || client_terminal==MESH_ERR_BUSY) && monotonic_ms()<deadline) {
        pump_access(f,access);
        driver=object_pull_info(pull_receiver,handle);
        observed=object_client_info(clients,client);
#if defined(__linux__)
        if(storage_failure && !storage_armed && driver.sender_state==M3_CHUNK_SENDER_STREAMING) {
            mesh_transport_endpoint_info_v1_t info=routed_stream_info(endpoints[0],driver.response_endpoint);
            if(!info.pending && info.sender_state==MESH_STREAM_SESSION_END_RECEIVED &&
               observed.response_state==M3_CHUNK_STREAM_END) {
                check_true(observed.accepted);
                check_equal(length,info.sent_offset);
                check_equal(length,observed.response_received);
                check_equal(0u,observed.created);
                check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(
                    destination,cid,0u,0u,NULL,&got));
                arm_object_sync_fault(destination,cid,storage_unknown);
                storage_armed=1;
            }
        }
#endif
        if(interrupted && !interrupted_at_end && driver.sender_state==M3_CHUNK_SENDER_STREAMING) {
            mesh_transport_endpoint_info_v1_t info=routed_stream_info(endpoints[0],driver.response_endpoint);
            if(!info.pending && info.sender_state==MESH_STREAM_SESSION_END_RECEIVED &&
               observed.response_state==M3_CHUNK_STREAM_END) {
                check_true(observed.accepted);
                check_equal(length,info.sent_offset);
                check_equal(length,observed.response_received);
                check_equal(0u,observed.created);
                check_equal(0u,observed.committed_at_ms);
                check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(
                    destination,cid,0u,0u,NULL,&got));
                check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_release_v1(clients,client));
                check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_destroy_v1(task));
                if(end_regrant) {
                    /* Both endpoints have received the original ticket and
                     * transferred the full payload. Replacement grants
                     * must not permit the original CLOSE to be admitted. */
                    for(size_t i=0;i<2u;++i) {
                        size_t owner=i?2u:0u;
                        uint64_t old=grants[i];
                        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],old));
                        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&claim,backend,&grants[i]));
                        check_true(old!=grants[i]);
                        check_equal(grants[i],mesh_service_authority_authorize_v1(auth[owner],&claim));
                    }
                    /* Direct typed operation must reject the original
                     * endpoint before a new CLOSE can enter the wire. */
                    check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_endpoint_finish_v1(
                        endpoints[0],driver.response_endpoint,0u));
                } else {
                    check_true(monotonic_ms()<client_deadline);
                    /* Progress the real Fabric and Access owners without
                     * progressing the Object client or source sender.
                     * Deliver a real authenticated CLOSE after the local
                     * application deadline, with the original grant live. */
                    while(monotonic_ms()<client_deadline) pump_access(f,access);
                    check_equal(grants[0],mesh_service_authority_authorize_v1(auth[0],&claim));
                    check_equal(grants[1],mesh_service_authority_authorize_v1(auth[2],&claim));
                    check_equal(MESH_TRANSPORT_SECURE_READY,
                        routed_stream_info(endpoints[0],driver.response_endpoint).secure_state);
                    check_equal(MESH_TRANSPORT_SECURE_READY,
                        routed_stream_info(endpoints[2],observed.response_endpoint).secure_state);
                    check_equal(MESH_ERR_BUSY,object_pull_progress(pull_receiver,handle));
                    while(observed.response_state==M3_CHUNK_STREAM_END && monotonic_ms()<deadline) {
                        pump_access(f,access);
                        observed=object_client_info(clients,client);
                    }
                    check_equal(M3_CHUNK_STREAM_FAILED,observed.response_state);
                    /* Query the expected error terminal directly. The
                     * success-only routed_stream_info helper deliberately
                     * asserts MESH_OK on the endpoint's result. */
                    mesh_transport_endpoint_info_v1_t rejected={0};
                    check_equal(MESH_OK,mesh_transport_endpoint_query_v1(
                        endpoints[2],observed.response_endpoint,&rejected));
                    check_equal(MESH_TRANSPORT_SECURE_CLOSED,rejected.secure_state);
                    check_equal(MESH_ERR_NETWORK,rejected.result);
                    check_equal(MESH_ERR_TIMEOUT,rejected.receiver.last_application_result);
                    check_equal(0,observed.abort_result);
                    close_rejected_by_callback=1;
                }
                interrupted_at_end=1;
            }
        }
        /* Preserve the original real peer CANCEL gate. The local client
         * observes it and cancels the Object task before terminal handoff. */
        if(cancel && !cancelled && driver.sender_state==M3_CHUNK_SENDER_STREAMING) {
            mesh_transport_endpoint_info_v1_t info=routed_stream_info(endpoints[0],driver.response_endpoint);
            if(!info.pending && info.sent_offset==first && info.send_limit==length) {
                check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_cancel_v1(pull_receiver,handle));
                cancelled=1;
            }
        }
        if(cancel && !local_cancelled && observed.response_state==M3_CHUNK_STREAM_CANCELLED) {
            check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_cancel_v1(clients,client));
            check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_destroy_v1(task));
            check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_release_v1(clients,client));
            local_cancelled=1;
        }
        if(client_terminal==MESH_ERR_BUSY) {
            client_terminal=object_client_progress(clients,client);
            check_true(client_terminal==MESH_ERR_BUSY || client_terminal==expected_result);
        }
        if(terminal==MESH_ERR_BUSY) {
            terminal=object_pull_progress(pull_receiver,handle);
            driver=object_pull_info(pull_receiver,handle);
            if(late_close || storage_failure) {
                /* A Record ACK may precede application rejection. Only
                 * DONE is a terminal here; it cannot prove a CAS commit. */
                check_true(terminal==MESH_ERR_BUSY || driver.sender_state==M3_CHUNK_SENDER_DONE);
            } else check_true(terminal==MESH_ERR_BUSY || terminal==expected_result);
        }
    }
    driver=object_pull_info(pull_receiver,handle);
    observed=object_client_info(clients,client);
    if(!late_close && !storage_failure) check_equal(expected_result,terminal);
    check_equal(expected_result,client_terminal);
    check_equal(M3_CHUNK_SENDER_DONE,driver.sender_state);
    check_equal(M3_CHUNK_PULL_SERVER_DONE,object_pull_info(pull_receiver,handle).state);
    check_equal(terminal,object_pull_progress(pull_receiver,handle));
    check_equal(M3_OBJECT_PULL_DONE,observed.state);
    check_equal(storage_failure?M3_OBJECT_TRANSFER_STORAGE_FAILED:
        late_close && task->deadline_ms?M3_OBJECT_TRANSFER_TIMEOUT:
        interrupted || source_result!=M3_CHUNK_STORE_OK?M3_OBJECT_TRANSFER_DELIVERY_FAILED:
        cancel?M3_OBJECT_TRANSFER_CANCELLED:M3_OBJECT_TRANSFER_OK,observed.task_result);
    check_equal(expected_storage,task->storage_result);
    check_equal(source_result!=M3_CHUNK_STORE_OK?0u:cancel?first:length,driver.sent_offset);
    check_equal(cancel,cancelled);
    check_equal(cancel,local_cancelled);
    check_equal(interrupted,interrupted_at_end);
    check_equal(late_close,close_rejected_by_callback);
    check_equal(storage_failure,storage_armed);
    if(storage_failure) {
#if defined(__linux__)
        object_sync_fault.armed=0;
        check_equal(1,object_sync_fault.hits);
        check_equal(storage_unknown,object_sync_fault.published_at_fault);
        if(!storage_unknown) {
            struct stat staging;
            check_equal(-1,stat(object_sync_fault.hit_path,&staging));
            check_equal(ENOENT,errno);
        }
#endif
        check_equal(M3_CHUNK_STREAM_FAILED,observed.response_state);
        check_equal(expected_storage,observed.storage_result);
        check_equal(length,observed.response_received);
        check_equal(0u,observed.created);
        check_equal(0u,observed.committed_at_ms);
        check_equal(0u,driver.source_failure_sent);
        m3_chunk_receipt_v1_t receipt={0};
        check_equal(MESH_ERR_CLOSED,m3_object_pull_client_registry_receipt_v1(clients,client,
            publisher->signer.private_key,&receipt));
        check_equal(storage_unknown?1u:0u,destination->faulted);
        check_equal(storage_unknown?M3_CHUNK_STORE_COMMIT_UNKNOWN:M3_CHUNK_STORE_NOT_FOUND,
            m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
        check_equal(0u,got);
        check_equal(expected_result,task->delivery_result);
        check_equal(expected_result,object_client_progress(clients,client));
    } else if(interrupted) {
        check_equal(length,observed.response_received);
        check_equal(0u,observed.created);
        check_equal(0u,observed.committed_at_ms);
        check_true(observed.response_state!=M3_CHUNK_STREAM_COMMITTED);
        check_equal(0u,driver.source_failure_sent);
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
        check_equal(0u,got);
        check_equal(expected_result,task->delivery_result);
        check_equal(expected_result,object_client_progress(clients,client));
    } else if(source_result!=M3_CHUNK_STORE_OK) {
        const uint16_t reason=source_result==M3_CHUNK_STORE_NOT_FOUND?
            M3_CHUNK_CANCEL_SOURCE_NOT_FOUND:M3_CHUNK_CANCEL_SOURCE_INTEGRITY;
        check_equal(1u,driver.source_failure_sent);
        check_equal(reason,driver.source_failure_reason);
        check_equal(reason,observed.cancel_reason);
        check_equal(M3_CHUNK_STREAM_CANCELLED,observed.response_state);
        check_equal(0u,observed.response_received);
        check_equal(0u,observed.created);
        check_equal(0u,observed.committed_at_ms);
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
        check_equal(0u,got);
    } else if(cancel) {
        check_equal(0u,driver.source_failure_sent);
        check_equal(M3_CHUNK_STREAM_CANCELLED,observed.response_state);
        check_equal(first,observed.response_received);
        check_equal(0u,observed.created);
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,cid,0u,0u,NULL,&got));
    } else {
        check_equal(M3_CHUNK_STREAM_COMMITTED,observed.response_state);
        check_equal(M3_CHUNK_STORE_OK,observed.storage_result);
        check_equal(1u,observed.created);
        check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(destination,cid,0u,length,verified,&got));
        check_equal(length,got); check_equal(bytes,verified,length);
    }
    check_equal(MESH_OK,m3_object_pull_client_registry_release_v1(clients,client));
    check_equal(MESH_OK,m3_chunk_pull_registry_release_v1(pull_receiver,handle));
    reclaim_access_peer(f,access,0u,management->responder_node_id);
    reclaim_access_peer(f,access,2u,management->initiator_node_id);
    for(size_t i=0;i<2u;++i)
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[i?2u:0u],policies[i]));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[0],grants[0]));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[2],grants[1]));
    return client_terminal;
}
/* The scheduler exposes one pending CID before any Access admission. */
static m3_chunk_cid_v1_t pending_object_cid(const m3_object_transfer_v1_t *task) {
    m3_chunk_cid_v1_t cid={0};
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_pending_v1(task,&cid));
    return cid;
}
static m3_object_transfer_result_t named_read_progress(m3_object_named_read_v1_t *read) {
    m3_object_transfer_result_t result=M3_OBJECT_TRANSFER_INVALID_STATE;
    check_equal(MESH_OK,m3_object_named_read_progress_v1(read,&result));
    return result;
}

static void take_named_read_snapshot(m3_object_named_read_v1_t *read,
    const uint8_t *expected,size_t size,m3_object_snapshot_v1_t *snapshot) {
    check_equal(M3_OBJECT_TRANSFER_OK,named_read_progress(read));
    check_true(!read->pull.registry);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_named_read_take_v1(read,snapshot));
    m3_object_snapshot_v1_t repeated={0};
    check_equal(M3_OBJECT_TRANSFER_INVALID_STATE,m3_object_named_read_take_v1(read,&repeated));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_named_read_destroy_v1(read));
    check_equal(size,snapshot->size);
    check_equal(expected,snapshot->bytes,size);
}

static void qualify_concurrent_pull_requests(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_service_authority_v1_t *auth[3],mesh_mgmt_association_registry_t *registries[3],
    mesh_mgmt_service_publisher_v1_t *publisher,mesh_mgmt_service_publisher_v1_t *pull_publisher,
    m3_chunk_pull_registry_v1_t *registry,m3_object_pull_client_registry_v1_t *clients,
    m3_chunk_store_v1_t *source,m3_chunk_store_v1_t *destination,
    const mesh_service_claim_v1_t *base,const mesh_stream_mgmt_ticket_request_v1_t *original,
    const mesh_service_claim_v1_t *management) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    uint8_t bytes[1200];
    size_t got=0u;
    m3_chunk_cid_v1_t cid={0},manifest={0};
    for(size_t i=0;i<sizeof(bytes);++i) bytes[i]=(uint8_t)((i*13u+137u)%251u);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(bytes,sizeof(bytes),&cid));
    static const uint8_t bucket[]="objects",key[]="mesh-pull";
    static const char target[]="/objects/mesh-pull";
    const m3_namespace_lookup_request_v1_t lookup={.tenant_id={1u},.bucket=bucket,
        .bucket_size=sizeof(bucket)-1u,.object_key=key,.object_key_size=sizeof(key)-1u,
        .require_linearizable=1u};
    const m3_sigv4_credential_v1_t reader={
        .access_key="m3-routed-test",.region="us-east-1",.service="s3",.secret_key={0x37u}};
    m3_gateway_chttp_config_v1_t gateway_config={.host="127.0.0.1",.tls=&GATEWAY_TEST_SERVER_TLS,
        .read_credential=&reader,.max_object_bytes=sizeof(bytes),.read_timeout_ms=30000u,
        .mesh_read_owner_generation=1u};
    memcpy(gateway_config.tenant_id,lookup.tenant_id,sizeof(lookup.tenant_id));
    gateway_pull_namespace ns={0};
    gateway_pull_publish(&ns,source,&gateway_config,&lookup,target,bytes,sizeof(bytes),&manifest);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(source,&manifest,0u,0u,NULL,&got));
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,&manifest,0u,0u,NULL,&got));
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,&cid,0u,0u,NULL,&got));
    const m3_namespace_lookup_adapter_v1_t adapter=m3_namespace_local_store_adapter_v1(&ns.names);
    gateway_pull_policy selection={.expected=cid,.result=MESH_ERR_BUSY};
    m3_gateway_chttp_pull_reader_v1_t routed={.lookup=ns.lookup,.clients=clients,.destination=destination,
        .select=gateway_test_select_pull,.context=&selection};
    m3_gateway_chttp_v1_t gateway={0};
    check_equal(SALTS_OK,m3_gateway_chttp_start_v1(&gateway,&gateway_config));
    gateway_http_job http={.request={.method=CHTTP_METHOD_GET,.target=target,.signed_target=target,
        .payload_hash=EMPTY_PAYLOAD_SHA256},.max_response_bytes=sizeof(bytes),.timeout_ms=35000u};
    check_equal(SALTS_OK,m3_gateway_chttp_port_v1(&gateway,&http.port));
    gateway_http_job_run(&http);
    check_equal(SALTS_OK,http.result);
    check_equal(SALTS_OK,http.close_result);
    check_equal(403u,http.response.status_code);
    chttp_response_destroy(&http.response);
    check_equal(SALTS_ENOENT,m3_gateway_chttp_poll_pull_read_v1(&gateway,&routed));
    http.request.credential=&reader;
    sync_thread_t http_worker={0};
    check_equal(0,sync_thread_create(&http_worker,gateway_http_job_run,&http));
    gateway_pull_wait_for_policy(&gateway,&routed,&ns,&selection);
    selection.result=MESH_ERR_UNAUTHORIZED;
    check_equal(SALTS_OK,m3_gateway_chttp_poll_pull_read_v1(&gateway,&routed));
    check_equal(0,sync_thread_join(&http_worker));
    sync_thread_destroy(&http_worker);
    check_equal(SALTS_OK,http.result);
    check_equal(503u,http.response.status_code);
    chttp_response_destroy(&http.response);
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,&cid,0u,0u,NULL,&got));
    selection.calls=0u;
    selection.result=MESH_ERR_BUSY;
    check_equal(0,sync_thread_create(&http_worker,gateway_http_job_run,&http));
    gateway_pull_wait_for_policy(&gateway,&routed,&ns,&selection);
    const m3_gateway_mesh_read_work_v1_t work=routed.work;
    check_equal(sizeof(bytes),work.max_bytes);
    check_equal(lookup.tenant_id,work.name.tenant_id,sizeof(lookup.tenant_id));
    check_equal(lookup.bucket_size,work.name.bucket_size);
    check_equal(bucket,work.name.bucket,lookup.bucket_size);
    check_equal(lookup.object_key_size,work.name.object_key_size);
    check_equal(key,work.name.object_key,lookup.object_key_size);

    mesh_service_claim_v1_t data=*base,pull[3];
    check_equal(MESH_OK,m3_chunk_stream_scope_v1(&data.service,&cid));
    uint64_t data_grant[2]={0},pull_grant[2][2]={{0}},policy[2]={0};
    for(size_t i=0;i<2u;++i)
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[i?2u:0u],&data,backend,&data_grant[i]));
    mesh_stream_mgmt_ticket_request_v1_t ticket[3]={{0}};
    mesh_stream_transport_config_v1_t config[3]={{0}};
    m3_chunk_pull_request_v1_t request[3]={{0}};
    m3_chunk_pull_handle_v1_t handle[3]={{0}},duplicate={0};
    m3_object_pull_client_handle_v1_t client[3]={{0}};
    m3_gateway_chttp_v1_t closing_gateway={0};
    check_equal(SALTS_OK,m3_gateway_chttp_start_v1(&closing_gateway,&gateway_config));
    gateway_http_job closing_http={.request={.method=CHTTP_METHOD_GET,.target=target,.signed_target=target,
        .credential=&reader,.payload_hash=EMPTY_PAYLOAD_SHA256},.max_response_bytes=sizeof(bytes),.timeout_ms=35000u};
    check_equal(SALTS_OK,m3_gateway_chttp_port_v1(&closing_gateway,&closing_http.port));
    gateway_pull_policy closing_policy={.expected=cid,.result=MESH_ERR_BUSY};
    m3_gateway_chttp_pull_reader_v1_t closing_reader={.lookup=ns.lookup,.clients=clients,.destination=destination,
        .select=gateway_test_select_pull,.context=&closing_policy};
    sync_thread_t closing_worker;
    check_equal(0,sync_thread_create(&closing_worker,gateway_http_job_run,&closing_http));
    gateway_pull_wait_for_policy(&closing_gateway,&closing_reader,&ns,&closing_policy);
    m3_object_named_read_v1_t native={0};
    m3_object_named_read_v1_t *reads[3]={&routed.read,&native,&closing_reader.read};
    mesh_service_stream_key_v1_t incoming[3];
    const uint64_t read_deadline=work.deadline_ms;
    check_equal(M3_NAMESPACE_LOOKUP_OK,m3_object_named_read_start_v1(&native,clients,
        destination,&adapter,&lookup,work.max_bytes,read_deadline));
    check_equal(M3_OBJECT_TRANSFER_SCANNING,native.transfer.state);
    check_equal(M3_OBJECT_TRANSFER_BUSY,named_read_progress(&native));
    for(size_t i=0;i<3u;++i) {
        check_equal(manifest.digest,reads[i]->transfer.manifest_cid.digest,sizeof(manifest.digest));
        request[i].cid=pending_object_cid(&reads[i]->transfer);
        check_equal(cid.digest,request[i].cid.digest,sizeof(cid.digest));
        request[i].delivery=*original;
        request[i].delivery.service=data.service;
        request[i].delivery.stream_epoch=16u+i;
        check_equal(MESH_OK,m3_chunk_pull_claim_v1(&data,&request[i],&pull[i]));
        ticket[i]=request[i].delivery; ticket[i].service=pull[i].service;
        ticket[i].stream_id[0]^=0x40u; ticket[i].ttl_ms=15000u;
        incoming[i]=routed_control_key(&ticket[i]);
        memcpy(config[i].receiver.stream_id,ticket[i].stream_id,MESH_STREAM_ID_SIZE);
        config[i].receiver.stream_epoch=ticket[i].stream_epoch;
        config[i].receiver.max_frame_size=1024u; config[i].receiver.max_total_size=M3_CHUNK_PULL_WIRE_SIZE;
        config[i].receiver.initial_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
        config[i].receiver.max_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
        config[i].receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
        config[i].window_update_threshold=1u; config[i].receive_timeout_ms=5000u;
        config[i].send_high_watermark=1024u;
        if(i<2u) {
            for(size_t j=0;j<2u;++j)
                check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[j?2u:0u],&pull[i],backend,&pull_grant[i][j]));
            check_equal(MESH_OK,m3_chunk_pull_registry_admit_v1(registry,&data,&request[i],&ticket[i],
                &config[i],monotonic_ms()+30000u,&handle[i]));
        }
    }
    gateway_pull_tombstone(&ns,&lookup);
    m3_object_transfer_v1_t tombstoned={0};
    check_equal(M3_NAMESPACE_LOOKUP_OK,m3_object_transfer_start_named_v1(&tombstoned,destination,
        &adapter,&lookup,sizeof(bytes),monotonic_ms()+5000u));
    check_equal(M3_OBJECT_TRANSFER_LOOKUP_FAILED,m3_object_transfer_progress_v1(&tombstoned));
    check_equal(M3_NAMESPACE_LOOKUP_NOT_FOUND,tombstoned.lookup_result);
    check_equal(0u,tombstoned.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&tombstoned));
    check_equal(MESH_ERR_ALREADY_EXISTS,m3_chunk_pull_registry_admit_v1(registry,&data,&request[0],
        &ticket[0],&config[0],monotonic_ms()+30000u,&duplicate));
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,m3_chunk_pull_registry_admit_v1(registry,&data,&request[2],
        &ticket[2],&config[2],monotonic_ms()+30000u,&handle[2]));
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_destroy_v1(registry));
    mesh_service_claim_v1_t reverse_management=pull[0]; reverse_management.service=management->service;
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[i?2u:0u],
            &reverse_management,backend,monotonic_ms()+60000u,&policy[i]));
        publish_pull_scope(f,access,pull_publisher,&pull[i]);
    }
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[0],pull[0].initiator_node_id));
    const uint64_t phase_deadline[2]={read_deadline-5000u,read_deadline+5000u};
    for(size_t i=0;i<2u;++i) {
        if(i==0u) {
            selection.plan=(m3_gateway_pull_plan_v1_t){.data_claim=data,.request=request[i],
                .ticket=ticket[i],.stream=config[i],.deadline_ms=phase_deadline[i]};
            selection.result=MESH_OK;
            check_equal(SALTS_EBUSY,m3_gateway_chttp_poll_pull_read_v1(&gateway,&routed));
            check_equal(2u,selection.calls);
        } else {
            check_equal(MESH_OK,m3_object_named_read_start_pull_v1(reads[i],
                &data,&request[i],&ticket[i],&config[i],phase_deadline[i]));
        }
        client[i]=reads[i]->pull;
        check_equal(i?read_deadline:phase_deadline[i],object_client_info(clients,client[i]).deadline_ms);
        check_equal(MESH_ERR_BUSY,m3_object_named_read_start_pull_v1(reads[i],
            &data,&request[i],&ticket[i],&config[i],phase_deadline[i]));
        check_equal(client[i].generation,reads[i]->pull.generation);
    }
    mesh_stream_mgmt_ticket_request_v1_t alternate=ticket[0];
    mesh_stream_transport_config_v1_t alternate_config=config[0];
    alternate.stream_id[1]^=0x80u;
    memcpy(alternate_config.receiver.stream_id,alternate.stream_id,MESH_STREAM_ID_SIZE);
    check_equal(MESH_ERR_ALREADY_EXISTS,m3_object_named_read_start_pull_v1(reads[2],
        &data,&request[0],&alternate,&alternate_config,monotonic_ms()+30000u));
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,m3_object_named_read_start_pull_v1(reads[2],
        &data,&request[2],&ticket[2],&config[2],monotonic_ms()+30000u));
    check_equal(0u,reads[2]->pull.generation);
    check_equal(M3_OBJECT_TRANSFER_NEED_REQUEST,reads[2]->transfer.state);
    check_equal(0u,reads[2]->transfer.admitted_count);
    mesh_service_access_info_v1_t absent={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[2],&incoming[2],&absent));
    check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_destroy_v1(clients));

    /* Hold both request senders until both original incoming endpoints
     * have been accepted. One client registry step takes both acquisitions. */
    uint64_t deadline=monotonic_ms()+5000u;
    int ready=0;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
        ready=1;
        for(size_t i=0;i<2u;++i) {
            if(access_info(access[2],&incoming[i]).state!=MESH_SERVICE_ACCESS_AVAILABLE ||
               !object_pull_info(registry,handle[i]).accepted) ready=0;
        }
        if(ready) break;
    }
    check_true(ready);
    check_equal(MESH_OK,m3_object_pull_client_registry_progress_v1(clients));
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[2],&incoming[i],&absent));
        check_equal(0u,object_client_info(clients,client[i]).request_sent);
        check_equal(0u,object_pull_info(registry,handle[i]).request_received);
        check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_release_v1(clients,client[i]));
        if(i==0u) check_equal(SALTS_EBUSY,m3_gateway_chttp_poll_pull_read_v1(&gateway,&routed));
        else check_equal(M3_OBJECT_TRANSFER_BUSY,named_read_progress(reads[i]));
        check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_named_read_destroy_v1(reads[i]));
    }
    deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
        check_equal(MESH_OK,m3_object_pull_client_registry_progress_v1(clients));
        ready=1;
        for(size_t i=0;i<2u;++i) {
            if(object_client_info(clients,client[i]).state!=M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY ||
               object_pull_info(registry,handle[i]).state!=M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY) ready=0;
        }
        if(ready) break;
    }
    check_true(ready);
    for(size_t i=0;i<2u;++i) {
        m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle[i]);
        check_equal(M3_CHUNK_PULL_WIRE_SIZE,info.request_received);
        check_equal(request[i].delivery.stream_epoch,info.request.delivery.stream_epoch);
    }
    reclaim_access_peer(f,access,0u,pull[0].initiator_node_id);
    reclaim_access_peer(f,access,2u,pull[0].responder_node_id);
    for(size_t i=0;i<2u;++i) {
        const size_t owner=i?2u:0u;
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[owner],policy[i]));
        for(size_t j=0;j<2u;++j)
            check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],pull_grant[j][i]));
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[owner],management,
            backend,monotonic_ms()+60000u,&policy[i]));
    }
    publish_access_scope(f,publisher,&data,0);
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[2],management->initiator_node_id));
    mesh_service_stream_key_v1_t outgoing[2];
    for(size_t i=0;i<2u;++i) {
        mesh_stream_transport_config_v1_t response=config[i];
        outgoing[i]=routed_control_key(&request[i].delivery);
        memcpy(response.receiver.stream_id,outgoing[i].stream_id,MESH_STREAM_ID_SIZE);
        response.receiver.stream_epoch=outgoing[i].stream_epoch;
        response.receiver.max_total_size=cid.size;
        response.receiver.initial_receive_window=cid.size/2u;
        response.receiver.max_receive_window=cid.size/2u;
        check_equal(MESH_OK,m3_object_pull_client_registry_begin_response_v1(clients,client[i],&response));
        check_equal(MESH_OK,m3_chunk_pull_registry_begin_response_v1(registry,handle[i],&response));
    }
    mesh_stream_bind_claims_v1_t wrong={.service=data.service,
        .stream_epoch=outgoing[0].stream_epoch,.admission_generation=outgoing[0].admission_generation};
    memcpy(wrong.mesh_id_hash,data.mesh_id_hash,sizeof(wrong.mesh_id_hash));
    memcpy(wrong.initiator_node_id,data.responder_node_id,sizeof(wrong.initiator_node_id));
    memcpy(wrong.initiator_principal_key,data.initiator_principal_key,sizeof(wrong.initiator_principal_key));
    memcpy(wrong.responder_node_id,data.responder_node_id,sizeof(wrong.responder_node_id));
    memcpy(wrong.responder_principal_key,data.responder_principal_key,sizeof(wrong.responder_principal_key));
    memcpy(wrong.stream_id,outgoing[0].stream_id,sizeof(wrong.stream_id));
    mesh_stream_transport_config_v1_t rejected_config={0};
    mesh_stream_transport_event_fn rejected_event=NULL;
    void *rejected_context=NULL;
    check_equal(MESH_ERR_UNAUTHORIZED,m3_object_pull_client_registry_select_receiver_v1(
        clients,&wrong,&rejected_config,&rejected_event,&rejected_context));
    memcpy(wrong.initiator_node_id,data.initiator_node_id,sizeof(wrong.initiator_node_id));
    ++wrong.admission_generation;
    check_equal(MESH_ERR_UNAUTHORIZED,m3_object_pull_client_registry_select_receiver_v1(
        clients,&wrong,&rejected_config,&rejected_event,&rejected_context));
    check_true(!rejected_event && !rejected_context);

    /* The CID, source and destination are identical. Both actual
     * response endpoints must be owned before either admits DATA. */
    deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_OK,m3_object_pull_client_registry_progress_v1(clients));
        ready=1;
        for(size_t i=0;i<2u;++i)
            if(access_info(access[0],&outgoing[i]).state!=MESH_SERVICE_ACCESS_AVAILABLE ||
               !object_client_info(clients,client[i]).accepted) ready=0;
        if(ready) break;
    }
    check_true(ready);
    check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
    for(size_t i=0;i<2u;++i) {
        check_equal(M3_CHUNK_SENDER_STREAMING,object_pull_info(registry,handle[i]).sender_state);
        check_equal(0u,object_pull_info(registry,handle[i]).sent_offset);
        check_equal(0u,object_client_info(clients,client[i]).response_received);
    }
    deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
        check_equal(MESH_OK,m3_object_pull_client_registry_progress_v1(clients));
        ready=1;
        for(size_t i=0;i<2u;++i)
            if(object_pull_info(registry,handle[i]).state!=M3_CHUNK_PULL_SERVER_DONE ||
               object_client_info(clients,client[i]).state!=M3_OBJECT_PULL_DONE) ready=0;
        if(ready) break;
    }
    check_true(ready);
    unsigned publications=0u;
    m3_chunk_receipt_v1_t receipts[2]={{0}};
    for(size_t i=0;i<2u;++i) {
        m3_object_pull_client_info_v1_t observed=object_client_info(clients,client[i]);
        check_equal(MESH_OK,object_pull_info(registry,handle[i]).result);
        check_equal(MESH_OK,observed.result);
        check_equal(M3_CHUNK_STREAM_COMMITTED,observed.response_state);
        check_equal(sizeof(bytes),observed.response_received);
        publications+=observed.created;
        check_equal(1u,reads[i]->transfer.admitted_count);
        check_equal(MESH_OK,m3_object_pull_client_registry_receipt_v1(
            clients,client[i],publisher->signer.private_key,&receipts[i]));
        check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_verify_v1(data.responder_principal_key,&receipts[i]));
        m3_object_snapshot_v1_t snapshot={0};
        check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_named_read_take_v1(reads[i],&snapshot));
        check_true(!snapshot.initialized && !snapshot.bytes);
        check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_named_read_destroy_v1(reads[i]));
    }
    check_equal(1u,publications);
    check_true(memcmp(receipts[0].request_id,receipts[1].request_id,sizeof(receipts[0].request_id))!=0);
    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(destination,&manifest,0u,0u,NULL,&got));

    /* A settled slot holds capacity until release. Reuse both original
     * slots with fresh generations, then cancel the third queued request. */
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,m3_object_named_read_start_pull_v1(reads[2],
        &data,&request[2],&ticket[2],&config[2],monotonic_ms()+30000u));
    check_equal(SALTS_OK,m3_gateway_chttp_poll_pull_read_v1(&gateway,&routed));
    check_equal(0u,routed.work.ticket.generation);
    check_true(!routed.read.pull.registry);
    check_equal(2u,selection.calls);
    check_equal(0,sync_thread_join(&http_worker));
    sync_thread_destroy(&http_worker);
    check_equal(SALTS_OK,http.result);
    check_equal(SALTS_OK,http.close_result);
    check_equal(200u,http.response.status_code);
    check_equal(sizeof(bytes),http.response.body_size);
    check_not_null(http.response.body);
    check_equal(bytes,http.response.body,sizeof(bytes));
    chttp_response_destroy(&http.response);
    check_equal(SALTS_OK,m3_gateway_chttp_close_v1(&gateway,GATEWAY_TEST_IO_TIMEOUT_MS));
    check_equal(MESH_OK,m3_chunk_pull_registry_release_v1(registry,handle[0]));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[0],&pull[2],backend,&pull_grant[0][0]));
    check_equal(MESH_OK,m3_chunk_pull_registry_admit_v1(registry,&data,&request[2],&ticket[2],
        &config[2],monotonic_ms()+30000u,&handle[2]));
    closing_policy.plan=(m3_gateway_pull_plan_v1_t){.data_claim=data,.request=request[2],
        .ticket=ticket[2],.stream=config[2],.deadline_ms=closing_reader.work.deadline_ms};
    closing_policy.result=MESH_OK;
    check_equal(SALTS_EBUSY,m3_gateway_chttp_poll_pull_read_v1(&closing_gateway,&closing_reader));
    client[2]=reads[2]->pull;
    check_equal(client[0].slot,client[2].slot);
    check_true(client[0].generation!=client[2].generation);
    m3_object_pull_client_info_v1_t stale_client={0};
    check_equal(MESH_ERR_STALE_EPOCH,m3_object_pull_client_registry_query_v1(clients,client[0],&stale_client));
    check_equal(MESH_ERR_STALE_EPOCH,m3_object_pull_client_registry_cancel_v1(clients,client[0]));
    check_equal(MESH_ERR_STALE_EPOCH,m3_object_pull_client_registry_release_v1(clients,client[0]));
    check_equal(handle[0].slot,handle[2].slot);
    check_true(handle[0].generation!=handle[2].generation);
    m3_chunk_pull_info_v1_t stale_source={0};
    check_equal(MESH_ERR_STALE_EPOCH,m3_chunk_pull_registry_query_v1(registry,handle[0],&stale_source));
    check_equal(MESH_ERR_STALE_EPOCH,m3_chunk_pull_registry_cancel_v1(registry,handle[0]));
    check_equal(MESH_ERR_STALE_EPOCH,m3_chunk_pull_registry_release_v1(registry,handle[0]));
    check_equal(SALTS_EBUSY,m3_gateway_chttp_close_v1(&closing_gateway,GATEWAY_TEST_IO_TIMEOUT_MS));
    check_equal(0,sync_thread_join(&closing_worker));
    sync_thread_destroy(&closing_worker);
    check_true(closing_http.result!=SALTS_OK || closing_http.response.status_code==503u);
    chttp_response_destroy(&closing_http.response);
    check_equal(SALTS_EBUSY,m3_gateway_chttp_poll_pull_read_v1(&closing_gateway,&closing_reader));
    check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_release_v1(clients,client[2]));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_named_read_destroy_v1(reads[2]));
    check_equal(MESH_ERR_CLOSED,object_client_progress(clients,client[2]));
    check_equal(M3_OBJECT_TRANSFER_CANCELLED,object_client_info(clients,client[2]).task_result);
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[2],&incoming[2],&absent));
    check_equal(MESH_OK,object_client_info(clients,client[1]).result);
    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_cancel_v1(registry,handle[2]));
    check_equal(MESH_ERR_CLOSED,object_pull_progress(registry,handle[2]));
    m3_object_snapshot_v1_t snapshot={0};
    take_named_read_snapshot(reads[1],bytes,sizeof(bytes),&snapshot);
    m3_object_snapshot_destroy_v1(&snapshot);
    check_equal(SALTS_ECANCELED,m3_gateway_chttp_poll_pull_read_v1(&closing_gateway,&closing_reader));
    check_true(!reads[2]->pull.registry);
    check_equal(SALTS_OK,m3_gateway_chttp_close_v1(&closing_gateway,GATEWAY_TEST_IO_TIMEOUT_MS));
#ifdef M3_GATEWAY_HAS_RAFT
    check_equal(SALTS_OK,m3_namespace_raft_adapter_close_v1(&ns.raft));
#endif
    m3_namespace_local_store_destroy_v1(&ns.names);
    for(size_t i=1u;i<3u;++i)
        check_equal(MESH_OK,m3_chunk_pull_registry_release_v1(registry,handle[i]));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[0],pull_grant[0][0]));
    reclaim_access_peer(f,access,0u,data.responder_node_id);
    reclaim_access_peer(f,access,2u,data.initiator_node_id);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[i?2u:0u],policy[i]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[i?2u:0u],data_grant[i]));
    }
}
typedef enum {
    OBJECT_PEERS_SUCCESS=0,
    OBJECT_PEERS_CANCEL,
    OBJECT_PEERS_REVOKE,
    OBJECT_PEERS_STORAGE_IO,
    OBJECT_PEERS_REMOTE_REPAIR
} object_peer_case_t;
typedef struct {
    m3_object_manifest_v2_t manifest;
    m3_object_manifest_placement_v1_t recorded[2], added[2];
    m3_repair_remote_v1_t repairs[2], at_target;
    m3_chunk_receipt_v1_t evidence;
    m3_object_manifest_placement_v1_t at_controller;
} remote_repair_fixture;

static void prepare_remote_repairs(remote_repair_fixture *fixture, const mesh_service_claim_v1_t data[2],
    const m3_chunk_pull_request_v1_t requests[2], const m3_chunk_cid_v1_t chunks[2],
    const uint8_t *bytes, size_t size, const uint8_t source_key[32]) {
    fixture->manifest = (m3_object_manifest_v2_t){.version = M3_OBJECT_MANIFEST_VERSION_2,
        .chunks = chunks, .chunk_count = 2u, .placements = fixture->recorded, .placement_count = 2u};
    check_equal(M3_CHUNK_STORE_OK, m3_chunk_cid_calculate_v1(bytes, size, &fixture->manifest.object_cid));
    for (size_t i = 0; i < 2u; ++i) {
        m3_chunk_receipt_v1_t source = {.cid = chunks[i], .issued_at_ms = realtime_ms()};
        source.request_id[0] = (uint8_t)(i + 1u);
        memcpy(source.store_node_id, data[i].initiator_node_id, sizeof(source.store_node_id));
        check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_sign_v1(source_key, &source));
        check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_verify_v1(data[i].initiator_principal_key, &source));
        fixture->recorded[i].chunk_index = (uint32_t)i;
        memcpy(fixture->recorded[i].store_node_id, source.store_node_id, sizeof(source.store_node_id));
        check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_digest_v1(&source, fixture->recorded[i].receipt_digest));
    }
    for (size_t i = 0; i < 2u; ++i) {
        const m3_repair_stores_v1_t stores = {.count = 2u,
            .node_ids = {data[i].initiator_node_id, data[i].responder_node_id}};
        const mesh_stream_bind_claims_v1_t acquisition = repair_acquisition(&data[i], &requests[i].delivery);
        m3_repair_action_v1_t actions[2];
        size_t count = 0u;
        check_equal(M3_REPAIR_OK, m3_repair_plan_targets_v1(&fixture->manifest, &stores, 2u, actions, 2u, &count));
        check_equal(2u, count);
        const m3_repair_action_v1_t action = actions[i];
        check_equal(i, action.chunk_index);
        check_equal(1u, action.target_store_index);
        const uint64_t ttl = requests[i].delivery.ttl_ms;
        m3_repair_remote_v1_t *repair = &fixture->repairs[i];
        m3_object_manifest_v2_t missing = fixture->manifest;
        missing.placement_count = 0u;
        check_equal(MESH_ERR_NOT_FOUND, m3_repair_remote_prepare_v1(&missing, &stores, 0u, action, &acquisition, ttl, repair));
        check_equal(MESH_ERR_UNAUTHORIZED, m3_repair_remote_prepare_v1(&fixture->manifest, &stores, 1u,
            action, &acquisition, ttl, repair));
        check_equal(MESH_ERR_UNAUTHORIZED, m3_repair_remote_prepare_v1(&fixture->manifest, &stores, 0u,
            actions[1u-i], &acquisition, ttl, repair));
        m3_object_manifest_placement_v1_t target = fixture->recorded[i];
        memcpy(target.store_node_id, data[i].responder_node_id, sizeof(target.store_node_id));
        missing.placement_count = 1u;
        missing.placements = &target;
        check_equal(MESH_ERR_ALREADY_EXISTS, m3_repair_remote_prepare_v1(&missing, &stores, 0u,
            action, &acquisition, ttl, repair));
        check_equal(MESH_OK, m3_repair_remote_prepare_v1(&fixture->manifest, &stores, 0u,
            action, &acquisition, ttl, repair));
    }
}

static void confirm_remote_repair(remote_repair_fixture *fixture, size_t i,
    m3_object_pull_client_registry_v1_t *clients, m3_object_pull_client_handle_v1_t client,
    const uint8_t target_key[32]) {
    const m3_repair_remote_v1_t *repair = &fixture->repairs[i];
    m3_chunk_receipt_v1_t receipt = {0};
    check_equal(MESH_OK, m3_object_pull_client_registry_receipt_v1(clients, client, target_key, &receipt));
    if (i==1u) fixture->evidence = receipt;
    m3_object_manifest_placement_v1_t *placement = &fixture->added[i];
    check_equal(M3_CHUNK_RECEIPT_OK, m3_repair_remote_placement_v1(repair, &receipt, 60000u, placement));
    check_equal(i, placement->chunk_index);
    check_equal(repair->data_claim.responder_node_id, placement->store_node_id, sizeof(placement->store_node_id));
    uint8_t digest[M3_CHUNK_RECEIPT_DIGEST_SIZE];
    check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_digest_v1(&receipt, digest));
    check_equal(digest, placement->receipt_digest, sizeof(digest));

    m3_object_manifest_placement_v1_t rejected;
    check_equal(M3_CHUNK_RECEIPT_INVALID_ARG, m3_repair_remote_placement_v1(repair, &receipt, 0u, &rejected));
    check_equal(M3_CHUNK_RECEIPT_AUTH_FAILED, m3_repair_remote_placement_v1(&fixture->repairs[1u-i],
        &receipt, 60000u, &rejected));
    receipt.issued_at_ms = 1u;
    check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_sign_v1(target_key, &receipt));
    check_equal(M3_CHUNK_RECEIPT_EXPIRED, m3_repair_remote_placement_v1(repair, &receipt, 60000u, &rejected));
    receipt.request_id[0] ^= 1u;
    check_equal(M3_CHUNK_RECEIPT_OK, m3_chunk_receipt_sign_v1(target_key, &receipt));
    check_equal(M3_CHUNK_RECEIPT_REQUEST_MISMATCH, m3_repair_remote_placement_v1(repair, &receipt, 60000u, &rejected));
    check_equal((uint8_t[32]){0}, rejected.receipt_digest, sizeof(rejected.receipt_digest));
}

static void reject_changed_repair_record(const m3_repair_control_receiver_v1_t *listener,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket, const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt) {
    m3_repair_control_receiver_v1_t rejected=*listener;
    mesh_stream_transport_config_v1_t selected={0};
    mesh_stream_transport_event_fn consume=NULL;
    void *context=NULL;
    mesh_stream_bind_claims_v1_t bind=repair_acquisition(&listener->claim,ticket);
    ++bind.admission_generation;
    check_equal(MESH_ERR_UNAUTHORIZED,m3_repair_control_select_v1(&rejected,&bind,&selected,&consume,&context));
    --bind.admission_generation;
    check_equal(MESH_OK,m3_repair_control_select_v1(&rejected,&bind,&selected,&consume,&context));
    uint8_t wire[M3_REPAIR_ASSIGN_SIZE];
    size_t length=0u;
    check_equal(MESH_OK,m3_repair_control_encode_v1(&listener->claim,repair,receipt,wire,&length));
    check_equal(listener->length,length);
    mesh_stream_receive_event_v1_t open={.frame={.type=MESH_STREAM_FRAME_OPEN},
        .open={.stream_class=MESH_STREAM_CLASS_BLOB,.total_size_known=1u,.total_size=length,
            .content_type_len=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u,.content_type=M3_CHUNK_STREAM_CONTENT_TYPE}};
    check_equal(MESH_OK,consume(context,&open));
    m3_repair_control_receiver_v1_t truncated=rejected;
    mesh_stream_receive_event_v1_t short_record={.frame={.type=MESH_STREAM_FRAME_DATA,.payload=wire,
        .payload_len=(uint32_t)(length-1u),.flags=MESH_STREAM_FLAG_END_STREAM}};
    check_equal(MESH_ERR_INVALID_ARG,consume(&truncated,&short_record));
    check_equal(M3_REPAIR_CONTROL_FAILED,truncated.state);
    m3_repair_control_receiver_v1_t cancelled=rejected;
    mesh_stream_receive_event_v1_t cancel={.frame={.type=MESH_STREAM_FRAME_CANCEL}};
    check_equal(MESH_OK,consume(&cancelled,&cancel));
    check_equal(MESH_ERR_CLOSED,cancelled.result);
    wire[receipt ? length-1u : 11u]^=1u; /* signature or assigned chunk index */
    mesh_stream_receive_event_v1_t data={.frame={.type=MESH_STREAM_FRAME_DATA,.payload=wire,
        .payload_len=(uint32_t)length,.flags=MESH_STREAM_FLAG_END_STREAM}};
    check_equal(MESH_OK,consume(context,&data));
    m3_repair_remote_v1_t assignment;
    m3_object_manifest_placement_v1_t placement;
    if (receipt) check_equal(MESH_ERR_BUSY,m3_repair_control_take_placement_v1(&rejected,&placement));
    else check_equal(MESH_ERR_BUSY,m3_repair_control_take_assignment_v1(&rejected,&assignment));
    mesh_stream_receive_event_v1_t close={.frame={.type=MESH_STREAM_FRAME_CLOSE}};
    check_equal(MESH_ERR_UNAUTHORIZED,consume(context,&close));
    if (receipt) check_equal(MESH_ERR_UNAUTHORIZED,m3_repair_control_take_placement_v1(&rejected,&placement));
    else check_equal(MESH_ERR_UNAUTHORIZED,m3_repair_control_take_assignment_v1(&rejected,&assignment));
}

/* C owns the namespace and B owns the destination CAS. Admission grants on
 * C and B are independent of their data grants with source A. */
static void transfer_repair_control(mesh_fabric_t *f[3], mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3], mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3], mesh_mgmt_service_publisher_v1_t *publishers[2],
    routed_service_sinks_t sinks[2], const mesh_service_scope_v1_t *management_scope,
    const mesh_stream_mgmt_ticket_request_v1_t *base, const mesh_stream_transport_config_v1_t *base_config,
    const mesh_service_claim_v1_t *controller_data, remote_repair_fixture *remote, int returning) {
    size_t from = returning ? 2u : 1u, to = returning ? 1u : 2u;
    const uint64_t cap = returning ? M3_REPAIR_EVIDENCE_CAPABILITY : M3_REPAIR_ASSIGN_CAPABILITY;
    const m3_repair_remote_v1_t *outgoing = returning ? &remote->at_target : &remote->repairs[1];
    mesh_service_claim_v1_t claim;
    check_equal(MESH_OK, m3_repair_control_claim_v1(outgoing, controller_data->responder_node_id,
        controller_data->responder_principal_key, cap, &claim));
    mesh_service_claim_v1_t management = claim;
    management.service = *management_scope;
    const mesh_delivery_backend_v1_t *backend = mesh_routing_delivery_backend_v1();
    uint64_t policies[3]={0}, grants[3]={0};
    for (size_t owner=1u; owner<=2u; ++owner) {
        check_equal(MESH_OK, mesh_mgmt_association_policy_install_v1(registries[owner], &management,
            backend, monotonic_ms()+60000u, &policies[owner]));
        check_equal(MESH_OK, mesh_service_authority_grant_v1(auth[owner], &claim, backend, &grants[owner]));
    }
    mesh_stream_mgmt_ticket_request_v1_t ticket = *base;
    ticket.service = claim.service;
    ticket.stream_id[0] ^= returning ? 0x39u : 0x38u;
    mesh_stream_transport_config_v1_t config = *base_config;
    memcpy(config.receiver.stream_id, ticket.stream_id, sizeof(ticket.stream_id));
    config.receiver.max_total_size = returning ? M3_CHUNK_RECEIPT_ENCODED_SIZE : M3_REPAIR_ASSIGN_SIZE;
    config.receiver.initial_receive_window = config.receiver.max_receive_window = config.receiver.max_total_size/2u;
    m3_repair_control_receiver_v1_t receiver={0};
    const uint64_t deadline = monotonic_ms()+20000u;
    if (!returning) {
        m3_repair_control_receiver_v1_t stale={0};
        check_equal(MESH_ERR_TIMEOUT, m3_repair_control_listen_v1(&stale,auth[to],&claim,grants[to],&config,
            ticket.admission_generation,monotonic_ms(),NULL,0u));
        check_equal(MESH_OK, m3_repair_control_listen_v1(&stale,auth[to],&claim,grants[to],&config,
            ticket.admission_generation,deadline,NULL,0u));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[to],grants[to]));
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[to],&claim,backend,&grants[to]));
        m3_repair_remote_v1_t none;
        check_equal(MESH_ERR_UNAUTHORIZED,m3_repair_control_take_assignment_v1(&stale,&none));
    }
    check_equal(MESH_OK, m3_repair_control_listen_v1(&receiver,auth[to],&claim,grants[to],&config,
        ticket.admission_generation,deadline,returning ? &remote->repairs[1] : NULL,returning ? 60000u : 0u));
    const m3_chunk_receipt_v1_t *receipt = returning ? &remote->evidence : NULL;
    reject_changed_repair_record(&receiver,&ticket,outgoing,receipt);
    sinks[to-1u].repair_control = &receiver;
    uint64_t published=0u;
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK, mesh_mgmt_service_publisher_publish_scoped_cached_v1(
        publishers[to-1u], &claim.service, &published));
    check_equal(MESH_OK, mesh_service_access_listen_v1(access[to],claim.initiator_node_id));
    m3_chunk_stream_sender_v1_t sender={0};
    check_equal(MESH_OK, m3_repair_control_start_v1(&sender,access[from],endpoints[from],auth[from],&claim,
        grants[from],outgoing,receipt,&ticket,&config));
    mesh_service_stream_key_v1_t key = routed_control_key(&ticket);
    mesh_transport_endpoint_handle_v1_t incoming={0};
    int sent=MESH_ERR_BUSY, accepted=MESH_ERR_BUSY;
    while (monotonic_ms()<deadline && (sent==MESH_ERR_BUSY || !incoming.registry ||
           receiver.state!=M3_REPAIR_CONTROL_READY)) {
        pump_access(f,access);
        if (!incoming.registry) {
            accepted=mesh_service_access_accept_v1(access[to],claim.initiator_node_id,&key,&incoming);
            check_true(accepted==MESH_OK || accepted==MESH_ERR_BUSY || accepted==MESH_ERR_NOT_FOUND);
        }
        sent=m3_chunk_stream_sender_progress_v1(&sender);
        if (sent!=MESH_ERR_BUSY) check_equal(sent,MESH_OK);
        if (receiver.state==M3_REPAIR_CONTROL_FAILED) check_equal(receiver.result,MESH_OK);
    }
    check_equal(MESH_OK,accepted);
    check_equal(MESH_OK,sent);
    check_equal(M3_REPAIR_CONTROL_READY,receiver.state);
    if (returning) {
        check_equal(MESH_OK, m3_repair_control_take_placement_v1(&receiver,&remote->at_controller));
        m3_object_manifest_placement_v1_t replay;
        check_equal(MESH_ERR_ALREADY_EXISTS,m3_repair_control_take_placement_v1(&receiver,&replay));
    } else {
        check_equal(MESH_OK, m3_repair_control_take_assignment_v1(&receiver,&remote->at_target));
        check_equal(1u,remote->at_target.chunk_index);
        check_equal(remote->repairs[1].request_id,remote->at_target.request_id,sizeof(uuid_t));
        m3_repair_remote_v1_t replay;
        check_equal(MESH_ERR_ALREADY_EXISTS,m3_repair_control_take_assignment_v1(&receiver,&replay));
    }
    int released=MESH_ERR_BUSY;
    while (released==MESH_ERR_BUSY && monotonic_ms()<deadline) {
        pump_access(f,access);
        released=mesh_transport_endpoint_release_v1(endpoints[to],incoming);
    }
    check_equal(MESH_OK,released);
    check_equal(MESH_OK,m3_chunk_stream_sender_destroy_v1(&sender));
    sinks[to-1u].repair_control=NULL;
    reclaim_access_peer(f,access,from,claim.responder_node_id);
    reclaim_access_peer(f,access,to,claim.initiator_node_id);
    for (size_t owner=1u; owner<=2u; ++owner) {
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[owner],policies[owner]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],grants[owner]));
    }
}

/* Two different certified peers, two independent local Object tasks,
 * one source registry. Reuse the real A-B-C Fabric: C is routed over B;
 * B is directly attached. The trusted owner explicitly changes each
 * directional management policy; Object never installs one. */
static void qualify_multi_peer_objects(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3],mesh_mgmt_service_publisher_v1_t *publishers[2],
    mesh_mgmt_service_publisher_v1_t *pull_publisher,m3_chunk_pull_registry_v1_t *registry,
    m3_object_pull_client_registry_v1_t clients[2],m3_chunk_store_v1_t *source,m3_chunk_store_v1_t *destination,
    const mesh_service_claim_v1_t *base,const mesh_stream_mgmt_ticket_request_v1_t *original,
    const mesh_service_claim_v1_t *management,const mesh_service_claim_v1_t *side,
    mesh_mgmt_association_config_v1_t templates[2],routed_service_sinks_t sinks[2],object_peer_case_t scenario) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    const int repairing=scenario==OBJECT_PEERS_REMOTE_REPAIR;
    if (repairing) {
        check_equal(MESH_OK,mesh_service_authority_enroll_v1(auth[2],templates[1].signer.hello.certificate,
            MESH_MGMT_CERTIFICATE_V1_SIZE));
        check_equal(MESH_OK,mesh_service_authority_enroll_v1(auth[1],publishers[1]->signer.hello.certificate,
            MESH_MGMT_CERTIFICATE_V1_SIZE));
    }
    const int failed=scenario!=OBJECT_PEERS_SUCCESS && !repairing;
    const int expected=scenario==OBJECT_PEERS_CANCEL?MESH_ERR_CLOSED:
        scenario==OBJECT_PEERS_REVOKE?MESH_ERR_UNAUTHORIZED:
        scenario==OBJECT_PEERS_STORAGE_IO?MESH_ERR_NETWORK:MESH_OK;
    const mesh_service_claim_v1_t *forward[2]={management,side};
    mesh_service_claim_v1_t data[2]={*base,*base},pull[2],reverse[2];
    m3_chunk_pull_request_v1_t request[2]={{0}};
    mesh_stream_mgmt_ticket_request_v1_t tickets[2]={{0}};
    mesh_stream_transport_config_v1_t request_config[2]={{0}},response_config[2]={{0}};
    m3_chunk_pull_handle_v1_t handle[2]={{0}};
    m3_object_pull_client_handle_v1_t client[2]={{0}};
    m3_object_pull_client_info_v1_t observed[2]={{0}};
    m3_object_transfer_v1_t task[2]={{0}};
    m3_chunk_store_v1_t c_store={0};
    m3_chunk_store_v1_t *stores[2]={&c_store,destination};
    m3_chunk_cid_v1_t whole[2]={{0}},manifest[2]={{0}};
    uint8_t bytes[2][1200],manifest_bytes[1200];
    remote_repair_fixture remote={0};
    uint64_t data_grants[2][2]={{0}},pull_grants[2][2]={{0}},policy[2][2]={{0}};
    char *root=tt_make_temp_dir("mesh-object-c-destination");
    check_not_null(root);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(&c_store,root,1200u));
    /* Retire C's existing idle data-direction association before the
     * reverse request phase. Restore its new forward policy generation
     * below, leaving the final transit-revocation gate intact. */
    reclaim_access_peer(f,access,0u,management->responder_node_id);
    reclaim_access_peer(f,access,1u,management->initiator_node_id);
    for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(
        registries[i],templates[i].policy_generation));
    for(size_t i=0;i<2u;++i) {
        size_t peer=i+1u;
        for(size_t j=0;j<sizeof(bytes[i]);++j)
            bytes[i][j]=(uint8_t)((j*3u+109u+i*71u+(unsigned)scenario*17u)%251u);
        check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(bytes[i],sizeof(bytes[i]),&whole[i]));
        check_equal(M3_CHUNK_STORE_OK,m3_object_prepare_local_v1(source,&whole[i],bytes[i],
            sizeof(bytes[i]),sizeof(bytes[i]),sizeof(bytes[i]),NULL,&manifest[i]));
        size_t got=0u;
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(stores[i],&whole[i],0u,0u,NULL,&got));
        if (!repairing) {
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(source,&manifest[i],0u,
                (size_t)manifest[i].size,manifest_bytes,&got));
            uint8_t created=0u;
            /* The verified manifest is already local; this gate transfers the
             * actual missing object bytes, not a second manifest-only path. */
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_put_bytes_v1(stores[i],&manifest[i],
                manifest_bytes,got,&created));
            check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task[i],stores[i],&manifest[i],
                &whole[i],sizeof(bytes[i])));
            check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task[i]));
            check_equal(0u,task[i].admitted_count);
            m3_chunk_cid_v1_t needed=pending_object_cid(&task[i]);
            check_equal(whole[i].digest,needed.digest,32u);
        }
        /* Preserve the Object service identity; bind a distinct resource
         * to each ordered certified responder principal. */
        memcpy(data[i].responder_node_id,forward[i]->responder_node_id,32u);
        memcpy(data[i].responder_principal_key,forward[i]->responder_principal_key,32u);
        check_equal(MESH_OK,m3_chunk_stream_scope_v1(&data[i].service,&whole[i]));
        request[i].cid=whole[i]; request[i].delivery=*original;
        request[i].delivery.service=data[i].service;
        request[i].delivery.stream_epoch=19u+2u*(uint64_t)scenario+i;
        check_equal(MESH_OK,m3_chunk_pull_claim_v1(&data[i],&request[i],&pull[i]));
        reverse[i]=pull[i]; reverse[i].service=forward[i]->service;
        tickets[i]=request[i].delivery; tickets[i].service=pull[i].service;
        tickets[i].stream_id[0]^=0x40u; tickets[i].ttl_ms=15000u;
        mesh_stream_transport_config_v1_t *cfg=&request_config[i];
        memcpy(cfg->receiver.stream_id,tickets[i].stream_id,MESH_STREAM_ID_SIZE);
        cfg->receiver.stream_epoch=tickets[i].stream_epoch;
        cfg->receiver.max_frame_size=1024u; cfg->receiver.max_total_size=M3_CHUNK_PULL_WIRE_SIZE;
        cfg->receiver.initial_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
        cfg->receiver.max_receive_window=M3_CHUNK_PULL_WIRE_SIZE/2u;
        cfg->receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
        cfg->window_update_threshold=1u; cfg->receive_timeout_ms=15000u; cfg->send_high_watermark=1024u;
        response_config[i]=*cfg;
        memcpy(response_config[i].receiver.stream_id,request[i].delivery.stream_id,MESH_STREAM_ID_SIZE);
        response_config[i].receiver.stream_epoch=request[i].delivery.stream_epoch;
        response_config[i].receiver.max_total_size=sizeof(bytes[i]);
        /* Keep C independently busy when B reaches its fault point.
         * Real smaller receive credit, not a suspended registry child. */
        response_config[i].receiver.initial_receive_window=failed && i==0u?100u:600u;
        response_config[i].receiver.max_receive_window=response_config[i].receiver.initial_receive_window;
        for(size_t j=0;j<2u;++j) {
            size_t owner=j?peer:0u;
            check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&data[i],backend,&data_grants[i][j]));
            check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&pull[i],backend,&pull_grants[i][j]));
            check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[owner],&reverse[i],
                backend,monotonic_ms()+60000u,&policy[i][j]));
        }
        check_equal(MESH_OK,m3_chunk_pull_registry_admit_v1(registry,&data[i],&request[i],&tickets[i],
            cfg,monotonic_ms()+45000u,&handle[i]));
        publish_pull_scope(f,access,pull_publisher,&pull[i]);
        publish_access_scope(f,publishers[i],&data[i],i==0u);
        check_equal(MESH_OK,mesh_service_access_listen_v1(access[0],pull[i].initiator_node_id));
    }
    check_true(memcmp(data[0].responder_node_id,data[1].responder_node_id,32u)!=0);
    if (repairing) {
        prepare_remote_repairs(&remote, data, request, whole, (const uint8_t *)&bytes, sizeof(bytes), templates[0].signer.private_key);
        transfer_repair_control(f,access,endpoints,auth,registries,publishers,sinks,&management->service,
            &tickets[1],&request_config[1],&data[0],&remote,0);
    }
    for (size_t i = 0; i < 2u; ++i) {
        if (repairing) {
            const m3_repair_remote_v1_t *assigned = i ? &remote.at_target : &remote.repairs[0];
            check_equal(MESH_ERR_UNAUTHORIZED, m3_repair_remote_start_v1(&clients[i], &task[i], stores[i],
                assigned, data_grants[i][1], data_grants[i][1], &tickets[i], &request_config[i],
                monotonic_ms()+35000u, &client[i]));
            check_equal(MESH_ERR_UNAUTHORIZED, m3_repair_remote_start_v1(&clients[i], &task[i], stores[i],
                assigned, pull_grants[i][1], pull_grants[i][1], &tickets[i], &request_config[i],
                monotonic_ms()+35000u, &client[i]));
            check_true(!client[i].registry && task[i].state==M3_OBJECT_TRANSFER_EMPTY);
            check_equal(MESH_ERR_TIMEOUT, m3_repair_remote_start_v1(&clients[i], &task[i], stores[i],
                assigned, data_grants[i][1], pull_grants[i][1], &tickets[i], &request_config[i],
                monotonic_ms(), &client[i]));
            check_true(!client[i].registry && task[i].state==M3_OBJECT_TRANSFER_EMPTY);
            if (i == 0u) {
                mesh_stream_mgmt_ticket_request_v1_t queued = tickets[i];
                mesh_stream_transport_config_v1_t config = request_config[i];
                config.receiver.stream_epoch = ++queued.stream_epoch;
                check_equal(MESH_OK, m3_repair_remote_start_v1(&clients[i], &task[i], stores[i], assigned,
                    data_grants[i][1], pull_grants[i][1], &queued, &config, monotonic_ms()+35000u, &client[i]));
                check_equal(MESH_OK, mesh_service_authority_revoke_v1(auth[i+1u], pull_grants[i][1]));
                check_equal(MESH_OK, mesh_service_authority_grant_v1(auth[i+1u], &pull[i], backend, &pull_grants[i][1]));
                uint64_t until = monotonic_ms()+5000u;
                int result = object_client_progress(&clients[i], client[i]);
                while (result==MESH_ERR_BUSY && monotonic_ms()<until) {
                    pump_access(f,access);
                    result = object_client_progress(&clients[i], client[i]);
                }
                check_equal(MESH_ERR_UNAUTHORIZED, result);
                check_equal(0u, object_client_info(&clients[i], client[i]).request_sent);
                m3_chunk_receipt_v1_t none;
                check_equal(MESH_ERR_CLOSED, m3_object_pull_client_registry_receipt_v1(&clients[i], client[i],
                    publishers[i]->signer.private_key, &none));
                check_equal(MESH_OK, m3_object_pull_client_registry_release_v1(&clients[i], client[i]));
                check_equal(M3_OBJECT_TRANSFER_OK, m3_object_transfer_destroy_v1(&task[i]));
            }
            check_equal(MESH_OK, m3_repair_remote_start_v1(&clients[i], &task[i], stores[i],
                assigned, data_grants[i][1], pull_grants[i][1], &tickets[i], &request_config[i],
                monotonic_ms()+35000u, &client[i]));
        } else {
            check_equal(MESH_OK,m3_object_pull_client_registry_start_v1(&clients[i], &task[i],
                stores[i],&data[i],&request[i],&tickets[i],&request_config[i],monotonic_ms()+35000u,&client[i]));
        }
    }
    for(size_t i=0;i<2u;++i) {
        check_equal(M3_OBJECT_TRANSFER_WAITING,task[i].state);
        check_equal(1u,task[i].admitted_count);
        m3_chunk_cid_v1_t no_pending={0};
        check_equal(M3_OBJECT_TRANSFER_INVALID_STATE,m3_object_transfer_pending_v1(&task[i],&no_pending));
    }
    uint64_t deadline=monotonic_ms()+10000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
        for(size_t i=0;i<2u;++i) {
            check_equal(MESH_ERR_BUSY,object_client_progress(&clients[i],client[i]));
            observed[i]=object_client_info(&clients[i],client[i]);
        }
        if(observed[0].state==M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY &&
           observed[1].state==M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY &&
           object_pull_info(registry,handle[0]).state==M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY &&
           object_pull_info(registry,handle[1]).state==M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY) break;
    }
    for(size_t i=0;i<2u;++i) {
        size_t peer=i+1u;
        m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle[i]);
        check_equal(M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY,observed[i].state);
        check_equal(M3_CHUNK_PULL_SERVER_AWAIT_RESPONSE_POLICY,info.state);
        check_equal(request[i].cid.digest,info.request.cid.digest,32u);
        check_equal(request[i].delivery.stream_epoch,info.request.delivery.stream_epoch);
        reclaim_access_peer(f,access,0u,pull[i].initiator_node_id);
        reclaim_access_peer(f,access,peer,pull[i].responder_node_id);
        for(size_t j=0;j<2u;++j) {
            size_t owner=j?peer:0u;
            check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[owner],policy[i][j]));
            check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],pull_grants[i][j]));
            check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registries[owner],forward[i],
                backend,monotonic_ms()+60000u,&policy[i][j]));
        }
        check_equal(MESH_OK,m3_object_pull_client_registry_begin_response_v1(&clients[i],client[i],&response_config[i]));
        check_equal(MESH_OK,mesh_service_access_listen_v1(access[peer],forward[i]->initiator_node_id));
        check_equal(MESH_OK,m3_chunk_pull_registry_begin_response_v1(registry,handle[i],&response_config[i]));
    }
    /* Both outgoing acquisitions are queued on A before either sender is
     * advanced. Wait for both actual ticket/endpoint handoffs, then take
     * them in a single registry progress; no DATA has been admitted yet. */
    mesh_service_stream_key_v1_t key[2]={routed_control_key(&request[0].delivery),
        routed_control_key(&request[1].delivery)};
    deadline=monotonic_ms()+10000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        int ready=1;
        for(size_t i=0;i<2u;++i) {
            mesh_service_access_info_v1_t info=access_info(access[0],&key[i]);
            check_equal(MESH_OK,info.result);
            if(info.state!=MESH_SERVICE_ACCESS_AVAILABLE) ready=0;
            else check_equal(data[i].responder_node_id,info.selected_owner,32u);
            check_equal(MESH_ERR_BUSY,object_client_progress(&clients[i],client[i]));
            observed[i]=object_client_info(&clients[i],client[i]);
            if(!observed[i].accepted) ready=0;
        }
        if(ready) break;
    }
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_SERVICE_ACCESS_AVAILABLE,access_info(access[0],&key[i]).state);
        check_true(observed[i].accepted);
    }
    check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
    for(size_t i=0;i<2u;++i) {
        m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle[i]);
        check_equal(M3_CHUNK_PULL_SERVER_RESPONDING,info.state);
        check_equal(M3_CHUNK_SENDER_STREAMING,info.sender_state);
        check_equal(0u,info.sent_offset);
        check_equal(0u,observed[i].response_received);
    }
    int completed[2]={MESH_ERR_BUSY,MESH_ERR_BUSY};
    int fault_applied=0,local_cancelled=0;
    deadline=monotonic_ms()+10000u;
    while(monotonic_ms()<deadline) {
        pump_access(f,access);
        for(size_t i=0;i<2u;++i) observed[i]=object_client_info(&clients[i],client[i]);
        if(failed && !fault_applied) {
            m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle[1]);
            if(info.sender_state==M3_CHUNK_SENDER_STREAMING) {
                mesh_transport_endpoint_info_v1_t ep=routed_stream_info(endpoints[0],info.response_endpoint);
                int boundary=!ep.pending &&
                    (scenario==OBJECT_PEERS_CANCEL?
                        ep.sent_offset==600u && ep.send_limit==sizeof(bytes[1]) &&
                        observed[1].response_received==600u:
                        ep.sender_state==MESH_STREAM_SESSION_END_RECEIVED &&
                        observed[1].response_state==M3_CHUNK_STREAM_END);
                if(boundary) {
                    check_equal(M3_CHUNK_PULL_SERVER_RESPONDING,object_pull_info(registry,handle[0]).state);
                    check_equal(M3_OBJECT_PULL_RECEIVING,observed[0].state);
                    check_true(observed[0].response_state!=M3_CHUNK_STREAM_COMMITTED);
                    check_true(observed[0].response_received<sizeof(bytes[0]));
                    size_t got=0u;
                    check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(
                        stores[1],&whole[1],0u,0u,NULL,&got));
                    check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_release_v1(registry,handle[1]));
                    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_destroy_v1(&task[1]));
                    if(scenario==OBJECT_PEERS_CANCEL) {
                        check_equal(MESH_ERR_BUSY,m3_chunk_pull_registry_cancel_v1(registry,handle[1]));
                    } else if(scenario==OBJECT_PEERS_REVOKE) {
                        /* Replace only B's original application grants.
                         * Preserve both management policies and C's grant. */
                        for(size_t j=0;j<2u;++j) {
                            size_t owner=j?2u:0u;
                            uint64_t old=data_grants[1][j];
                            check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[owner],old));
                            check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[owner],&data[1],
                                backend,&data_grants[1][j]));
                            check_true(old!=data_grants[1][j]);
                        }
                        check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_endpoint_finish_v1(
                            endpoints[0],info.response_endpoint,0u));
                    } else {
#if defined(__linux__)
                        arm_object_sync_fault(stores[1],&whole[1],0);
#else
                        check_true(0);
#endif
                    }
                    fault_applied=1;
                    check_equal(data_grants[0][0],mesh_service_authority_authorize_v1(auth[0],&data[0]));
                    check_equal(data_grants[0][1],mesh_service_authority_authorize_v1(auth[1],&data[0]));
                }
            }
        }
        /* Observe the real remote CANCEL before recording explicit local
         * Object cancellation, exactly as the single-child gate does. */
        if(scenario==OBJECT_PEERS_CANCEL && fault_applied && !local_cancelled &&
           observed[1].response_state==M3_CHUNK_STREAM_CANCELLED) {
            check_equal(MESH_ERR_BUSY,m3_object_pull_client_registry_cancel_v1(&clients[1],client[1]));
            local_cancelled=1;
        }
        check_equal(MESH_OK,m3_chunk_pull_registry_progress_v1(registry));
        for(size_t i=0;i<2u;++i) {
            if(completed[i]==MESH_ERR_BUSY) completed[i]=object_client_progress(&clients[i],client[i]);
            check_true(completed[i]==MESH_ERR_BUSY || completed[i]==(i?expected:MESH_OK));
        }
        if(completed[0]==MESH_OK && completed[1]==expected &&
           object_pull_info(registry,handle[0]).state==M3_CHUNK_PULL_SERVER_DONE &&
           object_pull_info(registry,handle[1]).state==M3_CHUNK_PULL_SERVER_DONE) break;
    }
    check_equal(failed,fault_applied);
    check_equal(scenario==OBJECT_PEERS_CANCEL,local_cancelled);
#if defined(__linux__)
    if(scenario==OBJECT_PEERS_STORAGE_IO) {
        object_sync_fault.armed=0;
        check_equal(1,object_sync_fault.hits);
        check_equal(0,object_sync_fault.published_at_fault);
        struct stat staging;
        check_equal(-1,stat(object_sync_fault.hit_path,&staging));
        check_equal(ENOENT,errno);
    }
#endif
    for(size_t i=0;i<2u;++i) {
        size_t peer=i+1u;
        m3_chunk_pull_info_v1_t info=object_pull_info(registry,handle[i]);
        observed[i]=object_client_info(&clients[i],client[i]);
        check_equal(i?expected:MESH_OK,completed[i]);
        check_equal(M3_CHUNK_PULL_SERVER_DONE,info.state);
        check_equal(1u,task[i].admitted_count);
        size_t got=0u;
        m3_object_snapshot_v1_t snapshot={0};
        if(i==1u && failed) {
            if(scenario!=OBJECT_PEERS_STORAGE_IO) check_equal(expected,info.result);
            check_equal(scenario==OBJECT_PEERS_CANCEL?600u:sizeof(bytes[i]),info.sent_offset);
            check_equal(scenario==OBJECT_PEERS_CANCEL?600u:sizeof(bytes[i]),observed[i].response_received);
            check_true(observed[i].response_state!=M3_CHUNK_STREAM_COMMITTED);
            check_equal(0u,observed[i].created);
            check_equal(0u,observed[i].committed_at_ms);
            check_equal(0u,stores[i]->faulted);
            check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(
                stores[i],&whole[i],0u,0u,NULL,&got));
            const m3_object_transfer_result_t failure=scenario==OBJECT_PEERS_CANCEL?
                M3_OBJECT_TRANSFER_CANCELLED:scenario==OBJECT_PEERS_STORAGE_IO?
                M3_OBJECT_TRANSFER_STORAGE_FAILED:M3_OBJECT_TRANSFER_DELIVERY_FAILED;
            check_equal(scenario==OBJECT_PEERS_STORAGE_IO?M3_CHUNK_STORE_IO:M3_CHUNK_STORE_OK,
                task[i].storage_result);
            check_equal(expected,task[i].delivery_result);
            check_equal(failure,observed[i].task_result);
            check_equal(scenario==OBJECT_PEERS_CANCEL?M3_OBJECT_TRANSFER_STOPPED:M3_OBJECT_TRANSFER_FAILED,
                task[i].state);
            check_equal(0u,task[i].cursor);
            check_equal(failure,m3_object_transfer_progress_v1(&task[i]));
            check_equal(failure,m3_object_transfer_take_v1(&task[i],&snapshot));
            check_true(!snapshot.initialized && !snapshot.bytes);
            check_equal(expected,object_client_progress(&clients[i],client[i]));
            /* Transport completion, even if locally successful, is not
             * a destination publication or signed receipt. */
            m3_chunk_receipt_v1_t receipt={0};
            int receipt_result=m3_object_pull_client_registry_receipt_v1(&clients[i],client[i],
                publishers[i]->signer.private_key,&receipt);
            check_true(receipt_result==MESH_ERR_CLOSED || receipt_result==MESH_ERR_BUSY);
            check_equal(0u,receipt.issued_at_ms);
        } else {
            check_equal(MESH_OK,info.result);
            check_equal(sizeof(bytes[i]),info.sent_offset);
            check_equal(M3_CHUNK_STREAM_COMMITTED,observed[i].response_state);
            check_equal(1u,observed[i].created);
            check_equal(M3_OBJECT_TRANSFER_OK,observed[i].task_result);
            check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_progress_v1(&task[i]));
            if (repairing) {
                check_equal(M3_OBJECT_TRANSFER_CHUNK_STORED, task[i].state);
                check_equal(M3_OBJECT_TRANSFER_INVALID_STATE,m3_object_transfer_take_v1(&task[i],&snapshot));
                check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(stores[i],&manifest[i],0u,0u,NULL,&got));
                uint8_t verified[1200];
                check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(stores[i],&whole[i],0u,sizeof(verified),verified,&got));
                check_equal(sizeof(verified),got);
                check_equal(bytes[i],verified,got);
                confirm_remote_repair(&remote, i, &clients[i], client[i], publishers[i]->signer.private_key);
            } else {
                check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_take_v1(&task[i],&snapshot));
                check_equal(sizeof(bytes[i]),snapshot.size);
                check_equal(bytes[i],snapshot.bytes,sizeof(bytes[i]));
                m3_object_snapshot_destroy_v1(&snapshot);
            }
        }
        check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(
            stores[i],&whole[1u-i],0u,0u,NULL,&got));
        check_equal(MESH_OK,m3_object_pull_client_registry_release_v1(&clients[i],client[i]));
        check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task[i]));
        check_equal(MESH_OK,m3_chunk_pull_registry_release_v1(registry,handle[i]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[0],data_grants[i][0]));
        check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[peer],data_grants[i][1]));
        if(i==0u) {
            /* The new C forward policy remains in force for the final
             * real route-revocation gate and the outer fixture cleanup. */
            templates[0].policy_generation=policy[0][0];
            templates[1].policy_generation=policy[0][1];
        } else {
            reclaim_access_peer(f,access,0u,data[i].responder_node_id);
            reclaim_access_peer(f,access,peer,data[i].initiator_node_id);
            check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[0],policy[i][0]));
            check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registries[peer],policy[i][1]));
        }
    }
    /* The 512-byte Raft command accommodates this two-chunk manifest with
     * three placements. Publish one new receipt and retain both source records. */
    if (repairing) {
        transfer_repair_control(f,access,endpoints,auth,registries,publishers,sinks,&management->service,
            &tickets[1],&request_config[1],&data[0],&remote,1);
        check_equal(remote.added[1].receipt_digest,remote.at_controller.receipt_digest,sizeof(remote.at_controller.receipt_digest));
        commit_received_placements(&remote.manifest, &remote.at_controller, 1u);
    }
    m3_chunk_store_close_v1(&c_store);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(&c_store,root,1200u));
    uint8_t verified[1200]; size_t got=0u;
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(&c_store,&whole[0],0u,
        sizeof(verified),verified,&got));
    check_equal(sizeof(verified),got);
    check_equal(bytes[0],verified,sizeof(verified));
    m3_chunk_store_close_v1(&c_store);
    (void)tt_remove_tree(root); free(root);
}
static void qualify_multi_chunk_object(mesh_fabric_t *f[3],mesh_service_access_t *access[3],
    mesh_transport_endpoint_registry_t *endpoints[3],mesh_service_authority_v1_t *auth[3],
    mesh_mgmt_association_registry_t *registries[3],mesh_mgmt_service_publisher_v1_t *publisher,
    mesh_mgmt_service_publisher_v1_t *pull_publisher,m3_chunk_pull_registry_v1_t *pull_receiver,
    m3_object_pull_client_registry_v1_t *clients,m3_chunk_store_v1_t *source,m3_chunk_store_v1_t *destination,
    const char *destination_root,const m3_chunk_cid_v1_t *first_cid,const uint8_t first_bytes[1200],
    const mesh_service_claim_v1_t *original,const mesh_stream_mgmt_ticket_request_v1_t *original_request,
    const mesh_service_claim_v1_t *management) {
    uint8_t bytes[3600];
    memcpy(bytes,first_bytes,1200u);
    for(size_t i=1200u;i<sizeof(bytes);++i) bytes[i]=(uint8_t)((i+91u)%251u);
    m3_chunk_cid_v1_t object_cid={0},manifest_cid={0},second_cid={0},third_cid={0};
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(bytes,sizeof(bytes),&object_cid));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(bytes+1200u,1200u,&second_cid));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(bytes+2400u,1200u,&third_cid));
    check_true(memcmp(first_cid->digest,second_cid.digest,32u)!=0);
    check_true(memcmp(second_cid.digest,third_cid.digest,32u)!=0);
    check_true(memcmp(first_cid->digest,third_cid.digest,32u)!=0);
    check_equal(M3_CHUNK_STORE_OK,m3_object_prepare_local_v1(source,&object_cid,bytes,sizeof(bytes),
        sizeof(bytes),1200u,NULL,&manifest_cid));
    m3_object_transfer_v1_t task={0};
    m3_object_snapshot_v1_t snapshot={0};
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(0u,task.admitted_count);
    m3_chunk_cid_v1_t needed=pending_object_cid(&task);
    check_equal(manifest_cid.digest,needed.digest,32u);
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(0u,task.admitted_count);
    needed=pending_object_cid(&task);
    check_equal(manifest_cid.digest,needed.digest,32u);
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_take_v1(&task,&snapshot));
    check_equal(M3_OBJECT_TRANSFER_INVALID_ARG,m3_object_transfer_admit_v1(&task,&second_cid,MESH_OK));
    check_equal(M3_OBJECT_TRANSFER_INVALID_STATE,m3_object_transfer_complete_v1(&task,&needed,MESH_OK,M3_CHUNK_STORE_OK));
    check_equal(M3_OBJECT_TRANSFER_NEED_REQUEST,task.state);
    int delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
        management,clients,source,destination,
        &needed,original,original_request,4u,0,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_NORMAL,&task);
    check_equal(MESH_OK,delivered);
    check_equal(M3_OBJECT_TRANSFER_SCANNING,task.state);
    m3_object_manifest_owned_v2_t rejected={0};
    m3_chunk_cid_v1_t wrong=object_cid; wrong.digest[0]^=1u;
    check_equal(M3_CHUNK_STORE_DIGEST_MISMATCH,m3_object_manifest_load_cas_v2(destination,&manifest_cid,
        &wrong,sizeof(bytes),&rejected));
    check_true(!rejected.owned_chunks && !rejected.manifest.version);
    check_equal(3u,task.manifest.manifest.chunk_count);
    check_equal(first_cid->digest,task.manifest.manifest.chunks[0].digest,32u);
    check_equal(second_cid.digest,task.manifest.manifest.chunks[1].digest,32u);
    check_equal(third_cid.digest,task.manifest.manifest.chunks[2].digest,32u);
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(1u,task.admitted_count);
    check_equal(1u,task.cursor);
    needed=pending_object_cid(&task);
    check_equal(second_cid.digest,needed.digest,32u); /* skip verified first CID */
    check_equal(M3_OBJECT_SNAPSHOT_NOT_FOUND,m3_object_snapshot_load_v1(destination,&object_cid,
        &task.manifest.manifest,sizeof(bytes),&snapshot));
    check_true(!snapshot.initialized && !snapshot.bytes);
    delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
        management,clients,source,destination,
        &needed,original,original_request,5u,0,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_NORMAL,&task);
    check_equal(MESH_OK,delivered);
    check_equal(M3_OBJECT_TRANSFER_SCANNING,task.state);
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(2u,task.admitted_count);
    check_equal(2u,task.cursor);
    needed=pending_object_cid(&task);
    check_equal(third_cid.digest,needed.digest,32u);
    /* Real third stream is cancelled after one DATA write. Retain the
     * task until the actual endpoint owners have drained. */
    delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
        management,clients,source,destination,
        &needed,original,original_request,6u,1,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_NORMAL,&task);
    check_equal(MESH_ERR_CLOSED,delivered);
    check_equal(M3_OBJECT_TRANSFER_STOPPED,task.state);
    check_equal(M3_OBJECT_TRANSFER_CANCELLED,m3_object_transfer_progress_v1(&task));
    check_equal(M3_OBJECT_TRANSFER_CANCELLED,m3_object_transfer_take_v1(&task,&snapshot));
    check_equal(3u,task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    /* Discard the original task, association lifetimes and
     * opened destination CAS. A fresh task gets only trusted CIDs. */
    m3_chunk_store_close_v1(destination);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(destination,destination_root,1200u));
    /* A planned but unadmitted missing CID has no network borrower.
     * Cancel it without a synthetic completion and release the task. */
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    needed=pending_object_cid(&task);
    check_equal(third_cid.digest,needed.digest,32u);
    check_equal(M3_OBJECT_TRANSFER_CANCELLED,m3_object_transfer_cancel_v1(&task));
    check_equal(0u,task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    /* Actual source failures, not synthetic terminal injection. The
     * third CID is absent, then physically corrupt at the same size.
     * The client must receive exact authenticated terminal errors before
     * its deadline, without exposing bytes or advancing the cursor. */
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_delete_v1(source,&third_cid));
    char hex[65],path[M3_CHUNK_STORE_PATH_MAX];
    mesh_test_bytes_to_hex(third_cid.digest,32u,hex,sizeof(hex));
    (void)snprintf(path,sizeof(path),"%s/%.2s/%s.chunk",source->chunks_path,hex,hex+2u);
    /* The policy owner can decline an exact pending CID without
     * claiming that a network child was admitted. No retry occurs. */
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    needed=pending_object_cid(&task);
    check_equal(M3_OBJECT_TRANSFER_DELIVERY_FAILED,m3_object_transfer_admit_v1(&task,&needed,MESH_ERR_UNAUTHORIZED));
    check_equal(MESH_ERR_UNAUTHORIZED,task.delivery_result);
    check_equal(0u,task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_DELIVERY_FAILED,m3_object_transfer_progress_v1(&task));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    const m3_chunk_store_result_t failures[2]={M3_CHUNK_STORE_NOT_FOUND,M3_CHUNK_STORE_CORRUPT};
    const int errors[2]={MESH_ERR_NOT_FOUND,MESH_ERR_CONFLICT};
    for(size_t i=0;i<2u;++i) {
        if(i) {
            uint8_t created=0u;
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_put_bytes_v1(source,&third_cid,bytes+2400u,1200u,&created));
            uint8_t corrupt[1200]; memcpy(corrupt,bytes+2400u,sizeof(corrupt)); corrupt[0]^=1u;
            fs_buf_t data={(char *)corrupt,sizeof(corrupt)};
            check_equal(0,fs_write_file(path,&data));
        }
        check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
            &object_cid,sizeof(bytes)));
        check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
        check_equal(0u,task.admitted_count);
        check_equal(2u,task.cursor);
        needed=pending_object_cid(&task);
        check_equal(third_cid.digest,needed.digest,32u);
        delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
            management,clients,source,destination,
            &needed,original,original_request,7u+i,0,failures[i],OBJECT_LIFETIME_NORMAL,&task);
        check_equal(errors[i],delivered);
        check_equal(errors[i],task.delivery_result);
        check_equal(M3_OBJECT_TRANSFER_FAILED,task.state);
        check_equal(2u,task.cursor);
        check_equal(M3_OBJECT_TRANSFER_DELIVERY_FAILED,m3_object_transfer_progress_v1(&task));
        check_equal(M3_OBJECT_TRANSFER_DELIVERY_FAILED,m3_object_transfer_take_v1(&task,&snapshot));
        check_true(!snapshot.initialized && !snapshot.bytes);
        check_equal(1u,task.admitted_count);
        check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    }
    /* Explicit administrator repair and a fresh request, no automatic
     * fallback, retry or rewriting corrupt content on normal read. */
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_delete_v1(source,&third_cid));
    uint8_t restored=0u;
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_put_bytes_v1(source,&third_cid,bytes+2400u,1200u,&restored));
    check_equal(1u,restored);
    const object_lifetime_case_t cases[]={OBJECT_LIFETIME_REGRANT,OBJECT_LIFETIME_DEADLINE,
        OBJECT_LIFETIME_END_REGRANT,OBJECT_LIFETIME_LATE_CLOSE
#if defined(__linux__)
        ,OBJECT_LIFETIME_STORAGE_IO
#endif
    };
    const int terminal_errors[]={MESH_ERR_UNAUTHORIZED,MESH_ERR_TIMEOUT,
        MESH_ERR_UNAUTHORIZED,MESH_ERR_TIMEOUT
#if defined(__linux__)
        ,MESH_ERR_NETWORK
#endif
    };
    for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        const int named=cases[i]==OBJECT_LIFETIME_LATE_CLOSE;
        if(named) {
            /* Give both real chunk acquisitions one budget from the
             * namespace lookup, including the time spent on the first. */
            uint8_t manifest_bytes[1200];
            size_t manifest_size=0u;
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(source,&manifest_cid,0u,
                (size_t)manifest_cid.size,manifest_bytes,&manifest_size));
            static const uint8_t bucket[]="objects",key[]="deadline";
            const m3_namespace_lookup_request_v1_t lookup={.tenant_id={1u},.bucket=bucket,
                .bucket_size=sizeof(bucket)-1u,.object_key=key,.object_key_size=sizeof(key)-1u,
                .require_linearizable=1u};
            m3_namespace_local_store_v1_t metadata={0};
            check_equal(M3_NAMESPACE_LOCAL_OK,m3_namespace_local_store_init_v1(&metadata,1u,
                lookup.bucket_size,lookup.object_key_size,sizeof(manifest_bytes),sizeof(bytes),3u));
            check_equal(M3_NAMESPACE_LOCAL_OK,m3_namespace_local_store_apply_put_v1(&metadata,1u,
                lookup.tenant_id,lookup.bucket,lookup.bucket_size,lookup.object_key,lookup.object_key_size,
                manifest_bytes,manifest_size));
            const m3_namespace_lookup_adapter_v1_t adapter=m3_namespace_local_store_adapter_v1(&metadata);
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_delete_v1(destination,&second_cid));
            check_equal(M3_NAMESPACE_LOOKUP_OK,m3_object_transfer_start_named_v1(&task,destination,
                &adapter,&lookup,sizeof(bytes),monotonic_ms()+12000u));
            m3_namespace_local_store_destroy_v1(&metadata);
            check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
            needed=pending_object_cid(&task);
            check_equal(second_cid.digest,needed.digest,32u);
            check_equal(MESH_OK,transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,
                pull_receiver,management,clients,source,destination,&needed,original,original_request,
                27u,0,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_NORMAL,&task));
        } else {
            check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
                &object_cid,sizeof(bytes)));
        }
        check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
        check_equal(named?1u:0u,task.admitted_count);
        check_equal(2u,task.cursor);
        needed=pending_object_cid(&task);
        check_equal(third_cid.digest,needed.digest,32u);
        delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
            management,clients,source,destination,
            &needed,original,original_request,9u+i,0,M3_CHUNK_STORE_OK,cases[i],&task);
        check_equal(terminal_errors[i],delivered);
        check_equal(terminal_errors[i],task.delivery_result);
        check_equal(M3_OBJECT_TRANSFER_FAILED,task.state);
        check_equal(2u,task.cursor);
        const m3_object_transfer_result_t failure=cases[i]==OBJECT_LIFETIME_STORAGE_IO?
            M3_OBJECT_TRANSFER_STORAGE_FAILED:named?M3_OBJECT_TRANSFER_TIMEOUT:M3_OBJECT_TRANSFER_DELIVERY_FAILED;
        check_equal(failure,m3_object_transfer_progress_v1(&task));
        check_equal(failure,m3_object_transfer_take_v1(&task,&snapshot));
        check_true(!snapshot.initialized && !snapshot.bytes);
        check_equal(named?2u:1u,task.admitted_count);
        check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    }
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(0u,task.admitted_count);
    check_equal(2u,task.cursor);
    needed=pending_object_cid(&task);
    check_equal(third_cid.digest,needed.digest,32u);
    delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
        management,clients,source,destination,
        &needed,original,original_request,14u,0,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_NORMAL,&task);
    check_equal(MESH_OK,delivered);
    check_equal(M3_OBJECT_TRANSFER_SCANNING,task.state);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_progress_v1(&task));
    check_equal(1u,task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_take_v1(&task,&snapshot));
    check_equal(sizeof(bytes),snapshot.size); check_equal(bytes,snapshot.bytes,sizeof(bytes));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    m3_object_snapshot_destroy_v1(&snapshot);
#if defined(__linux__)
    /* Explicit fixture eviction creates one missing chunk after the
     * successful recovery gate. Fail the actual destination directory
     * fsync after rename. The file exists but the old CAS owner is fenced. */
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_delete_v1(destination,&third_cid));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_BUSY,m3_object_transfer_progress_v1(&task));
    check_equal(0u,task.admitted_count);
    check_equal(2u,task.cursor);
    needed=pending_object_cid(&task);
    check_equal(third_cid.digest,needed.digest,32u);
    delivered=transfer_object_cid(f,access,endpoints,auth,registries,publisher,pull_publisher,pull_receiver,
        management,clients,source,destination,
        &needed,original,original_request,15u,0,M3_CHUNK_STORE_OK,OBJECT_LIFETIME_STORAGE_UNKNOWN,&task);
    check_equal(MESH_ERR_UNKNOWN_COMMIT,delivered);
    check_equal(M3_CHUNK_STORE_COMMIT_UNKNOWN,task.storage_result);
    check_equal(MESH_ERR_UNKNOWN_COMMIT,task.delivery_result);
    check_equal(M3_OBJECT_TRANSFER_FAILED,task.state);
    check_equal(2u,task.cursor);
    check_equal(M3_OBJECT_TRANSFER_STORAGE_FAILED,m3_object_transfer_progress_v1(&task));
    check_equal(M3_OBJECT_TRANSFER_STORAGE_FAILED,m3_object_transfer_take_v1(&task,&snapshot));
    check_true(!snapshot.initialized && !snapshot.bytes);
    check_equal(1u,task.admitted_count);
    size_t fenced_read=0u;
    uint8_t fenced_created=0u;
    check_equal(M3_CHUNK_STORE_COMMIT_UNKNOWN,m3_chunk_store_read_range_v1(destination,
        first_cid,0u,0u,NULL,&fenced_read));
    check_equal(M3_CHUNK_STORE_COMMIT_UNKNOWN,m3_chunk_store_put_bytes_v1(destination,
        &third_cid,bytes+2400u,1200u,&fenced_created));
    check_equal(0u,fenced_created);
    check_equal(M3_CHUNK_STORE_COMMIT_UNKNOWN,m3_chunk_store_delete_v1(destination,&third_cid));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
    /* Explicit administrative reconciliation, not an implicit retry.
     * The staging file was flushed before rename. Complete the actual
     * destination directory flush, close/reopen the exclusive CAS, and
     * independently revalidate the persisted bytes via a fresh task.
     * This is not a crash/power-loss simulation. */
    m3_chunk_store_close_v1(destination);
    int dir=open(object_sync_fault.shard,O_RDONLY|O_DIRECTORY);
    check_true(dir>=0);
    check_equal(0,fsync(dir));
    check_equal(0,close(dir));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(destination,destination_root,1200u));
    check_equal(0u,destination->faulted);
    uint8_t recovered[1200];
    size_t recovered_size=0u;
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(destination,&third_cid,
        0u,sizeof(recovered),recovered,&recovered_size));
    check_equal(sizeof(recovered),recovered_size);
    check_equal(bytes+2400u,recovered,sizeof(recovered));
#endif
    /* A completely cached object admits no transfer on a fresh task. */
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_init_v1(&task,destination,&manifest_cid,
        &object_cid,sizeof(bytes)));
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_progress_v1(&task));
    check_equal(0u,task.admitted_count);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_take_v1(&task,&snapshot));
    check_equal(sizeof(bytes),snapshot.size); check_equal(bytes,snapshot.bytes,sizeof(bytes));
    m3_object_snapshot_destroy_v1(&snapshot);
    check_equal(M3_OBJECT_TRANSFER_OK,m3_object_transfer_destroy_v1(&task));
}
#endif
static void qualify_unified_access(mesh_fabric_t *f[3],mesh_network_t *n[3],
    mesh_routing_t *router[3],mesh_routing_topology_v1_t *top,const uint8_t issuer[32],
    uint8_t keys[3][32],uint8_t ids[3][32],const uint8_t principal[2][32],
    mesh_service_authority_v1_t authority[2],mesh_mgmt_association_registry_t *registry[2],
    mesh_mgmt_association_config_v1_t templates[2],const mesh_service_claim_v1_t *management,
    const mesh_service_claim_v1_t *application,const mesh_stream_mgmt_ticket_request_v1_t *request,
    mesh_mgmt_service_publisher_v1_t *publisher,const mesh_service_claim_v1_t *side_claim,
    const mesh_mgmt_association_config_v1_t *side_template,const uint8_t renewed[MESH_MGMT_CERTIFICATE_V1_SIZE]) {
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    /* Owner order A, C, B. Reinstall policy for B's renewed identity. */
    const size_t node[3]={0u,2u,1u};
    mesh_service_authority_v1_t middle={0};
    mesh_mgmt_association_registry_t *middle_registry=NULL;
    mesh_service_authority_v1_t *auth[3]={&authority[0],&authority[1],&middle};
    check_equal(MESH_OK,mesh_service_authority_init_v1(&middle,f[1],management->mesh_id_hash,
        authority[0].trusted_issuer_key,6u,3u));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&middle,templates[0].signer.hello.certificate,
        sizeof(templates[0].signer.hello.certificate)));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&middle,renewed,MESH_MGMT_CERTIFICATE_V1_SIZE));
    check_equal(MESH_OK,mesh_mgmt_association_registry_create_v1(n[1],&middle,2u,&middle_registry));
    uint64_t side_policy[2]={0};
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registry[0],side_claim,backend,
        monotonic_ms()+60000u,&side_policy[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(middle_registry,side_claim,backend,
        monotonic_ms()+60000u,&side_policy[1]));
    mesh_mgmt_association_registry_t *registries[3]={registry[0],registry[1],middle_registry};
    mesh_mgmt_peer_signer_config_v1_t middle_signer=side_template->signer;
    memcpy(middle_signer.hello.certificate,renewed,MESH_MGMT_CERTIFICATE_V1_SIZE);
    mesh_mgmt_service_publisher_v1_t middle_publisher={0};
    p2p_node_t *middle_node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[1]));
    check_not_null(middle_node);
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_init_v1(
        &middle_publisher,middle_node,&middle_signer,1u));
    mesh_stream_bind_store_v1_t stores[3]={0};
    mesh_transport_endpoint_registry_t *endpoints[3]={0};
    mesh_service_access_t *access[3]={0};
    mesh_service_access_config_v1_t initiator_config={0};
    mesh_transport_endpoint_handle_v1_t h[2][3]={0};
    routed_service_sinks_t sinks[2]={0};
#ifdef MESH_TEST_ROUTED_OBJECT
    m3_chunk_stream_receipt_receiver_v1_t receipt_receiver={0};
    m3_chunk_pull_registry_v1_t pull_receiver={0};
    m3_object_pull_client_registry_v1_t pull_clients[2]={0};
    routed_object_receivers_t object_receivers={&receipt_receiver,&pull_receiver};
#endif
    for(size_t k=0;k<3u;++k) {
        mesh_stream_bind_store_config_v1_t store_cfg={k==1u?16u:48u,30000u,{mesh_service_authority_authorize_v1,auth[k]}};
        mesh_stream_registry_config_v1_t endpoint_cfg={3u,2u,3u+k};
        check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&stores[k],&store_cfg));
        check_equal(MESH_OK,mesh_transport_endpoint_registry_create_v1(n[node[k]],&endpoint_cfg,&endpoints[k]));
        mesh_service_access_config_v1_t cfg={.associations=registries[k],
            .stream={.network=n[node[k]],.delivery=backend,.endpoints=endpoints[k],
                .authority=auth[k],.store=&stores[k],.member_private_key=keys[node[k]],
                .principal_private_key=k==2u?side_template->signer.private_key:principal[k],
                .receiver=k?routed_service_receiver:NULL,.receiver_context=k?&sinks[k-1u]:NULL},
            .signer=k==2u?middle_signer:templates[k].signer,
            .dispatch=k==2u?side_template->dispatch:templates[k].dispatch,
            .association_capacity=k==1u?2u:1u,.request_capacity=3u,.control_capacity=2u,
            .catalog_capacity=k==1u?16u:40u,.catalog_max_ttl_ms=ROUTED_ACCESS_ADVERTISEMENT_TTL_MS,.association_ttl_ms=120000u};
#ifdef MESH_TEST_ROUTED_OBJECT
        if(k==0u) {
            cfg.stream.receiver=routed_object_receiver;
            cfg.stream.receiver_context=&object_receivers;
        }
#endif
        if(k==0u) initiator_config=cfg;
        check_equal(MESH_OK,mesh_service_access_create_v1(&cfg,&access[k]));
    }
    mesh_stream_mgmt_ticket_request_v1_t denied=*request;
    denied.stream_id[0]^=0x40u; denied.service.resource_digest[0]^=0x40u;
    mesh_service_claim_v1_t denied_claim=*application; denied_claim.service=denied.service;
    mesh_stream_transport_config_v1_t denied_config={0};
    mesh_stream_transport_event_fn callback=NULL; void *context=NULL;
    check_equal(MESH_OK,routed_service_receiver(&sinks[0],NULL,&denied_config,&callback,&context));
    memcpy(denied_config.receiver.stream_id,denied.stream_id,MESH_STREAM_ID_SIZE);
    denied_config.receiver.stream_epoch=denied.stream_epoch;
    mesh_service_stream_key_v1_t denied_key=routed_control_key(&denied);
    publish_access_scope(f,publisher,&denied_claim,1);
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&denied,&denied_config));
    check_equal(MESH_SERVICE_ACCESS_QUEUED,access_info(access[0],&denied_key).state);
    uint64_t deadline=monotonic_ms()+5000u;
    while(access_info(access[0],&denied_key).state!=MESH_SERVICE_ACCESS_FAILED && monotonic_ms()<deadline)
        pump_access(f,access);
    mesh_service_access_info_v1_t refused=access_info(access[0],&denied_key);
    check_equal(MESH_SERVICE_ACCESS_FAILED,refused.state);
    check_equal(MESH_ERR_UNAUTHORIZED,refused.result);
    check_equal(application->responder_node_id,refused.selected_owner,32u);
    check_equal(0u,refused.peer.management.grant_generation);
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],management));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_access_take_v1(access[0],&denied_key,&h[0][0]));
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&denied_key,&refused));
    /* A requests two C resources and one B resource in one pool. */
#ifdef MESH_TEST_ROUTED_OBJECT
    m3_chunk_store_v1_t source_store={0},destination_store={0};
    m3_chunk_stream_import_v1_t importer={0};
    m3_chunk_cid_v1_t chunk={0};
    uint8_t source_bytes[1200],verified_bytes[1200],created=0u;
    size_t verified_size=0u;
    for(size_t i=0;i<sizeof(source_bytes);++i) source_bytes[i]=(uint8_t)((i+17u+53u*2u)%251u);
    char *source_root=tt_make_temp_dir("mesh-chunk-source");
    char *destination_root=tt_make_temp_dir("mesh-chunk-destination");
    check_not_null(source_root); check_not_null(destination_root);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(&source_store,source_root,sizeof(source_bytes)));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(&destination_store,destination_root,sizeof(source_bytes)));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(source_bytes,sizeof(source_bytes),&chunk));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_put_bytes_v1(&source_store,&chunk,source_bytes,sizeof(source_bytes),&created));
    check_equal(1u,created);
    sinks[1].chunk=&importer;
#endif
    const size_t receiver[3]={1u,1u,2u},sink_slot[3]={0u,1u,0u};
    const uint8_t mask[3]={0x20u,0x10u,0x08u};
    mesh_stream_mgmt_ticket_request_v1_t msg[3]={*request,*request,*request};
    mesh_service_claim_v1_t app[3]={*application,*application,*side_claim};
    mesh_stream_transport_config_v1_t sender[3]={0};
    mesh_service_stream_key_v1_t stream_key[3];
    uint64_t grants[2][3]={0};
    for(size_t q=0;q<3u;++q) {
        size_t k=receiver[q];
        msg[q].stream_id[0]^=mask[q];
        msg[q].service=application->service; msg[q].service.resource_digest[0]^=mask[q];
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) {
            msg[q].service.service_id[0]^=0x80u; /* explicit Object service identity */
            msg[q].service.capabilities=M3_CHUNK_STREAM_IMPORT_CAPABILITY;
            check_equal(MESH_OK,m3_chunk_stream_scope_v1(&msg[q].service,&chunk));
        }
#endif
        app[q].service=msg[q].service; stream_key[q]=routed_control_key(&msg[q]);
        memcpy(sinks[k-1u].stream_ids[sink_slot[q]],msg[q].stream_id,MESH_STREAM_ID_SIZE);
        check_equal(MESH_OK,routed_service_receiver(&sinks[k-1u],NULL,&sender[q],&callback,&context));
        memcpy(sender[q].receiver.stream_id,msg[q].stream_id,MESH_STREAM_ID_SIZE);
        sender[q].receiver.stream_epoch=msg[q].stream_epoch;
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) {
            sender[q].receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
        }
#endif
        publish_access_scope(f,k==1u?publisher:&middle_publisher,&app[q],k==1u);
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[0],&app[q],backend,&grants[0][q]));
        check_equal(MESH_OK,mesh_service_authority_grant_v1(auth[k],&app[q],backend,&grants[1][q]));
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) check_equal(MESH_OK,m3_chunk_stream_import_init_v1(&importer,&destination_store,
            auth[k],&app[q],grants[1][q],monotonic_ms()+60000u,&chunk,sizeof(source_bytes),
            &sender[q],msg[q].admission_generation));
#endif
    }
    for(size_t k=1u;k<3u;++k) {
        check_equal(MESH_OK,mesh_service_access_listen_v1(access[k],management->initiator_node_id));
        check_equal(MESH_MGMT_ASSOCIATION_IDLE,access_peer_info(access[k],management->initiator_node_id).management.state);
    }
    /* Access capacity is independent of the larger policy/association
     * registry. A single-slot requester holds C while B is authorized
     * and listening. Even idle C is not implicitly evicted for B. */
    mesh_mgmt_association_info_v1_t narrow_c=connect_access_without_ticket(
        f,access,&msg[0],&sender[0],management->responder_node_id);
    check_equal(narrow_c.grant_generation,mesh_service_authority_authorize_v1(auth[0],management));
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],side_claim));
    mesh_service_access_peer_info_v1_t idle_b=access_peer_info(access[2],management->initiator_node_id);
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,idle_b.management.state);
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg[2],&sender[2]));
    deadline=monotonic_ms()+5000u;
    while(access_info(access[0],&stream_key[2]).state!=MESH_SERVICE_ACCESS_FAILED && monotonic_ms()<deadline)
        pump_access(f,access);
    mesh_service_access_info_v1_t full=access_info(access[0],&stream_key[2]);
    check_equal(MESH_SERVICE_ACCESS_FAILED,full.state);
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,full.result);
    check_equal(side_claim->responder_node_id,full.selected_owner,32u);
    check_equal(0u,full.peer.management.grant_generation);
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_service_access_take_v1(access[0],&stream_key[2],&h[0][2]));
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&stream_key[2],&refused));
    mesh_service_access_peer_info_v1_t absent={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_peer_query_v1(access[0],side_claim->responder_node_id,&absent));
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],side_claim));
    mesh_mgmt_association_info_v1_t retained_c=access_peer_info(access[0],management->responder_node_id).management;
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,retained_c.state);
    check_equal(narrow_c.association_id,retained_c.association_id,16u);
    check_equal(narrow_c.grant_generation,retained_c.grant_generation);
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,
        access_peer_info(access[2],management->initiator_node_id).management.state);
    check_equal(grants[0][2],mesh_service_authority_authorize_v1(auth[0],&app[2]));
    reclaim_access_peer(f,access,0u,management->responder_node_id);
    reclaim_access_peer(f,access,1u,management->initiator_node_id);
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],management));
    /* Only an explicit new request may use the freed slot. B obtains
     * its own management grant and a real distinct Noise/MMP lifetime. */
    mesh_mgmt_association_info_v1_t narrow_b=connect_access_without_ticket(
        f,access,&msg[2],&sender[2],side_claim->responder_node_id);
    check_equal(side_policy[0],narrow_b.policy_generation);
    check_equal(narrow_b.grant_generation,mesh_service_authority_authorize_v1(auth[0],side_claim));
    check_true(narrow_b.grant_generation!=narrow_c.grant_generation);
    check_true(memcmp(narrow_b.association_id,narrow_c.association_id,16u)!=0);
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_peer_query_v1(access[0],management->responder_node_id,&absent));
    /* Revoke the exact B management lifetime while a real signed ticket
     * request is admitted and its original write terminal is retained.
     * Use a separate Stream key so the following payload gate remains
     * independent of the aborted request. */
    mesh_stream_mgmt_ticket_request_v1_t interrupted=msg[2];
    interrupted.stream_id[0]^=0x02u;
    mesh_stream_transport_config_v1_t interrupted_sender=sender[2];
    memcpy(interrupted_sender.receiver.stream_id,interrupted.stream_id,MESH_STREAM_ID_SIZE);
    mesh_service_stream_key_v1_t interrupted_key=routed_control_key(&interrupted);
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&interrupted,&interrupted_sender));
    deadline=monotonic_ms()+5000u;
    for(;;) {
        mesh_service_access_info_v1_t current=access_info(access[0],&interrupted_key);
        check_equal(MESH_OK,current.result);
        if(current.state==MESH_SERVICE_ACCESS_REQUESTING && current.transaction.native_pending) {
            check_equal(narrow_b.association_id,current.peer.management.association_id,16u);
            check_equal(narrow_b.grant_generation,current.peer.management.grant_generation);
            check_true(current.peer.management.pending);
            break;
        }
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    /* Original signed write exists; no subsequent remote progress before
     * both local policies are revoked. Closing cannot discard its token. */
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registry[0],side_policy[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(middle_registry,side_policy[1]));
    check_equal(MESH_ERR_BUSY,mesh_service_access_release_peer_v1(access[0],side_claim->responder_node_id));
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,
        access_peer_info(access[0],side_claim->responder_node_id).management.state);
    check_equal(MESH_ERR_UNAUTHORIZED,
        access_peer_info(access[0],side_claim->responder_node_id).management.result);
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],side_claim));
    check_equal(grants[0][2],mesh_service_authority_authorize_v1(auth[0],&app[2]));
    check_equal(grants[1][2],mesh_service_authority_authorize_v1(auth[2],&app[2]));
    deadline=monotonic_ms()+5000u;
    while(access_info(access[0],&interrupted_key).state!=MESH_SERVICE_ACCESS_FAILED &&
          monotonic_ms()<deadline) pump_access(f,access);
    mesh_service_access_info_v1_t interrupted_info=access_info(access[0],&interrupted_key);
    check_equal(MESH_SERVICE_ACCESS_FAILED,interrupted_info.state);
    check_equal(MESH_ERR_UNAUTHORIZED,interrupted_info.result);
    check_equal(narrow_b.association_id,interrupted_info.peer.management.association_id,16u);
    check_equal(MESH_ERR_BUSY,mesh_service_access_release_peer_v1(access[0],side_claim->responder_node_id));
    mesh_transport_endpoint_handle_v1_t aborted={0};
    int consumed=MESH_ERR_BUSY;
    deadline=monotonic_ms()+5000u;
    while(consumed==MESH_ERR_BUSY && monotonic_ms()<deadline) {
        pump_access(f,access);
        consumed=mesh_service_access_take_v1(access[0],&interrupted_key,&aborted);
    }
    check_equal(MESH_ERR_UNAUTHORIZED,consumed);
    check_true(aborted.registry==NULL);
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&interrupted_key,&refused));
    reclaim_access_peer(f,access,0u,side_claim->responder_node_id);
    reclaim_access_peer(f,access,2u,management->initiator_node_id);
    uint64_t previous_side_policy=side_policy[0];
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registry[0],side_claim,backend,
        monotonic_ms()+60000u,&side_policy[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(middle_registry,side_claim,backend,
        monotonic_ms()+60000u,&side_policy[1]));
    check_true(side_policy[0]!=previous_side_policy);

    /* The association's absolute deadline is independent of the original
     * acquisition deadline. Expire it during CONNECTING, before advancing
     * the Noise exchange or submitting any signed ticket. The deliberately
     * short TTL is an ordinary production configuration, not a test hook. */
    check_equal(MESH_OK,mesh_service_access_destroy_v1(access[0]));
    access[0]=NULL;
    uint64_t normal_association_ttl=initiator_config.association_ttl_ms;
    initiator_config.association_ttl_ms=50u;
    check_equal(MESH_OK,mesh_service_access_create_v1(&initiator_config,&access[0]));
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[2],management->initiator_node_id));
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg[2],&sender[2]));
    deadline=monotonic_ms()+5000u;
    mesh_service_access_info_v1_t connecting={0};
    for(;;) {
        connecting=access_info(access[0],&stream_key[2]);
        check_equal(MESH_OK,connecting.result);
        if(connecting.state==MESH_SERVICE_ACCESS_CONNECTING) break;
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    check_equal(side_claim->responder_node_id,connecting.selected_owner,32u);
    check_equal(side_policy[0],connecting.peer.management.policy_generation);
    check_true(connecting.peer.management.grant_generation!=narrow_b.grant_generation);
    check_true(memcmp(connecting.peer.management.association_id,narrow_b.association_id,16u)!=0);
    sleep_ms(75);
    deadline=monotonic_ms()+5000u;
    while(access_info(access[0],&stream_key[2]).state!=MESH_SERVICE_ACCESS_FAILED &&
          monotonic_ms()<deadline) pump_access(f,access);
    mesh_service_access_info_v1_t expired=access_info(access[0],&stream_key[2]);
    check_equal(MESH_SERVICE_ACCESS_FAILED,expired.state);
    check_equal(MESH_ERR_TIMEOUT,expired.result);
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,expired.peer.management.state);
    check_equal(MESH_ERR_TIMEOUT,expired.peer.management.result);
    check_equal(connecting.peer.management.association_id,expired.peer.management.association_id,16u);
    check_equal(MESH_SERVICE_STREAM_EMPTY,expired.transaction.state);
    check_equal(MESH_ERR_BUSY,mesh_service_access_release_peer_v1(access[0],side_claim->responder_node_id));
    check_equal(MESH_ERR_TIMEOUT,mesh_service_access_take_v1(access[0],&stream_key[2],&aborted));
    check_true(aborted.registry==NULL);
    check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&stream_key[2],&refused));
    check_equal(0u,mesh_service_authority_authorize_v1(auth[0],side_claim));
    check_equal(grants[0][2],mesh_service_authority_authorize_v1(auth[0],&app[2]));
    /* No automatic replacement of the expired peer even though policy and
     * application grant are still current. The closed slot is retained. */
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg[2],&sender[2]));
    deadline=monotonic_ms()+5000u;
    while(access_info(access[0],&stream_key[2]).state!=MESH_SERVICE_ACCESS_FAILED &&
          monotonic_ms()<deadline) pump_access(f,access);
    check_equal(MESH_ERR_TIMEOUT,access_info(access[0],&stream_key[2]).result);
    const mesh_service_access_peer_info_v1_t closed_peer=access_peer_info(access[0],side_claim->responder_node_id);
    check_equal(connecting.peer.management.association_id,closed_peer.management.association_id,16u);
    check_equal(MESH_ERR_TIMEOUT,mesh_service_access_take_v1(access[0],&stream_key[2],&aborted));
    reclaim_access_peer(f,access,0u,side_claim->responder_node_id);
    reclaim_access_peer(f,access,2u,management->initiator_node_id);
    initiator_config.association_ttl_ms=normal_association_ttl;
    /* Restore the two-slot composition for the existing concurrent
     * three-stream gate, keeping the original policy and application
     * grants. There is no live resize or automatic fallback API. */
    check_equal(MESH_OK,mesh_service_access_destroy_v1(access[0]));
    access[0]=NULL;
    initiator_config.association_capacity=2u;
    check_equal(MESH_OK,mesh_service_access_create_v1(&initiator_config,&access[0]));
    mesh_mgmt_crypto_wipe(initiator_config.signer.private_key,sizeof(initiator_config.signer.private_key));
    for(size_t k=1u;k<3u;++k)
        check_equal(MESH_OK,mesh_service_access_listen_v1(access[k],management->initiator_node_id));
#ifdef MESH_TEST_ROUTED_OBJECT
    qualify_chunk_rejection(f,access,endpoints,&importer,&destination_store,auth[2],&chunk,&msg[2],
        &sender[2],&app[2],side_template->signer.private_key,source_bytes,1);
    qualify_chunk_rejection(f,access,endpoints,&importer,&destination_store,auth[2],&chunk,&msg[2],
        &sender[2],&app[2],side_template->signer.private_key,source_bytes,0);
    char *repair_root = tt_make_temp_dir("mesh-repair-target");
    check_not_null(repair_root);
    m3_chunk_store_v1_t repair_store = {0};
    check_equal(m3_chunk_store_open_v1(&repair_store, repair_root, sizeof(source_bytes)), M3_CHUNK_STORE_OK);
    routed_repair_batch repair = {0};
    mesh_stream_mgmt_ticket_request_v1_t repair_ticket = msg[2];
    repair_ticket.stream_epoch += 3u;
    dispatch_local_repair(f, access, endpoints, auth, backend, &source_store, &repair_store,
        &importer, &chunk, &app[2], &grants[0][2], &repair_ticket, sender[2],
        side_template->signer.private_key, source_bytes, &repair);
    m3_chunk_store_close_v1(&repair_store);
    m3_chunk_stream_import_destroy_v1(&importer);
    check_equal(MESH_OK,m3_chunk_stream_import_init_v1(&importer,&destination_store,
        auth[2],&app[2],grants[1][2],monotonic_ms()+30000u,&chunk,sizeof(source_bytes),
        &sender[2],msg[2].admission_generation));
#endif
    for(size_t q=0;q<3u;++q)
        check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg[q],&sender[q]));
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_service_access_start_v1(access[0],&msg[0],&sender[0]));
    ++denied.stream_epoch; ++denied_config.receiver.stream_epoch;
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_service_access_start_v1(access[0],&denied,&denied_config));
    check_equal(MESH_OK,mesh_service_access_cancel_v1(access[0],&stream_key[2]));
    check_equal(MESH_ERR_CLOSED,mesh_service_access_take_v1(access[0],&stream_key[2],&h[0][2]));
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&msg[2],&sender[2]));
    deadline=monotonic_ms()+5000u;
    for(;;) {
        size_t available=0u;
        for(size_t q=0;q<3u;++q) {
            mesh_service_access_info_v1_t info=access_info(access[0],&stream_key[q]);
            check_equal(MESH_OK,info.result);
            if(info.state==MESH_SERVICE_ACCESS_AVAILABLE) ++available;
        }
        if(available==3u) break;
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    mesh_service_access_info_v1_t first=access_info(access[0],&stream_key[0]);
    mesh_service_access_info_v1_t second=access_info(access[0],&stream_key[1]);
    mesh_service_access_info_v1_t third=access_info(access[0],&stream_key[2]);
    check_equal(app[0].responder_node_id,first.selected_owner,32u);
    check_equal(app[1].responder_node_id,second.selected_owner,32u);
    check_equal(app[2].responder_node_id,third.selected_owner,32u);
    check_equal(first.peer.management.association_id,second.peer.management.association_id,16u);
    check_equal(first.peer.management.grant_generation,second.peer.management.grant_generation);
    check_true(memcmp(first.peer.management.association_id,third.peer.management.association_id,16u)!=0);
    check_true(first.peer.management.grant_generation!=third.peer.management.grant_generation);
    check_equal(templates[0].policy_generation,first.peer.management.policy_generation);
    check_equal(side_policy[0],third.peer.management.policy_generation);
    check_equal(MESH_ERR_BUSY,mesh_service_access_release_peer_v1(access[0],management->responder_node_id));
    /* Responder-owned unclaimed transactions also keep a live peer busy. */
    check_equal(MESH_ERR_BUSY,mesh_service_access_release_peer_v1(access[1],management->initiator_node_id));
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,
        access_peer_info(access[1],management->initiator_node_id).management.state);
    mesh_stream_mgmt_ticket_request_v1_t extra=msg[0];
    extra.stream_id[0]^=0x01u;
    mesh_stream_transport_config_v1_t extra_sender=sender[0];
    memcpy(extra_sender.receiver.stream_id,extra.stream_id,MESH_STREAM_ID_SIZE);
    mesh_service_stream_key_v1_t extra_key=routed_control_key(&extra);
    /* Consume B first, freeing one access slot but not either C control slot. */
    for(size_t step=0;step<3u;++step) {
        size_t q=(step+2u)%3u;
        check_equal(MESH_OK,mesh_service_access_take_v1(access[0],&stream_key[q],&h[0][q]));
        check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&stream_key[q],&refused));
        int accepted=MESH_ERR_BUSY; deadline=monotonic_ms()+5000u;
        while((accepted==MESH_ERR_BUSY || accepted==MESH_ERR_NOT_FOUND) && monotonic_ms()<deadline) {
            pump_access(f,access);
            accepted=mesh_service_access_accept_v1(access[receiver[q]],management->initiator_node_id,&stream_key[q],&h[1][q]);
        }
        check_equal(MESH_OK,accepted);
        if(q==2u) {
            check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&extra,&extra_sender));
            deadline=monotonic_ms()+5000u;
            while(access_info(access[0],&extra_key).state!=MESH_SERVICE_ACCESS_FAILED && monotonic_ms()<deadline)
                pump_access(f,access);
            mesh_service_access_info_v1_t full=access_info(access[0],&extra_key);
            check_equal(MESH_SERVICE_ACCESS_FAILED,full.state);
            check_equal(MESH_ERR_RESOURCE_EXHAUSTED,full.result);
            check_equal(first.peer.management.association_id,full.peer.management.association_id,16u);
            mesh_transport_endpoint_handle_v1_t rejected={0};
            check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_service_access_take_v1(access[0],&extra_key,&rejected));
            check_equal(MESH_ERR_NOT_FOUND,mesh_service_access_query_v1(access[0],&extra_key,&refused));
            check_equal(MESH_SERVICE_ACCESS_AVAILABLE,access_info(access[0],&stream_key[0]).state);
            check_equal(MESH_SERVICE_ACCESS_AVAILABLE,access_info(access[0],&stream_key[1]).state);
        }
    }
    deadline=monotonic_ms()+5000u;
    for(size_t q=0;q<3u;++q) {
        size_t k=receiver[q];
        while((routed_stream_info(endpoints[0],h[0][q]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
               routed_stream_info(endpoints[k],h[1][q]).receiver.state!=MESH_STREAM_CHANNEL_READY) &&
               monotonic_ms()<deadline) pump_access(f,access);
        check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(endpoints[0],h[0][q]).secure_state);
        check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(endpoints[k],h[1][q]).receiver.state);
    }
    /* Revoke only B's management policy, release its peer, then prove
     * both C streams and B's handed-off stream still transmit. */
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registry[0],side_policy[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(middle_registry,side_policy[1]));
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,access_peer_info(access[0],side_claim->responder_node_id).management.state);
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,access_peer_info(access[0],management->responder_node_id).management.state);
    for(size_t q=0;q<2u;++q) {
        size_t owner=q?2u:0u;
        const uint8_t *remote=q?management->initiator_node_id:side_claim->responder_node_id;
        reclaim_access_peer(f,access,owner,remote);
    }
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_MEDIA,
        .total_size_known=1u,.total_size=1200u,.content_type_len=sizeof("application/octet-stream")-1u,
        .content_type="application/octet-stream"};
    uint8_t payload[3][1200];
    for(size_t q=0;q<3u;++q) {
        for(size_t k=0;k<sizeof(payload[q]);++k) payload[q][k]=(uint8_t)((k+17u+53u*q)%251u);
        mesh_stream_open_v1_t descriptor=open;
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) {
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(&source_store,&chunk,0u,sizeof(payload[q]),payload[q],&verified_size));
            check_equal(sizeof(payload[q]),verified_size);
            check_equal(source_bytes,payload[q],sizeof(source_bytes));
            descriptor.stream_class=MESH_STREAM_CLASS_BLOB;
        }
#endif
        check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(endpoints[0],h[0][q],&descriptor));
    }
    for(size_t q=0;q<3u;++q) routed_stream_wait_credit(f,endpoints[0],h[0][q],600u,0u);
    for(size_t q=0;q<3u;++q) {
        check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0][q],payload[q],600u,0u));
    }
    for(size_t q=0;q<3u;++q) routed_stream_wait_credit(f,endpoints[0],h[0][q],1200u,600u);
    for(size_t q=0;q<3u;++q) {
        check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0][q],payload[q]+600u,600u,1u));
    }
    deadline=monotonic_ms()+5000u;
    for(size_t q=0;q<3u;++q) {
        while(routed_stream_info(endpoints[0],h[0][q]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED &&
              monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(endpoints[0],h[0][q]).sender_state);
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) {
            check_equal(M3_CHUNK_STORE_NOT_FOUND,m3_chunk_store_read_range_v1(&destination_store,&chunk,0u,
                sizeof(verified_bytes),verified_bytes,&verified_size));
            check_equal(0u,verified_size);
            m3_chunk_receipt_v1_t not_committed={0};
            check_equal(MESH_ERR_BUSY,m3_chunk_stream_import_receipt_v1(&importer,
                side_template->signer.private_key,&not_committed));
        }
#endif
        check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(endpoints[0],h[0][q],0u));
    }
    deadline=monotonic_ms()+5000u;
    for(size_t q=0;q<3u;++q) {
        size_t k=receiver[q];
        while((routed_stream_info(endpoints[0],h[0][q]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
               routed_stream_info(endpoints[k],h[1][q]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) &&
               monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[0],h[0][q]).secure_state);
        check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[k],h[1][q]).secure_state);
#ifdef MESH_TEST_ROUTED_OBJECT
        if(q==2u) {
            check_equal(M3_CHUNK_STREAM_COMMITTED,importer.state);
            check_equal(M3_CHUNK_STORE_OK,importer.storage_result);
            check_equal(1u,importer.created);
            check_equal(sizeof(payload[q]),importer.received);
            check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(&destination_store,&chunk,0u,
                sizeof(verified_bytes),verified_bytes,&verified_size));
            check_equal(sizeof(payload[q]),verified_size);
            check_equal(payload[q],verified_bytes,sizeof(payload[q]));
            /* Independently derive the expected request ID from the
             * original signed application claim and acquisition key. */
            mesh_stream_bind_claims_v1_t expected={.service=app[q].service,
                .stream_epoch=msg[q].stream_epoch,.admission_generation=msg[q].admission_generation};
            memcpy(expected.mesh_id_hash,app[q].mesh_id_hash,32u);
            memcpy(expected.initiator_node_id,app[q].initiator_node_id,32u);
            memcpy(expected.initiator_principal_key,app[q].initiator_principal_key,32u);
            memcpy(expected.responder_node_id,app[q].responder_node_id,32u);
            memcpy(expected.responder_principal_key,app[q].responder_principal_key,32u);
            memcpy(expected.stream_id,msg[q].stream_id,MESH_STREAM_ID_SIZE);
            uuid_t request_id,other_id;
            check_equal(MESH_OK,m3_chunk_stream_receipt_request_id_v1(&expected,request_id));
            m3_chunk_receipt_v1_t receipt={0},decoded={0};
            check_equal(MESH_ERR_UNAUTHORIZED,m3_chunk_stream_import_receipt_v1(&importer,principal[0],&receipt));
            check_equal(MESH_OK,m3_chunk_stream_import_receipt_v1(&importer,side_template->signer.private_key,&receipt));
            uint8_t encoded[M3_CHUNK_RECEIPT_ENCODED_SIZE]; size_t encoded_size=0u;
            check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_encode_v1(&receipt,encoded,&encoded_size));
            check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_decode_v1(encoded,encoded_size,&decoded));
            check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_verify_v1(app[q].responder_principal_key,&decoded));
            check_equal(M3_CHUNK_RECEIPT_AUTH_FAILED,m3_chunk_receipt_verify_v1(app[q].initiator_principal_key,&decoded));
            check_equal(M3_CHUNK_RECEIPT_OK,m3_chunk_receipt_check_binding_v1(&decoded,
                app[q].responder_node_id,&chunk,request_id,realtime_ms(),60000u));
            ++expected.stream_epoch;
            check_equal(MESH_OK,m3_chunk_stream_receipt_request_id_v1(&expected,other_id));
            check_equal(M3_CHUNK_RECEIPT_REQUEST_MISMATCH,m3_chunk_receipt_check_binding_v1(&decoded,
                app[q].responder_node_id,&chunk,other_id,realtime_ms(),60000u));
            decoded.signature[0]^=1u;
            check_equal(M3_CHUNK_RECEIPT_AUTH_FAILED,m3_chunk_receipt_verify_v1(app[q].responder_principal_key,&decoded));
        } else
#endif
        {
            routed_stream_sink_t *sink=&sinks[k-1u].sinks[sink_slot[q]];
            check_equal(1u,sink->opens); check_equal(1u,sink->closes);
            check_equal(sizeof(payload[q]),sink->size); check_equal(payload[q],sink->bytes,sizeof(payload[q]));
        }
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(endpoints[0],h[0][q]));
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(endpoints[k],h[1][q]));
        check_equal(grants[0][q],mesh_service_authority_authorize_v1(auth[0],&app[q]));
        check_equal(grants[1][q],mesh_service_authority_authorize_v1(auth[k],&app[q]));
    }
#ifdef MESH_TEST_ROUTED_OBJECT
    /* Original A-to-B management lifetime has already been revoked and
     * reclaimed. Independently authorize B-to-A receipt delivery and
     * leave C's unrelated management association intact. */
    p2p_node_t *requester_node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[0]));
    mesh_mgmt_service_publisher_v1_t receipt_publisher={0};
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_init_v1(
        &receipt_publisher,requester_node,&templates[0].signer,1u));
    for (size_t i = repair.batch.count; i > 0u; --i)
        return_repair_receipt(f, access, endpoints, auth, registries, backend, side_claim,
            &receipt_publisher, middle_node, &receipt_receiver, &repair, i-1u);
    check_equal(m3_repair_batch_progress_v1(&repair.batch), MESH_OK);
    commit_received_placements(&repair.manifest, repair.placements, repair.batch.count);
    m3_repair_local_source_v1_t source = repair.batch.source;
    check_equal(m3_repair_batch_destroy_v1(&repair.batch), MESH_OK);
    repair.manifest.placements = repair.placements;
    repair.manifest.placement_count = 2u;
    const m3_repair_stores_v1_t eligible = {.count = 2u,
        .node_ids = {repair.placements[0].store_node_id, app[2].initiator_node_id}};
    m3_repair_action_v1_t remaining[2];
    size_t missing = 0u;
    check_equal(m3_repair_plan_targets_v1(&repair.manifest, &eligible, 2u, remaining, 2u, &missing), M3_REPAIR_OK);
    check_equal(missing, 2u);
    for (size_t i = 0; i < missing; ++i) {
        check_equal(remaining[i].chunk_index, i);
        check_equal(remaining[i].target_store_index, 1u);
    }
    check_equal(m3_repair_batch_init_v1(&repair.batch, &source, &repair.manifest, &repair.stores,
        app[2].initiator_node_id, 1u, NULL, 0u), M3_REPAIR_OK);
    check_equal(repair.batch.count, 0u);
    check_equal(m3_repair_batch_progress_v1(&repair.batch), MESH_OK);
    check_equal(m3_repair_batch_destroy_v1(&repair.batch), MESH_OK);
#endif
    check_equal(first.peer.management.grant_generation,
        access_peer_info(access[0],management->responder_node_id).management.grant_generation);
    /* Explicitly reclaim the two idle C management owners. Policy and
     * application grants remain valid; the old management grant must not. */
    for(size_t k=0;k<2u;++k) {
        const uint8_t *remote=k?management->initiator_node_id:management->responder_node_id;
        reclaim_access_peer(f,access,k,remote);
        check_equal(0u,mesh_service_authority_authorize_v1(auth[k],management));
        check_equal(grants[k][0],mesh_service_authority_authorize_v1(auth[k],&app[0]));
    }
    /* Re-admit the exact earlier capacity-rejected acquisition explicitly.
     * No hidden retry, old association resurrection or new service grant. */
    memset(&sinks[0].sinks[0],0,sizeof(sinks[0].sinks[0]));
    memcpy(sinks[0].stream_ids[0],extra.stream_id,MESH_STREAM_ID_SIZE);
    check_equal(MESH_OK,mesh_service_access_listen_v1(access[1],management->initiator_node_id));
    check_equal(MESH_OK,mesh_service_access_start_v1(access[0],&extra,&extra_sender));
    deadline=monotonic_ms()+5000u;
    for(;;) {
        mesh_service_access_info_v1_t current=access_info(access[0],&extra_key);
        check_equal(MESH_OK,current.result);
        if(current.state==MESH_SERVICE_ACCESS_AVAILABLE) break;
        check_true(monotonic_ms()<deadline);
        pump_access(f,access);
    }
    mesh_service_access_info_v1_t fresh=access_info(access[0],&extra_key);
    check_equal(first.peer.management.policy_generation,fresh.peer.management.policy_generation);
    check_true(first.peer.management.grant_generation!=fresh.peer.management.grant_generation);
    check_true(memcmp(first.peer.management.association_id,fresh.peer.management.association_id,16u)!=0);
    check_equal(MESH_OK,mesh_service_access_take_v1(access[0],&extra_key,&h[0][0]));
    int accepted=MESH_ERR_BUSY; deadline=monotonic_ms()+5000u;
    while((accepted==MESH_ERR_BUSY || accepted==MESH_ERR_NOT_FOUND) && monotonic_ms()<deadline) {
        pump_access(f,access);
        accepted=mesh_service_access_accept_v1(access[1],management->initiator_node_id,&extra_key,&h[1][0]);
    }
    check_equal(MESH_OK,accepted);
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(endpoints[0],h[0][0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           routed_stream_info(endpoints[1],h[1][0]).receiver.state!=MESH_STREAM_CHANNEL_READY) &&
           monotonic_ms()<deadline) pump_access(f,access);
    check_equal(MESH_TRANSPORT_SECURE_READY,routed_stream_info(endpoints[0],h[0][0]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,routed_stream_info(endpoints[1],h[1][0]).receiver.state);
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(endpoints[0],h[0][0],&open));
    routed_stream_wait_credit(f,endpoints[0],h[0][0],600u,0u);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0][0],payload[0],600u,0u));
    routed_stream_wait_credit(f,endpoints[0],h[0][0],1200u,600u);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(endpoints[0],h[0][0],payload[0]+600u,600u,1u));
    deadline=monotonic_ms()+5000u;
    while(routed_stream_info(endpoints[0],h[0][0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED &&
          monotonic_ms()<deadline) routing_poll_three(f);
    check_equal(MESH_STREAM_SESSION_END_RECEIVED,routed_stream_info(endpoints[0],h[0][0]).sender_state);
    check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(endpoints[0],h[0][0],0u));
    deadline=monotonic_ms()+5000u;
    while((routed_stream_info(endpoints[0],h[0][0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
           routed_stream_info(endpoints[1],h[1][0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED) &&
           monotonic_ms()<deadline) routing_poll_three(f);
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[0],h[0][0]).secure_state);
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,routed_stream_info(endpoints[1],h[1][0]).secure_state);
    check_equal(1u,sinks[0].sinks[0].opens); check_equal(1u,sinks[0].sinks[0].closes);
    check_equal(sizeof(payload[0]),sinks[0].sinks[0].size);
    check_equal(payload[0],sinks[0].sinks[0].bytes,sizeof(payload[0]));
    check_equal(MESH_OK,mesh_transport_endpoint_release_v1(endpoints[0],h[0][0]));
    check_equal(MESH_OK,mesh_transport_endpoint_release_v1(endpoints[1],h[1][0]));
#ifdef MESH_TEST_ROUTED_OBJECT
    check_equal(MESH_OK,m3_chunk_pull_registry_init_v1(&pull_receiver,auth[0],access[0],
        endpoints[0],&source_store,2u,1200u,1u));
    sinks[1].chunk=NULL;
    for(size_t i=0;i<2u;++i) {
        size_t owner=i+1u;
        check_equal(MESH_OK,m3_object_pull_client_registry_init_v1(&pull_clients[i],access[owner],
            endpoints[owner],auth[owner],2u,1200u,1u));
        sinks[i].pull_clients=&pull_clients[i];
    }
    qualify_multi_chunk_object(f,access,endpoints,auth,registries,&middle_publisher,
        &receipt_publisher,&pull_receiver,&pull_clients[1],&source_store,&destination_store,
        destination_root,&chunk,source_bytes,&app[2],&msg[2],side_claim);
    qualify_concurrent_pull_requests(f,access,auth,registries,&middle_publisher,
        &receipt_publisher,&pull_receiver,&pull_clients[1],&source_store,&destination_store,&app[2],&msg[2],side_claim);
    mesh_mgmt_service_publisher_v1_t *object_publishers[2]={publisher,&middle_publisher};
    const object_peer_case_t peer_cases[]={OBJECT_PEERS_SUCCESS,OBJECT_PEERS_CANCEL,OBJECT_PEERS_REVOKE
#if defined(__linux__)
        ,OBJECT_PEERS_STORAGE_IO
#endif
        ,OBJECT_PEERS_REMOTE_REPAIR
    };
    for(size_t i=0;i<sizeof(peer_cases)/sizeof(peer_cases[0]);++i)
        qualify_multi_peer_objects(f,access,endpoints,auth,registries,object_publishers,
            &receipt_publisher,&pull_receiver,pull_clients,&source_store,&destination_store,&app[2],&msg[2],
            management,side_claim,templates,sinks,peer_cases[i]);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,m3_object_pull_client_registry_destroy_v1(&pull_clients[i]));
        sinks[i].pull_clients=NULL;
    }
    check_equal(MESH_OK,m3_chunk_pull_registry_destroy_v1(&pull_receiver));
    mesh_mgmt_service_publisher_destroy_v1(&receipt_publisher);
#endif
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[0],grants[0][2]));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[2],grants[1][2]));
    mesh_mgmt_service_publisher_destroy_v1(&middle_publisher);
    mesh_mgmt_crypto_wipe(middle_signer.private_key,sizeof(middle_signer.private_key));
    /* The unrelated C association must still be live before its route is
     * revoked. A fixture lifetime expiring first is not a routing proof. */
    for(size_t k=0;k<2u;++k) {
        const uint8_t *remote=k?management->initiator_node_id:management->responder_node_id;
        mesh_service_access_peer_info_v1_t before=access_peer_info(access[k],remote);
        check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,before.management.state);
        check_equal(MESH_OK,before.management.result);
        check_true(before.management.grant_generation!=0u);
        check_equal(before.management.grant_generation,mesh_service_authority_authorize_v1(auth[k],management));
    }
    ++top->sequence; top->members[routing_index(top,ids[1])].transit=0u;
    for(size_t k=0;k<3u;++k) check_equal(MESH_OK,routing_apply(router[k],top,issuer));
    deadline=monotonic_ms()+5000u;
    while((access_peer_info(access[0],management->responder_node_id).management.state!=MESH_MGMT_ASSOCIATION_CLOSED ||
           access_peer_info(access[1],management->initiator_node_id).management.state!=MESH_MGMT_ASSOCIATION_CLOSED) &&
           monotonic_ms()<deadline) routing_poll_three(f);
    for(size_t k=0;k<2u;++k) {
        const uint8_t *remote=k?management->initiator_node_id:management->responder_node_id;
        check_equal(MESH_MGMT_ASSOCIATION_CLOSED,access_peer_info(access[k],remote).management.state);
        check_equal(0u,mesh_service_authority_authorize_v1(auth[k],management));
        for(size_t q=0;q<2u;++q) {
            check_equal(0u,mesh_service_authority_authorize_v1(auth[k],&app[q]));
            check_equal(MESH_OK,mesh_service_authority_revoke_v1(auth[k],grants[k][q]));
        }
    }
    for(size_t k=0;k<3u;++k) {
        int stopped=MESH_ERR_BUSY; deadline=monotonic_ms()+5000u;
        while(stopped==MESH_ERR_BUSY && monotonic_ms()<deadline) {
            routing_poll_three(f);
            stopped=mesh_service_access_destroy_v1(access[k]);
        }
        check_equal(MESH_OK,stopped);
        check_equal(MESH_OK,mesh_transport_endpoint_registry_destroy_v1(endpoints[k]));
        mesh_stream_bind_store_destroy_v1(&stores[k]);
    }
#ifdef MESH_TEST_ROUTED_OBJECT
    m3_chunk_stream_import_destroy_v1(&importer);
    m3_chunk_store_close_v1(&source_store);
    m3_chunk_store_close_v1(&destination_store);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_open_v1(&destination_store,destination_root,sizeof(source_bytes)));
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_store_read_range_v1(&destination_store,&chunk,0u,
        sizeof(verified_bytes),verified_bytes,&verified_size));
    check_equal(sizeof(source_bytes),verified_size);
    check_equal(source_bytes,verified_bytes,sizeof(source_bytes));
    m3_chunk_store_close_v1(&destination_store);
    check_equal(m3_chunk_store_open_v1(&repair_store, repair_root, sizeof(source_bytes)), M3_CHUNK_STORE_OK);
    check_equal(m3_chunk_store_read_range_v1(&repair_store, &chunk, 0u, sizeof(verified_bytes),
        verified_bytes, &verified_size), M3_CHUNK_STORE_OK);
    check_equal(verified_size, sizeof(source_bytes));
    check_equal(source_bytes, verified_bytes, sizeof(source_bytes));
    m3_chunk_store_close_v1(&repair_store);
    check_equal(tt_remove_tree(repair_root), 0);
    free(repair_root);
    (void)tt_remove_tree(source_root); (void)tt_remove_tree(destination_root);
    free(source_root); free(destination_root);
#endif
    check_equal(MESH_OK,mesh_mgmt_association_registry_destroy_v1(middle_registry));
    mesh_service_authority_destroy_v1(&middle);
}
static void qualify_routed_management(mesh_fabric_t *f[3],mesh_network_t *n[3],mesh_routing_t *router[3],
    uint8_t keys[3][32],uint8_t ids[3][32],mesh_routing_topology_v1_t *top,const uint8_t issuer[32]) {
    static const uint8_t principal[2][32]={{0xa1},{0xa2}},middle_principal[32]={0xa3},cert_seed[32]={0xa7};
    mesh_service_claim_v1_t claim={0};
    memcpy(claim.mesh_id_hash,top->mesh_id,32u);
    memset(claim.initiator_node_id,0x31,32u); memset(claim.responder_node_id,0x33,32u);
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(principal[0],claim.initiator_principal_key));
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(principal[1],claim.responder_principal_key));
    check_equal(MESH_OK,mesh_mgmt_association_scope_v1(top->network_uid.bytes,top->network_generation,
        top->policy_epoch,MESH_MGMT_FEATURE_STREAM_TICKET,&claim.service));
    uint8_t cert[2][MESH_MGMT_CERTIFICATE_V1_SIZE],cert_pub[32],issuer_hash[32];
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(cert_seed,cert_pub));
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_blake2b_256(cert_pub,32u,issuer_hash));
    /* Keep the fixture identities valid for the entire composed native
     * scenario, including the intentional no-response deadline and
     * concurrent Object requests. Signed advertisements must not outlive
     * the certificates. Expiry gates use independent short deadlines. */
    uint64_t wall=realtime_ms();
    service_test_certificate(&claim,0,ids[0],cert_seed,1u,1u,wall-1000u,wall+240000u,cert[0]);
    service_test_certificate(&claim,1,ids[2],cert_seed,1u,2u,wall-1000u,wall+240000u,cert[1]);
    mesh_service_authority_v1_t authority[2]={0},middle_authority={0};
    mesh_mgmt_association_registry_t *registry[2]={0},*middle_registry=NULL;
    mesh_mgmt_association_t *s[2]={0},*side[2]={0};
    association_events_t events[2]={0},side_events[2]={0};
    mesh_mgmt_association_config_v1_t templates[2]={0};
    mesh_mgmt_peer_signer_config_v1_t publish_signer={0};
    uint64_t grant[2]={0};
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    for(size_t i=0;i<2u;++i) {
        size_t k=i*2u;
        check_equal(MESH_OK,mesh_service_authority_init_v1(&authority[i],f[k],claim.mesh_id_hash,cert_pub,12u,3u));
        for(size_t j=0;j<2u;++j)
            check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority[i],cert[j],sizeof(cert[j])));
        check_equal(MESH_OK,mesh_mgmt_association_registry_create_v1(n[k],&authority[i],2u,&registry[i]));
        mesh_mgmt_association_config_v1_t cfg={0};
        cfg.policy_generation=1u; cfg.deadline_ms=monotonic_ms()+30000u;
        cfg.on_event=association_event; cfg.event_context=&events[i];
        mesh_mgmt_peer_signer_config_v1_t *signer=&cfg.signer;
        memcpy(signer->private_key,principal[i],32u); memcpy(signer->trusted_issuer_key,cert_pub,32u);
        memcpy(signer->expected_mesh_id_hash,claim.mesh_id_hash,32u); memcpy(signer->local_transport_peer_id,ids[k],32u);
        memcpy(signer->hello.certificate,cert[i],sizeof(cert[i]));
        memcpy(signer->hello.issuer_chain_hash,issuer_hash,32u);
        memcpy(signer->hello.management_key,i?claim.responder_principal_key:claim.initiator_principal_key,32u);
        memcpy(signer->hello.managed_node_id,i?claim.responder_node_id:claim.initiator_node_id,32u);
        signer->hello.principal_type=MESH_MGMT_PRINCIPAL_NODE; signer->hello.major=MESH_MGMT_MAJOR_V1;
        signer->hello.min_minor=MESH_MGMT_MINOR_V1; signer->hello.max_minor=MESH_MGMT_MINOR_V1;
        signer->hello.features=MESH_MGMT_FEATURE_STREAM_TICKET; signer->hello.platform=MESH_MGMT_PLATFORM_OTHER;
        memcpy(signer->hello.build_version,"mesh-test",9u); signer->hello.build_version_len=9u;
        memset(signer->hello.connection_id,(int)(0x41u+i),16u); memset(signer->session_id,(int)(0x51u+i),16u);
        signer->hello.max_frame=1024u; signer->hello.max_digest_entries=8u; signer->hello.max_delta_batch=4u;
        signer->incarnation=1u; signer->first_sequence=1u; signer->frame_ttl_ms=15000u;
        mesh_mgmt_session_config_v1_t *session=&cfg.dispatch.session;
        memcpy(session->expected_mesh_id_hash,claim.mesh_id_hash,32u); memcpy(session->trusted_issuer_key,cert_pub,32u);
        memcpy(session->connection_id,signer->hello.connection_id,16u);
        session->min_minor=MESH_MGMT_MINOR_V1; session->max_minor=MESH_MGMT_MINOR_V1;
        session->features=signer->hello.features; session->max_frame=1024u;
        session->max_digest_entries=8u; session->max_delta_batch=4u;
        cfg.dispatch.replay.capacity=16u; cfg.dispatch.replay.ttl_ms=15000u;
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_create_v1(registry[i],&cfg,keys[k],&s[i]));
        check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registry[i],&claim,backend,
            monotonic_ms()+240000u,&cfg.policy_generation));
        check_equal(0u,mesh_service_authority_authorize_v1(&authority[i],&claim));
        uint8_t wrong[32]={0x42};
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_create_v1(registry[i],&cfg,wrong,&s[i]));
        check_equal(0u,mesh_service_authority_authorize_v1(&authority[i],&claim));
        check_equal(MESH_OK,mesh_mgmt_association_create_v1(registry[i],&cfg,keys[k],&s[i]));
        grant[i]=association_info(s[i]).grant_generation;
        check_true(grant[i]!=0u);
        templates[i]=cfg;
        mesh_mgmt_association_t *duplicate=NULL;
        check_equal(MESH_ERR_ALREADY_EXISTS,mesh_mgmt_association_create_v1(registry[i],&cfg,keys[k],&duplicate));
        check_equal(MESH_ERR_BUSY,mesh_mgmt_association_registry_destroy_v1(registry[i]));
        if(i==1u) publish_signer=cfg.signer;
    }
    uint64_t deadline=0u;
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,association_info(s[0]).state);
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,association_info(s[1]).state);
    check_equal(0u,association_info(s[0]).completed_writes);
    check_equal(0u,association_info(s[1]).completed_writes);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_open_v1(s[0],claim.initiator_node_id));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_open_v1(s[1],claim.initiator_node_id));
    /* Management grant cannot be converted into a Stream grant. */
    mesh_stream_bind_claims_v1_t forbidden={0}; mesh_service_claim_v1_t projected;
    memcpy(forbidden.mesh_id_hash,claim.mesh_id_hash,32u);
    memcpy(forbidden.initiator_node_id,claim.initiator_node_id,32u);
    memcpy(forbidden.initiator_principal_key,claim.initiator_principal_key,32u);
    memcpy(forbidden.responder_node_id,claim.responder_node_id,32u);
    memcpy(forbidden.responder_principal_key,claim.responder_principal_key,32u);
    forbidden.service=claim.service; forbidden.stream_id[0]=1u; forbidden.stream_epoch=1u; forbidden.admission_generation=1u;
    check_false(mesh_stream_bind_service_claim_v1(&forbidden,&projected));
    mesh_stream_mgmt_ticket_request_v1_t request={0}; request.stream_id[0]=0x61;
    request.stream_epoch=1u; request.admission_generation=1u; request.ttl_ms=30000u;
    request.service=test_service_scope();
    memcpy(request.service.network_uid,top->network_uid.bytes,16u);
    request.service.network_generation=top->network_generation; request.service.policy_epoch=top->policy_epoch;
    mesh_service_claim_v1_t application=claim; application.service=request.service;
    /* C publishes through its original underlay; B receives the real DHT
     * replication, then A performs a nonblocking GET on its own Fabric owner. */
    p2p_node_t *publisher_node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[2]));
    check_not_null(publisher_node);
    publish_signer.frame_ttl_ms = ROUTED_ACCESS_ADVERTISEMENT_TTL_MS;
    mesh_mgmt_service_publisher_v1_t publisher={0};
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_init_v1(&publisher,
        publisher_node,&publish_signer,1u));
    uint64_t published=0u;
    check_equal(MESH_MGMT_SERVICE_PUBLISHER_OK,mesh_mgmt_service_publisher_publish_scoped_cached_v1(
        &publisher,&application.service,&published));
    check_equal(1u,published);
    char key[MESH_MGMT_SCOPED_SERVICE_DHT_KEY_SIZE]; size_t key_len=0u;
    check_equal(MESH_MGMT_SERVICE_RECORD_OK,mesh_mgmt_scoped_service_dht_key_build_v1(
        application.mesh_id_hash,application.responder_node_id,&application.service,key,sizeof(key),&key_len));
    check_equal(MESH_MGMT_SCOPED_SERVICE_DHT_KEY_LENGTH,key_len);
    uint8_t advertisement[MESH_MGMT_SERVICE_FRAME_V1_MAX]; size_t advertisement_len=sizeof(advertisement);
    p2p_node_t *relay_node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[1]));
    p2p_node_t *requester_node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(f[0]));
    check_not_null(relay_node); check_not_null(requester_node);
    deadline=monotonic_ms()+5000u;
    int cached=P2P_ERR_NOT_FOUND;
    while(cached==P2P_ERR_NOT_FOUND && monotonic_ms()<deadline) {
        routing_poll_three(f);
        advertisement_len=sizeof(advertisement);
        cached=p2p_dht_get_cached(relay_node,key,advertisement,&advertisement_len);
    }
    check_equal(P2P_OK,cached);
    advertisement_len=sizeof(advertisement);
    check_equal(P2P_ERR_NOT_FOUND,p2p_dht_get_cached(requester_node,key,advertisement,&advertisement_len));
    mesh_mgmt_service_catalog_t *catalog=NULL;
    check_equal(MESH_OK,mesh_mgmt_service_catalog_create_v1(&authority[0],n[0],4u,ROUTED_ACCESS_ADVERTISEMENT_TTL_MS,&catalog));
    mesh_mgmt_service_record_v1_t selected={0};
    check_equal(MESH_ERR_NOT_FOUND,mesh_mgmt_service_catalog_select_v1(catalog,&application.service,&selected));
    mesh_service_scope_v1_t other=application.service; other.resource_digest[0]^=1u;
    check_equal(MESH_OK,mesh_mgmt_service_catalog_query_start_v1(catalog,&other,monotonic_ms()+5000u));
    check_equal(MESH_ERR_BUSY,mesh_mgmt_service_catalog_query_progress_v1(catalog,&selected));
    mesh_mgmt_service_catalog_query_cancel_v1(catalog);
    check_equal(MESH_ERR_NOT_FOUND,mesh_mgmt_service_catalog_query_progress_v1(catalog,&selected));
    check_equal(MESH_OK,mesh_mgmt_service_catalog_query_start_v1(catalog,&application.service,monotonic_ms()+5000u));
    check_equal(MESH_ERR_BUSY,mesh_mgmt_service_catalog_query_progress_v1(catalog,&selected));
    deadline=monotonic_ms()+5000u;
    int discovered=MESH_ERR_BUSY;
    while(discovered==MESH_ERR_BUSY && monotonic_ms()<deadline) {
        routing_poll_three(f);
        discovered=mesh_mgmt_service_catalog_query_progress_v1(catalog,&selected);
    }
    check_equal(MESH_OK,discovered);
    check_equal(application.responder_node_id,selected.owner_node_id,32u);
    check_equal(ids[2],selected.publisher.transport_peer_id,32u);
    check_true(!routing_ready(n[0],ids[2]));
    /* Only the actual requester cache is used for the negative parser cases.
     * The positive record above entered the catalog via DHT, not this fixture. */
    advertisement_len=sizeof(advertisement);
    check_equal(P2P_OK,p2p_dht_get_cached(requester_node,key,advertisement,&advertisement_len));
    advertisement[advertisement_len-1u]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_service_catalog_ingest_v1(catalog,application.responder_node_id,
        cert[1],sizeof(cert[1]),advertisement,advertisement_len));
    advertisement[advertisement_len-1u]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_service_catalog_ingest_v1(catalog,application.initiator_node_id,
        cert[1],sizeof(cert[1]),advertisement,advertisement_len));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_mgmt_service_catalog_ingest_v1(catalog,application.responder_node_id,
        cert[1],sizeof(cert[1]),advertisement,advertisement_len));
    check_equal(MESH_ERR_NOT_FOUND,mesh_mgmt_service_catalog_select_v1(catalog,&other,&selected));
    check_equal(MESH_OK,mesh_mgmt_service_catalog_select_v1(catalog,&application.service,&selected));
    check_equal(application.responder_node_id,selected.owner_node_id,32u);
    check_equal(ids[2],selected.publisher.transport_peer_id,32u);
    check_equal(0u,mesh_service_authority_authorize_v1(&authority[0],&application));
    /* A second independently enrolled/authorized peer uses the very same
     * Network registry as A-C. B is a destination for this association and
     * remains an opaque transit for A-C. Add it after discovery so the
     * service lookup above did not rely on a second candidate's absence. */
    mesh_service_claim_v1_t side_claim=claim;
    memset(side_claim.responder_node_id,0x35,32u);
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(middle_principal,side_claim.responder_principal_key));
    uint8_t middle_cert[MESH_MGMT_CERTIFICATE_V1_SIZE];
    service_test_certificate(&side_claim,1,ids[1],cert_seed,1u,3u,wall-1000u,wall+240000u,middle_cert);
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority[0],middle_cert,sizeof(middle_cert)));
    check_equal(MESH_OK,mesh_service_authority_init_v1(&middle_authority,f[1],claim.mesh_id_hash,cert_pub,2u,2u));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&middle_authority,cert[0],sizeof(cert[0])));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&middle_authority,middle_cert,sizeof(middle_cert)));
    check_equal(MESH_OK,mesh_mgmt_association_registry_create_v1(n[1],&middle_authority,1u,&middle_registry));
    uint64_t side_policy[2]={0},rejected_policy=0u;
    check_equal(MESH_ERR_INVALID_ARG,mesh_mgmt_association_policy_install_v1(registry[0],&application,backend,
        monotonic_ms()+60000u,&rejected_policy));
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registry[0],&side_claim,backend,
        monotonic_ms()+60000u,&side_policy[0]));
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_mgmt_association_policy_install_v1(registry[0],&side_claim,backend,
        monotonic_ms()+60000u,&rejected_policy));
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(middle_registry,&side_claim,backend,
        monotonic_ms()+60000u,&side_policy[1]));
    mesh_mgmt_association_config_v1_t side_cfg=templates[0];
    side_cfg.policy_generation=side_policy[0]; side_cfg.event_context=&side_events[0];
    mesh_mgmt_association_config_v1_t side_local_cfg=side_cfg;
    check_equal(MESH_OK,mesh_mgmt_association_create_v1(registry[0],&side_cfg,keys[0],&side[0]));
    side_cfg=templates[1]; side_cfg.policy_generation=side_policy[1]; side_cfg.event_context=&side_events[1];
    memcpy(side_cfg.signer.private_key,middle_principal,32u);
    memcpy(side_cfg.signer.local_transport_peer_id,ids[1],32u);
    memcpy(side_cfg.signer.hello.certificate,middle_cert,sizeof(middle_cert));
    memcpy(side_cfg.signer.hello.management_key,side_claim.responder_principal_key,32u);
    memcpy(side_cfg.signer.hello.managed_node_id,side_claim.responder_node_id,32u);
    check_equal(MESH_OK,mesh_mgmt_association_create_v1(middle_registry,&side_cfg,keys[1],&side[1]));
    mesh_mgmt_association_t *duplicate_side=NULL;
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_mgmt_association_create_v1(middle_registry,&side_cfg,keys[1],&duplicate_side));
    check_equal(MESH_OK,mesh_mgmt_association_open_v1(side[0],side_claim.responder_node_id));
    /* Discovery took place with no Noise session on either endpoint. Open
     * only A's independently authorized owner; C learns the random ID
     * from the actual first routed Noise flight, without a shared fixture ID. */
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,association_info(s[0]).state);
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,association_info(s[1]).state);
    check_equal(MESH_OK,mesh_mgmt_association_open_v1(s[0],selected.owner_node_id));
    check_equal(MESH_MGMT_ASSOCIATION_NOISE,association_info(s[0]).state);
    check_equal(MESH_MGMT_ASSOCIATION_IDLE,association_info(s[1]).state);
    check_equal(MESH_ERR_BUSY,mesh_mgmt_association_open_v1(s[0],selected.owner_node_id));
    deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline &&
          (association_info(s[0]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED ||
           association_info(s[1]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED ||
           association_info(side[0]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED ||
           association_info(side[1]).state!=MESH_MGMT_ASSOCIATION_ESTABLISHED)) {
        check_equal(MESH_OK,association_info(s[0]).result); check_equal(MESH_OK,association_info(s[1]).result);
        check_equal(MESH_OK,association_info(side[0]).result);
        check_equal(MESH_OK,association_info(side[1]).result);
        routing_poll_three(f);
    }
    const mesh_mgmt_dispatcher_v1_t *a=mesh_mgmt_association_dispatcher_v1(s[0]);
    const mesh_mgmt_dispatcher_v1_t *b=mesh_mgmt_association_dispatcher_v1(s[1]);
    check_not_null(a); check_not_null(b);
    check_equal(a->session.config.channel_binding,b->session.config.channel_binding,32u);
    check_equal(ids[2],a->session.remote_certificate.transport_peer_id,32u);
    check_equal(ids[0],b->session.remote_certificate.transport_peer_id,32u);
    check_equal(MESH_MGMT_FEATURE_STREAM_TICKET,a->session.negotiated.features);
    mesh_mgmt_association_info_v1_t left=association_info(s[0]),right=association_info(s[1]);
    const uint8_t zero_id[16]={0};
    check_true(memcmp(zero_id,left.association_id,sizeof(zero_id))!=0);
    check_equal(left.association_id,right.association_id,sizeof(left.association_id));
    check_true(memcmp(a->session.config.connection_id,b->session.config.connection_id,16u)!=0);
    const mesh_mgmt_dispatcher_v1_t *side_a=mesh_mgmt_association_dispatcher_v1(side[0]);
    const mesh_mgmt_dispatcher_v1_t *side_b=mesh_mgmt_association_dispatcher_v1(side[1]);
    check_not_null(side_a); check_not_null(side_b);
    check_equal(ids[1],side_a->session.remote_certificate.transport_peer_id,32u);
    check_equal(ids[0],side_b->session.remote_certificate.transport_peer_id,32u);
    check_equal(side_a->session.config.channel_binding,side_b->session.config.channel_binding,32u);
    check_true(memcmp(side_a->session.config.channel_binding,a->session.config.channel_binding,32u)!=0);
    mesh_mgmt_association_info_v1_t side_left=association_info(side[0]),side_right=association_info(side[1]);
    check_equal(side_left.association_id,side_right.association_id,16u);
    check_true(memcmp(side_left.association_id,left.association_id,16u)!=0);
    /* Admit an independent signed request on A-B before starting A-C's
     * actual automatic ticket exchange. Separate owner callbacks, sessions
     * and original native terminals must remain isolated. */
    uint8_t side_payload[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE]; size_t side_len=0u;
    check_equal(MESH_STREAM_MGMT_TICKET_OK,mesh_stream_mgmt_ticket_request_encode_v1(&request,
        side_payload,sizeof(side_payload),&side_len));
    const uint8_t *side_frame=NULL; size_t side_frame_len=0u; uint64_t side_ticket=0u;
    check_equal(MESH_OK,mesh_mgmt_association_build_v1(side[0],MESH_MGMT_KIND_STREAM_TICKET_REQUEST,
        side_payload,side_len,&side_frame,&side_frame_len));
    check_equal(MESH_OK,mesh_mgmt_association_send_v1(side[0],side_frame,side_frame_len,NULL,NULL,&side_ticket));
    check_true(association_info(side[0]).pending);
    qualify_automatic_ticket(f,n,s,authority,&application,&request,selected.owner_node_id,side_claim.responder_node_id,
        keys,principal,events,registry,templates,&claim,grant);
    deadline=monotonic_ms()+5000u;
    while((side_events[1].requests!=1u || association_info(side[0]).pending) && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(1u,side_events[1].requests); check_equal(claim.initiator_node_id,side_events[1].origin,32u);
    check_equal(side_left.completed_writes+1u,association_info(side[0]).completed_writes);
    check_equal(4u,events[1].requests); /* A-B never reaches C's dispatcher. */
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registry[0],side_policy[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(middle_registry,side_policy[1]));
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,association_info(side[0]).state);
    check_equal(MESH_ERR_UNAUTHORIZED,association_info(side[0]).result);
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,association_info(side[1]).state);
    check_equal(MESH_ERR_UNAUTHORIZED,association_info(side[1]).result);
    deadline=monotonic_ms()+5000u;
    while((association_info(side[0]).pending || association_info(side[1]).pending) && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(MESH_OK,mesh_mgmt_association_destroy_v1(side[0]));
    check_equal(MESH_OK,mesh_mgmt_association_destroy_v1(side[1]));
    side[0]=NULL; side[1]=NULL;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_create_v1(registry[0],&side_local_cfg,keys[0],&side[0]));
    uint64_t replacement_policy=0u;
    check_equal(MESH_OK,mesh_mgmt_association_policy_install_v1(registry[0],&side_claim,backend,
        monotonic_ms()+60000u,&replacement_policy));
    check_true(replacement_policy!=side_policy[0]);
    /* A certificate renewal is a new identity lifetime even with the
     * same principal and member keys. It cannot inherit an old policy. */
    uint8_t renewed[MESH_MGMT_CERTIFICATE_V1_SIZE];
    service_test_certificate(&side_claim,1,ids[1],cert_seed,2u,4u,wall-1000u,wall+240000u,renewed);
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority[0],renewed,sizeof(renewed)));
    side_local_cfg.policy_generation=replacement_policy;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_mgmt_association_create_v1(registry[0],&side_local_cfg,keys[0],&side[0]));
    check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registry[0],replacement_policy));
    check_equal(MESH_OK,mesh_mgmt_association_registry_destroy_v1(middle_registry));
    check_equal(0u,mesh_service_authority_authorize_v1(&authority[0],&side_claim));
    check_equal(grant[0],mesh_service_authority_authorize_v1(&authority[0],&claim));
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(s[0]).state);
    check_equal(MESH_MGMT_ASSOCIATION_ESTABLISHED,association_info(s[1]).state);
    mesh_service_authority_destroy_v1(&middle_authority);
    mesh_routing_status_v1_t before_relay={0};
    check_equal(MESH_OK,mesh_routing_get_status_v1(router[1],&before_relay));
    check_true(before_relay.delivered_frames>0u);
    mesh_mgmt_service_catalog_destroy_v1(catalog);
    size_t previous_requests=events[1].requests;
    ++request.stream_epoch;
    uint8_t payload[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE]; size_t payload_len=0u;
    check_equal(MESH_STREAM_MGMT_TICKET_OK,mesh_stream_mgmt_ticket_request_encode_v1(&request,payload,sizeof(payload),&payload_len));
    const uint8_t *frame=NULL; size_t len=0u;
    check_equal(MESH_OK,mesh_mgmt_association_build_v1(s[0],MESH_MGMT_KIND_STREAM_TICKET_REQUEST,payload,payload_len,&frame,&len));
    uint64_t completed=association_info(s[0]).completed_writes,write_ticket=0u;
    check_equal(MESH_OK,mesh_mgmt_association_send_v1(s[0],frame,len,NULL,NULL,&write_ticket));
    check_true(write_ticket!=0u);
    check_equal(completed,association_info(s[0]).completed_writes);
    deadline=monotonic_ms()+5000u;
    while((events[1].requests!=previous_requests+1u || association_info(s[0]).pending) && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(previous_requests+1u,events[1].requests); check_equal(claim.initiator_node_id,events[1].origin,32u);
    check_equal(completed+1u,association_info(s[0]).completed_writes);
    mesh_routing_status_v1_t relay={0}; check_equal(MESH_OK,mesh_routing_get_status_v1(router[1],&relay));
    check_true(relay.forward_written>0u); check_equal(before_relay.delivered_frames,relay.delivered_frames);
    /* Same signed MMP frame, carried in a new Noise record: MMP replay gate,
     * not Record deduplication, must reject it without a second event. */
    check_equal(MESH_OK,mesh_mgmt_association_send_v1(s[0],frame,len,NULL,NULL,&write_ticket));
    deadline=monotonic_ms()+5000u;
    while(association_info(s[1]).state!=MESH_MGMT_ASSOCIATION_CLOSED && monotonic_ms()<deadline)
        routing_poll_three(f);
    check_equal(MESH_MGMT_ASSOCIATION_CLOSED,association_info(s[1]).state);
    check_equal(MESH_MGMT_DISPATCH_REPLAYED,association_info(s[1]).last_dispatch);
    check_equal(previous_requests+1u,events[1].requests);
    for(size_t i=0;i<2u;++i) {
        mesh_mgmt_association_close_v1(s[i]);
        deadline=monotonic_ms()+5000u;
        while(association_info(s[i]).pending && monotonic_ms()<deadline) routing_poll_three(f);
        check_equal(MESH_OK,mesh_mgmt_association_destroy_v1(s[i]));
    }
    qualify_unified_access(f,n,router,top,issuer,keys,ids,principal,authority,registry,templates,
        &claim,&application,&request,&publisher,&side_claim,&side_cfg,renewed);
    mesh_mgmt_service_publisher_destroy_v1(&publisher);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_mgmt_association_policy_revoke_v1(registry[i],templates[i].policy_generation));
        check_equal(MESH_OK,mesh_mgmt_association_registry_destroy_v1(registry[i]));
        mesh_service_authority_destroy_v1(&authority[i]);
    }
}
#endif

static void test_routing_real_three(int stream_only) {
    uint8_t keys[3][32],ids[3][32],signing[3][32],authority[32],mesh_id[32];
    memset(authority,0x65,32u);
    char hex[3][65];
    for(size_t i=0;i<3u;++i) {
        memset(keys[i],(int)(0x41u+i),32u); memset(signing[i],(int)(0x51u+i),32u);
        check_equal(P2P_OK,p2p_public_key_from_private_key(keys[i],ids[i]));
        mesh_test_bytes_to_hex(ids[i],32u,hex[i],sizeof(hex[i]));
    }
    const char *endpoint_acl[]={hex[1]},*middle_acl[]={hex[0],hex[2]};
    const char *bootstrap[]={"127.0.0.1:23996"};
    uint8_t middle_neighbors[64]; memcpy(middle_neighbors,ids[0],32u); memcpy(middle_neighbors+32u,ids[2],32u);
    mesh_network_issuer_v1_t issuer={0};
    memset(issuer.key_id,0x66,32u);
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(authority,issuer.public_key));
    check_equal(SALTS_CRYPTO_OK,salts_crypto_sha256("routing-three",13u,mesh_id));
    mesh_fabric_t *f[3]={0};
    mesh_network_t *n[3]={0};
    mesh_routing_t *r[3]={0};
    mesh_network_t *n2[3]={0}; mesh_routing_t *r2[3]={0};
    mesh_routing_topology_v1_t top={0};
    memcpy(top.mesh_id,mesh_id,32u); memset(top.network_uid.bytes,0x45,16u);
    memcpy(top.issuer_key_id,issuer.key_id,32u);
    top.network_generation=1u; top.policy_epoch=1u; top.sequence=1u;
    top.not_before_unix_s=(uint64_t)time(NULL)-1u; top.not_after_unix_s=top.not_before_unix_s+300u;
    top.member_count=3u;
    mesh_routing_topology_v1_t top2=top;
    top2.network_uid.bytes[0]^=0x33u;
    routed_receiver_t receiver={0},receiver2={0};
    mesh_routing_endpoint_v1_t endpoint={.protocol_id=41u,.major=1u,.receive=routed_received,.context=&receiver};
    mesh_routing_endpoint_v1_t endpoint2=endpoint; endpoint2.context=&receiver2;
    for(size_t i=0;i<3u;++i) {
        mesh_fabric_config_v2_t cfg;
        mesh_fabric_config_init_v2(&cfg);
        cfg.underlay.listen_port=23995+(int)i; cfg.underlay.network_id="routing-three";
        cfg.underlay.identity_private_key=keys[i]; cfg.underlay.identity_private_key_size=32u;
        cfg.underlay.peer_allow_node_ids=i==1u?middle_acl:endpoint_acl;
        cfg.underlay.peer_allow_node_id_count=i==1u?2:1;
        if(i!=1u) { cfg.underlay.bootstrap_peers=bootstrap; cfg.underlay.bootstrap_count=1; }
        cfg.trusted_issuers=&issuer; cfg.trusted_issuer_count=1u;
        if(i==2u) cfg.max_packet_size=512u; /* remote Fabric, not the source MTU */
        if(i==1u) cfg.max_pending_sends=1u; /* shared native backpressure across Networks */
        check_equal(MESH_OK,mesh_fabric_create_v2(&cfg,&f[i]));
        mesh_network_spec_v2_t spec={0};
        spec.struct_size=sizeof(spec); spec.network_uid=top.network_uid; spec.name="routed";
        spec.generation=1u; spec.policy_epoch=1u; spec.mtu=i==1u?768u:1024u;
        spec.lifecycle=MESH_NETWORK_ACTIVE; spec.attach_mode=MESH_NETWORK_ATTACH_USERSPACE;
        spec.authorized_peer_count=i==1u?2u:1u;
        spec.authorized_peer_node_ids=i==1u?middle_neighbors:ids[1];
        core_sign_member(&spec,ids[i],mesh_id,&issuer,authority);
        check_equal(MESH_OK,mesh_fabric_attach_network_v2(f[i],&spec,&n[i]));
#ifdef MESH_TEST_ROUTED_STREAM
        mesh_routing_endpoint_v1_t stream_endpoint={.protocol_id=MESH_TRANSPORT_SECURE_PROTOCOL_ID,
            .major=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR,.minor=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR,
            .receive=mesh_transport_endpoint_registry_routed_receive_v1,.context=n[i]};
#ifdef MESH_TEST_ROUTED_MANAGEMENT
        mesh_routing_endpoint_v1_t management_endpoint={.protocol_id=MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID,
            .major=MESH_MGMT_ASSOCIATION_MAJOR,.minor=MESH_MGMT_ASSOCIATION_MINOR,
            .receive=mesh_mgmt_association_routed_receive_v1,.context=n[i]};
        if(stream_only==2) {
            /* A, B and C are all management AND application destinations.
             * B also forwards A-C traffic; transit permission does not
             * register the local MTS1 destination callback. */
            mesh_routing_endpoint_v1_t endpoints[]={management_endpoint,stream_endpoint};
            check_equal(MESH_OK,mesh_routing_create_v1(n[i],signing[i],endpoints,
                sizeof(endpoints)/sizeof(endpoints[0]),&r[i]));
        } else
#endif
        if(stream_only) {
            check_equal(MESH_OK,mesh_routing_create_v1(n[i],signing[i],i==1u?NULL:&stream_endpoint,
                i==1u?0u:1u,&r[i]));
        } else
#endif
        check_equal(MESH_OK,mesh_routing_create_v1(n[i],signing[i],i==2u?&endpoint:NULL,i==2u?1u:0u,&r[i]));
        routing_record(&top.members[i],&spec.local_membership,n[i],(uint8_t)(i==1u),signing[i]);
        check_equal(MESH_OK,mesh_routing_get_incarnation_v1(r[i],top.members[i].incarnation));
        if(stream_only) continue;
        spec.network_uid=top2.network_uid; spec.name="routed-second";
        core_sign_member(&spec,ids[i],mesh_id,&issuer,authority);
        check_equal(MESH_OK,mesh_fabric_attach_network_v2(f[i],&spec,&n2[i]));
        check_equal(MESH_OK,mesh_routing_create_v1(n2[i],signing[i],i==2u?&endpoint2:NULL,i==2u?1u:0u,&r2[i]));
        routing_record(&top2.members[i],&spec.local_membership,n2[i],(uint8_t)(i==1u),signing[i]);
        check_equal(MESH_OK,mesh_routing_get_incarnation_v1(r2[i],top2.members[i].incarnation));
    }
    qsort(top.members,top.member_count,sizeof(top.members[0]),routing_member_order);
    routing_edge(&top,ids[0],ids[1],1u); routing_edge(&top,ids[1],ids[2],2u);
    if(stream_only) { routing_edge(&top,ids[2],ids[1],1u); routing_edge(&top,ids[1],ids[0],2u); }
    routing_sort_edges(&top);
    if(!stream_only) {
        qsort(top2.members,top2.member_count,sizeof(top2.members[0]),routing_member_order);
        routing_edge(&top2,ids[0],ids[1],1u); routing_edge(&top2,ids[1],ids[2],2u);
        routing_sort_edges(&top2);
    }
    for(size_t i=0;i<3u;++i) {
        if(!stream_only) check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r2[i],&top,authority));
        check_equal(MESH_OK,routing_apply(r[i],&top,authority));
        if(!stream_only) check_equal(MESH_OK,routing_apply(r2[i],&top2,authority));
    }
    check_equal(MESH_OK,mesh_fabric_start_v2(f[1]));
    check_equal(MESH_OK,mesh_fabric_start_v2(f[0]));
    check_equal(MESH_OK,mesh_fabric_start_v2(f[2]));
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        if(routing_ready(n[0],ids[1]) && routing_ready(n[1],ids[0]) &&
           routing_ready(n[1],ids[2]) && routing_ready(n[2],ids[1]) &&
           (stream_only || (routing_ready(n2[0],ids[1]) && routing_ready(n2[1],ids[0]) &&
           routing_ready(n2[1],ids[2]) && routing_ready(n2[2],ids[1])))) break;
    }
    check_true(routing_ready(n[0],ids[1])); check_true(routing_ready(n[1],ids[0]));
    check_true(routing_ready(n[1],ids[2])); check_true(routing_ready(n[2],ids[1]));
    check_true(!routing_ready(n[0],ids[2])); check_true(!routing_ready(n[2],ids[0]));
#ifdef MESH_TEST_ROUTED_STREAM
    if(stream_only) {
#ifdef MESH_TEST_ROUTED_MANAGEMENT
        if(stream_only==2) qualify_routed_management(f,n,r,keys,ids,&top,authority);
        else
#endif
        qualify_routed_stream(f,n,r,keys,ids,&top,authority);
        for(size_t i=0;i<3u;++i) {
            check_equal(MESH_OK,mesh_fabric_destroy_v2(f[i]));
            check_equal(MESH_OK,mesh_routing_destroy_v1(r[i]));
        }
        return;
    }
#endif
    check_true(routing_ready(n2[0],ids[1])); check_true(routing_ready(n2[1],ids[0]));
    check_true(routing_ready(n2[1],ids[2])); check_true(routing_ready(n2[2],ids[1]));
    check_true(!routing_ready(n2[0],ids[2])); check_true(!routing_ready(n2[2],ids[0]));
    mesh_routing_route_v1_t route={0};
    check_equal(MESH_OK,mesh_routing_lookup_v1(r[0],ids[2],&route));
    check_equal(3u,route.member_count); check_equal(ids[1],route.first_hop.remote_member_id,32u);
    const mesh_delivery_backend_v1_t *backend=mesh_routing_delivery_backend_v1();
    check_equal(MESH_DELIVERY_ROUTED,backend->mode);
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,mesh_id,32u); target.network_uid=top.network_uid;
    memcpy(target.member_id,ids[2],32u); target.protocol_id=41u; target.major=1u;
    mesh_delivery_path_v1_t plan={0};
    check_equal(MESH_OK,backend->resolve(n[0],&target,&plan));
    check_equal(1u,plan.route_generation); check_equal(MESH_DELIVERY_ROUTED,plan.mode);
    check_equal(512u,route.frame_limit);
    check_equal(512u-60u-6u-64u,plan.payload_limit);
    check_equal(ids[1],plan.first_hop.remote_member_id,32u);
    check_equal(MESH_ROUTING_PROTOCOL_ID,plan.egress_protocol_id);
    mesh_delivery_target_v1_t target2=target; target2.network_uid=top2.network_uid;
    mesh_delivery_path_v1_t plan2={0},denied={0};
    check_equal(MESH_OK,backend->resolve(n2[0],&target2,&plan2));
    check_equal(MESH_ERR_UNAUTHORIZED,backend->resolve(n2[0],&target,&denied));
    check_true(memcmp(plan.route_digest,plan2.route_digest,32u)!=0);
    const uint8_t payload[512u-60u-6u-64u]={0x89,0,0x27,0x10,0xff};
    const uint8_t payload2[]={0x19,0x02,0x39};
    fabric_core_terminal_t sent={0},sent2={0};
    check_equal(MESH_ERR_UNAUTHORIZED,backend->send(n2[0],&plan,payload,sizeof(payload),core_terminal,&sent));
    check_equal(0u,sent.calls);
    /* A valid signed record still cannot bypass the MRP owner through the raw Fabric API. */
    uint8_t raw[512]; size_t raw_len=0;
    check_equal(MESH_OK,mesh_routing_encode_data_v1(r[0],&route,41u,1u,0u,payload,sizeof(payload),
        raw,sizeof(raw),&raw_len));
    mesh_routing_data_view_v1_t cross={0};
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_admit_data_v1(r2[1],ids[0],raw,raw_len,&cross));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_send_frame_v1(n[0],ids[1],route.first_hop.generation,
        MESH_ROUTING_PROTOCOL_ID,MESH_ROUTING_PROTOCOL_MAJOR,0u,raw,raw_len,core_terminal,&sent));
    check_equal(0u,sent.calls);
    mesh_delivery_path_v1_t corrupt=plan; corrupt.route_digest[0]^=1u;
    check_equal(MESH_ERR_STALE_EPOCH,backend->send(n[0],&corrupt,payload,sizeof(payload),core_terminal,&sent));
    corrupt=plan; corrupt.target.protocol_id=42u;
    check_equal(MESH_ERR_STALE_EPOCH,backend->send(n[0],&corrupt,payload,sizeof(payload),core_terminal,&sent));
    corrupt=plan; ++corrupt.egress_registration_generation;
    check_equal(MESH_ERR_STALE_EPOCH,backend->send(n[0],&corrupt,payload,sizeof(payload),core_terminal,&sent));
    corrupt=plan; corrupt.mode=MESH_DELIVERY_DIRECT;
    check_equal(MESH_ERR_INVALID_ARG,backend->send(n[0],&corrupt,payload,sizeof(payload),core_terminal,&sent));
    uint8_t oversized[sizeof(payload)+1u]={0};
    /* Fits local source frame, exceeds the signed remote path limit by one. */
    check_equal(MESH_ERR_INVALID_ARG,backend->send(n[0],&plan,oversized,sizeof(oversized),core_terminal,&sent));
    check_equal(MESH_ERR_INVALID_ARG,mesh_routing_encode_data_v1(r[0],&route,41u,1u,0u,
        oversized,sizeof(oversized),raw,sizeof(raw),&raw_len));
    check_equal(0u,sent.calls);
    check_equal(MESH_OK,backend->send(n[0],&plan,payload,sizeof(payload),core_terminal,&sent));
    check_equal(MESH_OK,backend->send(n2[0],&plan2,payload2,sizeof(payload2),core_terminal,&sent2));
    mesh_routing_status_v1_t middle={0},middle2={0};
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r[1],&middle));
        check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
        if(sent.calls==1u && receiver.calls==1u && middle.forward_written==1u &&
           sent2.calls==1u && receiver2.calls==1u && middle2.forward_written==1u) break;
    }
    check_equal(1u,sent.calls); check_equal(P2P_OK,sent.status); check_true(sent.current);
    check_equal(1u,middle.forward_admitted); check_equal(1u,middle.forward_written);
    check_equal(0u,middle.forward_failed); check_equal(1u,receiver.calls);
    check_equal(ids[0],receiver.source,32u); check_equal(ids[2],receiver.destination,32u);
    check_equal(41u,receiver.protocol); check_equal(sizeof(payload),receiver.length);
    check_equal(payload,receiver.payload,sizeof(payload));
    check_equal(1u,sent2.calls); check_equal(P2P_OK,sent2.status); check_true(sent2.current);
    check_equal(1u,middle2.forward_written); check_equal(1u,receiver2.calls);
    check_equal(ids[0],receiver2.source,32u); check_equal(ids[2],receiver2.destination,32u);
    check_equal(sizeof(payload2),receiver2.length); check_equal(payload2,receiver2.payload,sizeof(payload2));
    check_equal(mesh_id,receiver.mesh_id,32u); check_equal(mesh_id,receiver2.mesh_id,32u);
    check_equal(top.network_uid.bytes,receiver.network_uid.bytes,16u);
    check_equal(top2.network_uid.bytes,receiver2.network_uid.bytes,16u);
    check_equal(route.topology_digest,receiver.topology_digest,32u);
    check_true(memcmp(receiver.topology_digest,receiver2.topology_digest,32u)!=0);

    /* Restart routing C without resetting Fabric or its authenticated link.
     * A previously signed topology cannot reactivate the new incarnation. */
    uint8_t old_nonce[32],new_nonce[32];
    check_equal(MESH_OK,mesh_routing_get_incarnation_v1(r[2],old_nonce));
    check_equal(MESH_OK,mesh_routing_destroy_v1(r[2])); r[2]=NULL;
    check_equal(MESH_OK,mesh_routing_create_v1(n[2],signing[2],&endpoint,1u,&r[2]));
    check_equal(MESH_OK,mesh_routing_get_incarnation_v1(r[2],new_nonce));
    check_true(memcmp(old_nonce,new_nonce,32u)!=0);
    check_equal(MESH_ERR_UNAUTHORIZED,routing_apply(r[2],&top,authority));
    fabric_core_terminal_t old_send={0};
    check_equal(MESH_OK,backend->send(n[0],&plan,payload,sizeof(payload),core_terminal,&old_send));
    mesh_routing_status_v1_t c_status={0};
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r[2],&c_status));
        check_equal(MESH_OK,mesh_routing_get_status_v1(r[1],&middle));
        if(c_status.rejected_frames && old_send.calls && middle.forward_written==2u) break;
    }
    check_equal(1u,receiver.calls); check_equal(1u,c_status.rejected_frames);
    check_equal(2u,middle.forward_written); check_equal(0u,middle.pending_forwards);
    check_equal(1u,old_send.calls); check_equal(P2P_OK,old_send.status);
    top.sequence=2u;
    memcpy(top.members[routing_index(&top,ids[2])].incarnation,new_nonce,32u);
    for(size_t i=0;i<3u;++i) check_equal(MESH_OK,routing_apply(r[i],&top,authority));
    check_equal(MESH_ERR_STALE_EPOCH,backend->send(n[0],&plan,payload,sizeof(payload),core_terminal,&old_send));
    check_equal(MESH_OK,mesh_routing_lookup_v1(r[0],ids[2],&route));
    check_equal(MESH_OK,backend->resolve(n[0],&target,&plan));
    fabric_core_terminal_t fresh={0};
    check_equal(MESH_OK,backend->send(n[0],&plan,payload,sizeof(payload),core_terminal,&fresh));
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r[1],&middle));
        if(fresh.calls && receiver.calls==2u && middle.forward_written==3u) break;
    }
    check_equal(2u,receiver.calls); check_equal(1u,fresh.calls);
    check_equal(3u,middle.forward_written); check_equal(0u,middle.pending_forwards);
    top.sequence=3u; top.members[routing_index(&top,ids[1])].transit=0u;
    /* Revoked middle rejects old signed DATA even if the source has not yet
     * received the new topology. No reroute or implicit retry. */
    check_equal(MESH_OK,routing_apply(r[1],&top,authority));
    fabric_core_terminal_t revoked={0};
    check_equal(MESH_OK,backend->send(n[0],&plan,payload,sizeof(payload),core_terminal,&revoked));
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r[1],&middle));
        if(revoked.calls && middle.rejected_frames) break;
    }
    check_equal(2u,receiver.calls); check_equal(1u,middle.rejected_frames);
    check_equal(3u,middle.forward_admitted);
    check_equal(MESH_OK,routing_apply(r[0],&top,authority));
    check_equal(MESH_ERR_NOT_FOUND,mesh_routing_lookup_v1(r[0],ids[2],&route));
    /* Retirement/revocation in the first logical Network must not disturb
     * the original copied route on the second Network. */
    check_equal(MESH_OK,mesh_routing_destroy_v1(r[1])); r[1]=NULL;
    check_equal(MESH_OK,mesh_fabric_detach_network_v2(f[1],&top.network_uid,1000u));
    fabric_core_terminal_t surviving={0};
    check_equal(MESH_OK,backend->send(n2[0],&plan2,payload2,sizeof(payload2),core_terminal,&surviving));
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
        if(surviving.calls && receiver2.calls==2u && middle2.forward_written==2u) break;
    }
    check_equal(2u,receiver.calls); check_equal(2u,receiver2.calls);
    check_equal(1u,surviving.calls); check_equal(P2P_OK,surviving.status);
    check_equal(2u,middle2.forward_written); check_equal(0u,middle2.forward_failed);

    /* Deterministic ingress burst at the actual registered MRP callback
     * boundary. Real A/B READY links and signed source packets, no fabricated
     * proofs or send terminals. Invoke ingress before Owner progress to
     * guarantee queue saturation independent of TCP read batching. The
     * subsequent forward uses the real B-C CNet native owner. */
    mesh_fabric_protocol_v1_t mrp={0};
    check_equal(MESH_OK,mesh_network_get_protocol_v1(n2[1],MESH_ROUTING_PROTOCOL_ID,&mrp));
    mesh_routing_route_v1_t burst_route={0};
    check_equal(MESH_OK,mesh_routing_lookup_v1(r2[0],ids[2],&burst_route));
    for(size_t i=0;i<=MESH_ROUTING_FORWARD_LIMIT;++i) {
        check_equal(MESH_OK,mesh_routing_encode_data_v1(r2[0],&burst_route,41u,1u,0u,
            payload2,sizeof(payload2),raw,sizeof(raw),&raw_len));
        int admitted=mrp.authorize(n2[1],MESH_NETWORK_PACKET_IN,ids[0],raw,raw_len,mrp.context);
        check_equal(i<MESH_ROUTING_FORWARD_LIMIT?1:0,admitted);
        if(admitted) mrp.receive(n2[1],ids[0],raw,raw_len,mrp.context);
    }
    check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
    check_equal(MESH_ROUTING_FORWARD_LIMIT,middle2.queued_forwards);
    check_equal(MESH_ROUTING_FORWARD_LIMIT,middle2.queue_peak);
    check_equal(1u,middle2.queue_rejections); check_equal(1u,middle2.rejected_frames);
    check_equal(0u,middle2.pending_forwards);
    check_equal(2u,middle2.forward_admitted);
    /* The rejected packet's sequence was consumed; no implicit retry. */
    mesh_routing_data_view_v1_t replay={0};
    check_equal(MESH_ERR_STALE_EPOCH,mesh_routing_admit_data_v1(r2[1],ids[0],raw,raw_len,&replay));
    /* Failed topology replacement does not discard the existing queue. */
    check_equal(MESH_ERR_STALE_EPOCH,routing_apply(r2[1],&top2,authority));
    check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
    check_equal(MESH_ROUTING_FORWARD_LIMIT,middle2.queued_forwards);

    /* Exactly one native forward admission on the original B owner. Its
     * terminal cannot run inline and must remain owned through retirement. */
    check_equal(MESH_OK,mesh_fabric_poll_v2(f[1],0));
    check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
    check_equal(3u,middle2.forward_admitted); check_equal(1u,middle2.pending_forwards);
    size_t budget=0u;
    check_equal(MESH_OK,mesh_network_get_send_budget_v1(n2[1],&budget)); check_equal(0u,budget);
    check_equal(MESH_ROUTING_FORWARD_LIMIT-1u,middle2.queued_forwards);
    ++top2.sequence; top2.members[routing_index(&top2,ids[1])].transit=0u;
    check_equal(MESH_OK,routing_apply(r2[1],&top2,authority));
    check_equal(MESH_OK,routing_apply(r2[2],&top2,authority));
    check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
    check_equal(0u,middle2.queued_forwards);
    check_equal(MESH_ROUTING_FORWARD_LIMIT-1u,middle2.queued_retired);
    check_equal(MESH_ROUTING_FORWARD_LIMIT-1u,middle2.forward_failed);
    check_equal(1u,middle2.pending_forwards);
    check_equal(MESH_ERR_BUSY,mesh_routing_destroy_v1(r2[1]));
    check_equal(MESH_ERR_NOT_FOUND,mesh_network_get_protocol_v1(n2[1],MESH_ROUTING_PROTOCOL_ID,&mrp));
    mesh_routing_status_v1_t retired_destination={0};
    for(size_t j=0;j<1000u;++j) {
        routing_poll_three(f);
        check_equal(MESH_OK,mesh_routing_get_status_v1(r2[1],&middle2));
        check_equal(MESH_OK,mesh_routing_get_status_v1(r2[2],&retired_destination));
        if(!middle2.pending_forwards &&
           (middle2.forward_terminal_failed || retired_destination.rejected_frames)) break;
    }
    check_equal(0u,middle2.pending_forwards);
    check_equal(MESH_ROUTING_FORWARD_LIMIT,middle2.forward_failed);
    check_equal(1u,middle2.forward_terminal_failed+middle2.forward_terminal_retired);
    if(middle2.forward_terminal_retired) check_equal(1u,retired_destination.rejected_frames);
    check_equal(2u,middle2.forward_written);
    check_equal(2u,receiver2.calls);
    check_equal(MESH_OK,mesh_routing_destroy_v1(r2[1])); r2[1]=NULL;

    for(size_t i=0;i<3u;++i) {
        check_equal(MESH_OK,mesh_fabric_destroy_v2(f[i]));
        check_equal(MESH_OK,mesh_routing_destroy_v1(r[i]));
        check_equal(MESH_OK,mesh_routing_destroy_v1(r2[i]));
    }
}
#endif

spec("mesh path regressions") {
#ifdef MESH_TEST_ROUTING
    it("routes signed opaque DATA across two isolated Networks with restart and transit revocation") {
        test_routing_real_three(0);
    }
#endif
#ifdef MESH_TEST_ROUTED_STREAM
    it("transfers a fragmented encrypted Stream across an actual nonadjacent routed path") {
        test_routing_real_three(1);
    }
#endif
#ifdef MESH_TEST_ROUTED_MANAGEMENT
    it("automatically opens a routed Stream through authenticated MMP tickets and rejects signed replay") {
        test_routing_real_three(2);
    }
#endif
    it("composes independent protocols and atomically replaces Fabric snapshots without VPN") {
        test_core_protocol_factory_transaction();
    }
    describe("configuration") {
        it("rejects incomplete counted arrays") {
            test_mesh_config_rejects_incomplete_counted_arrays();
        }
    }

    describe("protocol attachment") {
        it("dispatches distinct protocol prefixes on one real P2P owner and detaches independently") {
            test_protocol_attachment_real_path();
        }
    }

    describe("ice signaling") {
        it("rejects activation and leaves ICE disabled") {
            test_ice_runtime_lifecycle();
        }

        it("rejects ICE on two nodes while preserving the existing P2P path") { test_ice_rejected_two_nodes_keep_p2p(); }

        it("rejects routed ice until origin identity is authenticated end to end") {
            test_routed_ice_fails_closed_without_end_to_end_identity();
        }
    }

    describe("path selection") {
        it("recommends the lowest bounded metric without changing forwarding") {
            test_path_metric_recommends_lower_bounded_cost();
        }

        it("treats unknown measurements as a conservative upper bound") {
            test_path_metric_penalizes_unknown_measurements();
        }

        it("distinguishes learned candidates by next hop identity") {
            test_path_metric_distinguishes_learned_next_hop_identity();
        }

        it("preserves authenticated stream metric provenance") {
            test_path_metric_preserves_authenticated_stream_provenance();
        }

        it("scores only fields marked available") {
            test_path_metric_scores_only_available_measurements();
        }

        it("keeps unavailable pinned policy fail closed") {
            test_path_metric_keeps_unavailable_policy_fail_closed();
        }

        it("saturates metric arithmetic instead of overflowing") {
            test_path_metric_cost_saturates_without_overflow();
        }

        it("requires a sustained material improvement before qualifying a switch") {
            test_path_hysteresis_requires_sustained_improvement();
        }

        it("rejects absolute and relative gains below hysteresis thresholds") {
            test_path_hysteresis_rejects_small_improvements();
        }

        it("restarts the observation window when the recommendation changes") {
            test_path_hysteresis_resets_when_recommendation_changes();
        }

        it("restarts the observation window when path identity changes") {
            test_path_hysteresis_tracks_current_and_recommended_identity();
        }

        it("bypasses the window only for a hard failure") {
            test_path_hysteresis_bypasses_window_only_for_hard_failure();
        }

        it("retains multiple observed next hops without equal-cost churn") {
            test_path_observer_retains_multiple_next_hops_without_churn();
        }

        it("bounds and replaces observed next hops per destination") {
            test_path_observer_bounds_and_replaces_per_destination();
        }

        it("enforces the alternate destination capacity") {
            test_path_observer_enforces_destination_capacity();
        }

        it("expires and reuses alternate observation entries") {
            test_path_observer_expires_and_reuses_entries();
        }

        it("snapshots identity-aware path diagnostics") {
            test_path_observer_snapshots_identity_aware_diagnostics();
        }

        it("records path trace only when diagnostic semantics change") {
            test_path_trace_records_only_semantic_changes();
        }

        it("bounds path trace and snapshots the newest ordered window") {
            test_path_trace_bounds_and_snapshots_newest_window();
        }

        it("validates the V1 path trace API and returns an empty page") {
            test_path_trace_public_v1_validates_and_returns_empty_page();
        }

        it("rejects invalid alternate observations") {
            test_path_observer_rejects_invalid_observations();
        }

        it("prefers direct path over relay") { test_direct_path_preferred_over_relay(); }

        it("allows pinned route policy to override direct path") {
            test_pinned_route_overrides_direct_path();
        }

        it("keeps non-mesh pinned routes closed without an egress role") {
            test_non_mesh_pinned_route_requires_explicit_egress_role();
        }

        it("delivers non-mesh pinned routes only through explicit local egress") {
            test_non_mesh_pinned_route_uses_local_egress_role();
        }
    }

    describe("peer admission") {
        it("rejects peers outside the admission allowlist") {
            test_peer_admission_allowlist();
        }

        it("rejects peers outside the identity allowlist") {
            test_peer_admission_identity_allowlist();
        }

        it("rejects peers outside the protocol-major policy") {
            test_peer_admission_protocol_major();
        }

        it("rejects learned routes outside the admission allowlist") {
            test_peer_admission_blocks_learned_routes();
        }

        it("rejects duplicate virtual ip peer admission") {
            test_peer_admission_rejects_duplicate_virtual_ip();
        }
    }

    describe("packet policy") {
        it("keeps an empty policy configuration permissive") {
            test_packet_policy_empty_configuration_remains_permissive();
        }

        it("uses first-match semantics for direction and port") {
            test_packet_policy_filters_by_direction_and_port();
        }
    }

    describe("identity") {
        it("validates configured node identity secrets") {
            test_mesh_identity_secret_config_validation();
        }
    }

    describe("magic dns") {
        it("resolves configured static mesh names") {
            test_magic_dns_static_records();
        }
    }
}
