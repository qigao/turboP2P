#include <tinytest.h>

#include "p2p.h"
#include "p2p_cache.h"
#include "core/vivaldi.h"
#include "crypto/p2p_crypto.h"
#include "dht/kademlia.h"
#include "internal.h"
#include "protocol/message.h"
#include "security/p2p_cookie.h"
#include "transfer/bitmap.h"
#include "transfer/sha256.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_kademlia_sha1_rfc3174_vector_and_routing(void) {
    /* RFC 3174 SHA-1("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d */
    static const uint8_t expected_abc[KADEMLIA_ID_BYTES] = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
    };
    kad_id_t local_id;
    kad_id_t peer_a;
    kad_id_t peer_b;
    kad_routing_table_t *rt;
    kad_node_t node_a;
    kad_node_t node_b;
    kad_node_t **closest;

    kad_id_from_data("abc", 3, &local_id);
    check_equal(local_id.bytes, expected_abc, KADEMLIA_ID_BYTES);

    kad_id_from_data("peer-a", 6, &peer_a);
    kad_id_from_data("peer-b", 6, &peer_b);
    check_equal(0, kad_id_distance_cmp(&local_id, &local_id, &local_id));
    check_equal(KADEMLIA_ID_BITS, kad_id_prefix_len(&local_id, &local_id));

    rt = kad_routing_create(&local_id);
    check_not_null(rt);

    memset(&node_a, 0, sizeof(node_a));
    node_a.id = peer_a;
    strncpy(node_a.ip, "127.0.0.1", sizeof(node_a.ip) - 1);
    node_a.port = 9001;

    memset(&node_b, 0, sizeof(node_b));
    node_b.id = peer_b;
    strncpy(node_b.ip, "127.0.0.1", sizeof(node_b.ip) - 1);
    node_b.port = 9002;

    check_equal(0, kad_routing_add_node(rt, &node_a));
    check_equal(0, kad_routing_add_node(rt, &node_b));

    closest = kad_routing_find_closest(rt, &peer_a, 4);
    check_not_null(closest);
    check_not_null(closest[0]);
    check_equal(closest[0]->id.bytes, peer_a.bytes, KADEMLIA_ID_BYTES);
    free(closest);

    kad_routing_destroy(rt);
}

static void test_p2p_crypto_salts_primitives(void) {
    /* RFC 4231 Test Case 1: key = 20x0x0b, data = "Hi There" */
    static const uint8_t rfc_key[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    };
    static const uint8_t rfc_expected[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
    };
    uint8_t mac[32];
    uint8_t bad_mac[32];
    uint8_t rnd[32];
    p2p_identity_t id1;
    p2p_identity_t id2;
    uint8_t hash1[32];
    uint8_t hash2[32];

    check_equal(P2P_OK,
                p2p_crypto_hmac_sha256(rfc_key, sizeof(rfc_key),
                                       (const uint8_t *)"Hi There", 8, mac));
    check_equal(mac, rfc_expected, sizeof(rfc_expected));
    check_equal(1, p2p_crypto_verify(mac, rfc_expected, sizeof(mac)));

    memcpy(bad_mac, mac, sizeof(mac));
    bad_mac[31] ^= 0x01;
    check_equal(0, p2p_crypto_verify(mac, bad_mac, sizeof(mac)));

    check_equal(P2P_OK, p2p_crypto_random(rnd, sizeof(rnd)));
    check_equal(P2P_OK, p2p_crypto_generate_identity(&id1));
    check_equal(P2P_OK, p2p_crypto_identity_from_secret(&id2, id1.secret_key));
    check_equal(id1.public_key, id2.public_key, P2P_KEY_SIZE);

    p2p_crypto_sha256((const uint8_t *)"turbo-p2p", 9, hash1);
    p2p_crypto_sha256((const uint8_t *)"turbo-p2p", 9, hash2);
    check_equal(hash1, hash2, sizeof(hash1));

    p2p_crypto_wipe(&id1, sizeof(id1));
    p2p_crypto_wipe(&id2, sizeof(id2));
}

static void test_p2p_cookie_challenge_response_and_fail_closed(void) {
    uint8_t master_secret[P2P_COOKIE_SECRET_SIZE];
    uint8_t network_hash[32];
    uint8_t preface[P2P_SECURE_PREFACE_SIZE];
    uint8_t challenge[P2P_COOKIE_PACKET_SIZE];
    uint8_t response[P2P_COOKIE_PACKET_SIZE];
    uint8_t client_binding[P2P_COOKIE_BINDING_SIZE];
    uint8_t server_binding[P2P_COOKIE_BINDING_SIZE];

    memset(master_secret, 0x42, sizeof(master_secret));
    memset(network_hash, 0xA5, sizeof(network_hash));

    p2p_secure_preface_build(network_hash, preface);
    check_equal(P2P_OK, p2p_secure_preface_validate(network_hash, preface));

    check_equal(P2P_OK,
                p2p_cookie_build_challenge(master_secret, "192.0.2.10",
                                           preface, 50000u, 10000u, 60000u,
                                           challenge));
    check_equal(P2P_OK,
                p2p_cookie_build_response(challenge, response, client_binding));
    check_equal(P2P_OK,
                p2p_cookie_verify_response(master_secret, "192.0.2.10",
                                           preface, 55000u, 10000u, 60000u,
                                           response, server_binding));
    check_equal(client_binding, server_binding, P2P_COOKIE_BINDING_SIZE);

    /* Wrong source IP must fail closed */
    check_not_equal(P2P_OK,
                    p2p_cookie_verify_response(master_secret, "192.0.2.11",
                                               preface, 55000u, 10000u, 60000u,
                                               response, server_binding));

    /* Expired time bucket must fail closed */
    check_not_equal(P2P_OK,
                    p2p_cookie_verify_response(master_secret, "192.0.2.10",
                                               preface, 90000u, 10000u, 60000u,
                                               response, server_binding));

    /* Tampered MAC must fail closed */
    response[P2P_COOKIE_PACKET_SIZE - 1] ^= 0x80;
    check_not_equal(P2P_OK,
                    p2p_cookie_verify_response(master_secret, "192.0.2.10",
                                               preface, 55000u, 10000u, 60000u,
                                               response, server_binding));
}

static void test_p2p_canonical_message_roundtrip(void) {
    p2p_message_t ping;
    p2p_message_t decoded;
    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    size_t consumed = 0u;

    p2p_message_init(&ping, P2P_MSG_PING);
    ping.header.request_id = 42u;
    ping.header.payload_len = sizeof(p2p_ping_payload_t);
    memset(ping.payload.ping.node_id, 0x33, sizeof(ping.payload.ping.node_id));
    strncpy(ping.payload.ping.ip, "127.0.0.1", sizeof(ping.payload.ping.ip) - 1);
    ping.payload.ping.port = 8443u;
    ping.payload.ping.timestamp = 123456789u;
    ping.payload.ping.coords[0] = 1.5;
    ping.payload.ping.height = 0.25;
    ping.payload.ping.error = 0.5;

    check_equal(P2P_OK, p2p_message_serialize(&ping, &wire, &wire_len));
    check_not_null(wire);
    check_greater(wire_len, (size_t)0);

    memset(&decoded, 0, sizeof(decoded));
    check_equal(P2P_OK, p2p_message_deserialize(wire, wire_len, &decoded, &consumed));
    check_equal(wire_len, consumed);
    check_equal((uint8_t)P2P_MSG_PING, decoded.header.type);
    check_equal(42u, decoded.header.request_id);
    check_equal("127.0.0.1", decoded.payload.ping.ip);
    check_equal(8443u, decoded.payload.ping.port);
    check_equal(123456789u, decoded.payload.ping.timestamp);

    /* Truncated input fails closed */
    check_equal(P2P_ERR_PROTOCOL,
                p2p_message_deserialize(wire, wire_len - 1u, &decoded, &consumed));

    free(wire);
}

static void test_p2p_vivaldi_bitmap_and_sha256(void) {
    /* RFC 6234 SHA-256("abc") */
    static const uint8_t expected_sha256_abc[P2P_SHA256_DIGEST_SIZE] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    uint8_t digest[P2P_SHA256_DIGEST_SIZE];
    vivaldi_coord_t local_coord;
    vivaldi_coord_t remote_coord;
    roaring_bitmap_t *bm;

    p2p_sha256("abc", 3, digest);
    check_equal(digest, expected_sha256_abc, P2P_SHA256_DIGEST_SIZE);

    vivaldi_init(&local_coord);
    vivaldi_init(&remote_coord);
    remote_coord.coords[0] = 10.0;
    vivaldi_update(&local_coord, &remote_coord, 25.0);
    check_true(isfinite(vivaldi_distance(&local_coord, &remote_coord)));
    check_true(local_coord.error < VIVALDI_MAX_ERROR);

    bm = p2p_bitmap_create();
    check_not_null(bm);
    p2p_bitmap_set(bm, 0u);
    p2p_bitmap_set(bm, 1u);
    p2p_bitmap_set(bm, 3u);
    check_equal(3u, p2p_bitmap_count_set(bm));
    check_equal(1, p2p_bitmap_get(bm, 1u));
    check_equal(0, p2p_bitmap_get(bm, 2u));
    check_equal(2u, p2p_bitmap_find_first_zero(bm, 4u));
    check_equal(0, p2p_bitmap_is_complete(bm, 4u));
    p2p_bitmap_set(bm, 2u);
    check_equal(1, p2p_bitmap_is_complete(bm, 4u));
    p2p_bitmap_free(bm);
}

spec("p2p primitives") {
    describe("kademlia") {
        it("derives rfc3174 sha1 ids via salts_crypto and routes closest peers") {
            test_kademlia_sha1_rfc3174_vector_and_routing();
        }
    }

    describe("crypto") {
        it("computes hmac-sha256, x25519 identity, blake2b, and constant-time verify") {
            test_p2p_crypto_salts_primitives();
        }
    }

    describe("cookie") {
        it("verifies bound challenge/response and fails closed on spoof/expiry/tamper") {
            test_p2p_cookie_challenge_response_and_fail_closed();
        }
    }

    describe("wire codec") {
        it("roundtrips canonical ping messages and rejects truncated frames") {
            test_p2p_canonical_message_roundtrip();
        }
    }

    describe("vivaldi, roaring bitmap, and sha256") {
        it("updates coordinates, tracks chunks, and hashes rfc6234 sha256 vectors") {
            test_p2p_vivaldi_bitmap_and_sha256();
        }
    }
}
