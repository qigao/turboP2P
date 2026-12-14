#include "mesh_ws_tunnel.h"
#include "mesh_netmap.h"
#include "mesh_pki.h"
#include <turbo_mesh.h>

#include <core/clock.h>
#include <file/fs.h>
#include <threads/threads.h>
#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  volatile int count;
  uint8_t last_pkt[128];
  size_t last_len;
} pkt_capture_t;

static void on_mesh_pkt(const uint8_t *packet, size_t len, void *user_data) {
  pkt_capture_t *cap = (pkt_capture_t *)user_data;
  if (!cap || !packet || len == 0u) return;
  if (len <= sizeof(cap->last_pkt)) {
    memcpy(cap->last_pkt, packet, len);
    cap->last_len = len;
  }
  cap->count++;
}

static void make_test_seed(uint8_t out[32], uint8_t base) {
  for (size_t i = 0u; i < 32u; i++) out[i] = (uint8_t)(base + i * 5u);
}

/* Minimal valid IPv4 header + payload from src_last -> dst_last inside 10.42.50.0/24 */
static size_t build_ipv4_pkt(uint8_t out[64], uint8_t src_last,
                             uint8_t dst_last, const char *msg) {
  size_t mlen = strlen(msg);
  size_t total = 20u + mlen;
  memset(out, 0, 64u);
  out[0] = 0x45u;
  out[2] = (uint8_t)((total >> 8u) & 0xffu);
  out[3] = (uint8_t)(total & 0xffu);
  out[8] = 64u;
  out[9] = 17u;
  out[12] = 10u; out[13] = 42u; out[14] = 50u; out[15] = src_last;
  out[16] = 10u; out[17] = 42u; out[18] = 50u; out[19] = dst_last;
  memcpy(out + 20u, msg, mlen);
  return total;
}

static void run_mesh_over_ws(int use_tls, int hot_dial, const char *ca_file,
                             const char *cert_file, const char *key_file,
                             const char *server_name, uint16_t port_a,
                             uint16_t port_b) {
  uint8_t seed_a[32], seed_b[32];
  char x_a[65], x_b[65];
  const char *allow_a[1];
  const char *allow_b[1];
  mesh_config_t cfg_a, cfg_b;
  mesh_network_t *mesh_a = NULL;
  mesh_network_t *mesh_b = NULL;
  mesh_ws_server_config_v1_t scfg;
  mesh_ws_server_t *ws_srv = NULL;
  mesh_ws_client_bridge_config_v1_t bcfg;
  mesh_ws_client_bridge_t *ws_cli = NULL;
  char remote_url[256];
  char local_ep[64];
  const char *boot_b[1];
  pkt_capture_t cap_a, cap_b;
  uint8_t pkt[64];
  size_t plen;
  int connected = 0;

  memset(&cap_a, 0, sizeof(cap_a));
  memset(&cap_b, 0, sizeof(cap_b));
  make_test_seed(seed_a, use_tls ? 0x61u : 0x41u);
  make_test_seed(seed_b, use_tls ? 0x71u : 0x51u);
  check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_a, NULL, x_a));
  check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_b, NULL, x_b));
  allow_a[0] = x_b;
  allow_b[0] = x_a;

  /* 1. Start Mesh Node A (responder on localhost P2P port_a) */
  mesh_config_init(&cfg_a);
  cfg_a.virtual_ip = "10.42.50.1";
  cfg_a.virtual_prefix = 24u;
  cfg_a.listen_port = port_a;
  cfg_a.network_id = use_tls ? "ws-tls-mesh" : "ws-plain-mesh";
  cfg_a.identity_private_key = seed_a;
  cfg_a.identity_private_key_size = sizeof(seed_a);
  cfg_a.peer_allow_node_ids = allow_a;
  cfg_a.peer_allow_node_id_count = 1;
  cfg_a.on_packet_received = on_mesh_pkt;
  cfg_a.user_data = &cap_a;
  mesh_a = mesh_create(&cfg_a);
  check_true(mesh_a != NULL);
  check_equal(MESH_OK, mesh_start(mesh_a));

  /* 2. Start WebSocket (or WSS TLS) ingress server bridging /mesh-ws -> 127.0.0.1:port_a */
  memset(&scfg, 0, sizeof(scfg));
  scfg.listen_host = "127.0.0.1";
  scfg.listen_port = 0u;
  scfg.ws_path = "/mesh-ws";
  scfg.target_host = "127.0.0.1";
  scfg.target_port = port_a;
  scfg.tls_cert_file = use_tls ? cert_file : NULL;
  scfg.tls_key_file = use_tls ? key_file : NULL;
  check_equal(MESH_WS_OK, mesh_ws_server_create(&scfg, &ws_srv));
  check_true(mesh_ws_server_port(ws_srv) > 0u);

  /* 3. Start WebSocket client bridge pointing at ws:// or wss:// */
  snprintf(remote_url, sizeof(remote_url), "%s://127.0.0.1:%u/mesh-ws",
           use_tls ? "wss" : "ws", (unsigned)mesh_ws_server_port(ws_srv));
  memset(&bcfg, 0, sizeof(bcfg));
  bcfg.remote_url = remote_url;
  bcfg.ca_file = use_tls ? ca_file : NULL;
  bcfg.server_name = use_tls ? server_name : NULL;
  check_equal(MESH_WS_OK, mesh_ws_client_bridge_create(&bcfg, &ws_cli));
  check_equal(MESH_WS_OK,
              mesh_ws_client_bridge_local_endpoint(ws_cli, local_ep, sizeof(local_ep)));
  boot_b[0] = local_ep;

  /* 4. Start Mesh Node B bootstrapping (or hot-dialing) ONLY through the WS/WSS bridge */
  mesh_config_init(&cfg_b);
  cfg_b.virtual_ip = "10.42.50.2";
  cfg_b.virtual_prefix = 24u;
  cfg_b.listen_port = port_b;
  cfg_b.network_id = use_tls ? "ws-tls-mesh" : "ws-plain-mesh";
  cfg_b.identity_private_key = seed_b;
  cfg_b.identity_private_key_size = sizeof(seed_b);
  cfg_b.bootstrap_peers = hot_dial ? NULL : boot_b;
  cfg_b.bootstrap_count = hot_dial ? 0 : 1;
  cfg_b.peer_allow_node_ids = allow_b;
  cfg_b.peer_allow_node_id_count = 1;
  cfg_b.on_packet_received = on_mesh_pkt;
  cfg_b.user_data = &cap_b;
  mesh_b = mesh_create(&cfg_b);
  check_true(mesh_b != NULL);
  check_equal(MESH_OK, mesh_start(mesh_b));
  if (hot_dial) {
    /* Verify dynamic runtime hot-dialing + deduplication */
    check_equal(MESH_OK, mesh_add_bootstrap_peer(mesh_b, local_ep));
    check_equal(MESH_OK, mesh_add_bootstrap_peer(mesh_b, local_ep));
  }

  /* 5. Poll until full Noise XX handshake + peer virtual IP exchange complete */
  {
    uint64_t deadline = monotonic_ms() + 10000u;
    while (monotonic_ms() < deadline) {
      (void)mesh_poll(mesh_a, 10);
      (void)mesh_poll(mesh_b, 10);
      if (mesh_get_peer_count(mesh_a) >= 1 && mesh_get_peer_count(mesh_b) >= 1) {
        connected = 1;
        break;
      }
      sleep_ms(5);
    }
  }
  check_true(connected == 1);

  /* 6. Send real L3 IPv4 packet B -> A over WS/WSS Noise tunnel */
  plen = build_ipv4_pkt(pkt, 2u, 1u, use_tls ? "HELLO_OVER_WSS_443" : "HELLO_OVER_WS");
  {
    uint64_t deadline = monotonic_ms() + 5000u;
    int iter = 0;
    while (monotonic_ms() < deadline && cap_a.count == 0) {
      if (iter % 15 == 0) (void)mesh_send_packet(mesh_b, pkt, plen);
      (void)mesh_poll(mesh_a, 10);
      (void)mesh_poll(mesh_b, 10);
      sleep_ms(5);
      iter++;
    }
  }
  check_true(cap_a.count >= 1);
  check_equal(plen, cap_a.last_len);
  check_true(memcmp(cap_a.last_pkt + 20u,
                    use_tls ? "HELLO_OVER_WSS_443" : "HELLO_OVER_WS",
                    use_tls ? 18u : 13u) == 0);

  /* 7. Send reverse L3 IPv4 packet A -> B */
  plen = build_ipv4_pkt(pkt, 1u, 2u, "REPLY_OVER_WS");
  {
    uint64_t deadline = monotonic_ms() + 5000u;
    int iter = 0;
    while (monotonic_ms() < deadline && cap_b.count == 0) {
      if (iter % 15 == 0) (void)mesh_send_packet(mesh_a, pkt, plen);
      (void)mesh_poll(mesh_a, 10);
      (void)mesh_poll(mesh_b, 10);
      sleep_ms(5);
      iter++;
    }
  }
  check_true(cap_b.count >= 1);
  check_true(memcmp(cap_b.last_pkt + 20u, "REPLY_OVER_WS", 13u) == 0);

  mesh_stop(mesh_b);
  mesh_stop(mesh_a);
  mesh_destroy(mesh_b);
  mesh_destroy(mesh_a);
  mesh_ws_client_bridge_destroy(ws_cli);
  mesh_ws_server_destroy(ws_srv);
}

spec("mesh websocket tunnel") {
  describe("RFC 6455 WS and WSS TLS transport for zero-new-port mesh P2P") {
    it("parses ws/wss URLs and tunnels live Noise XX mesh packets over WS and WSS") {
      mesh_ws_url_t u;
      char ca_dir[160];
      char ca_file[220];
      char cert_file[220];
      char key_file[220];
      mesh_pki_authority_config_v1_t pcfg;
      mesh_pki_authority_t *ca = NULL;
      mesh_pki_bundle_v1_t leaf;
      char ca_pem[MESH_PKI_PEM_MAX_BYTES];
      size_t ca_pem_len = 0u;
      const char *dns_sans[1] = {"relay.my-photo.xyz"};

      /* 1. URL parsing & validation */
      check_equal(1, mesh_ws_is_url("wss://bj.my-photo.xyz/mesh-ws"));
      check_equal(1, mesh_ws_is_url("ws://127.0.0.1:18444/mesh-ws"));
      check_equal(0, mesh_ws_is_url("161.97.65.129:8084"));

      check_equal(MESH_WS_OK, mesh_ws_parse_url("wss://bj.my-photo.xyz/mesh-ws", &u));
      check_equal(1, u.use_tls);
      check_equal(443u, u.port);
      check_true(strcmp(u.host, "bj.my-photo.xyz") == 0);
      check_true(strcmp(u.path, "/mesh-ws") == 0);

      check_equal(MESH_WS_OK, mesh_ws_parse_url("ws://10.0.0.1:9000", &u));
      check_equal(0, u.use_tls);
      check_equal(9000u, u.port);
      check_true(strcmp(u.path, "/mesh-ws") == 0);

      check_equal(MESH_WS_INVALID_ARG, mesh_ws_parse_url("https://bad/path", &u));
      check_equal(MESH_WS_INVALID_ARG, mesh_ws_parse_url("wss://evil\r\n/ws", &u));

      /* 2. Full Noise XX mesh over plain ws:// (nginx backend mode) */
      run_mesh_over_ws(0, 0, NULL, NULL, NULL, NULL, 45101u, 45102u);

      /* 3. Full Noise XX mesh over TLS-encrypted wss:// (direct 443 mode) */
      {
#ifdef _WIN32
        const char *tmp = getenv("TEMP");
        if (!tmp || !tmp[0]) tmp = ".";
#else
        const char *tmp = "/tmp";
#endif
        snprintf(ca_dir, sizeof(ca_dir), "%s/test_ws_tls_ca_%llu", tmp,
                 (unsigned long long)monotonic_ms());
      }
      (void)fs_mkdir(ca_dir, 0755);
      snprintf(ca_file, sizeof(ca_file), "%s/ca.pem", ca_dir);
      snprintf(cert_file, sizeof(cert_file), "%s/relay.crt", ca_dir);
      snprintf(key_file, sizeof(key_file), "%s/relay.key", ca_dir);

      memset(&pcfg, 0, sizeof(pcfg));
      pcfg.ca_dir = ca_dir;
      pcfg.common_name = "Test WS Relay CA";
      pcfg.default_ttl_seconds = 3600u;
      check_equal(MESH_PKI_OK, mesh_pki_authority_create(&pcfg, &ca));
      check_equal(MESH_PKI_OK,
                  mesh_pki_authority_root_pem(ca, ca_pem, sizeof(ca_pem), &ca_pem_len));
      memset(&leaf, 0, sizeof(leaf));
      check_equal(MESH_PKI_OK,
                  mesh_pki_authority_issue(ca, "relay.my-photo.xyz", dns_sans, 1u,
                                           NULL, 0u, 0, 3600u, &leaf));
      {
        FILE *f = fopen(ca_file, "wb");
        check_true(f != NULL);
        check_equal(ca_pem_len, fwrite(ca_pem, 1u, ca_pem_len, f));
        fclose(f);
        f = fopen(cert_file, "wb");
        check_true(f != NULL);
        check_equal(leaf.cert_pem_len, fwrite(leaf.cert_pem, 1u, leaf.cert_pem_len, f));
        fclose(f);
        f = fopen(key_file, "wb");
        check_true(f != NULL);
        check_equal(leaf.key_pem_len, fwrite(leaf.key_pem, 1u, leaf.key_pem_len, f));
        fclose(f);
      }

      run_mesh_over_ws(1, 1, ca_file, cert_file, key_file, "relay.my-photo.xyz",
                       45111u, 45112u);

      mesh_pki_bundle_wipe(&leaf);
      mesh_pki_authority_destroy(ca);
      remove(ca_file);
      remove(cert_file);
      remove(key_file);
    }
  }
}
