#include "mesh_netmap.h"
#include "mesh_auth.h"

#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_seed(uint8_t out[32], uint8_t base) {
  for (size_t i = 0u; i < 32u; i++) {
    out[i] = (uint8_t)(base + i * 3u);
  }
}

static void sign_enroll_proof(const uint8_t seed[32], const char *name,
                              uint64_t now_sec, char out[MESH_AUTH_TOKEN_MAX_BYTES]) {
  mesh_auth_token_issue_v1_t req;
  memset(&req, 0, sizeof(req));
  req.private_key_32 = seed;
  req.node_name = name;
  req.virtual_ip = "";
  req.audience = "mesh-enroll";
  req.ttl_seconds = 120u;
  req.now_sec = now_sec;
  check_equal(MESH_AUTH_OK,
              mesh_auth_issue_token(&req, out, MESH_AUTH_TOKEN_MAX_BYTES));
}

spec("mesh tailscale control plane") {
  describe("AuthKey enrollment, IPAM, least-privilege scopes, and offline netmap cache") {
    it("enrolls nodes, enforces DNS/cert ownership, and generates multi-peer offline YAML") {
      mesh_netmap_config_v1_t cfg;
      mesh_netmap_registry_t *reg = NULL;
      mesh_netmap_registry_t *reloaded = NULL;
      uint8_t seed_eu[32], seed_bj[32], seed_sh[32], seed_phone[32], seed_rogue[32];
      char ed_eu[65], x_eu[65];
      char ed_bj[65], x_bj[65];
      char ed_sh[65], x_sh[65];
      char ed_phone[65], x_phone[65];
      char ed_rogue[65], x_rogue[65];
      char ak_once_id[24], ak_once_sec[MESH_NETMAP_AUTHKEY_MAX_LEN];
      char ak_multi_id[24], ak_multi_sec[MESH_NETMAP_AUTHKEY_MAX_LEN];
      char ak_rev_id[24], ak_rev_sec[MESH_NETMAP_AUTHKEY_MAX_LEN];
      char proof[MESH_AUTH_TOKEN_MAX_BYTES];
      mesh_netmap_enroll_request_v1_t ereq;
      mesh_netmap_node_v1_t node;
      const char *ep_bj[1] = {"198.51.100.2:8084"};
      const char *ep_sh[1] = {"203.0.113.3:8084"};
      const char *sans_ok[2] = {"bj.my-photo.xyz", "api.bj.my-photo.xyz"};
      const char *sans_bad[1] = {"sh.my-photo.xyz"};
      const char *ips_ok[1] = {"10.42.0.2"};
      const char *ips_bad[1] = {"10.42.0.3"};
      char norm[128];
      char authkeys_json[4096];
      char netmap_json[32768];
      size_t netmap_len = 0u;
      mesh_netmap_snapshot_v1_t snap;
      char yaml_buf[16384];
      size_t yaml_len = 0u;
      const uint64_t t0 = 1800000000ull;
      const char *state_file = "test_tailscale_state.json";
      const char *cache_file = "test_tailscale_netmap_cache.json";

      remove(state_file);
      remove(cache_file);

      make_seed(seed_eu, 0x10u);
      make_seed(seed_bj, 0x20u);
      make_seed(seed_sh, 0x30u);
      make_seed(seed_phone, 0x40u);
      make_seed(seed_rogue, 0x90u);

      check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_eu, ed_eu, x_eu));
      check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_bj, ed_bj, x_bj));
      check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_sh, ed_sh, x_sh));
      check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_phone, ed_phone, x_phone));
      check_equal(MESH_NETMAP_OK, mesh_netmap_derive_keypair_hex(seed_rogue, ed_rogue, x_rogue));
      /* Verify Ed25519 and X25519 public keys are distinct curves */
      check_true(strcmp(ed_eu, x_eu) != 0);

      memset(&cfg, 0, sizeof(cfg));
      cfg.domain = "my-photo.xyz";
      cfg.network_id = "prod-mesh";
      cfg.subnet_ip = "10.42.0.1";
      cfg.subnet_prefix = 24u;
      cfg.state_file = state_file;
      cfg.ca_enabled = 1;
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_create(&cfg, &reg));

      /* Seed eu control plane at 10.42.0.1 */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_upsert_local(reg, "eu", "10.42.0.1",
                                                    ed_eu, x_eu, "192.0.2.1:8084", 1));

      /* Create one-time key (with extra allowed DNS suffix "web"), reusable key, and revoked key */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_create_authkey(reg, 0, 1u, 600u, "web", t0,
                                                      ak_once_id, sizeof(ak_once_id),
                                                      ak_once_sec, sizeof(ak_once_sec)));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_create_authkey(reg, 1, 2u, 600u, NULL, t0,
                                                      ak_multi_id, sizeof(ak_multi_id),
                                                      ak_multi_sec, sizeof(ak_multi_sec)));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_create_authkey(reg, 0, 1u, 600u, NULL, t0,
                                                      ak_rev_id, sizeof(ak_rev_id),
                                                      ak_rev_sec, sizeof(ak_rev_sec)));
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_revoke_authkey(reg, ak_rev_id));

      /* Plaintext secrets must NEVER appear in authkeys JSON listing */
      check_true(mesh_netmap_registry_authkeys_json(reg, authkeys_json, sizeof(authkeys_json)) > 10u);
      check_contains(authkeys_json, ak_once_id);
      check_true(strstr(authkeys_json, ak_once_sec) == NULL);

      /* 1. Enroll bj using one-time key -> IPAM assigns 10.42.0.2 */
      sign_enroll_proof(seed_bj, "bj", t0, proof);
      memset(&ereq, 0, sizeof(ereq));
      ereq.auth_key = ak_once_sec;
      ereq.node_name = "bj";
      ereq.proof_token = proof;
      ereq.x25519_pubkey_hex = x_bj;
      ereq.endpoints = ep_bj;
      ereq.endpoint_count = 1u;
      ereq.is_relay = 1;
      ereq.now_sec = t0;
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_enroll(reg, &ereq, &node));
      check_true(strcmp(node.virtual_ip, "10.42.0.2") == 0);
      check_true(strcmp(node.fqdn, "bj.my-photo.xyz") == 0);

      /* Re-using one-time key for sh MUST fail (consumed) */
      sign_enroll_proof(seed_sh, "sh", t0, proof);
      ereq.node_name = "sh";
      ereq.proof_token = proof;
      ereq.x25519_pubkey_hex = x_sh;
      ereq.endpoints = ep_sh;
      check_equal(MESH_NETMAP_UNAUTHORIZED, mesh_netmap_registry_enroll(reg, &ereq, NULL));

      /* Revoked key MUST fail */
      ereq.auth_key = ak_rev_sec;
      check_equal(MESH_NETMAP_UNAUTHORIZED, mesh_netmap_registry_enroll(reg, &ereq, NULL));

      /* Expired key MUST fail */
      ereq.auth_key = ak_multi_sec;
      ereq.now_sec = t0 + 700u;
      sign_enroll_proof(seed_sh, "sh", t0 + 700u, proof);
      ereq.proof_token = proof;
      check_equal(MESH_NETMAP_UNAUTHORIZED, mesh_netmap_registry_enroll(reg, &ereq, NULL));

      /* 2. Enroll sh + iphone-1 using reusable key (max_uses=2) -> 10.42.0.3, 10.42.0.4 */
      ereq.now_sec = t0 + 10u;
      sign_enroll_proof(seed_sh, "sh", t0 + 10u, proof);
      ereq.proof_token = proof;
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_enroll(reg, &ereq, &node));
      check_true(strcmp(node.virtual_ip, "10.42.0.3") == 0);

      /* Duplicate node_name by different key rejected */
      sign_enroll_proof(seed_phone, "sh", t0 + 11u, proof);
      ereq.node_name = "sh";
      ereq.proof_token = proof;
      ereq.x25519_pubkey_hex = x_phone;
      ereq.endpoints = NULL;
      ereq.endpoint_count = 0u;
      check_equal(MESH_NETMAP_CONFLICT, mesh_netmap_registry_enroll(reg, &ereq, NULL));

      sign_enroll_proof(seed_phone, "iphone-1", t0 + 12u, proof);
      ereq.node_name = "iphone-1";
      ereq.proof_token = proof;
      ereq.now_sec = t0 + 12u;
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_enroll(reg, &ereq, &node));
      check_true(strcmp(node.virtual_ip, "10.42.0.4") == 0);

      /* 3rd use of max_uses=2 key MUST fail */
      sign_enroll_proof(seed_rogue, "rogue", t0 + 13u, proof);
      ereq.node_name = "rogue";
      ereq.proof_token = proof;
      ereq.x25519_pubkey_hex = x_rogue;
      ereq.now_sec = t0 + 13u;
      check_equal(MESH_NETMAP_UNAUTHORIZED, mesh_netmap_registry_enroll(reg, &ereq, NULL));

      /* Idempotent re-enrollment of bj (no auth_key needed) keeps 10.42.0.2 */
      sign_enroll_proof(seed_bj, "bj", t0 + 15u, proof);
      ereq.auth_key = NULL;
      ereq.node_name = "bj";
      ereq.proof_token = proof;
      ereq.x25519_pubkey_hex = x_bj;
      ereq.endpoints = ep_bj;
      ereq.endpoint_count = 1u;
      ereq.now_sec = t0 + 15u;
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_enroll(reg, &ereq, &node));
      check_true(strcmp(node.virtual_ip, "10.42.0.2") == 0);

      /* 3. Least-privilege DNS & certificate scope checks */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_authorize_dns(reg, ed_bj, "bj.my-photo.xyz", "10.42.0.2", norm, sizeof(norm)));
      check_true(strcmp(norm, "bj") == 0);
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_authorize_dns(reg, ed_bj, "api.bj.my-photo.xyz", "10.42.0.2", norm, sizeof(norm)));
      check_true(strcmp(norm, "api.bj") == 0);
      /* Extra suffix "web" granted by bj's AuthKey is allowed */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_authorize_dns(reg, ed_bj, "web.my-photo.xyz", "10.42.0.2", norm, sizeof(norm)));
      /* Cross-node hijack & wrong IP MUST be forbidden */
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_dns(reg, ed_bj, "sh.my-photo.xyz", "10.42.0.2", norm, sizeof(norm)));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_dns(reg, ed_bj, "bj.my-photo.xyz", "10.42.0.3", norm, sizeof(norm)));
      check_equal(MESH_NETMAP_UNAUTHORIZED,
                  mesh_netmap_registry_authorize_dns(reg, ed_rogue, "rogue.my-photo.xyz", "10.42.0.9", norm, sizeof(norm)));

      /* Cert scope checks */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_authorize_cert(reg, ed_bj, "api.bj.my-photo.xyz",
                                                      sans_ok, 2u, ips_ok, 1u));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_cert(reg, ed_bj, "sh.my-photo.xyz",
                                                      NULL, 0u, NULL, 0u));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_cert(reg, ed_bj, "*.my-photo.xyz",
                                                      NULL, 0u, NULL, 0u));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_cert(reg, ed_bj, "bj.my-photo.xyz",
                                                      sans_bad, 1u, NULL, 0u));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_cert(reg, ed_bj, "bj.my-photo.xyz",
                                                      NULL, 0u, ips_bad, 1u));

      /* 4. Export netmap JSON, persist offline cache, generate multi-peer bj mesh.yaml */
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_export_json(reg, netmap_json, sizeof(netmap_json), &netmap_len));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_snapshot_save_file(cache_file, netmap_json, netmap_len));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_snapshot_load_file(cache_file, &snap));
      check_equal(4u, snap.node_count);
      check_true(snap.ca_enabled == 1);

      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_generate_node_yaml(&snap, ed_bj, "/etc/meshd/transport.key",
                                                 8084u, "198.51.100.2", "127.0.0.55:53",
                                                 NULL, yaml_buf, sizeof(yaml_buf), &yaml_len));
      check_contains(yaml_buf, "node_name: bj");
      check_contains(yaml_buf, "virtual_ip: 10.42.0.2");
      /* Direct peer endpoint of sh MUST be in bj's bootstrap_peers for eu-outage survival! */
      check_contains(yaml_buf, "203.0.113.3:8084");
      check_contains(yaml_buf, x_sh);
      check_contains(yaml_buf, "sh=10.42.0.3");
      check_contains(yaml_buf, "iphone-1=10.42.0.4");

      /* 5. Revoke iphone-1 and verify persistence across registry reload */
      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_revoke_node(reg, ed_phone));
      check_equal(MESH_NETMAP_FORBIDDEN,
                  mesh_netmap_registry_authorize_cert(reg, ed_phone, "iphone-1.my-photo.xyz",
                                                      NULL, 0u, NULL, 0u));
      mesh_netmap_registry_destroy(reg);
      reg = NULL;

      check_equal(MESH_NETMAP_OK, mesh_netmap_registry_create(&cfg, &reloaded));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_registry_export_json(reloaded, netmap_json, sizeof(netmap_json), &netmap_len));
      check_equal(MESH_NETMAP_OK,
                  mesh_netmap_snapshot_parse_json(netmap_json, netmap_len, &snap));
      /* Revoked iphone-1 excluded from active netmap, eu/bj/sh remain */
      check_equal(3u, snap.node_count);
      mesh_netmap_registry_destroy(reloaded);

      remove(state_file);
      remove(cache_file);
    }
  }
}
