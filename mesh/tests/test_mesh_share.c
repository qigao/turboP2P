#include "mesh_dns_service.h"
#include "mesh_share.h"

#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <winsock2.h>
#define share_test_pid _getpid
#define share_test_mkdir(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <unistd.h>
#define share_test_pid getpid
#define share_test_mkdir(p) mkdir((p), 0755)
#endif

static void make_temp_dir(char *out, size_t cap, const char *tag) {
  static unsigned seq = 0u;
#ifdef _WIN32
  const char *tmp = getenv("TEMP");
  if (!tmp || !tmp[0]) tmp = ".";
#else
  const char *tmp = "/tmp";
#endif
  snprintf(out, cap, "%s/mesh-share-test-%s-%d-%u", tmp, tag,
           (int)share_test_pid(), ++seq);
  (void)share_test_mkdir(out);
}

static void write_pattern_file(const char *path, size_t len, unsigned seed) {
  FILE *fp = fopen(path, "wb");
  check_not_null(fp);
  for (size_t i = 0u; i < len; i++) {
    unsigned char b = (unsigned char)(((i * 31u) ^ (i >> 8) ^ seed) & 0xffu);
    check_equal(1u, fwrite(&b, 1u, 1u, fp));
  }
  fclose(fp);
}

static int files_equal(const char *a, const char *b) {
  FILE *fa = fopen(a, "rb");
  FILE *fb = fopen(b, "rb");
  int same = 1;
  if (!fa || !fb) {
    if (fa) fclose(fa);
    if (fb) fclose(fb);
    return 0;
  }
  for (;;) {
    int ca = fgetc(fa);
    int cb = fgetc(fb);
    if (ca != cb) {
      same = 0;
      break;
    }
    if (ca == EOF) break;
  }
  fclose(fa);
  fclose(fb);
  return same;
}

static void test_multisource_sync_failover_and_delta_reuse(void) {
  char src_dir[260];
  char sub_dir[280];
  char out_dir[260];
  char state_dir[280];
  char f1[300], f2[300], out1[300], out2[300];
  mesh_share_server_config_v1_t scfg;
  mesh_share_server_t *srv1 = NULL;
  mesh_share_server_t *srv2 = NULL;
  uint16_t port1 = 0u, port2 = 0u;
  char ep1[64], ep2[64];
  const char *peers[3];
  mesh_share_sync_config_v1_t sync_cfg;
  mesh_share_sync_stats_v1_t stats;
  mesh_release_v1_t rel;
  int changed = 0;

  make_temp_dir(src_dir, sizeof(src_dir), "src");
  snprintf(sub_dir, sizeof(sub_dir), "%s/nested", src_dir);
  (void)share_test_mkdir(sub_dir);
  make_temp_dir(out_dir, sizeof(out_dir), "out");
  snprintf(state_dir, sizeof(state_dir), "%s/.state", out_dir);

  snprintf(f1, sizeof(f1), "%s/alpha.bin", src_dir);
  snprintf(f2, sizeof(f2), "%s/nested/beta.bin", src_dir);
  /* 4 default 64 KiB chunks (256 KiB) + 2 chunks (128 KiB) to exercise real
   * default chunk size end-to-end across CHttp::App network send bounds. */
  write_pattern_file(f1, 4u * MESH_SHARE_DEFAULT_CHUNK_BYTES, 7u);
  write_pattern_file(f2, 2u * MESH_SHARE_DEFAULT_CHUNK_BYTES, 42u);

  memset(&scfg, 0, sizeof(scfg));
  scfg.root_path = src_dir;
  scfg.release_name = "bundle";
  scfg.chunk_bytes = 0u; /* use default 64 KiB */
  scfg.listen_host = "127.0.0.1";
  scfg.listen_port = 0u;
  scfg.token = "share-secret";
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&scfg, &srv1));
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&scfg, &srv2));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv1, &port1));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv2, &port2));
  snprintf(ep1, sizeof(ep1), "127.0.0.1:%u", (unsigned)port1);
  snprintf(ep2, sizeof(ep2), "127.0.0.1:%u", (unsigned)port2);

  /* Auth failure is rejected cleanly. */
  peers[0] = ep1;
  check_equal(MESH_SHARE_AUTH,
              mesh_share_fetch_release(peers, 1u, "wrong-token", 2000u, &rel, NULL));

  /* Multi-source sync across both servers + 1 dead peer proves round-robin & failover. */
  peers[0] = ep1;
  peers[1] = "127.0.0.1:1";
  peers[2] = ep2;
  memset(&sync_cfg, 0, sizeof(sync_cfg));
  sync_cfg.peers = peers;
  sync_cfg.peer_count = 3u;
  sync_cfg.output_dir = out_dir;
  sync_cfg.state_dir = state_dir;
  sync_cfg.token = "share-secret";
  sync_cfg.conflict_policy = MESH_SYNC_CONFLICT_LAST_WRITER_WINS;
  sync_cfg.http_timeout_ms = 2000u;

  check_equal(MESH_SHARE_OK, mesh_share_sync(&sync_cfg, &stats));
  check_equal(1u, stats.version);
  check_equal(2u, stats.files_total);
  check_equal(2u, stats.files_synced);
  check_equal(6u, stats.chunks_total);
  check_equal(6u, stats.chunks_fetched);
  check_true(stats.peer_hits[0] > 0u);
  check_true(stats.peer_hits[2] > 0u);
  check_true(stats.peer_failovers > 0u);

  snprintf(out1, sizeof(out1), "%s/alpha.bin", out_dir);
  snprintf(out2, sizeof(out2), "%s/nested/beta.bin", out_dir);
  check_true(files_equal(f1, out1));
  check_true(files_equal(f2, out2));

  /* Modify ONLY the last chunk of alpha.bin, rescan, sync with KEEP_BOTH:
   * unchanged chunks of alpha.bin (3 of 4) + all chunks of beta.bin (2 of 2)
   * must be reused locally without re-downloading! */
  {
    FILE *fp = fopen(f1, "r+b");
    unsigned char patch[16];
    check_not_null(fp);
    memset(patch, 0xA5, sizeof(patch));
    check_equal(0, fseek(fp, (long)(3u * MESH_SHARE_DEFAULT_CHUNK_BYTES + 1024u), SEEK_SET));
    check_equal(sizeof(patch), fwrite(patch, 1u, sizeof(patch), fp));
    fclose(fp);
  }
  check_equal(MESH_SHARE_OK, mesh_share_server_rescan(srv1, &changed));
  check_equal(1, changed);
  check_equal(MESH_SHARE_OK, mesh_share_server_rescan(srv2, &changed));
  check_equal(1, changed);

  peers[0] = ep1;
  peers[1] = ep2;
  sync_cfg.peer_count = 2u;
  sync_cfg.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
  check_equal(MESH_SHARE_OK, mesh_share_sync(&sync_cfg, &stats));
  check_equal(2u, stats.version);
  check_equal(2u, stats.files_synced);
  check_equal(1u, stats.chunks_fetched); /* only the single modified chunk! */
  check_equal(5u, stats.chunks_reused);
  check_equal(1u, stats.conflicts);
  check_true(files_equal(f1, out1));
  check_true(files_equal(f2, out2));

  mesh_share_server_destroy(srv2);
  mesh_share_server_destroy(srv1);
}

static void test_share_auto_dns_registration_and_cleanup(void) {
  char src_dir[260];
  char file_path[300];
  char dns_ep[64];
  mesh_dns_service_config_v1_t dcfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t zone;
  mesh_dns_service_t *dns = NULL;
  uint16_t dport = 0u;
  mesh_share_server_config_v1_t scfg;
  mesh_share_server_t *srv = NULL;
  char resolved[32];

  make_temp_dir(src_dir, sizeof(src_dir), "dns");
  snprintf(file_path, sizeof(file_path), "%s/hello.txt", src_dir);
  write_pattern_file(file_path, 2048u, 3u);

  mesh_dns_zone_config_init(&seed);
  snprintf(seed.domain, sizeof(seed.domain), "my-photo.xyz");
  memset(&dcfg, 0, sizeof(dcfg));
  dcfg.role = MESH_NODE_DNS_ROLE_PRIMARY;
  dcfg.initial = &seed;
  dcfg.network_ip = "10.42.0.1";
  dcfg.network_prefix = 16u;
  dcfg.token = "dns-tok";
  dcfg.listen_host = "127.0.0.1";
  dcfg.listen_port = 0u;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&dcfg, &dns));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(dns, &dport));
  snprintf(dns_ep, sizeof(dns_ep), "127.0.0.1:%u", (unsigned)dport);

  memset(&scfg, 0, sizeof(scfg));
  scfg.root_path = src_dir;
  scfg.listen_host = "127.0.0.1";
  scfg.listen_port = 0u;
  scfg.dns_api = dns_ep;
  scfg.dns_token = "dns-tok";
  scfg.dns_name = "files";
  scfg.dns_ip = "10.42.0.10";
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&scfg, &srv));

  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "files.my-photo.xyz",
                                              resolved, sizeof(resolved)));
  check_equal("10.42.0.10", resolved);

  mesh_share_server_destroy(srv);
  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_true(mesh_dns_zone_config_resolve(&zone, "files.my-photo.xyz",
                                          resolved, sizeof(resolved)) != 0);
  mesh_dns_service_destroy(dns);
}

static void test_parallel_large_file_and_bidirectional_sync(void) {
  char dir_a[260], dir_b[260], dir_out[260];
  char f_big[300], f_big_out[300];
  char fa1[300], fb1[300], fa_in_b[300], fb_in_a[300];
  char fc_a[300], fc_b[300];
  mesh_share_server_config_v1_t cfg_a, cfg_b;
  mesh_share_server_t *srv_a = NULL, *srv_b = NULL;
  uint16_t port_a = 0u, port_b = 0u;
  char ep_a[64], ep_b[64];
  const char *peers2[2];
  mesh_share_sync_config_v1_t sync_cfg;
  mesh_share_sync_stats_v1_t stats;

  /* Part 1: Parallel 4-worker P2P transfer of a 2 MiB file (32 chunks) across 2 peers */
  make_temp_dir(dir_a, sizeof(dir_a), "pbig");
  make_temp_dir(dir_out, sizeof(dir_out), "pout");
  snprintf(f_big, sizeof(f_big), "%s/model-weights.bin", dir_a);
  write_pattern_file(f_big, 2u * 1024u * 1024u, 99u);

  memset(&cfg_a, 0, sizeof(cfg_a));
  cfg_a.root_path = dir_a;
  cfg_a.release_name = "weights";
  cfg_a.chunk_bytes = 64u * 1024u;
  cfg_a.listen_host = "127.0.0.1";
  cfg_a.listen_port = 0u;
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&cfg_a, &srv_a));
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&cfg_a, &srv_b));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv_a, &port_a));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv_b, &port_b));
  snprintf(ep_a, sizeof(ep_a), "127.0.0.1:%u", (unsigned)port_a);
  snprintf(ep_b, sizeof(ep_b), "127.0.0.1:%u", (unsigned)port_b);

  peers2[0] = ep_a;
  peers2[1] = ep_b;
  memset(&sync_cfg, 0, sizeof(sync_cfg));
  sync_cfg.peers = peers2;
  sync_cfg.peer_count = 2u;
  sync_cfg.output_dir = dir_out;
  sync_cfg.concurrency = 4u;
  check_equal(MESH_SHARE_OK, mesh_share_sync(&sync_cfg, &stats));
  check_equal(32u, stats.chunks_fetched);
  check_equal(2u * 1024u * 1024u, stats.bytes_fetched);
  check_true(stats.peer_hits[0] > 0u);
  check_true(stats.peer_hits[1] > 0u);
  snprintf(f_big_out, sizeof(f_big_out), "%s/model-weights.bin", dir_out);
  check_true(files_equal(f_big, f_big_out));
  mesh_share_server_destroy(srv_a);
  mesh_share_server_destroy(srv_b);
  srv_a = NULL;
  srv_b = NULL;

  /* Part 2: Bidirectional 3-way directory sync + conflict preservation */
  make_temp_dir(dir_a, sizeof(dir_a), "bidira");
  make_temp_dir(dir_b, sizeof(dir_b), "bidirb");
  snprintf(fa1, sizeof(fa1), "%s/from_a.txt", dir_a);
  snprintf(fb1, sizeof(fb1), "%s/from_b.txt", dir_b);
  write_pattern_file(fa1, 4096u, 11u);
  write_pattern_file(fb1, 4096u, 22u);

  memset(&cfg_a, 0, sizeof(cfg_a));
  cfg_a.root_path = dir_a;
  cfg_a.listen_host = "127.0.0.1";
  cfg_a.listen_port = 0u;
  memset(&cfg_b, 0, sizeof(cfg_b));
  cfg_b.root_path = dir_b;
  cfg_b.listen_host = "127.0.0.1";
  cfg_b.listen_port = 0u;
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&cfg_a, &srv_a));
  check_equal(MESH_SHARE_OK, mesh_share_server_create(&cfg_b, &srv_b));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv_a, &port_a));
  check_equal(MESH_SHARE_OK, mesh_share_server_port(srv_b, &port_b));
  snprintf(ep_a, sizeof(ep_a), "127.0.0.1:%u", (unsigned)port_a);
  snprintf(ep_b, sizeof(ep_b), "127.0.0.1:%u", (unsigned)port_b);

  {
    mesh_share_bidir_config_v1_t ba, bb;
    mesh_share_bidir_stats_v1_t sa, sb;
    const char *peer_of_a[1] = {ep_b};
    const char *peer_of_b[1] = {ep_a};

    memset(&ba, 0, sizeof(ba));
    ba.root_dir = dir_a;
    ba.peers = peer_of_a;
    ba.peer_count = 1u;
    ba.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
    ba.concurrency = 2u;
    ba.local_server = srv_a;

    memset(&bb, 0, sizeof(bb));
    bb.root_dir = dir_b;
    bb.peers = peer_of_b;
    bb.peer_count = 1u;
    bb.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
    bb.concurrency = 2u;
    bb.local_server = srv_b;

    /* Tick 1: A pulls from_b.txt, B pulls from_a.txt */
    check_equal(MESH_SHARE_OK, mesh_share_bidir_step(&ba, &sa));
    check_equal(1u, sa.files_pulled);
    check_equal(MESH_SHARE_OK, mesh_share_bidir_step(&bb, &sb));
    check_equal(1u, sb.files_pulled);

    snprintf(fb_in_a, sizeof(fb_in_a), "%s/from_b.txt", dir_a);
    snprintf(fa_in_b, sizeof(fa_in_b), "%s/from_a.txt", dir_b);
    check_true(files_equal(fb1, fb_in_a));
    check_true(files_equal(fa1, fa_in_b));

    /* Tick 2: Steady state pulls 0 files (no ping-pong) */
    check_equal(MESH_SHARE_OK, mesh_share_bidir_step(&ba, &sa));
    check_equal(0u, sa.files_pulled);
    check_equal(MESH_SHARE_OK, mesh_share_bidir_step(&bb, &sb));
    check_equal(0u, sb.files_pulled);

    /* Concurrent conflicting edits to same file -> KEEP_BOTH detects conflict & keeps backup */
    snprintf(fc_a, sizeof(fc_a), "%s/from_a.txt", dir_a);
    snprintf(fc_b, sizeof(fc_b), "%s/from_a.txt", dir_b);
    write_pattern_file(fc_a, 4096u, 33u);
    write_pattern_file(fc_b, 4096u, 44u);
    check_equal(MESH_SHARE_OK, mesh_share_server_rescan(srv_a, NULL));
    check_equal(MESH_SHARE_OK, mesh_share_server_rescan(srv_b, NULL));
    check_equal(MESH_SHARE_OK, mesh_share_bidir_step(&ba, &sa));
    check_equal(1u, sa.conflicts);
    check_equal(1u, sa.files_pulled);
    check_true(files_equal(fc_a, fc_b));
  }

  mesh_share_server_destroy(srv_a);
  mesh_share_server_destroy(srv_b);
}

spec("mesh share") {
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  describe("P2P distribution and sync") {
    it("syncs multi-source releases with failover, delta reuse, and conflict retention") {
      test_multisource_sync_failover_and_delta_reuse();
    }
    it("registers and cleans up its MagicDNS service record automatically") {
      test_share_auto_dns_registration_and_cleanup();
    }
    it("accelerates large files with parallel multi-peer workers and syncs directories bidirectionally") {
      test_parallel_large_file_and_bidirectional_sync();
    }
  }
}
