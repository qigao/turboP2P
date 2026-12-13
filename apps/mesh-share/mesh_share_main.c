#include "mesh_share.h"
#include "mesh_config.h"

#include <core/clock.h>
#include <threads/threads.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

static volatile int g_stop = 0;

#ifdef _WIN32
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
  (void)ctrl_type;
  g_stop = 1;
  return TRUE;
}
#else
static void posix_signal_handler(int sig) {
  (void)sig;
  g_stop = 1;
}
#endif

static void print_usage(const char *argv0) {
  fprintf(stderr,
          "Usage:\n"
          "  %s serve --root <dir|file> --listen <host:port> [--name <release>]\n"
          "           [--version <n>] [--chunk-bytes <n>] [--token <t>]\n"
          "           [--rescan-ms <n>]\n"
          "           [--dns-api <host:port> --dns-token <t> --dns-name <name> --dns-ip <ip>] [--keep-dns]\n"
          "  %s ls    --peer <host:port> [--peer <host2:port>...] [--token <t>] [--timeout-ms <n>]\n"
          "  %s sync  --peer <host:port> [--peer <host2:port>...] --out <dir>\n"
          "           [--state-dir <dir>] [--conflict overwrite|keep-both]\n"
          "           [--concurrency <1..16>] [--token <t>] [--timeout-ms <n>] [--watch-ms <n>]\n"
          "  %s watch --root <dir> --listen <host:port> --peer <host:port> [--peer <host2:port>...]\n"
          "           [--name <share>] [--chunk-bytes <n>] [--interval-ms <n>]\n"
          "           [--concurrency <1..16>] [--conflict overwrite|keep-both] [--delete]\n"
          "           [--token <t>] [--timeout-ms <n>]\n"
          "           [--dns-api <host:port> --dns-token <t> --dns-name <name> --dns-ip <ip>] [--keep-dns]\n",
          argv0, argv0, argv0, argv0);
}

static int cmd_serve(int argc, char **argv) {
  mesh_share_server_config_v1_t cfg;
  const char *listen_ep = NULL;
  char host[128] = {0};
  int port = 0;
  uint32_t rescan_ms = 0u;
  mesh_share_server_t *srv = NULL;
  mesh_release_v1_t rel;
  uint16_t bound_port = 0u;
  int rc;

  memset(&cfg, 0, sizeof(cfg));
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
      cfg.root_path = argv[++i];
    } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
      listen_ep = argv[++i];
    } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
      cfg.release_name = argv[++i];
    } else if (strcmp(argv[i], "--version") == 0 && i + 1 < argc) {
      cfg.version = (uint64_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--chunk-bytes") == 0 && i + 1 < argc) {
      cfg.chunk_bytes = (size_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
      cfg.token = argv[++i];
    } else if (strcmp(argv[i], "--rescan-ms") == 0 && i + 1 < argc) {
      rescan_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--dns-api") == 0 && i + 1 < argc) {
      cfg.dns_api = argv[++i];
    } else if (strcmp(argv[i], "--dns-token") == 0 && i + 1 < argc) {
      cfg.dns_token = argv[++i];
    } else if (strcmp(argv[i], "--dns-name") == 0 && i + 1 < argc) {
      cfg.dns_name = argv[++i];
    } else if (strcmp(argv[i], "--dns-ip") == 0 && i + 1 < argc) {
      cfg.dns_ip = argv[++i];
    } else if (strcmp(argv[i], "--keep-dns") == 0) {
      cfg.keep_dns = 1;
    } else {
      fprintf(stderr, "Unknown serve option: %s\n", argv[i]);
      return 1;
    }
  }
  if (!cfg.root_path || !listen_ep ||
      !mesh_node_parse_bootstrap_endpoint(listen_ep, host, sizeof(host), &port)) {
    fprintf(stderr, "serve requires --root <dir|file> and --listen <host:port>\n");
    return 1;
  }
  cfg.listen_host = host;
  cfg.listen_port = (uint16_t)port;
  rc = mesh_share_server_create(&cfg, &srv);
  if (rc != MESH_SHARE_OK) {
    fprintf(stderr, "mesh-share serve failed (rc=%d)\n", rc);
    return 1;
  }
  (void)mesh_share_server_port(srv, &bound_port);
  (void)mesh_share_server_snapshot_release(srv, &rel);
  printf("mesh-share serving %s on %s:%u (release=%s version=%llu files=%zu)\n",
         cfg.root_path, host, (unsigned)bound_port, rel.name,
         (unsigned long long)rel.version, rel.count);
  if (cfg.dns_name && cfg.dns_api) {
    printf("mesh-share registered DNS %s -> %s via %s\n", cfg.dns_name,
           cfg.dns_ip, cfg.dns_api);
  }
  fflush(stdout);

#ifdef _WIN32
  SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#else
  signal(SIGINT, posix_signal_handler);
  signal(SIGTERM, posix_signal_handler);
#endif
  {
    uint64_t last_scan = monotonic_ms();
    while (!g_stop) {
      sleep_ms(100u);
      if (rescan_ms > 0u && monotonic_ms() - last_scan >= rescan_ms) {
        int changed = 0;
        last_scan = monotonic_ms();
        if (mesh_share_server_rescan(srv, &changed) == MESH_SHARE_OK && changed) {
          (void)mesh_share_server_snapshot_release(srv, &rel);
          printf("mesh-share rescanned release=%s version=%llu files=%zu\n",
                 rel.name, (unsigned long long)rel.version, rel.count);
          fflush(stdout);
        }
      }
    }
  }
  mesh_share_server_destroy(srv);
  return 0;
}

static int cmd_ls(int argc, char **argv) {
  const char *peers[MESH_SHARE_MAX_PEERS];
  size_t peer_count = 0u;
  const char *token = NULL;
  uint32_t timeout_ms = 5000u;
  mesh_release_v1_t rel;
  char text[16384];
  size_t len = 0u;
  int rc;

  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
      if (peer_count >= MESH_SHARE_MAX_PEERS) {
        fprintf(stderr, "Too many --peer arguments\n");
        return 1;
      }
      peers[peer_count++] = argv[++i];
    } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
      token = argv[++i];
    } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
      timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else {
      fprintf(stderr, "Unknown ls option: %s\n", argv[i]);
      return 1;
    }
  }
  if (peer_count == 0u) {
    fprintf(stderr, "ls requires at least one --peer <host:port>\n");
    return 1;
  }
  rc = mesh_share_fetch_release(peers, peer_count, token, timeout_ms, &rel, NULL);
  if (rc != MESH_SHARE_OK) {
    fprintf(stderr, "mesh-share ls failed (rc=%d)\n", rc);
    return 1;
  }
  if (mesh_release_format_v1(&rel, text, sizeof(text), &len) != MESH_RELEASE_OK) {
    fprintf(stderr, "Failed to format release\n");
    return 1;
  }
  fwrite(text, 1u, len, stdout);
  return 0;
}

static int cmd_sync(int argc, char **argv) {
  const char *peers[MESH_SHARE_MAX_PEERS];
  size_t peer_count = 0u;
  mesh_share_sync_config_v1_t cfg;
  mesh_share_sync_stats_v1_t stats;
  uint32_t watch_ms = 0u;
  int rc;

  memset(&cfg, 0, sizeof(cfg));
  cfg.conflict_policy = MESH_SYNC_CONFLICT_LAST_WRITER_WINS;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
      if (peer_count >= MESH_SHARE_MAX_PEERS) {
        fprintf(stderr, "Too many --peer arguments\n");
        return 1;
      }
      peers[peer_count++] = argv[++i];
    } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
      cfg.output_dir = argv[++i];
    } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
      cfg.state_dir = argv[++i];
    } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
      cfg.token = argv[++i];
    } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
      cfg.http_timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--watch-ms") == 0 && i + 1 < argc) {
      watch_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--concurrency") == 0 && i + 1 < argc) {
      cfg.concurrency = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--conflict") == 0 && i + 1 < argc) {
      const char *mode = argv[++i];
      if (strcmp(mode, "overwrite") == 0) {
        cfg.conflict_policy = MESH_SYNC_CONFLICT_LAST_WRITER_WINS;
      } else if (strcmp(mode, "keep-both") == 0) {
        cfg.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
      } else {
        fprintf(stderr, "Invalid --conflict (overwrite|keep-both): %s\n", mode);
        return 1;
      }
    } else {
      fprintf(stderr, "Unknown sync option: %s\n", argv[i]);
      return 1;
    }
  }
  if (peer_count == 0u || !cfg.output_dir) {
    fprintf(stderr, "sync requires --peer <host:port> and --out <dir>\n");
    return 1;
  }
  cfg.peers = peers;
  cfg.peer_count = peer_count;

#ifdef _WIN32
  SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#else
  signal(SIGINT, posix_signal_handler);
  signal(SIGTERM, posix_signal_handler);
#endif
  do {
    rc = mesh_share_sync(&cfg, &stats);
    if (rc != MESH_SHARE_OK) {
      fprintf(stderr, "mesh-share sync failed (rc=%d)\n", rc);
      if (watch_ms == 0u) return 1;
    } else {
      printf("SYNC OK release=%s version=%llu files=%zu/%zu chunks=%zu fetched=%zu reused=%zu bytes=%llu ms=%llu failovers=%zu conflicts=%zu",
             stats.release_name, (unsigned long long)stats.version,
             stats.files_synced, stats.files_total, stats.chunks_total,
             stats.chunks_fetched, stats.chunks_reused,
             (unsigned long long)stats.bytes_fetched,
             (unsigned long long)stats.elapsed_ms,
             stats.peer_failovers, stats.conflicts);
      for (size_t p = 0u; p < peer_count; p++) {
        printf(" peer[%zu]=%zu", p, stats.peer_hits[p]);
      }
      printf("\n");
      fflush(stdout);
    }
    if (watch_ms > 0u) {
      uint64_t deadline = monotonic_ms() + watch_ms;
      while (!g_stop && monotonic_ms() < deadline) sleep_ms(100u);
    }
  } while (watch_ms > 0u && !g_stop);
  return 0;
}

static int cmd_watch(int argc, char **argv) {
  mesh_share_server_config_v1_t scfg;
  mesh_share_bidir_config_v1_t bcfg;
  const char *peers[MESH_SHARE_MAX_PEERS];
  size_t peer_count = 0u;
  const char *listen_ep = NULL;
  char host[128] = {0};
  int port = 0;
  uint32_t interval_ms = 1000u;
  mesh_share_server_t *srv = NULL;
  uint16_t bound_port = 0u;
  int rc;

  memset(&scfg, 0, sizeof(scfg));
  memset(&bcfg, 0, sizeof(bcfg));
  bcfg.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
  for (int i = 0; i < argc; i++) {
    if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
      scfg.root_path = argv[++i];
    } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
      listen_ep = argv[++i];
    } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
      if (peer_count >= MESH_SHARE_MAX_PEERS) return 1;
      peers[peer_count++] = argv[++i];
    } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
      scfg.release_name = argv[++i];
    } else if (strcmp(argv[i], "--chunk-bytes") == 0 && i + 1 < argc) {
      scfg.chunk_bytes = (size_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
      bcfg.state_dir = argv[++i];
    } else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
      interval_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--concurrency") == 0 && i + 1 < argc) {
      bcfg.concurrency = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
      bcfg.http_timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
      scfg.token = argv[++i];
      bcfg.token = scfg.token;
    } else if (strcmp(argv[i], "--delete") == 0) {
      bcfg.propagate_deletes = 1;
    } else if (strcmp(argv[i], "--conflict") == 0 && i + 1 < argc) {
      const char *mode = argv[++i];
      if (strcmp(mode, "overwrite") == 0) {
        bcfg.conflict_policy = MESH_SYNC_CONFLICT_LAST_WRITER_WINS;
      } else if (strcmp(mode, "keep-both") == 0) {
        bcfg.conflict_policy = MESH_SYNC_CONFLICT_KEEP_BOTH;
      } else {
        fprintf(stderr, "Invalid --conflict: %s\n", mode);
        return 1;
      }
    } else if (strcmp(argv[i], "--dns-api") == 0 && i + 1 < argc) {
      scfg.dns_api = argv[++i];
    } else if (strcmp(argv[i], "--dns-token") == 0 && i + 1 < argc) {
      scfg.dns_token = argv[++i];
    } else if (strcmp(argv[i], "--dns-name") == 0 && i + 1 < argc) {
      scfg.dns_name = argv[++i];
    } else if (strcmp(argv[i], "--dns-ip") == 0 && i + 1 < argc) {
      scfg.dns_ip = argv[++i];
    } else if (strcmp(argv[i], "--keep-dns") == 0) {
      scfg.keep_dns = 1;
    } else {
      fprintf(stderr, "Unknown watch option: %s\n", argv[i]);
      return 1;
    }
  }
  if (!scfg.root_path || !listen_ep || peer_count == 0u ||
      !mesh_node_parse_bootstrap_endpoint(listen_ep, host, sizeof(host), &port)) {
    fprintf(stderr, "watch requires --root <dir>, --listen <host:port>, and at least one --peer\n");
    return 1;
  }
  scfg.listen_host = host;
  scfg.listen_port = (uint16_t)port;
  rc = mesh_share_server_create(&scfg, &srv);
  if (rc != MESH_SHARE_OK) {
    fprintf(stderr, "mesh-share watch server failed (rc=%d)\n", rc);
    return 1;
  }
  (void)mesh_share_server_port(srv, &bound_port);
  printf("mesh-share watch active on %s:%u root=%s peers=%zu interval=%ums\n",
         host, (unsigned)bound_port, scfg.root_path, peer_count,
         (unsigned)interval_ms);
  fflush(stdout);

  bcfg.root_dir = scfg.root_path;
  bcfg.peers = peers;
  bcfg.peer_count = peer_count;
  bcfg.local_server = srv;

#ifdef _WIN32
  SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#else
  signal(SIGINT, posix_signal_handler);
  signal(SIGTERM, posix_signal_handler);
#endif
  while (!g_stop) {
    mesh_share_bidir_stats_v1_t bst;
    if (mesh_share_bidir_step(&bcfg, &bst) == MESH_SHARE_OK) {
      if (bst.files_pulled > 0u || bst.files_deleted > 0u ||
          bst.conflicts > 0u || bst.local_changed) {
        printf("WATCH STEP peers=%zu pulled=%zu deleted=%zu conflicts=%zu chunks=%zu bytes=%llu local_changed=%d\n",
               bst.peers_polled, bst.files_pulled, bst.files_deleted,
               bst.conflicts, bst.chunks_fetched,
               (unsigned long long)bst.bytes_fetched, bst.local_changed);
        fflush(stdout);
      }
    }
    {
      uint64_t deadline = monotonic_ms() + (interval_ms ? interval_ms : 1000u);
      while (!g_stop && monotonic_ms() < deadline) sleep_ms(100u);
    }
  }
  mesh_share_server_destroy(srv);
  return 0;
}

int main(int argc, char **argv) {
  int rc;
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  if (argc < 2) {
    print_usage(argv[0]);
    rc = 1;
  } else if (strcmp(argv[1], "serve") == 0) {
    rc = cmd_serve(argc - 2, argv + 2);
  } else if (strcmp(argv[1], "ls") == 0) {
    rc = cmd_ls(argc - 2, argv + 2);
  } else if (strcmp(argv[1], "sync") == 0) {
    rc = cmd_sync(argc - 2, argv + 2);
  } else if (strcmp(argv[1], "watch") == 0) {
    rc = cmd_watch(argc - 2, argv + 2);
  } else {
    print_usage(argv[0]);
    rc = 1;
  }
#ifdef _WIN32
  WSACleanup();
#endif
  return rc;
}
