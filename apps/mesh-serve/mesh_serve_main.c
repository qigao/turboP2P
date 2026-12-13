#include "mesh_serve.h"
#include "mesh_config.h"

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
          "  %s --listen <host:port> --upstream <host:port>\n"
          "     [--max-conns <n>] [--idle-timeout-ms <n>]\n"
          "     [--dns-api <host:port> --dns-token <t> --dns-name <svc> --dns-ip <virtual-ip>]\n"
          "     [--keep-dns]\n"
          "     [--tls (--tls-cert <pem> --tls-key <pem> --tls-ca <pem> |\n"
          "             --ca-api <host:port> --ca-token <t> --tls-cn <fqdn>\n"
          "             [--tls-san-ip <ip>] [--tls-state-dir <dir>]\n"
          "             [--tls-ttl <sec>] [--tls-renew-before <sec>])]\n"
          "     [--control-api <host:port> --control-token <t>]\n"
          "     [--sso (--sso-allow-node <hex64>... | --sso-meshd-api <host:port> [--sso-meshd-token <t>])\n"
          "            [--sso-aud <name>] [--sso-bind-ip]]\n",
          argv0);
}

int main(int argc, char **argv) {
  mesh_serve_config_v1_t cfg;
  const char *listen_ep = NULL;
  const char *upstream_ep = NULL;
  char listen_host[128] = {0};
  int listen_port = 0;
  char upstream_host[128] = {0};
  int upstream_port = 0;
  const char *sso_nodes[64];
  size_t sso_node_count = 0u;
  mesh_serve_proxy_t *proxy = NULL;
  uint16_t bound_port = 0u;
  int rc;
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#else
  signal(SIGPIPE, SIG_IGN);
#endif

  memset(&cfg, 0, sizeof(cfg));
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
      listen_ep = argv[++i];
    } else if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) {
      upstream_ep = argv[++i];
    } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
      cfg.max_conns = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--idle-timeout-ms") == 0 && i + 1 < argc) {
      cfg.idle_timeout_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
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
    } else if (strcmp(argv[i], "--tls") == 0) {
      cfg.tls_enabled = 1;
    } else if (strcmp(argv[i], "--tls-cert") == 0 && i + 1 < argc) {
      cfg.tls_enabled = 1;
      cfg.tls_cert_file = argv[++i];
    } else if (strcmp(argv[i], "--tls-key") == 0 && i + 1 < argc) {
      cfg.tls_enabled = 1;
      cfg.tls_key_file = argv[++i];
    } else if (strcmp(argv[i], "--tls-ca") == 0 && i + 1 < argc) {
      cfg.tls_enabled = 1;
      cfg.tls_ca_file = argv[++i];
    } else if (strcmp(argv[i], "--ca-api") == 0 && i + 1 < argc) {
      cfg.tls_enabled = 1;
      cfg.ca_api = argv[++i];
    } else if (strcmp(argv[i], "--ca-token") == 0 && i + 1 < argc) {
      cfg.ca_token = argv[++i];
    } else if (strcmp(argv[i], "--tls-cn") == 0 && i + 1 < argc) {
      cfg.tls_common_name = argv[++i];
    } else if (strcmp(argv[i], "--tls-san-ip") == 0 && i + 1 < argc) {
      cfg.tls_san_ip = argv[++i];
    } else if (strcmp(argv[i], "--tls-state-dir") == 0 && i + 1 < argc) {
      cfg.tls_state_dir = argv[++i];
    } else if (strcmp(argv[i], "--tls-ttl") == 0 && i + 1 < argc) {
      cfg.tls_cert_ttl_seconds = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--tls-renew-before") == 0 && i + 1 < argc) {
      cfg.tls_renew_before_seconds = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--control-api") == 0 && i + 1 < argc) {
      cfg.control_api = argv[++i];
    } else if (strcmp(argv[i], "--control-token") == 0 && i + 1 < argc) {
      cfg.control_token = argv[++i];
    } else if (strcmp(argv[i], "--sso") == 0) {
      cfg.sso_enabled = 1;
    } else if (strcmp(argv[i], "--sso-allow-node") == 0 && i + 1 < argc) {
      cfg.sso_enabled = 1;
      if (sso_node_count < 64u) sso_nodes[sso_node_count++] = argv[++i];
    } else if (strcmp(argv[i], "--sso-meshd-api") == 0 && i + 1 < argc) {
      cfg.sso_enabled = 1;
      cfg.sso_meshd_api = argv[++i];
    } else if (strcmp(argv[i], "--sso-meshd-token") == 0 && i + 1 < argc) {
      cfg.sso_meshd_token = argv[++i];
    } else if (strcmp(argv[i], "--sso-aud") == 0 && i + 1 < argc) {
      cfg.sso_audience = argv[++i];
    } else if (strcmp(argv[i], "--sso-bind-ip") == 0) {
      cfg.sso_bind_source_ip = 1;
    } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      print_usage(argv[0]);
      return 0;
    } else {
      fprintf(stderr, "Unknown option: %s\n", argv[i]);
      print_usage(argv[0]);
      return 1;
    }
  }
  if (!listen_ep || !upstream_ep ||
      !mesh_node_parse_bootstrap_endpoint(listen_ep, listen_host,
                                          sizeof(listen_host), &listen_port) ||
      !mesh_node_parse_bootstrap_endpoint(upstream_ep, upstream_host,
                                          sizeof(upstream_host),
                                          &upstream_port)) {
    print_usage(argv[0]);
    return 1;
  }
  cfg.listen_host = listen_host;
  cfg.listen_port = (uint16_t)listen_port;
  cfg.upstream_host = upstream_host;
  cfg.upstream_port = (uint16_t)upstream_port;
  if (sso_node_count > 0u) {
    cfg.sso_allowed_node_ids = sso_nodes;
    cfg.sso_allowed_node_id_count = sso_node_count;
  }

  rc = mesh_serve_create(&cfg, &proxy);
  if (rc != MESH_SERVE_OK) {
    fprintf(stderr, "mesh-serve failed to start (rc=%d)\n", rc);
    return 1;
  }
  (void)mesh_serve_port(proxy, &bound_port);
  {
    mesh_serve_stats_v1_t stats;
    memset(&stats, 0, sizeof(stats));
    (void)mesh_serve_stats(proxy, &stats);
    printf("mesh-serve exposing %s:%d on %s:%u (tls=%s, sso=%s", upstream_host,
           upstream_port, listen_host, (unsigned)bound_port,
           stats.tls_enabled ? "on" : "off", stats.sso_enabled ? "on" : "off");
    if (stats.tls_enabled) {
      printf(", serial=%llu, gen=%llu",
             (unsigned long long)stats.tls_cert_serial,
             (unsigned long long)stats.tls_policy_generation);
    }
    printf(")\n");
  }
  if (cfg.dns_name && cfg.dns_api) {
    printf("mesh-serve registered DNS %s -> %s via %s\n", cfg.dns_name,
           cfg.dns_ip, cfg.dns_api);
  }
  fflush(stdout);

#ifdef _WIN32
  SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#else
  signal(SIGINT, posix_signal_handler);
  signal(SIGTERM, posix_signal_handler);
#endif
  while (!g_stop) {
    sleep_ms(100u);
  }
  {
    mesh_serve_stats_v1_t stats;
    if (mesh_serve_stats(proxy, &stats) == MESH_SERVE_OK) {
      printf("mesh-serve stopping: conns=%llu rejected=%llu upstream_err=%llu "
             "in=%llu out=%llu tls_ok=%llu tls_fail=%llu tls_rot=%llu sso_ok=%llu sso_deny=%llu\n",
             (unsigned long long)stats.total_connections,
             (unsigned long long)stats.rejected_connections,
             (unsigned long long)stats.upstream_errors,
             (unsigned long long)stats.bytes_in,
             (unsigned long long)stats.bytes_out,
             (unsigned long long)stats.tls_handshakes_ok,
             (unsigned long long)stats.tls_handshakes_failed,
             (unsigned long long)stats.tls_rotations,
             (unsigned long long)stats.sso_auth_ok,
             (unsigned long long)stats.sso_auth_denied);
    }
  }
  mesh_serve_destroy(proxy);
#ifdef _WIN32
  WSACleanup();
#endif
  return 0;
}
