#include "mesh_exit.h"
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
          "  %s --listen <host:port> [--auth <user:pass>] [--allow-private]\n"
          "     [--max-conns <n>] [--idle-timeout-ms <n>]\n"
          "     [--dns-api <host:port> --dns-token <t> --dns-name <exit-name> --dns-ip <virtual-ip>]\n"
          "     [--keep-dns]\n"
          "Supports both SOCKS5 (socks5h://) and HTTP CONNECT / HTTP proxy on the same port.\n",
          argv0);
}

int main(int argc, char **argv) {
  mesh_exit_config_v1_t cfg;
  const char *listen_ep = NULL;
  char listen_host[128] = {0};
  int listen_port = 0;
  char auth_user[65] = {0};
  char auth_pass[65] = {0};
  mesh_exit_proxy_t *proxy = NULL;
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
    } else if (strcmp(argv[i], "--auth") == 0 && i + 1 < argc) {
      const char *ap = argv[++i];
      const char *colon = strchr(ap, ':');
      size_t ulen;
      if (!colon || colon == ap || colon[1] == '\0') {
        fprintf(stderr, "Invalid --auth (expected user:pass)\n");
        return 1;
      }
      ulen = (size_t)(colon - ap);
      if (ulen >= sizeof(auth_user) || strlen(colon + 1) >= sizeof(auth_pass)) {
        fprintf(stderr, "--auth credentials too long\n");
        return 1;
      }
      memcpy(auth_user, ap, ulen);
      auth_user[ulen] = '\0';
      snprintf(auth_pass, sizeof(auth_pass), "%s", colon + 1);
      cfg.username = auth_user;
      cfg.password = auth_pass;
    } else if (strcmp(argv[i], "--allow-private") == 0) {
      cfg.allow_private = 1;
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
    } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      print_usage(argv[0]);
      return 0;
    } else {
      fprintf(stderr, "Unknown option: %s\n", argv[i]);
      print_usage(argv[0]);
      return 1;
    }
  }
  if (!listen_ep ||
      !mesh_node_parse_bootstrap_endpoint(listen_ep, listen_host,
                                          sizeof(listen_host), &listen_port)) {
    print_usage(argv[0]);
    return 1;
  }
  cfg.listen_host = listen_host;
  cfg.listen_port = (uint16_t)listen_port;

  rc = mesh_exit_create(&cfg, &proxy);
  if (rc != MESH_EXIT_OK) {
    fprintf(stderr, "mesh-exit failed to start (rc=%d)\n", rc);
    return 1;
  }
  (void)mesh_exit_port(proxy, &bound_port);
  printf("mesh-exit listening on %s:%u (SOCKS5 + HTTP CONNECT/HTTP, auth=%s, allow_private=%s)\n",
         listen_host, (unsigned)bound_port, cfg.username ? "on" : "off",
         cfg.allow_private ? "true" : "false");
  if (cfg.dns_name && cfg.dns_api) {
    printf("mesh-exit registered DNS %s -> %s via %s\n", cfg.dns_name,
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
    mesh_exit_stats_v1_t stats;
    if (mesh_exit_stats(proxy, &stats) == MESH_EXIT_OK) {
      printf("mesh-exit stopping: total=%llu socks5=%llu http=%llu auth_fail=%llu blocked=%llu err=%llu in=%llu out=%llu\n",
             (unsigned long long)stats.total_connections,
             (unsigned long long)stats.socks5_connections,
             (unsigned long long)stats.http_connections,
             (unsigned long long)stats.auth_failures,
             (unsigned long long)stats.blocked_destinations,
             (unsigned long long)stats.upstream_errors,
             (unsigned long long)stats.bytes_in,
             (unsigned long long)stats.bytes_out);
    }
  }
  mesh_exit_destroy(proxy);
#ifdef _WIN32
  WSACleanup();
#endif
  return 0;
}
