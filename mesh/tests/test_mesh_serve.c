#include "mesh_dns_service.h"
#include "mesh_serve.h"

#include <threads/threads.h>
#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET test_sock_t;
#define TEST_INVALID_SOCK INVALID_SOCKET
#define test_close_sock closesocket
#define TEST_SHUT_WR SD_SEND
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int test_sock_t;
#define TEST_INVALID_SOCK (-1)
#define test_close_sock close
#define TEST_SHUT_WR SHUT_WR
#endif

typedef struct {
  test_sock_t listen_fd;
  uint16_t port;
  volatile int stop;
} echo_server_t;

static void echo_server_thread(void *arg) {
  echo_server_t *srv = (echo_server_t *)arg;
  while (!srv->stop) {
    fd_set rfds;
    struct timeval tv;
    FD_ZERO(&rfds);
    FD_SET(srv->listen_fd, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    if (select((int)srv->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
    {
      test_sock_t c = accept(srv->listen_fd, NULL, NULL);
      if (c == TEST_INVALID_SOCK) continue;
      char buf[4096];
      for (;;) {
        int n = (int)recv(c, buf, sizeof(buf), 0);
        if (n <= 0) break;
        int off = 0;
        while (off < n) {
          int w = (int)send(c, buf + off, n - off, 0);
          if (w <= 0) break;
          off += w;
        }
      }
      test_close_sock(c);
    }
  }
}

static int start_echo_server(echo_server_t *srv, sync_thread_t *thread) {
  struct sockaddr_in addr;
#ifdef _WIN32
  int len = (int)sizeof(addr);
#else
  socklen_t len = (socklen_t)sizeof(addr);
#endif
  int one = 1;
  memset(srv, 0, sizeof(*srv));
  srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (srv->listen_fd == TEST_INVALID_SOCK) return -1;
  (void)setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof(one));
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(srv->listen_fd, 8) != 0 ||
      getsockname(srv->listen_fd, (struct sockaddr *)&addr, &len) != 0) {
    test_close_sock(srv->listen_fd);
    return -1;
  }
  srv->port = ntohs(addr.sin_port);
  return sync_thread_create(thread, echo_server_thread, srv);
}

static test_sock_t connect_loopback(uint16_t port) {
  struct sockaddr_in addr;
  test_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == TEST_INVALID_SOCK) return TEST_INVALID_SOCK;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    test_close_sock(s);
    return TEST_INVALID_SOCK;
  }
  return s;
}

static void test_tcp_forward_and_dns_lifecycle(void) {
  echo_server_t echo;
  sync_thread_t echo_thread = NULL;
  mesh_dns_service_config_v1_t dcfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t zone;
  mesh_dns_service_t *dns = NULL;
  uint16_t dport = 0u;
  char dns_ep[64];
  mesh_serve_config_v1_t pcfg;
  mesh_serve_proxy_t *proxy = NULL;
  uint16_t pport = 0u;
  mesh_serve_stats_v1_t stats;
  char resolved[32];

  check_equal(0, start_echo_server(&echo, &echo_thread));

  mesh_dns_zone_config_init(&seed);
  snprintf(seed.domain, sizeof(seed.domain), "my-photo.xyz");
  memset(&dcfg, 0, sizeof(dcfg));
  dcfg.role = MESH_NODE_DNS_ROLE_PRIMARY;
  dcfg.initial = &seed;
  dcfg.network_ip = "10.42.0.1";
  dcfg.network_prefix = 16u;
  dcfg.token = "serve-tok";
  dcfg.listen_host = "127.0.0.1";
  dcfg.listen_port = 0u;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&dcfg, &dns));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(dns, &dport));
  snprintf(dns_ep, sizeof(dns_ep), "127.0.0.1:%u", (unsigned)dport);

  memset(&pcfg, 0, sizeof(pcfg));
  pcfg.listen_host = "127.0.0.1";
  pcfg.listen_port = 0u;
  pcfg.upstream_host = "127.0.0.1";
  pcfg.upstream_port = echo.port;
  pcfg.max_conns = 4u;
  pcfg.idle_timeout_ms = 5000u;
  pcfg.dns_api = dns_ep;
  pcfg.dns_token = "serve-tok";
  pcfg.dns_name = "webapp";
  pcfg.dns_ip = "10.42.0.33";
  check_equal(MESH_SERVE_OK, mesh_serve_create(&pcfg, &proxy));
  check_equal(MESH_SERVE_OK, mesh_serve_port(proxy, &pport));

  /* DNS record must be live immediately after startup. */
  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "webapp.my-photo.xyz",
                                              resolved, sizeof(resolved)));
  check_equal("10.42.0.33", resolved);

  /* Forward a 32 KiB payload (exceeds 16 KiB single buffer to exercise backpressure
   * + half-close draining). */
  {
    test_sock_t c = connect_loopback(pport);
    uint8_t send_buf[32768];
    uint8_t recv_buf[32768];
    size_t sent = 0u;
    size_t recvd = 0u;
    check_true(c != TEST_INVALID_SOCK);
    for (size_t i = 0u; i < sizeof(send_buf); i++) {
      send_buf[i] = (uint8_t)((i * 13u + 5u) & 0xffu);
    }
    while (sent < sizeof(send_buf)) {
      int n = (int)send(c, (const char *)send_buf + sent,
                        (int)(sizeof(send_buf) - sent), 0);
      check_true(n > 0);
      sent += (size_t)n;
    }
    (void)shutdown(c, TEST_SHUT_WR);
    while (recvd < sizeof(recv_buf)) {
      int n = (int)recv(c, (char *)recv_buf + recvd,
                        (int)(sizeof(recv_buf) - recvd), 0);
      check_true(n > 0);
      recvd += (size_t)n;
    }
    check_equal(0, memcmp(send_buf, recv_buf, sizeof(send_buf)));
    test_close_sock(c);
  }

  sleep_ms(100u);
  check_equal(MESH_SERVE_OK, mesh_serve_stats(proxy, &stats));
  check_equal(1u, stats.total_connections);
  check_equal(32768u, stats.bytes_in);
  check_equal(32768u, stats.bytes_out);
  check_equal(1, stats.dns_registered);

  /* Destroy proxy -> DNS record automatically removed! */
  mesh_serve_destroy(proxy);
  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_true(mesh_dns_zone_config_resolve(&zone, "webapp.my-photo.xyz",
                                          resolved, sizeof(resolved)) != 0);

  mesh_dns_service_destroy(dns);
  echo.stop = 1;
  (void)sync_thread_join(&echo_thread);
  sync_thread_destroy(&echo_thread);
  test_close_sock(echo.listen_fd);
}

spec("mesh serve") {
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  describe("zero-config TCP exposure") {
    it("forwards streams with half-close draining and manages its MagicDNS record") {
      test_tcp_forward_and_dns_lifecycle();
    }
  }
}
