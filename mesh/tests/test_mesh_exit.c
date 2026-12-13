#include "mesh_dns_service.h"
#include "mesh_exit.h"

#include <threads/threads.h>
#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET exit_test_sock_t;
#define EXIT_TEST_INVALID_SOCK INVALID_SOCKET
#define exit_test_close closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int exit_test_sock_t;
#define EXIT_TEST_INVALID_SOCK (-1)
#define exit_test_close close
#endif

typedef struct {
  exit_test_sock_t listen_fd;
  uint16_t port;
  volatile int stop;
} target_http_server_t;

static void target_http_thread(void *arg) {
  target_http_server_t *srv = (target_http_server_t *)arg;
  while (!srv->stop) {
    fd_set rfds;
    struct timeval tv;
    FD_ZERO(&rfds);
    FD_SET(srv->listen_fd, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    if (select((int)srv->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
    {
      exit_test_sock_t c = accept(srv->listen_fd, NULL, NULL);
      char buf[1024];
      int n;
      static const char resp[] =
          "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nEXIT_TARGET_OK";
      if (c == EXIT_TEST_INVALID_SOCK) continue;
      n = (int)recv(c, buf, sizeof(buf) - 1u, 0);
      if (n > 0) {
        (void)send(c, resp, (int)(sizeof(resp) - 1u), 0);
      }
      exit_test_close(c);
    }
  }
}

static int start_target_http(target_http_server_t *srv, sync_thread_t *thread) {
  struct sockaddr_in addr;
#ifdef _WIN32
  int len = (int)sizeof(addr);
#else
  socklen_t len = (socklen_t)sizeof(addr);
#endif
  int one = 1;
  memset(srv, 0, sizeof(*srv));
  srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (srv->listen_fd == EXIT_TEST_INVALID_SOCK) return -1;
  (void)setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof(one));
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(srv->listen_fd, 8) != 0 ||
      getsockname(srv->listen_fd, (struct sockaddr *)&addr, &len) != 0) {
    exit_test_close(srv->listen_fd);
    return -1;
  }
  srv->port = ntohs(addr.sin_port);
  return sync_thread_create(thread, target_http_thread, srv);
}

static exit_test_sock_t dial_loopback(uint16_t port) {
  struct sockaddr_in addr;
  exit_test_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == EXIT_TEST_INVALID_SOCK) return EXIT_TEST_INVALID_SOCK;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    exit_test_close(s);
    return EXIT_TEST_INVALID_SOCK;
  }
  return s;
}

static int recv_exact(exit_test_sock_t s, uint8_t *buf, size_t n) {
  size_t got = 0u;
  while (got < n) {
    int r = (int)recv(s, (char *)buf + got, (int)(n - got), 0);
    if (r <= 0) return -1;
    got += (size_t)r;
  }
  return 0;
}

static int recv_all_str(exit_test_sock_t s, char *buf, size_t cap) {
  size_t got = 0u;
  while (got + 1u < cap) {
    int r = (int)recv(s, buf + got, (int)(cap - 1u - got), 0);
    if (r <= 0) break;
    got += (size_t)r;
  }
  buf[got] = '\0';
  return (int)got;
}

static void test_socks5_http_connect_auth_and_dns(void) {
  target_http_server_t target;
  sync_thread_t target_thread = NULL;
  mesh_dns_service_config_v1_t dcfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t zone;
  mesh_dns_service_t *dns = NULL;
  uint16_t dport = 0u;
  char dns_ep[64];
  mesh_exit_config_v1_t ecfg;
  mesh_exit_proxy_t *proxy = NULL;
  uint16_t pport = 0u;
  mesh_exit_stats_v1_t stats;
  char resolved[32];

  check_equal(0, start_target_http(&target, &target_thread));

  mesh_dns_zone_config_init(&seed);
  snprintf(seed.domain, sizeof(seed.domain), "my-photo.xyz");
  memset(&dcfg, 0, sizeof(dcfg));
  dcfg.role = MESH_NODE_DNS_ROLE_PRIMARY;
  dcfg.initial = &seed;
  dcfg.network_ip = "10.42.0.1";
  dcfg.network_prefix = 16u;
  dcfg.token = "exit-tok";
  dcfg.listen_host = "127.0.0.1";
  dcfg.listen_port = 0u;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&dcfg, &dns));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(dns, &dport));
  snprintf(dns_ep, sizeof(dns_ep), "127.0.0.1:%u", (unsigned)dport);

  /* 1. Default allow_private=0 blocks loopback SSRF with HTTP 403. */
  memset(&ecfg, 0, sizeof(ecfg));
  ecfg.listen_host = "127.0.0.1";
  ecfg.listen_port = 0u;
  check_equal(MESH_EXIT_OK, mesh_exit_create(&ecfg, &proxy));
  check_equal(MESH_EXIT_OK, mesh_exit_port(proxy, &pport));
  {
    exit_test_sock_t s = dial_loopback(pport);
    char req[128];
    char resp[512];
    check_true(s != EXIT_TEST_INVALID_SOCK);
    snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
             (unsigned)target.port);
    check_equal((int)strlen(req), (int)send(s, req, (int)strlen(req), 0));
    check_true(recv_all_str(s, resp, sizeof(resp)) > 0);
    check_true(strstr(resp, "403 Forbidden") != NULL);
    exit_test_close(s);
  }
  sleep_ms(50u);
  check_equal(MESH_EXIT_OK, mesh_exit_stats(proxy, &stats));
  check_equal(1u, stats.blocked_destinations);
  mesh_exit_destroy(proxy);
  proxy = NULL;

  /* 2. Authenticated dual-protocol proxy (SOCKS5 + HTTP CONNECT + plain HTTP)
   *    with allow_private=1 for loopback target & automatic MagicDNS lifecycle. */
  memset(&ecfg, 0, sizeof(ecfg));
  ecfg.listen_host = "127.0.0.1";
  ecfg.listen_port = 0u;
  ecfg.username = "mesh";
  ecfg.password = "s3cr3t";
  ecfg.allow_private = 1;
  ecfg.dns_api = dns_ep;
  ecfg.dns_token = "exit-tok";
  ecfg.dns_name = "exit-eu";
  ecfg.dns_ip = "10.42.0.1";
  check_equal(MESH_EXIT_OK, mesh_exit_create(&ecfg, &proxy));
  check_equal(MESH_EXIT_OK, mesh_exit_port(proxy, &pport));

  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "exit-eu.my-photo.xyz",
                                              resolved, sizeof(resolved)));
  check_equal("10.42.0.1", resolved);

  /* 2a. HTTP CONNECT without auth -> 407 */
  {
    exit_test_sock_t s = dial_loopback(pport);
    char req[128], resp[512];
    check_true(s != EXIT_TEST_INVALID_SOCK);
    snprintf(req, sizeof(req), "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
             (unsigned)target.port);
    check_equal((int)strlen(req), (int)send(s, req, (int)strlen(req), 0));
    check_true(recv_all_str(s, resp, sizeof(resp)) > 0);
    check_true(strstr(resp, "407 Proxy Authentication Required") != NULL);
    exit_test_close(s);
  }

  /* 2b. HTTP CONNECT with Basic auth ("mesh:s3cr3t" -> "bWVzaDpzM2NyM3Q=") */
  {
    exit_test_sock_t s = dial_loopback(pport);
    char req[256], resp[512];
    static const char inner[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    check_true(s != EXIT_TEST_INVALID_SOCK);
    snprintf(req, sizeof(req),
             "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             "Proxy-Authorization: Basic bWVzaDpzM2NyM3Q=\r\n\r\n",
             (unsigned)target.port);
    check_equal((int)strlen(req), (int)send(s, req, (int)strlen(req), 0));
    /* Read 200 Connection Established */
    {
      uint8_t estab[39];
      check_equal(0, recv_exact(s, estab, sizeof(estab)));
      check_equal(0, memcmp(estab, "HTTP/1.1 200 Connection Established\r\n\r\n", sizeof(estab)));
    }
    check_equal((int)(sizeof(inner) - 1u), (int)send(s, inner, (int)(sizeof(inner) - 1u), 0));
    check_true(recv_all_str(s, resp, sizeof(resp)) > 0);
    check_true(strstr(resp, "EXIT_TARGET_OK") != NULL);
    exit_test_close(s);
  }

  /* 2c. Plain HTTP forward proxy GET http://127.0.0.1:<port>/ */
  {
    exit_test_sock_t s = dial_loopback(pport);
    char req[256], resp[512];
    check_true(s != EXIT_TEST_INVALID_SOCK);
    snprintf(req, sizeof(req),
             "GET http://127.0.0.1:%u/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             "Proxy-Authorization: Basic bWVzaDpzM2NyM3Q=\r\nConnection: close\r\n\r\n",
             (unsigned)target.port);
    check_equal((int)strlen(req), (int)send(s, req, (int)strlen(req), 0));
    check_true(recv_all_str(s, resp, sizeof(resp)) > 0);
    check_true(strstr(resp, "EXIT_TARGET_OK") != NULL);
    exit_test_close(s);
  }

  /* 2d. SOCKS5 with RFC 1929 auth + ATYP=0x03 domain ("localhost") */
  {
    exit_test_sock_t s = dial_loopback(pport);
    static const uint8_t greet[3] = {0x05u, 0x01u, 0x02u};
    static const uint8_t auth[13] = {
        0x01u, 0x04u, 'm', 'e', 's', 'h', 0x06u, 's', '3', 'c', 'r', '3', 't'};
    uint8_t sreq[16];
    uint8_t rep[10];
    static const char inner[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    char resp[512];

    check_true(s != EXIT_TEST_INVALID_SOCK);
    check_equal(3, (int)send(s, (const char *)greet, 3, 0));
    check_equal(0, recv_exact(s, rep, 2u));
    check_equal(0x05u, rep[0]);
    check_equal(0x02u, rep[1]);

    check_equal(13, (int)send(s, (const char *)auth, 13, 0));
    check_equal(0, recv_exact(s, rep, 2u));
    check_equal(0x01u, rep[0]);
    check_equal(0x00u, rep[1]);

    sreq[0] = 0x05u; sreq[1] = 0x01u; sreq[2] = 0x00u; sreq[3] = 0x03u;
    sreq[4] = 9u;
    memcpy(sreq + 5u, "localhost", 9u);
    sreq[14] = (uint8_t)(target.port >> 8u);
    sreq[15] = (uint8_t)(target.port & 0xffu);
    check_equal(16, (int)send(s, (const char *)sreq, 16, 0));
    check_equal(0, recv_exact(s, rep, 10u));
    check_equal(0x05u, rep[0]);
    check_equal(0x00u, rep[1]);

    check_equal((int)(sizeof(inner) - 1u), (int)send(s, inner, (int)(sizeof(inner) - 1u), 0));
    check_true(recv_all_str(s, resp, sizeof(resp)) > 0);
    check_true(strstr(resp, "EXIT_TARGET_OK") != NULL);
    exit_test_close(s);
  }

  sleep_ms(50u);
  check_equal(MESH_EXIT_OK, mesh_exit_stats(proxy, &stats));
  check_equal(1u, stats.socks5_connections);
  check_equal(2u, stats.http_connections);
  check_equal(1u, stats.auth_failures);

  /* Destroy -> exit-eu DNS record automatically removed! */
  mesh_exit_destroy(proxy);
  (void)mesh_dns_service_snapshot(dns, &zone, NULL);
  check_true(mesh_dns_zone_config_resolve(&zone, "exit-eu.my-photo.xyz",
                                          resolved, sizeof(resolved)) != 0);

  mesh_dns_service_destroy(dns);
  target.stop = 1;
  (void)sync_thread_join(&target_thread);
  sync_thread_destroy(&target_thread);
  exit_test_close(target.listen_fd);
}

spec("mesh exit") {
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  describe("SOCKS5 and HTTP exit proxy") {
    it("enforces SSRF protection, authenticates SOCKS5/HTTP, and manages MagicDNS") {
      test_socks5_http_connect_auth_and_dns();
    }
  }
}
