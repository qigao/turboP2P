#include "mesh_auth.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_serve.h"

#include <core/clock.h>
#include <threads/threads.h>
#include <tinytest.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sso_sock_t;
#define SSO_INVALID_SOCK INVALID_SOCKET
#define sso_close closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int sso_sock_t;
#define SSO_INVALID_SOCK (-1)
#define sso_close close
#endif

static void to_hex64(const uint8_t in[32], char out[65]) {
  static const char lut[] = "0123456789abcdef";
  for (size_t i = 0u; i < 32u; i++) {
    out[i * 2u] = lut[in[i] >> 4u];
    out[i * 2u + 1u] = lut[in[i] & 0x0fu];
  }
  out[64] = '\0';
}

typedef struct {
  sso_sock_t listen_fd;
  uint16_t port;
  volatile int stop;
  sync_thread_t thread;
} header_echo_server_t;

static void echo_thread(void *arg) {
  header_echo_server_t *s = (header_echo_server_t *)arg;
  while (!s->stop) {
    fd_set rfds;
    struct timeval tv = {0, 50000};
    FD_ZERO(&rfds);
    FD_SET(s->listen_fd, &rfds);
    if (select((int)s->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
    {
      sso_sock_t cfd = accept(s->listen_fd, NULL, NULL);
      char req[4096] = {0};
      char resp[5120];
      int n;
      int rlen;
      if (cfd == SSO_INVALID_SOCK) continue;
      n = (int)recv(cfd, req, (int)sizeof(req) - 1, 0);
      if (n < 0) n = 0;
      req[n] = '\0';
      rlen = snprintf(resp, sizeof(resp),
                      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                      "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                      n, req);
      if (rlen > 0) (void)send(cfd, resp, rlen, 0);
      sso_close(cfd);
    }
  }
}

static int http_raw_exchange(uint16_t port, const char *req, char *resp,
                             size_t cap) {
  sso_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  size_t total = 0u;
  if (fd == SSO_INVALID_SOCK) return -1;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    sso_close(fd);
    return -1;
  }
  (void)send(fd, req, (int)strlen(req), 0);
  while (total + 1u < cap) {
    int n = (int)recv(fd, resp + total, (int)(cap - 1u - total), 0);
    if (n <= 0) break;
    total += (size_t)n;
  }
  resp[total] = '\0';
  sso_close(fd);
  return 0;
}

static void test_ed25519_sso_and_openssh_trust(void) {
  uint8_t seed_trusted[32];
  uint8_t pub_trusted[32];
  char hex_trusted[65];
  uint8_t seed_rogue[32];
  uint8_t pub_rogue[32];
  mesh_auth_token_issue_v1_t ireq;
  mesh_auth_verify_policy_v1_t pol;
  mesh_auth_claims_v1_t claims;
  char tok_valid[MESH_AUTH_TOKEN_MAX_BYTES];
  char tok_rogue[MESH_AUTH_TOKEN_MAX_BYTES];
  char tok_expired[MESH_AUTH_TOKEN_MAX_BYTES];
  const char *allowed[1];

  for (size_t i = 0u; i < 32u; i++) {
    seed_trusted[i] = (uint8_t)(0x11u + i);
    seed_rogue[i] = (uint8_t)(0xa0u + i);
  }
  check_equal(MESH_MGMT_CRYPTO_OK,
              mesh_mgmt_ed25519_public_from_private(seed_trusted, pub_trusted));
  check_equal(MESH_MGMT_CRYPTO_OK,
              mesh_mgmt_ed25519_public_from_private(seed_rogue, pub_rogue));
  to_hex64(pub_trusted, hex_trusted);
  allowed[0] = hex_trusted;

  /* 1. Issue & verify Ed25519 tokens */
  memset(&ireq, 0, sizeof(ireq));
  ireq.private_key_32 = seed_trusted;
  ireq.node_name = "eu";
  ireq.virtual_ip = "10.42.0.1";
  ireq.audience = "admin.my-photo.xyz";
  ireq.ttl_seconds = 300u;
  check_equal(MESH_AUTH_OK,
              mesh_auth_issue_token(&ireq, tok_valid, sizeof(tok_valid)));

  memset(&pol, 0, sizeof(pol));
  pol.trusted_node_ids = allowed;
  pol.trusted_node_id_count = 1u;
  pol.expected_audience = "admin.my-photo.xyz";
  pol.expected_virtual_ip = "10.42.0.1";
  check_equal(MESH_AUTH_OK, mesh_auth_verify_token(tok_valid, &pol, &claims));
  check_true(strcmp(claims.node_name, "eu") == 0);
  check_true(strcmp(claims.node_id_hex, hex_trusted) == 0);
  check_true(strcmp(claims.virtual_ip, "10.42.0.1") == 0);

  /* Audience & IP mismatch rejected */
  pol.expected_audience = "other.my-photo.xyz";
  check_equal(MESH_AUTH_AUDIENCE,
              mesh_auth_verify_token(tok_valid, &pol, NULL));
  pol.expected_audience = "admin.my-photo.xyz";
  pol.expected_virtual_ip = "10.42.0.99";
  check_equal(MESH_AUTH_IP_MISMATCH,
              mesh_auth_verify_token(tok_valid, &pol, NULL));
  pol.expected_virtual_ip = NULL;

  /* Untrusted key rejected */
  ireq.private_key_32 = seed_rogue;
  check_equal(MESH_AUTH_OK,
              mesh_auth_issue_token(&ireq, tok_rogue, sizeof(tok_rogue)));
  check_equal(MESH_AUTH_UNAUTHORIZED,
              mesh_auth_verify_token(tok_rogue, &pol, NULL));
  /* Self-signed proof-of-possession check (used only by POST /v1/auth/identities) */
  check_equal(MESH_AUTH_OK,
              mesh_auth_verify_self_signed_token(tok_rogue, "admin.my-photo.xyz",
                                                 0u, &claims));
  check_equal(MESH_AUTH_AUDIENCE,
              mesh_auth_verify_self_signed_token(tok_rogue, "wrong-aud", 0u, NULL));

  /* Expired token rejected */
  ireq.private_key_32 = seed_trusted;
  ireq.now_sec = 1000000u;
  ireq.ttl_seconds = 60u;
  check_equal(MESH_AUTH_OK,
              mesh_auth_issue_token(&ireq, tok_expired, sizeof(tok_expired)));
  pol.now_sec = 1000100u;
  check_equal(MESH_AUTH_EXPIRED,
              mesh_auth_verify_token(tok_expired, &pol, NULL));

  /* 2. OpenSSH key export & managed authorized_keys sync */
  {
    char pub_line[256];
    char priv_pem[2048];
    size_t priv_len = 0u;
    char auth_path[320];
    const char *tmp = getenv("TEMP");
    const char *lines[1];
    FILE *fp;
    char content[2048] = {0};

    check_equal(MESH_AUTH_OK,
                mesh_auth_format_openssh_pubkey(
                    pub_trusted, "turbop2p:eu@10.42.0.1", pub_line, sizeof(pub_line)));
    check_true(strncmp(pub_line, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", 32u) == 0);
    check_equal(MESH_AUTH_OK,
                mesh_auth_export_openssh_privkey(
                    seed_trusted, "turbop2p:eu@10.42.0.1", priv_pem,
                    sizeof(priv_pem), &priv_len));
    check_true(strstr(priv_pem, "-----BEGIN OPENSSH PRIVATE KEY-----") != NULL);
    check_true(strstr(priv_pem, "-----END OPENSSH PRIVATE KEY-----") != NULL);

    if (!tmp || !tmp[0]) tmp = "/tmp";
    snprintf(auth_path, sizeof(auth_path), "%s/mesh-auth-keys-%llu.txt", tmp,
             (unsigned long long)monotonic_ms());
    fp = fopen(auth_path, "wb");
    check_not_null(fp);
    fputs("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUserPersonalKey user@laptop\n",
          fp);
    fclose(fp);

    lines[0] = pub_line;
    check_equal(MESH_AUTH_OK,
                mesh_auth_sync_authorized_keys(auth_path, lines, 1u));
    /* Sync twice -> idempotent, user key preserved! */
    check_equal(MESH_AUTH_OK,
                mesh_auth_sync_authorized_keys(auth_path, lines, 1u));
    fp = fopen(auth_path, "rb");
    check_not_null(fp);
    (void)fread(content, 1u, sizeof(content) - 1u, fp);
    fclose(fp);
    check_contains(content, "user@laptop");
    check_contains(content, "# BEGIN TURBOP2P-MESH-SSH");
    check_contains(content, "turbop2p:eu@10.42.0.1");
    check_contains(content, "# END TURBOP2P-MESH-SSH");
    (void)remove(auth_path);
  }

  /* 3. End-to-end mesh-serve Ed25519 HTTP SSO proxy + anti-spoofing */
  {
    header_echo_server_t backend;
    struct sockaddr_in baddr;
#ifdef _WIN32
    int blen = (int)sizeof(baddr);
#else
    socklen_t blen = (socklen_t)sizeof(baddr);
#endif
    mesh_serve_config_v1_t scfg;
    mesh_serve_proxy_t *proxy = NULL;
    uint16_t sport = 0u;
    char req[2048];
    char resp[4096];
    mesh_serve_stats_v1_t stats;

    memset(&backend, 0, sizeof(backend));
    backend.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    check_true(backend.listen_fd != SSO_INVALID_SOCK);
    memset(&baddr, 0, sizeof(baddr));
    baddr.sin_family = AF_INET;
    baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    baddr.sin_port = 0;
    check_equal(0, bind(backend.listen_fd, (struct sockaddr *)&baddr, sizeof(baddr)));
    check_equal(0, listen(backend.listen_fd, 8));
    check_equal(0, getsockname(backend.listen_fd, (struct sockaddr *)&baddr, &blen));
    backend.port = ntohs(baddr.sin_port);
    check_equal(0, sync_thread_create(&backend.thread, echo_thread, &backend));

    memset(&scfg, 0, sizeof(scfg));
    scfg.listen_host = "127.0.0.1";
    scfg.listen_port = 0u;
    scfg.upstream_host = "127.0.0.1";
    scfg.upstream_port = backend.port;
    scfg.sso_enabled = 1;
    scfg.sso_audience = "admin.my-photo.xyz";
    scfg.sso_allowed_node_ids = allowed;
    scfg.sso_allowed_node_id_count = 1u;
    check_equal(MESH_SERVE_OK, mesh_serve_create(&scfg, &proxy));
    check_equal(MESH_SERVE_OK, mesh_serve_port(proxy, &sport));

    /* Missing token -> 401 */
    check_equal(0, http_raw_exchange(
                       sport,
                       "GET /secret HTTP/1.1\r\nHost: admin.my-photo.xyz\r\nConnection: close\r\n\r\n",
                       resp, sizeof(resp)));
    check_contains(resp, "HTTP/1.1 401 Unauthorized");
    check_contains(resp, "WWW-Authenticate: Mesh-Ed25519");

    /* Untrusted token -> 401 */
    snprintf(req, sizeof(req),
             "GET /secret HTTP/1.1\r\nHost: admin.my-photo.xyz\r\n"
             "Authorization: Mesh-Ed25519 %s\r\nConnection: close\r\n\r\n",
             tok_rogue);
    check_equal(0, http_raw_exchange(sport, req, resp, sizeof(resp)));
    check_contains(resp, "HTTP/1.1 401 Unauthorized");

    /* Valid token + spoofed X-Mesh-Node header -> 200, spoof stripped, verified headers injected! */
    snprintf(req, sizeof(req),
             "GET /secret HTTP/1.1\r\nHost: admin.my-photo.xyz\r\n"
             "X-Mesh-Node: forged-admin\r\n"
             "Authorization: Mesh-Ed25519 %s\r\nConnection: close\r\n\r\n",
             tok_valid);
    check_equal(0, http_raw_exchange(sport, req, resp, sizeof(resp)));
    check_contains(resp, "HTTP/1.1 200 OK");
    check_contains(resp, "X-Mesh-Node: eu\r\n");
    check_contains(resp, "X-Mesh-Virtual-IP: 10.42.0.1\r\n");
    check_contains(resp, hex_trusted);
    check_true(strstr(resp, "forged-admin") == NULL);

    check_equal(MESH_SERVE_OK, mesh_serve_stats(proxy, &stats));
    check_equal(1, stats.sso_enabled);
    check_equal(1u, stats.sso_auth_ok);
    check_equal(2u, stats.sso_auth_denied);

    mesh_serve_destroy(proxy);
    backend.stop = 1;
    (void)sync_thread_join(&backend.thread);
    sync_thread_destroy(&backend.thread);
    sso_close(backend.listen_fd);
  }
}

spec("mesh auth sso and ssh") {
#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  describe("Ed25519 node identity auth") {
    it("signs/verifies SSO tokens, exports OpenSSH keys, and authenticates mesh-serve") {
      test_ed25519_sso_and_openssh_trust();
    }
  }
}
