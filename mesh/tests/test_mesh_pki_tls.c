#include <tinytest.h>

#include "mesh_certificate_lifecycle.h"
#include "mesh_pki.h"
#include "mesh_serve.h"

#include <core/clock.h>
#include <crypto/tls_stream.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET test_sock_t;
#define TEST_INVALID_SOCK INVALID_SOCKET
#define test_close_sock closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int test_sock_t;
#define TEST_INVALID_SOCK (-1)
#define test_close_sock close
#endif

static void make_temp_dir(char *out, size_t cap, const char *tag) {
  const char *tmp = NULL;
#ifdef _WIN32
  tmp = getenv("TEMP");
  if (!tmp || !tmp[0]) tmp = "C:/Windows/Temp";
  snprintf(out, cap, "%s/turbo-pki-%s-%d-%llu", tmp, tag, (int)_getpid(),
           (unsigned long long)monotonic_ms());
#else
  tmp = getenv("TMPDIR");
  if (!tmp || !tmp[0]) tmp = "/tmp";
  snprintf(out, cap, "%s/turbo-pki-%s-%ld-%llu", tmp, tag, (long)getpid(),
           (unsigned long long)monotonic_ms());
#endif
  (void)fs_mkdir(out, 0755);
}

typedef struct {
  test_sock_t listen_fd;
  uint16_t port;
  volatile int stop;
  sync_thread_t thread;
} http_echo_backend_t;

static void backend_thread(void *arg) {
  http_echo_backend_t *b = (http_echo_backend_t *)arg;
  const char *resp =
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\n"
      "Connection: close\r\n\r\nHTTPS_MESH_OK\n";
  size_t resp_len = strlen(resp);

  while (!b->stop) {
    fd_set rfds;
    struct timeval tv;
    FD_ZERO(&rfds);
    FD_SET(b->listen_fd, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    if (select((int)b->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
    {
      test_sock_t cfd = accept(b->listen_fd, NULL, NULL);
      char buf[512];
      if (cfd == TEST_INVALID_SOCK) continue;
      (void)recv(cfd, buf, sizeof(buf) - 1u, 0);
      (void)send(cfd, resp, (int)resp_len, 0);
      test_close_sock(cfd);
    }
  }
}

static int backend_start(http_echo_backend_t *b) {
  struct sockaddr_in addr;
#ifdef _WIN32
  int alen = (int)sizeof(addr);
#else
  socklen_t alen = (socklen_t)sizeof(addr);
#endif
  memset(b, 0, sizeof(*b));
  b->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (b->listen_fd == TEST_INVALID_SOCK) return -1;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(b->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(b->listen_fd, 8) != 0 ||
      getsockname(b->listen_fd, (struct sockaddr *)&addr, &alen) != 0) {
    test_close_sock(b->listen_fd);
    return -1;
  }
  b->port = ntohs(addr.sin_port);
  if (sync_thread_create(&b->thread, backend_thread, b) != 0) {
    test_close_sock(b->listen_fd);
    return -1;
  }
  return 0;
}

static void backend_stop(http_echo_backend_t *b) {
  b->stop = 1;
  (void)sync_thread_join(&b->thread);
  sync_thread_destroy(&b->thread);
  test_close_sock(b->listen_fd);
}

/* Synchronous TLS client using salts_crypto's crypto_tls_stream with strict CA
 * and hostname verification. */
static int tls_client_http_get(uint16_t port, const char *ca_file,
                               const char *server_name, char *out_body,
                               size_t out_cap, char out_peer_sha256[65]) {
  crypto_tls_stream_client_config cfg;
  crypto_tls_stream_context *ctx = NULL;
  crypto_tls_stream *stream = NULL;
  test_sock_t sock = TEST_INVALID_SOCK;
  struct sockaddr_in addr;
  int rc = -1;
  uint8_t cipher_buf[4096];
  size_t body_len = 0u;

  memset(&cfg, 0, sizeof(cfg));
  cfg.size = sizeof(cfg);
  cfg.ca_file = ca_file;
  cfg.server_name = server_name;
  if (crypto_tls_stream_client_context_create(&cfg, &ctx) !=
          CRYPTO_TLS_STREAM_OK ||
      !ctx)
    return -1;
  if (crypto_tls_stream_create(ctx, false, server_name,
                               CRYPTO_TLS_STREAM_MIN_IO_BUFFER_BYTES,
                               &stream) != CRYPTO_TLS_STREAM_OK ||
      !stream) {
    crypto_tls_stream_context_release(ctx);
    return -1;
  }

  sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock == TEST_INVALID_SOCK) goto cleanup;
#ifdef _WIN32
  {
    DWORD tv = 5000u;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
  }
#else
  {
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }
#endif
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto cleanup;

  /* Handshake loop */
  for (int iter = 0; iter < 128; iter++) {
    bool done = false;
    int hrc = crypto_tls_stream_handshake(stream, &done);
    for (;;) {
      size_t out_n = 0u;
      if (crypto_tls_stream_take_cipher(stream, cipher_buf, sizeof(cipher_buf),
                                        &out_n) != CRYPTO_TLS_STREAM_OK ||
          out_n == 0u)
        break;
      if (send(sock, (const char *)cipher_buf, (int)out_n, 0) != (int)out_n)
        goto cleanup;
    }
    if (hrc != CRYPTO_TLS_STREAM_OK) goto cleanup;
    if (done) break;
    {
      int n = (int)recv(sock, (char *)cipher_buf, sizeof(cipher_buf), 0);
      if (n <= 0) goto cleanup;
      if (crypto_tls_stream_feed_cipher(stream, cipher_buf, (size_t)n) !=
          CRYPTO_TLS_STREAM_OK)
        goto cleanup;
    }
  }
  if (!crypto_tls_stream_handshake_complete(stream)) goto cleanup;
  if (out_peer_sha256) {
    (void)crypto_tls_stream_peer_certificate_sha256(stream, out_peer_sha256);
  }

  /* Send HTTP GET */
  {
    const char *req = "GET / HTTP/1.1\r\nHost: app.my-photo.xyz\r\nConnection: close\r\n\r\n";
    size_t req_len = strlen(req);
    bool wr_done = false;
    while (!wr_done) {
      if (crypto_tls_stream_write(stream, req, req_len, &wr_done) !=
          CRYPTO_TLS_STREAM_OK)
        goto cleanup;
      for (;;) {
        size_t out_n = 0u;
        if (crypto_tls_stream_take_cipher(stream, cipher_buf, sizeof(cipher_buf),
                                          &out_n) != CRYPTO_TLS_STREAM_OK ||
            out_n == 0u)
          break;
        if (send(sock, (const char *)cipher_buf, (int)out_n, 0) != (int)out_n)
          goto cleanup;
      }
    }
  }

  /* Read HTTP response until peer close */
  for (int iter = 0; iter < 128; iter++) {
    size_t got = 0u;
    bool peer_closed = false;
    int rrc = crypto_tls_stream_read(stream, out_body + body_len,
                                     out_cap - 1u - body_len, &got,
                                     &peer_closed);
    if (got > 0u) body_len += got;
    if (rrc == CRYPTO_TLS_STREAM_EOF || peer_closed) break;
    if (rrc != CRYPTO_TLS_STREAM_OK) goto cleanup;
    if (got == 0u) {
      int n = (int)recv(sock, (char *)cipher_buf, sizeof(cipher_buf), 0);
      if (n <= 0) break;
      if (crypto_tls_stream_feed_cipher(stream, cipher_buf, (size_t)n) !=
          CRYPTO_TLS_STREAM_OK)
        goto cleanup;
    }
  }
  out_body[body_len] = '\0';
  rc = (body_len > 0u) ? 0 : -1;

cleanup:
  if (sock != TEST_INVALID_SOCK) test_close_sock(sock);
  crypto_tls_stream_destroy(stream);
  crypto_tls_stream_context_release(ctx);
  return rc;
}

static void test_pki_ca_lifecycle_and_mesh_serve_tls_rotation(void) {
  char dir[260];
  char ca_cert[320];
  char ca_key[320];
  char leaf2_cert[320];
  char leaf2_key[320];
  char leaf3_cert[320];
  char leaf3_key[320];
  mesh_pki_ca_init_config_v1_t ca_cfg;
  mesh_pki_bundle_v1_t ca_bundle;
  mesh_pki_leaf_issue_config_v1_t leaf_cfg;
  mesh_pki_bundle_v1_t leaf2;
  mesh_pki_bundle_v1_t leaf3;
  mesh_certificate_lifecycle_v1_t lifecycle;
  mesh_certificate_lifecycle_config_v1_t lc_cfg;
  http_echo_backend_t backend;
  mesh_serve_config_v1_t serve_cfg;
  mesh_serve_proxy_t *proxy = NULL;
  uint16_t serve_port = 0u;
  char resp[1024];
  char peer_sha[65];
  mesh_serve_stats_v1_t stats;
  const char *ip_sans[1] = {"127.0.0.1"};

#ifdef _WIN32
  WSADATA wsa;
  (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

  make_temp_dir(dir, sizeof(dir), "tls");
  snprintf(ca_cert, sizeof(ca_cert), "%s/root-ca.pem", dir);
  snprintf(ca_key, sizeof(ca_key), "%s/root-ca.key", dir);
  snprintf(leaf2_cert, sizeof(leaf2_cert), "%s/leaf2.pem", dir);
  snprintf(leaf2_key, sizeof(leaf2_key), "%s/leaf2.key", dir);
  snprintf(leaf3_cert, sizeof(leaf3_cert), "%s/leaf3.pem", dir);
  snprintf(leaf3_key, sizeof(leaf3_key), "%s/leaf3.key", dir);

  /* 1. Initialize Root CA */
  memset(&ca_cfg, 0, sizeof(ca_cfg));
  ca_cfg.common_name = "TurboP2P Test Mesh CA";
  ca_cfg.ca_cert_file = ca_cert;
  ca_cfg.ca_key_file = ca_key;
  check_equal(MESH_PKI_OK, mesh_pki_init_ca(&ca_cfg, &ca_bundle));
  check_equal(1u, ca_bundle.serial);
  check_true(strstr(ca_bundle.cert_pem, "-----BEGIN CERTIFICATE-----") != NULL);
  check_true(strstr(ca_bundle.key_pem, "-----BEGIN PRIVATE KEY-----") != NULL);

  /* 2. Issue Leaf #2 and Leaf #3 for app.my-photo.xyz */
  memset(&leaf_cfg, 0, sizeof(leaf_cfg));
  leaf_cfg.ca_cert_file = ca_cert;
  leaf_cfg.ca_key_file = ca_key;
  leaf_cfg.common_name = "app.my-photo.xyz";
  leaf_cfg.ip_sans = ip_sans;
  leaf_cfg.ip_san_count = 1u;
  leaf_cfg.serial = 2u;
  leaf_cfg.ttl_seconds = 3600u;
  leaf_cfg.out_cert_file = leaf2_cert;
  leaf_cfg.out_key_file = leaf2_key;
  check_equal(MESH_PKI_OK, mesh_pki_issue_leaf(&leaf_cfg, &leaf2));
  check_equal(2u, leaf2.serial);

  leaf_cfg.serial = 3u;
  leaf_cfg.out_cert_file = leaf3_cert;
  leaf_cfg.out_key_file = leaf3_key;
  check_equal(MESH_PKI_OK, mesh_pki_issue_leaf(&leaf_cfg, &leaf3));
  check_equal(3u, leaf3.serial);
  check_true(strcmp(leaf2.sha256_hex, leaf3.sha256_hex) != 0);

  /* 3. Verify strict mesh_certificate_lifecycle init, reload, and revocation */
  memset(&lifecycle, 0, sizeof(lifecycle));
  memset(&lc_cfg, 0, sizeof(lc_cfg));
  lc_cfg.ca_file = ca_cert;
  lc_cfg.role = MESH_CERTIFICATE_ROLE_SERVER_V1;
  lc_cfg.current.certificate_file = leaf2_cert;
  lc_cfg.current.private_key_file = leaf2_key;
  lc_cfg.policy_generation = 1u;
  lc_cfg.now_ms = mesh_pki_wall_clock_ms();
  check_equal(MESH_CONTROL_OK,
              mesh_certificate_lifecycle_init_v1(&lifecycle, &lc_cfg));
  check_equal(2u, lifecycle.current.serial);

  lc_cfg.current.certificate_file = leaf3_cert;
  lc_cfg.current.private_key_file = leaf3_key;
  lc_cfg.policy_generation = 2u;
  check_equal(MESH_CONTROL_OK,
              mesh_certificate_lifecycle_reload_v1(&lifecycle, &lc_cfg));
  check_equal(3u, lifecycle.current.serial);

  {
    uint64_t revoked[1] = {3u};
    lc_cfg.revoked_serials = revoked;
    lc_cfg.revoked_serial_count = 1u;
    lc_cfg.policy_generation = 3u;
    check_true(mesh_certificate_lifecycle_reload_v1(&lifecycle, &lc_cfg) !=
               MESH_CONTROL_OK);
  }
  mesh_certificate_lifecycle_destroy_v1(&lifecycle);

  /* 4. Real end-to-end TLS handshake + hostname enforcement + hot rotation */
  check_equal(0, backend_start(&backend));
  memset(&serve_cfg, 0, sizeof(serve_cfg));
  serve_cfg.listen_host = "127.0.0.1";
  serve_cfg.listen_port = 0u;
  serve_cfg.upstream_host = "127.0.0.1";
  serve_cfg.upstream_port = backend.port;
  serve_cfg.tls_enabled = 1;
  serve_cfg.tls_cert_file = leaf2_cert;
  serve_cfg.tls_key_file = leaf2_key;
  serve_cfg.tls_ca_file = ca_cert;
  check_equal(MESH_SERVE_OK, mesh_serve_create(&serve_cfg, &proxy));
  check_equal(MESH_SERVE_OK, mesh_serve_port(proxy, &serve_port));
  check_true(serve_port > 0u);

  /* Strict SAN match succeeds and presents leaf #2 */
  memset(resp, 0, sizeof(resp));
  memset(peer_sha, 0, sizeof(peer_sha));
  check_equal(0, tls_client_http_get(serve_port, ca_cert, "app.my-photo.xyz",
                                     resp, sizeof(resp), peer_sha));
  check_true(strstr(resp, "HTTPS_MESH_OK") != NULL);
  check_true(strcmp(peer_sha, leaf2.sha256_hex) == 0);

  /* Wrong SNI/hostname is rejected by TLS client verification */
  memset(resp, 0, sizeof(resp));
  check_true(tls_client_http_get(serve_port, ca_cert, "wrong.my-photo.xyz",
                                 resp, sizeof(resp), NULL) != 0);

  /* Hot-rotate mesh-serve to leaf #3 without restarting listener */
  check_equal(MESH_SERVE_OK,
              mesh_serve_reload_tls(proxy, leaf3_cert, leaf3_key));
  check_equal(MESH_SERVE_OK, mesh_serve_stats(proxy, &stats));
  check_equal(1, stats.tls_enabled);
  check_equal(1u, stats.tls_rotations);
  check_equal(3u, stats.tls_cert_serial);
  check_equal(2u, stats.tls_policy_generation);

  /* New client immediately sees leaf #3 */
  memset(resp, 0, sizeof(resp));
  memset(peer_sha, 0, sizeof(peer_sha));
  check_equal(0, tls_client_http_get(serve_port, ca_cert, "app.my-photo.xyz",
                                     resp, sizeof(resp), peer_sha));
  check_true(strstr(resp, "HTTPS_MESH_OK") != NULL);
  check_true(strcmp(peer_sha, leaf3.sha256_hex) == 0);

  mesh_serve_destroy(proxy);
  backend_stop(&backend);

  /* 5. Stateful authority persistence across restart */
  {
    char auth_dir[320];
    mesh_pki_authority_config_v1_t acfg;
    mesh_pki_authority_t *auth = NULL;
    mesh_pki_authority_status_v1_t st1;
    mesh_pki_authority_status_v1_t st2;
    mesh_pki_bundle_v1_t issued;

    snprintf(auth_dir, sizeof(auth_dir), "%s/authority", dir);
    memset(&acfg, 0, sizeof(acfg));
    acfg.ca_dir = auth_dir;
    acfg.common_name = "Persistent Mesh CA";
    acfg.default_ttl_seconds = 1800u;
    check_equal(MESH_PKI_OK, mesh_pki_authority_create(&acfg, &auth));
    check_equal(MESH_PKI_OK,
                mesh_pki_authority_issue(auth, "svc.my-photo.xyz", NULL, 0u,
                                         NULL, 0u, 0, 0u, &issued));
    check_equal(2u, issued.serial);
    check_equal(MESH_PKI_OK, mesh_pki_authority_revoke(auth, 2u));
    check_equal(MESH_PKI_OK, mesh_pki_authority_status(auth, &st1));
    mesh_pki_bundle_wipe(&issued);
    mesh_pki_authority_destroy(auth);
    auth = NULL;

    check_equal(MESH_PKI_OK, mesh_pki_authority_create(&acfg, &auth));
    check_equal(MESH_PKI_OK, mesh_pki_authority_status(auth, &st2));
    check_true(strcmp(st1.ca_sha256_hex, st2.ca_sha256_hex) == 0);
    check_equal(3u, st2.next_serial);
    check_equal(1u, st2.issued_count);
    check_equal(1u, st2.revoked_serial_count);
    check_equal(2u, st2.revoked_serials[0]);
    mesh_pki_authority_destroy(auth);
  }

  mesh_pki_bundle_wipe(&ca_bundle);
  mesh_pki_bundle_wipe(&leaf2);
  mesh_pki_bundle_wipe(&leaf3);
#ifdef _WIN32
  WSACleanup();
#endif
}

spec("mesh pki and tls") {
  describe("internal CA and mesh-serve TLS termination") {
    it("issues X.509 v3 SAN certs, enforces lifecycle, terminates TLS, and hot-rotates") {
      test_pki_ca_lifecycle_and_mesh_serve_tls_rotation();
    }
  }
}
