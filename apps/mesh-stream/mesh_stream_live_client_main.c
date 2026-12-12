/* mesh_stream_live_client_main.c - live HLS cross-gateway failover client.
 *
 * A live HLS gateway (mesh_stream_live_hls_main) serves a deterministic live
 * session: every segment index carries identical bytes on any gateway built
 * from the same source. This client watches a primary gateway, and when it
 * becomes unreachable, switches to a backup gateway serving the same session.
 * It verifies that the segment bytes served by both gateways are identical,
 * proving a client can switch live sources without content divergence.
 *
 * Usage:
 *   mesh_stream_live_client_main --primary <host:port> --backup <host:port>
 *       --segment <K>
 */

#include <http_client/http.h>
#include <core/error_codes.h>
#include <native_io.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int http_get_simple(chttp_client *client, const char *host_port,
                           const char *target, chttp_response *out_resp) {
  char conn_uri[192];
  chttp_options opts;
  chttp_error err;

  memset(out_resp, 0, sizeof(*out_resp));
  memset(&opts, 0, sizeof(opts));
  memset(&err, 0, sizeof(err));
  snprintf(conn_uri, sizeof(conn_uri), "tcp://%s", host_port);
  opts.connection_uri = conn_uri;
  opts.authority = host_port;
  opts.target = target;
  opts.timeout_ms = 3000u;
  opts.protocol = CHTTP_HTTP_1_1;
  return chttp_get(client, &opts, out_resp, &err) == SALTS_OK ? 0 : -1;
}

static int body_contains(const chttp_response *resp, const char *needle) {
  size_t nlen;
  const char *hay;

  if (!resp || !resp->body || !needle)
    return 0;
  nlen = strlen(needle);
  if (nlen == 0u || resp->body_size < nlen)
    return 0;
  hay = (const char *)resp->body;
  for (size_t i = 0u; i + nlen <= resp->body_size; i++) {
    if (memcmp(hay + i, needle, nlen) == 0)
      return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  const char *primary = NULL;
  const char *backup = NULL;
  uint64_t segment = 0u;
  chttp_client client;
  chttp_client_config cfg;
  chttp_response resp;
  char seg_path[64];
  uint8_t primary_body[4096];
  size_t primary_len = 0u;
  int primary_ok = 0;
  int ok = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--primary") == 0 && i + 1 < argc)
      primary = argv[++i];
    else if (strcmp(argv[i], "--backup") == 0 && i + 1 < argc)
      backup = argv[++i];
    else if (strcmp(argv[i], "--segment") == 0 && i + 1 < argc)
      segment = strtoull(argv[++i], NULL, 10);
    else {
      fprintf(stderr, "unknown arg: %s\n", argv[i]);
      return 1;
    }
  }
  if (!primary || !backup) {
    fprintf(stderr, "usage: mesh_stream_live_client_main --primary <host:port> "
                    "--backup <host:port> --segment <K>\n");
    return 1;
  }

  memset(&client, 0, sizeof(client));
  memset(&cfg, 0, sizeof(cfg));
  cfg.network.backend = default_io_backend();
  cfg.network.connection_capacity = 4u;
  cfg.network.command_capacity = 16u;
  cfg.network.request_capacity = 16u;
  cfg.network.completion_batch_capacity = 16u;
  cfg.network.event_capacity = 64u;
  cfg.network.receive_buffer_bytes = 64u * 1024u;
  cfg.network.max_send_bytes = 64u * 1024u;
  cfg.network.connect_timeout_ms = 3000u;
  cfg.network.read_timeout_ms = 3000u;
  cfg.network.write_timeout_ms = 3000u;
  cfg.request_capacity = 4u;
  cfg.max_start_line_bytes = 4096u;
  cfg.max_header_count = 64u;
  cfg.max_header_bytes = 16384u;
  cfg.max_request_body_bytes = 64u * 1024u;
  cfg.max_response_body_bytes = 64u * 1024u;
  cfg.max_informational_responses = 4u;
  if (chttp_client_init(&client, &cfg) != SALTS_OK) {
    fprintf(stderr, "failed to initialize chttp client\n");
    return 1;
  }

  snprintf(seg_path, sizeof(seg_path), "/live/seg-%llu",
           (unsigned long long)segment);

  /* Primary. */
  if (http_get_simple(&client, primary, seg_path, &resp) == 0 &&
      resp.status_code == 200u && resp.body && resp.body_size > 0u &&
      resp.body_size <= sizeof(primary_body)) {
    memcpy(primary_body, resp.body, resp.body_size);
    primary_len = resp.body_size;
    primary_ok = 1;
    printf("PRIMARY seg-%llu OK (%zu bytes)\n",
           (unsigned long long)segment, primary_len);
  } else {
    printf("PRIMARY seg-%llu unreachable\n", (unsigned long long)segment);
    primary_ok = 0;
  }
  chttp_response_destroy(&resp);

  /* Backup: serve the same segment index. */
  if (http_get_simple(&client, backup, seg_path, &resp) != 0 ||
      resp.status_code != 200u || !resp.body || resp.body_size == 0u) {
    chttp_response_destroy(&resp);
    goto cleanup;
  }
  if (primary_ok) {
    if (resp.body_size != primary_len ||
        memcmp(resp.body, primary_body, primary_len) != 0) {
      fprintf(stderr, "backup segment content differs from primary\n");
      chttp_response_destroy(&resp);
      goto cleanup;
    }
    printf("LIVE FAILOVER VERIFY OK seg=%llu bytes=%zu\n",
           (unsigned long long)segment, resp.body_size);
  } else {
    printf("LIVE FAILOVER OK seg=%llu served-by=backup bytes=%zu\n",
           (unsigned long long)segment, resp.body_size);
  }
  chttp_response_destroy(&resp);

  /* The backup must be a live source. */
  if (http_get_simple(&client, backup, "/live.m3u8", &resp) != 0 ||
      resp.status_code != 200u || !body_contains(&resp, "#EXTM3U") ||
      !body_contains(&resp, "#EXT-X-MEDIA-SEQUENCE:")) {
    chttp_response_destroy(&resp);
    goto cleanup;
  }
  printf("LIVE BACKUP PLAYLIST OK\n");
  chttp_response_destroy(&resp);
  ok = 1;

cleanup:
  (void)chttp_client_destroy(&client, 1000u);
  if (!ok) {
    fprintf(stderr, "live failover client failed\n");
    return 1;
  }
  return 0;
}
