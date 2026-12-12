/* mesh_stream_live_source_main.c - live source: produce blocks, send over KCP.
 *
 * Connects a CNet KCP packet endpoint to a relay, runs a mesh_stream_live
 * sender over the KCP io (no FEC: ordered delivery) and produces N
 * deterministic segments, then finishes. The relay receives them and serves HLS.
 *
 * Usage:
 *   mesh_stream_live_source_main --host <h> --port <p> --segments <N> [--block <b>]
 */

#include "mesh_stream_kcp_adapter.h"
#include "mesh_stream_live.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#define DEFAULT_BLOCK 256u

static const uint8_t LIVE_PSK[CNET_KCP_PSK_BYTES] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a, 0x79, 0x88,
    0x97, 0xa6, 0xb5, 0xc4, 0xd3, 0xe2, 0xf1, 0x01};

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

typedef struct {
  int open;
  int closed;
  mesh_stream_kcp_io_t *kcp_io;
} source_kcp_state_t;

static void source_on_state(void *user, cnet_packet_endpoint *endpoint,
                            cnet_packet_session session,
                            cnet_packet_session_state state,
                            const cnet_datagram_peer *peer,
                            uint32_t conversation) {
  source_kcp_state_t *st = (source_kcp_state_t *)user;

  (void)endpoint;
  (void)session;
  (void)peer;
  (void)conversation;
  if (state == CNET_PACKET_SESSION_OPEN) {
    st->open = 1;
  } else if (state == CNET_PACKET_SESSION_CLOSED) {
    st->closed = 1;
    if (st->kcp_io)
      mesh_stream_kcp_adapter_io_on_closed_v1(st->kcp_io, SALTS_OK);
  }
}

static void source_on_receive(void *user, cnet_packet_endpoint *endpoint,
                              cnet_packet_session session,
                              const cnet_receive_view *view) {
  source_kcp_state_t *st = (source_kcp_state_t *)user;

  (void)endpoint;
  (void)session;
  if (st->kcp_io && view && view->data && view->size > 0u)
    mesh_stream_kcp_adapter_io_on_receive_v1(st->kcp_io, view->data, view->size);
}

static void source_on_error(void *user, cnet_packet_endpoint *endpoint,
                            cnet_packet_session session, int status) {
  source_kcp_state_t *st = (source_kcp_state_t *)user;

  (void)endpoint;
  (void)session;
  if (st->kcp_io)
    mesh_stream_kcp_adapter_io_on_closed_v1(st->kcp_io, status);
}

static void fill_block(uint8_t *out, size_t len, uint64_t id) {
  for (size_t i = 0u; i < len; i++)
    out[i] = (uint8_t)(id * 31u + i * 7u + (i >> 3u));
}

int main(int argc, char **argv) {
  const char *host = "127.0.0.1";
  unsigned short port = 0u;
  uint64_t segments = 0u;
  uint64_t block_size = DEFAULT_BLOCK;
  cnet_packet_endpoint endpoint = {NULL};
  cnet_packet_endpoint_config cfg;
  cnet_packet_observer obs;
  cnet_datagram_peer remote_peer;
  cnet_packet_session session = {0u, 0u};
  source_kcp_state_t kcp_state;
  mesh_stream_live_config_v1_t live_config;
  mesh_stream_live_io_v1_t io;
  mesh_stream_live_t *tx = NULL;
  uint8_t *block = NULL;
  uint64_t seq = 0u;
  uint64_t deadline;
  struct in_addr v4;
  struct in6_addr v6;
  int endpoint_init = 0;
  int session_opened = 0;
  int ok = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--host") == 0 && i + 1 < argc)
      host = argv[++i];
    else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc)
      port = (unsigned short)strtoul(argv[++i], NULL, 10);
    else if (strcmp(argv[i], "--segments") == 0 && i + 1 < argc)
      segments = strtoull(argv[++i], NULL, 10);
    else if (strcmp(argv[i], "--block") == 0 && i + 1 < argc)
      block_size = strtoull(argv[++i], NULL, 10);
    else {
      fprintf(stderr, "unknown arg: %s\n", argv[i]);
      return 1;
    }
  }
  if (port == 0u || segments == 0u || block_size == 0u)
    return 1;

  memset(&remote_peer, 0, sizeof(remote_peer));
  if (inet_pton(AF_INET, host, &v4) == 1) {
    remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV4;
    remote_peer.port = (uint16_t)port;
    memcpy(remote_peer.address, &v4, 4u);
  } else if (inet_pton(AF_INET6, host, &v6) == 1) {
    remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV6;
    remote_peer.port = (uint16_t)port;
    memcpy(remote_peer.address, &v6, 16u);
  } else {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    int resolved = 0;
#ifdef _WIN32
    WSADATA wsa;
    int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
      for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family == AF_INET) {
          const struct sockaddr_in *s4 =
              (const struct sockaddr_in *)it->ai_addr;
          remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV4;
          remote_peer.port = (uint16_t)port;
          memcpy(remote_peer.address, &s4->sin_addr, 4u);
          resolved = 1;
          break;
        }
        if (it->ai_family == AF_INET6 && !resolved) {
          const struct sockaddr_in6 *s6 =
              (const struct sockaddr_in6 *)it->ai_addr;
          remote_peer.family = CNET_DATAGRAM_ADDRESS_IPV6;
          remote_peer.port = (uint16_t)port;
          memcpy(remote_peer.address, &s6->sin6_addr, 16u);
          resolved = 1;
        }
      }
      freeaddrinfo(res);
    }
#ifdef _WIN32
    if (wsa_ok)
      WSACleanup();
#endif
    if (!resolved) {
      fprintf(stderr, "failed to resolve host: %s\n", host);
      return 1;
    }
  }

  block = (uint8_t *)malloc((size_t)block_size);
  if (!block)
    return 1;

  memset(&kcp_state, 0, sizeof(kcp_state));
  memset(&obs, 0, sizeof(obs));
  obs.on_state = source_on_state;
  obs.on_receive = source_on_receive;
  obs.on_error = source_on_error;
  obs.user = &kcp_state;

  cfg = (cnet_packet_endpoint_config)CNET_PACKET_ENDPOINT_CONFIG_INIT;
  cfg.protocol = CNET_PACKET_KCP;
  cfg.session_capacity = 4u;
  cfg.datagram.backend = default_io_backend();
  cfg.datagram.host = remote_peer.family == CNET_DATAGRAM_ADDRESS_IPV6 ? "::" : "0.0.0.0";
  cfg.datagram.port = 0u;
  cfg.datagram.send_capacity = 64u;
  cfg.datagram.request_capacity = 128u;
  cfg.datagram.completion_batch_capacity = 32u;
  cfg.datagram.max_datagram_bytes = 2048u;
  cfg.datagram.receive_buffer_bytes = 4096u;
  cfg.kcp.mtu = 1200u;
  cfg.kcp.interval_ms = 10u;
  cfg.kcp.fast_resend = 2u;
  cfg.kcp.no_congestion_window = true;
  cfg.security.mode = CNET_KCP_SECURITY_PSK_V1;
  memcpy(cfg.security.pre_shared_key, LIVE_PSK, sizeof(LIVE_PSK));
  cfg.observer = obs;

  if (cnet_packet_endpoint_init(&endpoint, &cfg) != SALTS_OK)
    goto fail;
  endpoint_init = 1;
  if (cnet_packet_session_open(&endpoint, &remote_peer, 0u, &session) != SALTS_OK)
    goto fail;
  session_opened = 1;

  deadline = monotonic_ms() + 5000u;
  while (!kcp_state.open && !kcp_state.closed && monotonic_ms() < deadline) {
    size_t events = 0u;
    (void)cnet_packet_poll(&endpoint, 5u, &events);
  }
  if (!kcp_state.open)
    goto fail;

  if (mesh_stream_kcp_adapter_io_create_v1(
          &endpoint, session, 30u,
          (size_t)block_size + MESH_STREAM_LIVE_FRAME_HEADER_SIZE,
          &kcp_state.kcp_io) != MESH_STREAM_KCP_ADAPTER_OK) {
    goto fail;
  }
  if (mesh_stream_kcp_adapter_io_live_io_v1(kcp_state.kcp_io, &io) !=
      MESH_STREAM_KCP_ADAPTER_OK) {
    goto fail;
  }

  memset(&live_config, 0, sizeof(live_config));
  live_config.window_groups = 16u;
  live_config.skip_gap_groups = 4u;
  live_config.max_block_bytes = block_size;
  live_config.fec_data_shards = 0u;
  tx = mesh_stream_live_create(MESH_STREAM_LIVE_ROLE_SENDER, &live_config, &io);
  if (!tx)
    goto fail;

  for (uint64_t i = 0u; i < segments; i++) {
    fill_block(block, (size_t)block_size, i);
    if (mesh_stream_live_sender_produce(tx, block, (size_t)block_size, &seq) !=
        MESH_STREAM_LIVE_OK) {
      goto fail;
    }
  }
  if (mesh_stream_live_sender_finish(tx) != MESH_STREAM_LIVE_OK)
    goto fail;
  mesh_stream_live_destroy(tx);
  tx = NULL;

  /* Drain outbound KCP frames so the relay receives FIN cleanly over WAN. */
  deadline = monotonic_ms() + 2500u;
  while (!kcp_state.closed && monotonic_ms() < deadline) {
    size_t events = 0u;
    (void)cnet_packet_poll(&endpoint, 5u, &events);
    sleep_ms(1u);
  }
  ok = 1;

fail:
  if (tx)
    mesh_stream_live_destroy(tx);
  if (kcp_state.kcp_io) {
    mesh_stream_kcp_adapter_io_destroy_v1(kcp_state.kcp_io);
    kcp_state.kcp_io = NULL;
  }
  if (session_opened)
    (void)cnet_packet_session_close(&endpoint, session);
  if (endpoint_init) {
    (void)cnet_packet_endpoint_stop(&endpoint, 1000u);
    (void)cnet_packet_endpoint_destroy(&endpoint);
  }
  free(block);
  if (!ok) {
    fprintf(stderr, "source failed\n");
    return 1;
  }
  printf("SOURCE OK segments=%llu\n", (unsigned long long)segments);
  return 0;
}
