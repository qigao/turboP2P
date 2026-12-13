#ifndef TURBO_P2P_MESH_WS_TUNNEL_H
#define TURBO_P2P_MESH_WS_TUNNEL_H

/*
 * RFC 6455 WebSocket / WSS Transport Tunnel for TurboP2P Mesh:
 *
 * Allows P2P mesh nodes (bj/sh/laptops/mobile) to connect over existing port
 * 443 HTTPS (`wss://<host>/mesh-ws`) behind standard reverse proxies (nginx,
 * Caddy, Cloudflare, Envoy) or direct TLS without opening any new firewall
 * ports. Inner bytes remain end-to-end Noise_XX_25519_ChaChaPoly_BLAKE2s
 * encrypted and pinned to peer X25519 keys.
 *
 *  - Server bridge (`mesh_ws_server_t`): accepts RFC 6455 WebSocket upgrades
 *    on `listen_host:listen_port` (plain WS behind nginx TLS, or direct WSS
 *    when `tls_cert_file` + `tls_key_file` are provided) and streams Binary
 *    frames <-> local `target_host:target_port` (the node's P2P Noise socket).
 *  - Client bridge (`mesh_ws_client_bridge_t`): exposes an ephemeral loopback
 *    TCP endpoint `127.0.0.1:<port>` for local `p2p_node` bootstrap dialing;
 *    each accepted local connection is transparently tunneled to the remote
 *    `ws://` or `wss://` endpoint with full TLS SNI + CA verification and
 *    RFC 6455 client masking.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  MESH_WS_OK = 0,
  MESH_WS_INVALID_ARG = -1,
  MESH_WS_IO = -2,
  MESH_WS_TLS = -3,
  MESH_WS_HANDSHAKE = -4,
  MESH_WS_RESOURCE = -5
} mesh_ws_result_t;

typedef struct {
  int use_tls;       /* 0 = ws://, 1 = wss:// */
  char host[128];
  uint16_t port;
  char path[192];    /* always starts with '/' */
} mesh_ws_url_t;

/* Returns 1 if `s` starts with "ws://" or "wss://", else 0. */
int mesh_ws_is_url(const char *s);

/* Parse a `ws://host[:port][/path]` or `wss://host[:port][/path]` URL. */
int mesh_ws_parse_url(const char *url, mesh_ws_url_t *out);

typedef struct {
  const char *listen_host;    /* e.g. "127.0.0.1" (behind nginx) or "0.0.0.0" */
  uint16_t listen_port;       /* 0 => ephemeral */
  const char *ws_path;        /* NULL/empty => "/mesh-ws" */
  const char *target_host;    /* e.g. "127.0.0.1" */
  uint16_t target_port;       /* local meshd P2P Noise port */
  const char *tls_cert_file;  /* optional: direct WSS server cert PEM */
  const char *tls_key_file;   /* optional: direct WSS server key PEM */
  uint32_t max_sessions;      /* 0 => 64 */
} mesh_ws_server_config_v1_t;

typedef struct mesh_ws_server mesh_ws_server_t;

int mesh_ws_server_create(const mesh_ws_server_config_v1_t *cfg,
                          mesh_ws_server_t **out_srv);
uint16_t mesh_ws_server_port(const mesh_ws_server_t *srv);
void mesh_ws_server_destroy(mesh_ws_server_t *srv);

typedef struct {
  const char *remote_url;     /* "ws://..." or "wss://..." */
  const char *ca_file;        /* optional custom CA PEM; NULL => system CA store */
  const char *server_name;    /* optional SNI override; NULL => URL host */
  uint32_t connect_timeout_ms;/* 0 => 8000ms */
  uint32_t max_sessions;      /* 0 => 16 */
} mesh_ws_client_bridge_config_v1_t;

typedef struct mesh_ws_client_bridge mesh_ws_client_bridge_t;

int mesh_ws_client_bridge_create(const mesh_ws_client_bridge_config_v1_t *cfg,
                                 mesh_ws_client_bridge_t **out_bridge);
uint16_t mesh_ws_client_bridge_port(const mesh_ws_client_bridge_t *bridge);
int mesh_ws_client_bridge_local_endpoint(const mesh_ws_client_bridge_t *bridge,
                                         char *out, size_t cap);
void mesh_ws_client_bridge_destroy(mesh_ws_client_bridge_t *bridge);

#ifdef __cplusplus
}
#endif

#endif
