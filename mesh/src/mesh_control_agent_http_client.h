#ifndef MESH_CONTROL_AGENT_HTTP_CLIENT_H
#define MESH_CONTROL_AGENT_HTTP_CLIENT_H
#include "mesh_control_agent_sync.h"
#include <http_client/http.h>

#define MESH_CONTROL_CONTROLLER_SYNC_PATH_V1 "/v1/agent/sync"
#define MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1 \
  "application/vnd.turbop2p.agent-sync;version=1"
#define MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1 "/v1/controller/outbox"
#define MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1 \
  "application/vnd.turbop2p.mmp;version=1"

typedef struct {
  const char *sync_url;
  const cnet_tls_client_config *tls;
  uint32_t timeout_ms;
} mesh_control_agent_http_client_config_v1_t;

typedef struct {
  chttp_client http;
  chttp_tls_profile tls;
  char connection_uri[2048];
  char authority[2048];
  uint32_t timeout_ms;
  uint64_t exchanged, transport_failures, protocol_failures;
  int initialized, closed;
} mesh_control_agent_http_client_v1_t;

/* Single caller owner; TLS settings consumed at init. H2 only, no retry. */
mesh_control_result_t mesh_control_agent_http_client_init_v1(
    mesh_control_agent_http_client_v1_t *,
    const mesh_control_agent_http_client_config_v1_t *);
mesh_control_result_t mesh_control_agent_http_client_exchange_v1(
    mesh_control_agent_http_client_v1_t *, const uint8_t *, size_t,
    uint8_t *, size_t, size_t *);
/* On error keep the live client and retry; no premature profile release. */
mesh_control_result_t mesh_control_agent_http_client_destroy_v1(
    mesh_control_agent_http_client_v1_t *);
#endif
