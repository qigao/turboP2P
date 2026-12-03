#ifndef MESH_CONTROL_AGENT_RUNTIME_H
#define MESH_CONTROL_AGENT_RUNTIME_H
#include "mesh_control_agent_service.h"
#include "mesh_mgmt_crypto.h"

typedef struct {
  mesh_control_agent_config_v1_t local_agent;
  mesh_control_agent_http_client_config_v1_t http;
  mesh_control_agent_service_config_v1_t identity;
} mesh_control_agent_runtime_config_v1_t;

typedef struct {
  mesh_control_agent_v1_t agent;
  mesh_control_agent_http_client_v1_t http_client;
  mesh_control_agent_service_v1_t service;
  uint8_t management_private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE];
  uint8_t initialized, stopping;
} mesh_control_agent_runtime_v1_t;

/* One caller-owned domain; CHttp owns its network I/O threads. An exchange
 * is synchronous and bounded by the configured deadline; no CoroNet owner.
 * All provider/callback contexts remain valid until checked stop succeeds. */
mesh_control_result_t mesh_control_agent_runtime_init_v1(
    mesh_control_agent_runtime_v1_t *, const mesh_control_agent_runtime_config_v1_t *);
mesh_control_result_t mesh_control_agent_runtime_poll_v1(
    mesh_control_agent_runtime_v1_t *, size_t *out_progress);
/* Stops service admission, destroys H2 client and drains the WAL/provider.
 * A failed close retains the handle; retry stop. Success resets it. */
mesh_control_result_t mesh_control_agent_runtime_stop_v1(mesh_control_agent_runtime_v1_t *);
#endif
