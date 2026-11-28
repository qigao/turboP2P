#ifndef MESH_CONTROL_CONTROLLER_CHTTP_H
#define MESH_CONTROL_CONTROLLER_CHTTP_H
#include "mesh_control_controller_session.h"
#include "mesh_control_mmp.h"
#include <chttp_app/app.h>

typedef mesh_control_result_t (*mesh_control_submit_authorize_fn)(
    void *, const mesh_mgmt_verified_envelope_v1_t *,
    const mesh_control_envelope_v1_t *, uint64_t);

typedef struct {
  const char *host;
  uint16_t port;
  const cnet_tls_server_config *tls;
  mesh_control_controller_session_config_v1_t session;
  uint64_t (*now_ms)(void *);
  void *now_context;
  uint32_t persistence_timeout_ms;
  uint8_t submit_certificate_sha256[MESH_CONTROL_DIGEST_SIZE];
  mesh_control_submit_authorize_fn authorize_submit;
  void *submit_context;
} mesh_control_controller_chttp_config_v1_t;

typedef struct {
  chttp_application app;
  mesh_control_controller_chttp_config_v1_t config;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_action actions[2];
  chttp_controller controller;
} mesh_control_controller_chttp_v1_t;

/* Canonical ACE Bean owns the Controller session. One App business worker
 * serializes domain calls; CNet's I/O owners never wait on persistence.
 * Config callback contexts remain borrowed until checked close succeeds. */
int mesh_control_controller_chttp_start_v1(
    mesh_control_controller_chttp_v1_t *,
    const mesh_control_controller_chttp_config_v1_t *);
int mesh_control_controller_chttp_port_v1(
    const mesh_control_controller_chttp_v1_t *, uint16_t *);
int mesh_control_controller_chttp_close_v1(
    mesh_control_controller_chttp_v1_t *, uint32_t timeout_ms);
#endif
