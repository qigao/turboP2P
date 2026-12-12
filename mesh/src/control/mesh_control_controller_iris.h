#ifndef MESH_CONTROL_CONTROLLER_IRIS_H
#define MESH_CONTROL_CONTROLLER_IRIS_H

#include "mesh_control_controller_session.h"
#include "mesh_control_mmp.h"

#include <chttp_app/app.h>
#include <threads/threads.h>

#include <stdatomic.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_CONTROL_CONTROLLER_SYNC_PATH_V1 "/v1/agent/sync"
#define MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1 \
  "application/vnd.turbop2p.agent-sync;version=1"
#define MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1 "/v1/controller/outbox"
#define MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1 \
  "application/vnd.turbop2p.mmp;version=1"

typedef mesh_control_result_t (*mesh_control_controller_submit_authorize_fn)(
    void *context, const mesh_mgmt_verified_envelope_v1_t *verified,
    const mesh_control_envelope_v1_t *envelope, uint64_t now_ms);

typedef struct {
  mesh_control_controller_session_v1_t *controller;
  /** Protocol wall clock for signed lifetime and durable lease semantics. */
  uint64_t (*now_ms)(void *context);
  void *now_context;
  uint64_t persistence_timeout_ms;
  /** NULL disables the northbound durable-submit endpoint. */
  const char *submit_peer_certificate_sha256;
  mesh_control_controller_submit_authorize_fn authorize_submit;
  void *submit_context;
} mesh_control_controller_iris_config_v1_t;

typedef struct {
  uint64_t received;
  uint64_t succeeded;
  uint64_t rejected_transport;
  uint64_t rejected_protocol;
  uint64_t rejected_busy;
  uint64_t timed_out;
  uint64_t submitted;
  uint64_t active_callbacks;
  uint8_t accepting;
} mesh_control_controller_iris_stats_v1_t;

typedef struct {
  mesh_control_controller_iris_config_v1_t config;
  atomic_bool accepting;
  atomic_uint_fast64_t received;
  atomic_uint_fast64_t succeeded;
  atomic_uint_fast64_t rejected_transport;
  atomic_uint_fast64_t rejected_protocol;
  atomic_uint_fast64_t rejected_busy;
  atomic_uint_fast64_t timed_out;
  atomic_uint_fast64_t submitted;
  atomic_uint_fast64_t active_callbacks;
  /** Serialized single-slot handoff from CHttp worker to owner poll thread. */
  sync_mutex_t lock;
  sync_cond_t cond;
  uint8_t *request_storage;
  size_t request_size;
  uint8_t request_cert_digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t request_protocol_now_ms;
  uint64_t request_submit_token;
  mesh_control_durable_outbox_message_v1_t request_submit_message;
  uint8_t request_kind;
  uint8_t request_submitted;
  uint8_t request_abandoned;
  uint8_t response_done;
  mesh_control_result_t response_result;
  size_t response_size;
  /** One bounded response scratch matches the session's single in-flight RPC. */
  uint8_t *response_storage;
  chttp_action actions[2];
  size_t action_count;
  uint8_t sync_initialized;
  uint8_t initialized;
} mesh_control_controller_iris_v1_t;

/** Initializes the CHttp::App controller adapter for mTLS agent sync/submit. */
mesh_control_result_t mesh_control_controller_iris_init_v1(
    mesh_control_controller_iris_v1_t *adapter,
    const mesh_control_controller_iris_config_v1_t *config);

/** Canonical CMeta receiver descriptor for mounting on chttp_application. */
const cmeta_data_desc *mesh_control_controller_iris_data_desc_v1(void);

/** Exports a CHttp::App controller binding for this initialized adapter. */
mesh_control_result_t mesh_control_controller_iris_controller_v1(
    const mesh_control_controller_iris_v1_t *adapter, const char *component_id,
    chttp_controller *out_controller);

/** Owner-thread poll driving session progress and queued CHttp handoffs. */
mesh_control_result_t mesh_control_controller_iris_poll_v1(
    mesh_control_controller_iris_v1_t *adapter, size_t *out_progress);

mesh_control_result_t mesh_control_controller_iris_close_v1(
    mesh_control_controller_iris_v1_t *adapter);

mesh_control_result_t mesh_control_controller_iris_get_stats_v1(
    const mesh_control_controller_iris_v1_t *adapter,
    mesh_control_controller_iris_stats_v1_t *out_stats);

/** Active CHttp callbacks must quiesce before destroy. */
void mesh_control_controller_iris_destroy_v1(
    mesh_control_controller_iris_v1_t *adapter);

#ifdef __cplusplus
}
#endif

#endif
