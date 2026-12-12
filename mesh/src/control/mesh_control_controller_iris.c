#include "mesh_control_controller_iris.h"

#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <http_server/http.h>

#include <stdlib.h>
#include <string.h>

enum {
  MESH_CONTROL_IRIS_REQ_NONE = 0,
  MESH_CONTROL_IRIS_REQ_SYNC = 1,
  MESH_CONTROL_IRIS_REQ_SUBMIT = 2
};

cmeta_reflect_data(mesh_control_controller_iris_v1_t,
                   "turbop2p.mesh.control_controller_iris.v1",
                   cmeta_data_field(uint8_t, initialized, &cmeta_data_uint8,
                                    &cmeta_type_uint8));

const cmeta_data_desc *mesh_control_controller_iris_data_desc_v1(void) {
  return cmeta_reflected_data(mesh_control_controller_iris_v1_t);
}

static int hex_value(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

static int parse_certificate_digest_hex(
    const char *hex, uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  size_t index;
  if (!hex || !output || strlen(hex) != MESH_CONTROL_DIGEST_SIZE * 2u) return 0;
  for (index = 0u; index < MESH_CONTROL_DIGEST_SIZE; ++index) {
    int high = hex_value(hex[index * 2u]);
    int low = hex_value(hex[index * 2u + 1u]);
    if (high < 0 || low < 0) {
      memset(output, 0, MESH_CONTROL_DIGEST_SIZE);
      return 0;
    }
    output[index] = (uint8_t)((high << 4) | low);
  }
  return 1;
}

/* Accepts either "sha256:<64-hex>" or CNet's native 64-hex peer digest. */
static int parse_certificate_digest(
    const char *value, uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  static const char prefix[] = "sha256:";
  if (!value || !output) return 0;
  if (strncmp(value, prefix, sizeof(prefix) - 1u) == 0)
    return parse_certificate_digest_hex(value + sizeof(prefix) - 1u, output);
  return parse_certificate_digest_hex(value, output);
}

static int parse_prefixed_certificate_digest(
    const char *value, uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  static const char prefix[] = "sha256:";
  if (!value || !output || strncmp(value, prefix, sizeof(prefix) - 1u) != 0)
    return 0;
  return parse_certificate_digest_hex(value + sizeof(prefix) - 1u, output);
}

static void finish_callback(mesh_control_controller_iris_v1_t *adapter) {
  atomic_fetch_sub_explicit(&adapter->active_callbacks, 1u,
                            memory_order_release);
}

static unsigned int http_status(mesh_control_result_t result) {
  switch (result) {
  case MESH_CONTROL_UNAUTHORIZED:
    return 403u;
  case MESH_CONTROL_RESOURCE_EXHAUSTED:
    return 503u;
  case MESH_CONTROL_TIMEOUT:
    return 504u;
  case MESH_CONTROL_STALE_EPOCH:
  case MESH_CONTROL_CONFLICT:
    return 409u;
  case MESH_CONTROL_CLOSED:
    return 503u;
  default:
    return 400u;
  }
}

static int respond_text(const chttp_invocation *invocation,
                        unsigned int status_code, const char *message) {
  size_t len = message ? strlen(message) : 0u;
  return chttp_invocation_respond(invocation, status_code, "text/plain",
                                  message, len);
}

static mesh_control_result_t wait_for_owner_handoff(
    mesh_control_controller_iris_v1_t *adapter, uint64_t started_at_ms,
    size_t *out_response_size) {
  mesh_control_result_t result = MESH_CONTROL_TIMEOUT;
  sync_mutex_lock(&adapter->lock);
  while (!adapter->response_done) {
    uint64_t elapsed;
    uint64_t remaining;
    uint64_t step_ms;
    if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
      adapter->request_abandoned = 1u;
      result = MESH_CONTROL_CLOSED;
      sync_mutex_unlock(&adapter->lock);
      return result;
    }
    elapsed = monotonic_ms() - started_at_ms;
    if (elapsed >= adapter->config.persistence_timeout_ms) {
      adapter->request_abandoned = 1u;
      result = MESH_CONTROL_TIMEOUT;
      sync_mutex_unlock(&adapter->lock);
      return result;
    }
    remaining = adapter->config.persistence_timeout_ms - elapsed;
    step_ms = remaining > 5u ? 5u : remaining;
    (void)sync_cond_timedwait(&adapter->cond, &adapter->lock,
                              step_ms * UINT64_C(1000000));
  }
  result = adapter->response_result;
  if (out_response_size) *out_response_size = adapter->response_size;
  adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
  adapter->request_submitted = 0u;
  adapter->request_abandoned = 0u;
  adapter->response_done = 0u;
  sync_mutex_unlock(&adapter->lock);
  return result;
}

CHTTP_ACTION(mesh_control_controller_sync_action);
int mesh_control_controller_sync_action(void *self,
                                        const chttp_invocation *invocation) {
  mesh_control_controller_iris_v1_t *adapter =
      (mesh_control_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  uint8_t certificate_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t response_size = 0u;
  uint64_t expected_callbacks = 0u;
  uint64_t started_at_ms;
  uint64_t protocol_now_ms;
  mesh_control_result_t result;

  if (!adapter || !adapter->initialized || !req)
    return respond_text(invocation, 503u, "controller unavailable");

  if (!atomic_compare_exchange_strong_explicit(
          &adapter->active_callbacks, &expected_callbacks, 1u,
          memory_order_acq_rel, memory_order_acquire)) {
    atomic_fetch_add_explicit(&adapter->rejected_busy, 1u,
                              memory_order_relaxed);
    return respond_text(invocation, 503u, "controller busy");
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
    finish_callback(adapter);
    return respond_text(invocation, 503u, "controller unavailable");
  }
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);

  memset(certificate_digest, 0, sizeof(certificate_digest));
  if (!req->peer_certificate_sha256 ||
      !parse_certificate_digest(req->peer_certificate_sha256,
                                certificate_digest)) {
    atomic_fetch_add_explicit(&adapter->rejected_transport, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 403u,
                        "verified client certificate required");
  }
  if (!req->body || req->body_size == 0u ||
      req->body_size > MESH_CONTROL_MAX_FRAME_SIZE_V1) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 400u, "invalid sync frame");
  }
  started_at_ms = monotonic_ms();
  protocol_now_ms = adapter->config.now_ms(adapter->config.now_context);
  if (protocol_now_ms == 0u) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 503u, "controller clock unavailable");
  }

  sync_mutex_lock(&adapter->lock);
  if (adapter->request_kind != MESH_CONTROL_IRIS_REQ_NONE) {
    sync_mutex_unlock(&adapter->lock);
    atomic_fetch_add_explicit(&adapter->rejected_busy, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 503u, "controller busy");
  }
  memcpy(adapter->request_storage, req->body, req->body_size);
  adapter->request_size = req->body_size;
  memcpy(adapter->request_cert_digest, certificate_digest,
         sizeof(certificate_digest));
  adapter->request_protocol_now_ms = protocol_now_ms;
  adapter->request_submitted = 0u;
  adapter->request_abandoned = 0u;
  adapter->response_done = 0u;
  adapter->response_size = 0u;
  adapter->response_result = MESH_CONTROL_INVALID_STATE;
  adapter->request_kind = MESH_CONTROL_IRIS_REQ_SYNC;
  sync_mutex_unlock(&adapter->lock);

  result = wait_for_owner_handoff(adapter, started_at_ms, &response_size);
  if (result == MESH_CONTROL_TIMEOUT) {
    atomic_fetch_add_explicit(&adapter->timed_out, 1u, memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 504u, "sync persistence failed");
  }
  if (result != MESH_CONTROL_OK) {
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
      atomic_fetch_add_explicit(&adapter->rejected_busy, 1u,
                                memory_order_relaxed);
    else if (result != MESH_CONTROL_CLOSED)
      atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                                memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, http_status(result),
                        "sync persistence failed");
  }

  atomic_fetch_add_explicit(&adapter->succeeded, 1u, memory_order_relaxed);
  {
    int rc = chttp_invocation_respond(
        invocation, 200u, MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1,
        adapter->response_storage, response_size);
    finish_callback(adapter);
    return rc;
  }
}

CHTTP_ACTION(mesh_control_controller_submit_action);
int mesh_control_controller_submit_action(void *self,
                                          const chttp_invocation *invocation) {
  mesh_control_controller_iris_v1_t *adapter =
      (mesh_control_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t envelope;
  const uint8_t *body = NULL;
  const char *content_type;
  uint8_t peer_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t expected_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t body_size = 0u;
  uint64_t expected_callbacks = 0u;
  uint64_t now_ms;
  uint64_t started_at_ms;
  mesh_control_result_t result;

  if (!adapter || !adapter->initialized || !adapter->config.authorize_submit ||
      !req)
    return respond_text(invocation, 404u, NULL);

  if (!atomic_compare_exchange_strong_explicit(
          &adapter->active_callbacks, &expected_callbacks, 1u,
          memory_order_acq_rel, memory_order_acquire)) {
    atomic_fetch_add_explicit(&adapter->rejected_busy, 1u,
                              memory_order_relaxed);
    return respond_text(invocation, 503u, "controller busy");
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
    finish_callback(adapter);
    return respond_text(invocation, 503u, "controller unavailable");
  }

  content_type = chttp_server_request_header(req, "Content-Type");
  if (!content_type ||
      strcmp(content_type, MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1) != 0 ||
      !req->peer_certificate_sha256 ||
      !parse_certificate_digest(req->peer_certificate_sha256, peer_digest) ||
      !parse_certificate_digest(adapter->config.submit_peer_certificate_sha256,
                                expected_digest) ||
      memcmp(peer_digest, expected_digest, MESH_CONTROL_DIGEST_SIZE) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_transport, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 403u, "submitter mTLS identity required");
  }
  if (!req->body || req->body_size == 0u ||
      req->body_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      mesh_mgmt_envelope_verify_v1((const uint8_t *)req->body, req->body_size,
                                   &verified) != MESH_MGMT_ENVELOPE_OK ||
      verified.frame.kind != MESH_MGMT_KIND_CONTROL_FRAME ||
      mesh_control_mmp_payload_decode_v1(&verified, &envelope, &body,
                                         &body_size) != MESH_CONTROL_MMP_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 400u, "invalid signed MMP command");
  }
  now_ms = adapter->config.now_ms(adapter->config.now_context);
  result = now_ms == 0u
               ? MESH_CONTROL_INVALID_STATE
               : adapter->config.authorize_submit(
                     adapter->config.submit_context, &verified, &envelope,
                     now_ms);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, http_status(result),
                        "signed MMP command rejected");
  }

  started_at_ms = monotonic_ms();
  sync_mutex_lock(&adapter->lock);
  if (adapter->request_kind != MESH_CONTROL_IRIS_REQ_NONE) {
    sync_mutex_unlock(&adapter->lock);
    atomic_fetch_add_explicit(&adapter->rejected_busy, 1u,
                              memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 503u, "controller busy");
  }
  memcpy(adapter->request_storage, req->body, req->body_size);
  adapter->request_size = req->body_size;
  memset(&adapter->request_submit_message, 0,
         sizeof(adapter->request_submit_message));
  memcpy(adapter->request_submit_message.target_node_id,
         envelope.target_node_id,
         sizeof(adapter->request_submit_message.target_node_id));
  memcpy(adapter->request_submit_message.message_id, envelope.message_id,
         sizeof(adapter->request_submit_message.message_id));
  memcpy(adapter->request_submit_message.request_id, envelope.request_id,
         sizeof(adapter->request_submit_message.request_id));
  adapter->request_submit_message.sequence = envelope.sequence;
  adapter->request_submit_message.payload = adapter->request_storage;
  adapter->request_submit_message.payload_size = req->body_size;
  adapter->request_submit_message.created_at_ms = now_ms;
  adapter->request_submit_token = 0u;
  adapter->request_submitted = 0u;
  adapter->request_abandoned = 0u;
  adapter->response_done = 0u;
  adapter->response_size = 0u;
  adapter->response_result = MESH_CONTROL_INVALID_STATE;
  adapter->request_kind = MESH_CONTROL_IRIS_REQ_SUBMIT;
  sync_mutex_unlock(&adapter->lock);

  result = wait_for_owner_handoff(adapter, started_at_ms, NULL);
  if (result == MESH_CONTROL_TIMEOUT) {
    atomic_fetch_add_explicit(&adapter->timed_out, 1u, memory_order_relaxed);
    result = MESH_CONTROL_UNKNOWN_COMMIT;
  }
  if (result == MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->submitted, 1u, memory_order_relaxed);
    finish_callback(adapter);
    return respond_text(invocation, 202u, NULL);
  }
  finish_callback(adapter);
  return respond_text(invocation,
                      result == MESH_CONTROL_UNKNOWN_COMMIT ? 503u
                                                            : http_status(result),
                      result == MESH_CONTROL_UNKNOWN_COMMIT
                          ? "UNKNOWN_COMMIT"
                          : "outbox persistence failed");
}

mesh_control_result_t mesh_control_controller_iris_init_v1(
    mesh_control_controller_iris_v1_t *adapter,
    const mesh_control_controller_iris_config_v1_t *config) {
  mesh_control_controller_session_stats_v1_t stats;
  uint8_t digest_check[MESH_CONTROL_DIGEST_SIZE];
  if (!adapter || adapter->initialized || !config || !config->controller ||
      !config->now_ms || config->persistence_timeout_ms == 0u ||
      ((config->submit_peer_certificate_sha256 != NULL) !=
       (config->authorize_submit != NULL)) ||
      (config->submit_peer_certificate_sha256 &&
       !parse_prefixed_certificate_digest(
           config->submit_peer_certificate_sha256, digest_check)) ||
      mesh_control_controller_session_get_stats_v1(config->controller,
                                                   &stats) != MESH_CONTROL_OK)
    return MESH_CONTROL_INVALID_ARG;

  memset(adapter, 0, sizeof(*adapter));
  adapter->request_storage =
      (uint8_t *)calloc(1u, MESH_CONTROL_MAX_FRAME_SIZE_V1);
  adapter->response_storage =
      (uint8_t *)calloc(1u, MESH_CONTROL_MAX_FRAME_SIZE_V1);
  if (!adapter->request_storage || !adapter->response_storage) {
    free(adapter->request_storage);
    free(adapter->response_storage);
    memset(adapter, 0, sizeof(*adapter));
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  sync_mutex_init(&adapter->lock);
  sync_cond_init(&adapter->cond);
  adapter->sync_initialized = 1u;
  adapter->config = *config;
  atomic_init(&adapter->accepting, true);
  atomic_init(&adapter->received, 0u);
  atomic_init(&adapter->succeeded, 0u);
  atomic_init(&adapter->rejected_transport, 0u);
  atomic_init(&adapter->rejected_protocol, 0u);
  atomic_init(&adapter->rejected_busy, 0u);
  atomic_init(&adapter->timed_out, 0u);
  atomic_init(&adapter->submitted, 0u);
  atomic_init(&adapter->active_callbacks, 0u);

  {
    chttp_action sync_action = CHTTP_POST(MESH_CONTROL_CONTROLLER_SYNC_PATH_V1,
                                          mesh_control_controller_sync_action);
    adapter->actions[adapter->action_count++] = sync_action;
    if (config->authorize_submit) {
      chttp_action submit_action =
          CHTTP_POST(MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1,
                     mesh_control_controller_submit_action);
      adapter->actions[adapter->action_count++] = submit_action;
    }
  }
  adapter->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_iris_controller_v1(
    const mesh_control_controller_iris_v1_t *adapter, const char *component_id,
    chttp_controller *out_controller) {
  if (!adapter || !adapter->initialized || !component_id ||
      component_id[0] == '\0' || !out_controller)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_controller, 0, sizeof(*out_controller));
  out_controller->component_id = component_id;
  out_controller->receiver = mesh_control_controller_iris_data_desc_v1();
  out_controller->actions = adapter->actions;
  out_controller->action_count = adapter->action_count;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_iris_poll_v1(
    mesh_control_controller_iris_v1_t *adapter, size_t *out_progress) {
  mesh_control_result_t result;
  size_t session_progress = 0u;
  uint8_t kind = MESH_CONTROL_IRIS_REQ_NONE;
  uint8_t submitted = 0u;
  uint8_t abandoned = 0u;
  uint8_t done = 0u;

  if (out_progress) *out_progress = 0u;
  if (!adapter || !adapter->initialized) return MESH_CONTROL_INVALID_ARG;

  result = mesh_control_controller_session_poll_v1(adapter->config.controller,
                                                   &session_progress);
  if (out_progress) *out_progress += session_progress;
  if (result != MESH_CONTROL_OK) return result;

  sync_mutex_lock(&adapter->lock);
  kind = adapter->request_kind;
  submitted = adapter->request_submitted;
  abandoned = adapter->request_abandoned;
  done = adapter->response_done;
  if (kind != MESH_CONTROL_IRIS_REQ_NONE && abandoned && !submitted) {
    adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
    adapter->request_abandoned = 0u;
    sync_mutex_unlock(&adapter->lock);
    return MESH_CONTROL_OK;
  }
  sync_mutex_unlock(&adapter->lock);

  if (kind == MESH_CONTROL_IRIS_REQ_NONE || done) return MESH_CONTROL_OK;

  if (kind == MESH_CONTROL_IRIS_REQ_SYNC) {
    if (!submitted) {
      mesh_control_result_t recv_res =
          mesh_control_controller_session_receive_v1(
              adapter->config.controller, adapter->request_cert_digest,
              adapter->request_storage, adapter->request_size,
              adapter->request_protocol_now_ms);
      if (out_progress) (*out_progress)++;
      if (recv_res != MESH_CONTROL_OK) {
        sync_mutex_lock(&adapter->lock);
        if (adapter->request_abandoned) {
          adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
          adapter->request_abandoned = 0u;
        } else {
          adapter->response_result = recv_res;
          adapter->response_size = 0u;
          adapter->response_done = 1u;
          sync_cond_signal(&adapter->cond);
        }
        sync_mutex_unlock(&adapter->lock);
        return MESH_CONTROL_OK;
      }
      sync_mutex_lock(&adapter->lock);
      adapter->request_submitted = 1u;
      abandoned = adapter->request_abandoned;
      sync_mutex_unlock(&adapter->lock);
    }
    if (abandoned) {
      (void)mesh_control_controller_session_abandon_response_v1(
          adapter->config.controller);
      sync_mutex_lock(&adapter->lock);
      adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
      adapter->request_submitted = 0u;
      adapter->request_abandoned = 0u;
      sync_mutex_unlock(&adapter->lock);
      return MESH_CONTROL_OK;
    }
    {
      size_t resp_size = 0u;
      mesh_control_result_t take_res =
          mesh_control_controller_session_try_take_response_v1(
              adapter->config.controller, adapter->response_storage,
              MESH_CONTROL_MAX_FRAME_SIZE_V1, &resp_size);
      if (take_res != MESH_CONTROL_EMPTY) {
        if (out_progress) (*out_progress)++;
        sync_mutex_lock(&adapter->lock);
        if (adapter->request_abandoned) {
          adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
          adapter->request_submitted = 0u;
          adapter->request_abandoned = 0u;
        } else {
          adapter->response_result = take_res;
          adapter->response_size = resp_size;
          adapter->response_done = 1u;
          sync_cond_signal(&adapter->cond);
        }
        sync_mutex_unlock(&adapter->lock);
      }
    }
  } else if (kind == MESH_CONTROL_IRIS_REQ_SUBMIT) {
    if (!submitted) {
      uint64_t token = 0u;
      mesh_control_result_t sub_res =
          mesh_control_controller_session_try_submit_v1(
              adapter->config.controller, &adapter->request_submit_message,
              &token);
      if (out_progress) (*out_progress)++;
      if (sub_res != MESH_CONTROL_OK) {
        sync_mutex_lock(&adapter->lock);
        if (adapter->request_abandoned) {
          adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
          adapter->request_abandoned = 0u;
        } else {
          adapter->response_result = sub_res;
          adapter->response_done = 1u;
          sync_cond_signal(&adapter->cond);
        }
        sync_mutex_unlock(&adapter->lock);
        return MESH_CONTROL_OK;
      }
      sync_mutex_lock(&adapter->lock);
      adapter->request_submit_token = token;
      adapter->request_submitted = 1u;
      abandoned = adapter->request_abandoned;
      sync_mutex_unlock(&adapter->lock);
    }
    if (abandoned) {
      (void)mesh_control_controller_session_abandon_submit_v1(
          adapter->config.controller, adapter->request_submit_token);
      sync_mutex_lock(&adapter->lock);
      adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
      adapter->request_submitted = 0u;
      adapter->request_abandoned = 0u;
      sync_mutex_unlock(&adapter->lock);
      return MESH_CONTROL_OK;
    }
    {
      mesh_control_controller_submit_completion_v1_t completion;
      mesh_control_result_t take_res =
          mesh_control_controller_session_try_take_submit_v1(
              adapter->config.controller, &completion);
      if (take_res != MESH_CONTROL_EMPTY) {
        if (out_progress) (*out_progress)++;
        if (take_res == MESH_CONTROL_OK &&
            (completion.request_token != adapter->request_submit_token ||
             completion.store_result != MESH_CONTROL_DURABLE_OUTBOX_OK)) {
          take_res = completion.store_result ==
                             MESH_CONTROL_DURABLE_OUTBOX_RESOURCE_EXHAUSTED
                         ? MESH_CONTROL_RESOURCE_EXHAUSTED
                         : MESH_CONTROL_INVALID_STATE;
        }
        sync_mutex_lock(&adapter->lock);
        if (adapter->request_abandoned) {
          adapter->request_kind = MESH_CONTROL_IRIS_REQ_NONE;
          adapter->request_submitted = 0u;
          adapter->request_abandoned = 0u;
        } else {
          adapter->response_result = take_res;
          adapter->response_done = 1u;
          sync_cond_signal(&adapter->cond);
        }
        sync_mutex_unlock(&adapter->lock);
      }
    }
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_iris_close_v1(
    mesh_control_controller_iris_v1_t *adapter) {
  if (!adapter || !adapter->initialized) return MESH_CONTROL_INVALID_ARG;
  atomic_store_explicit(&adapter->accepting, false, memory_order_release);
  sync_mutex_lock(&adapter->lock);
  sync_cond_broadcast(&adapter->cond);
  sync_mutex_unlock(&adapter->lock);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_iris_get_stats_v1(
    const mesh_control_controller_iris_v1_t *adapter,
    mesh_control_controller_iris_stats_v1_t *out_stats) {
  if (!adapter || !adapter->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_stats, 0, sizeof(*out_stats));
  out_stats->received =
      atomic_load_explicit(&adapter->received, memory_order_relaxed);
  out_stats->succeeded =
      atomic_load_explicit(&adapter->succeeded, memory_order_relaxed);
  out_stats->rejected_transport =
      atomic_load_explicit(&adapter->rejected_transport, memory_order_relaxed);
  out_stats->rejected_protocol =
      atomic_load_explicit(&adapter->rejected_protocol, memory_order_relaxed);
  out_stats->rejected_busy =
      atomic_load_explicit(&adapter->rejected_busy, memory_order_relaxed);
  out_stats->timed_out =
      atomic_load_explicit(&adapter->timed_out, memory_order_relaxed);
  out_stats->submitted =
      atomic_load_explicit(&adapter->submitted, memory_order_relaxed);
  out_stats->active_callbacks =
      atomic_load_explicit(&adapter->active_callbacks, memory_order_acquire);
  out_stats->accepting =
      atomic_load_explicit(&adapter->accepting, memory_order_acquire);
  return MESH_CONTROL_OK;
}

void mesh_control_controller_iris_destroy_v1(
    mesh_control_controller_iris_v1_t *adapter) {
  if (!adapter) return;
  if (adapter->sync_initialized) {
    sync_cond_destroy(&adapter->cond);
    sync_mutex_destroy(&adapter->lock);
    adapter->sync_initialized = 0u;
  }
  free(adapter->request_storage);
  free(adapter->response_storage);
  memset(adapter, 0, sizeof(*adapter));
}
