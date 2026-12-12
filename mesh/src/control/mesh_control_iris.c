#include "mesh_control_iris.h"

#include <cmeta/data_reflect.h>
#include <core/error_codes.h>

#include <ctype.h>
#include <string.h>

#define MESH_CONTROL_WS_CLOSE_POLICY_VIOLATION 1008u
#define MESH_CONTROL_WS_CLOSE_UNSUPPORTED_DATA 1003u
#define MESH_CONTROL_WS_CLOSE_TOO_LARGE 1009u
#define MESH_CONTROL_WS_CLOSE_SERVER_ERROR 1011u
#define MESH_CONTROL_WS_CLOSE_TRY_AGAIN 1013u

cmeta_reflect_data(mesh_control_iris_v1_t, "turbop2p.mesh.control_iris.v1",
                   cmeta_data_field(uint8_t, initialized, &cmeta_data_uint8,
                                    &cmeta_type_uint8));

const cmeta_data_desc *mesh_control_iris_data_desc_v1(void) {
  return cmeta_reflected_data(mesh_control_iris_v1_t);
}

static int normalize_peer_certificate_sha256(
    const char *raw, char out[MESH_CONTROL_PEER_CERT_SHA256_CAPACITY]) {
  static const char prefix[] = "sha256:";
  const char *hex = raw;
  size_t index;

  if (!raw || !out) return 0;
  if (strncmp(hex, prefix, sizeof(prefix) - 1u) == 0)
    hex += sizeof(prefix) - 1u;
  if (strlen(hex) != MESH_CONTROL_DIGEST_SIZE * 2u) return 0;
  memcpy(out, prefix, sizeof(prefix) - 1u);
  for (index = 0u; index < MESH_CONTROL_DIGEST_SIZE * 2u; ++index) {
    unsigned char ch = (unsigned char)hex[index];
    if (!isxdigit(ch)) {
      memset(out, 0, MESH_CONTROL_PEER_CERT_SHA256_CAPACITY);
      return 0;
    }
    out[sizeof(prefix) - 1u + index] = (char)tolower(ch);
  }
  out[MESH_CONTROL_PEER_CERT_SHA256_CAPACITY - 1u] = '\0';
  return 1;
}

CHTTP_ACTION(mesh_control_iris_ws_open);
int mesh_control_iris_ws_open(void *self, const chttp_invocation *invocation) {
  mesh_control_iris_v1_t *adapter = (mesh_control_iris_v1_t *)self;
  const chttp_server_request_view *request =
      chttp_invocation_request(invocation);
  char peer_certificate_sha256[MESH_CONTROL_PEER_CERT_SHA256_CAPACITY];

  memset(peer_certificate_sha256, 0, sizeof(peer_certificate_sha256));
  if (!adapter || adapter->initialized == 0u || !request ||
      !atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
    return chttp_invocation_respond(invocation, 503u, "text/plain",
                                    "control adapter unavailable", 27u);
  }
  if (!normalize_peer_certificate_sha256(request->peer_certificate_sha256,
                                         peer_certificate_sha256) ||
      adapter->config.authorize_transport(adapter->config.auth_context,
                                          peer_certificate_sha256) !=
          MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_transport, 1u,
                              memory_order_relaxed);
    return chttp_invocation_respond(invocation, 403u, "text/plain",
                                    "verified client certificate required",
                                    36u);
  }
  return chttp_invocation_websocket_accept(invocation);
}

CHTTP_WEBSOCKET_EVENT_ACTION(mesh_control_iris_ws_event);
int mesh_control_iris_ws_event(void *self,
                               const chttp_websocket_event_view *event) {
  mesh_control_iris_v1_t *adapter = (mesh_control_iris_v1_t *)self;
  mesh_control_result_t result;

  if (!event || !event->peer) return SALTS_OK;
  if (!adapter || adapter->initialized == 0u) {
    (void)chttp_server_websocket_close(
        event->peer, MESH_CONTROL_WS_CLOSE_SERVER_ERROR,
        "control adapter unavailable", 27u);
    return SALTS_OK;
  }
  if (!event->event ||
      event->event->kind != CHTTP_WEBSOCKET_EVENT_MESSAGE) {
    return SALTS_OK;
  }
  if (event->event->message_type != CHTTP_WEBSOCKET_MESSAGE_BINARY) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    (void)chttp_server_websocket_close(
        event->peer, MESH_CONTROL_WS_CLOSE_UNSUPPORTED_DATA,
        "binary MMP frames required", 26u);
    return SALTS_OK;
  }
  if (event->event->size > MESH_MGMT_FRAME_MAX) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    (void)chttp_server_websocket_close(
        event->peer, MESH_CONTROL_WS_CLOSE_TOO_LARGE,
        "control frame too large", 23u);
    return SALTS_OK;
  }
  result = mesh_control_iris_receive_frame_v1(
      adapter, (const uint8_t *)event->event->data, event->event->size);
  if (result == MESH_CONTROL_OK) {
    return SALTS_OK;
  }
  if (result == MESH_CONTROL_RESOURCE_EXHAUSTED) {
    (void)chttp_server_websocket_close(
        event->peer, MESH_CONTROL_WS_CLOSE_TRY_AGAIN, "control queue full",
        18u);
  } else {
    (void)chttp_server_websocket_close(
        event->peer, MESH_CONTROL_WS_CLOSE_POLICY_VIOLATION,
        "control frame rejected", 22u);
  }
  return SALTS_OK;
}

static const chttp_websocket_endpoint MESH_CONTROL_IRIS_WEBSOCKETS[] = {
    {
        CHTTP_GET(MESH_CONTROL_IRIS_PATH_V1, mesh_control_iris_ws_open),
        FunctionAbi(mesh_control_iris_ws_event),
        mesh_control_iris_ws_event,
        16u,
        MESH_MGMT_FRAME_MAX,
        MESH_MGMT_FRAME_MAX,
        MESH_MGMT_FRAME_MAX * 2u,
        NULL,
        NULL,
    },
};

mesh_control_result_t mesh_control_iris_init_v1(
    mesh_control_iris_v1_t *adapter,
    const mesh_control_iris_config_v1_t *config) {
  mesh_control_channel_stats_v1_t channel_stats;

  if (adapter == NULL || config == NULL || config->inbound == NULL ||
      config->authorize_transport == NULL || config->admit == NULL ||
      mesh_control_channel_get_stats_v1(config->inbound, &channel_stats) !=
          MESH_CONTROL_OK) {
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(adapter, 0, sizeof(*adapter));
  adapter->config = *config;
  atomic_init(&adapter->accepting, true);
  atomic_init(&adapter->received, 0u);
  atomic_init(&adapter->queued, 0u);
  atomic_init(&adapter->rejected_transport, 0u);
  atomic_init(&adapter->rejected_protocol, 0u);
  atomic_init(&adapter->rejected_admission, 0u);
  atomic_init(&adapter->rejected_backpressure, 0u);
  adapter->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_iris_export_controller_v1(
    mesh_control_iris_v1_t *adapter, const char *component_id,
    chttp_controller *out_controller) {
  if (!adapter || adapter->initialized == 0u || !component_id ||
      component_id[0] == '\0' || !out_controller) {
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(out_controller, 0, sizeof(*out_controller));
  out_controller->component_id = component_id;
  out_controller->receiver = mesh_control_iris_data_desc_v1();
  out_controller->websockets = MESH_CONTROL_IRIS_WEBSOCKETS;
  out_controller->websocket_count =
      sizeof(MESH_CONTROL_IRIS_WEBSOCKETS) /
      sizeof(MESH_CONTROL_IRIS_WEBSOCKETS[0]);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_iris_receive_frame_v1(
    mesh_control_iris_v1_t *adapter, const uint8_t *frame, size_t frame_size) {
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t envelope;
  const uint8_t *body = NULL;
  size_t body_size = 0u;
  mesh_control_result_t result;

  if (adapter == NULL || adapter->initialized == 0u || frame == NULL ||
      frame_size == 0u || frame_size > MESH_MGMT_FRAME_MAX) {
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
    return MESH_CONTROL_CLOSED;
  }
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  if (mesh_mgmt_envelope_verify_v1(frame, frame_size, &verified) !=
          MESH_MGMT_ENVELOPE_OK ||
      mesh_control_mmp_payload_decode_v1(&verified, &envelope, &body,
                                         &body_size) != MESH_CONTROL_MMP_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_protocol, 1u,
                              memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  result = adapter->config.admit(adapter->config.auth_context, &verified,
                                 &envelope, body, body_size);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_admission, 1u,
                              memory_order_relaxed);
    return result;
  }
  result = mesh_control_channel_try_push_signed_v1(
      adapter->config.inbound, &envelope, body, body_size, frame, frame_size);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_backpressure, 1u,
                              memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->queued, 1u, memory_order_relaxed);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_iris_close_v1(
    mesh_control_iris_v1_t *adapter) {
  if (adapter == NULL || adapter->initialized == 0u) {
    return MESH_CONTROL_INVALID_ARG;
  }
  atomic_store_explicit(&adapter->accepting, false, memory_order_release);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_iris_get_stats_v1(
    const mesh_control_iris_v1_t *adapter,
    mesh_control_iris_stats_v1_t *out_stats) {
  if (adapter == NULL || out_stats == NULL || adapter->initialized == 0u) {
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(out_stats, 0, sizeof(*out_stats));
  out_stats->accepting =
      atomic_load_explicit(&adapter->accepting, memory_order_acquire);
  out_stats->received =
      atomic_load_explicit(&adapter->received, memory_order_relaxed);
  out_stats->queued =
      atomic_load_explicit(&adapter->queued, memory_order_relaxed);
  out_stats->rejected_transport =
      atomic_load_explicit(&adapter->rejected_transport, memory_order_relaxed);
  out_stats->rejected_protocol =
      atomic_load_explicit(&adapter->rejected_protocol, memory_order_relaxed);
  out_stats->rejected_admission =
      atomic_load_explicit(&adapter->rejected_admission, memory_order_relaxed);
  out_stats->rejected_backpressure = atomic_load_explicit(
      &adapter->rejected_backpressure, memory_order_relaxed);
  return MESH_CONTROL_OK;
}

void mesh_control_iris_destroy_v1(mesh_control_iris_v1_t *adapter) {
  if (adapter == NULL) {
    return;
  }
  if (adapter->initialized != 0u) {
    (void)mesh_control_iris_close_v1(adapter);
  }
  memset(adapter, 0, sizeof(*adapter));
}
