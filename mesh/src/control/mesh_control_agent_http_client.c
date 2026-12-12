#include "mesh_control_agent_http_client.h"

#include "mesh_control_controller_iris.h"

#include <core/error_codes.h>
#include <core/tlog.h>
#include <native_io.h>
#include <uri_parser.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int parse_sync_url(const char *url, char connection_uri[512],
                          char authority[320], char server_name[256],
                          char target[256]) {
  uri_t parsed;
  int port;
  int is_ipv6;
  int written;

  if (!url || strlen(url) >= 2048u) return 0;
  memset(&parsed, 0, sizeof(parsed));
  if (uri_parse(url, &parsed) != 1 || !parsed.valid ||
      parsed.overflow_flags != 0u)
    return 0;
  if (strcmp(parsed.scheme, "https") != 0 || parsed.host[0] == '\0' ||
      (parsed.component_flags &
       (URI_COMPONENT_USERINFO | URI_COMPONENT_QUERY |
        URI_COMPONENT_FRAGMENT)) != 0u ||
      strcmp(parsed.path, MESH_CONTROL_CONTROLLER_SYNC_PATH_V1) != 0) {
    return 0;
  }
  port = parsed.port > 0 ? parsed.port : 443;
  if (port <= 0 || port > 65535 || strlen(parsed.host) >= 256u ||
      strlen(parsed.path) >= 256u) {
    return 0;
  }
  is_ipv6 = strchr(parsed.host, ':') != NULL;
  written = is_ipv6
                ? snprintf(connection_uri, 512u, "tls://[%s]:%d", parsed.host,
                           port)
                : snprintf(connection_uri, 512u, "tls://%s:%d", parsed.host,
                           port);
  if (written <= 0 || (size_t)written >= 512u) {
    return 0;
  }
  written = is_ipv6
                ? snprintf(authority, 320u, "[%s]:%d", parsed.host, port)
                : snprintf(authority, 320u, "%s:%d", parsed.host, port);
  if (written <= 0 || (size_t)written >= 320u) {
    return 0;
  }
  memcpy(server_name, parsed.host, strlen(parsed.host) + 1u);
  memcpy(target, parsed.path, strlen(parsed.path) + 1u);
  return 1;
}

static mesh_control_result_t create_http_and_tls(
    uint64_t timeout_ms, const char *default_server_name,
    const cnet_tls_client_config *tls, chttp_client *out_http,
    chttp_tls_profile *out_tls_profile) {
  static const char *const k_alpn_h2[] = {"h2"};
  chttp_client_config client_cfg;
  cnet_tls_client_config tls_cfg;
  uint32_t timeout_u32;

  if (!tls || !tls->ca_file || !tls->cert_file || !tls->key_file ||
      timeout_ms == 0u || timeout_ms > UINT32_MAX || !out_http ||
      !out_tls_profile) {
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(out_http, 0, sizeof(*out_http));
  memset(out_tls_profile, 0, sizeof(*out_tls_profile));
  timeout_u32 = (uint32_t)timeout_ms;

  memset(&client_cfg, 0, sizeof(client_cfg));
  client_cfg.network.backend = default_io_backend();
  client_cfg.network.connection_capacity = 2u;
  client_cfg.network.command_capacity = 16u;
  client_cfg.network.request_capacity = 16u;
  client_cfg.network.completion_batch_capacity = 16u;
  client_cfg.network.event_capacity = 32u;
  client_cfg.network.max_send_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1 + 16384u;
  client_cfg.network.receive_buffer_bytes = 65536u;
  client_cfg.network.connect_timeout_ms = timeout_u32;
  client_cfg.network.read_timeout_ms = timeout_u32;
  client_cfg.network.write_timeout_ms = timeout_u32;
  client_cfg.network.tls_io_buffer_bytes = 65536u;
  client_cfg.network.tls_handshake_timeout_ms = timeout_u32;

  client_cfg.request_capacity = 4u;
  client_cfg.max_start_line_bytes = 4096u;
  client_cfg.max_header_count = 64u;
  client_cfg.max_header_bytes = 16384u;
  client_cfg.max_request_body_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  client_cfg.max_response_body_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  client_cfg.max_informational_responses = 4u;

  tls_cfg = *tls;
  tls_cfg.size = sizeof(tls_cfg);
  if (!tls_cfg.server_name || tls_cfg.server_name[0] == '\0') {
    tls_cfg.server_name = default_server_name;
  }
  tls_cfg.alpn_protocols = k_alpn_h2;
  tls_cfg.alpn_protocol_count = 1u;
  if (tls_cfg.security_profile == 0) {
    tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  }

  if (chttp_tls_profile_init(out_tls_profile, &tls_cfg) != SALTS_OK) {
    return MESH_CONTROL_UNAUTHORIZED;
  }
  if (chttp_client_init(out_http, &client_cfg) != SALTS_OK) {
    (void)chttp_tls_profile_destroy(out_tls_profile);
    memset(out_tls_profile, 0, sizeof(*out_tls_profile));
    return MESH_CONTROL_INVALID_STATE;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_http_client_init_v1(
    mesh_control_agent_http_client_v1_t *client,
    const mesh_control_agent_http_client_config_v1_t *config) {
  char connection_uri[512];
  char authority[320];
  char server_name[256];
  char target[256];
  mesh_control_result_t result;

  if (!client || client->initialized || !config ||
      !parse_sync_url(config->sync_url, connection_uri, authority, server_name,
                      target) ||
      !config->tls || !config->tls->ca_file || !config->tls->cert_file ||
      !config->tls->key_file || config->timeout_ms == 0u ||
      config->timeout_ms > UINT32_MAX) {
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(client, 0, sizeof(*client));
  result = create_http_and_tls(config->timeout_ms, server_name, config->tls,
                               &client->http, &client->tls_profile);
  if (result != MESH_CONTROL_OK) return result;
  memcpy(client->sync_url, config->sync_url, strlen(config->sync_url) + 1u);
  memcpy(client->connection_uri, connection_uri, strlen(connection_uri) + 1u);
  memcpy(client->authority, authority, strlen(authority) + 1u);
  memcpy(client->server_name, server_name, strlen(server_name) + 1u);
  memcpy(client->target, target, strlen(target) + 1u);
  client->timeout_ms = config->timeout_ms;
  client->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_http_client_exchange_v1(
    mesh_control_agent_http_client_v1_t *client, const uint8_t *request,
    size_t request_size, uint8_t *response, size_t response_capacity,
    size_t *out_response_size) {
  static const chttp_header headers[] = {
      {"Content-Type", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1},
      {"Accept", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1},
  };
  chttp_options options;
  chttp_response http_response;
  chttp_error http_error;
  mesh_control_agent_sync_message_v1_t decoded;
  int rc;

  if (!out_response_size) return MESH_CONTROL_INVALID_ARG;
  *out_response_size = 0u;
  if (!client || !client->initialized || client->closed || !request ||
      request_size == 0u || request_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      !response || response_capacity == 0u) {
    return MESH_CONTROL_INVALID_ARG;
  }

  memset(&options, 0, sizeof(options));
  memset(&http_response, 0, sizeof(http_response));
  memset(&http_error, 0, sizeof(http_error));
  options.connection_uri = client->connection_uri;
  options.authority = client->authority;
  options.target = client->target;
  options.headers = headers;
  options.header_count = sizeof(headers) / sizeof(headers[0]);
  options.body = request;
  options.body_size = request_size;
  options.timeout_ms = (uint32_t)client->timeout_ms;
  options.tls = &client->tls_profile;
  options.protocol = CHTTP_HTTP_2;

  rc = chttp_post(&client->http, &options, &http_response, &http_error);
  if (rc != SALTS_OK || http_error.status != SALTS_OK ||
      http_response.status_code != 200u) {
    if (client->transport_failures == 0u) {
      TLOG_WARNF(
          "mesh_control_agent_http_client POST failed (uri={}, rc={}, "
          "err_status={}, native_status={}, stage={}, http_status={})",
          client->connection_uri, rc, http_error.status,
          http_error.native_status,
          http_error.stage ? http_error.stage : "none",
          (int)http_response.status_code);
    }
    client->transport_failures++;
    chttp_response_destroy(&http_response);
    return MESH_CONTROL_PROVIDER_UNAVAILABLE;
  }
  if (!http_response.body || http_response.body_size == 0u ||
      http_response.body_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      mesh_control_agent_sync_decode_v1(
          (const uint8_t *)http_response.body, http_response.body_size,
          &decoded) != MESH_CONTROL_AGENT_SYNC_OK) {
    client->protocol_failures++;
    chttp_response_destroy(&http_response);
    return MESH_CONTROL_INVALID_STATE;
  }
  *out_response_size = http_response.body_size;
  if (response_capacity < http_response.body_size) {
    chttp_response_destroy(&http_response);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  memcpy(response, http_response.body, http_response.body_size);
  client->exchanged++;
  chttp_response_destroy(&http_response);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_http_client_close_v1(
    mesh_control_agent_http_client_v1_t *client) {
  if (!client || !client->initialized) return MESH_CONTROL_INVALID_ARG;
  client->closed = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_http_client_reload_tls_v1(
    mesh_control_agent_http_client_v1_t *client,
    const cnet_tls_client_config *tls) {
  chttp_client replacement_http;
  chttp_tls_profile replacement_tls;
  chttp_client previous_http;
  chttp_tls_profile previous_tls;
  mesh_control_result_t result;

  if (!client || !client->initialized || client->closed || !tls) {
    return MESH_CONTROL_INVALID_ARG;
  }
  result = create_http_and_tls(client->timeout_ms, client->server_name, tls,
                               &replacement_http, &replacement_tls);
  if (result != MESH_CONTROL_OK) return result;
  previous_http = client->http;
  previous_tls = client->tls_profile;
  client->http = replacement_http;
  client->tls_profile = replacement_tls;
  (void)chttp_client_destroy(&previous_http, 1000u);
  (void)chttp_tls_profile_destroy(&previous_tls);
  return MESH_CONTROL_OK;
}

void mesh_control_agent_http_client_destroy_v1(
    mesh_control_agent_http_client_v1_t *client) {
  if (!client) return;
  if (client->http.impl) (void)chttp_client_destroy(&client->http, 1000u);
  if (client->tls_profile.impl)
    (void)chttp_tls_profile_destroy(&client->tls_profile);
  memset(client, 0, sizeof(*client));
}
