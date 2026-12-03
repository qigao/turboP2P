#include "mesh_control_agent_http_client.h"
#include <stdio.h>
#include <string.h>

static int parse_sync_url(mesh_control_agent_http_client_v1_t *client,
                          const char *url) {
  const char prefix[] = "https://";
  if (!url || strncmp(url, prefix, sizeof(prefix)-1u)) return 0;
  const char *host = url + sizeof(prefix)-1u;
  const char *path = strchr(host, '/');
  if (!path || path == host || strcmp(path, MESH_CONTROL_CONTROLLER_SYNC_PATH_V1))
    return 0;
  size_t n = (size_t)(path-host);
  if (n >= sizeof(client->authority)) return 0;
  for (size_t i=0; i<n; ++i)
    if ((unsigned char)host[i] <= 32u || (unsigned char)host[i] == 127u ||
        strchr("@?#", host[i])) return 0;
  memcpy(client->authority, host, n);
  client->authority[n] = 0;
  int written = snprintf(client->connection_uri, sizeof(client->connection_uri),
                         "tls://%s", client->authority);
  return written > 0 && (size_t)written < sizeof(client->connection_uri);
}

mesh_control_result_t mesh_control_agent_http_client_init_v1(
    mesh_control_agent_http_client_v1_t *client,
    const mesh_control_agent_http_client_config_v1_t *config) {
  static const char *const h2[] = {"h2"};
  chttp_client_config policy = {0};
  cnet_tls_client_config tls;
  if (!client || client->initialized || client->http.impl || client->tls.impl ||
      !config || !config->timeout_ms || !config->tls ||
      config->tls->size != sizeof(tls) || !config->tls->ca_file ||
      !config->tls->cert_file || !config->tls->key_file)
    return MESH_CONTROL_INVALID_ARG;
  memset(client, 0, sizeof(*client));
  if (!parse_sync_url(client, config->sync_url)) return MESH_CONTROL_INVALID_ARG;
  tls = *config->tls;
  tls.alpn_protocols = h2;
  tls.alpn_protocol_count = 1u;
  if (chttp_tls_profile_init(&client->tls, &tls) != SALTS_OK)
    return MESH_CONTROL_UNAUTHORIZED;
#if defined(_WIN32)
  policy.network.backend = NATIVE_IO_BACKEND_IOCP;
#elif defined(__linux__)
  policy.network.backend = NATIVE_IO_BACKEND_EPOLL;
#else
  policy.network.backend = NATIVE_IO_BACKEND_KQUEUE;
#endif
  policy.network.connection_capacity = 1u;
  policy.network.command_capacity = policy.network.event_capacity = 32u;
  policy.network.request_capacity = 16u;
  policy.network.completion_batch_capacity = 8u;
  policy.network.max_send_bytes = 128u*1024u;
  policy.network.receive_buffer_bytes = 16u*1024u;
  policy.network.connect_timeout_ms = policy.network.write_timeout_ms = config->timeout_ms;
  policy.network.tls_io_buffer_bytes = CNET_TLS_MIN_IO_BUFFER_BYTES;
  policy.network.tls_handshake_timeout_ms = config->timeout_ms;
  policy.network.command_buffer_bytes = policy.network.event_buffer_bytes = 512u*1024u;
  /* Keep application deadlines independent of reciprocal TLS shutdown. */
  policy.network.read_timeout_ms = 0u;
  policy.request_capacity = 1u;
  policy.max_start_line_bytes = 2048u;
  policy.max_header_count = 16u;
  policy.max_header_bytes = 4096u;
  policy.max_request_body_bytes = policy.max_response_body_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  policy.max_informational_responses = 2u;
  client->timeout_ms = config->timeout_ms;
  if (chttp_client_init(&client->http, &policy) != SALTS_OK) {
    if (!client->http.impl) (void)chttp_tls_profile_destroy(&client->tls);
    return MESH_CONTROL_INVALID_STATE;
  }
  client->initialized = 1;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_http_client_exchange_v1(
    mesh_control_agent_http_client_v1_t *client, const uint8_t *request,
    size_t request_size, uint8_t *response, size_t response_capacity,
    size_t *out_response_size) {
  const chttp_header headers[] = {
    {"Content-Type", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1},
    {"Accept", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1}
  };
  chttp_response received = {0};
  chttp_error error = {0};
  mesh_control_agent_sync_message_v1_t decoded;
  mesh_control_result_t result;
  if (!out_response_size) return MESH_CONTROL_INVALID_ARG;
  *out_response_size = 0u;
  if (!client || !client->initialized || client->closed || !request ||
      !request_size || request_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      !response || !response_capacity) return MESH_CONTROL_INVALID_ARG;
  const chttp_options options = {
    .connection_uri = client->connection_uri, .authority = client->authority,
    .target = MESH_CONTROL_CONTROLLER_SYNC_PATH_V1,
    .headers = headers, .header_count = 2u,
    .body = request, .body_size = request_size, .timeout_ms = client->timeout_ms,
    .tls = &client->tls, .protocol = CHTTP_HTTP_2
  };
  int status = chttp_post(&client->http, &options, &received, &error);
  if (status != SALTS_OK || received.http_major != 2u || received.status_code != 200u) {
    ++client->transport_failures;
    result = MESH_CONTROL_PROVIDER_UNAVAILABLE;
  } else {
    const char *type = chttp_response_header(&received, "Content-Type");
    if (!type || strcmp(type, MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1) ||
        !received.body || !received.body_size ||
        received.body_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
        mesh_control_agent_sync_decode_v1(received.body, received.body_size,
                                        &decoded) != MESH_CONTROL_AGENT_SYNC_OK) {
      ++client->protocol_failures;
      result = MESH_CONTROL_INVALID_STATE;
    } else {
      *out_response_size = received.body_size;
      if (response_capacity < received.body_size) result = MESH_CONTROL_RESOURCE_EXHAUSTED;
      else {
        memcpy(response, received.body, received.body_size);
        ++client->exchanged;
        result = MESH_CONTROL_OK;
      }
    }
  }
  chttp_response_destroy(&received);
  return result;
}

mesh_control_result_t mesh_control_agent_http_client_destroy_v1(
    mesh_control_agent_http_client_v1_t *client) {
  if (!client) return MESH_CONTROL_INVALID_ARG;
  client->closed = 1;
  if (client->http.impl) {
    int status = chttp_client_destroy(&client->http, client->timeout_ms);
    if (status != SALTS_OK)
      return status == SALTS_ETIMEDOUT ? MESH_CONTROL_TIMEOUT : MESH_CONTROL_INVALID_STATE;
  }
  if (chttp_tls_profile_destroy(&client->tls) != SALTS_OK)
    return MESH_CONTROL_INVALID_STATE;
  memset(client, 0, sizeof(*client));
  return MESH_CONTROL_OK;
}
