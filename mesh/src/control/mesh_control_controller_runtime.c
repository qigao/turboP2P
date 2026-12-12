#include "mesh_control_controller_runtime.h"

#include "mesh_mgmt_crypto.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <core/tlog.h>
#include <threads/threads.h>

#include <stdlib.h>
#include <string.h>

cmeta_component_empty(mesh_control_controller_iris_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
controller_iris_bean_create(void *provider_context,
                            const cmeta_data_desc *config_data,
                            const void *config_value,
                            const salts_configurator_dependency *dependencies,
                            size_t dependency_count,
                            cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance) return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             mesh_control_controller_iris_data_desc_v1(), NULL);
}

static int bytes_zero(const uint8_t *bytes, size_t size) {
  uint8_t value = 0u;
  size_t index;
  for (index = 0u; index < size; ++index) value |= bytes[index];
  return value == 0u;
}

static int identity_config_valid(
    const mesh_control_controller_runtime_identity_config_v1_t *identity) {
  return identity && !bytes_zero(identity->node_id, sizeof(identity->node_id)) &&
         !bytes_zero(identity->management_public_key,
                     sizeof(identity->management_public_key)) &&
         identity->certificate.role == MESH_CERTIFICATE_ROLE_CLIENT_V1 &&
         identity->certificate.certificate_only == 1u &&
         identity->certificate.current.private_key_file == NULL &&
         identity->certificate.next.private_key_file == NULL &&
         identity->identity_policy_generation != 0u &&
         identity->identity_policy_generation ==
             identity->certificate.policy_generation;
}

static int submit_policy_valid(
    const mesh_control_controller_submit_policy_v1_t *policy) {
  if (!policy->submitter_tls_certificate_sha256)
    return bytes_zero(policy->mesh_id, sizeof(policy->mesh_id)) &&
           bytes_zero(policy->controller_node_id,
                      sizeof(policy->controller_node_id)) &&
           bytes_zero(policy->controller_management_public_key,
                      sizeof(policy->controller_management_public_key)) &&
           policy->principal_epoch == 0u && policy->incarnation == 0u &&
           policy->certificate_serial == 0u &&
           policy->maximum_clock_skew_ms == 0u &&
           policy->maximum_command_lifetime_ms == 0u;
  return policy->submitter_tls_certificate_sha256[0] != '\0' &&
         !bytes_zero(policy->mesh_id, sizeof(policy->mesh_id)) &&
         !bytes_zero(policy->controller_node_id,
                     sizeof(policy->controller_node_id)) &&
         !bytes_zero(policy->controller_management_public_key,
                     sizeof(policy->controller_management_public_key)) &&
         policy->principal_epoch != 0u && policy->incarnation != 0u &&
         policy->certificate_serial != 0u &&
         policy->maximum_command_lifetime_ms != 0u;
}

static int config_valid(
    const mesh_control_controller_runtime_config_v1_t *config) {
  size_t index;
  if (!config || !config->host || config->host[0] == '\0' ||
      strlen(config->host) > MESH_CONTROL_CONTROLLER_HOST_MAX_V1 ||
      config->server_certificate.role != MESH_CERTIFICATE_ROLE_SERVER_V1 ||
      !config->agent_client_ca_file ||
      config->agent_client_ca_file[0] == '\0' || !config->identities ||
      config->identity_count == 0u ||
      config->identity_capacity < config->identity_count ||
      config->identity_capacity > MESH_CONTROL_CONTROLLER_IDENTITY_MAX_V1 ||
      !config->now_ms || config->persistence_timeout_ms == 0u ||
      config->shutdown_drain_timeout_ms == 0u ||
      config->extra_component_count >
          MESH_CONTROL_CONTROLLER_MAX_EXTRA_CONTROLLERS_V1 ||
      config->extra_controller_count >
          MESH_CONTROL_CONTROLLER_MAX_EXTRA_CONTROLLERS_V1 ||
      (config->extra_component_count != 0u && !config->extra_components) ||
      (config->extra_controller_count != 0u && !config->extra_controllers) ||
      !submit_policy_valid(&config->submit_policy))
    return 0;
  for (index = 0u; index < config->identity_count; ++index)
    if (!identity_config_valid(&config->identities[index])) return 0;
  return 1;
}

static mesh_control_result_t authorize_submit(
    void *context, const mesh_mgmt_verified_envelope_v1_t *verified,
    const mesh_control_envelope_v1_t *envelope, uint64_t now_ms) {
  mesh_control_controller_runtime_v1_t *runtime =
      (mesh_control_controller_runtime_v1_t *)context;
  const mesh_control_controller_submit_policy_v1_t *policy;
  uint64_t latest_issued_at;
  size_t index;
  if (!runtime || !verified || !envelope || now_ms == 0u)
    return MESH_CONTROL_INVALID_ARG;
  policy = &runtime->submit_policy;
  latest_issued_at = now_ms > UINT64_MAX - policy->maximum_clock_skew_ms
                         ? UINT64_MAX
                         : now_ms + policy->maximum_clock_skew_ms;
  if (envelope->kind != MESH_CONTROL_MESSAGE_INTENT ||
      !mesh_mgmt_crypto_equal_32(envelope->mesh_id, policy->mesh_id) ||
      !mesh_mgmt_crypto_equal_32(envelope->origin_node_id,
                                 policy->controller_node_id) ||
      !mesh_mgmt_crypto_equal_32(envelope->origin_principal,
                                 policy->controller_management_public_key) ||
      envelope->principal_epoch != policy->principal_epoch ||
      envelope->incarnation != policy->incarnation ||
      envelope->certificate_serial != policy->certificate_serial ||
      envelope->issued_at_ms > latest_issued_at ||
      envelope->expires_at_ms <= now_ms ||
      envelope->expires_at_ms <= envelope->issued_at_ms ||
      envelope->expires_at_ms - envelope->issued_at_ms >
          policy->maximum_command_lifetime_ms)
    return MESH_CONTROL_UNAUTHORIZED;
  for (index = 0u; index < runtime->identities.count; ++index)
    if (mesh_mgmt_crypto_equal_32(runtime->identities.entries[index].node_id,
                                  envelope->target_node_id))
      return MESH_CONTROL_OK;
  return MESH_CONTROL_UNAUTHORIZED;
}

static void destroy_members(mesh_control_controller_runtime_v1_t *runtime) {
  size_t index;
  if (!runtime) return;
  if (runtime->app.impl) {
    uint32_t close_timeout =
        runtime->shutdown_drain_timeout_ms > UINT32_MAX
            ? UINT32_MAX
            : (uint32_t)runtime->shutdown_drain_timeout_ms;
    if (close_timeout == 0u) close_timeout = 2000u;
    (void)chttp_application_close(&runtime->app, close_timeout);
    runtime->app_started = 0u;
  }
  if (runtime->iris_started) {
    mesh_control_controller_iris_destroy_v1(&runtime->iris);
    runtime->iris_started = 0u;
  }
  if (runtime->session_started) {
    mesh_control_controller_session_destroy_v1(&runtime->session);
    runtime->session_started = 0u;
  }
  mesh_control_controller_identity_registry_destroy_v1(&runtime->identities);
  if (runtime->client_certificates) {
    for (index = 0u; index < runtime->identity_count; ++index)
      mesh_certificate_lifecycle_destroy_v1(
          &runtime->client_certificates[index]);
    free(runtime->client_certificates);
    runtime->client_certificates = NULL;
  }
  mesh_certificate_lifecycle_destroy_v1(&runtime->server_certificate);
}

mesh_control_result_t mesh_control_controller_runtime_init_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_runtime_config_v1_t *config,
    size_t *out_recovered_claims) {
  mesh_control_controller_session_config_v1_t session_config;
  mesh_control_controller_iris_config_v1_t iris_config;
  mesh_control_controller_identity_entry_v1_t entry;
  chttp_application_config app_config;
  mesh_control_result_t result = MESH_CONTROL_INVALID_STATE;
  size_t recovered_claims = 0u;
  size_t index;

  if (!runtime || runtime->initialized || !out_recovered_claims ||
      !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  *out_recovered_claims = 0u;
  memset(runtime, 0, sizeof(*runtime));
  memcpy(runtime->host, config->host, strlen(config->host) + 1u);
  runtime->shutdown_drain_timeout_ms = config->shutdown_drain_timeout_ms;
  runtime->identity_count = config->identity_count;
  runtime->submit_policy = config->submit_policy;

  result = mesh_certificate_lifecycle_init_v1(&runtime->server_certificate,
                                              &config->server_certificate);
  if (result != MESH_CONTROL_OK) goto failed;
  runtime->client_certificates = (mesh_certificate_lifecycle_v1_t *)calloc(
      config->identity_capacity, sizeof(*runtime->client_certificates));
  if (!runtime->client_certificates) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto failed;
  }
  result = mesh_control_controller_identity_registry_init_v1(
      &runtime->identities, config->identity_capacity, config->now_ms,
      config->now_context);
  if (result != MESH_CONTROL_OK) goto failed;
  for (index = 0u; index < config->identity_count; ++index) {
    result = mesh_certificate_lifecycle_init_v1(
        &runtime->client_certificates[index],
        &config->identities[index].certificate);
    if (result != MESH_CONTROL_OK) goto failed;
    memset(&entry, 0, sizeof(entry));
    memcpy(entry.node_id, config->identities[index].node_id,
           sizeof(entry.node_id));
    memcpy(entry.management_public_key,
           config->identities[index].management_public_key,
           sizeof(entry.management_public_key));
    entry.certificate = &runtime->client_certificates[index];
    entry.identity_policy_generation =
        config->identities[index].identity_policy_generation;
    result = mesh_control_controller_identity_registry_put_v1(
        &runtime->identities, &entry);
    if (result != MESH_CONTROL_OK) goto failed;
  }

  session_config = config->session;
  session_config.authorize_identity =
      mesh_control_controller_identity_authorize_v1;
  session_config.identity_context = &runtime->identities;
  result = mesh_control_controller_session_init_v1(
      &runtime->session, &session_config, &recovered_claims);
  if (result != MESH_CONTROL_OK) goto failed;
  runtime->session_started = 1u;

  memset(&iris_config, 0, sizeof(iris_config));
  iris_config.controller = &runtime->session;
  iris_config.now_ms = config->now_ms;
  iris_config.now_context = config->now_context;
  iris_config.persistence_timeout_ms = config->persistence_timeout_ms;
  iris_config.submit_peer_certificate_sha256 =
      config->submit_policy.submitter_tls_certificate_sha256;
  if (iris_config.submit_peer_certificate_sha256) {
    iris_config.authorize_submit = authorize_submit;
    iris_config.submit_context = runtime;
  }
  result = mesh_control_controller_iris_init_v1(&runtime->iris, &iris_config);
  if (result != MESH_CONTROL_OK) goto failed;
  runtime->iris_started = 1u;

  memset(&runtime->iris_provider, 0, sizeof(runtime->iris_provider));
  runtime->iris_provider.struct_size = sizeof(runtime->iris_provider);
  runtime->iris_provider.abi_version =
      SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  runtime->iris_provider.component =
      cmeta_component_meta(mesh_control_controller_iris_component);
  runtime->iris_provider.provider_context = &runtime->iris;
  runtime->iris_provider.create = controller_iris_bean_create;

  runtime->components[0].provider = &runtime->iris_provider;
  runtime->components[0].config_data = NULL;
  runtime->components[0].config_value = NULL;
  runtime->component_count = 1u;
  for (index = 0u; index < config->extra_component_count; ++index)
    runtime->components[runtime->component_count++] =
        config->extra_components[index];

  result = mesh_control_controller_iris_controller_v1(
      &runtime->iris, "mesh_control_controller_iris_component",
      &runtime->controllers[0]);
  if (result != MESH_CONTROL_OK) goto failed;
  runtime->controller_count = 1u;
  for (index = 0u; index < config->extra_controller_count; ++index)
    runtime->controllers[runtime->controller_count++] =
        config->extra_controllers[index];

  {
    static const char *const k_server_alpn[] = {"h2", "http/1.1"};
    memset(&runtime->server_tls, 0, sizeof(runtime->server_tls));
    runtime->server_tls.size = sizeof(runtime->server_tls);
    runtime->server_tls.cert_file =
        runtime->server_certificate.current.certificate_file;
    runtime->server_tls.key_file =
        runtime->server_certificate.current.private_key_file;
    runtime->server_tls.key_password = config->server_key_password;
    runtime->server_tls.ca_file = config->agent_client_ca_file;
    runtime->server_tls.client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED;
    runtime->server_tls.alpn_protocols = k_server_alpn;
    runtime->server_tls.alpn_protocol_count = 2u;
    runtime->server_tls.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  }

  app_config = chttp_application_config_default();
  app_config.http.host = runtime->host;
  app_config.http.port = config->port;
  app_config.http.enable_http2 = 1;
  app_config.http.tls = &runtime->server_tls;
  app_config.http.network.tls_io_buffer_bytes = 65536u;
  app_config.http.network.tls_handshake_timeout_ms = 5000u;
  if (app_config.http.route_capacity < 64u)
    app_config.http.route_capacity = 64u;
  if (app_config.http.max_request_body_bytes < MESH_CONTROL_MAX_FRAME_SIZE_V1)
    app_config.http.max_request_body_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  if (app_config.http.max_response_body_bytes < MESH_CONTROL_MAX_FRAME_SIZE_V1)
    app_config.http.max_response_body_bytes = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  if (app_config.http.network.max_send_bytes <
      MESH_CONTROL_MAX_FRAME_SIZE_V1 + 16384u)
    app_config.http.network.max_send_bytes =
        MESH_CONTROL_MAX_FRAME_SIZE_V1 + 16384u;
  if (app_config.http.h2_output_buffer_bytes < 32768u)
    app_config.http.h2_output_buffer_bytes = 32768u;
  if (app_config.workers.retained_bytes <
      (size_t)MESH_CONTROL_MAX_FRAME_SIZE_V1 * 4u)
    app_config.workers.retained_bytes =
        (size_t)MESH_CONTROL_MAX_FRAME_SIZE_V1 * 4u;
  if (app_config.workers.reply_bytes <
      (size_t)MESH_CONTROL_MAX_FRAME_SIZE_V1 * 4u)
    app_config.workers.reply_bytes =
        (size_t)MESH_CONTROL_MAX_FRAME_SIZE_V1 * 4u;
  app_config.components = runtime->components;
  app_config.component_count = runtime->component_count;
  app_config.controllers = runtime->controllers;
  app_config.controller_count = runtime->controller_count;

  {
    int init_rc = chttp_application_init(&runtime->app, &app_config);
    int start_rc = (init_rc == SALTS_OK)
                       ? chttp_application_start(&runtime->app)
                       : init_rc;
    int port_rc = (start_rc == SALTS_OK)
                      ? chttp_application_port(&runtime->app,
                                               &runtime->bound_port)
                      : start_rc;
    if (init_rc != SALTS_OK || start_rc != SALTS_OK || port_rc != SALTS_OK ||
        runtime->bound_port == 0u) {
      TLOG_WARNF(
          "chttp_application startup failed (init={}, start={}, port={}, "
          "bound_port={})",
          init_rc, start_rc, port_rc, (int)runtime->bound_port);
      result = MESH_CONTROL_INVALID_STATE;
      goto failed;
    }
  }
  runtime->app_started = 1u;
  runtime->initialized = 1u;
  *out_recovered_claims = recovered_claims;
  return MESH_CONTROL_OK;

failed:
  if (runtime->iris_started)
    (void)mesh_control_controller_iris_close_v1(&runtime->iris);
  if (runtime->app.impl) {
    uint32_t close_timeout =
        runtime->shutdown_drain_timeout_ms > UINT32_MAX
            ? UINT32_MAX
            : (uint32_t)runtime->shutdown_drain_timeout_ms;
    if (close_timeout == 0u) close_timeout = 2000u;
    (void)chttp_application_close(&runtime->app, close_timeout);
  }
  if (runtime->session_started)
    (void)mesh_control_controller_session_shutdown_v1(&runtime->session);
  destroy_members(runtime);
  memset(runtime, 0, sizeof(*runtime));
  return result;
}

mesh_control_result_t mesh_control_controller_runtime_poll_v1(
    mesh_control_controller_runtime_v1_t *runtime, size_t *out_progress) {
  if (!runtime || !runtime->initialized || runtime->stopped || !out_progress)
    return MESH_CONTROL_INVALID_ARG;
  *out_progress = 0u;
  return mesh_control_controller_iris_poll_v1(&runtime->iris, out_progress);
}

mesh_control_result_t mesh_control_controller_runtime_try_submit_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_durable_outbox_message_v1_t *message,
    uint64_t *out_request_token) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_try_submit_v1(
      &runtime->session, message, out_request_token);
}

mesh_control_result_t mesh_control_controller_runtime_try_author_intent_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_intent_author_request_v1_t *request,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
    uint64_t *out_request_token) {
  mesh_control_durable_outbox_message_v1_t message;
  uint8_t *frame;
  size_t frame_size = 0u;
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized || runtime->stopped || !request ||
      !private_key || !out_request_token)
    return MESH_CONTROL_INVALID_ARG;
  frame = (uint8_t *)malloc(MESH_CONTROL_MAX_FRAME_SIZE_V1);
  if (!frame) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  result = mesh_control_intent_author_build_v1(
      request, private_key, frame, MESH_CONTROL_MAX_FRAME_SIZE_V1, &frame_size);
  if (result != MESH_CONTROL_OK) {
    mesh_mgmt_crypto_wipe(frame, MESH_CONTROL_MAX_FRAME_SIZE_V1);
    free(frame);
    return result;
  }
  memset(&message, 0, sizeof(message));
  memcpy(message.target_node_id, request->target_node_id,
         sizeof(message.target_node_id));
  memcpy(message.message_id, request->message_id, sizeof(message.message_id));
  memcpy(message.request_id, request->request_id, sizeof(message.request_id));
  message.sequence = request->sequence;
  message.payload = frame;
  message.payload_size = frame_size;
  message.created_at_ms = request->issued_at_ms;
  result = mesh_control_controller_runtime_try_submit_v1(runtime, &message,
                                                         out_request_token);
  mesh_mgmt_crypto_wipe(frame, MESH_CONTROL_MAX_FRAME_SIZE_V1);
  free(frame);
  return result;
}

mesh_control_result_t mesh_control_controller_runtime_try_take_submit_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    mesh_control_controller_submit_completion_v1_t *out_completion) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_try_take_submit_v1(&runtime->session,
                                                            out_completion);
}

mesh_control_result_t mesh_control_controller_runtime_target_active_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE]) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_target_active_v1(&runtime->session,
                                                          node_id);
}

mesh_control_result_t
mesh_control_controller_runtime_try_take_durable_receipt_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    mesh_control_controller_durable_receipt_v1_t *out_receipt) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_try_take_durable_receipt_v1(
      &runtime->session, out_receipt);
}

mesh_control_result_t mesh_control_controller_runtime_accept_durable_receipt_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_durable_receipt_v1_t *receipt) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_accept_durable_receipt_v1(
      &runtime->session, receipt);
}

mesh_control_result_t mesh_control_controller_runtime_reject_durable_receipt_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_durable_receipt_v1_t *receipt,
    mesh_control_result_t reject_status) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_reject_durable_receipt_v1(
      &runtime->session, receipt, reject_status);
}

mesh_control_result_t
mesh_control_controller_runtime_try_take_durable_observation_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    mesh_control_controller_durable_observation_v1_t *out_observation) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_try_take_durable_observation_v1(
      &runtime->session, out_observation);
}

mesh_control_result_t
mesh_control_controller_runtime_accept_durable_observation_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_durable_observation_v1_t *observation) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_accept_durable_observation_v1(
      &runtime->session, observation);
}

mesh_control_result_t
mesh_control_controller_runtime_reject_durable_observation_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_durable_observation_v1_t *observation,
    mesh_control_result_t reject_status) {
  if (!runtime || !runtime->initialized || runtime->stopped)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_controller_session_reject_durable_observation_v1(
      &runtime->session, observation, reject_status);
}

mesh_control_result_t mesh_control_controller_runtime_close_ingress_v1(
    mesh_control_controller_runtime_v1_t *runtime) {
  if (!runtime || !runtime->initialized) return MESH_CONTROL_INVALID_ARG;
  if (runtime->stopped) return MESH_CONTROL_OK;
  if (runtime->iris_started)
    return mesh_control_controller_iris_close_v1(&runtime->iris);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_runtime_rotate_identity_v1(
    mesh_control_controller_runtime_v1_t *runtime,
    const mesh_control_controller_runtime_identity_config_v1_t *config) {
  mesh_certificate_lifecycle_v1_t candidate;
  mesh_certificate_lifecycle_v1_t previous;
  mesh_control_controller_identity_entry_v1_t entry;
  size_t index;
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized || runtime->stopped ||
      !identity_config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  for (index = 0u; index < runtime->identity_count; ++index)
    if (mesh_mgmt_crypto_equal_32(runtime->identities.entries[index].node_id,
                                  config->node_id))
      break;
  if (index == runtime->identity_count ||
      config->identity_policy_generation <=
          runtime->identities.entries[index].identity_policy_generation)
    return index == runtime->identity_count ? MESH_CONTROL_EMPTY
                                            : MESH_CONTROL_STALE_EPOCH;
  memset(&candidate, 0, sizeof(candidate));
  result = mesh_certificate_lifecycle_init_v1(&candidate, &config->certificate);
  if (result != MESH_CONTROL_OK) return result;
  previous = runtime->client_certificates[index];
  runtime->client_certificates[index] = candidate;
  memset(&entry, 0, sizeof(entry));
  memcpy(entry.node_id, config->node_id, sizeof(entry.node_id));
  memcpy(entry.management_public_key, config->management_public_key,
         sizeof(entry.management_public_key));
  entry.certificate = &runtime->client_certificates[index];
  entry.identity_policy_generation = config->identity_policy_generation;
  result = mesh_control_controller_identity_registry_put_v1(
      &runtime->identities, &entry);
  if (result != MESH_CONTROL_OK) {
    runtime->client_certificates[index] = previous;
    mesh_certificate_lifecycle_destroy_v1(&candidate);
    return result;
  }
  mesh_certificate_lifecycle_destroy_v1(&previous);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_controller_runtime_stop_v1(
    mesh_control_controller_runtime_v1_t *runtime) {
  mesh_control_controller_session_stats_v1_t stats;
  uint64_t started_at_ms;
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized) return MESH_CONTROL_INVALID_ARG;
  if (runtime->stopped) return MESH_CONTROL_OK;
  if (runtime->iris_started)
    (void)mesh_control_controller_iris_close_v1(&runtime->iris);
  started_at_ms = monotonic_ms();
  if (runtime->app.impl) {
    uint32_t close_timeout =
        runtime->shutdown_drain_timeout_ms > UINT32_MAX
            ? UINT32_MAX
            : (uint32_t)runtime->shutdown_drain_timeout_ms;
    int close_rc = chttp_application_close(&runtime->app, close_timeout);
    if (close_rc != SALTS_OK && runtime->app.impl != NULL)
      return close_rc == SALTS_ETIMEDOUT ? MESH_CONTROL_TIMEOUT
                                         : MESH_CONTROL_INVALID_STATE;
    runtime->app_started = 0u;
  }
  for (;;) {
    size_t progress = 0u;
    (void)mesh_control_controller_iris_poll_v1(&runtime->iris, &progress);
    result = mesh_control_controller_session_get_stats_v1(&runtime->session,
                                                          &stats);
    if (result != MESH_CONTROL_OK) return result;
    if (stats.response_ready)
      (void)mesh_control_controller_session_abandon_response_v1(
          &runtime->session);
    if (runtime->session.submit_completion_ready) {
      mesh_control_controller_submit_completion_v1_t completion;
      (void)mesh_control_controller_session_try_take_submit_v1(
          &runtime->session, &completion);
    }
    if (runtime->session.durable_receipt_ready)
      (void)mesh_control_controller_session_abandon_durable_receipt_v1(
          &runtime->session);
    if (runtime->session.durable_observation_ready)
      (void)mesh_control_controller_session_abandon_durable_observation_v1(
          &runtime->session);
    if (atomic_load_explicit(&runtime->iris.active_callbacks,
                             memory_order_acquire) == 0u &&
        !stats.persistence_busy && !runtime->session.pending_operation &&
        !runtime->session.response_ready &&
        !runtime->session.submit_completion_ready &&
        !runtime->session.durable_receipt_ready &&
        !runtime->session.awaiting_receipt_acceptance &&
        !runtime->session.durable_observation_ready &&
        !runtime->session.awaiting_observation_acceptance)
      break;
    if (monotonic_ms() - started_at_ms >= runtime->shutdown_drain_timeout_ms)
      return MESH_CONTROL_TIMEOUT;
    sleep_ms(1u);
  }
  result = mesh_control_controller_session_shutdown_v1(&runtime->session);
  if (result != MESH_CONTROL_OK) return result;
  runtime->stopped = 1u;
  return MESH_CONTROL_OK;
}

void mesh_control_controller_runtime_destroy_v1(
    mesh_control_controller_runtime_v1_t *runtime) {
  if (!runtime || (runtime->initialized && !runtime->stopped)) return;
  destroy_members(runtime);
  memset(runtime, 0, sizeof(*runtime));
}
