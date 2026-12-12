#include "mesh_control_agent_runtime.h"

#include "mesh_mgmt_crypto.h"

#include <core/tlog.h>

#include <string.h>

static void service_thread_main(void *argument) {
  mesh_control_agent_runtime_v1_t *runtime =
      (mesh_control_agent_runtime_v1_t *)argument;
  mesh_control_result_t init_result;
  if (!runtime) return;

  init_result = mesh_control_agent_http_client_init_v1(
      &runtime->http_client, &runtime->init_http_config);
  if (init_result != MESH_CONTROL_OK) {
    TLOG_WARNF("mesh_control_agent_runtime: http client init failed (rc={})",
               (int)init_result);
    runtime->service_init_result = init_result;
    atomic_store_explicit(&runtime->service_init_done, true,
                          memory_order_release);
    return;
  }
  runtime->http_started = 1u;

  init_result = mesh_control_agent_service_init_http_v1(
      &runtime->service, &runtime->agent, &runtime->http_client,
      &runtime->init_identity);
  if (init_result != MESH_CONTROL_OK) {
    TLOG_WARNF("mesh_control_agent_runtime: service init failed (rc={})",
               (int)init_result);
    mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
    runtime->http_started = 0u;
    runtime->service_init_result = init_result;
    atomic_store_explicit(&runtime->service_init_done, true,
                          memory_order_release);
    return;
  }
  runtime->service_started = 1u;
  runtime->service_init_result = MESH_CONTROL_OK;
  atomic_store_explicit(&runtime->service_task_running, true,
                        memory_order_release);
  atomic_store_explicit(&runtime->service_init_done, true,
                        memory_order_release);

  while (atomic_load_explicit(&runtime->service_task_accepting,
                              memory_order_acquire)) {
    size_t progress = 0u;
    mesh_control_result_t result;
    if (atomic_load_explicit(&runtime->rotate_pending, memory_order_acquire)) {
      sync_mutex_lock(&runtime->service_mutex);
      if (runtime->pending_rotation) {
        mesh_control_result_t rot_rc =
            mesh_control_agent_service_rotate_certificate_v1(
                &runtime->service, &runtime->http_client,
                runtime->pending_rotation, &runtime->controller_tls_template);
        if (rot_rc == MESH_CONTROL_OK) {
          runtime->client_certificate = *runtime->pending_rotation;
          runtime->client_tls = runtime->controller_tls_template;
          runtime->client_tls.cert_file =
              runtime->client_certificate.current.certificate_file;
          runtime->client_tls.key_file =
              runtime->client_certificate.current.private_key_file;
        }
        runtime->rotate_result = rot_rc;
        runtime->pending_rotation = NULL;
      }
      atomic_store_explicit(&runtime->rotate_pending, false,
                            memory_order_release);
      sync_mutex_unlock(&runtime->service_mutex);
    }
    sync_mutex_lock(&runtime->service_mutex);
    result = mesh_control_agent_service_poll_v1(&runtime->service, &progress);
    runtime->service_task_progress += progress;
    if (result != MESH_CONTROL_OK &&
        result != MESH_CONTROL_PROVIDER_UNAVAILABLE &&
        result != MESH_CONTROL_STALE_EPOCH) {
      runtime->service_task_result = result;
      sync_mutex_unlock(&runtime->service_mutex);
      break;
    }
    sync_mutex_unlock(&runtime->service_mutex);
    sleep_ms(1u);
  }

  sync_mutex_lock(&runtime->service_mutex);
  if (runtime->service_started) {
    (void)mesh_control_agent_service_close_v1(&runtime->service);
    mesh_control_agent_service_destroy_v1(&runtime->service);
    runtime->service_started = 0u;
  }
  if (runtime->http_started) {
    (void)mesh_control_agent_http_client_close_v1(&runtime->http_client);
    mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
    runtime->http_started = 0u;
  }
  sync_mutex_unlock(&runtime->service_mutex);
  atomic_store_explicit(&runtime->service_task_running, false,
                        memory_order_release);
}

static int config_valid(const mesh_control_agent_runtime_config_v1_t *config) {
  return config && config->controller_client_ca_file &&
         config->controller_client_ca_file[0] != '\0' &&
         config->controller_sync_url && config->controller_timeout_ms != 0u &&
         config->server_certificate.role == MESH_CERTIFICATE_ROLE_SERVER_V1 &&
         config->client_certificate.role == MESH_CERTIFICATE_ROLE_CLIENT_V1 &&
         config->controller_tls.ca_file &&
         config->controller_tls.ca_file[0] != '\0' &&
         config->local_agent.durability_enabled == 1u &&
         config->identity.management_private_key;
}

static void reset_runtime(mesh_control_agent_runtime_v1_t *runtime) {
  if (runtime->mutex_initialized) {
    sync_mutex_destroy(&runtime->service_mutex);
    runtime->mutex_initialized = 0u;
  }
  mesh_certificate_lifecycle_destroy_v1(&runtime->client_certificate);
  mesh_certificate_lifecycle_destroy_v1(&runtime->server_certificate);
  mesh_mgmt_crypto_wipe(runtime->management_private_key,
                        sizeof(runtime->management_private_key));
  memset(runtime, 0, sizeof(*runtime));
}

mesh_control_result_t mesh_control_agent_runtime_init_v1(
    mesh_control_agent_runtime_v1_t *runtime,
    const mesh_control_agent_runtime_config_v1_t *config) {
  mesh_control_agent_config_v1_t agent_config;
  mesh_control_result_t result = MESH_CONTROL_INVALID_STATE;

  if (!runtime || runtime->initialized || !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  memset(runtime, 0, sizeof(*runtime));
  if (mesh_certificate_lifecycle_init_v1(
          &runtime->server_certificate, &config->server_certificate) !=
          MESH_CONTROL_OK ||
      mesh_certificate_lifecycle_init_v1(
          &runtime->client_certificate, &config->client_certificate) !=
          MESH_CONTROL_OK)
    goto failed;

  memcpy(runtime->management_private_key,
         config->identity.management_private_key,
         sizeof(runtime->management_private_key));
  memset(&runtime->server_tls, 0, sizeof(runtime->server_tls));
  runtime->server_tls.size = sizeof(runtime->server_tls);
  runtime->server_tls.cert_file =
      runtime->server_certificate.current.certificate_file;
  runtime->server_tls.key_file =
      runtime->server_certificate.current.private_key_file;
  runtime->server_tls.key_password = config->server_key_password;
  runtime->server_tls.ca_file = config->controller_client_ca_file;
  runtime->server_tls.client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED;
  runtime->server_tls.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;

  agent_config = config->local_agent;
  agent_config.tls = &runtime->server_tls;
  result = mesh_control_agent_start_v1(&runtime->agent, &agent_config);
  if (result != MESH_CONTROL_OK) {
    TLOG_WARNF("mesh_control_agent_runtime: local agent start failed (rc={})",
               (int)result);
    goto failed;
  }
  runtime->agent_started = 1u;

  runtime->controller_tls_template = config->controller_tls;
  runtime->controller_tls_template.size = sizeof(runtime->controller_tls_template);
  runtime->client_tls = runtime->controller_tls_template;
  runtime->client_tls.cert_file =
      runtime->client_certificate.current.certificate_file;
  runtime->client_tls.key_file =
      runtime->client_certificate.current.private_key_file;
  memset(&runtime->init_http_config, 0, sizeof(runtime->init_http_config));
  runtime->init_http_config.sync_url = config->controller_sync_url;
  runtime->init_http_config.tls = &runtime->client_tls;
  runtime->init_http_config.timeout_ms = config->controller_timeout_ms;

  runtime->init_identity = config->identity;
  runtime->init_identity.management_private_key = runtime->management_private_key;
  memcpy(runtime->init_identity.tls_certificate_sha256,
         runtime->client_certificate.current.certificate_sha256,
         sizeof(runtime->init_identity.tls_certificate_sha256));
  runtime->init_identity.certificate_serial =
      runtime->client_certificate.current.serial;
  runtime->init_identity.certificate_policy_generation =
      runtime->client_certificate.policy_generation;

  sync_mutex_init(&runtime->service_mutex);
  runtime->mutex_initialized = 1u;
  atomic_init(&runtime->service_task_running, false);
  atomic_init(&runtime->service_task_accepting, true);
  atomic_init(&runtime->service_init_done, false);
  atomic_init(&runtime->rotate_pending, false);
  runtime->service_init_result = MESH_CONTROL_INVALID_STATE;
  runtime->service_task_result = MESH_CONTROL_OK;
  if (sync_thread_create(&runtime->service_thread, service_thread_main,
                         runtime) != 0)
    goto failed;
  runtime->service_thread_started = 1u;
  while (!atomic_load_explicit(&runtime->service_init_done,
                               memory_order_acquire)) {
    sleep_ms(1u);
  }
  result = runtime->service_init_result;
  memset(&runtime->init_http_config, 0, sizeof(runtime->init_http_config));
  memset(&runtime->init_identity, 0, sizeof(runtime->init_identity));
  if (result != MESH_CONTROL_OK) goto failed;
  runtime->initialized = 1u;
  return MESH_CONTROL_OK;

failed:
  if (runtime->service_thread_started) {
    atomic_store_explicit(&runtime->service_task_accepting, false,
                          memory_order_release);
    (void)sync_thread_join(&runtime->service_thread);
    sync_thread_destroy(&runtime->service_thread);
    runtime->service_thread_started = 0u;
  }
  if (runtime->service_started)
    mesh_control_agent_service_destroy_v1(&runtime->service);
  if (runtime->http_started)
    mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
  if (runtime->agent_started)
    (void)mesh_control_agent_stop_v1(&runtime->agent);
  reset_runtime(runtime);
  return result;
}

mesh_control_result_t mesh_control_agent_runtime_poll_v1(
    mesh_control_agent_runtime_v1_t *runtime, size_t *out_progress) {
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized || runtime->stopped || !out_progress)
    return MESH_CONTROL_INVALID_ARG;
  sync_mutex_lock(&runtime->service_mutex);
  *out_progress = runtime->service_task_progress;
  runtime->service_task_progress = 0u;
  result = runtime->service_task_result;
  sync_mutex_unlock(&runtime->service_mutex);
  return result;
}

mesh_control_result_t mesh_control_agent_runtime_rotate_client_v1(
    mesh_control_agent_runtime_v1_t *runtime,
    const mesh_certificate_lifecycle_config_v1_t *config) {
  mesh_certificate_lifecycle_v1_t candidate;
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized || runtime->stopped || !config ||
      config->role != MESH_CERTIFICATE_ROLE_CLIENT_V1 ||
      config->policy_generation <=
          runtime->client_certificate.policy_generation)
    return MESH_CONTROL_INVALID_ARG;
  memset(&candidate, 0, sizeof(candidate));
  result = mesh_certificate_lifecycle_init_v1(&candidate, config);
  if (result != MESH_CONTROL_OK) return result;
  if (!atomic_load_explicit(&runtime->service_task_running,
                            memory_order_acquire)) {
    mesh_certificate_lifecycle_destroy_v1(&candidate);
    return MESH_CONTROL_INVALID_STATE;
  }
  sync_mutex_lock(&runtime->service_mutex);
  runtime->pending_rotation = &candidate;
  runtime->rotate_result = MESH_CONTROL_INVALID_STATE;
  atomic_store_explicit(&runtime->rotate_pending, true, memory_order_release);
  sync_mutex_unlock(&runtime->service_mutex);
  while (atomic_load_explicit(&runtime->rotate_pending, memory_order_acquire) &&
         atomic_load_explicit(&runtime->service_task_running,
                              memory_order_acquire)) {
    sleep_ms(1u);
  }
  sync_mutex_lock(&runtime->service_mutex);
  if (atomic_load_explicit(&runtime->rotate_pending, memory_order_acquire)) {
    runtime->pending_rotation = NULL;
    atomic_store_explicit(&runtime->rotate_pending, false,
                          memory_order_release);
    result = MESH_CONTROL_INVALID_STATE;
  } else {
    result = runtime->rotate_result;
  }
  sync_mutex_unlock(&runtime->service_mutex);
  if (result != MESH_CONTROL_OK) {
    mesh_certificate_lifecycle_destroy_v1(&candidate);
    return result;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_runtime_stop_v1(
    mesh_control_agent_runtime_v1_t *runtime) {
  mesh_control_result_t result;
  if (!runtime || !runtime->initialized)
    return MESH_CONTROL_INVALID_ARG;
  if (runtime->stopped) return MESH_CONTROL_OK;
  if (runtime->service_thread_started) {
    atomic_store_explicit(&runtime->service_task_accepting, false,
                          memory_order_release);
    (void)sync_thread_join(&runtime->service_thread);
    sync_thread_destroy(&runtime->service_thread);
    runtime->service_thread_started = 0u;
  }
  if (runtime->service_started) {
    result = mesh_control_agent_service_close_v1(&runtime->service);
    if (result != MESH_CONTROL_OK) return result;
    runtime->service_started = 0u;
  }
  if (runtime->http_started) {
    result = mesh_control_agent_http_client_close_v1(&runtime->http_client);
    if (result != MESH_CONTROL_OK) return result;
    mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
    runtime->http_started = 0u;
  }
  if (runtime->agent_started) {
    result = mesh_control_agent_stop_v1(&runtime->agent);
    if (result != MESH_CONTROL_OK) return result;
    runtime->agent_started = 0u;
  }
  runtime->stopped = 1u;
  return MESH_CONTROL_OK;
}

void mesh_control_agent_runtime_destroy_v1(
    mesh_control_agent_runtime_v1_t *runtime) {
  if (!runtime || (runtime->initialized && !runtime->stopped)) return;
  mesh_control_agent_service_destroy_v1(&runtime->service);
  mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
  reset_runtime(runtime);
}
