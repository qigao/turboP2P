#include "mesh_control_agent_runtime.h"
#include <string.h>

mesh_control_result_t mesh_control_agent_runtime_stop_v1(mesh_control_agent_runtime_v1_t *runtime) {
  if (!runtime) return MESH_CONTROL_INVALID_ARG;
  runtime->stopping=1u;
  if (runtime->service.initialized) {
    mesh_control_result_t result=mesh_control_agent_service_close_v1(&runtime->service);
    if (result!=MESH_CONTROL_OK) return result;
    mesh_control_agent_service_destroy_v1(&runtime->service);
  }
  if (runtime->http_client.http.impl || runtime->http_client.tls.impl) {
    mesh_control_result_t result=mesh_control_agent_http_client_destroy_v1(&runtime->http_client);
    if (result!=MESH_CONTROL_OK) return result;
  }
  if (runtime->agent.running) {
    mesh_control_result_t result=mesh_control_agent_stop_v1(&runtime->agent);
    if (result!=MESH_CONTROL_OK) return result;
  }
  mesh_mgmt_crypto_wipe(runtime,sizeof(*runtime));
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_runtime_init_v1(
    mesh_control_agent_runtime_v1_t *runtime,const mesh_control_agent_runtime_config_v1_t *config) {
  if (!runtime || runtime->initialized || runtime->stopping || runtime->agent.running ||
      runtime->http_client.http.impl || runtime->http_client.tls.impl ||
      !config || !config->identity.management_private_key ||
      !mesh_mgmt_crypto_equal_32(config->identity.node_id,config->local_agent.owner.node_id))
    return MESH_CONTROL_INVALID_ARG;
  uint8_t derived[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  if (mesh_mgmt_ed25519_public_from_private(config->identity.management_private_key,derived)
          != MESH_MGMT_CRYPTO_OK ||
      !mesh_mgmt_crypto_equal_32(derived,config->identity.management_public_key))
    return MESH_CONTROL_UNAUTHORIZED;
  memcpy(runtime->management_private_key,config->identity.management_private_key,
         sizeof(runtime->management_private_key));
  mesh_control_agent_service_config_v1_t identity=config->identity;
  identity.management_private_key=runtime->management_private_key;
  mesh_control_result_t result=mesh_control_agent_start_v1(&runtime->agent,&config->local_agent);
  if (result==MESH_CONTROL_OK)
    result=mesh_control_agent_http_client_init_v1(&runtime->http_client,&config->http);
  if (result==MESH_CONTROL_OK)
    result=mesh_control_agent_service_init_http_v1(&runtime->service,&runtime->agent,
                                                   &runtime->http_client,&identity);
  if (result!=MESH_CONTROL_OK) {
    mesh_control_result_t closed=mesh_control_agent_runtime_stop_v1(runtime);
    return closed==MESH_CONTROL_OK ? result : closed;
  }
  runtime->initialized=1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_agent_runtime_poll_v1(
    mesh_control_agent_runtime_v1_t *runtime,size_t *out_progress) {
  if (!runtime || !runtime->initialized || runtime->stopping || !out_progress)
    return MESH_CONTROL_INVALID_ARG;
  return mesh_control_agent_service_poll_v1(&runtime->service,out_progress);
}
