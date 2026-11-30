#include "mesh_mgmt_agent_runtime_internal.h"
#include "mesh_protocol_attachment.h"
#include "mesh_mgmt_p2p_adapter.h"
#include <string.h>

/* Adapt MMP to the generic Mesh protocol registration. The core does not
 * include this router or interpret any management payload. */
static int start_router(void *context) {
  return mesh_mgmt_agent_router_start_embedded_v1(context)==MESH_MGMT_AGENT_ROUTER_OK
      ? MESH_OK : MESH_ERR_BUSY;
}
static int stop_router(void *context) {
  return mesh_mgmt_agent_router_stop_v1(context)==MESH_MGMT_AGENT_ROUTER_OK
      ? MESH_OK : MESH_ERR_BUSY;
}
static int router_connected(void *context,p2p_peer_t *peer) {
  const mesh_mgmt_agent_router_result_t rc=
      mesh_mgmt_agent_router_offer_peer_connected_v1(context,peer);
  return rc==MESH_MGMT_AGENT_ROUTER_DUPLICATE_PEER ? MESH_OK : (int)rc;
}
static void router_disconnected(void *context,p2p_peer_t *peer) {
  (void)mesh_mgmt_agent_router_offer_peer_disconnected_v1(context,peer);
}
static int router_message(void *context,p2p_node_t *node,p2p_peer_t *peer,
                          const void *bytes,size_t length) {
  return (int)mesh_mgmt_agent_router_offer_message_v1(context,node,peer,bytes,length);
}

static mesh_mgmt_agent_router_result_t router_attach(struct mesh_network_s *mesh,
    mesh_mgmt_agent_router_v1_t *router) {
  if (!mesh || !router) return MESH_MGMT_AGENT_ROUTER_INVALID_ARG;
  if (router->node!=mesh_protocol_borrow_p2p_node_v1(mesh) ||
      router->state!=MESH_MGMT_AGENT_ROUTER_READY)
    return MESH_MGMT_AGENT_ROUTER_INVALID_STATE;
  mesh_protocol_attachment_v1_t protocol={
      .context=router,.start=start_router,.stop=stop_router,
      .on_peer_connected=router_connected,.on_peer_disconnected=router_disconnected,
      .on_message=router_message};
  memcpy(protocol.prefix,MESH_MGMT_P2P_MAGIC,sizeof(protocol.prefix));
  const int rc=mesh_protocol_attach_v1(mesh,&protocol);
  if (rc==MESH_OK) return MESH_MGMT_AGENT_ROUTER_OK;
  if (rc==MESH_ERR_RESOURCE_EXHAUSTED) return MESH_MGMT_AGENT_ROUTER_RESOURCE_EXHAUSTED;
  return MESH_MGMT_AGENT_ROUTER_INVALID_STATE;
}
static mesh_mgmt_agent_router_result_t router_detach(struct mesh_network_s *mesh,
    mesh_mgmt_agent_router_v1_t *router) {
  if (!mesh || !router) return MESH_MGMT_AGENT_ROUTER_INVALID_ARG;
  return mesh_protocol_detach_v1(mesh,router)==MESH_OK
      ? MESH_MGMT_AGENT_ROUTER_OK : MESH_MGMT_AGENT_ROUTER_INVALID_STATE;
}

/* Keep references to the full mesh out of the dedicated composition object. */
mesh_mgmt_agent_runtime_result_t mesh_mgmt_agent_runtime_init_v1(
    mesh_mgmt_agent_runtime_v1_t *runtime,
    const mesh_mgmt_agent_runtime_config_v1_t *config) {
  static const mesh_mgmt_agent_mesh_ops_t ops = {
      router_attach, router_detach};
  mesh_mgmt_agent_mesh_binding_t binding = {0};
  p2p_runtime_config_v2_t p2p_config;
  int result;

  if (!runtime || !config)
    return MESH_MGMT_AGENT_RUNTIME_INVALID_ARG;
  if (config->shared_mesh) {
    binding.node = mesh_protocol_borrow_p2p_node_v1(config->shared_mesh);
    binding.ops = &ops;
    return mesh_mgmt_agent_runtime_init_bound(runtime, config, NULL, &binding);
  }
  if (config->listen_port == 0u)
    return MESH_MGMT_AGENT_RUNTIME_INVALID_ARG;
  result = p2p_runtime_config_v2_init(&p2p_config);
  if (result != P2P_OK) {
    runtime->last_p2p_result = result;
    return MESH_MGMT_AGENT_RUNTIME_P2P_FAILED;
  }
  return mesh_mgmt_agent_runtime_init_v2(runtime, config, &p2p_config);
}
