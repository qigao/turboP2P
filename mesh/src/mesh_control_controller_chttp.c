#include "mesh_control_controller_chttp.h"
#include "mesh_control_agent_http_client.h"
#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <threads/threads.h>
#include <stdlib.h>
#include <string.h>

typedef struct MeshControllerBean {
  int initialized;
  mesh_control_controller_chttp_config_v1_t config;
  mesh_control_controller_session_v1_t session;
  uint8_t response[MESH_CONTROL_MAX_FRAME_SIZE_V1];
} MeshControllerBean;
cmeta_reflect_data(MeshControllerBean, "turbop2p.MeshControllerBean",
                   cmeta_field(int, initialized));
cmeta_component_empty(MeshControllerComponent);

static void bean_destroy(void *context, void *object) {
  MeshControllerBean *bean = object;
  (void)context;
  /* App closed admission and drained its workers before this release.
   * The durable worker joins any accepted mutation before releasing its lock. */
  mesh_control_controller_session_destroy_v1(&bean->session);
  mesh_mgmt_crypto_wipe(bean, sizeof(*bean));
  free(bean);
}
static const cmeta_object_lifecycle lifecycle = {
  sizeof(lifecycle), NULL, NULL, NULL, bean_destroy
};

static cmeta_status bean_create(void *context, const cmeta_data_desc *data,
    const void *config, const salts_configurator_dependency *deps, size_t count,
    cmeta_object_ref *out) {
  const mesh_control_controller_chttp_config_v1_t *source = context;
  size_t recovered = 0;
  (void)data; (void)config; (void)deps;
  if (count || !source) return CMETA_INVALID_ARGUMENT;
  MeshControllerBean *bean = calloc(1u, sizeof(*bean));
  if (!bean) return CMETA_OUT_OF_MEMORY;
  bean->config = *source;
  if (mesh_control_controller_session_init_v1(&bean->session, &source->session,
                                             &recovered) != MESH_CONTROL_OK) {
    free(bean);
    return CMETA_CALLBACK_ERROR;
  }
  bean->initialized = 1;
  cmeta_status status = cmeta_object_borrow(out, bean, cmeta_reflected_data(MeshControllerBean), NULL);
  if (status == CMETA_OK) status = cmeta_object_take(out, &lifecycle);
  if (status != CMETA_OK) {
    (void)cmeta_object_release(out);
    bean_destroy(NULL, bean);
  }
  return status;
}

static int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c-'0';
  if (c >= 'a' && c <= 'f') return c-'a'+10;
  return -1;
}
static int verified_digest(const char *value, uint8_t out[MESH_CONTROL_DIGEST_SIZE]) {
  /* CHttp forwards CNet's verified leaf digest: lowercase hex, no prefix. */
  if (!value || strlen(value) != 2u*MESH_CONTROL_DIGEST_SIZE) return 0;
  for (size_t i=0; i<MESH_CONTROL_DIGEST_SIZE; ++i) {
    int hi=hex_digit(value[2u*i]), lo=hex_digit(value[2u*i+1u]);
    if (hi < 0 || lo < 0) return 0;
    out[i]=(uint8_t)((hi<<4)|lo);
  }
  return 1;
}
static int reply_error(const chttp_invocation *inv, mesh_control_result_t status) {
  unsigned code=400u;
  const char *message="invalid control request";
  switch (status) {
    case MESH_CONTROL_UNAUTHORIZED: code=403u; message="unauthorized"; break;
    case MESH_CONTROL_CONFLICT:
    case MESH_CONTROL_STALE_EPOCH: code=409u; message="fenced or conflicting request"; break;
    case MESH_CONTROL_TIMEOUT: code=504u; message="persistence deadline"; break;
    case MESH_CONTROL_UNKNOWN_COMMIT: code=503u; message="UNKNOWN_COMMIT"; break;
    case MESH_CONTROL_RESOURCE_EXHAUSTED:
    case MESH_CONTROL_CLOSED:
    case MESH_CONTROL_INVALID_STATE:
    case MESH_CONTROL_PROVIDER_UNAVAILABLE: code=503u; message="controller unavailable"; break;
    default: break;
  }
  return chttp_invocation_respond(inv, code, "text/plain", message, strlen(message));
}
static int validate_request(const chttp_server_request_view *req, const char *type,
                            uint8_t digest[32]) {
  if (!req || req->http_major != 2u || req->method != CHTTP_METHOD_POST ||
      !verified_digest(req->peer_certificate_sha256, digest)) return 0;
  const char *header = chttp_server_request_header(req, "Content-Type");
  return header && !strcmp(header,type);
}
static mesh_control_result_t progress(MeshControllerBean *bean) {
  size_t progressed=0;
  return mesh_control_controller_session_poll_v1(&bean->session, &progressed);
}
static int ready(MeshControllerBean *bean) {
  return progress(bean) == MESH_CONTROL_OK && !bean->session.faulted &&
      !bean->session.pending_operation && !bean->session.response_ready &&
      !bean->session.submit_completion_ready;
}
static int expired(const chttp_invocation *inv, uint64_t start, uint32_t timeout) {
  bool cancelled=false;
  return chttp_invocation_cancelled(inv, &cancelled) != SALTS_OK || cancelled ||
         monotonic_ms()-start >= timeout;
}

CHTTP_ACTION(mesh_controller_sync_action);
int mesh_controller_sync_action(void *self, const chttp_invocation *inv) {
  MeshControllerBean *bean = self;
  const chttp_server_request_view *req = chttp_invocation_request(inv);
  uint8_t digest[32];
  size_t bytes=0;
  if (!validate_request(req, MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1, digest))
    return reply_error(inv,MESH_CONTROL_UNAUTHORIZED);
  if (!req->body || !req->body_size || req->body_size > sizeof(bean->response))
    return reply_error(inv,MESH_CONTROL_INVALID_ARG);
  if (!ready(bean)) return reply_error(inv,MESH_CONTROL_RESOURCE_EXHAUSTED);
  uint64_t now=bean->config.now_ms(bean->config.now_context);
  mesh_control_result_t result=mesh_control_controller_session_receive_v1(
      &bean->session,digest,req->body,req->body_size,now);
  if (result!=MESH_CONTROL_OK) return reply_error(inv,result);
  uint64_t start=monotonic_ms();
  for (;;) {
    if (expired(inv,start,bean->config.persistence_timeout_ms)) {
      (void)mesh_control_controller_session_abandon_response_v1(&bean->session);
      return reply_error(inv,MESH_CONTROL_TIMEOUT);
    }
    result=progress(bean);
    if (result!=MESH_CONTROL_OK) {
      (void)mesh_control_controller_session_abandon_response_v1(&bean->session);
      return reply_error(inv,result);
    }
    result=mesh_control_controller_session_try_take_response_v1(
        &bean->session,bean->response,sizeof(bean->response),&bytes);
    if (result!=MESH_CONTROL_EMPTY) break;
    sleep_ms(1u);
  }
  if (result!=MESH_CONTROL_OK) return reply_error(inv,result);
  return chttp_invocation_respond(inv,200u,MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1,
                                  bean->response,bytes);
}

CHTTP_ACTION(mesh_controller_submit_action);
int mesh_controller_submit_action(void *self, const chttp_invocation *inv) {
  MeshControllerBean *bean=self;
  const chttp_server_request_view *req=chttp_invocation_request(inv);
  uint8_t digest[32];
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t envelope;
  const uint8_t *body=NULL;
  size_t body_size=0;
  if (!bean->config.authorize_submit)
    return chttp_invocation_respond(inv,404u,"text/plain",NULL,0u);
  if (!validate_request(req,MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1,digest) ||
      !mesh_mgmt_crypto_equal_32(digest,bean->config.submit_certificate_sha256))
    return reply_error(inv,MESH_CONTROL_UNAUTHORIZED);
  if (!req->body || !req->body_size || req->body_size > sizeof(bean->response) ||
      mesh_mgmt_envelope_verify_v1(req->body,req->body_size,&verified)!=MESH_MGMT_ENVELOPE_OK ||
      verified.frame.kind!=MESH_MGMT_KIND_CONTROL_FRAME ||
      mesh_control_mmp_payload_decode_v1(&verified,&envelope,&body,&body_size)!=MESH_CONTROL_MMP_OK)
    return reply_error(inv,MESH_CONTROL_INVALID_ARG);
  uint64_t now=bean->config.now_ms(bean->config.now_context);
  if (!now) return reply_error(inv,MESH_CONTROL_INVALID_STATE);
  mesh_control_result_t result=bean->config.authorize_submit(
      bean->config.submit_context,&verified,&envelope,now);
  if (result!=MESH_CONTROL_OK) return reply_error(inv,result);
  if (!ready(bean)) return reply_error(inv,MESH_CONTROL_RESOURCE_EXHAUSTED);
  mesh_control_durable_outbox_message_v1_t message={0};
  memcpy(message.target_node_id,envelope.target_node_id,sizeof(message.target_node_id));
  memcpy(message.message_id,envelope.message_id,sizeof(message.message_id));
  memcpy(message.request_id,envelope.request_id,sizeof(message.request_id));
  message.sequence=envelope.sequence;
  message.payload=req->body; message.payload_size=req->body_size; message.created_at_ms=now;
  uint64_t token=0;
  result=mesh_control_controller_session_try_submit_v1(&bean->session,&message,&token);
  if (result!=MESH_CONTROL_OK) return reply_error(inv,result);
  uint64_t start=monotonic_ms();
  mesh_control_controller_submit_completion_v1_t completion;
  for (;;) {
    if (expired(inv,start,bean->config.persistence_timeout_ms) ||
        progress(bean)!=MESH_CONTROL_OK) {
      (void)mesh_control_controller_session_abandon_submit_v1(&bean->session,token);
      return reply_error(inv,MESH_CONTROL_UNKNOWN_COMMIT);
    }
    result=mesh_control_controller_session_try_take_submit_v1(&bean->session,&completion);
    if (result!=MESH_CONTROL_EMPTY) break;
    sleep_ms(1u);
  }
  if (result!=MESH_CONTROL_OK || completion.request_token!=token)
    return reply_error(inv,MESH_CONTROL_UNKNOWN_COMMIT);
  if (completion.store_result==MESH_CONTROL_DURABLE_OUTBOX_CONFLICT)
    return reply_error(inv,MESH_CONTROL_CONFLICT);
  if (completion.store_result==MESH_CONTROL_DURABLE_OUTBOX_RESOURCE_EXHAUSTED)
    return reply_error(inv,MESH_CONTROL_RESOURCE_EXHAUSTED);
  if (completion.store_result!=MESH_CONTROL_DURABLE_OUTBOX_OK)
    return reply_error(inv,MESH_CONTROL_UNKNOWN_COMMIT);
  return chttp_invocation_respond(inv,202u,"text/plain",NULL,0u);
}

int mesh_control_controller_chttp_start_v1(
    mesh_control_controller_chttp_v1_t *owner,
    const mesh_control_controller_chttp_config_v1_t *config) {
  static const char *const h2[]={"h2"};
  cnet_tls_server_config tls;
  if (!owner || owner->app.impl || !config || !config->host ||
      !config->now_ms || !config->persistence_timeout_ms ||
      config->persistence_timeout_ms > UINT32_MAX-2000u ||
      !config->tls || config->tls->size!=sizeof(tls) ||
      config->tls->client_auth!=CNET_TLS_CLIENT_AUTH_REQUIRED ||
      !config->tls->ca_file || !config->tls->cert_file || !config->tls->key_file)
    return SALTS_EINVAL;
  memset(owner,0,sizeof(*owner));
  owner->config=*config;
  owner->provider=(salts_configurator_provider_binding){
    sizeof(owner->provider),SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION,
    cmeta_component_meta(MeshControllerComponent),&owner->config,NULL,bean_create,NULL,NULL};
  owner->deployment=(salts_configurator_deployment){&owner->provider,NULL,NULL};
  owner->actions[0]=(chttp_action)CHTTP_POST(MESH_CONTROL_CONTROLLER_SYNC_PATH_V1,mesh_controller_sync_action);
  owner->actions[1]=(chttp_action)CHTTP_POST(MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1,mesh_controller_submit_action);
  owner->controller=(chttp_controller){.component_id="MeshControllerComponent",
    .receiver=cmeta_reflected_data(MeshControllerBean),.actions=owner->actions,.action_count=2u};
  chttp_application_config app=chttp_application_config_default();
  tls=*config->tls;
  tls.alpn_protocols=h2; tls.alpn_protocol_count=1u;
  app.http.host=config->host; app.http.port=config->port; app.http.tls=&tls;
  app.http.network.tls_io_buffer_bytes=CNET_TLS_MIN_IO_BUFFER_BYTES;
  app.http.network.tls_handshake_timeout_ms=5000u;
  app.http.network.read_timeout_ms=0u;
  app.http.network.max_send_bytes=128u*1024u;
  app.http.h2_input_buffer_bytes=128u*1024u;
  app.http.h2_output_buffer_bytes=128u*1024u;
  app.http.max_request_body_bytes=MESH_CONTROL_MAX_FRAME_SIZE_V1;
  app.http.max_response_body_bytes=MESH_CONTROL_MAX_FRAME_SIZE_V1;
  app.http.max_buffered_response_body_bytes=MESH_CONTROL_MAX_FRAME_SIZE_V1;
  app.workers.workers=1u; app.workers.capacity=4u;
  app.workers.retained_bytes=1024u*1024u;
  app.workers.reply_bytes=MESH_CONTROL_MAX_FRAME_SIZE_V1;
  app.deadlines.headers_ms=5000u; app.deadlines.body_ms=5000u;
  app.deadlines.handler_ms=config->persistence_timeout_ms+2000u;
  app.components=&owner->deployment; app.component_count=1u;
  app.dependency_capacity=1u;
  app.controllers=&owner->controller; app.controller_count=1u;
  int status=chttp_application_init(&owner->app,&app);
  if (status==SALTS_OK) status=chttp_application_start(&owner->app);
  /* On failure, the caller retains the owner and explicitly closes it. */
  return status;
}
int mesh_control_controller_chttp_port_v1(
    const mesh_control_controller_chttp_v1_t *owner,uint16_t *port) {
  return owner ? chttp_application_port(&owner->app,port) : SALTS_EINVAL;
}
int mesh_control_controller_chttp_close_v1(
    mesh_control_controller_chttp_v1_t *owner,uint32_t timeout_ms) {
  if (!owner) return SALTS_EINVAL;
  int status=owner->app.impl ? chttp_application_close(&owner->app,timeout_ms) : SALTS_OK;
  if (!owner->app.impl) memset(owner,0,sizeof(*owner));
  return status;
}
