#include "mesh_service_control_runtime.h"
#include <core/clock.h>
#include <string.h>

static int request_prepare(void *context,const mesh_mgmt_dispatcher_v1_t *dispatcher,
                           const uint8_t *frame,size_t length) {
  mesh_service_control_request_v1_t *r=context;
  const mesh_mgmt_peer_signer_config_v1_t *signer=r->runtime->router.signer_template;
  /* The signer may cross a clock tick while building the actual envelope.
   * Validate at the post-build signer clock, while preserving the original
   * monotonic request start for ticket lifetime. */
  uint64_t wall=signer->now_ms?signer->now_ms(signer->callback_context):realtime_ms();
  if(!wall || wall<r->realtime_ms) {
    r->last_ticket_result=MESH_STREAM_MGMT_TICKET_EXPIRED;
    return -1;
  }
  r->last_ticket_result=mesh_stream_mgmt_ticket_prepare_pending_v1(
      dispatcher,frame,length,signer->hello.managed_node_id,signer->hello.management_key,
      &r->authority,wall,r->monotonic_ms,&r->pending);
  return r->last_ticket_result==MESH_STREAM_MGMT_TICKET_OK ? 0 : -1;
}

static void request_terminal(void *context,uint64_t ticket,int status) {
  mesh_service_control_request_v1_t *r=context;
  r->native_ticket=ticket;
  r->native_status=status;
  r->native_pending=0u;
  if(status!=P2P_OK) {
    memset(&r->pending,0,sizeof(r->pending));
    memset(&r->delivery,0,sizeof(r->delivery));
    r->received=0u;
    r->state=MESH_SERVICE_REQUEST_FAILED;
  } else if(r->received) r->state=MESH_SERVICE_REQUEST_READY;
}

mesh_mgmt_agent_runtime_result_t mesh_service_control_request_start_v1(
    mesh_service_control_request_v1_t *r,mesh_mgmt_agent_runtime_v1_t *runtime,
    const mesh_service_authorizer_v1_t *authority,const uint8_t target[32],
    const mesh_stream_mgmt_ticket_request_v1_t *message,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms) {
  if(!r || !runtime || !authority || !authority->authorize || !target || !message ||
     !now_realtime_ms || !now_monotonic_ms) return MESH_MGMT_AGENT_RUNTIME_INVALID_ARG;
  if(r->state!=MESH_SERVICE_REQUEST_EMPTY) return MESH_MGMT_AGENT_RUNTIME_INVALID_STATE;
  uint8_t payload[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE];
  size_t length=0u;
  r->last_ticket_result=mesh_stream_mgmt_ticket_request_encode_v1(message,payload,sizeof(payload),&length);
  if(r->last_ticket_result!=MESH_STREAM_MGMT_TICKET_OK) return MESH_MGMT_AGENT_RUNTIME_INVALID_ARG;
  r->runtime=runtime;
  r->authority=*authority;
  r->realtime_ms=now_realtime_ms;
  r->monotonic_ms=now_monotonic_ms;
  r->state=MESH_SERVICE_REQUEST_WAITING;
  r->native_pending=1u;
  mesh_mgmt_agent_runtime_result_t rc=mesh_mgmt_agent_runtime_send_service_control_terminal_v1(
      runtime,MESH_MGMT_KIND_STREAM_TICKET_REQUEST,target,NULL,payload,length,
      request_prepare,r,request_terminal,r,&r->native_ticket);
  if(rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
    memset(&r->pending,0,sizeof(r->pending));
    r->native_pending=0u;
    r->state=MESH_SERVICE_REQUEST_FAILED;
  }
  return rc;
}

mesh_stream_mgmt_ticket_result_t mesh_service_control_request_receive_v1(
    mesh_service_control_request_v1_t *r,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,uint64_t now_realtime_ms,uint64_t now_monotonic_ms) {
  if(!r || !peer || !event || !r->runtime) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  if(r->state!=MESH_SERVICE_REQUEST_WAITING || r->received)
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  const mesh_mgmt_dispatcher_v1_t *dispatcher=mesh_mgmt_agent_router_event_dispatcher_v1(
      &r->runtime->router,peer,event);
  if(!dispatcher) return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  r->last_ticket_result=mesh_stream_mgmt_ticket_accept_from_event_v1(
      dispatcher,event,&r->pending,&r->authority,now_realtime_ms,now_monotonic_ms,&r->delivery);
  if(r->last_ticket_result!=MESH_STREAM_MGMT_TICKET_OK) return r->last_ticket_result;
  r->received=1u;
  if(!r->native_pending) r->state=MESH_SERVICE_REQUEST_READY;
  return MESH_STREAM_MGMT_TICKET_OK;
}

mesh_stream_mgmt_ticket_result_t mesh_service_control_request_take_v1(
    mesh_service_control_request_v1_t *r,uint64_t now,mesh_stream_bind_requester_ticket_v1_t *out) {
  if(!out) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(out,0,sizeof(*out));
  if(!r || r->state!=MESH_SERVICE_REQUEST_READY || r->native_pending)
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  mesh_stream_bind_result_t checked=mesh_stream_bind_requester_ticket_accept_v1(
      &r->delivery.ticket,&r->authority,r->delivery.authorization_generation,
      r->delivery.request_started_ms,now,out);
  memset(r,0,sizeof(*r));
  if(checked==MESH_STREAM_BIND_OK) return MESH_STREAM_MGMT_TICKET_OK;
  return checked==MESH_STREAM_BIND_EXPIRED ? MESH_STREAM_MGMT_TICKET_EXPIRED :
      MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
}

int mesh_service_control_request_cancel_v1(mesh_service_control_request_v1_t *r) {
  if(!r) return MESH_ERR_INVALID_ARG;
  if(r->native_pending) return MESH_ERR_BUSY;
  memset(r,0,sizeof(*r));
  return MESH_OK;
}

mesh_stream_mgmt_ticket_result_t mesh_service_control_reply_prepare_v1(
    mesh_service_control_reply_v1_t *r,mesh_mgmt_agent_runtime_v1_t *runtime,
    mesh_stream_bind_store_v1_t *store,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,uint64_t now_realtime_ms,uint64_t now_monotonic_ms) {
  if(!r || !runtime || !store || !peer || !event || !now_realtime_ms || !now_monotonic_ms)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  if(r->state!=MESH_SERVICE_REPLY_EMPTY) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  const mesh_mgmt_dispatcher_v1_t *dispatcher=mesh_mgmt_agent_router_event_dispatcher_v1(
      &runtime->router,peer,event);
  if(!dispatcher) return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  const mesh_mgmt_peer_signer_config_v1_t *signer=runtime->router.signer_template;
  mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_issue_from_event_v1(
      store,dispatcher,event,signer->hello.managed_node_id,signer->hello.management_key,
      now_realtime_ms,now_monotonic_ms,r->payload,sizeof(r->payload),&r->payload_len,&r->ticket);
  if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
  r->runtime=runtime;
  r->store=store;
  memcpy(r->target,event->envelope.header.origin_node_id,sizeof(r->target));
  memcpy(r->connection_id,dispatcher->session.config.connection_id,sizeof(r->connection_id));
  r->state=MESH_SERVICE_REPLY_QUEUED;
  return MESH_STREAM_MGMT_TICKET_OK;
}

static int reply_prepare(void *context,const mesh_mgmt_dispatcher_v1_t *dispatcher,
                         const uint8_t *frame,size_t length) {
  mesh_service_control_reply_v1_t *r=context;
  (void)dispatcher;(void)frame;(void)length;
  return mesh_stream_bind_ticket_issued_v1(r->store,&r->ticket,r->monotonic_ms) ? 0 : -1;
}
static void reply_terminal(void *context,uint64_t ticket,int status) {
  mesh_service_control_reply_v1_t *r=context;
  r->native_ticket=ticket;
  r->native_status=status;
  if(status!=P2P_OK)
    (void)mesh_stream_bind_ticket_invalidate_v1(r->store,r->ticket.ticket_id,monotonic_ms());
  r->state=MESH_SERVICE_REPLY_SETTLED;
}

mesh_mgmt_agent_runtime_result_t mesh_service_control_reply_send_v1(
    mesh_service_control_reply_v1_t *r,uint64_t now) {
  if(!r || !now) return MESH_MGMT_AGENT_RUNTIME_INVALID_ARG;
  if(r->state!=MESH_SERVICE_REPLY_QUEUED) return MESH_MGMT_AGENT_RUNTIME_INVALID_STATE;
  r->monotonic_ms=now;
  r->state=MESH_SERVICE_REPLY_SENDING;
  mesh_mgmt_agent_runtime_result_t rc=mesh_mgmt_agent_runtime_send_service_control_terminal_v1(
      r->runtime,MESH_MGMT_KIND_STREAM_TICKET_ISSUED,r->target,r->connection_id,
      r->payload,r->payload_len,reply_prepare,r,reply_terminal,r,&r->native_ticket);
  if(rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
    (void)mesh_stream_bind_ticket_invalidate_v1(r->store,r->ticket.ticket_id,now);
    r->native_status=P2P_ERR_INVALID_STATE;
    r->state=MESH_SERVICE_REPLY_SETTLED;
  }
  return rc;
}
int mesh_service_control_reply_reset_v1(mesh_service_control_reply_v1_t *r,uint64_t now) {
  if(!r || !now) return MESH_ERR_INVALID_ARG;
  if(r->state==MESH_SERVICE_REPLY_SENDING) return MESH_ERR_BUSY;
  if(r->state==MESH_SERVICE_REPLY_QUEUED)
    (void)mesh_stream_bind_ticket_invalidate_v1(r->store,r->ticket.ticket_id,now);
  memset(r,0,sizeof(*r));
  return MESH_OK;
}
