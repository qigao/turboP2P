#include <tinytest.h>
#include "mesh_stream_mgmt_ticket.h"
#include "mesh_mgmt_test_identity.h"
#include "mesh_test_service_scope.h"
#include "mesh_test_service_authority.h"
#include "mesh_service_control_runtime.h"
#include "mesh_service_stream_control.h"
#include "mesh_test_certified_fabric.h"
#include <core/clock.h>
#include <threads/threads.h>

#define TICKET_TTL 500u
#define REQUEST_CLOCK 9000000u
#define ISSUER_CLOCK 1200u

typedef struct {
  mesh_mgmt_p2p_peer_config_v1_t config;
  mesh_mgmt_peer_signer_v1_t signer;
  mesh_mgmt_dispatcher_v1_t dispatcher;
  runtime_callbacks_t callbacks;
  uint8_t transport_id[32];
} endpoint_t;

static void endpoint_init(endpoint_t *e,uint8_t node,uint8_t connection,uint8_t session,
                          const uint8_t key[32],uint64_t serial) {
  mesh_mgmt_dispatch_stage_t stage;
  memset(e,0,sizeof(*e));
  memset(e->transport_id,node,32);
  e->callbacks.next_message_byte=node;
  check_equal(prepare_runtime_config(&e->config,NULL,NULL,e->transport_id,key,node,
      connection,session,serial,&e->callbacks),0);
  e->config.signer.hello.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
  e->config.dispatch.session.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
  memset(e->config.signer.hello.channel_binding,0xb4,32);
  memcpy(e->config.dispatch.session.channel_binding,e->config.signer.hello.channel_binding,32);
  check_equal(mesh_mgmt_peer_signer_init_v1(&e->signer,&e->config.signer),MESH_MGMT_PEER_SIGNER_OK);
  check_equal(mesh_mgmt_dispatcher_init_v1(&e->dispatcher,&e->config.dispatch,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(mesh_mgmt_dispatcher_mark_hello_sent_v1(&e->dispatcher,&stage),MESH_MGMT_DISPATCH_OK);
}

static void establish(endpoint_t *a,endpoint_t *b) {
  const uint8_t *frame=NULL;
  size_t length=0;
  mesh_mgmt_dispatch_stage_t stage;
  mesh_mgmt_dispatch_event_v1_t to_a={0},to_b={0},event={0};
  check_equal(mesh_mgmt_peer_signer_build_hello_v1(&a->signer,&frame,&length),0);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&b->dispatcher,frame,length,a->transport_id,
      TEST_NOW_MS,&to_a,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(to_a.type,MESH_MGMT_DISPATCH_EVENT_HELLO_ACK_REQUIRED);
  check_equal(mesh_mgmt_peer_signer_build_hello_v1(&b->signer,&frame,&length),0);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&a->dispatcher,frame,length,b->transport_id,
      TEST_NOW_MS,&to_b,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(to_b.type,MESH_MGMT_DISPATCH_EVENT_HELLO_ACK_REQUIRED);
  check_equal(mesh_mgmt_peer_signer_build_ack_v1(&a->signer,&to_b.hello_ack,&frame,&length),0);
  check_equal(mesh_mgmt_dispatcher_mark_ack_sent_v1(&a->dispatcher,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&b->dispatcher,frame,length,a->transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(mesh_mgmt_peer_signer_build_ack_v1(&b->signer,&to_a.hello_ack,&frame,&length),0);
  check_equal(mesh_mgmt_dispatcher_mark_ack_sent_v1(&b->dispatcher,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&a->dispatcher,frame,length,b->transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(a->dispatcher.session.state,MESH_MGMT_SESSION_ESTABLISHED);
  check_equal(b->dispatcher.session.state,MESH_MGMT_SESSION_ESTABLISHED);
}

static void test_scoped_exchange(void) {
  static const uint8_t a_key[32]={1u},b_key[32]={2u};
  endpoint_t a,b;
  endpoint_init(&a,0x11u,0x21u,0x31u,a_key,11u);
  endpoint_init(&b,0x12u,0x22u,0x32u,b_key,12u);
  establish(&a,&b);
  mesh_stream_mgmt_ticket_request_v1_t request={0};
  request.stream_id[0]=7u;
  request.stream_epoch=8u;
  request.admission_generation=9u;
  request.ttl_ms=TICKET_TTL;
  request.service=test_service_scope();
  uint8_t request_bytes[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE];
  uint8_t response_bytes[MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE];
  size_t request_len=0,response_len=0,frame_len=0;
  const uint8_t *frame=NULL;
  check_equal(mesh_stream_mgmt_ticket_request_encode_v1(&request,request_bytes,
      sizeof(request_bytes),&request_len),MESH_STREAM_MGMT_TICKET_OK);
  mesh_stream_mgmt_ticket_request_v1_t decoded={0};
  check_equal(mesh_stream_mgmt_ticket_request_decode_v1(request_bytes,request_len,&decoded),
      MESH_STREAM_MGMT_TICKET_OK);
  check_true(mesh_service_scope_equal_v1(&request.service,&decoded.service));
  check_equal(mesh_stream_mgmt_ticket_request_decode_v1(request_bytes,56u,&decoded),
      MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA);
  check_equal(mesh_mgmt_peer_signer_build_targeted_v1(&a.signer,MESH_MGMT_KIND_STREAM_TICKET_REQUEST,
      b.signer.origin_node_id,request_bytes,request_len,&frame,&frame_len),MESH_MGMT_PEER_SIGNER_OK);
  uint64_t initiator_grant=7u,responder_grant=0u;
  mesh_service_authorizer_v1_t authority={test_authorize_service,&initiator_grant};
  mesh_stream_bind_store_config_v1_t config={2u,TICKET_TTL,
      {test_authorize_service,&responder_grant}};
  mesh_stream_bind_store_v1_t store={0};
  check_equal(mesh_stream_bind_store_init_v1(&store,&config),MESH_STREAM_BIND_OK);
  mesh_stream_mgmt_ticket_pending_v1_t pending={0};
  check_equal(mesh_stream_mgmt_ticket_prepare_pending_v1(&a.dispatcher,frame,frame_len,
      a.signer.origin_node_id,a.signer.hello.management_key,&authority,TEST_NOW_MS,REQUEST_CLOCK,
      &pending),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(pending.authorization_generation,7u);
  mesh_mgmt_dispatch_stage_t stage;
  mesh_mgmt_dispatch_event_v1_t event={0};
  check_equal(mesh_mgmt_dispatcher_receive_v1(&b.dispatcher,frame,frame_len,a.transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  mesh_stream_bind_ticket_v1_t ticket={0};
  check_equal(mesh_stream_mgmt_ticket_issue_from_event_v1(&store,&b.dispatcher,&event,
      b.signer.origin_node_id,b.signer.hello.management_key,TEST_NOW_MS,ISSUER_CLOCK,
      response_bytes,sizeof(response_bytes),&response_len,&ticket),MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_equal(store.entries[0].state,MESH_STREAM_BIND_TICKET_FREE);
  mesh_stream_mgmt_ticket_pending_v1_t first_request=pending;

  /* New signed request, not reusing a denied dispatcher event. */
  responder_grant=19u;
  check_equal(mesh_mgmt_peer_signer_build_targeted_v1(&a.signer,MESH_MGMT_KIND_STREAM_TICKET_REQUEST,
      b.signer.origin_node_id,request_bytes,request_len,&frame,&frame_len),MESH_MGMT_PEER_SIGNER_OK);
  check_equal(mesh_stream_mgmt_ticket_prepare_pending_v1(&a.dispatcher,frame,frame_len,
      a.signer.origin_node_id,a.signer.hello.management_key,&authority,TEST_NOW_MS,REQUEST_CLOCK,
      &pending),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&b.dispatcher,frame,frame_len,a.transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  check_equal(mesh_stream_mgmt_ticket_issue_from_event_v1(&store,&b.dispatcher,&event,
      b.signer.origin_node_id,b.signer.hello.management_key,TEST_NOW_MS,ISSUER_CLOCK,
      response_bytes,sizeof(response_bytes),&response_len,&ticket),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(ticket.issued_at_ms,ISSUER_CLOCK);
  check_equal(ticket.expires_at_ms,ISSUER_CLOCK+TICKET_TTL);
  check_equal(store.entries[0].authorization_generation,19u);
  check_true(mesh_service_scope_equal_v1(&ticket.claims.service,&request.service));

  /* A correctly signed response with the wrong service scope cannot consume
   * the real pending request. Restore the exact issued ticket for delivery. */
  mesh_stream_bind_ticket_v1_t altered=ticket;
  altered.claims.service.resource_digest[0]^=1u;
  check_equal(mesh_stream_mgmt_ticket_issued_encode_v1(pending.request_message_id,&altered,
      response_bytes,sizeof(response_bytes),&response_len),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(mesh_mgmt_peer_signer_build_targeted_v1(&b.signer,MESH_MGMT_KIND_STREAM_TICKET_ISSUED,
      a.signer.origin_node_id,response_bytes,response_len,&frame,&frame_len),MESH_MGMT_PEER_SIGNER_OK);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&a.dispatcher,frame,frame_len,b.transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  mesh_stream_bind_requester_ticket_v1_t delivery={0};
  check_equal(mesh_stream_mgmt_ticket_accept_from_event_v1(&a.dispatcher,&event,&pending,&authority,
      TEST_NOW_MS,REQUEST_CLOCK+80u,&delivery),MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_equal(delivery.deadline_ms,0u);
  check_equal(pending.authorization_generation,7u);
  check_equal(mesh_stream_mgmt_ticket_issued_encode_v1(pending.request_message_id,&ticket,
      response_bytes,sizeof(response_bytes),&response_len),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(mesh_mgmt_peer_signer_build_targeted_v1(&b.signer,MESH_MGMT_KIND_STREAM_TICKET_ISSUED,
      a.signer.origin_node_id,response_bytes,response_len,&frame,&frame_len),MESH_MGMT_PEER_SIGNER_OK);
  check_equal(mesh_mgmt_dispatcher_receive_v1(&a.dispatcher,frame,frame_len,b.transport_id,
      TEST_NOW_MS,&event,&stage),MESH_MGMT_DISPATCH_OK);
  /* Both requests have the same scope and grant. Only the second request
   * owns this reply, even if the first is still waiting locally. */
  check_not_equal(first_request.request_message_id,pending.request_message_id,
      sizeof(pending.request_message_id));
  check_equal(mesh_stream_mgmt_ticket_accept_from_event_v1(&a.dispatcher,&event,&first_request,&authority,
      TEST_NOW_MS,REQUEST_CLOCK+100u,&delivery),MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_equal(delivery.deadline_ms,0u);
  check_equal(first_request.authorization_generation,initiator_grant);
  check_equal(mesh_stream_mgmt_ticket_accept_from_event_v1(&a.dispatcher,&event,&pending,&authority,
      TEST_NOW_MS,REQUEST_CLOCK+100u,&delivery),MESH_STREAM_MGMT_TICKET_OK);
  check_equal(delivery.deadline_ms,REQUEST_CLOCK+TICKET_TTL);
  check_equal(delivery.authorization_generation,7u);
  check_equal(pending.authorization_generation,0u);
  check_equal(mesh_stream_mgmt_ticket_accept_from_event_v1(&a.dispatcher,&event,&pending,&authority,
      TEST_NOW_MS,REQUEST_CLOCK+110u,&delivery),MESH_STREAM_MGMT_TICKET_INVALID_STATE);
  mesh_stream_bind_store_destroy_v1(&store);
  mesh_mgmt_dispatcher_destroy_v1(&a.dispatcher);
  mesh_mgmt_dispatcher_destroy_v1(&b.dispatcher);
  mesh_mgmt_peer_signer_destroy_v1(&a.signer);
  mesh_mgmt_peer_signer_destroy_v1(&b.signer);
}


typedef struct {
  mesh_mgmt_agent_runtime_v1_t runtime;
  mesh_mgmt_agent_runtime_config_v1_t config;
  mesh_mgmt_p2p_peer_config_v1_t identity;
  p2p_runtime_config_v2_t network;
  runtime_callbacks_t random;
  p2p_peer_t *peer;
  uint8_t secret[32],public_key[32];
  uint64_t grant;
  mesh_service_authorizer_v1_t authority;
  mesh_stream_bind_store_v1_t store;
  mesh_service_control_request_v1_t request;
  mesh_service_control_reply_v1_t reply;
  mesh_service_stream_control_v1_t stream_control;
  unsigned established,failures,requests,responses;
  mesh_stream_mgmt_ticket_result_t event_status;
} live_endpoint_t;

static int live_event(void *context,p2p_peer_t *peer,const uint8_t remote[32],
                      const mesh_mgmt_dispatch_event_v1_t *event) {
  live_endpoint_t *ep=context;
  (void)remote;
  if(event->type==MESH_MGMT_DISPATCH_EVENT_SESSION_ESTABLISHED) {
    ep->peer=peer;
    ++ep->established;
  } else if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST) {
    ++ep->requests;
    if(ep->stream_control.initialized) {
      ep->event_status=mesh_service_stream_control_receive_v1(&ep->stream_control,peer,event);
      return 0;
    }
    ep->event_status=mesh_service_control_reply_prepare_v1(&ep->reply,&(mesh_service_control_link_v1_t){.runtime=&ep->runtime},&ep->store,
        peer,event,TEST_NOW_MS,monotonic_ms());
  } else if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) {
    ++ep->responses;
    if(ep->stream_control.initialized) {
      ep->event_status=mesh_service_stream_control_receive_v1(&ep->stream_control,peer,event);
      return 0;
    }
    ep->event_status=mesh_service_control_request_receive_v1(&ep->request,peer,event,
        TEST_NOW_MS,monotonic_ms());
  } else if(ep->stream_control.initialized &&
            (event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL ||
             event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_TERMINAL)) {
    ep->event_status=mesh_service_stream_control_receive_v1(&ep->stream_control,peer,event);
  }
  return 0;
}
static int live_admit(void *context,p2p_peer_t *peer,const uint8_t remote[32],
                      const mesh_mgmt_dispatch_event_v1_t *event) {
  (void)context;(void)peer;(void)remote;(void)event;
  return 0;
}
static void live_failure(void *context,p2p_peer_t *peer,
                         mesh_mgmt_agent_router_result_t router,mesh_mgmt_p2p_peer_result_t result) {
  (void)peer;(void)router;(void)result;
  ++((live_endpoint_t *)context)->failures;
}
static void live_prepare(live_endpoint_t *ep,uint8_t seed) {
  uint8_t management_seed[32]={0};
  management_seed[0]=(uint8_t)(seed+1u);
  ep->secret[0]=seed;
  ep->random.next_message_byte=seed;
  ep->grant=1u;
  ep->authority=(mesh_service_authorizer_v1_t){test_authorize_service,&ep->grant};
  check_equal(p2p_public_key_from_private_key(ep->secret,ep->public_key),P2P_OK);
  check_equal(prepare_runtime_config(&ep->identity,NULL,NULL,ep->public_key,management_seed,
      seed,seed,seed,seed,&ep->random),0);
  ep->identity.signer.hello.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
  ep->identity.dispatch.session.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
  check_equal(p2p_runtime_config_v2_init(&ep->network),P2P_OK);
  ep->network.receive_buffer_bytes=97u;
  ep->network.stop_timeout_ms=100u;
  ep->config.listen_host="127.0.0.1";
  ep->config.p2p_private_key=ep->secret;
  ep->config.max_peers=2u;
  ep->config.signer_template=&ep->identity.signer;
  ep->config.dispatch_template=&ep->identity.dispatch;
  ep->config.endpoint_capacity=2u;
  ep->config.retry_base_ms=10u;
  ep->config.retry_max_ms=100u;
  ep->config.connect_timeout_ms=5000u;
  ep->config.protocol_failure_limit=2u;
  ep->config.first_endpoint_record_epoch=1u;
  ep->config.first_service_record_epoch=1u;
  ep->config.admit_peer=live_admit;
  ep->config.on_event=live_event;
  ep->config.on_failure=live_failure;
  ep->config.callback_context=ep;
  ep->config.random_bytes=runtime_random_bytes;
  ep->config.random_context=&ep->random;
  mesh_stream_bind_store_config_v1_t config={4u,30000u,ep->authority};
  check_equal(mesh_stream_bind_store_init_v1(&ep->store,&config),MESH_STREAM_BIND_OK);
}
static void live_start(live_endpoint_t *ep) {
  check_equal(mesh_mgmt_agent_runtime_init_v2(&ep->runtime,&ep->config,&ep->network),
      MESH_MGMT_AGENT_RUNTIME_OK);
  ep->config.bootstraps=NULL;
  ep->config.bootstrap_count=0u;
  check_equal(mesh_mgmt_agent_runtime_start_v1(&ep->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
}
static void live_poll(live_endpoint_t *a,live_endpoint_t *b) {
  check_equal(mesh_mgmt_agent_runtime_poll_v1(&a->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(mesh_mgmt_agent_runtime_poll_v1(&b->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  sleep_ms(1u);
}
static void test_real_p2p_ticket_exchange(void) {
  live_endpoint_t server={0},client={0};
  live_prepare(&server,17u);
  live_prepare(&client,33u);
  live_start(&server);
  int port=0;
  char address[P2P_MAX_IP];
  check_equal(p2p_node_get_listen_address_v2(server.runtime.node,address,sizeof(address),&port),P2P_OK);
  check_true(port>0);
  mesh_mgmt_agent_bootstrap_v1_t bootstrap={0};
  memcpy(bootstrap.transport_peer_id,server.public_key,32u);
  bootstrap.host="127.0.0.1";
  bootstrap.port=(uint16_t)port;
  client.config.bootstraps=&bootstrap;
  client.config.bootstrap_count=1u;
  live_start(&client);
  uint64_t deadline=monotonic_ms()+5000u;
  while((!server.established || !client.established) && monotonic_ms()<deadline)
    live_poll(&server,&client);
  check_equal(server.established,1u);
  check_equal(client.established,1u);
  mesh_stream_mgmt_ticket_request_v1_t message={0};
  message.stream_id[0]=0x17u;
  message.stream_epoch=1u;
  message.admission_generation=1u;
  message.ttl_ms=30000u;
  message.service=test_service_scope();
  const uint8_t *target=server.identity.signer.hello.managed_node_id;

  /* Local absence of a grant cannot admit even a valid signed request. */
  client.grant=0u;
  check_true(mesh_service_control_request_start_v1(&client.request,&(mesh_service_control_link_v1_t){.runtime=&client.runtime},
      &client.authority,target,NULL,0u,&message,TEST_NOW_MS,monotonic_ms())!=MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(client.request.last_ticket_result,MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_false(client.request.native_pending);
  check_equal(server.requests,0u);
  check_equal(mesh_service_control_request_cancel_v1(&client.request),MESH_OK);
  client.grant=2u;

  /* Real request reaches responder; the local terminal and remote authorization
   * are separate, and only a new explicit request may follow a denied grant. */
  server.grant=0u;
  check_equal(mesh_service_control_request_start_v1(&client.request,&(mesh_service_control_link_v1_t){.runtime=&client.runtime},
      &client.authority,target,NULL,0u,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(mesh_mgmt_agent_runtime_stop_v1(&client.runtime),MESH_MGMT_AGENT_RUNTIME_INVALID_STATE);
  check_equal(mesh_service_control_request_cancel_v1(&client.request),MESH_ERR_BUSY);
  deadline=monotonic_ms()+5000u;
  while((client.request.native_pending || server.requests<1u) && monotonic_ms()<deadline)
    live_poll(&server,&client);
  check_equal(client.request.native_status,P2P_OK);
  check_equal(server.event_status,MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_equal(server.reply.state,MESH_SERVICE_REPLY_EMPTY);
  check_equal(mesh_service_control_request_cancel_v1(&client.request),MESH_OK);

  server.grant=3u;
  message.stream_epoch++;
  check_equal(mesh_service_control_request_start_v1(&client.request,&(mesh_service_control_link_v1_t){.runtime=&client.runtime},
      &client.authority,target,NULL,0u,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
  deadline=monotonic_ms()+5000u;
  while((server.reply.state!=MESH_SERVICE_REPLY_QUEUED || client.request.native_pending) &&
        monotonic_ms()<deadline) live_poll(&server,&client);
  check_equal(server.reply.state,MESH_SERVICE_REPLY_QUEUED);
  check_equal(server.event_status,MESH_STREAM_MGMT_TICKET_OK);
  mesh_stream_bind_requester_ticket_v1_t delivered={0};
  check_equal(mesh_service_control_request_take_v1(&client.request,monotonic_ms(),&delivered),
      MESH_STREAM_MGMT_TICKET_INVALID_STATE);
  server.grant++;
  check_true(mesh_service_control_reply_send_v1(&server.reply,monotonic_ms())!=MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(server.reply.state,MESH_SERVICE_REPLY_SETTLED);
  check_false(mesh_stream_bind_ticket_issued_v1(&server.store,&server.reply.ticket,monotonic_ms()));
  check_equal(mesh_service_control_reply_reset_v1(&server.reply,monotonic_ms()),MESH_OK);
  check_equal(mesh_service_control_request_cancel_v1(&client.request),MESH_OK);

  message.stream_epoch++;
  check_equal(mesh_service_control_request_start_v1(&client.request,&(mesh_service_control_link_v1_t){.runtime=&client.runtime},
      &client.authority,target,NULL,0u,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
  deadline=monotonic_ms()+5000u;
  while(server.reply.state!=MESH_SERVICE_REPLY_QUEUED && monotonic_ms()<deadline)
    live_poll(&server,&client);
  check_equal(server.reply.state,MESH_SERVICE_REPLY_QUEUED);
  check_equal(mesh_service_control_reply_send_v1(&server.reply,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(mesh_service_control_reply_reset_v1(&server.reply,monotonic_ms()),MESH_ERR_BUSY);
  deadline=monotonic_ms()+5000u;
  while((server.reply.state!=MESH_SERVICE_REPLY_SETTLED ||
         client.request.state!=MESH_SERVICE_REQUEST_READY) && monotonic_ms()<deadline)
    live_poll(&server,&client);
  check_equal(client.responses,1u);
  check_equal(client.event_status,MESH_STREAM_MGMT_TICKET_OK);
  check_equal(client.request.native_status,P2P_OK);
  check_equal(server.reply.native_status,P2P_OK);
  check_equal(mesh_service_control_request_take_v1(&client.request,monotonic_ms(),&delivered),
      MESH_STREAM_MGMT_TICKET_OK);
  check_equal(delivered.ticket.ticket_id,server.reply.ticket.ticket_id,32u);
  check_equal(delivered.authorization_generation,2u);
  check_true(mesh_service_scope_equal_v1(&delivered.ticket.claims.service,&message.service));
  check_equal(mesh_service_control_reply_reset_v1(&server.reply,monotonic_ms()),MESH_OK);
  check_equal(server.failures,0u);
  check_equal(client.failures,0u);
  check_equal(mesh_mgmt_agent_runtime_destroy_v2(&client.runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(mesh_mgmt_agent_runtime_destroy_v2(&server.runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  mesh_stream_bind_store_destroy_v1(&client.store);
  mesh_stream_bind_store_destroy_v1(&server.store);
}


enum { SERVICE_DATA_BYTES=600, SERVICE_TOTAL_BYTES=1200 };
typedef struct { size_t opens,closes,len; uint8_t bytes[SERVICE_TOTAL_BYTES]; int deny; } service_stream_sink_t;
static int consume_service_stream(void *context,const mesh_stream_receive_event_v1_t *event) {
    service_stream_sink_t *sink=context;
    if(event->frame.type==MESH_STREAM_FRAME_OPEN) ++sink->opens;
    else if(event->frame.type==MESH_STREAM_FRAME_CLOSE) ++sink->closes;
    else if(event->frame.type==MESH_STREAM_FRAME_DATA) {
        if(event->frame.payload_len>sizeof(sink->bytes)-sink->len) return MESH_ERR_RESOURCE_EXHAUSTED;
        memcpy(sink->bytes+sink->len,event->frame.payload,event->frame.payload_len);
        sink->len+=event->frame.payload_len;
    } else return MESH_ERR_INVALID_ARG;
    return MESH_OK;
}
static mesh_stream_transport_config_v1_t service_stream_config(void) {
    mesh_stream_transport_config_v1_t config={0};
    config.receiver.max_frame_size=1024u;
    config.receiver.initial_receive_window=SERVICE_DATA_BYTES; config.receiver.max_receive_window=SERVICE_DATA_BYTES;
    config.receiver.max_total_size=SERVICE_TOTAL_BYTES; config.receiver.allowed_class_mask=MESH_STREAM_CLASS_MEDIA_MASK;
    config.window_update_threshold=1u; config.receive_timeout_ms=5000u;
    config.send_high_watermark=1024u;
    return config;
}
static int select_service_receiver(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    service_stream_sink_t *sink=context;
    mesh_service_scope_v1_t expected=test_service_scope();
    if(sink->deny || !mesh_service_scope_equal_v1(&expected,&claims->service)) return MESH_ERR_UNAUTHORIZED;
    *config=service_stream_config(); *event=consume_service_stream; *event_context=sink;
    return MESH_OK;
}
static uint64_t actual_wall(void *context) { (void)context; return realtime_ms(); }
static void real_certified_endpoint(live_endpoint_t *ep,live_service_t *live,size_t i,
    const uint8_t principal[32]) {
    live_prepare(ep,(uint8_t)(i?0x32:0x21));
    mesh_stream_bind_store_destroy_v1(&ep->store);
    memset(ep->secret,(int)((i+1u)*0x11u),32u);
    check_equal(P2P_OK,p2p_public_key_from_private_key(ep->secret,ep->public_key));
    check_equal(prepare_runtime_config(&ep->identity,NULL,NULL,ep->public_key,principal,
        (uint8_t)(i?0x32:0x21),(uint8_t)(0x42+i),(uint8_t)(0x52+i),i+1u,&ep->random),0);
    mesh_mgmt_peer_signer_config_v1_t *signer=&ep->identity.signer;
    signer->hello.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
    ep->identity.dispatch.session.features|=MESH_MGMT_FEATURE_STREAM_TICKET;
    memcpy(signer->hello.certificate,live->certificate[i],sizeof(signer->hello.certificate));
    memcpy(signer->trusted_issuer_key,live->authority[i].trusted_issuer_key,32u);
    memcpy(signer->expected_mesh_id_hash,live->claim.mesh_id_hash,32u);
    memcpy(ep->identity.dispatch.session.expected_mesh_id_hash,live->claim.mesh_id_hash,32u);
    memcpy(ep->identity.dispatch.session.trusted_issuer_key,signer->trusted_issuer_key,32u);
    check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_blake2b_256(signer->trusted_issuer_key,32u,
        signer->hello.issuer_chain_hash));
    signer->now_ms=actual_wall;
    ep->authority=(mesh_service_authorizer_v1_t){mesh_service_authority_authorize_v1,&live->authority[i]};
    mesh_stream_bind_store_config_v1_t config={4u,30000u,ep->authority};
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&ep->store,&config));
}
static void pump_certified_stream(live_service_t *live,live_endpoint_t ep[2]) {
    live_poll(&ep[0],&ep[1]);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_service_stream_control_progress_v1(&ep[i].stream_control));
        check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
    }
}
static mesh_transport_endpoint_info_v1_t service_info(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h) {
    mesh_transport_endpoint_info_v1_t out={0};
    check_equal(MESH_OK,mesh_transport_endpoint_query_v1(r,h,&out)); check_equal(MESH_OK,out.result);
    return out;
}
static void wait_credit(live_service_t *live,live_endpoint_t ep[2],
    mesh_transport_endpoint_registry_t *r,mesh_transport_endpoint_handle_v1_t h,uint64_t credit) {
    uint64_t deadline=monotonic_ms()+5000u;
    while(monotonic_ms()<deadline) {
        mesh_transport_endpoint_info_v1_t info=service_info(r,h);
        if(!info.pending && info.sender_state==MESH_STREAM_SESSION_ACTIVE && info.send_limit==credit) return;
        pump_certified_stream(live,ep);
    }
    check_true(0);
}
static mesh_service_stream_key_v1_t control_key(const mesh_stream_mgmt_ticket_request_v1_t *request) {
    mesh_service_stream_key_v1_t key={.stream_epoch=request->stream_epoch,.admission_generation=request->admission_generation};
    memcpy(key.stream_id,request->stream_id,sizeof(key.stream_id)); return key;
}
static mesh_service_stream_info_v1_t control_info(mesh_service_stream_control_v1_t *control,
    int initiator,const mesh_service_stream_key_v1_t *key) {
    mesh_service_stream_info_v1_t info={0};
    /* An incoming slot does not exist before the actual verified request.
     * Polling may observe EMPTY, but subsequent take and terminal checks
     * still require the exact transaction to have been admitted. */
    int rc=mesh_service_stream_control_query_v1(control,initiator,key,&info);
    check_true(rc==MESH_OK || rc==MESH_ERR_NOT_FOUND);
    return info;
}
static void test_real_mmp_to_mts_stream(void) {
    static const uint8_t principal[2][32]={{0x51},{0x52}};
    live_service_t live;
    live_service_fabric_setup(&live,principal[0],principal[1],24101,256u);
    live_endpoint_t ep[2]={0};
    mesh_transport_endpoint_registry_t *r[2]={0};
    service_stream_sink_t sink={0};
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_service_authority_enroll_v1(&live.authority[i],live.certificate[0],sizeof(live.certificate[0])));
        check_equal(MESH_OK,mesh_service_authority_enroll_v1(&live.authority[i],live.certificate[1],sizeof(live.certificate[1])));
        check_equal(MESH_OK,mesh_service_authority_grant_v1(&live.authority[i],&live.claim,mesh_delivery_direct_backend_v1(),&live.grant[i]));
        real_certified_endpoint(&ep[i],&live,i,principal[i]);
        mesh_stream_registry_config_v1_t rc={2u,1u,i+1u};
        check_equal(MESH_OK,mesh_transport_endpoint_registry_create_v1(live.network[i],&rc,&r[i]));
    }
    live_start(&ep[1]);
    char address[P2P_MAX_IP]; int port=0;
    check_equal(P2P_OK,p2p_node_get_listen_address_v2(ep[1].runtime.node,address,sizeof(address),&port));
    check_true(port>0);
    mesh_mgmt_agent_bootstrap_v1_t bootstrap={0};
    memcpy(bootstrap.transport_peer_id,ep[1].public_key,32u);
    bootstrap.host="127.0.0.1"; bootstrap.port=(uint16_t)port;
    ep[0].config.bootstraps=&bootstrap; ep[0].config.bootstrap_count=1u; live_start(&ep[0]);
    for(size_t i=0;i<2u;++i) {
        mesh_service_stream_config_v1_t config={{.runtime=&ep[i].runtime},live.network[i],mesh_delivery_direct_backend_v1(),r[i],&live.authority[i],
            &ep[i].store,ep[i].secret,ep[i].identity.signer.private_key,i?select_service_receiver:NULL,&sink};
        check_equal(MESH_OK,mesh_service_stream_control_init_v1(&ep[i].stream_control,&config,2u));
    }
    uint64_t deadline=monotonic_ms()+5000u;
    while((!ep[0].established || !ep[1].established) && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(1u,ep[0].established); check_equal(1u,ep[1].established);
    mesh_stream_mgmt_ticket_request_v1_t message={0};
    message.stream_id[0]=9u; message.stream_epoch=1u; message.admission_generation=1u;
    message.ttl_ms=30000u; message.service=live.claim.service;
    mesh_stream_transport_config_v1_t config=service_stream_config();
    memcpy(config.receiver.stream_id,message.stream_id,MESH_STREAM_ID_SIZE);
    config.receiver.stream_epoch=message.stream_epoch;
    const uint8_t *target=live.claim.responder_node_id;
    mesh_service_stream_key_v1_t key=control_key(&message);
    /* Policy rejection happens before any signed reply admission. */
    sink.deny=1;
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&ep[0].stream_control,target,&message,&config,monotonic_ms()+message.ttl_ms));
    deadline=monotonic_ms()+5000u;
    while((control_info(&ep[1].stream_control,0,&key).state!=MESH_SERVICE_STREAM_FAILED ||
           control_info(&ep[1].stream_control,0,&key).terminal_pending ||
           control_info(&ep[0].stream_control,1,&key).remote_result!=MESH_STREAM_TICKET_TERMINAL_DENIED ||
           control_info(&ep[0].stream_control,1,&key).native_pending) && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(MESH_SERVICE_STREAM_FAILED,control_info(&ep[1].stream_control,0,&key).state);
    mesh_service_stream_info_v1_t denied_info=control_info(&ep[1].stream_control,0,&key);
    size_t denied_count=0u;
    for(size_t i=0;i<ep[1].store.capacity;++i) {
        mesh_stream_bind_store_entry_v1_t *entry=&ep[1].store.entries[i];
        if(!memcmp(entry->ticket.ticket_id,denied_info.ticket_id,sizeof(denied_info.ticket_id))) {
            ++denied_count;
            check_false(mesh_stream_bind_ticket_issued_v1(&ep[1].store,&entry->ticket,monotonic_ms()));
            check_equal(0u,entry->authorization_generation);
        }
    }
    check_equal(1u,denied_count);
    mesh_transport_endpoint_handle_v1_t denied={0};
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_stream_control_take_v1(&ep[1].stream_control,0,&key,&denied));
    check_equal(0u,ep[0].responses);
    check_equal(MESH_STREAM_TICKET_TERMINAL_DENIED,control_info(&ep[0].stream_control,1,&key).remote_result);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_stream_control_take_v1(&ep[0].stream_control,1,&key,&denied));
    sink.deny=0; ++message.stream_epoch; config.receiver.stream_epoch=message.stream_epoch;
    key=control_key(&message);
    check_equal(MESH_OK,mesh_service_stream_control_start_v1(&ep[0].stream_control,target,&message,&config,monotonic_ms()+message.ttl_ms));
    deadline=monotonic_ms()+5000u;
    while((control_info(&ep[0].stream_control,1,&key).state!=MESH_SERVICE_STREAM_AVAILABLE ||
           control_info(&ep[1].stream_control,0,&key).state!=MESH_SERVICE_STREAM_AVAILABLE) && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(1u,ep[0].responses);
    check_equal(P2P_OK,control_info(&ep[1].stream_control,0,&key).native_status);
    mesh_transport_endpoint_handle_v1_t h[2]={0};
    check_equal(MESH_OK,mesh_service_stream_control_take_v1(&ep[0].stream_control,1,&key,&h[0]));
    check_equal(MESH_OK,mesh_service_stream_control_take_v1(&ep[1].stream_control,0,&key,&h[1]));
    deadline=monotonic_ms()+5000u;
    while((service_info(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
           service_info(r[1],h[1]).receiver.state!=MESH_STREAM_CHANNEL_READY) && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(MESH_TRANSPORT_SECURE_READY,service_info(r[0],h[0]).secure_state);
    check_equal(MESH_STREAM_CHANNEL_READY,service_info(r[1],h[1]).receiver.state);
    const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_MEDIA,
        .total_size_known=1u,.total_size=SERVICE_TOTAL_BYTES};
    uint8_t payload[SERVICE_TOTAL_BYTES];
    for(size_t i=0;i<sizeof(payload);++i) payload[i]=(uint8_t)(i%251u);
    check_equal(MESH_OK,mesh_transport_endpoint_open_stream_v1(r[0],h[0],&open));
    wait_credit(&live,ep,r[0],h[0],SERVICE_DATA_BYTES);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0],payload,SERVICE_DATA_BYTES,0u));
    /* A 664-byte ciphertext body needs four fragments at MTU 256.
     * One native progress turn cannot publish the whole DATA terminal. */
    check_equal(MESH_OK,mesh_fabric_poll_v2(live.fabric[0],1));
    check_true(service_info(r[0],h[0]).pending);
    check_equal(0u,service_info(r[0],h[0]).sent_offset);
    check_equal(MESH_OK,mesh_fabric_poll_v2(live.fabric[1],1));
    check_equal(0u,sink.len);
    wait_credit(&live,ep,r[0],h[0],SERVICE_TOTAL_BYTES);
    check_equal(MESH_OK,mesh_transport_endpoint_write_v1(r[0],h[0],payload+SERVICE_DATA_BYTES,
        SERVICE_DATA_BYTES,1u));
    deadline=monotonic_ms()+5000u;
    while(service_info(r[0],h[0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(MESH_OK,mesh_transport_endpoint_finish_v1(r[0],h[0],0u));
    deadline=monotonic_ms()+5000u;
    while((service_info(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
           service_info(r[1],h[1]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
           service_info(r[1],h[1]).receiver.state!=MESH_STREAM_CHANNEL_CLOSED) && monotonic_ms()<deadline)
        pump_certified_stream(&live,ep);
    check_equal(1u,sink.opens); check_equal(1u,sink.closes);
    check_equal(sizeof(payload),sink.len); check_equal(payload,sink.bytes,sizeof(payload));
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_service_stream_control_stop_v1(&ep[i].stream_control));
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(r[i],h[i]));
        check_equal(MESH_OK,mesh_transport_endpoint_registry_destroy_v1(r[i]));
        check_equal(MESH_MGMT_AGENT_RUNTIME_OK,mesh_mgmt_agent_runtime_destroy_v2(&ep[i].runtime));
        mesh_stream_bind_store_destroy_v1(&ep[i].store);
    }
    live_service_destroy(&live);
}

spec("scoped MMP service ticket exchange") {
  it("establishes certified MTS1 endpoints from real MMP ticket delivery and transfers Stream data") {
    test_real_mmp_to_mts_stream();
  }
  it("exchanges scoped tickets on real CNet P2P owners without granting on denial or regrant") {
    test_real_p2p_ticket_exchange();
  }
  it("requires a local grant and matches signed scope and original requester clock") {
    test_scoped_exchange();
  }
}
