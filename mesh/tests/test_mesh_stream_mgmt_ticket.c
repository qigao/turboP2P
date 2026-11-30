#include <tinytest.h>
#include "mesh_stream_mgmt_ticket.h"
#include "mesh_mgmt_test_identity.h"
#include "mesh_test_service_scope.h"
#include "mesh_test_service_authority.h"
#include "mesh_service_control_runtime.h"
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
    ep->event_status=mesh_service_control_reply_prepare_v1(&ep->reply,&ep->runtime,&ep->store,
        peer,event,TEST_NOW_MS,monotonic_ms());
  } else if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) {
    ++ep->responses;
    ep->event_status=mesh_service_control_request_receive_v1(&ep->request,peer,event,
        TEST_NOW_MS,monotonic_ms());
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
  check_true(mesh_service_control_request_start_v1(&client.request,&client.runtime,
      &client.authority,target,&message,TEST_NOW_MS,monotonic_ms())!=MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(client.request.last_ticket_result,MESH_STREAM_MGMT_TICKET_AUTH_FAILED);
  check_false(client.request.native_pending);
  check_equal(server.requests,0u);
  check_equal(mesh_service_control_request_cancel_v1(&client.request),MESH_OK);
  client.grant=2u;

  /* Real request reaches responder; the local terminal and remote authorization
   * are separate, and only a new explicit request may follow a denied grant. */
  server.grant=0u;
  check_equal(mesh_service_control_request_start_v1(&client.request,&client.runtime,
      &client.authority,target,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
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
  check_equal(mesh_service_control_request_start_v1(&client.request,&client.runtime,
      &client.authority,target,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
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
  check_equal(mesh_service_control_request_start_v1(&client.request,&client.runtime,
      &client.authority,target,&message,TEST_NOW_MS,monotonic_ms()),MESH_MGMT_AGENT_RUNTIME_OK);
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

spec("scoped MMP service ticket exchange") {
  it("exchanges scoped tickets on real CNet P2P owners without granting on denial or regrant") {
    test_real_p2p_ticket_exchange();
  }
  it("requires a local grant and matches signed scope and original requester clock") {
    test_scoped_exchange();
  }
}
