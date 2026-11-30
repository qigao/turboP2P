#include <tinytest.h>
#include "mesh_stream_mgmt_ticket.h"
#include "mesh_mgmt_test_identity.h"
#include "mesh_test_service_scope.h"
#include "mesh_test_service_authority.h"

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

spec("scoped MMP service ticket exchange") {
  it("requires a local grant and matches signed scope and original requester clock") {
    test_scoped_exchange();
  }
}
