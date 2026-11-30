#include "mesh_stream_cnet_channel_fixture.h"
#include "mesh_test_certified_fabric.h"
#include "mesh_transport_secure.h"
#include "mesh_transport_endpoint_registry.h"
#include <crypto/sha256.h>
#include <time.h>

#define REGISTRY_OWNER_GENERATION 71u

static void init_registry_pair(test_pair_t *pair) {
  mesh_stream_registry_config_v1_t config = {1u, 1u, REGISTRY_OWNER_GENERATION};
  init_pair(pair, TEST_CNET_TLS);
  check_equal(mesh_stream_registry_init_v1(&pair->registry, &config), MESH_STREAM_REGISTRY_OK);
}

static mesh_stream_registry_result_t register_receiver(test_pair_t *pair,
    mesh_stream_cnet_channel_v1_t *route, const mesh_stream_channel_admission_v1_t *proof,
    const mesh_stream_transport_config_v1_t *config, mesh_stream_channel_handle_v1_t *handle) {
  mesh_stream_transport_io_v1_t policy = {0};
  policy.set_send_hwm = verify_hwm;
  policy.set_receive_timeout = verify_timeout;
  policy.context = &pair->receiver;
  return mesh_stream_cnet_channel_register_v1(route, &pair->registry, &pair->receiver.bind,
      proof, config, &policy, pair->now, consume_stream, &pair->receiver, handle);
}

static mesh_stream_channel_handle_v1_t start_registered_stream(test_pair_t *pair) {
  mesh_stream_channel_handle_v1_t handle;
  mesh_stream_channel_admission_v1_t proof = admission(pair, 1);
  mesh_stream_transport_config_v1_t config = channel_config(pair);
  finish_bind(pair);
  check_equal(register_receiver(pair, &pair->receiver.channel, &proof, &config, &handle),
              MESH_STREAM_REGISTRY_OK);
  check_equal(pair->receiver.channel.channel.state, MESH_STREAM_CHANNEL_UNINITIALIZED);
  check_null(pair->receiver.channel.channel.transport.buffer);
  pair->receiver.hold_terminal = 1;
  expect_message(&pair->sender, MESH_STREAM_FIXED_HEADER_SIZE * 2u);
  request_channel_receive(&pair->receiver);
  send_stream(pair, MESH_STREAM_FRAME_OPEN, 0u, 0u);
  await_held(pair, MESH_STREAM_FIXED_HEADER_SIZE);
  return handle;
}

static mesh_stream_registry_channel_info_v1_t query(test_pair_t *pair,
                                                   mesh_stream_channel_handle_v1_t handle) {
  mesh_stream_registry_channel_info_v1_t info;
  check_equal(mesh_stream_registry_query_channel_v1(&pair->registry, handle, &info),
              MESH_STREAM_REGISTRY_OK);
  return info;
}

/* Reserve quota through the generic core; its transport rejects any send.
 * This tests registration policy without inventing a second authenticated peer. */
static int reject_reservation_send(void *context, const uint8_t *bytes, size_t len, uint64_t token) {
  (void)context; (void)bytes; (void)len; (void)token;
  return SALTS_EPERM;
}

static mesh_stream_channel_handle_v1_t reserve_slot(test_pair_t *pair, int same_peer) {
  mesh_stream_registry_async_open_v1_t request = {0};
  mesh_stream_channel_handle_v1_t handle;
  request.channel.admission = admission(pair, 1);
  request.channel.admission.stream_id[0]++;
  if (!same_peer)
    request.channel.admission.remote_peer_id[0]++;
  request.channel.transport = channel_config(pair);
  memcpy(request.channel.transport.receiver.stream_id, request.channel.admission.stream_id,
         MESH_STREAM_ID_SIZE);
  request.channel.io.context = &pair->receiver;
  request.channel.io.set_send_hwm = verify_hwm;
  request.channel.io.set_receive_timeout = verify_timeout;
  request.channel.on_event = consume_stream;
  request.channel.event_context = &pair->receiver;
  request.send_async = reject_reservation_send;
  check_equal(mesh_stream_registry_open_async_v1(&pair->registry, &request, &handle),
              MESH_STREAM_REGISTRY_OK);
  return handle;
}

static void assert_obsolete_route(test_pair_t *pair, mesh_stream_cnet_channel_v1_t *old,
                                  cnet_connection old_connection, uint64_t old_generation,
                                  uint64_t old_token) {
  size_t frames = 99u;
  check_null(mesh_stream_cnet_channel_borrow_v1(old));
  check_equal(mesh_stream_cnet_channel_complete_send_v1(old, old_connection, old_generation,
      old_token, SALTS_OK, MESH_STREAM_FIXED_HEADER_SIZE, pair->now, &frames),
      MESH_STREAM_CHANNEL_INVALID_STATE);
  check_equal(frames, 0u);
  check_equal(mesh_stream_cnet_channel_feed_v1(old, old_connection, old_generation,
      NULL, 0u, pair->now, &frames), MESH_STREAM_CHANNEL_INVALID_STATE);
  check_equal(mesh_stream_cnet_channel_close_v1(old, old_connection, old_generation, pair->now),
              MESH_STREAM_CHANNEL_INVALID_STATE);
  mesh_stream_cnet_channel_destroy_v1(old);
  check_true(mesh_stream_cnet_bind_authorizes_v1(&pair->receiver.bind,
      &receiver_channel(pair)->admission, pair->now));
  check_true(receiver_channel(pair)->transport.send_pending);
}


/* Two real authenticated Fabric owners and separate native TLS data.
 * The trusted fixture issues and enrolls actual certificates binding distinct
 * managed identities to Noise member keys. No MMP runtime or routed TLS.
 * The same real Authority is queried by ticket, bind and channel IO. */


static void qualify_secure_delivery(live_service_t *live,const mesh_stream_bind_claims_v1_t *claims);
static void qualify_registered_secure_stream(live_service_t *live,const mesh_stream_bind_claims_v1_t *claims);

static void live_service_setup(live_service_t *live,test_pair_t *pair) {
  live_service_fabric_setup(live,INITIATOR_KEY,RESPONDER_KEY,24001,1024u);
  const uint8_t seed[32]={0x71},cert_seed[32]={0x78};
  const uint64_t cert_now=realtime_ms();
  uint8_t private_keys[2][32],ids[2][32];
  for(size_t i=0;i<2u;++i) {
    memset(private_keys[i],(int)((i+1u)*0x11u),32u);
    check_equal(P2P_OK,p2p_public_key_from_private_key(private_keys[i],ids[i]));
  }
  mesh_service_claim_v1_t *claim=&live->claim;
  uint8_t forged[MESH_MGMT_CERTIFICATE_V1_SIZE],expired[MESH_MGMT_CERTIFICATE_V1_SIZE],
      other_issuer[MESH_MGMT_CERTIFICATE_V1_SIZE],wrong_mesh[MESH_MGMT_CERTIFICATE_V1_SIZE];
  memcpy(forged,live->certificate[0],sizeof(forged)); forged[sizeof(forged)-1u]^=1u;
  service_test_certificate(claim,0,ids[0],cert_seed,1u,1u,cert_now-2000u,cert_now-1000u,expired);
  service_test_certificate(claim,0,ids[0],seed,1u,1u,cert_now-1000u,cert_now+3600000u,other_issuer);
  mesh_service_claim_v1_t wrong=*claim; wrong.mesh_id_hash[0]^=1u;
  service_test_certificate(&wrong,0,ids[0],cert_seed,1u,1u,cert_now-1000u,cert_now+3600000u,wrong_mesh);
  for(size_t i=0;i<2u;++i) {
    mesh_service_authority_v1_t *a=&live->authority[i];
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_enroll_v1(a,forged,sizeof(forged)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_enroll_v1(a,expired,sizeof(expired)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_enroll_v1(a,other_issuer,sizeof(other_issuer)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_enroll_v1(a,wrong_mesh,sizeof(wrong_mesh)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(a,claim,mesh_delivery_direct_backend_v1(),&live->grant[i]));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(a,live->certificate[0],sizeof(live->certificate[0])));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(a,live->certificate[1],sizeof(live->certificate[1])));
    check_equal(0u,mesh_service_authority_authorize_v1(a,claim)); /* certificate != service grant */
    wrong=*claim; wrong.initiator_principal_key[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(a,&wrong,mesh_delivery_direct_backend_v1(),&live->grant[i]));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(a,claim,mesh_delivery_direct_backend_v1(),&live->grant[i]));
  }

  mesh_stream_bind_claims_v1_t claims={0};
  memcpy(claims.mesh_id_hash,claim->mesh_id_hash,32u);
  memcpy(claims.initiator_node_id,claim->initiator_node_id,32u);
  memcpy(claims.initiator_principal_key,claim->initiator_principal_key,32u);
  memcpy(claims.responder_node_id,claim->responder_node_id,32u);
  memcpy(claims.responder_principal_key,claim->responder_principal_key,32u);
  claims.service=claim->service; claims.stream_id[0]=4u; claims.stream_epoch=TEST_EPOCH;
  claims.admission_generation=1u;
  qualify_secure_delivery(live,&claims);
  qualify_registered_secure_stream(live,&claims);
  mesh_service_authorizer_v1_t a={mesh_service_authority_authorize_v1,&live->authority[0]};
  mesh_service_authorizer_v1_t b={mesh_service_authority_authorize_v1,&live->authority[1]};
  /* Reject an ungranted resource before issuing the real ticket. */
  mesh_stream_bind_store_v1_t denied_store={0};
  mesh_stream_bind_store_config_v1_t denied_config={1u,TEST_TICKET_TTL_MS,b};
  check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&denied_store,&denied_config));
  mesh_stream_bind_claims_v1_t denied=claims; denied.service.resource_digest[0]^=1u;
  mesh_stream_bind_ticket_v1_t no_ticket={0};
  check_equal(MESH_STREAM_BIND_AUTH_FAILED,mesh_stream_bind_ticket_issue_v1(&denied_store,&denied,
      monotonic_ms(),TEST_TICKET_TTL_MS,&no_ticket));
  mesh_stream_bind_store_destroy_v1(&denied_store);
  /* MTS1 loss/retry and ACK drain are deliberately driven to completion
   * before opening a separate TLS connection. Otherwise the idle CNet
   * read deadline can expire while no TLS owner is being progressed. */
  init_registry_pair(pair);
  init_bind_claims(pair,&claims,&a,&b,live->grant[0]);
}

typedef struct {
    uint8_t wire[1024],source[32];
    size_t length;
} secure_inbox_t;
static int secure_allow(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *wire,size_t length,void *context) {
    (void)network; (void)remote;
    secure_inbox_t *box=context;
    return wire && length<=sizeof(box->wire) &&
        (direction==MESH_NETWORK_PACKET_OUT || !box->length);
}
static void secure_receive(mesh_network_t *network,const uint8_t remote[32],
    const uint8_t *wire,size_t length,void *context) {
    (void)network;
    secure_inbox_t *box=context;
    memcpy(box->wire,wire,length); memcpy(box->source,remote,32u); box->length=length;
}
static void secure_wait_packet(live_service_t *live,mesh_transport_secure_t *sender,secure_inbox_t *box) {
    uint64_t deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(!box->length && monotonic_ms()<deadline) {
        check_equal(MESH_OK,mesh_transport_secure_progress_v1(sender));
        for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
    }
    check_true(box->length>0u);
}
static void secure_ingest(live_service_t *live,mesh_transport_secure_t *session,
                          size_t index,secure_inbox_t *box) {
    check_equal(MESH_OK,mesh_transport_secure_ingress_v1(session,live->network[index],
        box->source,box->wire,box->length));
    box->length=0u;
}
static void secure_ack(live_service_t *live,mesh_transport_secure_t *session[2],
    secure_inbox_t box[2],size_t sender,int drop) {
    size_t receiver=1u-sender;
    secure_wait_packet(live,session[receiver],&box[sender]);
    check_equal(MESH_TRANSPORT_SECURE_ACK_KIND,box[sender].wire[20]);
    if(drop) box[sender].length=0u;
    else secure_ingest(live,session[sender],sender,&box[sender]);
    uint64_t deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while((mesh_transport_secure_pending_v1(session[receiver]) ||
          (!drop && mesh_transport_secure_pending_v1(session[sender]))) && monotonic_ms()<deadline) {
        for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
        check_equal(MESH_OK,mesh_transport_secure_progress_v1(session[receiver]));
        if(!drop) check_equal(MESH_OK,mesh_transport_secure_progress_v1(session[sender]));
    }
    check_false(mesh_transport_secure_pending_v1(session[receiver]));
    if(!drop) check_false(mesh_transport_secure_pending_v1(session[sender]));
}
static void qualify_secure_delivery(live_service_t *live,const mesh_stream_bind_claims_v1_t *claims) {
    mesh_stream_bind_store_v1_t store={0};
    mesh_stream_bind_store_config_v1_t store_config={2u,TEST_TICKET_TTL_MS,
        {mesh_service_authority_authorize_v1,&live->authority[1]}};
    mesh_service_authorizer_v1_t initiator={mesh_service_authority_authorize_v1,&live->authority[0]};
    mesh_stream_bind_ticket_v1_t ticket={0}; mesh_stream_bind_requester_ticket_v1_t delivery={0};
    uint64_t now=monotonic_ms();
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&store,&store_config));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_ticket_issue_v1(&store,claims,now,TEST_TICKET_TTL_MS,&ticket));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_requester_ticket_accept_v1(&ticket,&initiator,
        live->grant[0],now,now,&delivery));
    secure_inbox_t box[2]={0};
    mesh_transport_secure_t *session[2]={0};
    for(size_t i=0;i<2u;++i) {
        mesh_fabric_protocol_v1_t p={.protocol_id=MESH_TRANSPORT_SECURE_PROTOCOL_ID,
            .major=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR,.minor=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR,
            .authorize=secure_allow,
            .receive=secure_receive,.context=&box[i]};
        check_equal(MESH_OK,mesh_network_register_protocol_v1(live->network[i],&p));
    }
    for(size_t i=0;i<2u;++i) {
        mesh_transport_secure_config_v1_t cfg={0};
        cfg.network=live->network[i]; cfg.delivery=mesh_delivery_direct_backend_v1();
        cfg.authority=&live->authority[i]; cfg.record_plain_limit=1024u;
        if(i==0u) cfg.requester=&delivery;
        else { cfg.responder_store=&store; cfg.responder_ticket=&ticket; }
        uint8_t key[32]; memset(key,(int)((i+1u)*0x11u),32u);
        const uint8_t *principal=i==0u?INITIATOR_KEY:RESPONDER_KEY;
        uint8_t wrong[32]={0x63};
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_create_v1(&cfg,wrong,principal,&session[i]));
        check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_create_v1(&cfg,key,wrong,&session[i]));
        if(i==1u) {
            mesh_stream_bind_ticket_v1_t altered=ticket; altered.claims.stream_epoch++;
            cfg.responder_ticket=&altered;
            check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_create_v1(&cfg,key,principal,&session[i]));
            cfg.responder_ticket=&ticket;
        } else {
            mesh_stream_bind_requester_ticket_v1_t altered=delivery; altered.deadline_ms++;
            cfg.requester=&altered;
            check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_create_v1(&cfg,key,principal,&session[i]));
            cfg.requester=&delivery;
        }
        check_equal(MESH_OK,mesh_transport_secure_create_v1(&cfg,key,principal,&session[i]));
    }
    uint8_t plain[1024],transcript[2][32]; size_t length=0;
    mesh_fabric_send_terminal_v1_t terminal={0}; int endpoint_result=0; size_t record_size=0u;
    check_equal(MESH_ERR_NOT_FOUND,mesh_transport_secure_get_terminal_v1(session[0],&terminal,&endpoint_result,&record_size));
    const uint8_t payload[]={0x10,0,0x92,0xff,0x31};
    for(size_t step=0;step<6u;++step) {
        if(step==3u) {
            for(size_t k=0;k<2u;++k) {
                check_equal(MESH_TRANSPORT_SECURE_BINDING,mesh_transport_secure_state_v1(session[k]));
                check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_send_record_v1(session[k],payload,sizeof(payload)));
                check_equal(MESH_ERR_BUSY,mesh_transport_secure_get_binding_v1(session[k],transcript[k]));
            }
            check_true(mesh_stream_bind_ticket_issued_v1(&store,&ticket,monotonic_ms()));
        }
        /* Both three-flight handshakes start at the initiator. */
        size_t i=(step%3u)%2u,j=1u-i;
        check_equal(MESH_OK,mesh_transport_secure_send_handshake_v1(session[i]));
        check_true(mesh_transport_secure_pending_v1(session[i]));
        check_true(mesh_transport_secure_state_v1(session[i])!=MESH_TRANSPORT_SECURE_READY);
        check_equal(MESH_ERR_BUSY,mesh_transport_secure_get_terminal_v1(session[i],&terminal,&endpoint_result,&record_size));
        check_equal(MESH_ERR_BUSY,mesh_transport_secure_send_handshake_v1(session[i]));
        secure_wait_packet(live,session[i],&box[j]);
        secure_ingest(live,session[j],j,&box[j]);
        check_true(mesh_transport_secure_pending_v1(session[i]));
        secure_ack(live,session,box,i,0);
        check_equal(MESH_OK,mesh_transport_secure_get_terminal_v1(session[i],&terminal,&endpoint_result,&record_size));
        check_equal(P2P_OK,terminal.native_status); check_true(terminal.admission_current);
        check_equal(MESH_OK,endpoint_result);
        if(step==5u) {
            check_equal(MESH_TRANSPORT_SECURE_READY,mesh_transport_secure_state_v1(session[0]));
            check_equal(MESH_TRANSPORT_SECURE_BINDING,mesh_transport_secure_state_v1(session[1]));
            check_false(mesh_stream_bind_ticket_current_v1(&store,&ticket,monotonic_ms()));
        }
        check_equal(MESH_OK,mesh_transport_secure_receive_v1(session[j],plain,sizeof(plain),&length));
        check_equal(0u,length); box[j].length=0u;
        if(step<5u) check_true(mesh_transport_secure_state_v1(session[0])!=MESH_TRANSPORT_SECURE_READY);
        if(step==4u) check_false(mesh_stream_bind_ticket_issued_v1(&store,&ticket,monotonic_ms()));
    }
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_TRANSPORT_SECURE_READY,mesh_transport_secure_state_v1(session[i]));
        check_equal(MESH_OK,mesh_transport_secure_get_binding_v1(session[i],transcript[i]));
    }
    check_equal(transcript[0],transcript[1],32u);
    check_true(mesh_stream_bind_ticket_current_v1(&store,&ticket,monotonic_ms()));
    mesh_transport_secure_config_v1_t reused={0};
    reused.network=live->network[1]; reused.delivery=mesh_delivery_direct_backend_v1();
    reused.authority=&live->authority[1]; reused.record_plain_limit=1024u; reused.responder_store=&store; reused.responder_ticket=&ticket;
    uint8_t receiver_key[32]; memset(receiver_key,0x22,32u);
    mesh_transport_secure_t *rejected=NULL;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_create_v1(&reused,receiver_key,RESPONDER_KEY,&rejected));
    check_null(rejected);
    check_equal(MESH_OK,mesh_transport_secure_send_record_v1(session[0],payload,sizeof(payload)));
    secure_wait_packet(live,session[0],&box[1]);
    check_equal(MESH_TRANSPORT_SECURE_HEADER+sizeof(payload)+MESH_TRANSPORT_SECURE_TAG,box[1].length);
    check_true(memcmp(payload,box[1].wire+MESH_TRANSPORT_SECURE_HEADER,sizeof(payload))!=0);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_ingress_v1(session[1],live->network[0],
        box[1].source,box[1].wire,box[1].length));
    secure_inbox_t original=box[1];
    secure_ingest(live,session[1],1u,&box[1]);
    secure_ack(live,session,box,0u,1); /* drop actual remote ACK, not a native send failure */
    check_true(mesh_transport_secure_pending_v1(session[0]));
    check_equal(MESH_OK,mesh_transport_secure_receive_v1(session[1],plain,sizeof(plain),&length));
    check_equal(sizeof(payload),length); check_equal(payload,plain,length);
    secure_wait_packet(live,session[0],&box[1]);
    check_equal(original.length,box[1].length);
    check_equal(original.wire,box[1].wire,original.length); /* identical Noise bytes */
    secure_ingest(live,session[1],1u,&box[1]);
    secure_ack(live,session,box,0u,0);
    check_false(mesh_transport_secure_receive_ready_v1(session[1]));
    check_equal(MESH_ERR_NOT_FOUND,mesh_transport_secure_receive_v1(session[1],plain,sizeof(plain),&length));

    /* Drop first of two real Fabric fragments; deliver the second (gap).
     * Retry the original body, tolerate an exact duplicate prefix, then
     * deliver it once. The next encrypted record proves counter continuity. */
    uint8_t large[1000];
    for(size_t k=0;k<sizeof(large);++k) large[k]=(uint8_t)(k%251u);
    check_equal(MESH_OK,mesh_transport_secure_send_record_v1(session[0],large,sizeof(large)));
    secure_wait_packet(live,session[0],&box[1]);
    secure_inbox_t first=box[1]; box[1].length=0u;
    secure_wait_packet(live,session[0],&box[1]);
    secure_ingest(live,session[1],1u,&box[1]);
    check_false(mesh_transport_secure_receive_ready_v1(session[1]));
    secure_wait_packet(live,session[0],&box[1]);
    check_equal(first.length,box[1].length); check_equal(first.wire,box[1].wire,first.length);
    check_equal(MESH_OK,mesh_transport_secure_ingress_v1(session[1],live->network[1],
        box[1].source,box[1].wire,box[1].length));
    secure_ingest(live,session[1],1u,&box[1]);
    check_false(mesh_transport_secure_receive_ready_v1(session[1]));
    secure_wait_packet(live,session[0],&box[1]);
    secure_ingest(live,session[1],1u,&box[1]);
    secure_ack(live,session,box,0u,0);
    check_equal(MESH_OK,mesh_transport_secure_receive_v1(session[1],plain,sizeof(plain),&length));
    check_equal(sizeof(large),length); check_equal(large,plain,length);
    check_equal(MESH_OK,mesh_transport_secure_send_record_v1(session[0],payload,sizeof(payload)));
    secure_wait_packet(live,session[0],&box[1]);
    original=box[1]; secure_ingest(live,session[1],1u,&box[1]);
    secure_ack(live,session,box,0u,0);
    check_equal(MESH_OK,mesh_transport_secure_receive_v1(session[1],plain,sizeof(plain),&length));
    check_equal(payload,plain,sizeof(payload));
    /* Changing an old ciphertext to the next record sequence is not a
     * valid retransmission: the Noise nonce/tag check must still reject it. */
    ++original.wire[31];
    box[1]=original; secure_ingest(live,session[1],1u,&box[1]);
    secure_ack(live,session,box,0u,1);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_transport_secure_receive_v1(session[1],plain,sizeof(plain),&length));
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,mesh_transport_secure_state_v1(session[1]));
    check_false(mesh_stream_bind_ticket_current_v1(&store,&ticket,monotonic_ms()));
    /* Keep the original native write pending while retiring its local grant. */
    check_equal(MESH_OK,mesh_transport_secure_send_record_v1(session[0],payload,sizeof(payload)));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(&live->authority[0],live->grant[0]));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&live->authority[0],&live->claim,mesh_delivery_direct_backend_v1(),&live->grant[0]));
    /* Original grant cannot be replaced in the established Noise session. */
    uint64_t deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(mesh_transport_secure_pending_v1(session[0]) && monotonic_ms()<deadline)
        for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
    check_false(mesh_transport_secure_pending_v1(session[0]));
    check_equal(MESH_TRANSPORT_SECURE_CLOSED,mesh_transport_secure_state_v1(session[0]));
    check_equal(MESH_OK,mesh_transport_secure_get_terminal_v1(session[0],&terminal,&endpoint_result,&record_size));
    check_equal(P2P_OK,terminal.native_status); check_true(terminal.admission_current);
    check_equal(MESH_ERR_UNAUTHORIZED,endpoint_result);
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_transport_secure_destroy_v1(session[i]));
        check_equal(MESH_OK,mesh_network_unregister_protocol_v1(live->network[i],MESH_TRANSPORT_SECURE_PROTOCOL_ID));
    }
    mesh_stream_bind_store_destroy_v1(&store);
}


typedef struct { size_t opens,data,closes; uint8_t bytes[12]; } mts_stream_events_t;
static int consume_mts_stream(void *context,const mesh_stream_receive_event_v1_t *ev) {
    mts_stream_events_t *events=context;
    if(ev->frame.type==MESH_STREAM_FRAME_OPEN) ++events->opens;
    else if(ev->frame.type==MESH_STREAM_FRAME_DATA) {
        if(ev->frame.payload_len>sizeof(events->bytes)-events->data) return MESH_ERR_RESOURCE_EXHAUSTED;
        memcpy(events->bytes+events->data,ev->frame.payload,ev->frame.payload_len);
        events->data+=ev->frame.payload_len;
    } else if(ev->frame.type==MESH_STREAM_FRAME_CLOSE) ++events->closes;
    else return MESH_ERR_INVALID_ARG;
    return MESH_OK;
}
static mesh_transport_endpoint_info_v1_t mts_query(mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle) {
    mesh_transport_endpoint_info_v1_t info={0};
    check_equal(MESH_OK,mesh_transport_endpoint_query_v1(registry,handle,&info));
    check_equal(MESH_OK,info.result);
    return info;
}
static void mts_poll(live_service_t *live) {
    for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
}
static void mts_wait_credit(live_service_t *live,mesh_transport_endpoint_registry_t *registry,
    mesh_transport_endpoint_handle_v1_t handle,uint64_t credit,uint64_t offset) {
    uint64_t deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(monotonic_ms()<deadline) {
        mesh_transport_endpoint_info_v1_t info=mts_query(registry,handle);
        if(!info.pending && info.send_limit==credit && info.sent_offset==offset &&
           info.sender_state==MESH_STREAM_SESSION_ACTIVE) return;
        mts_poll(live);
    }
    check_true(0);
}
static void qualify_registered_secure_stream(live_service_t *live,const mesh_stream_bind_claims_v1_t *claims) {
    mesh_stream_bind_store_v1_t store={0};
    mesh_stream_bind_store_config_v1_t sc={2u,TEST_TICKET_TTL_MS,
        {mesh_service_authority_authorize_v1,&live->authority[1]}};
    mesh_service_authorizer_v1_t initiator={mesh_service_authority_authorize_v1,&live->authority[0]};
    mesh_stream_bind_ticket_v1_t ticket={0}; mesh_stream_bind_requester_ticket_v1_t delivery={0};
    uint64_t now=monotonic_ms();
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_store_init_v1(&store,&sc));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_ticket_issue_v1(&store,claims,now,TEST_TICKET_TTL_MS,&ticket));
    check_equal(MESH_STREAM_BIND_OK,mesh_stream_bind_requester_ticket_accept_v1(&ticket,&initiator,
        live->grant[0],now,now,&delivery));
    mesh_transport_endpoint_registry_t *r[2]={0};
    mesh_transport_endpoint_handle_v1_t h[2]={0};
    mesh_stream_transport_config_v1_t config={0};
    memcpy(config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE);
    config.receiver.stream_epoch=claims->stream_epoch;
    config.receiver.max_frame_size=256u;
    config.receiver.initial_receive_window=4u; config.receiver.max_receive_window=8u;
    config.receiver.max_total_size=12u; config.receiver.allowed_class_mask=MESH_STREAM_CLASS_MEDIA_MASK;
    config.window_update_threshold=1u; config.receive_timeout_ms=TEST_RUN_TIMEOUT_MS;
    config.send_high_watermark=256u;
    mts_stream_events_t events={0};
    for(size_t i=0;i<2u;++i) {
        mesh_stream_registry_config_v1_t rc={2u,1u,i+1u};
        check_equal(MESH_OK,mesh_transport_endpoint_registry_create_v1(live->network[i],&rc,&r[i]));
        mesh_transport_secure_config_v1_t sec={0};
        sec.network=live->network[i]; sec.delivery=mesh_delivery_direct_backend_v1(); sec.authority=&live->authority[i];
        if(!i) sec.requester=&delivery;
        else { sec.responder_store=&store; sec.responder_ticket=&ticket; }
        uint8_t key[32]; memset(key,(int)((i+1u)*0x11u),32u);
        const uint8_t *principal=i?RESPONDER_KEY:INITIATOR_KEY;
        check_equal(MESH_OK,mesh_transport_endpoint_provision_v1(r[i],&sec,key,principal,&config,
            i?consume_mts_stream:NULL,&events,&h[i]));
        mesh_transport_endpoint_handle_v1_t duplicate={0};
        check_equal(MESH_ERR_ALREADY_EXISTS,mesh_transport_endpoint_provision_v1(r[i],&sec,key,principal,
            &config,i?consume_mts_stream:NULL,&events,&duplicate));
    }
    const uint8_t metadata[]={0u,1u,0u,1u,MESH_STREAM_CLASS_MEDIA,
        0u,2u,0u,8u,0u,0u,0u,0u,0u,0u,0u,12u};
    mesh_stream_frame_input_t frame={0};
    memcpy(frame.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE);
    frame.stream_epoch=claims->stream_epoch; frame.type=MESH_STREAM_FRAME_OPEN;
    frame.metadata=metadata; frame.metadata_len=sizeof(metadata);
    check_equal(MESH_ERR_BUSY,mesh_transport_endpoint_send_v1(r[0],h[0],&frame));
    check_equal(MESH_OK,mesh_transport_endpoint_activate_v1(r[0],h[0]));
    /* The initiator's first flight reaches a provisioned but held responder.
     * Progress both Fabric owners; the responder cannot advance until release. */
    for(size_t i=0;i<8u;++i) mts_poll(live);
    check_false(mts_query(r[1],h[1]).activated);
    check_equal(MESH_TRANSPORT_SECURE_HANDSHAKE,mts_query(r[1],h[1]).secure_state);
    check_false(mts_query(r[1],h[1]).pending);
    check_equal(MESH_OK,mesh_transport_endpoint_activate_v1(r[1],h[1]));
    uint64_t deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(mts_query(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_READY ||
          mts_query(r[1],h[1]).receiver.state!=MESH_STREAM_CHANNEL_READY) {
        check_true(monotonic_ms()<deadline); mts_poll(live);
    }
    check_equal(MESH_OK,mesh_transport_endpoint_send_v1(r[0],h[0],&frame));
    check_true(mts_query(r[0],h[0]).pending);
    check_equal(MESH_STREAM_SESSION_AWAIT_OPEN,mts_query(r[0],h[0]).sender_state);
    mts_wait_credit(live,r[0],h[0],4u,0u);
    check_equal(1u,events.opens);
    const uint8_t payload[]={1u,0u,3u,4u,5u,6u,7u,8u,9u,10u,11u,12u};
    frame.type=MESH_STREAM_FRAME_DATA; frame.metadata=NULL; frame.metadata_len=0u;
    frame.sequence=1u; frame.payload=payload; frame.payload_len=5u;
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_transport_endpoint_send_v1(r[0],h[0],&frame));
    for(size_t i=0;i<3u;++i) {
        frame.sequence=i+1u; frame.offset=i*4u; frame.payload=payload+i*4u; frame.payload_len=4u;
        frame.flags=i==2u?MESH_STREAM_FLAG_END_STREAM:0u;
        check_equal(MESH_OK,mesh_transport_endpoint_send_v1(r[0],h[0],&frame));
        check_equal(i*4u,mts_query(r[0],h[0]).sent_offset);
        if(i<2u) mts_wait_credit(live,r[0],h[0],(i+2u)*4u,(i+1u)*4u);
    }
    deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(mts_query(r[0],h[0]).sender_state!=MESH_STREAM_SESSION_END_RECEIVED) {
        check_true(monotonic_ms()<deadline); mts_poll(live);
    }
    const uint8_t reason[]={0u,1u,0u,2u,0u,0u};
    frame.type=MESH_STREAM_FRAME_CLOSE; frame.flags=0u; frame.sequence=4u; frame.offset=12u;
    frame.payload=NULL; frame.payload_len=0u; frame.metadata=reason; frame.metadata_len=sizeof(reason);
    check_equal(MESH_OK,mesh_transport_endpoint_send_v1(r[0],h[0],&frame));
    deadline=monotonic_ms()+TEST_RUN_TIMEOUT_MS;
    while(mts_query(r[0],h[0]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
          mts_query(r[1],h[1]).secure_state!=MESH_TRANSPORT_SECURE_CLOSED ||
          mts_query(r[1],h[1]).receiver.state!=MESH_STREAM_CHANNEL_CLOSED) {
        check_true(monotonic_ms()<deadline); mts_poll(live);
    }
    mesh_transport_endpoint_info_v1_t info=mts_query(r[1],h[1]);
    check_equal(5u,info.receiver.received_frames); check_equal(3u,info.receiver.sent_control_frames);
    check_equal(1u,events.closes); check_equal(sizeof(payload),events.data);
    check_equal(payload,events.bytes,sizeof(payload));
    check_false(mesh_stream_bind_ticket_current_v1(&store,&ticket,monotonic_ms()));
    for(size_t i=0;i<2u;++i) {
        check_equal(MESH_OK,mesh_transport_endpoint_release_v1(r[i],h[i]));
        check_equal(MESH_ERR_STALE_EPOCH,mesh_transport_endpoint_query_v1(r[i],h[i],&info));
        check_equal(MESH_OK,mesh_transport_endpoint_registry_destroy_v1(r[i]));
    }
    mesh_stream_bind_store_destroy_v1(&store);
}



spec("authenticated CNet registry routes") {
  static test_pair_t pair;
  after_each() { destroy_pair(&pair); }

  it("binds real TLS stream data and native credit to certified Fabric grants") {
    live_service_t live;
    live_service_setup(&live,&pair);
    mesh_stream_channel_handle_v1_t handle=start_registered_stream(&pair);
    check_equal(settle_held(&pair,SALTS_OK,pair.receiver.held_bytes,pair.now),MESH_STREAM_CHANNEL_OK);
    send_stream(&pair,MESH_STREAM_FRAME_DATA,1u,0u);
    await_held(&pair,MESH_STREAM_FIXED_HEADER_SIZE*2u);
    check_equal(CHANNEL_DATA_BYTES,pair.receiver.data_bytes);
    check_equal(2u,query(&pair,handle).received_frames);
    check_equal(1u,query(&pair,handle).sent_control_frames);
    /* Revoke the exact certified responder while an actual WINDOW_UPDATE
     * terminal is retained. Renew at a strictly higher epoch, then regrant. */
    uint64_t replacement=0u;
    check_equal(MESH_OK,mesh_service_authority_revoke_identity_v1(&live.authority[1],
        live.claim.responder_node_id,1u,2u));
    check_equal(0u,mesh_service_authority_authorize_v1(&live.authority[1],&live.claim));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_service_authority_enroll_v1(&live.authority[1],
        live.certificate[1],sizeof(live.certificate[1])));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&live.authority[1],&live.claim,mesh_delivery_direct_backend_v1(),&replacement));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&live.authority[1],live.renewed,sizeof(live.renewed)));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_service_authority_revoke_identity_v1(&live.authority[1],
        live.claim.responder_node_id,1u,2u));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&live.authority[1],&live.claim,mesh_delivery_direct_backend_v1(),&replacement));
    check_true(replacement!=live.grant[1]);
    check_equal(MESH_STREAM_CHANNEL_AUTH_REQUIRED,settle_held(&pair,SALTS_OK,pair.receiver.held_bytes,pair.now));
    check_equal(MESH_STREAM_CHANNEL_REVOKED,query(&pair,handle).state);
    check_equal(1u,query(&pair,handle).sent_control_frames);
    await_closed(&pair,&pair.receiver);
    /* Quiesce data callbacks before destroying the borrowed authority. */
    destroy_pair(&pair);
    memset(&pair,0,sizeof(pair));
    live_service_destroy(&live);
  }

  it("rejects unauthenticated and invalid policy registration without consuming storage") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_admission_v1_t proof = admission(&pair, 1);
    mesh_stream_transport_config_v1_t config = channel_config(&pair);
    mesh_stream_channel_handle_v1_t handle;
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_AUTH_REQUIRED);
    check_equal(handle.generation, 0u);
    finish_bind(&pair);
    config.send_high_watermark++;
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_CHANNEL_ERROR);
    check_equal(pair.registry.occupied_channels, 0u);
    check_equal(pair.registry.slots[0].generation, 0u);
    check_null(pair.receiver.channel.registry);
    check_true(mesh_stream_cnet_bind_authorizes_v1(&pair.receiver.bind, &proof, pair.now));
    config = channel_config(&pair);
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_OK);
    mesh_stream_cnet_channel_v1_t duplicate = {0};
    mesh_stream_channel_handle_v1_t rejected;
    check_equal(register_receiver(&pair, &duplicate, &proof, &config, &rejected),
                MESH_STREAM_REGISTRY_DUPLICATE);
    check_equal(rejected.generation, 0u);
    check_null(duplicate.binding);
    mesh_stream_cnet_channel_destroy_v1(&duplicate);
    check_true(mesh_stream_cnet_bind_authorizes_v1(&pair.receiver.bind, &proof, pair.now));
    check_equal(pair.registry.occupied_channels, 1u);
    close_stream(&pair);
  }

  it("preserves the live identity when capacity or per-peer quota refuses admission") {
    init_registry_pair(&pair);
    init_bind(&pair);
    finish_bind(&pair);
    mesh_stream_channel_admission_v1_t proof = admission(&pair, 1);
    mesh_stream_transport_config_v1_t config = channel_config(&pair);
    mesh_stream_channel_handle_v1_t reserved = reserve_slot(&pair, 0);
    mesh_stream_channel_handle_v1_t handle;
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_CAPACITY_EXHAUSTED);
    check_equal(handle.generation, 0u);
    check_null(pair.receiver.channel.binding);
    check_true(mesh_stream_cnet_bind_authorizes_v1(&pair.receiver.bind, &proof, pair.now));
    check_equal(mesh_stream_registry_close_v1(&pair.registry, reserved), MESH_STREAM_REGISTRY_OK);
    check_equal(mesh_stream_registry_release_v1(&pair.registry, reserved), MESH_STREAM_REGISTRY_OK);
    reserved = reserve_slot(&pair, 1);
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_PEER_LIMIT);
    check_true(mesh_stream_cnet_bind_authorizes_v1(&pair.receiver.bind, &proof, pair.now));
    check_equal(mesh_stream_registry_close_v1(&pair.registry, reserved), MESH_STREAM_REGISTRY_OK);
    check_equal(mesh_stream_registry_release_v1(&pair.registry, reserved), MESH_STREAM_REGISTRY_OK);
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_OK);
    close_stream(&pair);
  }

  it("uses one registry-owned channel for real TLS OPEN/DATA and ordered control terminals") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    mesh_stream_channel_v1_t *channel = NULL;
    check_equal(mesh_stream_registry_borrow_channel_v1(&pair.registry, handle, &channel),
                MESH_STREAM_REGISTRY_OK);
    check_true(channel == receiver_channel(&pair));
    check_equal(mesh_stream_registry_release_v1(&pair.registry, handle),
                MESH_STREAM_REGISTRY_INVALID_STATE);
    mesh_stream_registry_channel_info_v1_t info = query(&pair, handle);
    check_equal(info.received_frames, 1u);
    check_equal(info.sent_control_frames, 0u);
    check_equal(channel->transport.session.state, MESH_STREAM_SESSION_AWAIT_ACCEPT_SEND);
    uint64_t accept_token = pair.receiver.held_token;
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_OK);
    send_stream(&pair, MESH_STREAM_FRAME_DATA, 1u, 0u);
    await_held(&pair, MESH_STREAM_FIXED_HEADER_SIZE * 2u);
    info = query(&pair, handle);
    check_equal(info.received_frames, 2u);
    check_equal(info.sent_control_frames, 1u);
    check_equal(pair.receiver.data_bytes, CHANNEL_DATA_BYTES);
    check_equal(channel->transport.session.receive_limit, CHANNEL_INITIAL_WINDOW);
    size_t frames = 0u;
    check_equal(mesh_stream_cnet_channel_complete_send_v1(&pair.receiver.channel,
        pair.receiver.connection, channel->admission.generation, accept_token,
        SALTS_OK, MESH_STREAM_FIXED_HEADER_SIZE, pair.now, &frames),
        MESH_STREAM_CHANNEL_INVALID_STATE);
    check_true(channel->transport.send_pending);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_OK);
    info = query(&pair, handle);
    check_equal(info.sent_control_frames, 2u);
    check_equal(channel->transport.session.receive_limit, CHANNEL_TOTAL_SIZE);
    mesh_stream_frame_view_t control;
    size_t consumed = 0u, required = 0u;
    check_equal(mesh_stream_frame_decode(pair.sender.received, MESH_STREAM_FIXED_HEADER_SIZE,
        CHANNEL_FRAME_MAX, &control, &consumed, &required), MESH_STREAM_CODEC_OK);
    check_equal(control.type, MESH_STREAM_FRAME_ACCEPT);
    check_equal(control.offset, CHANNEL_INITIAL_WINDOW);
    check_equal(mesh_stream_frame_decode(pair.sender.received + MESH_STREAM_FIXED_HEADER_SIZE,
        MESH_STREAM_FIXED_HEADER_SIZE, CHANNEL_FRAME_MAX, &control, &consumed, &required), MESH_STREAM_CODEC_OK);
    check_equal(control.type, MESH_STREAM_FRAME_WINDOW_UPDATE);
    check_equal(control.offset, CHANNEL_TOTAL_SIZE);
    close_stream(&pair);
    info = query(&pair, handle);
    check_equal(info.state, MESH_STREAM_CHANNEL_CLOSED);
    check_equal(info.received_frames, 2u);
    check_equal(info.sent_control_frames, 2u);
  }

  it("retires binding immediately on registry close before a held ACCEPT terminal") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    check_equal(mesh_stream_registry_close_v1(&pair.registry, handle), MESH_STREAM_REGISTRY_OK);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_FAILED);
    check_equal(query(&pair, handle).state, MESH_STREAM_CHANNEL_CLOSED);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_INVALID_STATE);
    check_equal(query(&pair, handle).sent_control_frames, 0u);
    check_null(receiver_channel(&pair)->transport.buffer);
    check_equal(mesh_stream_registry_close_v1(&pair.registry, handle), MESH_STREAM_REGISTRY_OK);
    await_closed(&pair, &pair.receiver);
  }

  it("revokes only the matching peer generation and keeps terminal quota until release") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    mesh_stream_channel_admission_v1_t proof = admission(&pair, 1);
    size_t revoked = 99u;
    check_equal(mesh_stream_registry_revoke_peer_v1(&pair.registry, proof.remote_peer_id,
        proof.generation + 1u, &revoked), MESH_STREAM_REGISTRY_OK);
    check_equal(revoked, 0u);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_AUTHENTICATED);
    check_equal(mesh_stream_registry_revoke_peer_v1(&pair.registry, proof.remote_peer_id,
        proof.generation, &revoked), MESH_STREAM_REGISTRY_OK);
    check_equal(revoked, 1u);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_FAILED);
    check_equal(query(&pair, handle).state, MESH_STREAM_CHANNEL_REVOKED);
    check_equal(pair.registry.occupied_channels, 1u);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_INVALID_STATE);
    await_closed(&pair, &pair.receiver);
    check_equal(mesh_stream_registry_release_v1(&pair.registry, handle), MESH_STREAM_REGISTRY_OK);
    check_equal(pair.registry.occupied_channels, 0u);
    check_null(mesh_stream_cnet_channel_borrow_v1(&pair.receiver.channel));
  }

  it("preserves failure diagnostics and retires binding on a matching short terminal") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes - 1u, pair.now),
                MESH_STREAM_CHANNEL_TRANSPORT_ERROR);
    mesh_stream_registry_channel_info_v1_t info = query(&pair, handle);
    check_equal(info.state, MESH_STREAM_CHANNEL_FAILED);
    check_equal(info.last_io_result, -1);
    check_equal(info.sent_control_frames, 0u);
    check_equal(info.received_frames, 1u);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_FAILED);
    await_closed(&pair, &pair.receiver);
  }

  it("rejects an expired grant at terminal") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes,
                           pair.ticket.expires_at_ms), MESH_STREAM_CHANNEL_AUTH_REQUIRED);
    check_equal(query(&pair, handle).state, MESH_STREAM_CHANNEL_REVOKED);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_FAILED);
    check_null(receiver_channel(&pair)->transport.buffer);
    await_closed(&pair, &pair.receiver);
  }

  it("rejects real TLS DATA when binding authorization is aborted") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t handle = start_registered_stream(&pair);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_OK);
    check_equal(mesh_stream_cnet_bind_abort_v1(&pair.receiver.bind,
        pair.receiver.connection, pair.now), MESH_STREAM_BIND_IO_FAILED);
    pair.receiver.expected_channel_result = MESH_STREAM_CHANNEL_AUTH_REQUIRED;
    send_stream(&pair, MESH_STREAM_FRAME_DATA, 1u, 0u);
    uint64_t deadline = monotonic_ms() + TEST_RUN_TIMEOUT_MS;
    while (receiver_channel(&pair)->state == MESH_STREAM_CHANNEL_READY &&
           monotonic_ms() < deadline)
      drive_pair(&pair);
    check_equal(query(&pair, handle).state, MESH_STREAM_CHANNEL_REVOKED);
    check_equal(pair.receiver.data_bytes, 0u);
    check_equal(query(&pair, handle).received_frames, 1u);
    await_closed(&pair, &pair.receiver);
  }

  it("retires binding when the quiescent registry is destroyed") {
    init_registry_pair(&pair);
    init_bind(&pair);
    finish_bind(&pair);
    mesh_stream_channel_admission_v1_t proof = admission(&pair, 1);
    mesh_stream_transport_config_v1_t config = channel_config(&pair);
    mesh_stream_channel_handle_v1_t handle;
    check_equal(register_receiver(&pair, &pair.receiver.channel, &proof, &config, &handle),
                MESH_STREAM_REGISTRY_OK);
    /* No application demand or write has been submitted after binding. */
    mesh_stream_registry_destroy_v1(&pair.registry);
    check_equal(pair.receiver.bind.state, MESH_STREAM_CNET_FAILED);
    check_null(mesh_stream_cnet_channel_borrow_v1(&pair.receiver.channel));
    mesh_stream_cnet_channel_destroy_v1(&pair.receiver.channel);
    await_closed(&pair, &pair.receiver);
  }

  it("protects reused slots after the same CNet clients reconnect and rebind") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t old_handle = start_registered_stream(&pair);
    cnet_connection old_connection = pair.receiver.connection;
    uint64_t old_token = pair.receiver.held_token;
    close_stream(&pair);
    check_equal(mesh_stream_registry_release_v1(&pair.registry, old_handle), MESH_STREAM_REGISTRY_OK);
    /* A retired route snapshot has no pending IO or callback registration. */
    mesh_stream_cnet_channel_v1_t old = pair.receiver.channel;
    reconnect_pair(&pair);
    mesh_stream_channel_handle_v1_t fresh = start_registered_stream(&pair);
    check_equal(fresh.slot, old_handle.slot);
    check_equal(fresh.generation, old_handle.generation + 1u);
    assert_obsolete_route(&pair, &old, old_connection, 1u, old_token);
    check_equal(mesh_stream_registry_close_v1(&pair.registry, old_handle),
                MESH_STREAM_REGISTRY_STALE_HANDLE);
    check_equal(query(&pair, fresh).state, MESH_STREAM_CHANNEL_READY);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_OK);
    close_stream(&pair);
  }

  it("protects a reincarnated registry even when its slot generation and token are reused") {
    init_registry_pair(&pair);
    init_bind(&pair);
    mesh_stream_channel_handle_v1_t old_handle = start_registered_stream(&pair);
    cnet_connection old_connection = pair.receiver.connection;
    uint64_t old_token = pair.receiver.held_token;
    close_stream(&pair);
    mesh_stream_registry_destroy_v1(&pair.registry);
    mesh_stream_cnet_channel_v1_t old = pair.receiver.channel;
    mesh_stream_registry_config_v1_t config = {1u, 1u, REGISTRY_OWNER_GENERATION + 1u};
    check_equal(mesh_stream_registry_init_v1(&pair.registry, &config), MESH_STREAM_REGISTRY_OK);
    reconnect_pair(&pair);
    mesh_stream_channel_handle_v1_t fresh = start_registered_stream(&pair);
    check_equal(fresh.slot, old_handle.slot);
    check_equal(fresh.generation, old_handle.generation);
    check_equal(pair.receiver.held_token, old_token);
    assert_obsolete_route(&pair, &old, old_connection, 1u, old_token);
    size_t frames = 99u;
    check_equal(mesh_stream_registry_complete_send_v1(&pair.registry, old_handle, 1u,
        old_token, SALTS_OK, MESH_STREAM_FIXED_HEADER_SIZE, &frames),
        MESH_STREAM_REGISTRY_STALE_HANDLE);
    check_equal(frames, 0u);
    check_equal(settle_held(&pair, SALTS_OK, pair.receiver.held_bytes, pair.now),
                MESH_STREAM_CHANNEL_OK);
    close_stream(&pair);
  }
}
