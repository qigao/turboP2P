#include "mesh_service_stream_control.h"
#include <core/clock.h>
#include <string.h>

static int ticket_error(mesh_stream_mgmt_ticket_result_t rc) {
    switch(rc) {
    case MESH_STREAM_MGMT_TICKET_OK: return MESH_OK;
    case MESH_STREAM_MGMT_TICKET_EXPIRED: return MESH_ERR_TIMEOUT;
    case MESH_STREAM_MGMT_TICKET_AUTH_FAILED: return MESH_ERR_UNAUTHORIZED;
    case MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED: return MESH_ERR_RESOURCE_EXHAUSTED;
    case MESH_STREAM_MGMT_TICKET_INVALID_ARG:
    case MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA: return MESH_ERR_INVALID_ARG;
    case MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE: return MESH_ERR_UNSUPPORTED;
    default: return MESH_ERR_NETWORK;
    }
}
static void fail_slot(mesh_service_stream_slot_v1_t *slot,int rc) {
    slot->result=rc; slot->state=MESH_SERVICE_STREAM_FAILED;
}
static int release_slot(mesh_service_stream_control_v1_t *c,mesh_service_stream_slot_v1_t *s) {
    if(!s->endpoint.registry) return MESH_OK;
    int rc=mesh_transport_endpoint_close_v1(c->config.endpoints,s->endpoint);
    if(rc!=MESH_OK) return rc;
    rc=mesh_transport_endpoint_release_v1(c->config.endpoints,s->endpoint);
    if(rc==MESH_OK) memset(&s->endpoint,0,sizeof(s->endpoint));
    return rc;
}
static void invalidate_reply(mesh_service_stream_control_v1_t *c,uint64_t now) {
    if(c->reply.state!=MESH_SERVICE_REPLY_EMPTY)
        (void)mesh_stream_bind_ticket_invalidate_v1(c->config.store,c->reply.ticket.ticket_id,now);
}
static int provision(mesh_service_stream_control_v1_t *c,mesh_service_stream_slot_v1_t *s,
    const mesh_stream_bind_requester_ticket_v1_t *delivery,
    const mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn event,void *context) {
    mesh_transport_secure_config_v1_t secure={0};
    secure.network=c->config.network;
    secure.delivery=c->config.delivery;
    secure.authority=c->config.authority;
    if(delivery) secure.requester=delivery;
    else { secure.responder_store=c->config.store; secure.responder_ticket=&c->reply.ticket; }
    return mesh_transport_endpoint_provision_v1(c->config.endpoints,&secure,c->config.member_private_key,
        c->config.principal_private_key,config,event,context,&s->endpoint);
}
int mesh_service_stream_control_init_v1(mesh_service_stream_control_v1_t *c,
    const mesh_service_stream_config_v1_t *config) {
    if(!c || !config || !mesh_service_control_local_hello_v1(&config->link) ||
       !config->network || !config->delivery || !config->endpoints || !config->authority || !config->store ||
       !config->member_private_key || !config->principal_private_key ||
       config->store->authority.authorize!=mesh_service_authority_authorize_v1 ||
       config->store->authority.context!=config->authority) return MESH_ERR_INVALID_ARG;
    if(c->initialized) return MESH_ERR_ALREADY_EXISTS;
    memset(c,0,sizeof(*c)); c->config=*config; c->initialized=1;
    return MESH_OK;
}
int mesh_service_stream_control_start_v1(mesh_service_stream_control_v1_t *c,
    const uint8_t target[32],const mesh_stream_mgmt_ticket_request_v1_t *message,
    const mesh_stream_transport_config_v1_t *config) {
    if(!c || !c->initialized || !target || !message || !config ||
       !message->ttl_ms || message->ttl_ms>MESH_STREAM_BIND_MAX_TTL_MS ||
       memcmp(message->stream_id,config->receiver.stream_id,MESH_STREAM_ID_SIZE) ||
       message->stream_epoch!=config->receiver.stream_epoch) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    if(c->outgoing.state!=MESH_SERVICE_STREAM_EMPTY) return MESH_ERR_BUSY;
    uint64_t mono=monotonic_ms(),wall=realtime_ms();
    if(!mono || !wall || mono>UINT64_MAX-message->ttl_ms) return MESH_ERR_NETWORK;
    mesh_service_authorizer_v1_t auth={mesh_service_authority_authorize_v1,c->config.authority};
    c->sender_config=*config; c->request_deadline=mono+message->ttl_ms;
    c->outgoing.state=MESH_SERVICE_STREAM_WAITING;
    mesh_mgmt_agent_runtime_result_t rc=mesh_service_control_request_start_v1(&c->request,
        &c->config.link,&auth,target,message,wall,mono);
    if(rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
        int result=ticket_error(c->request.last_ticket_result);
        if(result==MESH_OK) result=MESH_ERR_NETWORK;
        fail_slot(&c->outgoing,result); return result;
    }
    return MESH_OK;
}
/* The MMP peer certificate must be the same current enrolled identity as the
 * data-plane grant, including epoch/serial and certified member. Merely
 * reusing a principal key across a certificate renewal is insufficient. */
static int control_binding_current(mesh_service_stream_control_v1_t *c,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,const mesh_stream_bind_claims_v1_t *claims,
    int initiator,uint64_t wall) {
    const mesh_mgmt_dispatcher_v1_t *dispatcher=mesh_service_control_event_dispatcher_v1(&c->config.link,peer,event);
    if(!dispatcher) return 0;
    mesh_service_claim_v1_t claim;
    mesh_service_endpoint_binding_v1_t binding;
    if(!mesh_stream_bind_service_claim_v1(claims,&claim) ||
       mesh_service_authority_get_binding_v1(c->config.authority,&claim,&binding)!=MESH_OK ||
       binding.delivery!=c->config.delivery) return 0;
    const mesh_mgmt_hello_v1_t *hello=mesh_service_control_local_hello_v1(&c->config.link);
    mesh_mgmt_certificate_v1_t local;
    if(!hello || mesh_mgmt_certificate_verify_v1(hello->certificate,sizeof(hello->certificate),
        c->config.authority->trusted_issuer_key,claim.mesh_id_hash,wall,&local)!=MESH_MGMT_IDENTITY_OK)
        return 0;
    const mesh_mgmt_certificate_v1_t *remote=&dispatcher->session.remote_certificate;
    return local.principal_epoch==(initiator?binding.initiator_epoch:binding.responder_epoch) &&
        local.serial==(initiator?binding.initiator_serial:binding.responder_serial) &&
        !memcmp(local.transport_peer_id,initiator?binding.initiator_member:binding.responder_member,32u) &&
        remote->principal_epoch==(initiator?binding.responder_epoch:binding.initiator_epoch) &&
        remote->serial==(initiator?binding.responder_serial:binding.initiator_serial) &&
        !memcmp(remote->transport_peer_id,initiator?binding.responder_member:binding.initiator_member,32u);
}
mesh_stream_mgmt_ticket_result_t mesh_service_stream_control_receive_v1(
    mesh_service_stream_control_v1_t *c,p2p_peer_t *peer,const mesh_mgmt_dispatch_event_v1_t *event) {
    if(!c || !c->initialized || !event) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
    if(!mesh_service_control_event_dispatcher_v1(&c->config.link,peer,event))
        return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
    if(c->stopping) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
    uint64_t mono=monotonic_ms(),wall=realtime_ms();
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST) {
        if(!c->config.receiver) return MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE;
        if(c->incoming.state!=MESH_SERVICE_STREAM_EMPTY) return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
        mesh_stream_mgmt_ticket_result_t rc=mesh_service_control_reply_prepare_v1(&c->reply,
            &c->config.link,c->config.store,peer,event,wall,mono);
        if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
        if(!control_binding_current(c,peer,event,&c->reply.ticket.claims,0,wall)) {
            (void)mesh_service_control_reply_reset_v1(&c->reply,mono);
            return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
        }
        c->incoming.state=MESH_SERVICE_STREAM_WAITING;
        return MESH_STREAM_MGMT_TICKET_OK;
    }
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) {
        if(c->outgoing.state!=MESH_SERVICE_STREAM_WAITING) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
        mesh_stream_mgmt_ticket_result_t rc=mesh_service_control_request_receive_v1(
            &c->request,peer,event,wall,mono);
        if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
        if(!control_binding_current(c,peer,event,&c->request.delivery.ticket.claims,1,wall)) {
            fail_slot(&c->outgoing,MESH_ERR_UNAUTHORIZED);
            return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
        }
        return MESH_STREAM_MGMT_TICKET_OK;
    }
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
}
static void progress_request(mesh_service_stream_control_v1_t *c,uint64_t now) {
    mesh_service_stream_slot_v1_t *s=&c->outgoing;
    if(s->state!=MESH_SERVICE_STREAM_WAITING) return;
    if(c->request.state==MESH_SERVICE_REQUEST_FAILED) { fail_slot(s,MESH_ERR_NETWORK); return; }
    if(now>=c->request_deadline) { fail_slot(s,MESH_ERR_TIMEOUT); return; }
    if(c->request.state!=MESH_SERVICE_REQUEST_READY) return;
    mesh_stream_bind_requester_ticket_v1_t delivery={0};
    mesh_stream_mgmt_ticket_result_t tr=mesh_service_control_request_take_v1(&c->request,now,&delivery);
    int rc=ticket_error(tr);
    if(rc==MESH_OK) rc=provision(c,s,&delivery,&c->sender_config,NULL,NULL);
    if(rc==MESH_OK) rc=mesh_transport_endpoint_activate_v1(c->config.endpoints,s->endpoint);
    if(rc!=MESH_OK) fail_slot(s,rc);
    else s->state=MESH_SERVICE_STREAM_AVAILABLE;
}
static void progress_reply(mesh_service_stream_control_v1_t *c,uint64_t now) {
    mesh_service_stream_slot_v1_t *s=&c->incoming;
    if(s->state!=MESH_SERVICE_STREAM_WAITING) return;
    if(c->reply.state==MESH_SERVICE_REPLY_QUEUED) {
        mesh_stream_transport_config_v1_t config={0};
        mesh_stream_transport_event_fn event=NULL; void *context=NULL;
        const mesh_stream_bind_claims_v1_t *claims=&c->reply.ticket.claims;
        int rc=c->config.receiver(c->config.receiver_context,claims,&config,&event,&context);
        if(rc==MESH_OK) {
            memcpy(config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE);
            config.receiver.stream_epoch=claims->stream_epoch;
            rc=provision(c,s,NULL,&config,event,context);
        }
        if(rc==MESH_OK && mesh_service_control_reply_send_v1(&c->reply,now)!=MESH_MGMT_AGENT_RUNTIME_OK)
            rc=MESH_ERR_NETWORK;
        if(rc!=MESH_OK) {
            invalidate_reply(c,now); fail_slot(s,rc);
            return;
        }
    }
    if(c->reply.state!=MESH_SERVICE_REPLY_SETTLED) return;
    int rc=c->reply.native_status==P2P_OK
        ?mesh_transport_endpoint_activate_v1(c->config.endpoints,s->endpoint):MESH_ERR_NETWORK;
    if(rc!=MESH_OK) { invalidate_reply(c,now); fail_slot(s,rc); }
    else s->state=MESH_SERVICE_STREAM_AVAILABLE;
}
/* Closed association keeps the original write continuation until its
 * native terminal has drained, even if its Network is already retired. */
static void settle_control_close(mesh_service_stream_control_v1_t *c,uint64_t now) {
    if(!c->config.link.association) return;
    mesh_mgmt_association_info_v1_t info;
    if(mesh_mgmt_association_query_v1(c->config.link.association,&info)!=MESH_OK ||
       info.state!=MESH_MGMT_ASSOCIATION_CLOSED) return;
    (void)mesh_mgmt_association_settle_closed_v1(c->config.link.association);
    int rc=info.result?info.result:MESH_ERR_CLOSED;
    if(c->outgoing.state==MESH_SERVICE_STREAM_WAITING || c->outgoing.state==MESH_SERVICE_STREAM_AVAILABLE)
        fail_slot(&c->outgoing,rc);
    if(c->incoming.state==MESH_SERVICE_STREAM_WAITING || c->incoming.state==MESH_SERVICE_STREAM_AVAILABLE) {
        invalidate_reply(c,now); fail_slot(&c->incoming,rc);
    }
}
int mesh_service_stream_control_progress_v1(mesh_service_stream_control_v1_t *c) {
    if(!c || !c->initialized) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    settle_control_close(c,now);
    progress_reply(c,now); progress_request(c,now);
    /* Failed operations retire their held endpoint immediately; a pending
     * original terminal may still require the caller to take/stop later. */
    if(c->incoming.state==MESH_SERVICE_STREAM_FAILED) {
        int rc=release_slot(c,&c->incoming);
        if(rc!=MESH_OK && rc!=MESH_ERR_BUSY) return rc;
    }
    if(c->outgoing.state==MESH_SERVICE_STREAM_FAILED) {
        int rc=release_slot(c,&c->outgoing);
        if(rc!=MESH_OK && rc!=MESH_ERR_BUSY) return rc;
    }
    return MESH_OK;
}
int mesh_service_stream_control_take_v1(mesh_service_stream_control_v1_t *c,
    int initiator,mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!c || !c->initialized || (initiator!=0 && initiator!=1)) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    settle_control_close(c,monotonic_ms());
    mesh_service_stream_slot_v1_t *s=initiator?&c->outgoing:&c->incoming;
    if(s->state==MESH_SERVICE_STREAM_EMPTY) return MESH_ERR_NOT_FOUND;
    if(s->state==MESH_SERVICE_STREAM_WAITING) return MESH_ERR_BUSY;
    if(s->state==MESH_SERVICE_STREAM_AVAILABLE) {
        mesh_transport_endpoint_info_v1_t info;
        int rc=mesh_transport_endpoint_query_v1(c->config.endpoints,s->endpoint,&info);
        if(rc!=MESH_OK) return rc;
        if(info.secure_state==MESH_TRANSPORT_SECURE_CLOSED)
            fail_slot(s,info.result?info.result:MESH_ERR_CLOSED);
    }
    if(s->state==MESH_SERVICE_STREAM_FAILED) {
        if(!initiator) invalidate_reply(c,monotonic_ms());
        int rc=release_slot(c,s); if(rc!=MESH_OK) return rc;
    }
    int rc=initiator?mesh_service_control_request_cancel_v1(&c->request)
        :mesh_service_control_reply_reset_v1(&c->reply,monotonic_ms());
    if(rc!=MESH_OK) return rc;
    if(s->state==MESH_SERVICE_STREAM_AVAILABLE) *out=s->endpoint;
    rc=s->result; memset(s,0,sizeof(*s)); return rc;
}
int mesh_service_stream_control_stop_v1(mesh_service_stream_control_v1_t *c) {
    if(!c || !c->initialized) return MESH_ERR_INVALID_ARG;
    c->stopping=1;
    uint64_t now=monotonic_ms();
    settle_control_close(c,now);
    invalidate_reply(c,now);
    int a=release_slot(c,&c->outgoing),b=release_slot(c,&c->incoming);
    if(a!=MESH_OK && a!=MESH_ERR_BUSY) return a;
    if(b!=MESH_OK && b!=MESH_ERR_BUSY) return b;
    if(a==MESH_ERR_BUSY || b==MESH_ERR_BUSY || c->request.native_pending ||
       c->reply.state==MESH_SERVICE_REPLY_SENDING) return MESH_ERR_BUSY;
    a=mesh_service_control_request_cancel_v1(&c->request);
    if(a!=MESH_OK) return a;
    b=mesh_service_control_reply_reset_v1(&c->reply,monotonic_ms());
    if(b!=MESH_OK) return b;
    memset(c,0,sizeof(*c)); return MESH_OK;
}
