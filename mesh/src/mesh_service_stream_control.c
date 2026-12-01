#include "mesh_service_stream_control.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

typedef enum { NOTICE_NONE=0, NOTICE_QUEUED, NOTICE_SENDING, NOTICE_SETTLED } notice_state_t;
struct mesh_service_stream_transaction_s {
    mesh_service_stream_key_v1_t key;
    mesh_service_stream_state_t state;
    int initiator,result,notice_only;
    uint8_t target[32],connection_id[16],correlation[16];
    uint8_t notice_kind;
    notice_state_t notice_state;
    mesh_stream_ticket_terminal_code_t notice_code,remote_result;
    uint64_t notice_deadline;
    int await_result,terminal_error;
    uint64_t deadline_ms,grant_generation;
    mesh_service_claim_v1_t claim;
    mesh_transport_endpoint_handle_v1_t endpoint;
    union {
        struct {
            mesh_service_control_request_v1_t transaction;
            mesh_stream_mgmt_ticket_request_v1_t message;
            mesh_stream_transport_config_v1_t config;
        } outgoing;
        mesh_service_control_reply_v1_t reply;
    } operation;
};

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
static mesh_service_stream_key_v1_t request_key(const mesh_stream_mgmt_ticket_request_v1_t *message) {
    mesh_service_stream_key_v1_t key={.stream_epoch=message->stream_epoch,
        .admission_generation=message->admission_generation};
    memcpy(key.stream_id,message->stream_id,sizeof(key.stream_id)); return key;
}
static int same_key(const mesh_service_stream_key_v1_t *a,const mesh_service_stream_key_v1_t *b) {
    return a->stream_epoch==b->stream_epoch && a->admission_generation==b->admission_generation &&
        !memcmp(a->stream_id,b->stream_id,sizeof(a->stream_id));
}
static mesh_service_stream_transaction_t *find_slot(const mesh_service_stream_control_v1_t *c,
    int initiator,const mesh_service_stream_key_v1_t *key) {
    for(size_t i=0;i<c->capacity;++i) {
        mesh_service_stream_transaction_t *s=&c->slots[i];
        if(s->state!=MESH_SERVICE_STREAM_EMPTY && !s->notice_only && s->initiator==initiator && same_key(&s->key,key)) return s;
    }
    return NULL;
}
static mesh_service_stream_transaction_t *free_slot(mesh_service_stream_control_v1_t *c) {
    for(size_t i=0;i<c->capacity;++i)
        if(c->slots[i].state==MESH_SERVICE_STREAM_EMPTY) return &c->slots[i];
    return NULL;
}
static void fail_slot(mesh_service_stream_transaction_t *s,int rc) {
    if(s->state!=MESH_SERVICE_STREAM_FAILED) { s->result=rc; s->state=MESH_SERVICE_STREAM_FAILED; }
}
static int release_slot(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s) {
    if(!s->endpoint.registry) return MESH_OK;
    int rc=mesh_transport_endpoint_close_v1(c->config.endpoints,s->endpoint);
    if(rc!=MESH_OK) return rc;
    rc=mesh_transport_endpoint_release_v1(c->config.endpoints,s->endpoint);
    if(rc==MESH_OK) memset(&s->endpoint,0,sizeof(s->endpoint));
    return rc;
}
static void invalidate_reply(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,uint64_t now) {
    if(!s->initiator && s->operation.reply.state!=MESH_SERVICE_REPLY_EMPTY)
        (void)mesh_stream_bind_ticket_invalidate_v1(c->config.store,s->operation.reply.ticket.ticket_id,now);
}
static int cleanup_failed(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,uint64_t now) {
    invalidate_reply(c,s,now);
    return release_slot(c,s);
}
static int notice_pending(const mesh_service_stream_transaction_t *s) {
    return s->notice_state==NOTICE_QUEUED || s->notice_state==NOTICE_SENDING || s->await_result;
}
static int original_pending(const mesh_service_stream_transaction_t *s) {
    return s->initiator?s->operation.outgoing.transaction.native_pending!=0u:
        s->operation.reply.state==MESH_SERVICE_REPLY_SENDING;
}
static int reset_slot(mesh_service_stream_transaction_t *s,uint64_t now) {
    if(notice_pending(s)) return MESH_ERR_BUSY;
    int rc=s->initiator?mesh_service_control_request_cancel_v1(&s->operation.outgoing.transaction)
        :mesh_service_control_reply_reset_v1(&s->operation.reply,now);
    if(rc==MESH_OK) memset(s,0,sizeof(*s));
    return rc;
}
static int provision(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,
    const mesh_stream_bind_requester_ticket_v1_t *delivery,
    const mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn event,void *context) {
    mesh_transport_secure_config_v1_t secure={0};
    secure.network=c->config.network; secure.delivery=c->config.delivery; secure.authority=c->config.authority;
    if(delivery) secure.requester=delivery;
    else { secure.responder_store=c->config.store; secure.responder_ticket=&s->operation.reply.ticket; }
    return mesh_transport_endpoint_provision_v1(c->config.endpoints,&secure,c->config.member_private_key,
        c->config.principal_private_key,config,event,context,&s->endpoint);
}
static const mesh_mgmt_dispatcher_v1_t *target_dispatcher(mesh_service_stream_control_v1_t *c,const uint8_t target[32]) {
    const mesh_service_control_link_v1_t *link=&c->config.link;
    if(link->runtime) {
        if(link->runtime->state!=MESH_MGMT_AGENT_RUNTIME_RUNNING) return NULL;
        return mesh_mgmt_agent_router_target_dispatcher_v1(&link->runtime->router,target);
    }
    const mesh_mgmt_dispatcher_v1_t *d=mesh_mgmt_association_dispatcher_v1(link->association);
    return d && !memcmp(target,d->session.remote_certificate.managed_node_id,32u)?d:NULL;
}
/* Both supported control owners have one genuine send terminal slot.
 * The registry schedules only when that slot is available. No rejected
 * native admission is retried, and no nonce or signer sequence is advanced
 * while queued. */
static int link_writable(mesh_service_stream_control_v1_t *c) {
    if(c->config.link.runtime) return !c->config.link.runtime->response_terminal_active;
    mesh_mgmt_association_info_v1_t info;
    return mesh_mgmt_association_query_v1(c->config.link.association,&info)==MESH_OK &&
        info.state==MESH_MGMT_ASSOCIATION_ESTABLISHED && !info.pending;
}
/* Bind the authenticated control principals to the same current data-plane
 * enrollment and exact explicit backend. Returns the original local grant. */
static uint64_t control_binding(mesh_service_stream_control_v1_t *c,const mesh_mgmt_dispatcher_v1_t *d,
    const mesh_stream_bind_claims_v1_t *claims,int initiator,uint64_t wall,mesh_service_claim_v1_t *out_claim) {
    mesh_service_claim_v1_t claim;
    mesh_service_endpoint_binding_v1_t binding;
    if(!d || !mesh_stream_bind_service_claim_v1(claims,&claim) ||
       mesh_service_authority_get_binding_v1(c->config.authority,&claim,&binding)!=MESH_OK ||
       binding.delivery!=c->config.delivery) return 0u;
    const mesh_mgmt_hello_v1_t *hello=mesh_service_control_local_hello_v1(&c->config.link);
    mesh_mgmt_certificate_v1_t local;
    if(!hello || mesh_mgmt_certificate_verify_v1(hello->certificate,sizeof(hello->certificate),
        c->config.authority->trusted_issuer_key,claim.mesh_id_hash,wall,&local)!=MESH_MGMT_IDENTITY_OK) return 0u;
    const mesh_mgmt_certificate_v1_t *remote=&d->session.remote_certificate;
    int matches=local.principal_epoch==(initiator?binding.initiator_epoch:binding.responder_epoch) &&
        local.serial==(initiator?binding.initiator_serial:binding.responder_serial) &&
        !memcmp(local.transport_peer_id,initiator?binding.initiator_member:binding.responder_member,32u) &&
        remote->principal_epoch==(initiator?binding.responder_epoch:binding.initiator_epoch) &&
        remote->serial==(initiator?binding.responder_serial:binding.initiator_serial) &&
        !memcmp(remote->transport_peer_id,initiator?binding.responder_member:binding.initiator_member,32u)
        ;
    if(!matches) return 0u;
    if(out_claim) *out_claim=claim;
    return binding.grant_generation;
}
static uint64_t request_grant(mesh_service_stream_control_v1_t *c,const mesh_mgmt_dispatcher_v1_t *d,
    const mesh_stream_mgmt_ticket_request_v1_t *message,uint64_t wall,mesh_service_claim_v1_t *out_claim) {
    const mesh_mgmt_hello_v1_t *hello=mesh_service_control_local_hello_v1(&c->config.link);
    mesh_stream_bind_claims_v1_t claims={0};
    memcpy(claims.mesh_id_hash,d->session.config.expected_mesh_id_hash,32u);
    memcpy(claims.initiator_node_id,hello->managed_node_id,32u);
    memcpy(claims.initiator_principal_key,hello->management_key,32u);
    memcpy(claims.responder_node_id,d->session.remote_certificate.managed_node_id,32u);
    memcpy(claims.responder_principal_key,d->session.remote_certificate.management_key,32u);
    memcpy(claims.stream_id,message->stream_id,sizeof(claims.stream_id));
    claims.stream_epoch=message->stream_epoch; claims.admission_generation=message->admission_generation;
    claims.service=message->service;
    return control_binding(c,d,&claims,1,wall,out_claim);
}
static int original_connection(mesh_service_stream_control_v1_t *c,const mesh_service_stream_transaction_t *s) {
    const mesh_mgmt_dispatcher_v1_t *d=target_dispatcher(c,s->target);
    if(!d) {
        if(c->config.link.association) {
            mesh_mgmt_association_info_v1_t info;
            int rc=mesh_mgmt_association_query_v1(c->config.link.association,&info);
            if(rc!=MESH_OK) return rc;
            if(info.result) return info.result;
        }
        return MESH_ERR_CLOSED;
    }
    return memcmp(d->session.config.connection_id,s->connection_id,16u)?MESH_ERR_STALE_EPOCH:MESH_OK;
}
static void settle_control_close(mesh_service_stream_control_v1_t *c) {
    if(!c->config.link.association) return;
    mesh_mgmt_association_info_v1_t info;
    if(mesh_mgmt_association_query_v1(c->config.link.association,&info)==MESH_OK &&
       info.state==MESH_MGMT_ASSOCIATION_CLOSED)
        (void)mesh_mgmt_association_settle_closed_v1(c->config.link.association);
}
static int correlation_present(const uint8_t id[16]) {
    uint8_t bits=0u;
    for(size_t i=0;i<16u;++i) bits|=id[i];
    return bits!=0u;
}
static mesh_stream_ticket_terminal_code_t result_code(int rc) {
    switch(rc) {
    case MESH_ERR_CLOSED: return MESH_STREAM_TICKET_TERMINAL_CANCELLED;
    case MESH_ERR_UNAUTHORIZED: return MESH_STREAM_TICKET_TERMINAL_DENIED;
    case MESH_ERR_TIMEOUT: return MESH_STREAM_TICKET_TERMINAL_EXPIRED;
    case MESH_ERR_NOT_FOUND: return MESH_STREAM_TICKET_TERMINAL_NOT_OWNED;
    case MESH_ERR_RESOURCE_EXHAUSTED: return MESH_STREAM_TICKET_TERMINAL_CAPACITY;
    default: return MESH_STREAM_TICKET_TERMINAL_FAILED;
    }
}
static int terminal_result(mesh_stream_ticket_terminal_code_t code) {
    switch(code) {
    case MESH_STREAM_TICKET_TERMINAL_CANCELLED: return MESH_ERR_CLOSED;
    case MESH_STREAM_TICKET_TERMINAL_DENIED: return MESH_ERR_UNAUTHORIZED;
    case MESH_STREAM_TICKET_TERMINAL_EXPIRED: return MESH_ERR_TIMEOUT;
    case MESH_STREAM_TICKET_TERMINAL_NOT_OWNED: return MESH_ERR_NOT_FOUND;
    case MESH_STREAM_TICKET_TERMINAL_CAPACITY: return MESH_ERR_RESOURCE_EXHAUSTED;
    default: return MESH_ERR_NETWORK;
    }
}
static void queue_notice(mesh_service_stream_transaction_t *s,uint8_t kind,
    mesh_stream_ticket_terminal_code_t code,uint64_t now) {
    s->notice_kind=kind; s->notice_code=code; s->notice_state=NOTICE_QUEUED;
    s->await_result=kind==MESH_MGMT_KIND_STREAM_TICKET_CANCEL;
    s->notice_deadline=now>UINT64_MAX-MESH_SERVICE_STREAM_TERMINAL_TIMEOUT_MS
        ?UINT64_MAX:now+MESH_SERVICE_STREAM_TERMINAL_TIMEOUT_MS;
}
static void schedule_failure(mesh_service_stream_transaction_t *s,uint64_t now) {
    if(!s->initiator && s->notice_state==NOTICE_NONE && correlation_present(s->correlation))
        queue_notice(s,MESH_MGMT_KIND_STREAM_TICKET_TERMINAL,result_code(s->result),now);
}
static void notice_terminal(void *context,uint64_t ticket,int status) {
    mesh_service_stream_transaction_t *s=context;
    (void)ticket;
    s->notice_state=NOTICE_SETTLED;
    if(status!=P2P_OK && s->remote_result==MESH_STREAM_TICKET_TERMINAL_NONE) {
        s->terminal_error=MESH_ERR_NETWORK; s->await_result=0;
    }
}
static void progress_notice(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,
    uint64_t now,int cleaned,int *send_budget) {
    if(!notice_pending(s)) return;
    int current=original_connection(c,s);
    if(current!=MESH_OK || now>=s->notice_deadline) {
        if(s->remote_result==MESH_STREAM_TICKET_TERMINAL_NONE)
            s->terminal_error=current!=MESH_OK?current:MESH_ERR_TIMEOUT;
        s->await_result=0;
        if(s->notice_state==NOTICE_QUEUED) s->notice_state=NOTICE_SETTLED;
        return;
    }
    if(s->notice_state!=NOTICE_QUEUED || !cleaned || original_pending(s) ||
       !*send_budget || !link_writable(c)) return;
    *send_budget=0;
    uint64_t ticket=0u;
    s->notice_state=NOTICE_SENDING;
    mesh_mgmt_agent_runtime_result_t rc=mesh_service_control_lifecycle_send_v1(&c->config.link,
        s->notice_kind,s->target,s->connection_id,s->correlation,s->notice_code,notice_terminal,s,&ticket);
    if(rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
        s->notice_state=NOTICE_SETTLED; s->await_result=0; s->terminal_error=MESH_ERR_NETWORK;
    }
}
static void progress_request(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,
    uint64_t now,uint64_t wall,int *send_budget) {
    mesh_service_control_request_v1_t *r=&s->operation.outgoing.transaction;
    if(r->state==MESH_SERVICE_REQUEST_EMPTY) {
        if(!*send_budget || !link_writable(c)) return;
        *send_budget=0;
        mesh_stream_mgmt_ticket_request_v1_t message=s->operation.outgoing.message;
        message.ttl_ms=s->deadline_ms-now; /* original deadline, never renewed by queueing */
        mesh_service_authorizer_v1_t auth={mesh_service_authority_authorize_v1,c->config.authority};
        mesh_mgmt_agent_runtime_result_t rc=mesh_service_control_request_start_v1(r,
            &c->config.link,&auth,s->target,s->connection_id,s->grant_generation,&message,wall,now);
        if(rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
            int result=ticket_error(r->last_ticket_result);
            fail_slot(s,result==MESH_OK?MESH_ERR_NETWORK:result);
        } else memcpy(s->correlation,r->pending.request_message_id,16u);
        return;
    }
    if(r->state==MESH_SERVICE_REQUEST_FAILED) { fail_slot(s,MESH_ERR_NETWORK); return; }
    if(r->state!=MESH_SERVICE_REQUEST_READY) return;
    mesh_stream_bind_requester_ticket_v1_t delivery={0};
    int rc=ticket_error(mesh_service_control_request_take_v1(r,now,&delivery));
    if(rc==MESH_OK) {
        s->deadline_ms=delivery.deadline_ms;
        rc=provision(c,s,&delivery,&s->operation.outgoing.config,NULL,NULL);
    }
    if(rc==MESH_OK) rc=mesh_transport_endpoint_activate_v1(c->config.endpoints,s->endpoint);
    if(rc!=MESH_OK) fail_slot(s,rc); else s->state=MESH_SERVICE_STREAM_AVAILABLE;
}
static void progress_reply(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,
    uint64_t now,int *send_budget) {
    mesh_service_control_reply_v1_t *r=&s->operation.reply;
    if(r->state==MESH_SERVICE_REPLY_QUEUED) {
        if(!*send_budget || !link_writable(c)) return;
        *send_budget=0;
        if(!mesh_stream_bind_ticket_issued_v1(c->config.store,&r->ticket,now)) {
            fail_slot(s,MESH_ERR_UNAUTHORIZED); return;
        }
        mesh_stream_transport_config_v1_t config={0};
        mesh_stream_transport_event_fn event=NULL; void *context=NULL;
        const mesh_stream_bind_claims_v1_t *claims=&r->ticket.claims;
        int rc=c->config.receiver(c->config.receiver_context,claims,&config,&event,&context);
        if(rc==MESH_OK) {
            memcpy(config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE);
            config.receiver.stream_epoch=claims->stream_epoch;
            rc=provision(c,s,NULL,&config,event,context);
        }
        if(rc==MESH_OK && mesh_service_control_reply_send_v1(r,now)!=MESH_MGMT_AGENT_RUNTIME_OK)
            rc=MESH_ERR_NETWORK;
        if(rc!=MESH_OK) { fail_slot(s,rc); return; }
    }
    if(r->state!=MESH_SERVICE_REPLY_SETTLED) return;
    int rc=r->native_status==P2P_OK?mesh_transport_endpoint_activate_v1(c->config.endpoints,s->endpoint):MESH_ERR_NETWORK;
    if(rc!=MESH_OK) fail_slot(s,rc); else s->state=MESH_SERVICE_STREAM_AVAILABLE;
}
int mesh_service_stream_control_init_v1(mesh_service_stream_control_v1_t *c,
    const mesh_service_stream_config_v1_t *config,size_t capacity) {
    if(!c || !config || !capacity || capacity>MESH_SERVICE_STREAM_CONTROL_LIMIT ||
       !mesh_service_control_local_hello_v1(&config->link) ||
       !config->network || !config->delivery || !config->endpoints || !config->authority || !config->store ||
       !config->member_private_key || !config->principal_private_key ||
       config->store->authority.authorize!=mesh_service_authority_authorize_v1 ||
       config->store->authority.context!=config->authority) return MESH_ERR_INVALID_ARG;
    if(c->initialized) return MESH_ERR_ALREADY_EXISTS;
    mesh_service_stream_transaction_t *slots=calloc(capacity,sizeof(*slots));
    if(!slots) return MESH_ERR_NO_MEMORY;
    if(config->link.association) {
        int rc=mesh_mgmt_association_acquire_control_v1(config->link.association,config->network,config->authority,c);
        if(rc!=MESH_OK) { free(slots); return rc; }
    }
    memset(c,0,sizeof(*c)); c->config=*config; c->capacity=capacity; c->slots=slots; c->initialized=1;
    return MESH_OK;
}
int mesh_service_stream_control_start_v1(mesh_service_stream_control_v1_t *c,
    const uint8_t target[32],const mesh_stream_mgmt_ticket_request_v1_t *message,
    const mesh_stream_transport_config_v1_t *config,uint64_t deadline_ms) {
    if(!c || !c->initialized || !target || !message || !config ||
       memcmp(message->stream_id,config->receiver.stream_id,MESH_STREAM_ID_SIZE) ||
       message->stream_epoch!=config->receiver.stream_epoch) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    if(c->processing) return MESH_ERR_BUSY;
    uint8_t payload[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE]; size_t len=0u;
    if(mesh_stream_mgmt_ticket_request_encode_v1(message,payload,sizeof(payload),&len)!=MESH_STREAM_MGMT_TICKET_OK)
        return MESH_ERR_INVALID_ARG;
    mesh_service_stream_key_v1_t key=request_key(message);
    if(find_slot(c,1,&key)) return MESH_ERR_ALREADY_EXISTS;
    mesh_service_stream_transaction_t *s=free_slot(c);
    if(!s) return MESH_ERR_RESOURCE_EXHAUSTED;
    uint64_t now=monotonic_ms(),wall=realtime_ms();
    if(!now || !wall) return MESH_ERR_NETWORK;
    if(deadline_ms<=now) return MESH_ERR_TIMEOUT;
    if(deadline_ms-now>message->ttl_ms) return MESH_ERR_INVALID_ARG;
    s->key=key; s->initiator=1; s->state=MESH_SERVICE_STREAM_WAITING;
    memcpy(s->target,target,32u);
    s->deadline_ms=deadline_ms;
    s->operation.outgoing.message=*message; s->operation.outgoing.config=*config;
    const mesh_mgmt_dispatcher_v1_t *d=target_dispatcher(c,target);
    if(!d) { fail_slot(s,MESH_ERR_NOT_FOUND); return s->result; }
    if(!(d->session.negotiated.features&MESH_MGMT_FEATURE_STREAM_TICKET)) {
        fail_slot(s,MESH_ERR_UNSUPPORTED); return s->result;
    }
    s->grant_generation=request_grant(c,d,message,wall,&s->claim);
    if(!s->grant_generation) { fail_slot(s,MESH_ERR_UNAUTHORIZED); return s->result; }
    memcpy(s->connection_id,d->session.config.connection_id,16u);
    /* Do not bypass existing queued slots. If another transaction is
     * waiting to send, the rotating progress scheduler selects the next. */
    for(size_t i=0;i<c->capacity;++i) {
        mesh_service_stream_transaction_t *other=&c->slots[i];
        if(other!=s && other->state==MESH_SERVICE_STREAM_WAITING &&
           (other->initiator?other->operation.outgoing.transaction.state==MESH_SERVICE_REQUEST_EMPTY:
            other->operation.reply.state==MESH_SERVICE_REPLY_QUEUED)) return MESH_OK;
    }
    int send_budget=1;
    c->processing=1; progress_request(c,s,now,wall,&send_budget); c->processing=0;
    return s->result;
}
/* Correlation belongs to this exact verified original connection. For a
 * cancellation after handoff or unknown request, a bounded notice-only
 * slot can report NOT_OWNED without touching application endpoints. */
static mesh_service_stream_transaction_t *correlated_slot(mesh_service_stream_control_v1_t *c,
    int initiator,const uint8_t id[16],const mesh_mgmt_dispatcher_v1_t *d,
    const mesh_mgmt_dispatch_event_v1_t *event) {
    for(size_t i=0;i<c->capacity;++i) {
        mesh_service_stream_transaction_t *s=&c->slots[i];
        if(s->state!=MESH_SERVICE_STREAM_EMPTY && s->initiator==initiator &&
           !memcmp(id,s->correlation,16u) &&
           !memcmp(s->target,event->envelope.header.origin_node_id,32u) &&
           !memcmp(s->connection_id,d->session.config.connection_id,16u)) return s;
    }
    return NULL;
}
static void init_notice(mesh_service_stream_transaction_t *s,const mesh_mgmt_dispatcher_v1_t *d,
    const mesh_mgmt_dispatch_event_v1_t *event,const uint8_t id[16],int result,uint64_t now) {
    s->state=MESH_SERVICE_STREAM_FAILED; s->notice_only=1; s->result=result;
    memcpy(s->target,event->envelope.header.origin_node_id,32u);
    memcpy(s->connection_id,d->session.config.connection_id,16u);
    memcpy(s->correlation,id,16u);
    schedule_failure(s,now);
}
static mesh_stream_mgmt_ticket_result_t receive_notice(mesh_service_stream_control_v1_t *c,
    const mesh_mgmt_dispatcher_v1_t *d,const mesh_mgmt_dispatch_event_v1_t *event,uint64_t now) {
    const mesh_mgmt_hello_v1_t *hello=mesh_service_control_local_hello_v1(&c->config.link);
    if(d->session.remote_certificate.principal_type!=MESH_MGMT_PRINCIPAL_NODE ||
       event->envelope.header.forward_budget ||
       memcmp(event->envelope.header.target_node_id,hello->managed_node_id,32u))
        return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
    uint8_t id[16]; mesh_stream_ticket_terminal_code_t code;
    mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_lifecycle_decode_v1(event->kind,
        event->envelope.frame.payload,event->envelope.frame.payload_len,id,&code);
    if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL) {
        mesh_service_stream_transaction_t *s=correlated_slot(c,0,id,d,event);
        if(!s) {
            s=free_slot(c);
            if(!s) return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
            init_notice(s,d,event,id,MESH_ERR_NOT_FOUND,now);
            return MESH_STREAM_MGMT_TICKET_OK;
        }
        fail_slot(s,MESH_ERR_CLOSED); invalidate_reply(c,s,now);
        schedule_failure(s,now);
        return MESH_STREAM_MGMT_TICKET_OK;
    }
    mesh_service_stream_transaction_t *s=correlated_slot(c,1,id,d,event);
    if(!s || s->remote_result!=MESH_STREAM_TICKET_TERMINAL_NONE)
        return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
    s->remote_result=code; s->await_result=0; s->terminal_error=MESH_OK;
    /* A negative result may precede a queued CANCEL; do not send a second
     * lifecycle request if the actual remote terminal is already known. */
    if(s->notice_state==NOTICE_QUEUED) s->notice_state=NOTICE_SETTLED;
    fail_slot(s,terminal_result(code));
    if(s->notice_kind==MESH_MGMT_KIND_STREAM_TICKET_CANCEL)
        s->result=terminal_result(code);
    return MESH_STREAM_MGMT_TICKET_OK;
}
mesh_stream_mgmt_ticket_result_t mesh_service_stream_control_receive_v1(
    mesh_service_stream_control_v1_t *c,p2p_peer_t *peer,const mesh_mgmt_dispatch_event_v1_t *event) {
    if(!c || !c->initialized || !event) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
    const mesh_mgmt_dispatcher_v1_t *d=mesh_service_control_event_dispatcher_v1(&c->config.link,peer,event);
    if(!d) return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
    if(c->stopping) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
    uint64_t now=monotonic_ms(),wall=realtime_ms();
    if(!now || !wall) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL ||
       event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_TERMINAL)
        return receive_notice(c,d,event,now);
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST) {
        mesh_stream_mgmt_ticket_request_v1_t message;
        mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_request_decode_v1(
            event->envelope.frame.payload,event->envelope.frame.payload_len,&message);
        if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
        mesh_service_stream_key_v1_t key=request_key(&message);
        if(find_slot(c,0,&key)) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
        mesh_service_stream_transaction_t *s=free_slot(c);
        if(!s) return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
        /* Negative results may only address an authenticated targeted NODE
         * request on this original connection. No new authorization. */
        const mesh_mgmt_hello_v1_t *hello=mesh_service_control_local_hello_v1(&c->config.link);
        if(d->session.remote_certificate.principal_type!=MESH_MGMT_PRINCIPAL_NODE ||
           event->envelope.header.forward_budget ||
           memcmp(event->envelope.header.target_node_id,hello->managed_node_id,32u))
            return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
        if(!c->config.receiver) {
            init_notice(s,d,event,event->envelope.header.message_id,MESH_ERR_UNAUTHORIZED,now);
            return MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE;
        }
        mesh_service_control_reply_v1_t *r=&s->operation.reply;
        rc=mesh_service_control_reply_prepare_v1(r,&c->config.link,c->config.store,peer,event,wall,now);
        if(rc!=MESH_STREAM_MGMT_TICKET_OK) {
            memset(s,0,sizeof(*s));
            init_notice(s,d,event,event->envelope.header.message_id,ticket_error(rc),now);
            return rc;
        }
        s->grant_generation=control_binding(c,d,&r->ticket.claims,0,wall,&s->claim);
        if(!s->grant_generation) {
            (void)mesh_service_control_reply_reset_v1(r,now); memset(s,0,sizeof(*s));
            init_notice(s,d,event,event->envelope.header.message_id,MESH_ERR_UNAUTHORIZED,now);
            return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
        }
        s->key=key; s->state=MESH_SERVICE_STREAM_WAITING;
        s->deadline_ms=r->ticket.expires_at_ms;
        memcpy(s->correlation,event->envelope.header.message_id,16u);
        memcpy(s->target,r->target,32u); memcpy(s->connection_id,r->connection_id,16u);
        return MESH_STREAM_MGMT_TICKET_OK;
    }
    if(event->type==MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) {
        uint8_t correlation[16]; mesh_stream_bind_ticket_v1_t ticket;
        mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_issued_decode_v1(
            event->envelope.frame.payload,event->envelope.frame.payload_len,correlation,&ticket);
        if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
        for(size_t i=0;i<c->capacity;++i) {
            mesh_service_stream_transaction_t *s=&c->slots[i];
            if(!s->initiator || s->state!=MESH_SERVICE_STREAM_WAITING) continue;
            mesh_service_control_request_v1_t *r=&s->operation.outgoing.transaction;
            if(r->state!=MESH_SERVICE_REQUEST_WAITING || !r->pending.authorization_generation ||
               memcmp(correlation,r->pending.request_message_id,16u) ||
               memcmp(s->connection_id,d->session.config.connection_id,16u)) continue;
            if(now>=s->deadline_ms) { fail_slot(s,MESH_ERR_TIMEOUT); return MESH_STREAM_MGMT_TICKET_EXPIRED; }
            rc=mesh_service_control_request_receive_v1(r,peer,event,wall,now);
            if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
            if(control_binding(c,d,&r->delivery.ticket.claims,1,wall,NULL)!=s->grant_generation) {
                fail_slot(s,MESH_ERR_UNAUTHORIZED); return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
            }
            return MESH_STREAM_MGMT_TICKET_OK;
        }
        return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
    }
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
}
/* One owner-side lifecycle fence shared by progress and handoff. Keep the
 * original authorization generation even before the first signed write
 * and after ticket delivery. A later grant never resurrects this slot.
 * Only unclaimed endpoints are inspected or retired here. */
static int refresh_slot(mesh_service_stream_control_v1_t *c,mesh_service_stream_transaction_t *s,uint64_t now) {
    if(s->state==MESH_SERVICE_STREAM_FAILED) return MESH_OK;
    int rc=original_connection(c,s);
    if(rc!=MESH_OK) { fail_slot(s,rc); return MESH_OK; }
    if(now>=s->deadline_ms) { fail_slot(s,MESH_ERR_TIMEOUT); return MESH_OK; }
    if(mesh_service_authority_authorize_v1(c->config.authority,&s->claim)!=s->grant_generation) {
        fail_slot(s,MESH_ERR_UNAUTHORIZED); return MESH_OK;
    }
    if(s->state==MESH_SERVICE_STREAM_AVAILABLE) {
        mesh_transport_endpoint_info_v1_t info;
        rc=mesh_transport_endpoint_query_v1(c->config.endpoints,s->endpoint,&info);
        if(rc!=MESH_OK) return rc;
        if(info.secure_state==MESH_TRANSPORT_SECURE_CLOSED)
            fail_slot(s,info.result?info.result:MESH_ERR_CLOSED);
    }
    return MESH_OK;
}
int mesh_service_stream_control_progress_v1(mesh_service_stream_control_v1_t *c) {
    if(!c || !c->initialized) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    if(c->processing) return MESH_ERR_BUSY;
    uint64_t now=monotonic_ms(),wall=realtime_ms();
    if(!now || !wall) return MESH_ERR_NETWORK;
    c->processing=1; settle_control_close(c);
    int rc=MESH_OK,send_budget=1;
    for(size_t i=0;i<c->capacity;++i) {
        mesh_service_stream_transaction_t *s=&c->slots[(c->cursor+i)%c->capacity];
        if(s->state==MESH_SERVICE_STREAM_EMPTY) continue;
        int current=refresh_slot(c,s,now);
        if(current!=MESH_OK) { if(rc==MESH_OK) rc=current; continue; }
        if(s->state==MESH_SERVICE_STREAM_WAITING) {
            if(s->initiator) progress_request(c,s,now,wall,&send_budget);
            else progress_reply(c,s,now,&send_budget);
        }
        if(s->state==MESH_SERVICE_STREAM_FAILED) {
            schedule_failure(s,now);
            int cleaned=cleanup_failed(c,s,now);
            if(cleaned!=MESH_OK && cleaned!=MESH_ERR_BUSY && rc==MESH_OK) rc=cleaned;
            progress_notice(c,s,now,cleaned==MESH_OK,&send_budget);
            if(s->notice_only && cleaned==MESH_OK && !notice_pending(s) && !original_pending(s))
                (void)reset_slot(s,now);
        }
    }
    c->cursor=(c->cursor+1u)%c->capacity; c->processing=0; return rc;
}
int mesh_service_stream_control_query_v1(const mesh_service_stream_control_v1_t *c,int initiator,
    const mesh_service_stream_key_v1_t *key,mesh_service_stream_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!c || !c->initialized || !key || (initiator!=0 && initiator!=1)) return MESH_ERR_INVALID_ARG;
    const mesh_service_stream_transaction_t *s=find_slot(c,initiator,key);
    if(!s) return MESH_ERR_NOT_FOUND;
    out->state=s->state; out->result=s->result;
    out->terminal_pending=notice_pending(s); out->terminal_error=s->terminal_error;
    out->remote_result=s->remote_result;
    if(initiator) {
        out->native_pending=s->operation.outgoing.transaction.native_pending;
        out->native_status=s->operation.outgoing.transaction.native_status;
    } else {
        out->native_pending=s->operation.reply.state==MESH_SERVICE_REPLY_SENDING;
        out->native_status=s->operation.reply.native_status;
        memcpy(out->ticket_id,s->operation.reply.ticket.ticket_id,sizeof(out->ticket_id));
    }
    return MESH_OK;
}
int mesh_service_stream_control_take_v1(mesh_service_stream_control_v1_t *c,int initiator,
    const mesh_service_stream_key_v1_t *key,mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!c || !c->initialized || !key || (initiator!=0 && initiator!=1)) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    if(c->processing) return MESH_ERR_BUSY;
    mesh_service_stream_transaction_t *s=find_slot(c,initiator,key);
    if(!s) return MESH_ERR_NOT_FOUND;
    settle_control_close(c);
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    int current=refresh_slot(c,s,now);
    if(current!=MESH_OK) return current;
    if(s->state==MESH_SERVICE_STREAM_WAITING) return MESH_ERR_BUSY;
    if(s->state==MESH_SERVICE_STREAM_FAILED) {
        schedule_failure(s,now);
        int rc=cleanup_failed(c,s,now); if(rc!=MESH_OK) return rc;
        if(notice_pending(s)) return MESH_ERR_BUSY;
    }
    int result=s->terminal_error && s->notice_kind==MESH_MGMT_KIND_STREAM_TICKET_CANCEL &&
        s->remote_result==MESH_STREAM_TICKET_TERMINAL_NONE?s->terminal_error:s->result;
    mesh_transport_endpoint_handle_v1_t endpoint=s->endpoint;
    int rc=reset_slot(s,now);
    if(rc!=MESH_OK) return rc;
    if(result==MESH_OK) *out=endpoint;
    return result;
}
int mesh_service_stream_control_cancel_v1(mesh_service_stream_control_v1_t *c,int initiator,
    const mesh_service_stream_key_v1_t *key) {
    if(!c || !c->initialized || !key || (initiator!=0 && initiator!=1)) return MESH_ERR_INVALID_ARG;
    if(c->stopping) return MESH_ERR_CLOSED;
    if(c->processing) return MESH_ERR_BUSY;
    mesh_service_stream_transaction_t *s=find_slot(c,initiator,key);
    if(!s) return MESH_ERR_NOT_FOUND;
    uint64_t now=monotonic_ms(); if(!now) return MESH_ERR_NETWORK;
    if(s->state!=MESH_SERVICE_STREAM_FAILED) {
        fail_slot(s,MESH_ERR_CLOSED);
        if(s->initiator && correlation_present(s->correlation))
            queue_notice(s,MESH_MGMT_KIND_STREAM_TICKET_CANCEL,MESH_STREAM_TICKET_TERMINAL_NONE,now);
        else schedule_failure(s,now);
    }
    int rc=cleanup_failed(c,s,now);
    return rc==MESH_ERR_BUSY?MESH_OK:rc;
}
int mesh_service_stream_control_idle_v1(const mesh_service_stream_control_v1_t *c) {
    for(size_t i=0;i<c->capacity;++i)
        if(c->slots[i].state!=MESH_SERVICE_STREAM_EMPTY) return 0;
    return 1;
}
int mesh_service_stream_control_stop_v1(mesh_service_stream_control_v1_t *c) {
    if(!c || !c->initialized) return MESH_ERR_INVALID_ARG;
    if(c->processing) return MESH_ERR_BUSY;
    uint64_t now=monotonic_ms(); if(!now) return MESH_ERR_NETWORK;
    c->stopping=1; settle_control_close(c);
    int result=MESH_OK;
    for(size_t i=0;i<c->capacity;++i) {
        mesh_service_stream_transaction_t *s=&c->slots[i];
        if(s->state==MESH_SERVICE_STREAM_EMPTY) continue;
        fail_slot(s,MESH_ERR_CLOSED);
        /* Stop abandons unsent notices and remote-result waits, never an
         * already admitted native callback. */
        if(s->notice_state==NOTICE_QUEUED) s->notice_state=NOTICE_SETTLED;
        s->await_result=0;
        int rc=cleanup_failed(c,s,now);
        if(rc==MESH_OK) rc=reset_slot(s,now);
        if(rc!=MESH_OK && (result==MESH_OK || result==MESH_ERR_BUSY)) result=rc;
    }
    if(result!=MESH_OK) return result;
    if(c->config.link.association) {
        int rc=mesh_mgmt_association_release_control_v1(c->config.link.association,c);
        if(rc!=MESH_OK) return rc;
    }
    free(c->slots); memset(c,0,sizeof(*c)); return MESH_OK;
}
