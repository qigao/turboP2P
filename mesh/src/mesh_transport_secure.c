#include "mesh_transport_secure.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_record_carrier.h"
#include "../../p2p/src/security/p2p_noise_backend.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

#define TAG MESH_TRANSPORT_SECURE_TAG
#define DATA_KIND 4u
#define HANDSHAKE_MAX 128u
struct mesh_transport_secure_s {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_service_authority_v1_t *authority;
    mesh_service_claim_v1_t claim;
    mesh_stream_bind_store_v1_t *store;
    mesh_stream_bind_ticket_v1_t ticket;
    mesh_stream_bind_initiator_v1_t initiator_bind;
    uint64_t deadline_ms;
    int initiator,owns_ticket;
    uint8_t principal_private[32],prepared[MESH_STREAM_BIND_INIT_SIZE];
    size_t prepared_length;
    unsigned bind_step;
    mesh_service_endpoint_binding_v1_t binding;
    mesh_record_carrier_t *record;
    p2p_noise_backend_handshake_t handshake;
    p2p_noise_backend_session_t cipher;
    uint8_t transcript[32];
    mesh_transport_secure_state_t state;
    unsigned step;
    size_t plain_limit,body_limit;
};
static int nonzero(const uint8_t *p,size_t n) {
    uint8_t b=0; for(size_t i=0;i<n;++i) b|=p[i]; return b!=0;
}
static void put64(uint8_t *p,uint64_t v) {
    for(size_t i=0;i<8u;++i) p[i]=(uint8_t)(v>>(56u-8u*i));
}
void mesh_transport_secure_close_v1(mesh_transport_secure_t *s) {
    if(!s) return;
    s->state=MESH_TRANSPORT_SECURE_CLOSED;
    mesh_record_carrier_close_v1(s->record,MESH_ERR_CLOSED);
    if(s->owns_ticket) {
        (void)mesh_stream_bind_ticket_invalidate_v1(s->store,s->ticket.ticket_id,monotonic_ms());
        s->owns_ticket=0;
    }
    mesh_mgmt_crypto_wipe(s->principal_private,32u);
    mesh_mgmt_crypto_wipe(&s->initiator_bind,sizeof(s->initiator_bind));
    mesh_mgmt_crypto_wipe(s->prepared,sizeof(s->prepared)); s->prepared_length=0u;
    p2p_noise_backend_handshake_destroy(&s->handshake);
    p2p_noise_backend_session_destroy(&s->cipher);
    mesh_mgmt_crypto_wipe(s->transcript,32u);
}
static int fail(mesh_transport_secure_t *s,int rc) {
    mesh_record_carrier_close_v1(s->record,rc);
    mesh_transport_secure_close_v1(s);
    return rc;
}
static void record_failed(void *context,int rc) {
    (void)rc;
    mesh_transport_secure_close_v1(context);
}
int mesh_transport_secure_destroy_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_OK;
    mesh_transport_secure_close_v1(s);
    int rc=mesh_record_carrier_destroy_v1(s->record);
    if(rc!=MESH_OK) return rc;
    free(s); return MESH_OK;
}
/* Policy-only callback: carrier owns path revalidation and record lifetime. */
static int authorize_record(void *context) {
    mesh_transport_secure_t *s=context;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    uint64_t now=monotonic_ms();
    if(!now || now>=s->deadline_ms) return MESH_ERR_TIMEOUT;
    uint64_t grant=mesh_service_authority_authorize_v1(s->authority,&s->claim);
    if(grant!=s->binding.grant_generation) return MESH_ERR_UNAUTHORIZED;
    if(s->store) {
        int current=(s->state==MESH_TRANSPORT_SECURE_READY || s->state==MESH_TRANSPORT_SECURE_DRAINING)
            ? mesh_stream_bind_ticket_current_v1(s->store,&s->ticket,now)
            : s->owns_ticket
              ? mesh_stream_bind_ticket_challenge_current_v1(s->store,&s->ticket,s->transcript,now)
              : mesh_stream_bind_ticket_issued_v1(s->store,&s->ticket,now);
        if(!current) return MESH_ERR_UNAUTHORIZED;
    }
    return MESH_OK;
}
int mesh_transport_secure_revalidate_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    return mesh_record_carrier_revalidate_v1(s->record);
}
mesh_transport_secure_state_t mesh_transport_secure_state_v1(const mesh_transport_secure_t *s) {
    return s?s->state:MESH_TRANSPORT_SECURE_CLOSED;
}
int mesh_transport_secure_pending_v1(const mesh_transport_secure_t *s) {
    return s && mesh_record_carrier_pending_v1(s->record);
}
int mesh_transport_secure_get_terminal_v1(const mesh_transport_secure_t *s,
    mesh_fabric_send_terminal_v1_t *out,int *result,size_t *record_size) {
    if(!s) return MESH_ERR_INVALID_ARG;
    return mesh_record_carrier_get_terminal_v1(s->record,out,result,record_size);
}

/* Fixed canonical prologue: domain, session ID, selected backend, ordered
 * managed principals, certified member IDs and certificate epochs/serials,
 * exact service scope. No owner-local generation or struct padding. */
static size_t prologue(const mesh_transport_secure_t *s,uint8_t *out) {
    static const uint8_t domain[]="TurboMesh-MTP-Noise-XX-v1.2";
    const mesh_service_claim_v1_t *c=&s->claim;
    const mesh_service_endpoint_binding_v1_t *b=&s->binding;
    size_t n=sizeof(domain)-1u;
    memcpy(out,domain,n);
    memcpy(out+n,s->ticket.ticket_id,32u); n+=32u;
    out[n++]=(uint8_t)s->delivery->mode;
    memcpy(out+n,c->mesh_id_hash,32u); n+=32u;
    memcpy(out+n,c->initiator_node_id,32u); n+=32u;
    memcpy(out+n,c->initiator_principal_key,32u); n+=32u;
    memcpy(out+n,c->responder_node_id,32u); n+=32u;
    memcpy(out+n,c->responder_principal_key,32u); n+=32u;
    memcpy(out+n,b->initiator_member,32u); n+=32u;
    memcpy(out+n,b->responder_member,32u); n+=32u;
    put64(out+n,b->initiator_epoch); n+=8u; put64(out+n,b->initiator_serial); n+=8u;
    put64(out+n,b->responder_epoch); n+=8u; put64(out+n,b->responder_serial); n+=8u;
    memcpy(out+n,s->ticket.claims.stream_id,16u); n+=16u;
    put64(out+n,s->ticket.claims.stream_epoch); n+=8u;
    put64(out+n,s->ticket.claims.admission_generation); n+=8u;
    put64(out+n,s->ticket.issued_at_ms); n+=8u;
    put64(out+n,s->ticket.expires_at_ms); n+=8u;
    if(!mesh_service_scope_encode_v1(&c->service,out+n)) return 0u;
    return n+MESH_SERVICE_SCOPE_WIRE_SIZE;
}
int mesh_transport_secure_create_v1(const mesh_transport_secure_config_v1_t *cfg,
    const uint8_t key[32],const uint8_t principal[32],mesh_transport_secure_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!cfg || !key || !principal || !cfg->network || !cfg->authority || !cfg->delivery ||
       !cfg->delivery->resolve || !cfg->delivery->send ||
       (cfg->delivery->mode!=MESH_DELIVERY_DIRECT && cfg->delivery->mode!=MESH_DELIVERY_ROUTED) ||
       !cfg->record_plain_limit || cfg->record_plain_limit>P2P_NOISE_MAX_PLAINTEXT_SIZE ||
       (cfg->requester ? (cfg->responder_store || cfg->responder_ticket)
                       : (!cfg->responder_store || !cfg->responder_ticket)))
        return MESH_ERR_INVALID_ARG;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    mesh_transport_secure_t *s=calloc(1u,sizeof(*s));
    if(!s) return MESH_ERR_NO_MEMORY;
    s->network=cfg->network; s->authority=cfg->authority; s->delivery=cfg->delivery;
    s->initiator=cfg->requester!=NULL; s->store=cfg->responder_store;
    s->ticket=s->initiator?cfg->requester->ticket:*cfg->responder_ticket;
    int rc=MESH_ERR_UNAUTHORIZED;
    if(!mesh_stream_bind_service_claim_v1(&s->ticket.claims,&s->claim) ||
       !nonzero(s->ticket.ticket_id,16u)) goto bad;
    rc=mesh_service_authority_get_binding_v1(s->authority,&s->claim,&s->binding);
    if(rc!=MESH_OK) goto bad;
    rc=MESH_ERR_UNAUTHORIZED;
    if(s->binding.delivery!=cfg->delivery) goto bad;
    if(s->initiator) {
        mesh_service_authorizer_v1_t a={mesh_service_authority_authorize_v1,s->authority};
        mesh_stream_bind_requester_ticket_v1_t checked={0};
        if(cfg->requester->authorization_generation!=s->binding.grant_generation ||
           mesh_stream_bind_requester_ticket_accept_v1(&s->ticket,&a,
             cfg->requester->authorization_generation,cfg->requester->request_started_ms,now,&checked)
             !=MESH_STREAM_BIND_OK ||
           checked.deadline_ms!=cfg->requester->deadline_ms) goto bad;
        s->deadline_ms=checked.deadline_ms;
    } else {
        if(s->store->authority.authorize!=mesh_service_authority_authorize_v1 ||
           s->store->authority.context!=s->authority ||
           !mesh_stream_bind_ticket_issued_v1(s->store,&s->ticket,now)) goto bad;
        s->deadline_ms=s->ticket.expires_at_ms;
    }
    const uint8_t *local=s->initiator?s->binding.initiator_member:s->binding.responder_member;
    const uint8_t *remote=s->initiator?s->binding.responder_member:s->binding.initiator_member;
    const uint8_t *expected=s->initiator?s->claim.initiator_principal_key:s->claim.responder_principal_key;
    uint8_t pub[32];
    if(p2p_public_key_from_private_key(key,pub)!=P2P_OK || !mesh_mgmt_crypto_equal_32(pub,local) ||
       mesh_mgmt_ed25519_public_from_private(principal,pub)!=MESH_MGMT_CRYPTO_OK ||
       !mesh_mgmt_crypto_equal_32(pub,expected)) goto bad;
    memcpy(s->principal_private,principal,32u);
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,s->claim.mesh_id_hash,32u);
    memcpy(target.network_uid.bytes,s->claim.service.network_uid,16u);
    memcpy(target.member_id,remote,32u);
    target.protocol_id=MESH_TRANSPORT_SECURE_PROTOCOL_ID; target.major=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR;
    target.minor=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR;
    mesh_delivery_path_v1_t path;
    rc=s->delivery->resolve(s->network,&target,&path);
    if(rc!=MESH_OK) goto bad;
    if(!mesh_mgmt_crypto_equal_32(path.source_member_id,local) ||
       path.first_hop.network_generation!=s->claim.service.network_generation ||
       path.first_hop.policy_epoch!=s->claim.service.policy_epoch) {
        rc=MESH_ERR_UNAUTHORIZED; goto bad;
    }
    s->plain_limit=cfg->record_plain_limit;
    s->body_limit=s->plain_limit+TAG;
    if(s->body_limit<MESH_STREAM_BIND_INIT_SIZE+TAG) s->body_limit=MESH_STREAM_BIND_INIT_SIZE+TAG;
    if(s->body_limit<HANDSHAKE_MAX) s->body_limit=HANDSHAKE_MAX;
    mesh_record_carrier_config_v1_t record={0};
    record.network=s->network; record.delivery=s->delivery; record.path=path;
    memcpy(record.magic,"MTS1",4u); memcpy(record.association_prefix,s->ticket.ticket_id,16u);
    record.body_limit=s->body_limit;
    for(size_t i=0;i<3u;++i) { record.min_body[i]=1u; record.max_body[i]=HANDSHAKE_MAX; }
    record.min_body[3]=TAG+1u; record.max_body[3]=s->body_limit;
    record.authorize=authorize_record; record.on_failed=record_failed; record.context=s;
    rc=mesh_record_carrier_create_v1(&record,&s->record);
    if(rc!=MESH_OK) goto bad;
    uint8_t scope[640];
    size_t n=prologue(s,scope);
    if(!n || p2p_noise_backend_init(&s->handshake,s->initiator,key,scope,n)!=P2P_OK) {
        rc=MESH_ERR_NETWORK; goto bad;
    }
    s->state=MESH_TRANSPORT_SECURE_HANDSHAKE; s->step=1u; s->bind_step=1u;
    *out=s; return MESH_OK;
bad:
    (void)mesh_transport_secure_destroy_v1(s); return rc;
}
static int split(mesh_transport_secure_t *s) {
    if(p2p_noise_backend_split(&s->handshake,&s->cipher)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    if(!mesh_mgmt_crypto_equal_32(s->handshake.remote_static_public,mesh_record_carrier_path_v1(s->record)->target.member_id))
        return fail(s,MESH_ERR_UNAUTHORIZED);
    memcpy(s->transcript,s->handshake.handshake_hash,32u);
    p2p_noise_backend_handshake_destroy(&s->handshake);
    return MESH_OK;
}
int mesh_transport_secure_progress_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    int rc=mesh_record_carrier_progress_v1(s->record); if(rc!=MESH_OK) return rc;
    if(mesh_record_carrier_closed_v1(s->record)) {
        mesh_transport_secure_close_v1(s); return MESH_OK;
    }
    if(!mesh_record_carrier_pending_v1(s->record)) {
        if(s->step==4u && s->state==MESH_TRANSPORT_SECURE_HANDSHAKE)
            s->state=MESH_TRANSPORT_SECURE_BINDING;
        else if(s->state==MESH_TRANSPORT_SECURE_BINDING && s->initiator && s->bind_step==4u)
            s->state=MESH_TRANSPORT_SECURE_READY;
    }
    return MESH_OK;
}
int mesh_transport_secure_drain_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->state!=MESH_TRANSPORT_SECURE_READY) return fail(s,MESH_ERR_UNAUTHORIZED);
    rc=mesh_record_carrier_drain_v1(s->record); if(rc!=MESH_OK) return rc;
    s->state=MESH_TRANSPORT_SECURE_DRAINING;
    p2p_noise_backend_session_destroy(&s->cipher);
    mesh_mgmt_crypto_wipe(s->transcript,32u);
    return MESH_OK;
}
static int write_turn(const mesh_transport_secure_t *s,unsigned step) {
    return s->initiator ? (step==1u || step==3u) : step==2u;
}
static int bind_failure(mesh_transport_secure_t *s,mesh_stream_bind_result_t rc) {
    if(rc==MESH_STREAM_BIND_EXPIRED) return fail(s,MESH_ERR_TIMEOUT);
    if(rc==MESH_STREAM_BIND_RESOURCE_EXHAUSTED) return fail(s,MESH_ERR_RESOURCE_EXHAUSTED);
    if(rc==MESH_STREAM_BIND_CRYPTO_FAILURE || rc==MESH_STREAM_BIND_RANDOM_FAILURE)
        return fail(s,MESH_ERR_NETWORK);
    return fail(s,MESH_ERR_UNAUTHORIZED);
}
static int send_encrypted(mesh_transport_secure_t *s,const uint8_t *plain,size_t length) {
    size_t n=0u;
    uint8_t *tx=mesh_record_carrier_tx_buffer_v1(s->record);
    if(p2p_noise_backend_encrypt(&s->cipher,plain,length,tx,s->body_limit,&n)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    int rc=mesh_record_carrier_send_v1(s->record,DATA_KIND,n);
    return rc==MESH_OK?rc:fail(s,rc);
}
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_transport_secure_pending_v1(s)) return MESH_ERR_BUSY;
    if(s->state==MESH_TRANSPORT_SECURE_HANDSHAKE) {
        if(!write_turn(s,s->step)) return MESH_ERR_INVALID_ARG;
        unsigned kind=s->step;
        size_t n=0u;
        uint8_t *tx=mesh_record_carrier_tx_buffer_v1(s->record);
        if(p2p_noise_backend_write(&s->handshake,NULL,0u,tx,HANDSHAKE_MAX,&n)!=P2P_OK)
            return fail(s,MESH_ERR_NETWORK);
        if(++s->step==4u) { rc=split(s); if(rc!=MESH_OK) return rc; }
        rc=mesh_record_carrier_send_v1(s->record,kind,n);
        return rc==MESH_OK?rc:fail(s,rc);
    }
    if(s->state!=MESH_TRANSPORT_SECURE_BINDING || !write_turn(s,s->bind_step))
        return MESH_ERR_INVALID_ARG;
    if(s->bind_step==1u) {
        mesh_stream_bind_result_t br=mesh_stream_bind_initiator_start_v1(&s->initiator_bind,
            &s->ticket,s->principal_private,s->transcript,s->prepared);
        if(br!=MESH_STREAM_BIND_OK) return bind_failure(s,br);
        s->prepared_length=MESH_STREAM_BIND_INIT_SIZE;
    }
    if(!s->prepared_length) return fail(s,MESH_ERR_UNAUTHORIZED);
    ++s->bind_step;
    rc=send_encrypted(s,s->prepared,s->prepared_length);
    mesh_mgmt_crypto_wipe(s->prepared,sizeof(s->prepared)); s->prepared_length=0u;
    if(rc!=MESH_OK) return fail(s,rc);
    return MESH_OK;
}
int mesh_transport_secure_send_record_v1(mesh_transport_secure_t *s,const uint8_t *plain,size_t length) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_transport_secure_pending_v1(s)) return MESH_ERR_BUSY;
    if(s->state!=MESH_TRANSPORT_SECURE_READY) return MESH_ERR_UNAUTHORIZED;
    if(!plain || !length || length>s->plain_limit) return MESH_ERR_INVALID_ARG;
    return send_encrypted(s,plain,length);
}
static int receive_bind(mesh_transport_secure_t *s,const uint8_t *plain,size_t length) {
    mesh_stream_bind_result_t br;
    if(write_turn(s,s->bind_step)) return fail(s,MESH_ERR_STALE_EPOCH);
    switch(s->bind_step) {
    case 1u:
        /* Exact preprovisioned ticket, not any ticket with the same principal. */
        if(length!=MESH_STREAM_BIND_INIT_SIZE ||
           !mesh_mgmt_crypto_equal_32(plain+8u,s->ticket.ticket_id))
            return fail(s,MESH_ERR_UNAUTHORIZED);
        br=mesh_stream_bind_responder_accept_v1(s->store,plain,length,s->principal_private,
            s->transcript,monotonic_ms(),s->prepared);
        if(br!=MESH_STREAM_BIND_OK) return bind_failure(s,br);
        s->owns_ticket=1;
        s->prepared_length=MESH_STREAM_BIND_ACCEPT_SIZE;
        mesh_mgmt_crypto_wipe(s->principal_private,32u);
        break;
    case 2u:
        br=mesh_stream_bind_initiator_confirm_v1(&s->initiator_bind,plain,length,
            s->principal_private,s->transcript,s->prepared);
        if(br!=MESH_STREAM_BIND_OK) return bind_failure(s,br);
        s->prepared_length=MESH_STREAM_BIND_CONFIRM_SIZE;
        mesh_mgmt_crypto_wipe(s->principal_private,32u);
        mesh_mgmt_crypto_wipe(&s->initiator_bind,sizeof(s->initiator_bind));
        break;
    case 3u: {
        if(length!=MESH_STREAM_BIND_CONFIRM_SIZE ||
           !mesh_mgmt_crypto_equal_32(plain+8u,s->ticket.ticket_id))
            return fail(s,MESH_ERR_UNAUTHORIZED);
        mesh_stream_bind_ticket_v1_t accepted;
        br=mesh_stream_bind_responder_finish_v1(s->store,plain,length,s->transcript,
            monotonic_ms(),&accepted);
        if(br!=MESH_STREAM_BIND_OK) return bind_failure(s,br);
        if(!mesh_stream_bind_ticket_current_v1(s->store,&s->ticket,monotonic_ms()))
            return fail(s,MESH_ERR_UNAUTHORIZED);
        s->state=MESH_TRANSPORT_SECURE_READY;
        break;
    }
    default:
        return fail(s,MESH_ERR_STALE_EPOCH);
    }
    ++s->bind_step;
    return MESH_OK;
}
int mesh_transport_secure_ingress_v1(mesh_transport_secure_t *s,mesh_network_t *network,
    const uint8_t source[32],const uint8_t *wire,size_t length) {
    if(!s) return MESH_ERR_INVALID_ARG;
    return mesh_record_carrier_ingress_v1(s->record,network,source,wire,length);
}
int mesh_transport_secure_receive_ready_v1(const mesh_transport_secure_t *s) {
    return s && mesh_record_carrier_receive_ready_v1(s->record);
}
int mesh_transport_secure_receive_pending_v1(const mesh_transport_secure_t *s) {
    return s && mesh_record_carrier_receive_pending_v1(s->record);
}
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *s,
    uint8_t *plain,size_t capacity,size_t *plain_length) {
    if(!plain_length) return MESH_ERR_INVALID_ARG;
    *plain_length=0u;
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    size_t length=0u; unsigned kind=0u; const uint8_t *body=NULL;
    rc=mesh_record_carrier_peek_v1(s->record,&kind,&body,&length);
    if(rc!=MESH_OK) return rc;
    if(s->state==MESH_TRANSPORT_SECURE_HANDSHAKE) {
        if(write_turn(s,s->step) || kind!=s->step)
            return fail(s,MESH_ERR_STALE_EPOCH);
        uint8_t empty[1]; size_t n=0u;
        if(p2p_noise_backend_read(&s->handshake,body,length,empty,sizeof(empty),&n)!=P2P_OK || n)
            return fail(s,MESH_ERR_UNAUTHORIZED);
        if(++s->step==4u) {
            rc=split(s); if(rc!=MESH_OK) return rc;
            s->state=MESH_TRANSPORT_SECURE_BINDING;
        }
    } else {
        if(kind!=DATA_KIND || (s->state==MESH_TRANSPORT_SECURE_READY && length>s->plain_limit+TAG))
            return fail(s,MESH_ERR_UNAUTHORIZED);
        if(!plain || capacity<length) return MESH_ERR_RESOURCE_EXHAUSTED;
        if(p2p_noise_backend_decrypt(&s->cipher,body,length,plain,capacity,plain_length)!=P2P_OK)
            return fail(s,MESH_ERR_UNAUTHORIZED);
        if(s->state==MESH_TRANSPORT_SECURE_BINDING) {
            rc=receive_bind(s,plain,*plain_length);
            mesh_mgmt_crypto_wipe(plain,*plain_length); *plain_length=0u;
            if(rc!=MESH_OK) return rc;
        }
    }
    mesh_record_carrier_consume_v1(s->record);
    return MESH_OK;
}
int mesh_transport_secure_get_binding_v1(mesh_transport_secure_t *s,uint8_t out[32]) {
    if(!out) return MESH_ERR_INVALID_ARG;
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->state!=MESH_TRANSPORT_SECURE_READY) return MESH_ERR_BUSY;
    memcpy(out,s->transcript,32u); return MESH_OK;
}

int mesh_transport_secure_endpoint_v1(const mesh_transport_secure_t *s,
    mesh_transport_secure_endpoint_v1_t *out) {
    if(!s || !out) return MESH_ERR_INVALID_ARG;
    const mesh_stream_bind_claims_v1_t *c=&s->ticket.claims;
    memset(out,0,sizeof(*out));
    memcpy(out->ticket_prefix,s->ticket.ticket_id,16u);
    const mesh_delivery_path_v1_t *path=mesh_record_carrier_path_v1(s->record);
    memcpy(out->remote_member,path->target.member_id,32u);
    memcpy(out->local_member,path->source_member_id,32u);
    out->delivery_mode=s->delivery->mode; out->route_generation=path->route_generation;
    memcpy(out->admission.remote_peer_id,s->initiator?c->responder_node_id:c->initiator_node_id,32u);
    memcpy(out->admission.stream_id,c->stream_id,MESH_STREAM_ID_SIZE);
    memcpy(out->admission.mesh_id_hash,c->mesh_id_hash,32u);
    out->admission.generation=c->admission_generation;
    out->admission.stream_epoch=c->stream_epoch;
    out->admission.service=c->service;
    out->initiator=s->initiator;
    out->wire_limit=mesh_record_carrier_wire_limit_v1(s->record);
    out->plain_limit=s->plain_limit; out->scratch_limit=s->body_limit;
    return MESH_OK;
}
int mesh_transport_secure_wants_handshake_v1(const mesh_transport_secure_t *s) {
    return s && !mesh_transport_secure_pending_v1(s) &&
        ((s->state==MESH_TRANSPORT_SECURE_HANDSHAKE && write_turn(s,s->step)) ||
         (s->state==MESH_TRANSPORT_SECURE_BINDING && write_turn(s,s->bind_step)));
}
