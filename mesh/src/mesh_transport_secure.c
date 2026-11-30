#include "mesh_transport_secure.h"
#include "mesh_mgmt_crypto.h"
#include "../../p2p/src/security/p2p_noise_backend.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

#define HEADER MESH_TRANSPORT_SECURE_HEADER
#define TAG MESH_TRANSPORT_SECURE_TAG
#define DATA_KIND 4u
#define HANDSHAKE_MAX 128u
struct mesh_transport_secure_s {
    mesh_transport_secure_config_v1_t config;
    mesh_service_endpoint_binding_v1_t binding;
    mesh_delivery_path_v1_t path;
    p2p_noise_backend_handshake_t handshake;
    p2p_noise_backend_session_t cipher;
    uint8_t transcript[32];
    mesh_transport_secure_state_t state;
    unsigned step;
    int pending,terminal_seen,terminal_result;
    mesh_fabric_send_terminal_v1_t last_terminal;
};
static int nonzero(const uint8_t *p,size_t n) {
    uint8_t b=0; for(size_t i=0;i<n;++i) b|=p[i]; return b!=0;
}
static void put64(uint8_t *p,uint64_t v) {
    for(size_t i=0;i<8u;++i) p[i]=(uint8_t)(v>>(56u-8u*i));
}
static int same_path(const mesh_delivery_path_v1_t *a,const mesh_delivery_path_v1_t *b) {
    const mesh_fabric_member_link_v1_t *x=&a->first_hop,*y=&b->first_hop;
    return a->mode==b->mode && a->route_generation==b->route_generation &&
        !memcmp(a->route_digest,b->route_digest,32u) &&
        !memcmp(a->source_member_id,b->source_member_id,32u) &&
        a->egress_protocol_id==b->egress_protocol_id &&
        a->egress_major==b->egress_major && a->egress_minor==b->egress_minor &&
        a->egress_registration_generation==b->egress_registration_generation &&
        a->payload_limit==b->payload_limit &&
        x->state==MESH_FABRIC_MEMBER_READY && x->state==y->state &&
        !memcmp(x->network_uid.bytes,y->network_uid.bytes,16u) &&
        !memcmp(x->remote_member_id,y->remote_member_id,32u) &&
        x->network_generation==y->network_generation && x->policy_epoch==y->policy_epoch &&
        x->generation==y->generation && x->local_link_id==y->local_link_id &&
        x->remote_link_id==y->remote_link_id;
}
void mesh_transport_secure_close_v1(mesh_transport_secure_t *s) {
    if(!s) return;
    s->state=MESH_TRANSPORT_SECURE_CLOSED;
    p2p_noise_backend_handshake_destroy(&s->handshake);
    p2p_noise_backend_session_destroy(&s->cipher);
    mesh_mgmt_crypto_wipe(s->transcript,32u);
}
static int fail(mesh_transport_secure_t *s,int rc) {
    mesh_transport_secure_close_v1(s); return rc;
}
int mesh_transport_secure_destroy_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_OK;
    mesh_transport_secure_close_v1(s);
    if(s->pending) return MESH_ERR_BUSY;
    free(s); return MESH_OK;
}
int mesh_transport_secure_revalidate_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    uint64_t now=monotonic_ms();
    if(!now || now>=s->config.deadline_ms) return fail(s,MESH_ERR_TIMEOUT);
    uint64_t grant=mesh_service_authority_authorize_v1(s->config.authority,&s->config.claim);
    if(grant!=s->binding.grant_generation) return fail(s,MESH_ERR_UNAUTHORIZED);
    mesh_delivery_path_v1_t current;
    int rc=s->config.delivery->resolve(s->config.network,&s->path.target,&current);
    if(rc!=MESH_OK) return fail(s,rc);
    if(!same_path(&s->path,&current)) return fail(s,MESH_ERR_STALE_EPOCH);
    return MESH_OK;
}
mesh_transport_secure_state_t mesh_transport_secure_state_v1(const mesh_transport_secure_t *s) {
    return s?s->state:MESH_TRANSPORT_SECURE_CLOSED;
}
int mesh_transport_secure_pending_v1(const mesh_transport_secure_t *s) { return s?s->pending:0; }
int mesh_transport_secure_get_terminal_v1(const mesh_transport_secure_t *s,
    mesh_fabric_send_terminal_v1_t *out,int *result) {
    if(!s || !out || !result) return MESH_ERR_INVALID_ARG;
    if(s->pending) return MESH_ERR_BUSY;
    if(!s->terminal_seen) return MESH_ERR_NOT_FOUND;
    *out=s->last_terminal; *result=s->terminal_result;
    return MESH_OK;
}

/* Fixed canonical prologue: domain, session ID, selected backend, ordered
 * managed principals, certified member IDs and certificate epochs/serials,
 * exact service scope. No owner-local generation or struct padding. */
static size_t prologue(const mesh_transport_secure_config_v1_t *c,
    const mesh_service_endpoint_binding_v1_t *b,uint8_t *out) {
    static const uint8_t domain[]="TurboMesh-MTP-Noise-XX-v1";
    size_t n=sizeof(domain)-1u;
    memcpy(out,domain,n);
    memcpy(out+n,c->session_id,16u); n+=16u;
    out[n++]=(uint8_t)c->delivery->mode;
    memcpy(out+n,c->claim.mesh_id_hash,32u); n+=32u;
    memcpy(out+n,c->claim.initiator_node_id,32u); n+=32u;
    memcpy(out+n,c->claim.initiator_principal_key,32u); n+=32u;
    memcpy(out+n,c->claim.responder_node_id,32u); n+=32u;
    memcpy(out+n,c->claim.responder_principal_key,32u); n+=32u;
    memcpy(out+n,b->initiator_member,32u); n+=32u;
    memcpy(out+n,b->responder_member,32u); n+=32u;
    put64(out+n,b->initiator_epoch); n+=8u; put64(out+n,b->initiator_serial); n+=8u;
    put64(out+n,b->responder_epoch); n+=8u; put64(out+n,b->responder_serial); n+=8u;
    if(!mesh_service_scope_encode_v1(&c->claim.service,out+n)) return 0u;
    return n+MESH_SERVICE_SCOPE_WIRE_SIZE;
}
int mesh_transport_secure_create_v1(const mesh_transport_secure_config_v1_t *cfg,
    const uint8_t key[32],mesh_transport_secure_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!cfg || !key || !cfg->network || !cfg->authority || !cfg->delivery ||
       !cfg->delivery->resolve || !cfg->delivery->send ||
       (cfg->delivery->mode!=MESH_DELIVERY_DIRECT && cfg->delivery->mode!=MESH_DELIVERY_ROUTED) ||
       (cfg->initiator!=0 && cfg->initiator!=1) || !nonzero(cfg->session_id,16u))
        return MESH_ERR_INVALID_ARG;
    uint64_t now=monotonic_ms();
    if(!now || now>=cfg->deadline_ms) return MESH_ERR_TIMEOUT;
    mesh_transport_secure_t *s=calloc(1u,sizeof(*s));
    if(!s) return MESH_ERR_NO_MEMORY;
    s->config=*cfg;
    int rc=mesh_service_authority_get_binding_v1(cfg->authority,&cfg->claim,&s->binding);
    if(rc!=MESH_OK) goto bad;
    const uint8_t *local=cfg->initiator?s->binding.initiator_member:s->binding.responder_member;
    const uint8_t *remote=cfg->initiator?s->binding.responder_member:s->binding.initiator_member;
    uint8_t pub[32];
    if(p2p_public_key_from_private_key(key,pub)!=P2P_OK || !mesh_mgmt_crypto_equal_32(pub,local)) {
        rc=MESH_ERR_UNAUTHORIZED; goto bad;
    }
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,cfg->claim.mesh_id_hash,32u);
    memcpy(target.network_uid.bytes,cfg->claim.service.network_uid,16u);
    memcpy(target.member_id,remote,32u);
    target.protocol_id=MESH_TRANSPORT_SECURE_PROTOCOL_ID; target.major=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR;
    rc=cfg->delivery->resolve(cfg->network,&target,&s->path);
    if(rc!=MESH_OK) goto bad;
    if(!mesh_mgmt_crypto_equal_32(s->path.source_member_id,local) ||
       s->path.first_hop.network_generation!=cfg->claim.service.network_generation ||
       s->path.first_hop.policy_epoch!=cfg->claim.service.policy_epoch) {
        rc=MESH_ERR_UNAUTHORIZED; goto bad;
    }
    if(s->path.payload_limit<HEADER+HANDSHAKE_MAX) { rc=MESH_ERR_RESOURCE_EXHAUSTED; goto bad; }
    uint8_t scope[512];
    size_t n=prologue(cfg,&s->binding,scope);
    if(!n || p2p_noise_backend_init(&s->handshake,cfg->initiator,key,scope,n)!=P2P_OK) {
        rc=MESH_ERR_NETWORK; goto bad;
    }
    s->state=MESH_TRANSPORT_SECURE_HANDSHAKE; s->step=1u;
    *out=s; return MESH_OK;
bad:
    mesh_transport_secure_close_v1(s); free(s); return rc;
}
static int split(mesh_transport_secure_t *s) {
    if(p2p_noise_backend_split(&s->handshake,&s->cipher)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    if(!mesh_mgmt_crypto_equal_32(s->handshake.remote_static_public,s->path.target.member_id))
        return fail(s,MESH_ERR_UNAUTHORIZED);
    memcpy(s->transcript,s->handshake.handshake_hash,32u);
    p2p_noise_backend_handshake_destroy(&s->handshake);
    return MESH_OK;
}
static void terminal(void *context,const mesh_fabric_send_terminal_v1_t *t) {
    mesh_transport_secure_t *s=context;
    s->pending=0;
    s->last_terminal=*t; s->terminal_seen=1;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) { s->terminal_result=MESH_ERR_CLOSED; return; }
    if(t->native_status!=P2P_OK) { s->terminal_result=fail(s,MESH_ERR_NETWORK); return; }
    if(!t->admission_current) { s->terminal_result=fail(s,MESH_ERR_STALE_EPOCH); return; }
    s->terminal_result=mesh_transport_secure_revalidate_v1(s);
    if(s->terminal_result!=MESH_OK) return;
    if(s->step==4u && s->state==MESH_TRANSPORT_SECURE_HANDSHAKE)
        s->state=MESH_TRANSPORT_SECURE_READY;
}
static void prefix(mesh_transport_secure_t *s,uint8_t *wire,unsigned kind) {
    memcpy(wire,"MTS1",4u); memcpy(wire+4u,s->config.session_id,16u);
    wire[20]=(uint8_t)kind; memset(wire+21u,0,3u);
}
static int send_wire(mesh_transport_secure_t *s,const uint8_t *wire,size_t length) {
    int rc=s->config.delivery->send(s->config.network,&s->path,wire,length,terminal,s);
    if(rc!=MESH_OK) return fail(s,rc);
    s->pending=1;
    return MESH_OK;
}
static int write_turn(const mesh_transport_secure_t *s) {
    return s->config.initiator ? (s->step==1u || s->step==3u) : s->step==2u;
}
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->pending) return MESH_ERR_BUSY;
    if(s->state!=MESH_TRANSPORT_SECURE_HANDSHAKE || !write_turn(s)) return MESH_ERR_INVALID_ARG;
    uint8_t wire[HEADER+HANDSHAKE_MAX];
    prefix(s,wire,s->step);
    size_t n=0u;
    if(p2p_noise_backend_write(&s->handshake,NULL,0u,wire+HEADER,HANDSHAKE_MAX,&n)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    if(++s->step==4u) { rc=split(s); if(rc!=MESH_OK) return rc; }
    return send_wire(s,wire,HEADER+n);
}
int mesh_transport_secure_send_record_v1(mesh_transport_secure_t *s,const uint8_t *plain,size_t length) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->pending) return MESH_ERR_BUSY;
    if(s->state!=MESH_TRANSPORT_SECURE_READY || !plain || !length ||
       length>P2P_NOISE_MAX_PLAINTEXT_SIZE || length>s->path.payload_limit-HEADER-TAG)
        return MESH_ERR_INVALID_ARG;
    uint8_t *wire=malloc(HEADER+length+TAG);
    if(!wire) return MESH_ERR_NO_MEMORY;
    prefix(s,wire,DATA_KIND);
    size_t n=0u;
    if(p2p_noise_backend_encrypt(&s->cipher,plain,length,wire+HEADER,length+TAG,&n)!=P2P_OK)
        rc=fail(s,MESH_ERR_NETWORK);
    else rc=send_wire(s,wire,HEADER+n);
    free(wire); return rc;
}
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *s,mesh_network_t *network,
    const uint8_t source[32],const uint8_t *wire,size_t length,
    uint8_t *plain,size_t capacity,size_t *plain_length) {
    if(!plain_length) return MESH_ERR_INVALID_ARG;
    *plain_length=0u;
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->pending) return MESH_ERR_BUSY;
    if(!source || network!=s->config.network || !mesh_mgmt_crypto_equal_32(source,s->path.target.member_id))
        return MESH_ERR_UNAUTHORIZED;
    if(!wire || length<=HEADER || length>s->path.payload_limit ||
       memcmp(wire,"MTS1",4u) || memcmp(wire+4u,s->config.session_id,16u) ||
       nonzero(wire+21u,3u)) return MESH_ERR_UNAUTHORIZED;
    if(s->state==MESH_TRANSPORT_SECURE_HANDSHAKE) {
        if(write_turn(s) || wire[20]!=s->step || length>HEADER+HANDSHAKE_MAX)
            return fail(s,MESH_ERR_STALE_EPOCH);
        uint8_t empty[1]; size_t n=0u;
        if(p2p_noise_backend_read(&s->handshake,wire+HEADER,length-HEADER,empty,sizeof(empty),&n)!=P2P_OK || n)
            return fail(s,MESH_ERR_UNAUTHORIZED);
        if(++s->step==4u) {
            rc=split(s); if(rc!=MESH_OK) return rc;
            s->state=MESH_TRANSPORT_SECURE_READY;
        }
        return MESH_OK;
    }
    if(wire[20]!=DATA_KIND || length<=HEADER+TAG || length-HEADER>P2P_NOISE_MAX_FRAME_SIZE)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    if(!plain || capacity<length-HEADER) return MESH_ERR_RESOURCE_EXHAUSTED;
    if(p2p_noise_backend_decrypt(&s->cipher,wire+HEADER,length-HEADER,plain,capacity,plain_length)!=P2P_OK)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    return MESH_OK;
}
int mesh_transport_secure_get_binding_v1(mesh_transport_secure_t *s,uint8_t out[32]) {
    if(!out) return MESH_ERR_INVALID_ARG;
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->state!=MESH_TRANSPORT_SECURE_READY) return MESH_ERR_BUSY;
    memcpy(out,s->transcript,32u); return MESH_OK;
}
