#include "mesh_mgmt_association.h"
#include "mesh_record_carrier.h"
#include "mesh_multi_network_internal.h"
#include "turbo_mesh_routing.h"
#include "../../p2p/src/security/p2p_noise_backend.h"
#include <core/clock.h>
#include <core/platform.h>
#include <stdlib.h>
#include <string.h>

#define HANDSHAKE_MAX 128u
#define INITIAL_BODY_SIZE 32u
#define INITIAL_WIRE_SIZE (MESH_RECORD_HEADER_SIZE+INITIAL_BODY_SIZE)
#define DATA_KIND 4u
#define BODY_LIMIT (MESH_MGMT_FRAME_MAX+P2P_NOISE_TAG_SIZE)

typedef struct {
    mesh_service_claim_v1_t claim;
    mesh_service_endpoint_binding_v1_t identities; /* no grant generation */
    uint64_t generation,deadline_ms;
    int initiator;
} admission_policy_t;

struct mesh_mgmt_association_registry_s {
    mesh_network_t *network;
    mesh_service_authority_v1_t *authority;
    size_t capacity,count,cursor;
    uint64_t next_policy_generation;
    admission_policy_t *policies;
    int registered,progressing,in_callback;
    mesh_mgmt_association_t *slots[];
};

struct mesh_mgmt_association_s {
    mesh_mgmt_association_registry_t *registry;
    size_t slot;
    const void *control_owner;
    mesh_mgmt_association_config_v1_t config;
    mesh_service_claim_v1_t claim;
    const mesh_delivery_backend_v1_t *delivery;
    int initiator;
    mesh_service_endpoint_binding_v1_t binding;
    mesh_record_carrier_t *record;
    p2p_noise_backend_handshake_t handshake;
    p2p_noise_backend_session_t cipher;
    mesh_mgmt_peer_signer_v1_t signer;
    mesh_mgmt_peer_v1_t peer;
    uint8_t transcript[32],plain[BODY_LIMIT];
    uint8_t member_private[32],association_id[16];
    uint8_t initial_wire[INITIAL_WIRE_SIZE];
    uint64_t initial_topology;
    int initial_pending;
    size_t plain_size,pending_bytes;
    uint64_t pending_token,completed_writes;
    mesh_mgmt_association_terminal_fn complete;
    void *complete_context;
    const mesh_mgmt_dispatch_event_v1_t *active_event;
    unsigned step;
    mesh_mgmt_association_state_t state;
    int result,owns_grant,peer_initialized,in_event;
};

static int nonzero(const uint8_t *p,size_t n) {
    uint8_t b=0u; for(size_t i=0;i<n;++i) b|=p[i]; return b!=0u;
}
static void put64(uint8_t *p,uint64_t v) {
    for(size_t i=0;i<8u;++i) p[i]=(uint8_t)(v>>(56u-8u*i));
}
int mesh_mgmt_association_scope_v1(const uint8_t uid[16],uint64_t generation,uint64_t epoch,
    uint64_t features,mesh_service_scope_v1_t *out) {
    static const uint8_t service_id[32]="mesh-management-association-v1";
    static const uint8_t admission_resource[32]="mesh-management-admission-v1";
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!uid || !features ||
       (features&~(uint64_t)MESH_MGMT_FEATURE_KNOWN_MASK)) return MESH_ERR_INVALID_ARG;
    memcpy(out->network_uid,uid,16u); memcpy(out->service_id,service_id,32u);
    out->protocol_id=MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID;
    out->protocol_major=MESH_MGMT_ASSOCIATION_MAJOR; out->protocol_minor=MESH_MGMT_ASSOCIATION_MINOR;
    out->network_generation=generation; out->policy_epoch=epoch; out->capabilities=features;
    memcpy(out->resource_digest,admission_resource,32u);
    return mesh_service_scope_valid_v1(out)?MESH_OK:MESH_ERR_INVALID_ARG;
}
static admission_policy_t *policy_find(mesh_mgmt_association_registry_t *r,uint64_t generation) {
    if(!generation) return NULL;
    for(size_t i=0;i<r->capacity;++i)
        if(r->policies[i].generation==generation) return &r->policies[i];
    return NULL;
}
static const uint8_t *policy_remote(const admission_policy_t *p) {
    return p->initiator?p->identities.responder_member:p->identities.initiator_member;
}
/* Snapshot only independently enrolled identities. Service Authority
 * remains the sole owner of grant and live path validation. */
static int policy_identities(mesh_mgmt_association_registry_t *r,const mesh_service_claim_v1_t *claim,
    const mesh_delivery_backend_v1_t *delivery,mesh_service_endpoint_binding_v1_t *binding,int *initiator) {
    mesh_mgmt_certificate_v1_t left,right;
    int rc=mesh_service_authority_get_identity_v1(r->authority,claim->initiator_node_id,&left);
    if(rc!=MESH_OK) return rc;
    rc=mesh_service_authority_get_identity_v1(r->authority,claim->responder_node_id,&right);
    if(rc!=MESH_OK) return rc;
    if(memcmp(left.management_key,claim->initiator_principal_key,32u) ||
       memcmp(right.management_key,claim->responder_principal_key,32u) ||
       !memcmp(left.transport_peer_id,right.transport_peer_id,32u)) return MESH_ERR_UNAUTHORIZED;
    mesh_fabric_membership_proof_v1_t local;
    rc=mesh_network_get_local_proof_v1(r->network,&local);
    if(rc!=MESH_OK) return rc;
    if(memcmp(local.member.mesh_id,claim->mesh_id_hash,32u) ||
       memcmp(local.member.network_uid.bytes,claim->service.network_uid,16u) ||
       local.member.network_generation!=claim->service.network_generation ||
       local.member.policy_epoch!=claim->service.policy_epoch) return MESH_ERR_STALE_EPOCH;
    if(!memcmp(local.member.managed_node_id,left.transport_peer_id,32u)) *initiator=1;
    else if(!memcmp(local.member.managed_node_id,right.transport_peer_id,32u)) *initiator=0;
    else return MESH_ERR_UNAUTHORIZED;
    memset(binding,0,sizeof(*binding));
    memcpy(binding->initiator_member,left.transport_peer_id,32u);
    memcpy(binding->responder_member,right.transport_peer_id,32u);
    binding->initiator_epoch=left.principal_epoch; binding->initiator_serial=left.serial;
    binding->responder_epoch=right.principal_epoch; binding->responder_serial=right.serial;
    binding->delivery=delivery;
    return MESH_OK;
}
static int same_identities(const mesh_service_endpoint_binding_v1_t *a,
    const mesh_service_endpoint_binding_v1_t *b) {
    return !memcmp(a->initiator_member,b->initiator_member,32u) &&
        !memcmp(a->responder_member,b->responder_member,32u) &&
        a->initiator_epoch==b->initiator_epoch && a->initiator_serial==b->initiator_serial &&
        a->responder_epoch==b->responder_epoch && a->responder_serial==b->responder_serial &&
        a->delivery==b->delivery;
}
int mesh_mgmt_association_policy_install_v1(mesh_mgmt_association_registry_t *r,
    const mesh_service_claim_v1_t *claim,const mesh_delivery_backend_v1_t *delivery,
    uint64_t deadline,uint64_t *out_generation) {
    if(!out_generation) return MESH_ERR_INVALID_ARG;
    *out_generation=0u;
    if(!r || !claim || !delivery || !delivery->resolve || !delivery->send ||
       (delivery->mode!=MESH_DELIVERY_DIRECT && delivery->mode!=MESH_DELIVERY_ROUTED))
        return MESH_ERR_INVALID_ARG;
    if(r->progressing || r->in_callback) return MESH_ERR_BUSY;
    if(!r->registered) return MESH_ERR_CLOSED;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    if(deadline<=now) return MESH_ERR_TIMEOUT;
    mesh_service_scope_v1_t scope;
    if(mesh_mgmt_association_scope_v1(claim->service.network_uid,claim->service.network_generation,
        claim->service.policy_epoch,claim->service.capabilities,&scope)!=MESH_OK ||
       !mesh_service_scope_equal_v1(&scope,&claim->service)) return MESH_ERR_INVALID_ARG;
    if(memcmp(r->authority->mesh_id_hash,claim->mesh_id_hash,32u)) return MESH_ERR_UNAUTHORIZED;
    admission_policy_t candidate={.claim=*claim,.deadline_ms=deadline};
    int rc=policy_identities(r,claim,delivery,&candidate.identities,&candidate.initiator);
    if(rc!=MESH_OK) return rc;
    admission_policy_t *slot=NULL;
    for(size_t i=0;i<r->capacity;++i) {
        admission_policy_t *p=&r->policies[i];
        if(!p->generation) { if(!slot) slot=p; continue; }
        if(!memcmp(policy_remote(p),policy_remote(&candidate),32u)) return MESH_ERR_ALREADY_EXISTS;
    }
    if(!slot || r->next_policy_generation==UINT64_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    candidate.generation=++r->next_policy_generation;
    *slot=candidate; *out_generation=candidate.generation; return MESH_OK;
}
int mesh_mgmt_association_policy_select_v1(mesh_mgmt_association_registry_t *r,
    mesh_network_t *network,mesh_service_authority_v1_t *authority,
    const uint8_t remote[32],int initiator,uint64_t features,
    mesh_mgmt_association_policy_selection_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!r || !network || !authority || !remote || (initiator!=0 && initiator!=1) || !features)
        return MESH_ERR_INVALID_ARG;
    if(r->progressing || r->in_callback) return MESH_ERR_BUSY;
    if(!r->registered) return MESH_ERR_CLOSED;
    if(r->network!=network || r->authority!=authority) return MESH_ERR_UNAUTHORIZED;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    for(size_t i=0;i<r->capacity;++i) {
        const admission_policy_t *p=&r->policies[i];
        if(!p->generation || p->initiator!=initiator ||
           memcmp(remote,initiator?p->claim.responder_node_id:p->claim.initiator_node_id,32u))
            continue;
        if(p->claim.service.capabilities!=features) return MESH_ERR_UNAUTHORIZED;
        if(now>=p->deadline_ms) return MESH_ERR_TIMEOUT;
        *out=(mesh_mgmt_association_policy_selection_v1_t){
            .generation=p->generation,.deadline_ms=p->deadline_ms,.claim=p->claim};
        return MESH_OK;
    }
    return MESH_ERR_UNAUTHORIZED;
}
static const uint8_t *local_member(const mesh_mgmt_association_t *s) {
    return s->initiator?s->binding.initiator_member:s->binding.responder_member;
}
static const uint8_t *remote_member(const mesh_mgmt_association_t *s) {
    return s->initiator?s->binding.responder_member:s->binding.initiator_member;
}
static const uint8_t *remote_node(const mesh_mgmt_association_t *s) {
    return s->initiator?s->claim.responder_node_id:s->claim.initiator_node_id;
}
static int certificate_matches(const mesh_mgmt_association_t *s,
    const mesh_mgmt_certificate_v1_t *cert,int initiator) {
    return cert->principal_type==MESH_MGMT_PRINCIPAL_NODE &&
        cert->principal_epoch==(initiator?s->binding.initiator_epoch:s->binding.responder_epoch) &&
        cert->serial==(initiator?s->binding.initiator_serial:s->binding.responder_serial) &&
        !memcmp(cert->transport_peer_id,initiator?s->binding.initiator_member:s->binding.responder_member,32u) &&
        !memcmp(cert->managed_node_id,initiator?s->claim.initiator_node_id:s->claim.responder_node_id,32u) &&
        !memcmp(cert->management_key,initiator?s->claim.initiator_principal_key:s->claim.responder_principal_key,32u);
}
static int authorize_record(void *context) {
    mesh_mgmt_association_t *s=context;
    if(s->state==MESH_MGMT_ASSOCIATION_CLOSED) return MESH_ERR_CLOSED;
    uint64_t now=monotonic_ms();
    if(!now || now>=s->config.deadline_ms) return MESH_ERR_TIMEOUT;
    if(!policy_find(s->registry,s->config.policy_generation)) return MESH_ERR_UNAUTHORIZED;
    return mesh_service_authority_authorize_v1(s->registry->authority,&s->claim)==s->binding.grant_generation
        ?MESH_OK:MESH_ERR_UNAUTHORIZED;
}
static int fail(mesh_mgmt_association_t *s,int rc) {
    if(s->state==MESH_MGMT_ASSOCIATION_CLOSED) return s->result?s->result:MESH_ERR_CLOSED;
    s->state=MESH_MGMT_ASSOCIATION_CLOSED; s->result=rc;
    mesh_record_carrier_close_v1(s->record,rc?rc:MESH_ERR_CLOSED);
    if(s->owns_grant) {
        (void)mesh_service_authority_revoke_v1(s->registry->authority,s->binding.grant_generation);
        s->owns_grant=0;
    }
    p2p_noise_backend_handshake_destroy(&s->handshake);
    p2p_noise_backend_session_destroy(&s->cipher);
    mesh_mgmt_crypto_wipe(s->transcript,sizeof(s->transcript));
    mesh_mgmt_crypto_wipe(s->config.signer.private_key,32u);
    mesh_mgmt_crypto_wipe(s->member_private,sizeof(s->member_private));
    mesh_mgmt_crypto_wipe(s->initial_wire,sizeof(s->initial_wire)); s->initial_pending=0;
    /* Do not destroy the MMP peer while its IO callback is on stack.
     * The closed owner retains the peer and carrier until checked destroy. */
    return rc;
}
int mesh_mgmt_association_policy_revoke_v1(mesh_mgmt_association_registry_t *r,uint64_t generation) {
    if(!r || !generation) return MESH_ERR_INVALID_ARG;
    if(r->progressing || r->in_callback) return MESH_ERR_BUSY;
    admission_policy_t *p=policy_find(r,generation);
    if(!p) return MESH_ERR_NOT_FOUND;
    memset(p,0,sizeof(*p));
    for(size_t i=0;i<r->capacity;++i) {
        mesh_mgmt_association_t *s=r->slots[i];
        if(s && s->config.policy_generation==generation)
            (void)fail(s,MESH_ERR_UNAUTHORIZED);
    }
    return MESH_OK;
}
static void record_failed(void *context,int rc) { (void)fail(context,rc); }
void mesh_mgmt_association_close_v1(mesh_mgmt_association_t *s) {
    if(s && !s->registry->in_callback) (void)fail(s,MESH_OK);
}

static size_t prologue(const mesh_mgmt_association_t *s,uint8_t *out) {
    static const uint8_t domain[]="TurboMesh-MMP-Noise-XX-v1.1";
    const mesh_service_claim_v1_t *c=&s->claim;
    const mesh_service_endpoint_binding_v1_t *b=&s->binding;
    size_t n=sizeof(domain)-1u;
    memcpy(out,domain,n); out[n++]=(uint8_t)s->delivery->mode;
    memcpy(out+n,s->association_id,sizeof(s->association_id)); n+=sizeof(s->association_id);
    memcpy(out+n,c->mesh_id_hash,32u); n+=32u;
    memcpy(out+n,c->initiator_node_id,32u); n+=32u;
    memcpy(out+n,c->initiator_principal_key,32u); n+=32u;
    memcpy(out+n,c->responder_node_id,32u); n+=32u;
    memcpy(out+n,c->responder_principal_key,32u); n+=32u;
    memcpy(out+n,b->initiator_member,32u); n+=32u;
    memcpy(out+n,b->responder_member,32u); n+=32u;
    put64(out+n,b->initiator_epoch); n+=8u; put64(out+n,b->initiator_serial); n+=8u;
    put64(out+n,b->responder_epoch); n+=8u; put64(out+n,b->responder_serial); n+=8u;
    if(!mesh_service_scope_encode_v1(&c->service,out+n)) return 0u;
    return n+MESH_SERVICE_SCOPE_WIRE_SIZE;
}
static int split(mesh_mgmt_association_t *s) {
    if(p2p_noise_backend_split(&s->handshake,&s->cipher)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    if(memcmp(s->handshake.remote_static_public,remote_member(s),32u))
        return fail(s,MESH_ERR_UNAUTHORIZED);
    memcpy(s->transcript,s->handshake.handshake_hash,32u);
    p2p_noise_backend_handshake_destroy(&s->handshake);
    return MESH_OK;
}
static int write_turn(const mesh_mgmt_association_t *s) {
    return s->initiator?(s->step==1u || s->step==3u):s->step==2u;
}
static int io_send(void *context,const uint8_t *bytes,size_t len,uint64_t token) {
    mesh_mgmt_association_t *s=context;
    if(s->pending_token || !token || !len || len>s->config.signer.hello.max_frame ||
       mesh_record_carrier_pending_v1(s->record)) return MESH_ERR_BUSY;
    int rc=mesh_record_carrier_revalidate_v1(s->record); if(rc!=MESH_OK) return rc;
    size_t n=0u;
    if(p2p_noise_backend_encrypt(&s->cipher,bytes,len,mesh_record_carrier_tx_buffer_v1(s->record),
        BODY_LIMIT,&n)!=P2P_OK) return fail(s,MESH_ERR_NETWORK);
    rc=mesh_record_carrier_send_v1(s->record,DATA_KIND,n);
    if(rc!=MESH_OK) return fail(s,rc);
    s->pending_token=token; s->pending_bytes=len;
    return MESH_OK;
}
static int io_recv(void *context,uint8_t **out,size_t *length) {
    mesh_mgmt_association_t *s=context;
    *out=NULL; *length=0u;
    if(s->plain_size) return MESH_ERR_BUSY;
    unsigned kind=0u; const uint8_t *body=NULL; size_t n=0u;
    int rc=mesh_record_carrier_peek_v1(s->record,&kind,&body,&n);
    if(rc==MESH_ERR_BUSY || rc==MESH_ERR_NOT_FOUND) return MESH_MGMT_TRANSPORT_PENDING;
    if(rc!=MESH_OK) return rc;
    if(kind!=DATA_KIND || n<=P2P_NOISE_TAG_SIZE ||
       n>s->config.signer.hello.max_frame+P2P_NOISE_TAG_SIZE ||
       p2p_noise_backend_decrypt(&s->cipher,body,n,s->plain,sizeof(s->plain),&s->plain_size)!=P2P_OK)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    mesh_mgmt_frame_view_t frame;
    if(mesh_mgmt_frame_decode(s->plain,s->plain_size,&frame)!=MESH_MGMT_CODEC_OK)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    mesh_record_carrier_consume_v1(s->record);
    *out=s->plain; *length=s->plain_size;
    return MESH_OK;
}
static void io_release(void *context,uint8_t *bytes) {
    mesh_mgmt_association_t *s=context;
    (void)bytes;
    mesh_mgmt_crypto_wipe(s->plain,s->plain_size); s->plain_size=0u;
}
static int on_event(void *context,const mesh_mgmt_dispatch_event_v1_t *event) {
    mesh_mgmt_association_t *s=context;
    const mesh_mgmt_session_v1_t *session=&s->peer.connection.dispatcher.session;
    if(!certificate_matches(s,&session->remote_certificate,!s->initiator))
        return MESH_ERR_UNAUTHORIZED;
    s->in_event=1; s->registry->in_callback=1; s->active_event=event;
    int rc=s->config.on_event(s->config.event_context,event);
    s->active_event=NULL; s->registry->in_callback=0; s->in_event=0;
    return rc;
}
static int start_mmp(mesh_mgmt_association_t *s) {
    mesh_mgmt_peer_config_v1_t peer={0};
    memcpy(s->config.signer.hello.channel_binding,s->transcript,32u);
    memcpy(s->config.dispatch.session.channel_binding,s->transcript,32u);
    if(mesh_mgmt_peer_signer_init_v1(&s->signer,&s->config.signer)!=MESH_MGMT_PEER_SIGNER_OK)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    mesh_mgmt_crypto_wipe(s->config.signer.private_key,32u);
    peer.connection.dispatch=s->config.dispatch;
    memcpy(peer.connection.transport_peer_id,remote_member(s),32u);
    memcpy(peer.local_transport_peer_id,local_member(s),32u);
    peer.connection.on_event=on_event; peer.connection.event_context=s;
    peer.build_hello=mesh_mgmt_peer_signer_build_hello_v1;
    peer.build_ack=mesh_mgmt_peer_signer_build_ack_v1; peer.builder_context=&s->signer;
    mesh_mgmt_transport_async_io_v1_t io={s,io_recv,io_release,io_send};
    if(mesh_mgmt_peer_init_async_v1(&s->peer,&peer,&io)!=MESH_MGMT_PEER_OK)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    s->peer_initialized=1; s->state=MESH_MGMT_ASSOCIATION_NEGOTIATING;
    mesh_mgmt_peer_result_t rc=mesh_mgmt_peer_start_v1(&s->peer,realtime_ms());
    return rc==MESH_MGMT_PEER_PENDING?MESH_OK:fail(s,MESH_ERR_NETWORK);
}
static int progress_noise(mesh_mgmt_association_t *s) {
    if(s->step==4u) return start_mmp(s);
    if(write_turn(s)) {
        unsigned kind=s->step; size_t n=0u;
        if(p2p_noise_backend_write(&s->handshake,NULL,0u,mesh_record_carrier_tx_buffer_v1(s->record),
            HANDSHAKE_MAX,&n)!=P2P_OK) return fail(s,MESH_ERR_NETWORK);
        if(++s->step==4u) { int rc=split(s); if(rc!=MESH_OK) return rc; }
        int rc=mesh_record_carrier_send_v1(s->record,kind,n);
        return rc==MESH_OK?rc:fail(s,rc);
    }
    if(!mesh_record_carrier_receive_ready_v1(s->record)) return MESH_OK;
    unsigned kind=0u; const uint8_t *body=NULL; size_t len=0u;
    int rc=mesh_record_carrier_peek_v1(s->record,&kind,&body,&len);
    if(rc!=MESH_OK) return fail(s,rc);
    uint8_t empty[1]; size_t n=0u;
    if(kind!=s->step || p2p_noise_backend_read(&s->handshake,body,len,empty,sizeof(empty),&n)!=P2P_OK || n)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    mesh_record_carrier_consume_v1(s->record);
    if(++s->step==4u) return split(s);
    return MESH_OK;
}
static void notify_terminal(mesh_mgmt_association_t *s,uint64_t ticket,int status) {
    mesh_mgmt_association_terminal_fn complete=s->complete;
    void *context=s->complete_context;
    s->complete=NULL; s->complete_context=NULL;
    if(complete) {
        s->in_event=1; s->registry->in_callback=1;
        complete(context,ticket,status);
        s->registry->in_callback=0; s->in_event=0;
    }
}
int mesh_mgmt_association_settle_closed_v1(mesh_mgmt_association_t *s) {
    if(!s || s->registry->in_callback) return MESH_ERR_INVALID_ARG;
    if(s->state!=MESH_MGMT_ASSOCIATION_CLOSED) return MESH_ERR_BUSY;
    if(mesh_record_carrier_pending_v1(s->record)) return MESH_ERR_BUSY;
    if(s->pending_token) {
        uint64_t token=s->pending_token;
        s->pending_token=0u; s->pending_bytes=0u;
        if(s->peer_initialized) (void)mesh_mgmt_peer_abort_v1(&s->peer);
        notify_terminal(s,token,P2P_ERR_INVALID_STATE);
    }
    return MESH_OK;
}
static int begin_noise(mesh_mgmt_association_t *s,const uint8_t id[16],uint64_t ingress_topology) {
    int rc=authorize_record(s); if(rc!=MESH_OK) return fail(s,rc);
    const mesh_service_scope_v1_t *scope=&s->claim.service;
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,s->claim.mesh_id_hash,32u);
    memcpy(target.network_uid.bytes,scope->network_uid,16u);
    memcpy(target.member_id,remote_member(s),32u);
    target.protocol_id=scope->protocol_id; target.major=scope->protocol_major; target.minor=scope->protocol_minor;
    mesh_delivery_path_v1_t path;
    rc=s->delivery->resolve(s->registry->network,&target,&path);
    if(rc!=MESH_OK) return fail(s,rc);
    if(memcmp(path.source_member_id,local_member(s),32u) ||
       path.first_hop.network_generation!=scope->network_generation ||
       path.first_hop.policy_epoch!=scope->policy_epoch ||
       (!s->initiator && path.route_generation!=ingress_topology)) return fail(s,MESH_ERR_STALE_EPOCH);
    memcpy(s->association_id,id,sizeof(s->association_id));
    mesh_record_carrier_config_v1_t record={0};
    record.network=s->registry->network; record.delivery=s->delivery; record.path=path;
    memcpy(record.magic,"MMA1",4u); memcpy(record.association_prefix,s->association_id,16u);
    record.body_limit=BODY_LIMIT;
    record.min_body[0]=INITIAL_BODY_SIZE; record.max_body[0]=INITIAL_BODY_SIZE;
    for(size_t i=1u;i<3u;++i) { record.min_body[i]=1u; record.max_body[i]=HANDSHAKE_MAX; }
    record.min_body[3]=P2P_NOISE_TAG_SIZE+1u; record.max_body[3]=BODY_LIMIT;
    record.authorize=authorize_record; record.on_failed=record_failed; record.context=s;
    rc=mesh_record_carrier_create_v1(&record,&s->record);
    if(rc!=MESH_OK) return fail(s,rc);
    /* Local MMP identifiers are per lifetime, independent of the shared
     * association demux ID and independent of other record publishers. */
    if(secure_random(s->config.signer.session_id,16u)!=0 ||
       secure_random(s->config.signer.hello.connection_id,16u)!=0 ||
       !nonzero(s->config.signer.session_id,16u) ||
       !nonzero(s->config.signer.hello.connection_id,16u)) return fail(s,MESH_ERR_NETWORK);
    memcpy(s->config.dispatch.session.connection_id,s->config.signer.hello.connection_id,16u);
    uint8_t prologue_bytes[640]; size_t n=prologue(s,prologue_bytes);
    if(!n || p2p_noise_backend_init(&s->handshake,s->initiator,s->member_private,prologue_bytes,n)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    mesh_mgmt_crypto_wipe(s->member_private,sizeof(s->member_private));
    s->state=MESH_MGMT_ASSOCIATION_NOISE; s->step=1u;
    return MESH_OK;
}
int mesh_mgmt_association_open_v1(mesh_mgmt_association_t *s,const uint8_t target[32]) {
    if(!s || !target || s->registry->in_callback) return MESH_ERR_INVALID_ARG;
    if(!s->initiator || memcmp(target,remote_node(s),32u)) return MESH_ERR_UNAUTHORIZED;
    if(s->state!=MESH_MGMT_ASSOCIATION_IDLE) return MESH_ERR_BUSY;
    uint8_t id[16];
    if(secure_random(id,sizeof(id))!=0 || !nonzero(id,sizeof(id))) return fail(s,MESH_ERR_NETWORK);
    return begin_noise(s,id,0u);
}
static void progress_association(mesh_mgmt_association_t *s) {
    if(s->state==MESH_MGMT_ASSOCIATION_CLOSED) {
        (void)mesh_mgmt_association_settle_closed_v1(s); return;
    }
    if(s->state==MESH_MGMT_ASSOCIATION_IDLE) {
        int current=authorize_record(s);
        if(current!=MESH_OK) { (void)fail(s,current); return; }
        if(!s->initial_pending) return;
        int opened=begin_noise(s,s->initial_wire+4u,s->initial_topology);
        if(opened!=MESH_OK) return;
        int received=mesh_record_carrier_ingress_v1(s->record,s->registry->network,
            remote_member(s),s->initial_wire,sizeof(s->initial_wire));
        mesh_mgmt_crypto_wipe(s->initial_wire,sizeof(s->initial_wire)); s->initial_pending=0;
        if(received!=MESH_OK) (void)fail(s,received);
        return;
    }
    int rc=mesh_record_carrier_progress_v1(s->record);
    if(rc!=MESH_OK) { (void)fail(s,rc); return; }
    if(mesh_record_carrier_pending_v1(s->record)) return;
    if(s->state==MESH_MGMT_ASSOCIATION_NOISE) { (void)progress_noise(s); return; }
    if(s->pending_token) {
        mesh_fabric_send_terminal_v1_t terminal; int result=0; size_t size=0u;
        rc=mesh_record_carrier_get_terminal_v1(s->record,&terminal,&result,&size);
        if(rc!=MESH_OK || result!=MESH_OK || size!=s->pending_bytes+P2P_NOISE_TAG_SIZE) {
            (void)fail(s,rc!=MESH_OK?rc:result!=MESH_OK?result:MESH_ERR_NETWORK); return;
        }
        uint64_t token=s->pending_token; size_t bytes=s->pending_bytes;
        if(mesh_mgmt_peer_complete_send_v1(&s->peer,token,1,bytes)!=MESH_MGMT_PEER_OK) {
            (void)fail(s,MESH_ERR_NETWORK); return;
        }
        s->pending_token=0u; s->pending_bytes=0u;
        ++s->completed_writes;
        notify_terminal(s,token,P2P_OK);
    }
    mesh_mgmt_peer_result_t pr=mesh_mgmt_peer_pump_once_v1(&s->peer,realtime_ms());
    if(pr!=MESH_MGMT_PEER_OK && pr!=MESH_MGMT_PEER_PENDING) {
        (void)fail(s,MESH_ERR_UNAUTHORIZED); return;
    }
    if(s->peer.connection.dispatcher.session.state==MESH_MGMT_SESSION_ESTABLISHED)
        s->state=MESH_MGMT_ASSOCIATION_ESTABLISHED;
}
static int match_source(const mesh_mgmt_association_t *s,mesh_network_t *network,
    const uint8_t member[32],const uint8_t *wire,size_t length,mesh_delivery_mode_v1_t mode) {
    return s->registry->registered && s->state!=MESH_MGMT_ASSOCIATION_CLOSED && network==s->registry->network &&
        s->delivery->mode==mode && member && wire && length>=20u &&
        !memcmp(member,remote_member(s),32u) && !memcmp(wire,"MMA1",4u);
}
static int match_initial(const mesh_mgmt_association_t *s,const uint8_t *wire,size_t length) {
    static const uint8_t magic[4]={'M','M','A','1'};
    return s->state==MESH_MGMT_ASSOCIATION_IDLE && !s->initiator &&
        mesh_record_carrier_initial_v1(magic,wire,length,1u,INITIAL_BODY_SIZE);
}
static int match_active(const mesh_mgmt_association_t *s,const uint8_t *wire) {
    return s->record && !memcmp(wire+4u,s->association_id,16u);
}
static void accept_wire(mesh_mgmt_association_t *s,mesh_network_t *network,
    const uint8_t remote[32],const uint8_t *wire,size_t length,uint64_t topology) {
    if(match_initial(s,wire,length)) {
        /* No allocation, grant change, crypto or send in ingress. The
         * original owner processes only the first bounded candidate. */
        if(!s->initial_pending) {
            memcpy(s->initial_wire,wire,sizeof(s->initial_wire));
            s->initial_topology=topology; s->initial_pending=1;
        }
        return;
    }
    if(match_active(s,wire) &&
       topology==mesh_record_carrier_path_v1(s->record)->route_generation)
        (void)mesh_record_carrier_ingress_v1(s->record,network,remote,wire,length);
}
/* All children share this registration, but only an exact authenticated
 * remote member and original mode may choose a slot. Active demux still
 * requires the association prefix. No routing or policy fallback. */
static mesh_mgmt_association_t *find_source(mesh_mgmt_association_registry_t *r,
    mesh_network_t *network,const uint8_t remote[32],const uint8_t *wire,size_t length,
    mesh_delivery_mode_v1_t mode) {
    for(size_t i=0;i<r->capacity;++i) {
        mesh_mgmt_association_t *s=r->slots[i];
        if(s && match_source(s,network,remote,wire,length,mode)) return s;
    }
    return NULL;
}
static int authorize(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *wire,size_t length,void *context) {
    mesh_mgmt_association_registry_t *r=context;
    mesh_mgmt_association_t *s=find_source(r,network,remote,wire,length,MESH_DELIVERY_DIRECT);
    if(!s) return 0;
    if(direction!=MESH_NETWORK_PACKET_OUT && match_initial(s,wire,length)) return 1;
    return match_active(s,wire) &&
        (direction!=MESH_NETWORK_PACKET_OUT || length<=mesh_record_carrier_wire_limit_v1(s->record));
}
static void receive(mesh_network_t *network,const uint8_t remote[32],const uint8_t *wire,size_t length,void *context) {
    mesh_mgmt_association_t *s=find_source(context,network,remote,wire,length,MESH_DELIVERY_DIRECT);
    if(s) accept_wire(s,network,remote,wire,length,0u);
}
static void progress(mesh_network_t *network,void *context) {
    mesh_mgmt_association_registry_t *r=context;
    (void)network;
    r->progressing=1;
    /* Rotate the first eligible slot each turn. Each child gets only its
     * original bounded progress step and competes for the shared send
     * budget; no child loops until completion. */
    for(size_t i=0;i<r->capacity;++i) {
        size_t index=(r->cursor+i)%r->capacity;
        if(r->slots[index]) progress_association(r->slots[index]);
    }
    r->cursor=(r->cursor+1u)%r->capacity;
    r->progressing=0;
}
void mesh_mgmt_association_routed_receive_v1(const struct mesh_routing_data_view_v1_s *view,void *context) {
    mesh_network_t *network=context;
    if(!view || view->hops_remaining || view->protocol_id!=MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID ||
       view->major!=MESH_MGMT_ASSOCIATION_MAJOR || view->minor!=MESH_MGMT_ASSOCIATION_MINOR) return;
    mesh_fabric_protocol_v1_t p;
    if(mesh_network_get_protocol_v1(network,MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID,&p)!=MESH_OK ||
       p.authorize!=authorize || p.receive!=receive || p.progress!=progress || !p.context) return;
    mesh_mgmt_association_t *s=find_source(p.context,network,view->source,view->payload,
        view->payload_length,MESH_DELIVERY_ROUTED);
    if(!s || memcmp(view->destination,local_member(s),32u) ||
       memcmp(view->mesh_id,s->claim.mesh_id_hash,32u) ||
       memcmp(view->network_uid.bytes,s->claim.service.network_uid,16u)) return;
    accept_wire(s,network,view->source,view->payload,view->payload_length,view->topology_sequence);
}
static void retire(mesh_network_t *network,void *context) {
    mesh_mgmt_association_registry_t *r=context;
    (void)network;
    r->registered=0;
    for(size_t i=0;i<r->capacity;++i)
        if(r->slots[i]) (void)fail(r->slots[i],MESH_ERR_CLOSED);
}
int mesh_mgmt_association_registry_create_v1(mesh_network_t *network,
    mesh_service_authority_v1_t *authority,size_t capacity,
    mesh_mgmt_association_registry_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!network || !authority || !authority->fabric || !capacity ||
       capacity>MESH_MGMT_ASSOCIATION_REGISTRY_LIMIT) return MESH_ERR_INVALID_ARG;
    mesh_fabric_membership_proof_v1_t local;
    int rc=mesh_network_get_local_proof_v1(network,&local);
    if(rc!=MESH_OK) return rc;
    if(memcmp(local.member.mesh_id,authority->mesh_id_hash,32u) ||
       mesh_fabric_service_network_v1(authority->fabric,authority->mesh_id_hash,
         local.member.network_uid.bytes,local.member.network_generation,local.member.policy_epoch)!=network)
        return MESH_ERR_UNAUTHORIZED;
    mesh_mgmt_association_registry_t *r=calloc(1u,sizeof(*r)+capacity*sizeof(r->slots[0]));
    if(!r) return MESH_ERR_NO_MEMORY;
    r->policies=calloc(capacity,sizeof(*r->policies));
    if(!r->policies) { free(r); return MESH_ERR_NO_MEMORY; }
    r->network=network; r->authority=authority; r->capacity=capacity;
    mesh_fabric_protocol_v1_t p={.protocol_id=MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID,
        .major=MESH_MGMT_ASSOCIATION_MAJOR,.minor=MESH_MGMT_ASSOCIATION_MINOR,
        .authorize=authorize,.receive=receive,.context=r,.progress=progress,.retire=retire};
    rc=mesh_network_register_protocol_v1(network,&p);
    if(rc!=MESH_OK) { free(r->policies); free(r); return rc; }
    r->registered=1; *out=r; return MESH_OK;
}
int mesh_mgmt_association_registry_destroy_v1(mesh_mgmt_association_registry_t *r) {
    if(!r) return MESH_OK;
    if(r->count || r->progressing || r->in_callback) return MESH_ERR_BUSY;
    if(r->registered) {
        int rc=mesh_network_unregister_protocol_v1(r->network,MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID);
        if(rc!=MESH_OK) return rc;
    }
    free(r->policies); free(r); return MESH_OK;
}
int mesh_mgmt_association_create_v1(mesh_mgmt_association_registry_t *r,
    const mesh_mgmt_association_config_v1_t *cfg,const uint8_t key[32],mesh_mgmt_association_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!r || !cfg || !key || !cfg->on_event || !cfg->policy_generation) return MESH_ERR_INVALID_ARG;
    if(r->progressing || r->in_callback) return MESH_ERR_BUSY;
    if(!r->registered) return MESH_ERR_CLOSED;
    const admission_policy_t *p=policy_find(r,cfg->policy_generation);
    if(!p) return MESH_ERR_UNAUTHORIZED;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    if(now>=p->deadline_ms || cfg->deadline_ms<=now) return MESH_ERR_TIMEOUT;
    if(cfg->deadline_ms>p->deadline_ms) return MESH_ERR_UNAUTHORIZED;
    if(cfg->signer.hello.features!=p->claim.service.capabilities ||
       cfg->dispatch.session.features!=p->claim.service.capabilities ||
       memcmp(cfg->signer.trusted_issuer_key,r->authority->trusted_issuer_key,32u) ||
       memcmp(cfg->dispatch.session.trusted_issuer_key,r->authority->trusted_issuer_key,32u) ||
       memcmp(cfg->signer.expected_mesh_id_hash,p->claim.mesh_id_hash,32u) ||
       memcmp(cfg->dispatch.session.expected_mesh_id_hash,p->claim.mesh_id_hash,32u) ||
       cfg->signer.hello.max_frame<MESH_MGMT_SESSION_MIN_FRAME ||
       cfg->signer.hello.max_frame>MESH_MGMT_FRAME_MAX) return MESH_ERR_INVALID_ARG;
    mesh_service_endpoint_binding_v1_t current;
    int initiator=0;
    int rc=policy_identities(r,&p->claim,p->identities.delivery,&current,&initiator);
    if(rc!=MESH_OK) return rc;
    if(initiator!=p->initiator || !same_identities(&current,&p->identities))
        return MESH_ERR_UNAUTHORIZED;
    size_t slot=SIZE_MAX;
    for(size_t i=0;i<r->capacity;++i) {
        mesh_mgmt_association_t *existing=r->slots[i];
        if(existing) {
            if(!memcmp(remote_member(existing),policy_remote(p),32u)) return MESH_ERR_ALREADY_EXISTS;
        } else if(slot==SIZE_MAX) slot=i;
    }
    if(slot==SIZE_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    mesh_mgmt_association_t *s=calloc(1u,sizeof(*s));
    if(!s) return MESH_ERR_NO_MEMORY;
    s->registry=r; s->slot=SIZE_MAX;
    s->config=*cfg; s->state=MESH_MGMT_ASSOCIATION_IDLE;
    s->claim=p->claim; s->delivery=p->identities.delivery; s->initiator=p->initiator;
    s->binding=current;
    rc=MESH_ERR_UNAUTHORIZED;
    mesh_mgmt_certificate_v1_t cert;
    uint8_t pub[32];
    if(p2p_public_key_from_private_key(key,pub)!=P2P_OK || memcmp(pub,local_member(s),32u) ||
       memcmp(pub,cfg->signer.local_transport_peer_id,32u) ||
       mesh_mgmt_certificate_verify_v1(cfg->signer.hello.certificate,sizeof(cfg->signer.hello.certificate),
          r->authority->trusted_issuer_key,s->claim.mesh_id_hash,realtime_ms(),&cert)!=MESH_MGMT_IDENTITY_OK ||
       !certificate_matches(s,&cert,s->initiator) ||
       mesh_mgmt_ed25519_public_from_private(cfg->signer.private_key,pub)!=MESH_MGMT_CRYPTO_OK ||
       memcmp(pub,cert.management_key,32u)) goto bad;
    /* Only the existing Authority may issue a grant. Do not adopt or
     * replace any pre-existing generation. All owner/capacity/identity
     * checks preceded this operation. */
    rc=mesh_service_authority_grant_v1(r->authority,&s->claim,s->delivery,&s->binding.grant_generation);
    if(rc!=MESH_OK) goto bad;
    s->owns_grant=1;
    s->slot=slot;
    memcpy(s->member_private,key,sizeof(s->member_private));
    r->slots[slot]=s; ++r->count;
    *out=s; return MESH_OK;
bad:
    (void)mesh_mgmt_association_destroy_v1(s); return rc;
}
int mesh_mgmt_association_acquire_control_v1(mesh_mgmt_association_t *s,
    mesh_network_t *network,mesh_service_authority_v1_t *authority,const void *owner) {
    if(!s || !owner || !network || !authority) return MESH_ERR_INVALID_ARG;
    if(s->registry->in_callback || s->registry->progressing) return MESH_ERR_BUSY;
    if(s->state==MESH_MGMT_ASSOCIATION_CLOSED) return MESH_ERR_CLOSED;
    if(s->registry->network!=network || s->registry->authority!=authority) return MESH_ERR_UNAUTHORIZED;
    if(s->control_owner) return MESH_ERR_ALREADY_EXISTS;
    s->control_owner=owner;
    return MESH_OK;
}
int mesh_mgmt_association_release_control_v1(mesh_mgmt_association_t *s,const void *owner) {
    if(!s || !owner) return MESH_ERR_INVALID_ARG;
    if(s->registry->in_callback || s->registry->progressing) return MESH_ERR_BUSY;
    if(s->control_owner!=owner) return MESH_ERR_UNAUTHORIZED;
    s->control_owner=NULL;
    return MESH_OK;
}
int mesh_mgmt_association_destroy_v1(mesh_mgmt_association_t *s) {
    if(!s) return MESH_OK;
    mesh_mgmt_association_registry_t *r=s->registry;
    if(r->progressing || r->in_callback || s->control_owner) return MESH_ERR_BUSY;
    mesh_mgmt_association_close_v1(s);
    int rc=mesh_mgmt_association_settle_closed_v1(s);
    if(rc!=MESH_OK) return rc;
    rc=mesh_record_carrier_destroy_v1(s->record);
    if(rc!=MESH_OK) return rc;
    if(s->peer_initialized) mesh_mgmt_peer_destroy_v1(&s->peer);
    mesh_mgmt_peer_signer_destroy_v1(&s->signer);
    mesh_mgmt_crypto_wipe(s->plain,sizeof(s->plain));
    if(s->slot!=SIZE_MAX) {
        r->slots[s->slot]=NULL; --r->count;
    }
    free(s); return MESH_OK;
}
int mesh_mgmt_association_query_v1(const mesh_mgmt_association_t *s,mesh_mgmt_association_info_v1_t *out) {
    if(!s || !out) return MESH_ERR_INVALID_ARG;
    *out=(mesh_mgmt_association_info_v1_t){.state=s->state,.result=s->result,
        .pending=mesh_record_carrier_pending_v1(s->record) || s->pending_token || s->initial_pending,
        .last_dispatch=s->peer.connection.last_dispatch_result,.completed_writes=s->completed_writes,
        .policy_generation=s->config.policy_generation,.grant_generation=s->binding.grant_generation};
    memcpy(out->association_id,s->association_id,sizeof(out->association_id));
    return MESH_OK;
}
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_association_dispatcher_v1(const mesh_mgmt_association_t *s) {
    if(!s || s->state==MESH_MGMT_ASSOCIATION_CLOSED || !s->peer_initialized ||
       s->peer.connection.dispatcher.session.state!=MESH_MGMT_SESSION_ESTABLISHED) return NULL;
    return &s->peer.connection.dispatcher;
}
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_association_event_dispatcher_v1(
    const mesh_mgmt_association_t *s,const mesh_mgmt_dispatch_event_v1_t *event) {
    if(!s || !event || s->active_event!=event) return NULL;
    return mesh_mgmt_association_dispatcher_v1(s);
}
const mesh_mgmt_hello_v1_t *mesh_mgmt_association_local_hello_v1(const mesh_mgmt_association_t *s) {
    return s?&s->config.signer.hello:NULL;
}
uint64_t mesh_mgmt_association_signer_now_v1(const mesh_mgmt_association_t *s) {
    if(!s) return 0u;
    return s->config.signer.now_ms?s->config.signer.now_ms(s->config.signer.callback_context):realtime_ms();
}
int mesh_mgmt_association_build_v1(mesh_mgmt_association_t *s,uint8_t kind,const uint8_t *payload,
    size_t len,const uint8_t **frame,size_t *frame_len) {
    if(!s || !frame || !frame_len || s->registry->in_callback) return MESH_ERR_INVALID_ARG;
    *frame=NULL; *frame_len=0u;
    if(s->state!=MESH_MGMT_ASSOCIATION_ESTABLISHED) return MESH_ERR_BUSY;
    int rc=mesh_record_carrier_revalidate_v1(s->record); if(rc!=MESH_OK) return rc;
    if(s->pending_token || mesh_record_carrier_pending_v1(s->record)) return MESH_ERR_BUSY;
    if(mesh_mgmt_session_authorize_kind_v1(&s->peer.connection.dispatcher.session,kind)!=MESH_MGMT_SESSION_OK)
        return MESH_ERR_UNAUTHORIZED;
    return mesh_mgmt_peer_signer_build_targeted_v1(&s->signer,kind,remote_node(s),payload,len,frame,frame_len)
        ==MESH_MGMT_PEER_SIGNER_OK?MESH_OK:MESH_ERR_INVALID_ARG;
}
int mesh_mgmt_association_send_v1(mesh_mgmt_association_t *s,const uint8_t *frame,size_t frame_len,
    mesh_mgmt_association_terminal_fn complete,void *context,uint64_t *out_ticket) {
    if(!out_ticket) return MESH_ERR_INVALID_ARG;
    *out_ticket=0u;
    if(!s || s->registry->in_callback || !frame || frame!=s->signer.frame || frame_len!=s->signer.frame_len)
        return MESH_ERR_INVALID_ARG;
    if(s->state!=MESH_MGMT_ASSOCIATION_ESTABLISHED || s->pending_token ||
       mesh_record_carrier_pending_v1(s->record)) return MESH_ERR_BUSY;
    int rc=mesh_record_carrier_revalidate_v1(s->record); if(rc!=MESH_OK) return rc;
    mesh_mgmt_connection_result_t cr=mesh_mgmt_connection_send_v1(&s->peer.connection,frame,frame_len);
    if(cr==MESH_MGMT_CONNECTION_PENDING) {
        s->complete=complete; s->complete_context=context; *out_ticket=s->pending_token;
        return MESH_OK;
    }
    if(cr==MESH_MGMT_CONNECTION_BUSY) return MESH_ERR_BUSY;
    return fail(s,MESH_ERR_UNAUTHORIZED);
}
