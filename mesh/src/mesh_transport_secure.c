#include "mesh_transport_secure.h"
#include "mesh_mgmt_crypto.h"
#include "../../p2p/src/security/p2p_noise_backend.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

#define HEADER MESH_TRANSPORT_SECURE_HEADER
#define TAG MESH_TRANSPORT_SECURE_TAG
#define DATA_KIND 4u
#define ACK_KIND MESH_TRANSPORT_SECURE_ACK_KIND
#define HANDSHAKE_MAX 128u
#define RX_RECORDS 4u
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
    mesh_delivery_path_v1_t path;
    p2p_noise_backend_handshake_t handshake;
    p2p_noise_backend_session_t cipher;
    uint8_t transcript[32];
    mesh_transport_secure_state_t state;
    unsigned step;
    size_t plain_limit,body_limit,wire_limit;
    uint8_t *tx,*wire,*rx;
    size_t tx_size,tx_offset,tx_fragment,record_size;
    uint64_t tx_sequence,rx_sequence;
    unsigned tx_kind;
    size_t rx_head,rx_count,rx_partial,rx_total;
    size_t rx_sizes[RX_RECORDS];
    unsigned rx_kinds[RX_RECORDS];
    uint8_t tx_digest[32],rx_ack_digest[32];
    uint64_t tx_wait_since,rx_ack_sequence,drain_until;
    size_t rx_ack_size;
    unsigned tx_attempts;
    int tx_final_admitted,tx_acked,rx_ack_dirty;
    int native_pending,native_ack,terminal_seen,terminal_result,rx_error;
    mesh_fabric_send_terminal_v1_t last_terminal;
};
static int nonzero(const uint8_t *p,size_t n) {
    uint8_t b=0; for(size_t i=0;i<n;++i) b|=p[i]; return b!=0;
}
static void put64(uint8_t *p,uint64_t v) {
    for(size_t i=0;i<8u;++i) p[i]=(uint8_t)(v>>(56u-8u*i));
}
static void put32(uint8_t *p,uint32_t v) {
    for(size_t i=0;i<4u;++i) p[i]=(uint8_t)(v>>(24u-8u*i));
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v=0u; for(size_t i=0;i<8u;++i) v=(v<<8u)|p[i]; return v;
}
static uint32_t get32(const uint8_t *p) {
    uint32_t v=0u; for(size_t i=0;i<4u;++i) v=(v<<8u)|p[i]; return v;
}
static int same_path(const mesh_delivery_path_v1_t *a,const mesh_delivery_path_v1_t *b) {
    const mesh_fabric_member_link_v1_t *x=&a->first_hop,*y=&b->first_hop;
    return a->mode==b->mode && a->route_generation==b->route_generation &&
        !memcmp(a->route_digest,b->route_digest,32u) &&
        !memcmp(a->source_member_id,b->source_member_id,32u) &&
        a->egress_protocol_id==b->egress_protocol_id &&
        a->egress_major==b->egress_major && a->egress_minor==b->egress_minor &&
        a->egress_registration_generation==b->egress_registration_generation &&
        a->payload_limit==b->payload_limit && a->native_overhead==b->native_overhead &&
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
    if(s->tx_size) s->terminal_result=MESH_ERR_CLOSED;
    s->tx_size=0u; s->rx_count=0u; s->rx_partial=0u; s->rx_ack_dirty=0;
    if(s->tx) mesh_mgmt_crypto_wipe(s->tx,s->body_limit);
    if(s->rx) mesh_mgmt_crypto_wipe(s->rx,RX_RECORDS*s->body_limit);
    if(s->wire) mesh_mgmt_crypto_wipe(s->wire,s->wire_limit);
    mesh_mgmt_crypto_wipe(s->tx_digest,sizeof(s->tx_digest));
    mesh_mgmt_crypto_wipe(s->rx_ack_digest,sizeof(s->rx_ack_digest));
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
    int active=s->tx_size!=0u || s->native_pending;
    mesh_transport_secure_close_v1(s);
    if(active) s->terminal_result=rc;
    return rc;
}
int mesh_transport_secure_destroy_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_OK;
    mesh_transport_secure_close_v1(s);
    if(s->native_pending) return MESH_ERR_BUSY;
    free(s->tx); free(s->wire); free(s->rx); free(s); return MESH_OK;
}
int mesh_transport_secure_revalidate_v1(mesh_transport_secure_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    if(s->rx_error) return fail(s,s->rx_error);
    uint64_t now=monotonic_ms();
    if(!now || now>=s->deadline_ms) return fail(s,MESH_ERR_TIMEOUT);
    uint64_t grant=mesh_service_authority_authorize_v1(s->authority,&s->claim);
    if(grant!=s->binding.grant_generation) return fail(s,MESH_ERR_UNAUTHORIZED);
    if(s->store) {
        int current=(s->state==MESH_TRANSPORT_SECURE_READY || s->state==MESH_TRANSPORT_SECURE_DRAINING)
            ? mesh_stream_bind_ticket_current_v1(s->store,&s->ticket,now)
            : s->owns_ticket
              ? mesh_stream_bind_ticket_challenge_current_v1(s->store,&s->ticket,s->transcript,now)
              : mesh_stream_bind_ticket_issued_v1(s->store,&s->ticket,now);
        if(!current) return fail(s,MESH_ERR_UNAUTHORIZED);
    }
    mesh_delivery_path_v1_t current;
    int rc=s->delivery->resolve(s->network,&s->path.target,&current);
    if(rc!=MESH_OK) return fail(s,rc);
    if(!same_path(&s->path,&current)) return fail(s,MESH_ERR_STALE_EPOCH);
    return MESH_OK;
}
mesh_transport_secure_state_t mesh_transport_secure_state_v1(const mesh_transport_secure_t *s) {
    return s?s->state:MESH_TRANSPORT_SECURE_CLOSED;
}
int mesh_transport_secure_pending_v1(const mesh_transport_secure_t *s) {
    return s && (s->native_pending || s->tx_size!=0u);
}
int mesh_transport_secure_get_terminal_v1(const mesh_transport_secure_t *s,
    mesh_fabric_send_terminal_v1_t *out,int *result,size_t *record_size) {
    if(!s || !out || !result || !record_size) return MESH_ERR_INVALID_ARG;
    if(mesh_transport_secure_pending_v1(s)) return MESH_ERR_BUSY;
    if(!s->terminal_seen) return MESH_ERR_NOT_FOUND;
    *out=s->last_terminal; *result=s->terminal_result; *record_size=s->record_size;
    return MESH_OK;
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
    rc=s->delivery->resolve(s->network,&target,&s->path);
    if(rc!=MESH_OK) goto bad;
    if(!mesh_mgmt_crypto_equal_32(s->path.source_member_id,local) ||
       s->path.first_hop.network_generation!=s->claim.service.network_generation ||
       s->path.first_hop.policy_epoch!=s->claim.service.policy_epoch) {
        rc=MESH_ERR_UNAUTHORIZED; goto bad;
    }
    if(s->path.payload_limit<MESH_TRANSPORT_SECURE_MIN_FRAGMENT) {
        rc=MESH_ERR_RESOURCE_EXHAUSTED; goto bad;
    }
    s->plain_limit=cfg->record_plain_limit;
    s->body_limit=s->plain_limit+TAG;
    if(s->body_limit<MESH_STREAM_BIND_INIT_SIZE+TAG) s->body_limit=MESH_STREAM_BIND_INIT_SIZE+TAG;
    if(s->body_limit<HANDSHAKE_MAX) s->body_limit=HANDSHAKE_MAX;
    s->wire_limit=s->path.payload_limit;
    if(s->wire_limit>HEADER+s->body_limit) s->wire_limit=HEADER+s->body_limit;
    s->tx=malloc(s->body_limit); s->rx=malloc(RX_RECORDS*s->body_limit); s->wire=malloc(s->wire_limit);
    if(!s->tx || !s->rx || !s->wire) { rc=MESH_ERR_NO_MEMORY; goto bad; }
    s->tx_sequence=1u; s->rx_sequence=1u;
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
    if(!mesh_mgmt_crypto_equal_32(s->handshake.remote_static_public,s->path.target.member_id))
        return fail(s,MESH_ERR_UNAUTHORIZED);
    memcpy(s->transcript,s->handshake.handshake_hash,32u);
    p2p_noise_backend_handshake_destroy(&s->handshake);
    return MESH_OK;
}
static void finish_record(mesh_transport_secure_t *s) {
    mesh_mgmt_crypto_wipe(s->tx,s->tx_size);
    s->tx_size=0u; ++s->tx_sequence;
    s->terminal_result=MESH_OK;
    if(s->step==4u && s->state==MESH_TRANSPORT_SECURE_HANDSHAKE)
        s->state=MESH_TRANSPORT_SECURE_BINDING;
    else if(s->state==MESH_TRANSPORT_SECURE_BINDING && s->initiator && s->bind_step==4u)
        s->state=MESH_TRANSPORT_SECURE_READY;
}
static void terminal(void *context,const mesh_fabric_send_terminal_v1_t *t) {
    mesh_transport_secure_t *s=context;
    int ack=s->native_ack;
    s->native_pending=0;
    if(!ack) { s->last_terminal=*t; s->terminal_seen=1; }
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return;
    size_t expected=s->path.native_overhead+HEADER+(ack?MESH_TRANSPORT_SECURE_ACK_SIZE:s->tx_fragment);
    if(t->native_status!=P2P_OK || t->payload_size!=expected) {
        (void)fail(s,MESH_ERR_NETWORK); return;
    }
    if(!t->admission_current) { (void)fail(s,MESH_ERR_STALE_EPOCH); return; }
    if(mesh_transport_secure_revalidate_v1(s)!=MESH_OK) return;
    if(ack) return;
    s->tx_offset+=s->tx_fragment;
    if(s->tx_offset==s->tx_size) s->tx_wait_since=monotonic_ms();
}
static void record_header(mesh_transport_secure_t *s,unsigned kind,uint64_t sequence,
                          size_t total,size_t offset) {
    uint8_t *wire=s->wire;
    memcpy(wire,"MTS1",4u); memcpy(wire+4u,s->ticket.ticket_id,16u);
    wire[20]=(uint8_t)kind; memset(wire+21u,0,3u);
    put64(wire+24u,sequence);
    put32(wire+32u,(uint32_t)total);
    put32(wire+36u,(uint32_t)offset);
}
static int send_fragment(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    size_t n=s->tx_size-s->tx_offset;
    if(n>s->wire_limit-HEADER) n=s->wire_limit-HEADER;
    record_header(s,s->tx_kind,s->tx_sequence,s->tx_size,s->tx_offset);
    memcpy(s->wire+HEADER,s->tx+s->tx_offset,n);
    rc=s->delivery->send(s->network,&s->path,s->wire,HEADER+n,terminal,s);
    if(rc!=MESH_OK) return fail(s,rc);
    s->tx_fragment=n; s->native_ack=0; s->native_pending=1;
    if(s->tx_offset+n==s->tx_size) s->tx_final_admitted=1;
    return MESH_OK;
}
static int send_ack(mesh_transport_secure_t *s) {
    /* Only owner progress hashes complete reassembly, never Fabric ingress.
     * A retransmission can elicit the cached digest without invoking Noise. */
    uint64_t sequence=s->rx_sequence-1u;
    if(sequence!=s->rx_ack_sequence) {
        size_t slot=(s->rx_head+s->rx_count-1u)%RX_RECORDS;
        s->rx_ack_size=s->rx_sizes[slot];
        if(mesh_mgmt_blake2b_256(s->rx+slot*s->body_limit,s->rx_ack_size,s->rx_ack_digest)
           !=MESH_MGMT_CRYPTO_OK) return fail(s,MESH_ERR_NETWORK);
        s->rx_ack_sequence=sequence;
    }
    record_header(s,ACK_KIND,s->rx_ack_sequence,s->rx_ack_size,0u);
    memcpy(s->wire+HEADER,s->rx_ack_digest,MESH_TRANSPORT_SECURE_ACK_SIZE);
    int rc=s->delivery->send(s->network,&s->path,s->wire,HEADER+MESH_TRANSPORT_SECURE_ACK_SIZE,terminal,s);
    if(rc!=MESH_OK) return fail(s,rc);
    s->rx_ack_dirty=0; s->native_ack=1; s->native_pending=1;
    return MESH_OK;
}
static int send_record_body(mesh_transport_secure_t *s,unsigned kind,size_t length) {
    if(s->tx_sequence==UINT64_MAX) return fail(s,MESH_ERR_RESOURCE_EXHAUSTED);
    s->tx_kind=kind; s->tx_size=length; s->record_size=length; s->tx_offset=0u;
    s->tx_attempts=1u; s->tx_wait_since=0u; s->tx_acked=0; s->tx_final_admitted=0;
    s->terminal_seen=0; s->terminal_result=MESH_OK;
    if(mesh_mgmt_blake2b_256(s->tx,length,s->tx_digest)!=MESH_MGMT_CRYPTO_OK)
        return fail(s,MESH_ERR_NETWORK);
    return send_fragment(s);
}
int mesh_transport_secure_progress_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    const uint64_t now=monotonic_ms();
    if(!now) return fail(s,MESH_ERR_NETWORK);
    if(s->state==MESH_TRANSPORT_SECURE_DRAINING && now>=s->drain_until) {
        mesh_transport_secure_close_v1(s); return MESH_OK;
    }
    if(s->native_pending) return MESH_OK;
    if(s->tx_size && s->tx_acked) finish_record(s);
    if(s->rx_ack_dirty) return send_ack(s);
    if(!s->tx_size) return MESH_OK;
    if(s->tx_offset==s->tx_size) {
        if(!s->tx_wait_since || now<s->tx_wait_since) return fail(s,MESH_ERR_NETWORK);
        if(now-s->tx_wait_since<MESH_TRANSPORT_SECURE_ACK_TIMEOUT_MS) return MESH_OK;
        if(s->tx_attempts==MESH_TRANSPORT_SECURE_MAX_ATTEMPTS) return fail(s,MESH_ERR_TIMEOUT);
        ++s->tx_attempts; s->tx_offset=0u; s->tx_wait_since=0u;
    }
    return send_fragment(s);
}
int mesh_transport_secure_drain_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->state!=MESH_TRANSPORT_SECURE_READY || s->tx_size || s->rx_count || s->rx_partial)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-MESH_TRANSPORT_SECURE_DRAIN_MS) return fail(s,MESH_ERR_NETWORK);
    s->state=MESH_TRANSPORT_SECURE_DRAINING;
    s->drain_until=now+MESH_TRANSPORT_SECURE_DRAIN_MS;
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
    if(p2p_noise_backend_encrypt(&s->cipher,plain,length,s->tx,s->body_limit,&n)!=P2P_OK)
        return fail(s,MESH_ERR_NETWORK);
    return send_record_body(s,DATA_KIND,n);
}
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *s) {
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_transport_secure_pending_v1(s)) return MESH_ERR_BUSY;
    if(s->state==MESH_TRANSPORT_SECURE_HANDSHAKE) {
        if(!write_turn(s,s->step)) return MESH_ERR_INVALID_ARG;
        unsigned kind=s->step;
        size_t n=0u;
        if(p2p_noise_backend_write(&s->handshake,NULL,0u,s->tx,HANDSHAKE_MAX,&n)!=P2P_OK)
            return fail(s,MESH_ERR_NETWORK);
        if(++s->step==4u) { rc=split(s); if(rc!=MESH_OK) return rc; }
        return send_record_body(s,kind,n);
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
static int reject_ingress(mesh_transport_secure_t *s,int rc) {
    s->rx_error=rc; return rc;
}
int mesh_transport_secure_ingress_v1(mesh_transport_secure_t *s,mesh_network_t *network,
    const uint8_t source[32],const uint8_t *wire,size_t length) {
    if(!s || !source || network!=s->network ||
       !mesh_mgmt_crypto_equal_32(source,s->path.target.member_id) ||
       !wire || length<20u || memcmp(wire,"MTS1",4u) ||
       memcmp(wire+4u,s->ticket.ticket_id,16u)) return MESH_ERR_UNAUTHORIZED;
    if(s->state==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    if(s->rx_error) return s->rx_error;
    if(length<=HEADER || length>s->path.payload_limit || nonzero(wire+21u,3u))
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    unsigned kind=wire[20];
    uint64_t sequence=get64(wire+24u);
    size_t total=get32(wire+32u),offset=get32(wire+36u),n=length-HEADER;
    if(!sequence || sequence==UINT64_MAX || !total)
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(kind==ACK_KIND) {
        if(n!=MESH_TRANSPORT_SECURE_ACK_SIZE || offset || total>s->body_limit)
            return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
        /* Actual source already authenticated by Delivery. A receipt of an
         * older record is harmless. A wrong current digest cannot complete TX. */
        if(s->tx_size && sequence==s->tx_sequence && s->tx_final_admitted &&
           total==s->tx_size && mesh_mgmt_crypto_equal_32(s->tx_digest,wire+HEADER))
            s->tx_acked=1;
        return MESH_OK;
    }
    if(kind<1u || kind>DATA_KIND || total>s->body_limit ||
       (kind<DATA_KIND && total>HANDSHAKE_MAX) ||
       (kind==DATA_KIND && total<=TAG) || offset>total || n>total-offset)
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(sequence<s->rx_sequence) {
        /* Stop-and-wait needs only the most recent complete receipt. Do not
         * redeliver or consume a Noise counter, even after Stream CLOSE. */
        if(sequence==s->rx_sequence-1u && offset+n==total) s->rx_ack_dirty=1;
        return MESH_OK;
    }
    if(s->state==MESH_TRANSPORT_SECURE_DRAINING)
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(sequence!=s->rx_sequence || offset>s->rx_partial || s->rx_count==RX_RECORDS)
        return MESH_OK; /* gap/pressure: missing receipt causes bounded retry */
    size_t tail=(s->rx_head+s->rx_count)%RX_RECORDS;
    uint8_t *body=s->rx+tail*s->body_limit;
    if(!s->rx_partial) { s->rx_total=total; s->rx_kinds[tail]=kind; }
    else if(total!=s->rx_total || kind!=s->rx_kinds[tail])
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(offset<s->rx_partial) {
        size_t overlap=s->rx_partial-offset;
        if(overlap>n) overlap=n;
        if(memcmp(body+offset,wire+HEADER,overlap))
            return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
        offset+=overlap; n-=overlap;
    }
    if(n) memcpy(body+offset,wire+length-n,n);
    s->rx_partial+=n;
    if(s->rx_partial==total) {
        s->rx_sizes[tail]=total; ++s->rx_count; ++s->rx_sequence;
        s->rx_partial=0u; s->rx_total=0u; s->rx_ack_dirty=1;
    }
    return MESH_OK;
}
int mesh_transport_secure_receive_ready_v1(const mesh_transport_secure_t *s) {
    return s && s->rx_count!=0u;
}
int mesh_transport_secure_receive_pending_v1(const mesh_transport_secure_t *s) {
    return s && (s->rx_count || s->rx_partial || s->rx_error);
}
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *s,
    uint8_t *plain,size_t capacity,size_t *plain_length) {
    if(!plain_length) return MESH_ERR_INVALID_ARG;
    *plain_length=0u;
    int rc=mesh_transport_secure_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_transport_secure_pending_v1(s)) return MESH_ERR_BUSY;
    if(!s->rx_count) return MESH_ERR_NOT_FOUND;
    if(s->rx_ack_dirty || s->rx_ack_sequence!=s->rx_sequence-1u) return MESH_ERR_BUSY;
    size_t length=s->rx_sizes[s->rx_head];
    unsigned kind=s->rx_kinds[s->rx_head];
    uint8_t *body=s->rx+s->rx_head*s->body_limit;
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
    mesh_mgmt_crypto_wipe(body,length);
    s->rx_head=(s->rx_head+1u)%RX_RECORDS; --s->rx_count;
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
    memcpy(out->remote_member,s->path.target.member_id,32u);
    memcpy(out->local_member,s->path.source_member_id,32u);
    out->delivery_mode=s->delivery->mode; out->route_generation=s->path.route_generation;
    memcpy(out->admission.remote_peer_id,s->initiator?c->responder_node_id:c->initiator_node_id,32u);
    memcpy(out->admission.stream_id,c->stream_id,MESH_STREAM_ID_SIZE);
    memcpy(out->admission.mesh_id_hash,c->mesh_id_hash,32u);
    out->admission.generation=c->admission_generation;
    out->admission.stream_epoch=c->stream_epoch;
    out->admission.service=c->service;
    out->initiator=s->initiator;
    out->wire_limit=s->wire_limit;
    out->plain_limit=s->plain_limit; out->scratch_limit=s->body_limit;
    return MESH_OK;
}
int mesh_transport_secure_wants_handshake_v1(const mesh_transport_secure_t *s) {
    return s && !mesh_transport_secure_pending_v1(s) &&
        ((s->state==MESH_TRANSPORT_SECURE_HANDSHAKE && write_turn(s,s->step)) ||
         (s->state==MESH_TRANSPORT_SECURE_BINDING && write_turn(s,s->bind_step)));
}
