#include "mesh_record_carrier.h"
#include "mesh_mgmt_crypto.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

#define HEADER MESH_RECORD_HEADER_SIZE
#define ACK_KIND MESH_RECORD_ACK_KIND
#define RX_RECORDS 4u

struct mesh_record_carrier_s {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_delivery_path_v1_t path;
    uint8_t magic[4],prefix[16];
    size_t body_limit,wire_limit;
    size_t min_body[MESH_RECORD_DATA_KINDS],max_body[MESH_RECORD_DATA_KINDS];
    mesh_record_authorize_fn authorize;
    mesh_record_failed_fn on_failed;
    void *context;
    int closed,draining;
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
int mesh_record_carrier_initial_v1(const uint8_t magic[4],const uint8_t *wire,
    size_t length,unsigned kind,size_t body_size) {
    return magic && wire && body_size && body_size<=MESH_RECORD_BODY_MAX &&
        kind>=1u && kind<=MESH_RECORD_DATA_KINDS &&
        length==HEADER+body_size && !memcmp(wire,magic,4u) &&
        nonzero(wire+4u,16u) && wire[20]==kind && !nonzero(wire+21u,3u) &&
        get64(wire+24u)==1u && get32(wire+32u)==body_size && !get32(wire+36u);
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

static int valid_body(const mesh_record_carrier_t *s,unsigned kind,size_t size) {
    return kind>=1u && kind<=MESH_RECORD_DATA_KINDS &&
        size>=s->min_body[kind-1u] && size<=s->max_body[kind-1u] &&
        size!=0u;
}
int mesh_record_carrier_create_v1(const mesh_record_carrier_config_v1_t *cfg,
    mesh_record_carrier_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!cfg || !cfg->network || !cfg->delivery || !cfg->delivery->resolve ||
       !cfg->delivery->send || cfg->delivery->mode!=cfg->path.mode ||
       !cfg->authorize || !cfg->on_failed || !nonzero(cfg->magic,4u) ||
       !nonzero(cfg->association_prefix,16u) || !cfg->body_limit ||
       cfg->body_limit>MESH_RECORD_BODY_MAX) return MESH_ERR_INVALID_ARG;
    if(cfg->path.payload_limit<MESH_RECORD_MIN_FRAGMENT) return MESH_ERR_RESOURCE_EXHAUSTED;
    for(size_t i=0;i<MESH_RECORD_DATA_KINDS;++i) {
        if(cfg->min_body[i]>cfg->max_body[i] || cfg->max_body[i]>cfg->body_limit)
            return MESH_ERR_INVALID_ARG;
    }
    mesh_record_carrier_t *s=calloc(1u,sizeof(*s));
    if(!s) return MESH_ERR_NO_MEMORY;
    s->network=cfg->network; s->delivery=cfg->delivery; s->path=cfg->path;
    memcpy(s->magic,cfg->magic,4u); memcpy(s->prefix,cfg->association_prefix,16u);
    memcpy(s->min_body,cfg->min_body,sizeof(s->min_body));
    memcpy(s->max_body,cfg->max_body,sizeof(s->max_body));
    s->authorize=cfg->authorize; s->on_failed=cfg->on_failed; s->context=cfg->context;
    s->body_limit=cfg->body_limit; s->wire_limit=cfg->path.payload_limit;
    size_t max_wire=HEADER+s->body_limit;
    if(max_wire<MESH_RECORD_MIN_FRAGMENT) max_wire=MESH_RECORD_MIN_FRAGMENT;
    if(s->wire_limit>max_wire) s->wire_limit=max_wire;
    s->tx=malloc(s->body_limit); s->rx=malloc(RX_RECORDS*s->body_limit); s->wire=malloc(s->wire_limit);
    if(!s->tx || !s->rx || !s->wire) {
        (void)mesh_record_carrier_destroy_v1(s); return MESH_ERR_NO_MEMORY;
    }
    s->tx_sequence=1u; s->rx_sequence=1u;
    *out=s; return MESH_OK;
}
void mesh_record_carrier_close_v1(mesh_record_carrier_t *s,int result) {
    if(!s || s->closed) return;
    s->closed=1;
    if(s->tx_size || s->native_pending || (result!=MESH_OK && result!=MESH_ERR_CLOSED))
        s->terminal_result=result==MESH_OK && s->tx_size ? MESH_ERR_CLOSED : result;
    s->tx_size=0u; s->rx_count=0u; s->rx_partial=0u; s->rx_ack_dirty=0;
    if(s->tx) mesh_mgmt_crypto_wipe(s->tx,s->body_limit);
    if(s->rx) mesh_mgmt_crypto_wipe(s->rx,RX_RECORDS*s->body_limit);
    if(s->wire) mesh_mgmt_crypto_wipe(s->wire,s->wire_limit);
    mesh_mgmt_crypto_wipe(s->tx_digest,sizeof(s->tx_digest));
    mesh_mgmt_crypto_wipe(s->rx_ack_digest,sizeof(s->rx_ack_digest));
}
static int fail(mesh_record_carrier_t *s,int rc) {
    mesh_record_carrier_close_v1(s,rc);
    s->on_failed(s->context,rc);
    return rc;
}
int mesh_record_carrier_destroy_v1(mesh_record_carrier_t *s) {
    if(!s) return MESH_OK;
    mesh_record_carrier_close_v1(s,MESH_ERR_CLOSED);
    if(s->native_pending) return MESH_ERR_BUSY;
    free(s->tx); free(s->wire); free(s->rx); free(s); return MESH_OK;
}
int mesh_record_carrier_revalidate_v1(mesh_record_carrier_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->closed) return MESH_ERR_CLOSED;
    if(s->rx_error) return fail(s,s->rx_error);
    int rc=s->authorize(s->context); if(rc!=MESH_OK) return fail(s,rc);
    mesh_delivery_path_v1_t current;
    rc=s->delivery->resolve(s->network,&s->path.target,&current);
    if(rc!=MESH_OK) return fail(s,rc);
    if(!same_path(&s->path,&current)) return fail(s,MESH_ERR_STALE_EPOCH);
    return MESH_OK;
}
int mesh_record_carrier_closed_v1(const mesh_record_carrier_t *s) { return !s || s->closed; }
const mesh_delivery_path_v1_t *mesh_record_carrier_path_v1(const mesh_record_carrier_t *s) {
    return &s->path;
}
size_t mesh_record_carrier_wire_limit_v1(const mesh_record_carrier_t *s) { return s->wire_limit; }
uint8_t *mesh_record_carrier_tx_buffer_v1(mesh_record_carrier_t *s) {
    return s && !s->closed && !s->draining && !mesh_record_carrier_pending_v1(s)?s->tx:NULL;
}
int mesh_record_carrier_pending_v1(const mesh_record_carrier_t *s) {
    return s && (s->native_pending || s->tx_size!=0u || s->rx_ack_dirty);
}
int mesh_record_carrier_get_terminal_v1(const mesh_record_carrier_t *s,
    mesh_fabric_send_terminal_v1_t *out,int *result,size_t *record_size) {
    if(!s || !out || !result || !record_size) return MESH_ERR_INVALID_ARG;
    if(mesh_record_carrier_pending_v1(s)) return MESH_ERR_BUSY;
    if(!s->terminal_seen) return MESH_ERR_NOT_FOUND;
    *out=s->last_terminal; *result=s->terminal_result; *record_size=s->record_size;
    return MESH_OK;
}


static void finish_record(mesh_record_carrier_t *s) {
    mesh_mgmt_crypto_wipe(s->tx,s->tx_size);
    s->tx_size=0u; ++s->tx_sequence;
    s->terminal_result=MESH_OK;
}
static void terminal(void *context,const mesh_fabric_send_terminal_v1_t *t) {
    mesh_record_carrier_t *s=context;
    int ack=s->native_ack;
    s->native_pending=0;
    if(!ack) { s->last_terminal=*t; s->terminal_seen=1; }
    if(s->closed) return;
    size_t expected=s->path.native_overhead+HEADER+(ack?MESH_RECORD_ACK_SIZE:s->tx_fragment);
    if(t->native_status!=P2P_OK || t->payload_size!=expected) {
        (void)fail(s,MESH_ERR_NETWORK); return;
    }
    if(!t->admission_current) { (void)fail(s,MESH_ERR_STALE_EPOCH); return; }
    if(mesh_record_carrier_revalidate_v1(s)!=MESH_OK) return;
    if(ack) return;
    s->tx_offset+=s->tx_fragment;
    if(s->tx_offset==s->tx_size) s->tx_wait_since=monotonic_ms();
}
static void record_header(mesh_record_carrier_t *s,unsigned kind,uint64_t sequence,
                          size_t total,size_t offset) {
    uint8_t *wire=s->wire;
    memcpy(wire,s->magic,4u); memcpy(wire+4u,s->prefix,16u);
    wire[20]=(uint8_t)kind; memset(wire+21u,0,3u);
    put64(wire+24u,sequence);
    put32(wire+32u,(uint32_t)total);
    put32(wire+36u,(uint32_t)offset);
}
static int send_fragment(mesh_record_carrier_t *s) {
    int rc=mesh_record_carrier_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    /* Fabric's owner-local budget is shared by every association, Stream
     * and transit forward. A zero budget is an unadmitted queued record,
     * not a failed send. Keep the already encoded body and original
     * sequence; the next owner turn may admit its next fragment. */
    size_t available=0u;
    rc=mesh_network_get_send_budget_v1(s->network,&available);
    if(rc!=MESH_OK) return fail(s,rc);
    if(!available) return MESH_OK;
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
static int send_ack(mesh_record_carrier_t *s) {
    size_t available=0u;
    int rc=mesh_network_get_send_budget_v1(s->network,&available);
    if(rc!=MESH_OK) return fail(s,rc);
    if(!available) return MESH_OK; /* rx_ack_dirty remains pending */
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
    memcpy(s->wire+HEADER,s->rx_ack_digest,MESH_RECORD_ACK_SIZE);
    rc=s->delivery->send(s->network,&s->path,s->wire,HEADER+MESH_RECORD_ACK_SIZE,terminal,s);
    if(rc!=MESH_OK) return fail(s,rc);
    s->rx_ack_dirty=0; s->native_ack=1; s->native_pending=1;
    return MESH_OK;
}
int mesh_record_carrier_send_v1(mesh_record_carrier_t *s,unsigned kind,size_t length) {
    int rc=mesh_record_carrier_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_record_carrier_pending_v1(s)) return MESH_ERR_BUSY;
    if(s->draining || !valid_body(s,kind,length)) return MESH_ERR_INVALID_ARG;
    if(s->tx_sequence==UINT64_MAX) return fail(s,MESH_ERR_RESOURCE_EXHAUSTED);
    s->tx_kind=kind; s->tx_size=length; s->record_size=length; s->tx_offset=0u;
    s->tx_attempts=1u; s->tx_wait_since=0u; s->tx_acked=0; s->tx_final_admitted=0;
    s->terminal_seen=0; s->terminal_result=MESH_OK;
    if(mesh_mgmt_blake2b_256(s->tx,length,s->tx_digest)!=MESH_MGMT_CRYPTO_OK)
        return fail(s,MESH_ERR_NETWORK);
    return send_fragment(s);
}
int mesh_record_carrier_progress_v1(mesh_record_carrier_t *s) {
    int rc=mesh_record_carrier_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    const uint64_t now=monotonic_ms();
    if(!now) return fail(s,MESH_ERR_NETWORK);
    if(s->draining && now>=s->drain_until) {
        mesh_record_carrier_close_v1(s,MESH_OK); return MESH_OK;
    }
    if(s->native_pending) return MESH_OK;
    if(s->tx_size && s->tx_acked) finish_record(s);
    if(s->rx_ack_dirty) return send_ack(s);
    if(!s->tx_size) return MESH_OK;
    if(s->tx_offset==s->tx_size) {
        if(!s->tx_wait_since || now<s->tx_wait_since) return fail(s,MESH_ERR_NETWORK);
        if(now-s->tx_wait_since<MESH_RECORD_ACK_TIMEOUT_MS) return MESH_OK;
        if(s->tx_attempts==MESH_RECORD_MAX_ATTEMPTS) return fail(s,MESH_ERR_TIMEOUT);
        ++s->tx_attempts; s->tx_offset=0u; s->tx_wait_since=0u;
    }
    return send_fragment(s);
}
int mesh_record_carrier_drain_v1(mesh_record_carrier_t *s) {
    int rc=mesh_record_carrier_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(s->draining || s->tx_size || s->rx_count || s->rx_partial)
        return fail(s,MESH_ERR_UNAUTHORIZED);
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-MESH_RECORD_DRAIN_MS) return fail(s,MESH_ERR_NETWORK);
    s->draining=1;
    s->drain_until=now+MESH_RECORD_DRAIN_MS;
    return MESH_OK;
}

static int reject_ingress(mesh_record_carrier_t *s,int rc) {
    s->rx_error=rc; return rc;
}
int mesh_record_carrier_ingress_v1(mesh_record_carrier_t *s,mesh_network_t *network,
    const uint8_t source[32],const uint8_t *wire,size_t length) {
    if(!s || !source || network!=s->network ||
       !mesh_mgmt_crypto_equal_32(source,s->path.target.member_id) ||
       !wire || length<20u || memcmp(wire,s->magic,4u) ||
       memcmp(wire+4u,s->prefix,16u)) return MESH_ERR_UNAUTHORIZED;
    if(s->closed) return MESH_ERR_CLOSED;
    if(s->rx_error) return s->rx_error;
    if(length<=HEADER || length>s->path.payload_limit || nonzero(wire+21u,3u))
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    unsigned kind=wire[20];
    uint64_t sequence=get64(wire+24u);
    size_t total=get32(wire+32u),offset=get32(wire+36u),n=length-HEADER;
    if(!sequence || sequence==UINT64_MAX || !total)
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(kind==ACK_KIND) {
        if(n!=MESH_RECORD_ACK_SIZE || offset || total>s->body_limit)
            return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
        /* Actual source already authenticated by Delivery. A receipt of an
         * older record is harmless. A wrong current digest cannot complete TX. */
        if(s->tx_size && sequence==s->tx_sequence && s->tx_final_admitted &&
           total==s->tx_size && mesh_mgmt_crypto_equal_32(s->tx_digest,wire+HEADER))
            s->tx_acked=1;
        return MESH_OK;
    }
    if(!valid_body(s,kind,total) || offset>total || n>total-offset)
        return reject_ingress(s,MESH_ERR_UNAUTHORIZED);
    if(sequence<s->rx_sequence) {
        /* Stop-and-wait needs only the most recent complete receipt. Do not
         * redeliver or consume a Noise counter, even after Stream CLOSE. */
        if(sequence==s->rx_sequence-1u && offset+n==total) s->rx_ack_dirty=1;
        return MESH_OK;
    }
    if(s->draining)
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
int mesh_record_carrier_receive_ready_v1(const mesh_record_carrier_t *s) {
    return s && s->rx_count!=0u;
}
int mesh_record_carrier_receive_pending_v1(const mesh_record_carrier_t *s) {
    return s && (s->rx_count || s->rx_partial || s->rx_error);
}

int mesh_record_carrier_peek_v1(mesh_record_carrier_t *s,unsigned *kind,
    const uint8_t **body,size_t *length) {
    if(!s || !kind || !body || !length) return MESH_ERR_INVALID_ARG;
    int rc=mesh_record_carrier_revalidate_v1(s); if(rc!=MESH_OK) return rc;
    if(mesh_record_carrier_pending_v1(s)) return MESH_ERR_BUSY;
    if(!s->rx_count) return MESH_ERR_NOT_FOUND;
    if(s->rx_ack_dirty || s->rx_ack_sequence!=s->rx_sequence-1u) return MESH_ERR_BUSY;
    *kind=s->rx_kinds[s->rx_head]; *length=s->rx_sizes[s->rx_head];
    *body=s->rx+s->rx_head*s->body_limit;
    return MESH_OK;
}
void mesh_record_carrier_consume_v1(mesh_record_carrier_t *s) {
    mesh_mgmt_crypto_wipe(s->rx+s->rx_head*s->body_limit,s->rx_sizes[s->rx_head]);
    s->rx_head=(s->rx_head+1u)%RX_RECORDS; --s->rx_count;
}
