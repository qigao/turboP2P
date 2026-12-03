#include "turbo_mesh_routing.h"
#include "mesh_mgmt_crypto.h"

#include <core/platform.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HEADER_SIZE 128u
#define MEMBER_SIZE 133u
#define EDGE_SIZE 8u
#define SIGNATURE_SIZE 64u

typedef struct {
    uint8_t *wire;
    size_t length;
    mesh_fabric_member_link_v1_t ingress,next;
} forward_item_t;
struct mesh_routing_s {
    mesh_network_t *network;
    mesh_fabric_membership_proof_v1_t local;
    mesh_routing_topology_v1_t topology;
    uint8_t topology_digest[32],incarnation[32];
    uint8_t signing_seed[32],signing_public_key[32];
    mesh_routing_endpoint_v1_t endpoints[MESH_ROUTING_ENDPOINT_LIMIT];
    size_t endpoint_count;
    forward_item_t queue[MESH_ROUTING_FORWARD_LIMIT];
    size_t queue_head;
    mesh_routing_status_v1_t status;
    mesh_routing_data_view_v1_t received;
    const uint8_t *outgoing_wire;
    size_t outgoing_length;
    uint8_t outgoing_peer[32];
    uint64_t tx_sequence;
    struct { uint64_t high,bitmap; } replay[MESH_ROUTING_MEMBER_LIMIT];
};

static int routing_authorize(mesh_network_t *,mesh_network_packet_direction_v2_t,
    const uint8_t [32],const uint8_t *,size_t,void *);
static void routing_receive(mesh_network_t *,const uint8_t [32],const uint8_t *,size_t,void *);
static void routing_progress(mesh_network_t *,void *);
static void routing_retire(mesh_network_t *,void *);
static void discard_queued(mesh_routing_t *);

static void put16(uint8_t *p,uint16_t v) {
    p[0]=(uint8_t)(v>>8); p[1]=(uint8_t)v;
}
static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);
}
static void put32(uint8_t *p,uint32_t v) {
    for(size_t i=0;i<4u;++i) p[i]=(uint8_t)(v>>(24u-8u*i));
}
static uint32_t get32(const uint8_t *p) {
    uint32_t v=0; for(size_t i=0;i<4u;++i) v=(v<<8)|p[i]; return v;
}
static void put64(uint8_t *p,uint64_t v) {
    for(size_t i=0;i<8u;++i) p[i]=(uint8_t)(v>>(56u-8u*i));
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v=0; for(size_t i=0;i<8u;++i) v=(v<<8)|p[i]; return v;
}
static size_t body_size(size_t members,size_t edges) {
    return HEADER_SIZE+members*MEMBER_SIZE+edges*EDGE_SIZE;
}
static int canonical(const mesh_routing_topology_v1_t *t) {
    if(!t->network_generation || !t->policy_epoch || !t->sequence ||
       !t->not_before_unix_s || t->not_after_unix_s<=t->not_before_unix_s ||
       t->not_after_unix_s-t->not_before_unix_s>MESH_ROUTING_TOPOLOGY_MAX_LIFETIME_S ||
       !t->member_count || t->member_count>MESH_ROUTING_MEMBER_LIMIT ||
       t->edge_count>MESH_ROUTING_EDGE_LIMIT) return MESH_ERR_INVALID_ARG;
    const uint8_t zero[32]={0};
    for(size_t i=0;i<t->member_count;++i) {
        const mesh_routing_member_v1_t *m=&t->members[i];
        if(!memcmp(m->signing_public_key,zero,32u) || !memcmp(m->incarnation,zero,32u) ||
           !m->membership_generation || !m->node_key_epoch || m->transit>1u ||
           m->frame_limit<=MESH_ROUTING_DATA_HEADER_SIZE+4u+SIGNATURE_SIZE ||
           m->frame_limit>MESH_ROUTING_DATA_MAX_WIRE ||
           (i && memcmp(t->members[i-1u].member_id,m->member_id,32u)>=0))
            return MESH_ERR_INVALID_ARG;
        for(size_t j=0;j<i;++j)
            if(!memcmp(t->members[j].signing_public_key,m->signing_public_key,32u))
                return MESH_ERR_INVALID_ARG;
    }
    for(size_t i=0;i<t->edge_count;++i) {
        const mesh_routing_edge_v1_t *e=&t->edges[i];
        if(e->from>=t->member_count || e->to>=t->member_count || e->from==e->to || !e->metric)
            return MESH_ERR_INVALID_ARG;
        if(i) {
            const mesh_routing_edge_v1_t *p=&t->edges[i-1u];
            if(p->from>e->from || (p->from==e->from && p->to>=e->to)) return MESH_ERR_INVALID_ARG;
        }
    }
    return MESH_OK;
}
static size_t find_member(const mesh_routing_topology_v1_t *t,const uint8_t id[32]) {
    for(size_t i=0;i<t->member_count;++i)
        if(memcmp(t->members[i].member_id,id,32u)==0) return i;
    return t->member_count;
}
static int same_member(const mesh_routing_member_v1_t *m,const mesh_network_membership_ticket_v1_t *p) {
    return !memcmp(m->member_id,p->managed_node_id,32u) &&
           !memcmp(m->membership_id,p->membership_id,16u) &&
           m->membership_generation==p->membership_generation && m->node_key_epoch==p->node_key_epoch;
}

int mesh_routing_topology_sign_v1(const mesh_routing_topology_v1_t *t,
    const uint8_t seed[32],uint8_t *wire,size_t capacity,size_t *length) {
    if(!length) return MESH_ERR_INVALID_ARG;
    *length=0;
    if(!t || !seed || !wire) return MESH_ERR_INVALID_ARG;
    int r=canonical(t); if(r!=MESH_OK) return r;
    const size_t n=body_size(t->member_count,t->edge_count);
    if(capacity<n+SIGNATURE_SIZE) return MESH_ERR_RESOURCE_EXHAUSTED;
    memcpy(wire,"MRP1",4u);
    memcpy(wire+4u,t->mesh_id,32u);
    memcpy(wire+36u,t->network_uid.bytes,16u);
    put64(wire+52u,t->network_generation); put64(wire+60u,t->policy_epoch);
    memcpy(wire+68u,t->issuer_key_id,32u);
    put64(wire+100u,t->sequence); put64(wire+108u,t->not_before_unix_s);
    put64(wire+116u,t->not_after_unix_s);
    put16(wire+124u,(uint16_t)t->member_count); put16(wire+126u,(uint16_t)t->edge_count);
    uint8_t *p=wire+HEADER_SIZE;
    for(size_t i=0;i<t->member_count;++i,p+=MEMBER_SIZE) {
        const mesh_routing_member_v1_t *m=&t->members[i];
        memcpy(p,m->member_id,32u); memcpy(p+32u,m->membership_id,16u);
        put64(p+48u,m->membership_generation); put64(p+56u,m->node_key_epoch); p[64]=m->transit;
        memcpy(p+65u,m->signing_public_key,32u);
        memcpy(p+97u,m->incarnation,32u);
        put32(p+129u,m->frame_limit);
    }
    for(size_t i=0;i<t->edge_count;++i,p+=EDGE_SIZE) {
        put16(p,t->edges[i].from); put16(p+2u,t->edges[i].to); put32(p+4u,t->edges[i].metric);
    }
    if(mesh_mgmt_ed25519_sign(seed,wire,n,wire+n)!=MESH_MGMT_CRYPTO_OK) return MESH_ERR_NETWORK;
    *length=n+SIGNATURE_SIZE;
    return MESH_OK;
}

static int decode(const uint8_t *wire,size_t length,mesh_routing_topology_v1_t *t) {
    if(!wire || length<HEADER_SIZE+SIGNATURE_SIZE ||
       length>MESH_ROUTING_TOPOLOGY_MAX_WIRE || memcmp(wire,"MRP1",4u))
        return MESH_ERR_INVALID_ARG;
    t->member_count=get16(wire+124u); t->edge_count=get16(wire+126u);
    if(!t->member_count || t->member_count>MESH_ROUTING_MEMBER_LIMIT ||
       t->edge_count>MESH_ROUTING_EDGE_LIMIT ||
       length!=body_size(t->member_count,t->edge_count)+SIGNATURE_SIZE)
        return MESH_ERR_INVALID_ARG;
    memcpy(t->mesh_id,wire+4u,32u); memcpy(t->network_uid.bytes,wire+36u,16u);
    t->network_generation=get64(wire+52u); t->policy_epoch=get64(wire+60u);
    memcpy(t->issuer_key_id,wire+68u,32u);
    t->sequence=get64(wire+100u); t->not_before_unix_s=get64(wire+108u);
    t->not_after_unix_s=get64(wire+116u);
    const uint8_t *p=wire+HEADER_SIZE;
    for(size_t i=0;i<t->member_count;++i,p+=MEMBER_SIZE) {
        mesh_routing_member_v1_t *m=&t->members[i];
        memcpy(m->member_id,p,32u); memcpy(m->membership_id,p+32u,16u);
        m->membership_generation=get64(p+48u); m->node_key_epoch=get64(p+56u); m->transit=p[64];
        memcpy(m->signing_public_key,p+65u,32u);
        memcpy(m->incarnation,p+97u,32u);
        m->frame_limit=get32(p+129u);
    }
    for(size_t i=0;i<t->edge_count;++i,p+=EDGE_SIZE) {
        t->edges[i].from=get16(p); t->edges[i].to=get16(p+2u); t->edges[i].metric=get32(p+4u);
    }
    return canonical(t);
}
static int current_local(mesh_routing_t *r) {
    if(!r->network) return MESH_ERR_CLOSED;
    mesh_fabric_membership_proof_v1_t proof;
    int rc=mesh_network_get_local_proof_v1(r->network,&proof);
    if(rc!=MESH_OK) return rc;
    if(memcmp(proof.member.signature,r->local.member.signature,64u) ||
       memcmp(proof.issuer.key_id,r->local.issuer.key_id,32u) ||
       memcmp(proof.issuer.public_key,r->local.issuer.public_key,32u))
        return MESH_ERR_STALE_EPOCH;
    return MESH_OK;
}
static int current_time(const mesh_routing_topology_v1_t *t) {
    const time_t now=time(NULL);
    if(now<=0) return MESH_ERR_NETWORK;
    if((uint64_t)now<t->not_before_unix_s || (uint64_t)now>=t->not_after_unix_s)
        return MESH_ERR_STALE_EPOCH;
    return MESH_OK;
}
static int current_topology(mesh_routing_t *r) {
    int rc=current_local(r);
    if(rc!=MESH_OK) return rc;
    if(!r->topology.sequence) return MESH_ERR_NOT_FOUND;
    return current_time(&r->topology);
}
int mesh_routing_create_v1(mesh_network_t *network,const uint8_t signing_seed[32],
    const mesh_routing_endpoint_v1_t *endpoints,
    size_t endpoint_count,mesh_routing_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!network || !signing_seed || endpoint_count>MESH_ROUTING_ENDPOINT_LIMIT || (endpoint_count && !endpoints))
        return MESH_ERR_INVALID_ARG;
    for(size_t i=0;i<endpoint_count;++i) {
        if(!endpoints[i].protocol_id || endpoints[i].protocol_id==MESH_ROUTING_PROTOCOL_ID ||
           !endpoints[i].major || !endpoints[i].receive) return MESH_ERR_INVALID_ARG;
        for(size_t j=0;j<i;++j)
            if(endpoints[j].protocol_id==endpoints[i].protocol_id) return MESH_ERR_INVALID_ARG;
    }
    mesh_routing_t *r=calloc(1u,sizeof(*r));
    if(!r) return MESH_ERR_NO_MEMORY;
    int rc=mesh_network_get_local_proof_v1(network,&r->local);
    if(rc!=MESH_OK) { free(r); return rc; }
    if(secure_random(r->incarnation,sizeof(r->incarnation))!=0) { free(r); return MESH_ERR_NETWORK; }
    if(mesh_mgmt_ed25519_public_from_private(signing_seed,r->signing_public_key)!=MESH_MGMT_CRYPTO_OK) {
        free(r); return MESH_ERR_NETWORK;
    }
    memcpy(r->signing_seed,signing_seed,32u);
    r->network=network;
    r->endpoint_count=endpoint_count;
    if(endpoint_count) memcpy(r->endpoints,endpoints,endpoint_count*sizeof(*endpoints));
    mesh_fabric_protocol_v1_t descriptor={.protocol_id=MESH_ROUTING_PROTOCOL_ID,
        .major=MESH_ROUTING_PROTOCOL_MAJOR,.authorize=routing_authorize,.receive=routing_receive,
        .context=r,.progress=routing_progress,.retire=routing_retire};
    rc=mesh_network_register_protocol_v1(network,&descriptor);
    if(rc!=MESH_OK) { mesh_mgmt_crypto_wipe(r->signing_seed,32u); free(r); return rc; }
    *out=r;
    return MESH_OK;
}
int mesh_routing_get_incarnation_v1(const mesh_routing_t *r,uint8_t out[32]) {
    if(!r || !out) return MESH_ERR_INVALID_ARG;
    memcpy(out,r->incarnation,32u);
    return MESH_OK;
}
int mesh_routing_destroy_v1(mesh_routing_t *r) {
    if(!r) return MESH_OK;
    if(r->network) {
        int rc=mesh_network_unregister_protocol_v1(r->network,MESH_ROUTING_PROTOCOL_ID);
        if(rc!=MESH_OK) return rc;
    }
    if(r->status.pending_forwards) return MESH_ERR_BUSY;
    mesh_mgmt_crypto_wipe(r->signing_seed,32u);
    free(r);
    return MESH_OK;
}

int mesh_routing_apply_topology_v1(mesh_routing_t *r,const uint8_t *wire,size_t length) {
    if(!r) return MESH_ERR_INVALID_ARG;
    int rc=current_local(r); if(rc!=MESH_OK) return rc;
    mesh_routing_topology_v1_t candidate={0};
    rc=decode(wire,length,&candidate); if(rc!=MESH_OK) return rc;
    const mesh_network_membership_ticket_v1_t *local=&r->local.member;
    if(memcmp(candidate.mesh_id,local->mesh_id,32u) ||
       memcmp(candidate.network_uid.bytes,local->network_uid.bytes,16u) ||
       memcmp(candidate.issuer_key_id,r->local.issuer.key_id,32u))
        return MESH_ERR_UNAUTHORIZED;
    if(candidate.network_generation!=local->network_generation || candidate.policy_epoch!=local->policy_epoch)
        return MESH_ERR_STALE_EPOCH;
    const size_t n=length-SIGNATURE_SIZE;
    mesh_mgmt_crypto_result_t auth=mesh_mgmt_ed25519_verify(r->local.issuer.public_key,wire,n,wire+n);
    if(auth!=MESH_MGMT_CRYPTO_OK)
        return auth==MESH_MGMT_CRYPTO_AUTH_FAILED ? MESH_ERR_UNAUTHORIZED : MESH_ERR_NETWORK;
    if(candidate.sequence<=r->topology.sequence) return MESH_ERR_STALE_EPOCH;
    rc=current_time(&candidate); if(rc!=MESH_OK) return rc;
    size_t i=find_member(&candidate,local->managed_node_id);
    if(i==candidate.member_count || !same_member(&candidate.members[i],local) ||
       !mesh_mgmt_crypto_equal_32(candidate.members[i].incarnation,r->incarnation) ||
       !mesh_mgmt_crypto_equal_32(candidate.members[i].signing_public_key,r->signing_public_key))
        return MESH_ERR_UNAUTHORIZED;
    size_t local_limit=0u;
    rc=mesh_network_get_frame_limit_v1(r->network,&local_limit);
    if(rc!=MESH_OK) return rc;
    /* Authority may impose a conservative limit but cannot enlarge the
     * actual Fabric capacity of this member. */
    if(candidate.members[i].frame_limit>local_limit) return MESH_ERR_UNAUTHORIZED;
    uint8_t digest[32];
    if(mesh_mgmt_blake2b_256(wire,length,digest)!=MESH_MGMT_CRYPTO_OK) return MESH_ERR_NETWORK;
    discard_queued(r); /* only after all candidate checks succeed */
    r->topology=candidate;
    memcpy(r->topology_digest,digest,32u);
    r->tx_sequence=0;
    memset(r->replay,0,sizeof(r->replay));
    return MESH_OK;
}

int mesh_routing_check_transit_v1(mesh_routing_t *r,uint64_t sequence,const uint8_t member[32]) {
    if(!r || !member || !sequence) return MESH_ERR_INVALID_ARG;
    int rc=current_topology(r); if(rc!=MESH_OK) return rc;
    if(sequence!=r->topology.sequence) return MESH_ERR_STALE_EPOCH;
    size_t i=find_member(&r->topology,member);
    return i<r->topology.member_count && r->topology.members[i].transit ? MESH_OK : MESH_ERR_UNAUTHORIZED;
}

/* One authoritative local first-hop admission. Remote roster/edges are
 * controller assertions; the forwarding slice must revalidate every hop. */
static int live_hop(mesh_routing_t *r,const mesh_routing_member_v1_t *m,
    mesh_fabric_member_link_v1_t *link) {
    if(mesh_network_get_member_link_v1(r->network,m->member_id,link)!=MESH_OK ||
       link->state!=MESH_FABRIC_MEMBER_READY || !link->generation ||
       link->network_generation!=r->topology.network_generation ||
       link->policy_epoch!=r->topology.policy_epoch) return 0;
    mesh_fabric_membership_proof_v1_t proof;
    return mesh_network_get_member_proof_v1(r->network,m->member_id,link->generation,&proof)==MESH_OK &&
           same_member(m,&proof.member);
}
typedef struct {
    uint64_t metric;
    size_t hops,first,prev;
    int settled;
} path_state_t;
static int better(const path_state_t *a,const path_state_t *b) {
    if(a->metric!=b->metric) return a->metric<b->metric;
    if(a->hops!=b->hops) return a->hops<b->hops;
    if(a->first!=b->first) return a->first<b->first;
    return a->prev<b->prev;
}
int mesh_routing_lookup_v1(mesh_routing_t *r,const uint8_t dest[32],mesh_routing_route_v1_t *out) {
    if(!r || !dest || !out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    int rc=current_topology(r); if(rc!=MESH_OK) return rc;
    const mesh_routing_topology_v1_t *t=&r->topology;
    const size_t n=t->member_count,src=find_member(t,r->local.member.managed_node_id),dst=find_member(t,dest);
    if(dst==n) return MESH_ERR_NOT_FOUND;
    if(dst==src) return MESH_ERR_INVALID_ARG;
    path_state_t paths[MESH_ROUTING_MEMBER_LIMIT];
    for(size_t i=0;i<n;++i) paths[i]=(path_state_t){UINT64_MAX,n,n,n,0};
    paths[src]=(path_state_t){0,0,src,src,0};
    for(size_t step=0;step<n;++step) {
        size_t u=n;
        for(size_t i=0;i<n;++i)
            if(!paths[i].settled && paths[i].metric!=UINT64_MAX &&
               (u==n || better(&paths[i],&paths[u]))) u=i;
        if(u==n) break;
        paths[u].settled=1;
        if(u==dst) break;
        if(u!=src && !t->members[u].transit) continue;
        for(size_t j=0;j<t->edge_count;++j) {
            const mesh_routing_edge_v1_t *e=&t->edges[j];
            size_t v=e->to;
            if(e->from!=u || paths[v].settled) continue;
            if(u==src) {
                mesh_fabric_member_link_v1_t link;
                if(!live_hop(r,&t->members[v],&link)) continue;
            }
            /* At most 63 positive uint32_t edges: cannot overflow uint64_t. */
            path_state_t candidate={paths[u].metric+e->metric,paths[u].hops+1u,
                u==src?v:paths[u].first,u,0};
            if(better(&candidate,&paths[v])) paths[v]=candidate;
        }
    }
    if(!paths[dst].settled) return MESH_ERR_NOT_FOUND;
    mesh_fabric_member_link_v1_t link;
    if(!live_hop(r,&t->members[paths[dst].first],&link)) return MESH_ERR_STALE_EPOCH;
    out->topology_sequence=t->sequence; out->total_metric=paths[dst].metric;
    memcpy(out->topology_digest,r->topology_digest,32u);
    out->not_after_unix_s=t->not_after_unix_s; out->first_hop=link;
    out->member_count=paths[dst].hops+1u;
    size_t v=dst;
    out->frame_limit=MESH_ROUTING_DATA_MAX_WIRE;
    for(size_t i=out->member_count;i>0u;--i) {
        if(t->members[v].frame_limit<out->frame_limit) out->frame_limit=t->members[v].frame_limit;
        memcpy(out->members[i-1u],t->members[v].member_id,32u);
        v=paths[v].prev;
    }
    return MESH_OK;
}

static int same_link(const mesh_fabric_member_link_v1_t *a,const mesh_fabric_member_link_v1_t *b) {
    return a->state==MESH_FABRIC_MEMBER_READY && b->state==a->state &&
        a->generation==b->generation && a->network_generation==b->network_generation &&
        a->policy_epoch==b->policy_epoch && a->local_link_id==b->local_link_id &&
        a->remote_link_id==b->remote_link_id &&
        !memcmp(a->network_uid.bytes,b->network_uid.bytes,16u) &&
        !memcmp(a->remote_member_id,b->remote_member_id,32u);
}

int mesh_routing_encode_data_v1(mesh_routing_t *r,const mesh_routing_route_v1_t *route,
    uint32_t protocol_id,uint16_t major,uint16_t minor,const uint8_t *payload,size_t payload_length,
    uint8_t *wire,size_t capacity,size_t *wire_length) {
    if(!wire_length) return MESH_ERR_INVALID_ARG;
    *wire_length=0;
    if(!r || !route || !protocol_id || protocol_id==MESH_ROUTING_PROTOCOL_ID || !major || !payload || !payload_length || !wire ||
       route->member_count<2u || route->member_count>MESH_ROUTING_MEMBER_LIMIT)
        return MESH_ERR_INVALID_ARG;
    int rc=current_topology(r); if(rc!=MESH_OK) return rc;
    if(route->topology_sequence!=r->topology.sequence ||
       memcmp(route->topology_digest,r->topology_digest,32u)) return MESH_ERR_STALE_EPOCH;
    mesh_routing_route_v1_t current;
    rc=mesh_routing_lookup_v1(r,route->members[route->member_count-1u],&current);
    if(rc!=MESH_OK) return rc;
    if(route->member_count!=current.member_count || route->total_metric!=current.total_metric ||
       route->not_after_unix_s!=current.not_after_unix_s || route->frame_limit!=current.frame_limit || !same_link(&route->first_hop,&current.first_hop) ||
       memcmp(route->members,current.members,current.member_count*32u)) return MESH_ERR_STALE_EPOCH;

    const size_t overhead=MESH_ROUTING_DATA_HEADER_SIZE+2u*current.member_count+SIGNATURE_SIZE;
    if(current.frame_limit<=overhead || payload_length>current.frame_limit-overhead) return MESH_ERR_INVALID_ARG;
    const size_t body=overhead-SIGNATURE_SIZE+payload_length;
    if(capacity<body+SIGNATURE_SIZE) return MESH_ERR_RESOURCE_EXHAUSTED;
    if(r->tx_sequence==UINT64_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    memcpy(wire,"MRD1",4u); memcpy(wire+4u,r->topology_digest,32u);
    put64(wire+36u,r->tx_sequence+1u); put32(wire+44u,protocol_id);
    put16(wire+48u,major); put16(wire+50u,minor);
    put32(wire+52u,(uint32_t)payload_length); put16(wire+56u,(uint16_t)current.member_count);
    put16(wire+58u,0u);
    for(size_t i=0;i<current.member_count;++i)
        put16(wire+MESH_ROUTING_DATA_HEADER_SIZE+2u*i,
              (uint16_t)find_member(&r->topology,current.members[i]));
    memcpy(wire+MESH_ROUTING_DATA_HEADER_SIZE+2u*current.member_count,payload,payload_length);
    if(mesh_mgmt_ed25519_sign(r->signing_seed,wire,body,wire+body)!=MESH_MGMT_CRYPTO_OK) return MESH_ERR_NETWORK;
    ++r->tx_sequence;
    *wire_length=body+SIGNATURE_SIZE;
    return MESH_OK;
}

static int has_edge(const mesh_routing_topology_v1_t *t,size_t from,size_t to) {
    for(size_t i=0;i<t->edge_count;++i)
        if(t->edges[i].from==from && t->edges[i].to==to) return 1;
    return 0;
}

/* A source can send out of order on independent paths. Never let a large
 * sequence shift by >=64 or revive an evicted packet. */
static int consume_sequence(mesh_routing_t *r,size_t source,uint64_t sequence) {
    const uint64_t high=r->replay[source].high;
    uint64_t bits=r->replay[source].bitmap;
    if(sequence>high) {
        uint64_t delta=sequence-high;
        r->replay[source].bitmap=delta>=64u ? UINT64_C(1) : (bits<<delta)|UINT64_C(1);
        r->replay[source].high=sequence;
        return MESH_OK;
    }
    uint64_t delta=high-sequence;
    if(delta>=64u || (bits&(UINT64_C(1)<<delta))) return MESH_ERR_STALE_EPOCH;
    r->replay[source].bitmap=bits|(UINT64_C(1)<<delta);
    return MESH_OK;
}

int mesh_routing_admit_data_v1(mesh_routing_t *r,const uint8_t incoming[32],const uint8_t *wire,
    size_t length,mesh_routing_data_view_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!r || !incoming || !wire || length<MESH_ROUTING_DATA_HEADER_SIZE+4u+1u+SIGNATURE_SIZE ||
       length>MESH_ROUTING_DATA_MAX_WIRE || memcmp(wire,"MRD1",4u)) return MESH_ERR_INVALID_ARG;
    int rc=current_topology(r); if(rc!=MESH_OK) return rc;
    if(!mesh_mgmt_crypto_equal_32(wire+4u,r->topology_digest)) return MESH_ERR_STALE_EPOCH;
    const uint64_t sequence=get64(wire+36u);
    const uint32_t protocol_id=get32(wire+44u);
    const uint16_t major=get16(wire+48u),minor=get16(wire+50u);
    const size_t payload_length=get32(wire+52u),count=get16(wire+56u);
    if(!sequence || !protocol_id || protocol_id==MESH_ROUTING_PROTOCOL_ID || !major || get16(wire+58u)!=0u ||
       count<2u || count>r->topology.member_count || !payload_length)
        return MESH_ERR_INVALID_ARG;
    const size_t offset=MESH_ROUTING_DATA_HEADER_SIZE+2u*count;
    if(offset+SIGNATURE_SIZE>=length || payload_length!=length-offset-SIGNATURE_SIZE)
        return MESH_ERR_INVALID_ARG;

    const mesh_routing_topology_v1_t *t=&r->topology;
    const size_t local=find_member(t,r->local.member.managed_node_id);
    size_t path[MESH_ROUTING_MEMBER_LIMIT],position=count;
    uint64_t seen=0;
    for(size_t i=0;i<count;++i) {
        size_t v=get16(wire+MESH_ROUTING_DATA_HEADER_SIZE+2u*i);
        if(v>=t->member_count || (seen&(UINT64_C(1)<<v))) return MESH_ERR_INVALID_ARG;
        if(length>t->members[v].frame_limit) return MESH_ERR_INVALID_ARG;
        seen|=UINT64_C(1)<<v;
        if(i && !has_edge(t,path[i-1u],v)) return MESH_ERR_UNAUTHORIZED;
        if(i && i+1u<count && !t->members[v].transit) return MESH_ERR_UNAUTHORIZED;
        path[i]=v;
        if(v==local) position=i;
    }
    if(!position || position==count ||
       memcmp(incoming,t->members[path[position-1u]].member_id,32u)) return MESH_ERR_UNAUTHORIZED;
    mesh_fabric_member_link_v1_t ingress,next={0};
    if(!live_hop(r,&t->members[path[position-1u]],&ingress)) return MESH_ERR_UNAUTHORIZED;

    const size_t body=length-SIGNATURE_SIZE;
    mesh_mgmt_crypto_result_t auth=mesh_mgmt_ed25519_verify(t->members[path[0]].signing_public_key,
        wire,body,wire+body);
    if(auth!=MESH_MGMT_CRYPTO_OK)
        return auth==MESH_MGMT_CRYPTO_AUTH_FAILED ? MESH_ERR_UNAUTHORIZED : MESH_ERR_NETWORK;
    if(position+1u<count && !live_hop(r,&t->members[path[position+1u]],&next))
        return MESH_ERR_NOT_FOUND;
    rc=consume_sequence(r,path[0],sequence); if(rc!=MESH_OK) return rc;
    memcpy(out->mesh_id,t->mesh_id,32u); out->network_uid=t->network_uid;
    memcpy(out->topology_digest,r->topology_digest,32u);
    memcpy(out->source,t->members[path[0]].member_id,32u);
    memcpy(out->destination,t->members[path[count-1u]].member_id,32u);
    out->topology_sequence=t->sequence; out->packet_sequence=sequence;
    out->protocol_id=protocol_id; out->major=major; out->minor=minor;
    out->hops_remaining=count-position-1u; out->ingress=ingress; out->next_hop=next;
    out->payload=wire+offset; out->payload_length=payload_length;
    return MESH_OK;
}

static const mesh_routing_endpoint_v1_t *find_endpoint(const mesh_routing_t *r,
    const mesh_routing_data_view_v1_t *view) {
    for(size_t i=0;i<r->endpoint_count;++i) {
        const mesh_routing_endpoint_v1_t *p=&r->endpoints[i];
        if(p->protocol_id==view->protocol_id && p->major==view->major && p->minor==view->minor) return p;
    }
    return NULL;
}

static int routing_authorize(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *wire,size_t length,void *context) {
    mesh_routing_t *r=context;
    if(network!=r->network) return 0;
    /* Only this protocol owner may emit a frame. A raw Fabric send cannot
     * bypass source signing or the admitted immutable forwarding path. */
    if(direction==MESH_NETWORK_PACKET_OUT)
        return wire==r->outgoing_wire && length==r->outgoing_length &&
            mesh_mgmt_crypto_equal_32(remote,r->outgoing_peer);
    int rc=mesh_routing_admit_data_v1(r,remote,wire,length,&r->received);
    if(rc!=MESH_OK) { ++r->status.rejected_frames; return 0; }
    if(!r->received.hops_remaining) {
        if(!find_endpoint(r,&r->received)) {
            memset(&r->received,0,sizeof(r->received));
            ++r->status.rejected_frames; return 0;
        }
        return 1;
    }
    if(r->status.queued_forwards==MESH_ROUTING_FORWARD_LIMIT) {
        memset(&r->received,0,sizeof(r->received));
        ++r->status.queue_rejections;
        ++r->status.rejected_frames;
        return 0;
    }
    size_t tail=(r->queue_head+r->status.queued_forwards)%MESH_ROUTING_FORWARD_LIMIT;
    forward_item_t *item=&r->queue[tail];
    item->wire=malloc(length);
    if(!item->wire) {
        memset(&r->received,0,sizeof(r->received));
        ++r->status.rejected_frames; return 0;
    }
    memcpy(item->wire,wire,length);
    item->length=length;
    item->ingress=r->received.ingress; item->next=r->received.next_hop;
    ++r->status.queued_forwards;
    if(r->status.queued_forwards>r->status.queue_peak) r->status.queue_peak=r->status.queued_forwards;
    return 1;
}
static void routing_receive(mesh_network_t *network,const uint8_t remote[32],const uint8_t *wire,
    size_t length,void *context) {
    (void)network; (void)remote; (void)wire; (void)length;
    mesh_routing_t *r=context;
    if(!r->received.hops_remaining) {
        const mesh_routing_endpoint_v1_t *p=find_endpoint(r,&r->received);
        ++r->status.delivered_frames;
        p->receive(&r->received,p->context);
    }
    /* Fabric calls receive synchronously after authorize. Do not retain
     * any borrowed frame pointers beyond this callback. */
    memset(&r->received,0,sizeof(r->received));
}

static int send_wire(mesh_routing_t *r,const mesh_fabric_member_link_v1_t *link,
    const uint8_t *wire,size_t length,mesh_fabric_send_terminal_fn complete,void *context) {
    r->outgoing_wire=wire; r->outgoing_length=length;
    memcpy(r->outgoing_peer,link->remote_member_id,32u);
    const int rc=mesh_network_send_frame_v1(r->network,link->remote_member_id,link->generation,
        MESH_ROUTING_PROTOCOL_ID,MESH_ROUTING_PROTOCOL_MAJOR,0u,wire,length,complete,context);
    r->outgoing_wire=NULL; r->outgoing_length=0;
    return rc;
}
static int send_route(mesh_routing_t *r,const mesh_routing_route_v1_t *route,
    uint32_t protocol_id,uint16_t major,uint16_t minor,const uint8_t *payload,size_t length,
    mesh_fabric_send_terminal_fn complete,void *context) {
    if(!r || !route || !complete || !length || length>MESH_ROUTING_DATA_MAX_WIRE ||
       route->member_count<2u || route->member_count>MESH_ROUTING_MEMBER_LIMIT) return MESH_ERR_INVALID_ARG;
    size_t overhead=MESH_ROUTING_DATA_HEADER_SIZE+2u*route->member_count+SIGNATURE_SIZE;
    if(length>MESH_ROUTING_DATA_MAX_WIRE-overhead) return MESH_ERR_INVALID_ARG;
    uint8_t *wire=malloc(overhead+length);
    if(!wire) return MESH_ERR_NO_MEMORY;
    size_t n=0;
    int rc=mesh_routing_encode_data_v1(r,route,protocol_id,major,minor,payload,length,
        wire,overhead+length,&n);
    if(rc==MESH_OK) rc=send_wire(r,&route->first_hop,wire,n,complete,context);
    free(wire);
    return rc;
}

typedef struct { mesh_routing_t *router; uint8_t digest[32]; } forward_terminal_t;
static void forward_terminal(void *context,const mesh_fabric_send_terminal_v1_t *terminal) {
    forward_terminal_t *p=context;
    mesh_routing_t *r=p->router;
    --r->status.pending_forwards;
    if(terminal->native_status!=P2P_OK) {
        ++r->status.forward_terminal_failed;
        ++r->status.forward_failed;
    } else if(terminal->admission_current && current_topology(r)==MESH_OK &&
              mesh_mgmt_crypto_equal_32(p->digest,r->topology_digest)) {
        ++r->status.forward_written;
    } else {
        ++r->status.forward_terminal_retired;
        ++r->status.forward_failed;
    }
    free(p);
}
static void pop_forward(mesh_routing_t *r) {
    forward_item_t *item=&r->queue[r->queue_head];
    free(item->wire); memset(item,0,sizeof(*item));
    r->queue_head=(r->queue_head+1u)%MESH_ROUTING_FORWARD_LIMIT;
    --r->status.queued_forwards;
}
static void discard_queued(mesh_routing_t *r) {
    while(r->status.queued_forwards) {
        ++r->status.queued_retired;
        ++r->status.forward_failed;
        pop_forward(r);
    }
}
static int link_still_current(mesh_routing_t *r,const mesh_fabric_member_link_v1_t *expected) {
    size_t i=find_member(&r->topology,expected->remote_member_id);
    mesh_fabric_member_link_v1_t link;
    return i<r->topology.member_count && live_hop(r,&r->topology.members[i],&link) &&
           same_link(expected,&link);
}
static void routing_progress(mesh_network_t *network,void *context) {
    mesh_routing_t *r=context;
    if(!r->status.queued_forwards) return;
    forward_item_t *item=&r->queue[r->queue_head];
    if(current_topology(r)!=MESH_OK) { discard_queued(r); return; }
    if(!mesh_mgmt_crypto_equal_32(item->wire+4u,r->topology_digest) ||
       !link_still_current(r,&item->ingress) || !link_still_current(r,&item->next)) {
        ++r->status.forward_failed; pop_forward(r); return;
    }
    size_t available=0;
    if(r->status.pending_forwards>=MESH_ROUTING_FORWARD_LIMIT ||
       mesh_network_get_send_budget_v1(network,&available)!=MESH_OK || !available) return;
    forward_terminal_t *p=malloc(sizeof(*p));
    if(!p) { ++r->status.forward_failed; pop_forward(r); return; }
    p->router=r; memcpy(p->digest,r->topology_digest,32u);
    int rc=send_wire(r,&item->next,item->wire,item->length,forward_terminal,p);
    if(rc==MESH_OK) { ++r->status.pending_forwards; ++r->status.forward_admitted; }
    else { ++r->status.forward_failed; free(p); }
    /* Exactly one attempt per admitted packet. Fabric borrows bytes only
     * during send; terminal continuation contains no wire or link pointer. */
    pop_forward(r);
}
static void routing_retire(mesh_network_t *network,void *context) {
    (void)network;
    mesh_routing_t *r=context;
    r->network=NULL;
    mesh_mgmt_crypto_wipe(r->signing_seed,32u);
    discard_queued(r);
}
int mesh_routing_get_status_v1(const mesh_routing_t *r,mesh_routing_status_v1_t *out) {
    if(!r || !out) return MESH_ERR_INVALID_ARG;
    *out=r->status;
    return MESH_OK;
}

/* The descriptor is owned by the original Fabric registration. Match its
 * callbacks before interpreting the borrowed context; a protocol number
 * alone is not a type or lifetime assertion. */
static int registered_router(mesh_network_t *network,mesh_routing_t **out) {
    mesh_fabric_protocol_v1_t p;
    int rc=mesh_network_get_protocol_v1(network,MESH_ROUTING_PROTOCOL_ID,&p);
    if(rc!=MESH_OK) return rc;
    if(p.major!=MESH_ROUTING_PROTOCOL_MAJOR || p.minor!=0u ||
       p.authorize!=routing_authorize || p.receive!=routing_receive ||
       p.progress!=routing_progress || p.retire!=routing_retire || !p.context)
        return MESH_ERR_UNSUPPORTED;
    mesh_routing_t *r=p.context;
    if(r->network!=network) return MESH_ERR_STALE_EPOCH;
    *out=r;
    return MESH_OK;
}

/* Digest the exact signed topology plus selected ordered IDs and the upper
 * protocol/version. The topology itself binds Fabric/Network and epochs.
 * No struct padding, pointer identity or random route selection. */
static int delivery_digest(const mesh_routing_route_v1_t *route,
    const mesh_delivery_target_v1_t *target,uint8_t out[32]) {
    uint8_t record[48u+MESH_ROUTING_MEMBER_LIMIT*32u];
    memcpy(record,"MRP-DLV1",8u);
    memcpy(record+8u,route->topology_digest,32u);
    put32(record+40u,target->protocol_id); put16(record+44u,target->major); put16(record+46u,target->minor);
    memcpy(record+48u,route->members,32u*route->member_count);
    return mesh_mgmt_blake2b_256(record,48u+32u*route->member_count,out)==MESH_MGMT_CRYPTO_OK
        ? MESH_OK : MESH_ERR_NETWORK;
}

static int resolve_routed(mesh_network_t *network,const mesh_delivery_target_v1_t *target,
    mesh_delivery_path_v1_t *out,mesh_routing_t **router,mesh_routing_route_v1_t *route) {
    if(!network || !target || !target->protocol_id || target->protocol_id==MESH_ROUTING_PROTOCOL_ID ||
       !target->major) return MESH_ERR_INVALID_ARG;
    mesh_routing_t *r=NULL;
    int rc=registered_router(network,&r);
    if(rc!=MESH_OK) return rc;
    if(memcmp(target->mesh_id,r->local.member.mesh_id,32u) ||
       memcmp(target->network_uid.bytes,r->local.member.network_uid.bytes,16u)) return MESH_ERR_UNAUTHORIZED;
    rc=mesh_routing_lookup_v1(r,target->member_id,route);
    if(rc!=MESH_OK) return rc;
    mesh_delivery_target_v1_t hop=*target;
    memcpy(hop.member_id,route->first_hop.remote_member_id,32u);
    hop.protocol_id=MESH_ROUTING_PROTOCOL_ID; hop.major=MESH_ROUTING_PROTOCOL_MAJOR; hop.minor=0u;
    mesh_delivery_path_v1_t direct;
    rc=mesh_delivery_direct_backend_v1()->resolve(network,&hop,&direct);
    if(rc!=MESH_OK) return rc;
    if(!same_link(&direct.first_hop,&route->first_hop)) return MESH_ERR_STALE_EPOCH;
    const size_t overhead=MESH_ROUTING_DATA_HEADER_SIZE+2u*route->member_count+SIGNATURE_SIZE;
    size_t limit=direct.payload_limit<route->frame_limit?direct.payload_limit:route->frame_limit;
    if(limit<=overhead) return MESH_ERR_RESOURCE_EXHAUSTED;
    mesh_delivery_path_v1_t plan=direct;
    plan.target=*target; plan.mode=MESH_DELIVERY_ROUTED;
    plan.route_generation=route->topology_sequence; plan.payload_limit=limit-overhead;
    plan.native_overhead=overhead;
    rc=delivery_digest(route,target,plan.route_digest);
    if(rc!=MESH_OK) return rc;
    *out=plan; *router=r;
    return MESH_OK;
}
static int routed_delivery_resolve(mesh_network_t *network,const mesh_delivery_target_v1_t *target,
    mesh_delivery_path_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    mesh_routing_t *r;
    mesh_routing_route_v1_t route;
    return resolve_routed(network,target,out,&r,&route);
}
static int routed_delivery_send(mesh_network_t *network,const mesh_delivery_path_v1_t *path,
    const uint8_t *payload,size_t length,mesh_fabric_send_terminal_fn complete,void *context) {
    if(!path || path->mode!=MESH_DELIVERY_ROUTED || !path->route_generation ||
       !payload || !length || !complete) return MESH_ERR_INVALID_ARG;
    mesh_routing_t *r=NULL;
    int rc=registered_router(network,&r);
    if(rc!=MESH_OK) return rc;
    if(memcmp(path->target.mesh_id,r->local.member.mesh_id,32u) ||
       memcmp(path->target.network_uid.bytes,r->local.member.network_uid.bytes,16u) ||
       memcmp(path->source_member_id,r->local.member.managed_node_id,32u))
        return MESH_ERR_UNAUTHORIZED;
    rc=current_topology(r); if(rc!=MESH_OK) return rc;
    if(path->route_generation!=r->topology.sequence) return MESH_ERR_STALE_EPOCH;
    mesh_delivery_path_v1_t current;
    mesh_routing_route_v1_t route;
    rc=resolve_routed(network,&path->target,&current,&r,&route);
    if(rc!=MESH_OK) return rc;
    if(!same_link(&path->first_hop,&current.first_hop) ||
       path->egress_protocol_id!=current.egress_protocol_id ||
       path->egress_major!=current.egress_major || path->egress_minor!=current.egress_minor ||
       path->egress_registration_generation!=current.egress_registration_generation ||
       path->route_generation!=current.route_generation ||
       !mesh_mgmt_crypto_equal_32(path->route_digest,current.route_digest) ||
       path->payload_limit!=current.payload_limit || path->native_overhead!=current.native_overhead) return MESH_ERR_STALE_EPOCH;
    if(length>current.payload_limit) return MESH_ERR_INVALID_ARG;
    return send_route(r,&route,path->target.protocol_id,path->target.major,path->target.minor,
        payload,length,complete,context);
}

const mesh_delivery_backend_v1_t *mesh_routing_delivery_backend_v1(void) {
    static const mesh_delivery_backend_v1_t backend={
        MESH_DELIVERY_ROUTED,routed_delivery_resolve,routed_delivery_send
    };
    return &backend;
}
