#include "turbo_mesh_routing.h"
#include "mesh_mgmt_crypto.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HEADER_SIZE 128u
#define MEMBER_SIZE 65u
#define EDGE_SIZE 8u
#define SIGNATURE_SIZE 64u

struct mesh_routing_s {
    mesh_network_t *network;
    mesh_fabric_membership_proof_v1_t local;
    mesh_routing_topology_v1_t topology;
};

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
    for(size_t i=0;i<t->member_count;++i) {
        const mesh_routing_member_v1_t *m=&t->members[i];
        if(!m->membership_generation || !m->node_key_epoch || m->transit>1u ||
           (i && memcmp(t->members[i-1u].member_id,m->member_id,32u)>=0))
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
    }
    for(size_t i=0;i<t->edge_count;++i,p+=EDGE_SIZE) {
        t->edges[i].from=get16(p); t->edges[i].to=get16(p+2u); t->edges[i].metric=get32(p+4u);
    }
    return canonical(t);
}
static int current_local(mesh_routing_t *r) {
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
int mesh_routing_create_v1(mesh_network_t *network,mesh_routing_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!network) return MESH_ERR_INVALID_ARG;
    mesh_routing_t *r=calloc(1u,sizeof(*r));
    if(!r) return MESH_ERR_NO_MEMORY;
    int rc=mesh_network_get_local_proof_v1(network,&r->local);
    if(rc!=MESH_OK) { free(r); return rc; }
    r->network=network; *out=r;
    return MESH_OK;
}
void mesh_routing_destroy_v1(mesh_routing_t *r) { free(r); }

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
    if(i==candidate.member_count || !same_member(&candidate.members[i],local))
        return MESH_ERR_UNAUTHORIZED;
    r->topology=candidate;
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
    out->not_after_unix_s=t->not_after_unix_s; out->first_hop=link;
    out->member_count=paths[dst].hops+1u;
    size_t v=dst;
    for(size_t i=out->member_count;i>0u;--i) {
        memcpy(out->members[i-1u],t->members[v].member_id,32u);
        v=paths[v].prev;
    }
    return MESH_OK;
}
