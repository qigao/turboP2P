#include "mesh_service_authority.h"
#include "mesh_multi_network_internal.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

struct mesh_service_identity_entry_s {
    mesh_mgmt_certificate_v1_t certificate;
    uint8_t wire[MESH_MGMT_CERTIFICATE_V1_SIZE];
    int active;
};
struct mesh_service_grant_entry_s {
    mesh_service_claim_v1_t claim;
    size_t initiator,responder; /* stable identity slots, not borrowed pointers */
    uint64_t initiator_epoch,responder_epoch;
    uint64_t initiator_serial,responder_serial;
    uint64_t membership_generation;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_delivery_path_v1_t routed_path;
    uint64_t generation;
    int retired;
};

static int nonzero(const uint8_t *p,size_t n) {
    uint8_t bits=0u;
    for(size_t i=0;i<n;++i) bits|=p[i];
    return bits!=0u;
}
static int claim_valid(const mesh_service_claim_v1_t *c) {
    return c && mesh_service_scope_valid_v1(&c->service) &&
        nonzero(c->mesh_id_hash,32u) &&
        nonzero(c->initiator_node_id,32u) && nonzero(c->responder_node_id,32u) &&
        nonzero(c->initiator_principal_key,32u) && nonzero(c->responder_principal_key,32u) &&
        memcmp(c->initiator_node_id,c->responder_node_id,32u)!=0 &&
        memcmp(c->initiator_principal_key,c->responder_principal_key,32u)!=0;
}
int mesh_service_claim_equal_v1(const mesh_service_claim_v1_t *a,const mesh_service_claim_v1_t *b) {
    return a && b && memcmp(a->mesh_id_hash,b->mesh_id_hash,32u)==0 &&
        memcmp(a->initiator_node_id,b->initiator_node_id,32u)==0 &&
        memcmp(a->initiator_principal_key,b->initiator_principal_key,32u)==0 &&
        memcmp(a->responder_node_id,b->responder_node_id,32u)==0 &&
        memcmp(a->responder_principal_key,b->responder_principal_key,32u)==0 &&
        mesh_service_scope_equal_v1(&a->service,&b->service);
}
static size_t identity_find(const mesh_service_authority_v1_t *a,const uint8_t node[32]) {
    for(size_t i=0;i<a->identity_capacity;++i)
        if(a->identities[i].certificate.principal_epoch &&
           !memcmp(a->identities[i].certificate.managed_node_id,node,32u)) return i;
    return a->identity_capacity;
}
static void retire_identity(mesh_service_authority_v1_t *a,size_t slot) {
    a->identities[slot].active=0;
    for(size_t i=0;i<a->capacity;++i) {
        mesh_service_grant_entry_t *g=&a->entries[i];
        if(g->generation && (g->initiator==slot || g->responder==slot))
            memset(g,0,sizeof(*g));
    }
}
static int identity_current(mesh_service_authority_v1_t *a,size_t slot,uint64_t now) {
    mesh_service_identity_entry_t *e=&a->identities[slot];
    if(!e->active) return 0;
    if(!now || now<e->certificate.not_before_ms || now>=e->certificate.expires_at_ms) {
        /* Do not revive a certificate after observed expiry or invalid clock. */
        retire_identity(a,slot);
        return 0;
    }
    return 1;
}
/* Direct needs only the original adjacent membership fact. Routed uses the
 * actual backend's current signed topology/path, never a fake remote link. */
static uint64_t membership(const mesh_service_authority_v1_t *a,
    const mesh_service_claim_v1_t *c,size_t initiator,size_t responder,
    const mesh_delivery_backend_v1_t *delivery,mesh_delivery_path_v1_t *path) {
    const uint8_t *left=a->identities[initiator].certificate.transport_peer_id;
    const uint8_t *right=a->identities[responder].certificate.transport_peer_id;
    if(delivery->mode==MESH_DELIVERY_DIRECT)
        return mesh_fabric_service_member_generation_v1(a->fabric,c->mesh_id_hash,
            c->service.network_uid,c->service.network_generation,c->service.policy_epoch,left,right);
    mesh_network_t *network=mesh_fabric_service_network_v1(a->fabric,c->mesh_id_hash,
        c->service.network_uid,c->service.network_generation,c->service.policy_epoch);
    mesh_fabric_membership_proof_v1_t local;
    if(!network || mesh_network_get_local_proof_v1(network,&local)!=MESH_OK) return 0u;
    const uint8_t *remote;
    if(!memcmp(local.member.managed_node_id,left,32u)) remote=right;
    else if(!memcmp(local.member.managed_node_id,right,32u)) remote=left;
    else return 0u;
    mesh_delivery_target_v1_t target={0};
    memcpy(target.mesh_id,c->mesh_id_hash,32u);
    memcpy(target.network_uid.bytes,c->service.network_uid,16u);
    memcpy(target.member_id,remote,32u);
    target.protocol_id=c->service.protocol_id;
    target.major=c->service.protocol_major; target.minor=c->service.protocol_minor;
    if(delivery->resolve(network,&target,path)!=MESH_OK || path->mode!=MESH_DELIVERY_ROUTED ||
       !path->route_generation || memcmp(path->source_member_id,local.member.managed_node_id,32u) ||
       path->first_hop.network_generation!=c->service.network_generation ||
       path->first_hop.policy_epoch!=c->service.policy_epoch ||
       path->first_hop.state!=MESH_FABRIC_MEMBER_READY) return 0u;
    return path->first_hop.generation;
}
static int same_route(const mesh_delivery_path_v1_t *a,const mesh_delivery_path_v1_t *b) {
    const mesh_fabric_member_link_v1_t *x=&a->first_hop,*y=&b->first_hop;
    return a->route_generation==b->route_generation &&
        !memcmp(a->route_digest,b->route_digest,32u) &&
        a->egress_registration_generation==b->egress_registration_generation &&
        a->payload_limit==b->payload_limit && a->native_overhead==b->native_overhead &&
        !memcmp(x->remote_member_id,y->remote_member_id,32u) &&
        x->generation==y->generation && x->local_link_id==y->local_link_id &&
        x->remote_link_id==y->remote_link_id;
}
int mesh_service_authority_init_v1(mesh_service_authority_v1_t *a,mesh_fabric_t *fabric,
    const uint8_t mesh_id[32],const uint8_t issuer[32],size_t capacity,size_t identity_capacity) {
    if(!a || a->entries || a->identities || !fabric || !mesh_id || !issuer ||
       !nonzero(mesh_id,32u) || !nonzero(issuer,32u) || !capacity || !identity_capacity ||
       capacity>MESH_SERVICE_AUTHORITY_MAX_GRANTS ||
       identity_capacity>MESH_SERVICE_AUTHORITY_MAX_IDENTITIES) return MESH_ERR_INVALID_ARG;
    mesh_service_grant_entry_t *grants=calloc(capacity,sizeof(*grants));
    if(!grants) return MESH_ERR_NO_MEMORY;
    mesh_service_identity_entry_t *identities=calloc(identity_capacity,sizeof(*identities));
    if(!identities) { free(grants); return MESH_ERR_NO_MEMORY; }
    a->entries=grants; a->identities=identities;
    a->fabric=fabric; a->capacity=capacity; a->identity_capacity=identity_capacity;
    a->next_generation=0u;
    memcpy(a->mesh_id_hash,mesh_id,32u); memcpy(a->trusted_issuer_key,issuer,32u);
    return MESH_OK;
}
void mesh_service_authority_destroy_v1(mesh_service_authority_v1_t *a) {
    if(!a) return;
    free(a->entries); free(a->identities);
    memset(a,0,sizeof(*a));
}
int mesh_service_authority_enroll_v1(mesh_service_authority_v1_t *a,
    const uint8_t *wire,size_t length) {
    if(!a || !a->identities || !wire) return MESH_ERR_INVALID_ARG;
    mesh_mgmt_certificate_v1_t candidate;
    const uint64_t now=realtime_ms();
    if(!now) return MESH_ERR_NETWORK;
    mesh_mgmt_identity_result_t rc=mesh_mgmt_certificate_verify_v1(wire,length,
        a->trusted_issuer_key,a->mesh_id_hash,now,&candidate);
    if(rc!=MESH_MGMT_IDENTITY_OK)
        return rc==MESH_MGMT_IDENTITY_CRYPTO_FAILURE?MESH_ERR_NETWORK:MESH_ERR_UNAUTHORIZED;
    if(candidate.principal_type!=MESH_MGMT_PRINCIPAL_NODE) return MESH_ERR_UNAUTHORIZED;
    size_t slot=identity_find(a,candidate.managed_node_id);
    if(slot<a->identity_capacity) {
        mesh_service_identity_entry_t *old=&a->identities[slot];
        if(candidate.principal_epoch<old->certificate.principal_epoch) return MESH_ERR_STALE_EPOCH;
        if(candidate.principal_epoch==old->certificate.principal_epoch) {
            if(old->active && identity_current(a,slot,now) &&
               !memcmp(candidate.issuer_signature,old->certificate.issuer_signature,64u))
                return MESH_ERR_ALREADY_EXISTS;
            return MESH_ERR_STALE_EPOCH;
        }
    } else {
        for(size_t i=0;i<a->identity_capacity;++i)
            if(!a->identities[i].certificate.principal_epoch) { slot=i; break; }
        if(slot==a->identity_capacity) return MESH_ERR_RESOURCE_EXHAUSTED;
    }
    /* Each admitted node has an independent principal key and member ID.
     * Aliases across distinct enrolled managed identities are not inferred. */
    for(size_t i=0;i<a->identity_capacity;++i) {
        if(i==slot || !identity_current(a,i,now)) continue;
        const mesh_mgmt_certificate_v1_t *other=&a->identities[i].certificate;
        if(!memcmp(other->management_key,candidate.management_key,32u) ||
           !memcmp(other->transport_peer_id,candidate.transport_peer_id,32u))
            return MESH_ERR_CONFLICT;
    }
    retire_identity(a,slot);
    a->identities[slot].certificate=candidate;
    memcpy(a->identities[slot].wire,wire,MESH_MGMT_CERTIFICATE_V1_SIZE);
    a->identities[slot].active=1;
    return MESH_OK;
}
int mesh_service_authority_revoke_identity_v1(mesh_service_authority_v1_t *a,
    const uint8_t node[32],uint64_t epoch,uint64_t serial) {
    if(!a || !a->identities || !node || !epoch || !serial) return MESH_ERR_INVALID_ARG;
    size_t slot=identity_find(a,node);
    if(slot==a->identity_capacity) return MESH_ERR_NOT_FOUND;
    const mesh_mgmt_certificate_v1_t *c=&a->identities[slot].certificate;
    if(c->principal_epoch!=epoch || c->serial!=serial) return MESH_ERR_STALE_EPOCH;
    retire_identity(a,slot);
    return MESH_OK;
}
int mesh_service_authority_get_identity_v1(mesh_service_authority_v1_t *a,
    const uint8_t node[32],mesh_mgmt_certificate_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !a->identities || !node) return MESH_ERR_INVALID_ARG;
    size_t slot=identity_find(a,node);
    if(slot==a->identity_capacity || !identity_current(a,slot,realtime_ms()))
        return MESH_ERR_UNAUTHORIZED;
    *out=a->identities[slot].certificate; return MESH_OK;
}
int mesh_service_authority_identity_at_v1(mesh_service_authority_v1_t *a,size_t slot,
    mesh_mgmt_certificate_v1_t *out,uint8_t wire[MESH_MGMT_CERTIFICATE_V1_SIZE]) {
    if(!a || !a->identities || !out || !wire || slot>=a->identity_capacity)
        return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out)); memset(wire,0,MESH_MGMT_CERTIFICATE_V1_SIZE);
    if(!identity_current(a,slot,realtime_ms())) return MESH_ERR_NOT_FOUND;
    *out=a->identities[slot].certificate;
    memcpy(wire,a->identities[slot].wire,MESH_MGMT_CERTIFICATE_V1_SIZE);
    return MESH_OK;
}
int mesh_service_authority_grant_v1(mesh_service_authority_v1_t *a,
    const mesh_service_claim_v1_t *c,const mesh_delivery_backend_v1_t *delivery,uint64_t *out_generation) {
    if(!out_generation) return MESH_ERR_INVALID_ARG;
    *out_generation=0u;
    if(!a || !a->entries || !claim_valid(c) || !delivery || !delivery->resolve || !delivery->send ||
       (delivery->mode!=MESH_DELIVERY_DIRECT && delivery->mode!=MESH_DELIVERY_ROUTED)) return MESH_ERR_INVALID_ARG;
    if(memcmp(a->mesh_id_hash,c->mesh_id_hash,32u)) return MESH_ERR_UNAUTHORIZED;
    const size_t i=identity_find(a,c->initiator_node_id),j=identity_find(a,c->responder_node_id);
    if(i==a->identity_capacity || j==a->identity_capacity) return MESH_ERR_UNAUTHORIZED;
    const uint64_t now=realtime_ms();
    if(!identity_current(a,i,now) || !identity_current(a,j,now)) return MESH_ERR_UNAUTHORIZED;
    const mesh_mgmt_certificate_v1_t *ic=&a->identities[i].certificate,*rc=&a->identities[j].certificate;
    if(memcmp(ic->management_key,c->initiator_principal_key,32u) ||
       memcmp(rc->management_key,c->responder_principal_key,32u)) return MESH_ERR_UNAUTHORIZED;
    mesh_delivery_path_v1_t route={0};
    const uint64_t member=membership(a,c,i,j,delivery,&route);
    if(!member) return MESH_ERR_UNAUTHORIZED;
    mesh_service_grant_entry_t *free_entry=NULL;
    for(size_t k=0;k<a->capacity;++k) {
        mesh_service_grant_entry_t *g=&a->entries[k];
        if(g->generation) {
            if(mesh_service_claim_equal_v1(&g->claim,c)) return MESH_ERR_ALREADY_EXISTS;
        } else if(!free_entry) free_entry=g;
    }
    if(!free_entry || a->next_generation==UINT64_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    free_entry->claim=*c; free_entry->initiator=i; free_entry->responder=j;
    free_entry->initiator_epoch=ic->principal_epoch; free_entry->initiator_serial=ic->serial;
    free_entry->responder_epoch=rc->principal_epoch; free_entry->responder_serial=rc->serial;
    free_entry->membership_generation=member;
    free_entry->delivery=delivery; free_entry->routed_path=route;
    free_entry->generation=++a->next_generation;
    *out_generation=free_entry->generation;
    return MESH_OK;
}
int mesh_service_authority_revoke_v1(mesh_service_authority_v1_t *a,uint64_t generation) {
    if(!a || !a->entries || !generation) return MESH_ERR_INVALID_ARG;
    for(size_t i=0;i<a->capacity;++i) {
        if(a->entries[i].generation==generation) {
            memset(&a->entries[i],0,sizeof(a->entries[i]));
            return MESH_OK;
        }
    }
    return MESH_ERR_NOT_FOUND;
}
uint64_t mesh_service_authority_authorize_v1(void *context,const mesh_service_claim_v1_t *c) {
    mesh_service_authority_v1_t *a=context;
    if(!a || !a->entries || !claim_valid(c)) return 0u;
    for(size_t k=0;k<a->capacity;++k) {
        mesh_service_grant_entry_t *g=&a->entries[k];
        if(!g->generation || !mesh_service_claim_equal_v1(&g->claim,c)) continue;
        const size_t i=g->initiator,j=g->responder;
        const uint64_t now=realtime_ms();
        if(!identity_current(a,i,now) || !identity_current(a,j,now)) return 0u;
        const mesh_mgmt_certificate_v1_t *ic=&a->identities[i].certificate,*rc=&a->identities[j].certificate;
        if(ic->principal_epoch!=g->initiator_epoch || ic->serial!=g->initiator_serial ||
           rc->principal_epoch!=g->responder_epoch || rc->serial!=g->responder_serial) return 0u;
        if(g->retired) return 0u;
        mesh_delivery_path_v1_t route={0};
        uint64_t member=membership(a,c,i,j,g->delivery,&route);
        if(member!=g->membership_generation ||
           (g->delivery->mode==MESH_DELIVERY_ROUTED && !same_route(&g->routed_path,&route))) {
            g->retired=1; return 0u;
        }
        return g->generation;
    }
    return 0u;
}

int mesh_service_authority_get_binding_v1(mesh_service_authority_v1_t *a,
    const mesh_service_claim_v1_t *claim,mesh_service_endpoint_binding_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    uint64_t generation=mesh_service_authority_authorize_v1(a,claim);
    if(!generation) return MESH_ERR_UNAUTHORIZED;
    size_t i=identity_find(a,claim->initiator_node_id),j=identity_find(a,claim->responder_node_id);
    const mesh_mgmt_certificate_v1_t *ic=&a->identities[i].certificate,*rc=&a->identities[j].certificate;
    memcpy(out->initiator_member,ic->transport_peer_id,32u);
    memcpy(out->responder_member,rc->transport_peer_id,32u);
    out->initiator_epoch=ic->principal_epoch; out->initiator_serial=ic->serial;
    out->responder_epoch=rc->principal_epoch; out->responder_serial=rc->serial;
    out->grant_generation=generation;
    for(size_t k=0;k<a->capacity;++k) if(a->entries[k].generation==generation) {
        out->delivery=a->entries[k].delivery; break;
    }
    return MESH_OK;
}
