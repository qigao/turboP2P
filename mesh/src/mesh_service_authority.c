#include "mesh_service_authority.h"
#include "mesh_multi_network_internal.h"
#include <stdlib.h>
#include <string.h>

struct mesh_service_grant_entry_s {
    mesh_service_claim_v1_t claim;
    uint64_t membership_generation;
    uint64_t generation;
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
static int same_claim(const mesh_service_claim_v1_t *a,const mesh_service_claim_v1_t *b) {
    return memcmp(a->mesh_id_hash,b->mesh_id_hash,32u)==0 &&
        memcmp(a->initiator_node_id,b->initiator_node_id,32u)==0 &&
        memcmp(a->initiator_principal_key,b->initiator_principal_key,32u)==0 &&
        memcmp(a->responder_node_id,b->responder_node_id,32u)==0 &&
        memcmp(a->responder_principal_key,b->responder_principal_key,32u)==0 &&
        mesh_service_scope_equal_v1(&a->service,&b->service);
}
static uint64_t membership(const mesh_service_authority_v1_t *a,
                           const mesh_service_claim_v1_t *c) {
    return mesh_fabric_service_member_generation_v1(a->fabric,c->mesh_id_hash,
        c->service.network_uid,c->service.network_generation,c->service.policy_epoch,
        c->initiator_node_id,c->responder_node_id);
}
int mesh_service_authority_init_v1(mesh_service_authority_v1_t *a,
                                   mesh_fabric_t *fabric,size_t capacity) {
    if(!a || a->entries || !fabric || !capacity ||
       capacity>MESH_SERVICE_AUTHORITY_MAX_GRANTS) return MESH_ERR_INVALID_ARG;
    a->entries=calloc(capacity,sizeof(*a->entries));
    if(!a->entries) return MESH_ERR_NO_MEMORY;
    a->fabric=fabric;
    a->capacity=capacity;
    a->next_generation=0u;
    return MESH_OK;
}
void mesh_service_authority_destroy_v1(mesh_service_authority_v1_t *a) {
    if(!a) return;
    free(a->entries);
    memset(a,0,sizeof(*a));
}
int mesh_service_authority_grant_v1(mesh_service_authority_v1_t *a,
                                    const mesh_service_claim_v1_t *c,
                                    uint64_t *out_generation) {
    if(!out_generation) return MESH_ERR_INVALID_ARG;
    *out_generation=0u;
    if(!a || !a->entries || !claim_valid(c)) return MESH_ERR_INVALID_ARG;
    const uint64_t member=membership(a,c);
    if(!member) return MESH_ERR_UNAUTHORIZED;
    mesh_service_grant_entry_t *free_entry=NULL;
    for(size_t i=0u;i<a->capacity;++i) {
        mesh_service_grant_entry_t *e=&a->entries[i];
        if(e->generation) {
            if(same_claim(&e->claim,c)) return MESH_ERR_ALREADY_EXISTS;
        } else if(!free_entry) free_entry=e;
    }
    if(!free_entry || a->next_generation==UINT64_MAX)
        return MESH_ERR_RESOURCE_EXHAUSTED;
    free_entry->claim=*c;
    free_entry->membership_generation=member;
    free_entry->generation=++a->next_generation;
    *out_generation=free_entry->generation;
    return MESH_OK;
}
int mesh_service_authority_revoke_v1(mesh_service_authority_v1_t *a,uint64_t generation) {
    if(!a || !a->entries || !generation) return MESH_ERR_INVALID_ARG;
    for(size_t i=0u;i<a->capacity;++i) {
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
    for(size_t i=0u;i<a->capacity;++i) {
        const mesh_service_grant_entry_t *e=&a->entries[i];
        if(e->generation && same_claim(&e->claim,c))
            return membership(a,c)==e->membership_generation ? e->generation : 0u;
    }
    return 0u;
}
