#include "mesh_mgmt_service_catalog.h"
#include "mesh_multi_network_internal.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    mesh_mgmt_service_record_v1_t record;
    uint64_t deadline_ms;
    int retired;
} catalog_entry_t;
struct mesh_mgmt_service_catalog_s {
    mesh_service_authority_v1_t *authority;
    uint8_t network_uid[16],local_member[32];
    uint64_t generation,policy_epoch,max_ttl_ms;
    size_t capacity,count;
    catalog_entry_t entries[];
};
static int network_current(const mesh_mgmt_service_catalog_t *c) {
    return mesh_fabric_service_network_v1(c->authority->fabric,c->authority->mesh_id_hash,
        c->network_uid,c->generation,c->policy_epoch)!=NULL;
}
static int scope_current(const mesh_mgmt_service_catalog_t *c,const mesh_service_scope_v1_t *scope) {
    return mesh_service_scope_valid_v1(scope) &&
        scope->protocol_id!=MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID &&
        !memcmp(scope->network_uid,c->network_uid,16u) &&
        scope->network_generation==c->generation && scope->policy_epoch==c->policy_epoch;
}
static int identity_current(mesh_mgmt_service_catalog_t *c,const mesh_mgmt_service_record_v1_t *record) {
    mesh_mgmt_certificate_v1_t current;
    return mesh_service_authority_get_identity_v1(c->authority,record->owner_node_id,&current)==MESH_OK &&
        !memcmp(current.issuer_signature,record->publisher.issuer_signature,64u) &&
        !memcmp(current.management_key,record->publisher.management_key,32u) &&
        !memcmp(current.transport_peer_id,record->publisher.transport_peer_id,32u) &&
        current.principal_epoch==record->publisher.principal_epoch && current.serial==record->publisher.serial;
}
int mesh_mgmt_service_catalog_create_v1(mesh_service_authority_v1_t *a,mesh_network_t *network,
    size_t capacity,uint64_t max_ttl_ms,mesh_mgmt_service_catalog_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!a || !a->fabric || !network || !capacity || capacity>MESH_MGMT_SERVICE_CATALOG_LIMIT ||
       !max_ttl_ms || max_ttl_ms>MESH_MGMT_SERVICE_RECORD_MAX_TTL_MS) return MESH_ERR_INVALID_ARG;
    mesh_fabric_membership_proof_v1_t proof;
    int rc=mesh_network_get_local_proof_v1(network,&proof);
    if(rc!=MESH_OK) return rc;
    if(memcmp(proof.member.mesh_id,a->mesh_id_hash,32u) ||
       mesh_fabric_service_network_v1(a->fabric,a->mesh_id_hash,proof.member.network_uid.bytes,
          proof.member.network_generation,proof.member.policy_epoch)!=network) return MESH_ERR_UNAUTHORIZED;
    mesh_mgmt_service_catalog_t *c=calloc(1u,sizeof(*c)+capacity*sizeof(catalog_entry_t));
    if(!c) return MESH_ERR_NO_MEMORY;
    c->authority=a; c->capacity=capacity; c->max_ttl_ms=max_ttl_ms;
    memcpy(c->network_uid,proof.member.network_uid.bytes,16u);
    memcpy(c->local_member,proof.member.managed_node_id,32u);
    c->generation=proof.member.network_generation; c->policy_epoch=proof.member.policy_epoch;
    *out=c; return MESH_OK;
}
void mesh_mgmt_service_catalog_destroy_v1(mesh_mgmt_service_catalog_t *c) { free(c); }
int mesh_mgmt_service_catalog_ingest_v1(mesh_mgmt_service_catalog_t *c,const uint8_t owner[32],
    const uint8_t *cert,size_t cert_len,const uint8_t *frame,size_t frame_len) {
    if(!c || !owner || !cert || !frame) return MESH_ERR_INVALID_ARG;
    if(!network_current(c)) return MESH_ERR_STALE_EPOCH;
    uint64_t wall=realtime_ms(),mono=monotonic_ms();
    if(!wall || !mono) return MESH_ERR_NETWORK;
    mesh_mgmt_service_record_verify_input_v1_t input={.frame=frame,.frame_len=frame_len,
        .certificate=cert,.certificate_len=cert_len,.trusted_issuer_key=c->authority->trusted_issuer_key,
        .expected_mesh_id_hash=c->authority->mesh_id_hash,.expected_owner_node_id=owner,
        .now_ms=wall,.max_ttl_ms=c->max_ttl_ms};
    mesh_mgmt_service_record_v1_t record;
    mesh_mgmt_service_record_result_t rc=mesh_mgmt_service_record_verify_v1(&input,&record);
    if(rc==MESH_MGMT_SERVICE_RECORD_EXPIRED) return MESH_ERR_TIMEOUT;
    if(rc!=MESH_MGMT_SERVICE_RECORD_OK) return MESH_ERR_UNAUTHORIZED;
    if(record.service_type!=MESH_MGMT_SERVICE_SCOPED || !scope_current(c,&record.scope) ||
       !memcmp(c->local_member,record.publisher.transport_peer_id,32u) ||
       !identity_current(c,&record)) return MESH_ERR_UNAUTHORIZED;
    uint64_t remaining=record.expires_at_ms-wall;
    if(mono>UINT64_MAX-remaining) return MESH_ERR_NETWORK;
    for(size_t i=0;i<c->count;++i) {
        catalog_entry_t *e=&c->entries[i];
        if(memcmp(e->record.owner_node_id,owner,32u) ||
           !mesh_service_scope_equal_v1(&e->record.scope,&record.scope)) continue;
        if(record.record_epoch<=e->record.record_epoch) return MESH_ERR_STALE_EPOCH;
        *e=(catalog_entry_t){record,mono+remaining,0};
        return MESH_OK;
    }
    if(c->count==c->capacity) return MESH_ERR_RESOURCE_EXHAUSTED;
    c->entries[c->count++]=(catalog_entry_t){record,mono+remaining,0};
    return MESH_OK;
}
int mesh_mgmt_service_catalog_select_v1(mesh_mgmt_service_catalog_t *c,
    const mesh_service_scope_v1_t *scope,mesh_mgmt_service_record_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!c || !scope) return MESH_ERR_INVALID_ARG;
    if(!network_current(c)) return MESH_ERR_STALE_EPOCH;
    if(!scope_current(c,scope)) return MESH_ERR_UNAUTHORIZED;
    uint64_t wall=realtime_ms(),mono=monotonic_ms();
    if(!wall || !mono) return MESH_ERR_NETWORK;
    const catalog_entry_t *best=NULL;
    for(size_t i=0;i<c->count;++i) {
        catalog_entry_t *e=&c->entries[i];
        if(e->retired) continue;
        if(wall>=e->record.expires_at_ms || mono>=e->deadline_ms || !identity_current(c,&e->record)) {
            e->retired=1; continue;
        }
        if(!mesh_service_scope_equal_v1(&e->record.scope,scope)) continue;
        if(!best || memcmp(e->record.owner_node_id,best->record.owner_node_id,32u)<0) best=e;
    }
    if(!best) return MESH_ERR_NOT_FOUND;
    *out=best->record; return MESH_OK;
}
