#include "mesh_mgmt_service_catalog.h"
#include "mesh_multi_network_internal.h"
#include "mesh_protocol_attachment.h"
#include "mesh_mgmt_service_publisher.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    mesh_mgmt_service_record_v1_t record;
    uint64_t deadline_ms;
    int retired;
} catalog_entry_t;
typedef struct {
    uint8_t owner[32],wire[MESH_MGMT_CERTIFICATE_V1_SIZE];
} catalog_candidate_t;
struct mesh_mgmt_service_catalog_s {
    mesh_service_authority_v1_t *authority;
    mesh_network_t *network;
    p2p_node_t *node;
    p2p_dht_query_t *query;
    mesh_service_scope_v1_t query_scope;
    uint64_t query_deadline;
    size_t candidate_count,candidate_index;
    int querying;
    catalog_candidate_t candidates[MESH_MGMT_SERVICE_CATALOG_LIMIT];
    uint8_t network_uid[16],local_member[32];
    uint64_t generation,policy_epoch,max_ttl_ms;
    size_t capacity,count;
    catalog_entry_t entries[];
};
static int network_current(const mesh_mgmt_service_catalog_t *c) {
    return mesh_fabric_service_network_v1(c->authority->fabric,c->authority->mesh_id_hash,
        c->network_uid,c->generation,c->policy_epoch)==c->network;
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
    p2p_node_t *node=mesh_protocol_borrow_p2p_node_v1(mesh_internal_fabric_underlay_v2(a->fabric));
    if(!node) return MESH_ERR_CLOSED;
    mesh_mgmt_service_catalog_t *c=calloc(1u,sizeof(*c)+capacity*sizeof(catalog_entry_t));
    if(!c) return MESH_ERR_NO_MEMORY;
    c->authority=a; c->network=network; c->node=node; c->capacity=capacity; c->max_ttl_ms=max_ttl_ms;
    memcpy(c->network_uid,proof.member.network_uid.bytes,16u);
    memcpy(c->local_member,proof.member.managed_node_id,32u);
    c->generation=proof.member.network_generation; c->policy_epoch=proof.member.policy_epoch;
    *out=c; return MESH_OK;
}
void mesh_mgmt_service_catalog_query_cancel_v1(mesh_mgmt_service_catalog_t *c) {
    if(!c) return;
    p2p_dht_query_destroy_v1(c->query); c->query=NULL;
    c->querying=0; c->candidate_count=0u; c->candidate_index=0u; c->query_deadline=0u;
}
void mesh_mgmt_service_catalog_destroy_v1(mesh_mgmt_service_catalog_t *c) {
    mesh_mgmt_service_catalog_query_cancel_v1(c); free(c);
}
static int ingest(mesh_mgmt_service_catalog_t *c,const uint8_t owner[32],
    const uint8_t *cert,size_t cert_len,const uint8_t *frame,size_t frame_len,
    const mesh_service_scope_v1_t *expected,mesh_mgmt_service_record_v1_t *out) {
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
       (expected && !mesh_service_scope_equal_v1(expected,&record.scope)) ||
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
        if(out) *out=record;
        return MESH_OK;
    }
    if(c->count==c->capacity) return MESH_ERR_RESOURCE_EXHAUSTED;
    c->entries[c->count++]=(catalog_entry_t){record,mono+remaining,0};
    if(out) *out=record;
    return MESH_OK;
}
int mesh_mgmt_service_catalog_ingest_v1(mesh_mgmt_service_catalog_t *c,const uint8_t owner[32],
    const uint8_t *cert,size_t cert_len,const uint8_t *frame,size_t frame_len) {
    return ingest(c,owner,cert,cert_len,frame,frame_len,NULL,NULL);
}
static int entry_live(mesh_mgmt_service_catalog_t *c,catalog_entry_t *e,uint64_t wall,uint64_t mono) {
    if(e->retired) return 0;
    if(wall>=e->record.expires_at_ms || mono>=e->deadline_ms || !identity_current(c,&e->record)) {
        e->retired=1; return 0;
    }
    return 1;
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
        if(!entry_live(c,e,wall,mono)) continue;
        if(!mesh_service_scope_equal_v1(&e->record.scope,scope)) continue;
        if(!best || memcmp(e->record.owner_node_id,best->record.owner_node_id,32u)<0) best=e;
    }
    if(!best) return MESH_ERR_NOT_FOUND;
    *out=best->record; return MESH_OK;
}

int mesh_mgmt_service_catalog_selection_current_v1(mesh_mgmt_service_catalog_t *c,
    const mesh_mgmt_service_record_v1_t *selected) {
    if(!c || !selected) return MESH_ERR_INVALID_ARG;
    if(!network_current(c) || !scope_current(c,&selected->scope)) return MESH_ERR_STALE_EPOCH;
    uint64_t wall=realtime_ms(),mono=monotonic_ms();
    if(!wall || !mono) return MESH_ERR_NETWORK;
    for(size_t i=0;i<c->count;++i) {
        catalog_entry_t *e=&c->entries[i];
        if(memcmp(e->record.owner_node_id,selected->owner_node_id,32u) ||
           !mesh_service_scope_equal_v1(&e->record.scope,&selected->scope)) continue;
        if(e->record.record_epoch!=selected->record_epoch ||
           memcmp(e->record.publisher.issuer_signature,selected->publisher.issuer_signature,64u))
            return MESH_ERR_STALE_EPOCH;
        if(wall>=e->record.expires_at_ms || mono>=e->deadline_ms) {
            e->retired=1; return MESH_ERR_TIMEOUT;
        }
        return entry_live(c,e,wall,mono)?MESH_OK:MESH_ERR_UNAUTHORIZED;
    }
    return MESH_ERR_NOT_FOUND;
}
static int candidate_order(const void *x,const void *y) {
    const catalog_candidate_t *a=x,*b=y;
    return memcmp(a->owner,b->owner,32u);
}
static int query_finish(mesh_mgmt_service_catalog_t *c,int rc) {
    mesh_mgmt_service_catalog_query_cancel_v1(c);
    return rc;
}
static int dht_error(int rc) {
    switch(rc) {
    case P2P_OK: return MESH_OK;
    case P2P_ERR_NOT_FOUND: return MESH_ERR_NOT_FOUND;
    case P2P_ERR_TIMEOUT: return MESH_ERR_TIMEOUT;
    case P2P_ERR_NO_MEM: return MESH_ERR_NO_MEMORY;
    case P2P_ERR_RESOURCE_EXHAUSTED: return MESH_ERR_RESOURCE_EXHAUSTED;
    case P2P_ERR_INVALID_STATE: return MESH_ERR_CLOSED;
    default: return MESH_ERR_NETWORK;
    }
}
int mesh_mgmt_service_catalog_query_owner_v1(mesh_mgmt_service_catalog_t *c,
    const mesh_service_scope_v1_t *scope, const uint8_t owner[32], uint64_t deadline_ms) {
    if(!c || !scope) return MESH_ERR_INVALID_ARG;
    if(c->querying) return MESH_ERR_BUSY;
    if(!network_current(c)) return MESH_ERR_STALE_EPOCH;
    if(!scope_current(c,scope)) return MESH_ERR_UNAUTHORIZED;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    if(deadline_ms<=now) return MESH_ERR_TIMEOUT;
    c->candidate_count=0u; c->candidate_index=0u;
    for(size_t i=0;i<c->authority->identity_capacity;++i) {
        mesh_mgmt_certificate_v1_t identity; catalog_candidate_t candidate;
        int rc=mesh_service_authority_identity_at_v1(c->authority,i,&identity,candidate.wire);
        if(rc==MESH_ERR_NOT_FOUND) continue;
        if(rc!=MESH_OK) return query_finish(c,rc);
        if(!memcmp(identity.transport_peer_id,c->local_member,32u) ||
           (owner && memcmp(identity.managed_node_id,owner,32u))) continue;
        if(c->candidate_count==MESH_MGMT_SERVICE_CATALOG_LIMIT)
            return query_finish(c,MESH_ERR_RESOURCE_EXHAUSTED);
        memcpy(candidate.owner,identity.managed_node_id,32u);
        c->candidates[c->candidate_count++]=candidate;
    }
    if(!c->candidate_count) return MESH_ERR_NOT_FOUND;
    qsort(c->candidates,c->candidate_count,sizeof(c->candidates[0]),candidate_order);
    c->query_scope=*scope; c->query_deadline=deadline_ms; c->querying=1;
    return MESH_OK;
}
int mesh_mgmt_service_catalog_query_start_v1(mesh_mgmt_service_catalog_t *c,
    const mesh_service_scope_v1_t *scope,uint64_t deadline_ms) {
    return mesh_mgmt_service_catalog_query_owner_v1(c,scope,NULL,deadline_ms);
}
int mesh_mgmt_service_catalog_query_progress_v1(mesh_mgmt_service_catalog_t *c,
    mesh_mgmt_service_record_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!c) return MESH_ERR_INVALID_ARG;
    if(!c->querying) return MESH_ERR_NOT_FOUND;
    if(!network_current(c)) return query_finish(c,MESH_ERR_STALE_EPOCH);
    uint64_t now=monotonic_ms(),wall=realtime_ms();
    if(!now || !wall) return query_finish(c,MESH_ERR_NETWORK);
    if(now>=c->query_deadline) return query_finish(c,MESH_ERR_TIMEOUT);
    if(c->candidate_index==c->candidate_count) return query_finish(c,MESH_ERR_NOT_FOUND);
    const catalog_candidate_t *candidate=&c->candidates[c->candidate_index];
    if(!c->query) {
        /* The catalog's own verified cache can satisfy this candidate.
         * An expired/replaced record is never revived by the DHT cache. */
        for(size_t i=0;i<c->count;++i) {
            catalog_entry_t *e=&c->entries[i];
            if(!memcmp(e->record.owner_node_id,candidate->owner,32u) &&
               mesh_service_scope_equal_v1(&e->record.scope,&c->query_scope) &&
               entry_live(c,e,wall,now)) {
                *out=e->record; return query_finish(c,MESH_OK);
            }
        }
        char key[MESH_MGMT_SCOPED_SERVICE_DHT_KEY_SIZE]; size_t key_len=0u;
        if(mesh_mgmt_scoped_service_dht_key_build_v1(c->authority->mesh_id_hash,candidate->owner,
            &c->query_scope,key,sizeof(key),&key_len)!=MESH_MGMT_SERVICE_RECORD_OK)
            return query_finish(c,MESH_ERR_NETWORK);
        int rc=p2p_dht_query_begin_v1(c->node,key,c->query_deadline,&c->query);
        if(rc!=P2P_OK) return query_finish(c,dht_error(rc));
        return MESH_ERR_BUSY;
    }
    uint8_t frame[MESH_MGMT_SERVICE_FRAME_V1_MAX]; size_t len=sizeof(frame);
    int rc=p2p_dht_query_read_v1(c->query,frame,&len);
    if(rc==P2P_DHT_QUERY_PENDING) return MESH_ERR_BUSY;
    p2p_dht_query_destroy_v1(c->query); c->query=NULL;
    if(rc==P2P_ERR_NOT_FOUND) {
        ++c->candidate_index;
        return c->candidate_index==c->candidate_count?query_finish(c,MESH_ERR_NOT_FOUND):MESH_ERR_BUSY;
    }
    if(rc!=P2P_OK) return query_finish(c,dht_error(rc));
    rc=ingest(c,candidate->owner,candidate->wire,sizeof(candidate->wire),frame,len,&c->query_scope,out);
    return query_finish(c,rc);
}
