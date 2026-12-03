#include "mesh_service_access.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t remote[32];
    mesh_mgmt_association_t *association;
    mesh_service_stream_control_v1_t control;
    uint64_t policy_generation;
    mesh_stream_mgmt_ticket_result_t last_event_result;
    int occupied,closing;
} access_peer_t;
typedef struct {
    mesh_service_access_state_t state;
    int result,has_transaction,bound;
    uint64_t deadline_ms,grant_generation;
    mesh_mgmt_service_record_v1_t selected;
    mesh_service_claim_v1_t application;
    mesh_stream_mgmt_ticket_request_v1_t request;
    mesh_stream_transport_config_v1_t sender;
    mesh_service_stream_key_v1_t key;
    access_peer_t *peer;
} access_request_t;

struct mesh_service_access_s {
    mesh_service_access_config_v1_t config;
    mesh_mgmt_service_catalog_t *catalog;
    access_peer_t *peers;
    access_request_t *requests,*query;
    size_t cursor;
    int stopping,processing;
};

static mesh_service_stream_key_v1_t request_key(const mesh_stream_mgmt_ticket_request_v1_t *request) {
    mesh_service_stream_key_v1_t key={.stream_epoch=request->stream_epoch,
        .admission_generation=request->admission_generation};
    memcpy(key.stream_id,request->stream_id,sizeof(key.stream_id)); return key;
}
static access_request_t *find_request(const mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key) {
    for(size_t i=0;i<a->config.request_capacity;++i) {
        access_request_t *r=&a->requests[i];
        if(r->state!=MESH_SERVICE_ACCESS_EMPTY && r->key.stream_epoch==key->stream_epoch &&
           r->key.admission_generation==key->admission_generation &&
           !memcmp(r->key.stream_id,key->stream_id,sizeof(key->stream_id))) return r;
    }
    return NULL;
}
static access_peer_t *find_peer(const mesh_service_access_t *a,const uint8_t remote[32]) {
    for(size_t i=0;i<a->config.association_capacity;++i) {
        access_peer_t *p=&a->peers[i];
        if(p->occupied && !memcmp(p->remote,remote,32u)) return p;
    }
    return NULL;
}
static void fail_request(access_request_t *r,int rc) {
    r->result=rc; r->state=MESH_SERVICE_ACCESS_FAILED;
}
static int service_event(void *context,const mesh_mgmt_dispatch_event_v1_t *event) {
    access_peer_t *p=context;
    switch(event->type) {
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_TERMINAL:
        p->last_event_result=mesh_service_stream_control_receive_v1(&p->control,NULL,event);
        break;
    default: break;
    }
    return 0;
}
int mesh_service_access_create_v1(const mesh_service_access_config_v1_t *cfg,mesh_service_access_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!cfg || !cfg->associations || cfg->stream.link.runtime || cfg->stream.link.association ||
       !cfg->stream.network || !cfg->stream.authority || !cfg->stream.delivery ||
       !cfg->stream.endpoints || !cfg->stream.store || !cfg->stream.member_private_key ||
       !cfg->stream.principal_private_key || !cfg->control_capacity ||
       cfg->control_capacity>MESH_SERVICE_STREAM_CONTROL_LIMIT || !cfg->catalog_capacity ||
       cfg->catalog_capacity>MESH_MGMT_SERVICE_CATALOG_LIMIT || !cfg->catalog_max_ttl_ms ||
       cfg->catalog_max_ttl_ms>MESH_MGMT_SERVICE_RECORD_MAX_TTL_MS || !cfg->association_ttl_ms ||
       !cfg->request_capacity || cfg->request_capacity>MESH_SERVICE_ACCESS_LIMIT ||
       !cfg->association_capacity || cfg->association_capacity>MESH_MGMT_ASSOCIATION_REGISTRY_LIMIT ||
       !(cfg->signer.hello.features&MESH_MGMT_FEATURE_STREAM_TICKET) ||
       cfg->signer.hello.features!=cfg->dispatch.session.features)
        return MESH_ERR_INVALID_ARG;
    mesh_service_access_t *a=calloc(1u,sizeof(*a));
    if(!a) return MESH_ERR_NO_MEMORY;
    a->peers=calloc(cfg->association_capacity,sizeof(*a->peers));
    a->requests=calloc(cfg->request_capacity,sizeof(*a->requests));
    if(!a->peers || !a->requests) { free(a->peers); free(a->requests); free(a); return MESH_ERR_NO_MEMORY; }
    int rc=mesh_mgmt_service_catalog_create_v1(cfg->stream.authority,cfg->stream.network,
        cfg->catalog_capacity,cfg->catalog_max_ttl_ms,&a->catalog);
    if(rc!=MESH_OK) { free(a->peers); free(a->requests); free(a); return rc; }
    a->config=*cfg; *out=a; return MESH_OK;
}
static int select_policy(mesh_service_access_t *a,const uint8_t remote[32],int initiator,
    mesh_mgmt_association_policy_selection_v1_t *out) {
    return mesh_mgmt_association_policy_select_v1(a->config.associations,a->config.stream.network,
        a->config.stream.authority,remote,initiator,a->config.signer.hello.features,out);
}
static int peer_current(access_peer_t *p,mesh_mgmt_association_info_v1_t *info) {
    if(p->closing) return MESH_ERR_CLOSED;
    int rc=mesh_mgmt_association_query_v1(p->association,info);
    if(rc!=MESH_OK) return rc;
    if(info->state==MESH_MGMT_ASSOCIATION_CLOSED) return info->result?info->result:MESH_ERR_CLOSED;
    return MESH_OK;
}
static int create_peer(mesh_service_access_t *a,const uint8_t remote[32],
    const mesh_mgmt_association_policy_selection_v1_t *policy,access_peer_t **out) {
    *out=NULL;
    if(find_peer(a,remote)) return MESH_ERR_ALREADY_EXISTS;
    access_peer_t *p=NULL;
    for(size_t i=0;i<a->config.association_capacity;++i)
        if(!a->peers[i].occupied) { p=&a->peers[i]; break; }
    if(!p) return MESH_ERR_RESOURCE_EXHAUSTED;
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-a->config.association_ttl_ms) return MESH_ERR_NETWORK;
    uint64_t deadline=now+a->config.association_ttl_ms;
    if(deadline>policy->deadline_ms) deadline=policy->deadline_ms;
    mesh_mgmt_association_config_v1_t config={.policy_generation=policy->generation,.deadline_ms=deadline,
        .signer=a->config.signer,.dispatch=a->config.dispatch,.on_event=service_event,.event_context=p};
    int rc=mesh_mgmt_association_create_v1(a->config.associations,&config,
        a->config.stream.member_private_key,&p->association);
    mesh_mgmt_crypto_wipe(config.signer.private_key,sizeof(config.signer.private_key));
    if(rc!=MESH_OK) return rc;
    p->occupied=1; p->policy_generation=policy->generation;
    memcpy(p->remote,remote,32u);
    mesh_service_stream_config_v1_t stream=a->config.stream;
    stream.link.association=p->association;
    rc=mesh_service_stream_control_init_v1(&p->control,&stream,a->config.control_capacity);
    if(rc!=MESH_OK) {
        /* Retain the exact failed owner until explicit checked release. */
        p->closing=1; mesh_mgmt_association_close_v1(p->association); return rc;
    }
    *out=p; return MESH_OK;
}
static int select_application(mesh_service_access_t *a,access_request_t *r,
    const mesh_mgmt_association_policy_selection_v1_t *policy) {
    mesh_service_claim_v1_t application=policy->claim;
    application.service=r->request.service;
    if(r->bound && !mesh_service_claim_equal_v1(&application,&r->application)) return MESH_ERR_UNAUTHORIZED;
    r->application=application;
    mesh_service_endpoint_binding_v1_t binding;
    int rc=mesh_service_authority_get_binding_v1(a->config.stream.authority,&r->application,&binding);
    if(rc!=MESH_OK) return rc;
    const mesh_mgmt_certificate_v1_t *published=&r->selected.publisher;
    if((r->bound && r->grant_generation!=binding.grant_generation) || binding.delivery!=a->config.stream.delivery ||
       memcmp(published->management_key,policy->claim.responder_principal_key,32u) ||
       memcmp(published->transport_peer_id,binding.responder_member,32u) ||
       published->principal_epoch!=binding.responder_epoch || published->serial!=binding.responder_serial)
        return MESH_ERR_UNAUTHORIZED;
    r->grant_generation=binding.grant_generation; return MESH_OK;
}
int mesh_service_access_check_sender_v1(const mesh_service_access_t *a,
    mesh_service_authority_v1_t *authority, const mesh_transport_endpoint_registry_t *endpoints,
    const mesh_service_claim_v1_t *claim, uint64_t generation) {
    if (!a || !authority || !endpoints || !claim || !generation) return MESH_ERR_INVALID_ARG;
    if (a->stopping) return MESH_ERR_CLOSED;
    if (authority != a->config.stream.authority || endpoints != a->config.stream.endpoints)
        return MESH_ERR_UNAUTHORIZED;
    mesh_service_endpoint_binding_v1_t binding;
    int rc = mesh_service_authority_get_binding_v1(authority, claim, &binding);
    if (rc != MESH_OK) return rc;
    mesh_fabric_membership_proof_v1_t local;
    rc = mesh_network_get_local_proof_v1(a->config.stream.network, &local);
    if (rc != MESH_OK) return rc;
    if (binding.grant_generation != generation || binding.delivery != a->config.stream.delivery ||
        memcmp(binding.initiator_member, local.member.managed_node_id, sizeof(binding.initiator_member)) ||
        memcmp(claim->service.network_uid, local.member.network_uid.bytes, sizeof(claim->service.network_uid)) ||
        claim->service.network_generation != local.member.network_generation ||
        claim->service.policy_epoch != local.member.policy_epoch)
        return MESH_ERR_UNAUTHORIZED;
    return MESH_OK;
}

static int start_request(mesh_service_access_t *a, const mesh_service_claim_v1_t *bound, uint64_t grant,
    const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender) {
    if(!a || !request || !sender) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    uint8_t encoded[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE]; size_t length=0u;
    if(mesh_stream_mgmt_ticket_request_encode_v1(request,encoded,sizeof(encoded),&length)!=MESH_STREAM_MGMT_TICKET_OK ||
       memcmp(request->stream_id,sender->receiver.stream_id,MESH_STREAM_ID_SIZE) ||
       request->stream_epoch!=sender->receiver.stream_epoch) return MESH_ERR_INVALID_ARG;
    mesh_service_stream_key_v1_t key=request_key(request);
    if(find_request(a,&key)) return MESH_ERR_ALREADY_EXISTS;
    access_request_t *r=NULL;
    for(size_t i=0;i<a->config.request_capacity;++i)
        if(a->requests[i].state==MESH_SERVICE_ACCESS_EMPTY) { r=&a->requests[i]; break; }
    if(!r) return MESH_ERR_RESOURCE_EXHAUSTED;
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-request->ttl_ms) return MESH_ERR_NETWORK;
    if(bound) {
        if(!mesh_service_scope_equal_v1(&bound->service,&request->service)) return MESH_ERR_UNAUTHORIZED;
        int rc=mesh_service_access_check_sender_v1(a,a->config.stream.authority,a->config.stream.endpoints,bound,grant);
        if(rc!=MESH_OK) return rc;
        r->application=*bound; r->grant_generation=grant; r->bound=1;
    }
    r->deadline_ms=now+request->ttl_ms;
    r->key=key; r->request=*request; r->sender=*sender; r->state=MESH_SERVICE_ACCESS_QUEUED;
    return MESH_OK;
}
int mesh_service_access_start_v1(mesh_service_access_t *a,
    const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender) {
    return start_request(a,NULL,0u,request,sender);
}
int mesh_service_access_start_bound_v1(mesh_service_access_t *a, const mesh_service_claim_v1_t *claim,
    uint64_t grant, const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender) {
    if(!claim || !grant) return MESH_ERR_INVALID_ARG;
    return start_request(a,claim,grant,request,sender);
}
int mesh_service_access_listen_v1(mesh_service_access_t *a,const uint8_t initiator[32]) {
    if(!a || !initiator || !a->config.stream.receiver) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    mesh_mgmt_association_policy_selection_v1_t policy;
    int rc=select_policy(a,initiator,0,&policy);
    if(rc!=MESH_OK) return rc;
    access_peer_t *p=NULL;
    return create_peer(a,initiator,&policy,&p);
}
static int select_peer(mesh_service_access_t *a,access_request_t *r) {
    mesh_mgmt_association_policy_selection_v1_t policy;
    const uint8_t *remote=r->selected.owner_node_id;
    int rc=select_policy(a,remote,1,&policy);
    if(rc!=MESH_OK) return rc;
    rc=select_application(a,r,&policy);
    if(rc!=MESH_OK) return rc;
    access_peer_t *p=find_peer(a,remote);
    if(p) {
        mesh_mgmt_association_info_v1_t info;
        rc=peer_current(p,&info);
        if(rc!=MESH_OK) return rc;
        if(p->policy_generation!=policy.generation ||
           mesh_service_authority_authorize_v1(a->config.stream.authority,&policy.claim)!=info.grant_generation)
            return MESH_ERR_UNAUTHORIZED;
    } else {
        rc=create_peer(a,remote,&policy,&p);
        if(rc!=MESH_OK) return rc;
        rc=mesh_mgmt_association_open_v1(p->association,remote);
        if(rc!=MESH_OK) {
            p->closing=1;
            mesh_mgmt_association_close_v1(p->association);
            return rc;
        }
    }
    r->peer=p; r->state=MESH_SERVICE_ACCESS_CONNECTING; return MESH_OK;
}
static int acquisition_current(mesh_service_access_t *a,access_request_t *r,uint64_t now) {
    if(now>=r->deadline_ms) return MESH_ERR_TIMEOUT;
    int rc=mesh_mgmt_service_catalog_selection_current_v1(a->catalog,&r->selected);
    if(rc!=MESH_OK) return rc;
    if(mesh_service_authority_authorize_v1(a->config.stream.authority,&r->application)!=r->grant_generation)
        return MESH_ERR_UNAUTHORIZED;
    return MESH_OK;
}
static void refresh_transaction(access_request_t *r,const mesh_service_stream_info_v1_t *info) {
    if(info->state==MESH_SERVICE_STREAM_AVAILABLE) r->state=MESH_SERVICE_ACCESS_AVAILABLE;
    else if(info->state==MESH_SERVICE_STREAM_FAILED) fail_request(r,info->result);
}
static int progress_request(mesh_service_access_t *a,access_request_t *r,uint64_t now) {
    if(r->has_transaction) {
        mesh_service_stream_info_v1_t info;
        int rc=mesh_service_stream_control_query_v1(&r->peer->control,1,&r->key,&info);
        if(rc!=MESH_OK) return rc;
        refresh_transaction(r,&info);
        return MESH_OK;
    }
    if(r->state==MESH_SERVICE_ACCESS_EMPTY || r->state==MESH_SERVICE_ACCESS_FAILED) return MESH_OK;
    const int revoked=r->bound &&
        mesh_service_authority_authorize_v1(a->config.stream.authority,&r->application)!=r->grant_generation;
    if(now>=r->deadline_ms || revoked) {
        if(a->query==r) { mesh_mgmt_service_catalog_query_cancel_v1(a->catalog); a->query=NULL; }
        fail_request(r,revoked?MESH_ERR_UNAUTHORIZED:MESH_ERR_TIMEOUT); return MESH_OK;
    }
    int rc=MESH_OK;
    switch(r->state) {
    case MESH_SERVICE_ACCESS_QUEUED:
        if(a->query) return MESH_OK;
        rc=mesh_mgmt_service_catalog_query_owner_v1(a->catalog,&r->request.service,
            r->bound?r->application.responder_node_id:NULL,r->deadline_ms);
        if(rc==MESH_OK) { a->query=r; r->state=MESH_SERVICE_ACCESS_DISCOVERING; return MESH_OK; }
        break;
    case MESH_SERVICE_ACCESS_DISCOVERING:
        rc=mesh_mgmt_service_catalog_query_progress_v1(a->catalog,&r->selected);
        if(rc==MESH_ERR_BUSY) return MESH_OK;
        a->query=NULL;
        if(rc==MESH_OK) rc=select_peer(a,r);
        if(rc==MESH_OK) return MESH_OK;
        break;
    case MESH_SERVICE_ACCESS_CONNECTING: {
        rc=acquisition_current(a,r,now);
        mesh_mgmt_association_info_v1_t info;
        if(rc==MESH_OK) rc=peer_current(r->peer,&info);
        if(rc!=MESH_OK) break;
        if(info.state!=MESH_MGMT_ASSOCIATION_ESTABLISHED) return MESH_OK;
        rc=mesh_service_stream_control_start_v1(&r->peer->control,r->selected.owner_node_id,
            &r->request,&r->sender,r->deadline_ms);
        /* A rejected duplicate is not our child. Other errors may have
         * admitted a failed slot; retain it through checked take. */
        if(rc==MESH_ERR_ALREADY_EXISTS) break;
        mesh_service_stream_info_v1_t transaction;
        int observed=mesh_service_stream_control_query_v1(&r->peer->control,1,&r->key,&transaction);
        if(observed==MESH_OK) {
            r->has_transaction=1; r->state=MESH_SERVICE_ACCESS_REQUESTING;
            refresh_transaction(r,&transaction); return MESH_OK;
        }
        if(rc==MESH_OK) rc=observed;
        break;
    }
    default: return MESH_ERR_INVALID_ARG;
    }
    fail_request(r,rc); return MESH_OK;
}
int mesh_service_access_progress_v1(mesh_service_access_t *a) {
    if(!a) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    a->processing=1;
    int result=MESH_OK;
    for(size_t i=0;i<a->config.association_capacity;++i) {
        access_peer_t *p=&a->peers[i];
        if(!p->occupied || p->closing || !p->control.initialized) continue;
        int rc=mesh_service_stream_control_progress_v1(&p->control);
        if(rc!=MESH_OK && result==MESH_OK) result=rc;
    }
    /* Every retained request advances once; one query at a time, rotating
     * first index prevents a producer from starving an older request. */
    for(size_t i=0;i<a->config.request_capacity;++i) {
        access_request_t *r=&a->requests[(a->cursor+i)%a->config.request_capacity];
        uint64_t now=monotonic_ms();
        if(!now) { if(result==MESH_OK) result=MESH_ERR_NETWORK; break; }
        int rc=progress_request(a,r,now);
        if(rc!=MESH_OK && result==MESH_OK) result=rc;
    }
    a->cursor=(a->cursor+1u)%a->config.request_capacity;
    a->processing=0; return result;
}
static int peer_info(const access_peer_t *p,mesh_service_access_peer_info_v1_t *out) {
    out->last_event_result=p->last_event_result; out->closing=p->closing;
    return mesh_mgmt_association_query_v1(p->association,&out->management);
}
int mesh_service_access_peer_query_v1(const mesh_service_access_t *a,const uint8_t remote[32],
    mesh_service_access_peer_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !remote) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    const access_peer_t *p=find_peer(a,remote);
    return p?peer_info(p,out):MESH_ERR_NOT_FOUND;
}
int mesh_service_access_query_v1(const mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key,
    mesh_service_access_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !key) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    const access_request_t *r=find_request(a,key);
    if(!r) return MESH_ERR_NOT_FOUND;
    out->state=r->state; out->result=r->result;
    memcpy(out->selected_owner,r->selected.owner_node_id,32u);
    if(r->peer) {
        int rc=peer_info(r->peer,&out->peer);
        if(rc!=MESH_OK) return rc;
    }
    return r->has_transaction?mesh_service_stream_control_query_v1(&r->peer->control,1,key,&out->transaction):MESH_OK;
}
int mesh_service_access_take_v1(mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key,
    mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !key) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    access_request_t *r=find_request(a,key);
    if(!r) return MESH_ERR_NOT_FOUND;
    int rc=r->result;
    if(r->has_transaction) {
        rc=mesh_service_stream_control_take_v1(&r->peer->control,1,key,out);
        if(rc==MESH_ERR_BUSY) return rc;
        mesh_service_stream_info_v1_t retained;
        int observed=mesh_service_stream_control_query_v1(&r->peer->control,1,key,&retained);
        if(observed!=MESH_ERR_NOT_FOUND) return rc!=MESH_OK?rc:MESH_ERR_CONFLICT;
    } else if(r->state!=MESH_SERVICE_ACCESS_FAILED) return MESH_ERR_BUSY;
    memset(r,0,sizeof(*r)); return rc;
}
int mesh_service_access_accept_v1(mesh_service_access_t *a,const uint8_t remote[32],
    const mesh_service_stream_key_v1_t *key,mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !remote || !key) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    access_peer_t *p=find_peer(a,remote);
    if(!p) return MESH_ERR_NOT_FOUND;
    if(p->closing) return MESH_ERR_CLOSED;
    return mesh_service_stream_control_take_v1(&p->control,0,key,out);
}
int mesh_service_access_incoming_query_v1(const mesh_service_access_t *a,const uint8_t remote[32],
    const mesh_service_stream_key_v1_t *key,mesh_service_stream_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !remote || !key) return MESH_ERR_INVALID_ARG;
    const access_peer_t *p=find_peer(a,remote);
    if(!p || !p->control.initialized) return MESH_ERR_NOT_FOUND;
    return mesh_service_stream_control_query_v1(&p->control,0,key,out);
}
int mesh_service_access_cancel_v1(mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key) {
    if(!a || !key) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    access_request_t *r=find_request(a,key);
    if(!r) return MESH_ERR_NOT_FOUND;
    if(r->has_transaction) {
        int rc=mesh_service_stream_control_cancel_v1(&r->peer->control,1,key);
        if(rc==MESH_OK && r->state!=MESH_SERVICE_ACCESS_FAILED) fail_request(r,MESH_ERR_CLOSED);
        return rc;
    }
    if(r->state==MESH_SERVICE_ACCESS_FAILED) return MESH_OK;
    if(a->query==r) { mesh_mgmt_service_catalog_query_cancel_v1(a->catalog); a->query=NULL; }
    /* Do not close a shared peer for cancellation of one acquisition. */
    fail_request(r,MESH_ERR_CLOSED); return MESH_OK;
}
static int release_peer(access_peer_t *p) {
    p->closing=1; mesh_mgmt_association_close_v1(p->association);
    if(p->control.initialized) {
        int rc=mesh_service_stream_control_stop_v1(&p->control);
        if(rc!=MESH_OK) return rc;
    }
    int rc=mesh_mgmt_association_destroy_v1(p->association);
    if(rc==MESH_OK) memset(p,0,sizeof(*p));
    return rc;
}
int mesh_service_access_release_peer_v1(mesh_service_access_t *a,const uint8_t remote[32]) {
    if(!a || !remote) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->processing) return MESH_ERR_BUSY;
    access_peer_t *p=find_peer(a,remote);
    if(!p) return MESH_ERR_NOT_FOUND;
    for(size_t i=0;i<a->config.request_capacity;++i)
        if(a->requests[i].peer==p) return MESH_ERR_BUSY;
    if(!p->closing && p->control.initialized && !mesh_service_stream_control_idle_v1(&p->control)) {
        mesh_mgmt_association_info_v1_t info;
        int rc=mesh_mgmt_association_query_v1(p->association,&info);
        if(rc!=MESH_OK) return rc;
        if(info.state!=MESH_MGMT_ASSOCIATION_CLOSED) return MESH_ERR_BUSY;
    }
    return release_peer(p);
}
int mesh_service_access_destroy_v1(mesh_service_access_t *a) {
    if(!a) return MESH_OK;
    if(a->processing) return MESH_ERR_BUSY;
    a->stopping=1;
    mesh_mgmt_service_catalog_query_cancel_v1(a->catalog); a->query=NULL;
    int result=MESH_OK;
    for(size_t i=0;i<a->config.association_capacity;++i) {
        access_peer_t *p=&a->peers[i];
        if(!p->occupied) continue;
        int rc=release_peer(p);
        if(rc!=MESH_OK && (result==MESH_OK || result==MESH_ERR_BUSY)) result=rc;
    }
    if(result!=MESH_OK) return result;
    mesh_mgmt_service_catalog_destroy_v1(a->catalog);
    mesh_mgmt_crypto_wipe(a->config.signer.private_key,sizeof(a->config.signer.private_key));
    free(a->requests); free(a->peers); free(a); return MESH_OK;
}
