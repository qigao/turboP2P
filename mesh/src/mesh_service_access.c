#include "mesh_service_access.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

struct mesh_service_access_s {
    mesh_service_access_config_v1_t config;
    mesh_mgmt_service_catalog_t *catalog;
    mesh_mgmt_association_t *association;
    mesh_service_stream_control_v1_t control;
    mesh_service_access_state_t state;
    int result,stopping,has_transaction;
    mesh_stream_mgmt_ticket_result_t last_event_result;
    uint64_t deadline_ms,grant_generation;
    mesh_mgmt_service_record_v1_t selected;
    mesh_service_claim_v1_t application;
    mesh_stream_mgmt_ticket_request_v1_t request;
    mesh_stream_transport_config_v1_t sender;
    mesh_service_stream_key_v1_t key;
};
static void fail_access(mesh_service_access_t *a,int rc) {
    a->result=rc; a->state=MESH_SERVICE_ACCESS_FAILED;
}
static int service_event(void *context,const mesh_mgmt_dispatch_event_v1_t *event) {
    mesh_service_access_t *a=context;
    switch(event->type) {
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_CANCEL:
    case MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_TERMINAL:
        /* The original verified dispatcher already authenticated this
         * envelope. Controller-level rejection is a transaction fact,
         * not a reason to close unrelated transactions. */
        a->last_event_result=mesh_service_stream_control_receive_v1(&a->control,NULL,event);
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
       !(cfg->signer.hello.features&MESH_MGMT_FEATURE_STREAM_TICKET) ||
       cfg->signer.hello.features!=cfg->dispatch.session.features)
        return MESH_ERR_INVALID_ARG;
    mesh_service_access_t *a=calloc(1u,sizeof(*a));
    if(!a) return MESH_ERR_NO_MEMORY;
    a->config=*cfg; *out=a; return MESH_OK;
}
static int create_link(mesh_service_access_t *a,const mesh_mgmt_association_policy_selection_v1_t *p) {
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-a->config.association_ttl_ms) return MESH_ERR_NETWORK;
    uint64_t deadline=now+a->config.association_ttl_ms;
    if(deadline>p->deadline_ms) deadline=p->deadline_ms;
    mesh_mgmt_association_config_v1_t config={.policy_generation=p->generation,.deadline_ms=deadline,
        .signer=a->config.signer,.dispatch=a->config.dispatch,.on_event=service_event,.event_context=a};
    int rc=mesh_mgmt_association_create_v1(a->config.associations,&config,
        a->config.stream.member_private_key,&a->association);
    mesh_mgmt_crypto_wipe(config.signer.private_key,sizeof(config.signer.private_key));
    mesh_mgmt_crypto_wipe(a->config.signer.private_key,sizeof(a->config.signer.private_key));
    if(rc!=MESH_OK) return rc;
    mesh_service_stream_config_v1_t stream=a->config.stream;
    stream.link.association=a->association;
    rc=mesh_service_stream_control_init_v1(&a->control,&stream,a->config.control_capacity);
    if(rc!=MESH_OK) mesh_mgmt_association_close_v1(a->association);
    return rc;
}
static int select_policy(mesh_service_access_t *a,const uint8_t remote[32],int initiator,
    mesh_mgmt_association_policy_selection_v1_t *out) {
    return mesh_mgmt_association_policy_select_v1(a->config.associations,a->config.stream.network,
        a->config.stream.authority,remote,initiator,a->config.signer.hello.features,out);
}
static int select_application(mesh_service_access_t *a,const mesh_mgmt_association_policy_selection_v1_t *p) {
    /* An independently installed management policy is not the application
     * grant. Project its exact ordered identities onto the discovered scope
     * and obtain the existing data-plane binding, never a new grant. */
    a->application=p->claim; a->application.service=a->request.service;
    mesh_service_endpoint_binding_v1_t binding;
    int rc=mesh_service_authority_get_binding_v1(a->config.stream.authority,&a->application,&binding);
    if(rc!=MESH_OK) return rc;
    const mesh_mgmt_certificate_v1_t *published=&a->selected.publisher;
    if(binding.delivery!=a->config.stream.delivery ||
       memcmp(published->management_key,p->claim.responder_principal_key,32u) ||
       memcmp(published->transport_peer_id,binding.responder_member,32u) ||
       published->principal_epoch!=binding.responder_epoch ||
       published->serial!=binding.responder_serial) return MESH_ERR_UNAUTHORIZED;
    a->grant_generation=binding.grant_generation;
    return MESH_OK;
}
int mesh_service_access_start_v1(mesh_service_access_t *a,
    const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender) {
    if(!a || !request || !sender) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->state!=MESH_SERVICE_ACCESS_IDLE) return MESH_ERR_BUSY;
    uint8_t encoded[MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE]; size_t length=0u;
    if(mesh_stream_mgmt_ticket_request_encode_v1(request,encoded,sizeof(encoded),&length)!=MESH_STREAM_MGMT_TICKET_OK ||
       memcmp(request->stream_id,sender->receiver.stream_id,MESH_STREAM_ID_SIZE) ||
       request->stream_epoch!=sender->receiver.stream_epoch) return MESH_ERR_INVALID_ARG;
    uint64_t now=monotonic_ms();
    if(!now || now>UINT64_MAX-request->ttl_ms) return MESH_ERR_NETWORK;
    a->deadline_ms=now+request->ttl_ms;
    int rc=mesh_mgmt_service_catalog_create_v1(a->config.stream.authority,a->config.stream.network,
        a->config.catalog_capacity,a->config.catalog_max_ttl_ms,&a->catalog);
    if(rc!=MESH_OK) { fail_access(a,rc); return rc; }
    rc=mesh_mgmt_service_catalog_query_start_v1(a->catalog,&request->service,a->deadline_ms);
    if(rc!=MESH_OK) { fail_access(a,rc); return rc; }
    a->request=*request; a->sender=*sender;
    memcpy(a->key.stream_id,request->stream_id,MESH_STREAM_ID_SIZE);
    a->key.stream_epoch=request->stream_epoch; a->key.admission_generation=request->admission_generation;
    a->state=MESH_SERVICE_ACCESS_DISCOVERING; return MESH_OK;
}
int mesh_service_access_listen_v1(mesh_service_access_t *a,const uint8_t initiator[32]) {
    if(!a || !initiator || !a->config.stream.receiver) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->state!=MESH_SERVICE_ACCESS_IDLE) return MESH_ERR_BUSY;
    mesh_mgmt_association_policy_selection_v1_t p;
    int rc=select_policy(a,initiator,0,&p);
    if(rc==MESH_OK) rc=create_link(a,&p);
    if(rc!=MESH_OK) { fail_access(a,rc); return rc; }
    a->state=MESH_SERVICE_ACCESS_LISTENING; return MESH_OK;
}
static int acquisition_current(mesh_service_access_t *a,uint64_t now) {
    if(now>=a->deadline_ms) return MESH_ERR_TIMEOUT;
    int rc=mesh_mgmt_service_catalog_selection_current_v1(a->catalog,&a->selected);
    if(rc!=MESH_OK) return rc;
    if(mesh_service_authority_authorize_v1(a->config.stream.authority,&a->application)!=a->grant_generation)
        return MESH_ERR_UNAUTHORIZED;
    return MESH_OK;
}
static void refresh_transaction(mesh_service_access_t *a,const mesh_service_stream_info_v1_t *info) {
    if(info->state==MESH_SERVICE_STREAM_AVAILABLE) a->state=MESH_SERVICE_ACCESS_AVAILABLE;
    else if(info->state==MESH_SERVICE_STREAM_FAILED) fail_access(a,info->result);
}
int mesh_service_access_progress_v1(mesh_service_access_t *a) {
    if(!a) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->control.initialized) {
        int rc=mesh_service_stream_control_progress_v1(&a->control);
        if(rc!=MESH_OK) return rc;
    }
    if(a->has_transaction) {
        mesh_service_stream_info_v1_t info;
        int rc=mesh_service_stream_control_query_v1(&a->control,1,&a->key,&info);
        if(rc!=MESH_OK) return rc;
        refresh_transaction(a,&info);
        return MESH_OK;
    }
    if(a->state!=MESH_SERVICE_ACCESS_DISCOVERING && a->state!=MESH_SERVICE_ACCESS_CONNECTING)
        return MESH_OK;
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    if(now>=a->deadline_ms) {
        mesh_mgmt_service_catalog_query_cancel_v1(a->catalog);
        fail_access(a,MESH_ERR_TIMEOUT);
        if(a->association) mesh_mgmt_association_close_v1(a->association);
        return MESH_OK;
    }
    int rc=MESH_OK;
    if(a->state==MESH_SERVICE_ACCESS_DISCOVERING) {
        rc=mesh_mgmt_service_catalog_query_progress_v1(a->catalog,&a->selected);
        if(rc==MESH_ERR_BUSY) return MESH_OK;
        mesh_mgmt_association_policy_selection_v1_t p;
        if(rc==MESH_OK) rc=select_policy(a,a->selected.owner_node_id,1,&p);
        if(rc==MESH_OK) rc=select_application(a,&p);
        if(rc==MESH_OK) rc=create_link(a,&p);
        if(rc==MESH_OK) rc=mesh_mgmt_association_open_v1(a->association,a->selected.owner_node_id);
        if(rc==MESH_OK) { a->state=MESH_SERVICE_ACCESS_CONNECTING; return MESH_OK; }
    } else {
        rc=acquisition_current(a,now);
        mesh_mgmt_association_info_v1_t info;
        if(rc==MESH_OK) rc=mesh_mgmt_association_query_v1(a->association,&info);
        if(rc==MESH_OK && info.state==MESH_MGMT_ASSOCIATION_CLOSED)
            rc=info.result?info.result:MESH_ERR_CLOSED;
        if(rc==MESH_OK && info.state!=MESH_MGMT_ASSOCIATION_ESTABLISHED) return MESH_OK;
        if(rc==MESH_OK) {
            rc=mesh_service_stream_control_start_v1(&a->control,a->selected.owner_node_id,
                &a->request,&a->sender,a->deadline_ms);
            mesh_service_stream_info_v1_t transaction;
            int observed=mesh_service_stream_control_query_v1(&a->control,1,&a->key,&transaction);
            if(observed==MESH_OK) {
                a->has_transaction=1; a->state=MESH_SERVICE_ACCESS_REQUESTING;
                refresh_transaction(a,&transaction);
                return MESH_OK;
            }
            if(rc==MESH_OK) rc=observed;
        }
    }
    fail_access(a,rc);
    if(a->association) mesh_mgmt_association_close_v1(a->association);
    return MESH_OK;
}
int mesh_service_access_query_v1(const mesh_service_access_t *a,mesh_service_access_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a) return MESH_ERR_INVALID_ARG;
    out->state=a->state; out->result=a->result;
    out->last_event_result=a->last_event_result;
    memcpy(out->selected_owner,a->selected.owner_node_id,32u);
    if(a->association) {
        int rc=mesh_mgmt_association_query_v1(a->association,&out->management);
        if(rc!=MESH_OK) return rc;
    }
    return a->has_transaction?mesh_service_stream_control_query_v1(&a->control,1,&a->key,&out->transaction):MESH_OK;
}
int mesh_service_access_take_v1(mesh_service_access_t *a,mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->state==MESH_SERVICE_ACCESS_IDLE || a->state==MESH_SERVICE_ACCESS_LISTENING ||
       a->state==MESH_SERVICE_ACCESS_COMPLETE) return MESH_ERR_NOT_FOUND;
    if(a->has_transaction) {
        int rc=mesh_service_stream_control_take_v1(&a->control,1,&a->key,out);
        if(rc==MESH_ERR_BUSY) return rc;
        /* A failure is consumed only after the child slot actually disappears. */
        mesh_service_stream_info_v1_t retained;
        int observed=mesh_service_stream_control_query_v1(&a->control,1,&a->key,&retained);
        if(observed!=MESH_ERR_NOT_FOUND) return rc!=MESH_OK?rc:MESH_ERR_CONFLICT;
        a->has_transaction=0; a->state=MESH_SERVICE_ACCESS_COMPLETE; a->result=rc;
        return rc;
    }
    if(a->state!=MESH_SERVICE_ACCESS_FAILED) return MESH_ERR_BUSY;
    a->state=MESH_SERVICE_ACCESS_COMPLETE; return a->result;
}
int mesh_service_access_accept_v1(mesh_service_access_t *a,const mesh_service_stream_key_v1_t *key,
    mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!a || !key) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->state!=MESH_SERVICE_ACCESS_LISTENING) return MESH_ERR_INVALID_ARG;
    return mesh_service_stream_control_take_v1(&a->control,0,key,out);
}
int mesh_service_access_cancel_v1(mesh_service_access_t *a) {
    if(!a) return MESH_ERR_INVALID_ARG;
    if(a->stopping) return MESH_ERR_CLOSED;
    if(a->has_transaction) {
        int rc=mesh_service_stream_control_cancel_v1(&a->control,1,&a->key);
        if(rc==MESH_OK) fail_access(a,MESH_ERR_CLOSED);
        return rc;
    }
    if(a->state!=MESH_SERVICE_ACCESS_DISCOVERING && a->state!=MESH_SERVICE_ACCESS_CONNECTING)
        return MESH_ERR_NOT_FOUND;
    mesh_mgmt_service_catalog_query_cancel_v1(a->catalog);
    if(a->association) mesh_mgmt_association_close_v1(a->association);
    fail_access(a,MESH_ERR_CLOSED); return MESH_OK;
}
int mesh_service_access_destroy_v1(mesh_service_access_t *a) {
    if(!a) return MESH_OK;
    a->stopping=1;
    mesh_mgmt_service_catalog_query_cancel_v1(a->catalog);
    if(a->association) mesh_mgmt_association_close_v1(a->association);
    if(a->control.initialized) {
        int rc=mesh_service_stream_control_stop_v1(&a->control);
        if(rc!=MESH_OK) return rc;
        a->has_transaction=0;
    }
    if(a->association) {
        int rc=mesh_mgmt_association_destroy_v1(a->association);
        if(rc!=MESH_OK) return rc;
    }
    mesh_mgmt_service_catalog_destroy_v1(a->catalog);
    mesh_mgmt_crypto_wipe(a->config.signer.private_key,sizeof(a->config.signer.private_key));
    free(a); return MESH_OK;
}
