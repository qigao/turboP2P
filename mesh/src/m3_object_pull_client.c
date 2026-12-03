#include "m3_object_pull_client.h"
#include "m3_repair_remote.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

struct m3_object_pull_client_slot_s {
    m3_object_transfer_v1_t *task;
    m3_chunk_store_v1_t *destination;
    m3_chunk_stream_import_v1_t importer;
    m3_chunk_stream_sender_v1_t request_sender;
    m3_chunk_cid_v1_t cid;
    mesh_service_claim_v1_t data_claim;
    mesh_service_stream_key_v1_t response_key;
    mesh_transport_endpoint_handle_v1_t response;
    uint64_t data_grant,deadline_ms,generation;
    m3_object_pull_client_state_t state;
    m3_object_transfer_result_t task_result;
    int result,abort_result;
    uint8_t accepted;
};

static int same_cid(const m3_chunk_cid_v1_t *a,const m3_chunk_cid_v1_t *b) {
    return a->hash_algorithm==b->hash_algorithm && a->size==b->size &&
        !memcmp(a->digest,b->digest,sizeof(a->digest));
}
static int admission_failed(m3_object_transfer_v1_t *task,const m3_chunk_cid_v1_t *cid,int rc) {
    (void)m3_object_transfer_admit_v1(task,cid,rc);
    return rc;
}
static mesh_service_stream_key_v1_t request_key(const mesh_stream_mgmt_ticket_request_v1_t *request) {
    mesh_service_stream_key_v1_t key={.stream_epoch=request->stream_epoch,
        .admission_generation=request->admission_generation};
    memcpy(key.stream_id,request->stream_id,sizeof(key.stream_id));
    return key;
}
static int same_key(const mesh_service_stream_key_v1_t *a,const mesh_service_stream_key_v1_t *b) {
    return a->stream_epoch==b->stream_epoch && a->admission_generation==b->admission_generation &&
        !memcmp(a->stream_id,b->stream_id,MESH_STREAM_ID_SIZE);
}
static int lookup(const m3_object_pull_client_registry_v1_t *r,m3_object_pull_client_handle_v1_t h,
    m3_object_pull_client_slot_t **out) {
    if(!r || !r->slots) return MESH_ERR_INVALID_ARG;
    if(h.registry!=r || h.owner_generation!=r->owner_generation || h.slot>=r->capacity ||
       !h.generation || r->slots[h.slot].generation!=h.generation) return MESH_ERR_STALE_EPOCH;
    *out=&r->slots[h.slot];
    return MESH_OK;
}
static int finish(m3_object_pull_client_slot_t *c,int rc) {
    c->task_result=m3_object_transfer_complete_v1(c->task,&c->cid,rc,c->importer.storage_result);
    c->result=rc;
    if(rc==MESH_OK && c->task_result!=M3_OBJECT_TRANSFER_OK) {
        if(c->task_result==M3_OBJECT_TRANSFER_TIMEOUT) c->result=MESH_ERR_TIMEOUT;
        else if(c->task_result==M3_OBJECT_TRANSFER_CLOCK_FAILED) c->result=MESH_ERR_NETWORK;
        else c->result=MESH_ERR_CONFLICT;
    }
    c->state=M3_OBJECT_PULL_DONE;
    return c->result;
}
static void seal(m3_object_pull_client_slot_t *c,int rc) {
    if(!c->abort_result) c->abort_result=rc;
    c->importer.sealed=1u;
}
static void check_lifetime(const m3_object_pull_client_registry_v1_t *r,m3_object_pull_client_slot_t *c) {
    if(c->abort_result) return;
    uint64_t now=monotonic_ms();
    if(!now) seal(c,MESH_ERR_NETWORK);
    else if(now>=c->deadline_ms) seal(c,MESH_ERR_TIMEOUT);
    else if(mesh_service_authority_authorize_v1(r->authority,&c->data_claim)!=c->data_grant)
        seal(c,MESH_ERR_UNAUTHORIZED);
}
int m3_object_pull_client_registry_init_v1(m3_object_pull_client_registry_v1_t *r,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    mesh_service_authority_v1_t *authority,size_t capacity,size_t max_chunk_bytes,
    uint64_t owner_generation) {
    if(!r || r->slots || !access || !endpoints || !authority || !owner_generation ||
       !capacity || capacity>M3_CHUNK_PULL_REGISTRY_LIMIT || !max_chunk_bytes ||
       max_chunk_bytes>SIZE_MAX/capacity) return MESH_ERR_INVALID_ARG;
    m3_object_pull_client_slot_t *slots=calloc(capacity,sizeof(*slots));
    if(!slots) return MESH_ERR_NO_MEMORY;
    *r=(m3_object_pull_client_registry_v1_t){.slots=slots,.access=access,.endpoints=endpoints,
        .authority=authority,.capacity=capacity,.max_chunk_bytes=max_chunk_bytes,
        .owner_generation=owner_generation,.next_generation=1u};
    return MESH_OK;
}
int m3_object_pull_client_registry_start_v1(m3_object_pull_client_registry_v1_t *r,
    m3_object_transfer_v1_t *task,m3_chunk_store_v1_t *destination,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *pull_stream,uint64_t deadline_ms,
    m3_object_pull_client_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=(m3_object_pull_client_handle_v1_t){0};
    m3_chunk_cid_v1_t pending;
    if(!r || !r->slots || !destination || !destination->open ||
       !data_claim || !request || !pull_ticket || !pull_stream ||
       m3_object_transfer_pending_v1(task,&pending)!=M3_OBJECT_TRANSFER_OK ||
       task->store!=destination || !same_cid(&pending,&request->cid)) return MESH_ERR_INVALID_ARG;
    if(task->deadline_ms && task->deadline_ms<deadline_ms) deadline_ms=task->deadline_ms;

    mesh_service_stream_key_v1_t outgoing=request_key(pull_ticket),response=request_key(&request->delivery);
    size_t free_slot=r->capacity;
    for(size_t i=0;i<r->capacity;++i) {
        const m3_object_pull_client_slot_t *c=&r->slots[i];
        if(!c->generation) {
            if(free_slot==r->capacity) free_slot=i;
            continue;
        }
        if(same_key(&c->request_sender.key,&outgoing) ||
           (same_key(&c->response_key,&response) &&
            !memcmp(c->data_claim.initiator_node_id,data_claim->initiator_node_id,32u)))
            return MESH_ERR_ALREADY_EXISTS;
    }
    if(free_slot==r->capacity || !r->next_generation) return MESH_ERR_RESOURCE_EXHAUSTED;
    if(!request->cid.size || request->cid.size>r->max_chunk_bytes ||
       request->cid.size>destination->max_chunk_bytes)
        return admission_failed(task,&request->cid,MESH_ERR_RESOURCE_EXHAUSTED);
    uint64_t now=monotonic_ms();
    if(!now) return admission_failed(task,&request->cid,MESH_ERR_NETWORK);
    if(now>=deadline_ms) return admission_failed(task,&request->cid,MESH_ERR_TIMEOUT);
    uint64_t grant=mesh_service_authority_authorize_v1(r->authority,data_claim);
    if(!grant) return admission_failed(task,&request->cid,MESH_ERR_UNAUTHORIZED);
    m3_object_pull_client_slot_t next={.task=task,.destination=destination,.cid=request->cid,
        .data_claim=*data_claim,.data_grant=grant,.response_key=response,.deadline_ms=deadline_ms,
        .state=M3_OBJECT_PULL_REQUESTING};
    int rc=m3_chunk_pull_sender_start_v1(&next.request_sender,data_claim,request,
        r->access,r->endpoints,pull_ticket,pull_stream);
    if(rc!=MESH_OK) return admission_failed(task,&request->cid,rc);
    /* All exact pending-CID/state preconditions were checked above.
     * Access start queues synchronously, without application callbacks. */
    (void)m3_object_transfer_admit_v1(task,&request->cid,MESH_OK);
    next.generation=r->next_generation++;
    r->slots[free_slot]=next;
    *out=(m3_object_pull_client_handle_v1_t){.registry=r,.slot=free_slot,
        .owner_generation=r->owner_generation,.generation=next.generation};
    return MESH_OK;
}
int m3_repair_remote_start_v1(m3_object_pull_client_registry_v1_t *r,
    m3_object_transfer_v1_t *task, m3_chunk_store_v1_t *destination, const m3_repair_remote_v1_t *repair,
    uint64_t data_grant, uint64_t pull_grant, const mesh_stream_mgmt_ticket_request_v1_t *ticket,
    const mesh_stream_transport_config_v1_t *stream, uint64_t deadline_ms,
    m3_object_pull_client_handle_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_object_pull_client_handle_v1_t){0};
    if (!r || !r->slots || !task || task->state != M3_OBJECT_TRANSFER_EMPTY || !destination ||
        !repair || !ticket || !stream || !data_grant || !pull_grant) return MESH_ERR_INVALID_ARG;
    mesh_service_claim_v1_t pull;
    int rc = m3_chunk_pull_claim_v1(&repair->data_claim, &repair->request, &pull);
    if (rc != MESH_OK) return rc;
    rc = mesh_service_access_check_sender_v1(r->access, r->authority, r->endpoints, &pull, pull_grant);
    if (rc != MESH_OK) return rc;
    if (mesh_service_authority_authorize_v1(r->authority, &repair->data_claim) != data_grant)
        return MESH_ERR_UNAUTHORIZED;
    if (m3_object_transfer_init_chunk_v1(task, destination, &repair->request.cid, deadline_ms) !=
        M3_OBJECT_TRANSFER_OK) return MESH_ERR_INVALID_ARG;
    rc = m3_object_pull_client_registry_start_v1(r, task, destination, &repair->data_claim,
        &repair->request, ticket, stream, deadline_ms, out);
    if (rc != MESH_OK) {
        m3_object_transfer_destroy_v1(task);
        return rc;
    }
    /* Access only queued the request. Pin its local grant before the first
     * progress turn, including a revoke/regrant while discovery is pending. */
    m3_chunk_stream_sender_v1_t *sender = &r->slots[out->slot].request_sender;
    sender->data_authority = r->authority;
    sender->data_claim = pull;
    sender->data_grant = pull_grant;
    return MESH_OK;
}
int m3_object_pull_client_registry_begin_response_v1(m3_object_pull_client_registry_v1_t *r,
    m3_object_pull_client_handle_v1_t h,const mesh_stream_transport_config_v1_t *stream) {
    m3_object_pull_client_slot_t *c;
    int rc=lookup(r,h,&c);
    if(rc!=MESH_OK) return rc;
    if(!stream || c->state!=M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY)
        return MESH_ERR_INVALID_ARG;
    check_lifetime(r,c);
    if(c->abort_result) return finish(c,c->abort_result);
    if(memcmp(stream->receiver.stream_id,c->response_key.stream_id,MESH_STREAM_ID_SIZE) ||
       stream->receiver.stream_epoch!=c->response_key.stream_epoch)
        return finish(c,MESH_ERR_INVALID_ARG);
    rc=m3_chunk_stream_import_init_v1(&c->importer,c->destination,r->authority,&c->data_claim,
        c->data_grant,c->deadline_ms,&c->cid,r->max_chunk_bytes,stream,
        c->response_key.admission_generation);
    if(rc!=MESH_OK) return finish(c,rc);
    c->state=M3_OBJECT_PULL_RECEIVING;
    return MESH_OK;
}
int m3_object_pull_client_registry_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    m3_object_pull_client_registry_v1_t *r=context;
    if(!r || !claims || !config || !event || !event_context) return MESH_ERR_INVALID_ARG;
    mesh_service_stream_key_v1_t key={.stream_epoch=claims->stream_epoch,
        .admission_generation=claims->admission_generation};
    memcpy(key.stream_id,claims->stream_id,sizeof(key.stream_id));
    for(size_t i=0;i<r->capacity;++i) {
        m3_object_pull_client_slot_t *c=&r->slots[i];
        if(c->state==M3_OBJECT_PULL_RECEIVING && same_key(&c->response_key,&key) &&
           !memcmp(c->data_claim.initiator_node_id,claims->initiator_node_id,32u))
            return m3_chunk_stream_select_receiver_v1(&c->importer,claims,config,event,event_context);
    }
    return MESH_ERR_UNAUTHORIZED;
}
static int receive_response(const m3_object_pull_client_registry_v1_t *r,m3_object_pull_client_slot_t *c) {
    const uint8_t *remote=c->data_claim.initiator_node_id;
    if(!c->accepted) {
        mesh_service_stream_info_v1_t pending;
        int observed=mesh_service_access_incoming_query_v1(r->access,remote,&c->response_key,&pending);
        if(observed==MESH_ERR_NOT_FOUND) {
            /* A sealed importer can never be selected by a future ticket. */
            return c->abort_result?finish(c,c->abort_result):MESH_ERR_BUSY;
        }
        if(observed!=MESH_OK) return observed;
        int rc=mesh_service_access_accept_v1(r->access,remote,&c->response_key,&c->response);
        if(rc==MESH_ERR_BUSY) return rc;
        if(rc!=MESH_OK) {
            observed=mesh_service_access_incoming_query_v1(r->access,remote,&c->response_key,&pending);
            if(observed==MESH_OK) return MESH_ERR_BUSY;
            if(observed!=MESH_ERR_NOT_FOUND) return observed;
            seal(c,rc);
            return finish(c,c->abort_result);
        }
        c->accepted=1u;
    }
    mesh_transport_endpoint_info_v1_t info;
    int rc=mesh_transport_endpoint_query_v1(r->endpoints,c->response,&info);
    if(rc!=MESH_OK) return rc;
    if(info.secure_state!=MESH_TRANSPORT_SECURE_CLOSED) {
        if(c->abort_result && info.secure_state!=MESH_TRANSPORT_SECURE_DRAINING) {
            rc=mesh_transport_endpoint_close_v1(r->endpoints,c->response);
            if(rc!=MESH_OK) return rc;
        }
        return MESH_ERR_BUSY;
    }
    int result=c->abort_result;
    if(!result) {
        if(info.receiver.last_application_result) result=info.receiver.last_application_result;
        else if(c->importer.state==M3_CHUNK_STREAM_CANCELLED)
            result=m3_chunk_stream_cancel_result_v1(c->importer.cancel_reason);
        else if(info.result) result=info.result;
        else if(c->importer.state!=M3_CHUNK_STREAM_COMMITTED) result=MESH_ERR_CLOSED;
    }
    rc=mesh_transport_endpoint_release_v1(r->endpoints,c->response);
    if(rc!=MESH_OK) return rc;
    seal(c,result);
    return finish(c,result);
}
static int progress_client(const m3_object_pull_client_registry_v1_t *r,m3_object_pull_client_slot_t *c) {
    check_lifetime(r,c);
    switch(c->state) {
    case M3_OBJECT_PULL_REQUESTING: {
        if(c->abort_result) (void)m3_chunk_stream_sender_cancel_v1(&c->request_sender,7u);
        int rc=m3_chunk_stream_sender_progress_v1(&c->request_sender);
        if(c->request_sender.state!=M3_CHUNK_SENDER_DONE) return rc;
        if(c->abort_result || rc!=MESH_OK) return finish(c,c->abort_result?c->abort_result:rc);
        c->state=M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY;
        return MESH_ERR_BUSY;
    }
    case M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY:
        return c->abort_result?finish(c,c->abort_result):MESH_ERR_BUSY;
    case M3_OBJECT_PULL_RECEIVING:
        return receive_response(r,c);
    default: return MESH_ERR_INVALID_ARG;
    }
}
int m3_object_pull_client_registry_progress_v1(m3_object_pull_client_registry_v1_t *r) {
    if(!r || !r->slots) return MESH_ERR_INVALID_ARG;
    int result=MESH_OK;
    for(size_t i=0;i<r->capacity;++i) {
        m3_object_pull_client_slot_t *c=&r->slots[i];
        if(!c->generation || c->state==M3_OBJECT_PULL_DONE) continue;
        int rc=progress_client(r,c);
        if(rc!=MESH_ERR_BUSY && c->state!=M3_OBJECT_PULL_DONE && result==MESH_OK)
            result=rc;
    }
    return result;
}
int m3_object_pull_client_registry_query_v1(const m3_object_pull_client_registry_v1_t *r,
    m3_object_pull_client_handle_v1_t h,m3_object_pull_client_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=(m3_object_pull_client_info_v1_t){0};
    m3_object_pull_client_slot_t *c;
    int rc=lookup(r,h,&c);
    if(rc!=MESH_OK) return rc;
    *out=(m3_object_pull_client_info_v1_t){.state=c->state,.task_result=c->task_result,
        .response_endpoint=c->response,.response_state=c->importer.state,
        .storage_result=c->importer.storage_result,.request_sent=c->request_sender.sent_offset,
        .deadline_ms=c->deadline_ms,.committed_at_ms=c->importer.committed_at_ms,
        .response_received=c->importer.received,.result=c->result,.abort_result=c->abort_result,
        .cancel_reason=c->importer.cancel_reason,.accepted=c->accepted,.created=c->importer.created};
    return MESH_OK;
}
int m3_object_pull_client_registry_receipt_v1(const m3_object_pull_client_registry_v1_t *r,
    m3_object_pull_client_handle_v1_t h,const uint8_t principal_private_key[32],m3_chunk_receipt_v1_t *out) {
    if(!principal_private_key || !out) return MESH_ERR_INVALID_ARG;
    *out=(m3_chunk_receipt_v1_t){0};
    m3_object_pull_client_slot_t *c;
    int rc=lookup(r,h,&c);
    if(rc!=MESH_OK) return rc;
    if(c->state!=M3_OBJECT_PULL_DONE) return MESH_ERR_BUSY;
    if(c->result!=MESH_OK) return MESH_ERR_CLOSED;
    return m3_chunk_stream_import_receipt_v1(&c->importer,principal_private_key,out);
}
int m3_object_pull_client_registry_cancel_v1(m3_object_pull_client_registry_v1_t *r,
    m3_object_pull_client_handle_v1_t h) {
    m3_object_pull_client_slot_t *c;
    int rc=lookup(r,h,&c);
    if(rc!=MESH_OK) return rc;
    if(c->state==M3_OBJECT_PULL_DONE) return c->result;
    m3_object_transfer_result_t result=m3_object_transfer_cancel_v1(c->task);
    if(result!=M3_OBJECT_TRANSFER_BUSY) return MESH_ERR_CONFLICT;
    seal(c,MESH_ERR_CLOSED);
    return MESH_ERR_BUSY;
}
int m3_object_pull_client_registry_release_v1(m3_object_pull_client_registry_v1_t *r,
    m3_object_pull_client_handle_v1_t h) {
    m3_object_pull_client_slot_t *c;
    int rc=lookup(r,h,&c);
    if(rc!=MESH_OK) return rc;
    if(c->state!=M3_OBJECT_PULL_DONE) return MESH_ERR_BUSY;
    rc=m3_chunk_stream_sender_destroy_v1(&c->request_sender);
    if(rc!=MESH_OK) return rc;
    m3_chunk_stream_import_destroy_v1(&c->importer);
    memset(c,0,sizeof(*c));
    return MESH_OK;
}
int m3_object_pull_client_registry_destroy_v1(m3_object_pull_client_registry_v1_t *r) {
    if(!r) return MESH_ERR_INVALID_ARG;
    for(size_t i=0;i<r->capacity;++i) if(r->slots[i].generation) return MESH_ERR_BUSY;
    free(r->slots);
    memset(r,0,sizeof(*r));
    return MESH_OK;
}
