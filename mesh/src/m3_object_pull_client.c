#include "m3_object_pull_client.h"
#include <core/clock.h>
#include <string.h>

static int same_cid(const m3_chunk_cid_v1_t *a,const m3_chunk_cid_v1_t *b) {
    return a->hash_algorithm==b->hash_algorithm && a->size==b->size &&
        !memcmp(a->digest,b->digest,sizeof(a->digest));
}
static int admission_failed(m3_object_transfer_v1_t *task,const m3_chunk_cid_v1_t *cid,int rc) {
    (void)m3_object_transfer_admit_v1(task,cid,rc);
    return rc;
}
static int finish(m3_object_pull_client_v1_t *c,int rc) {
    const m3_chunk_store_result_t storage=c->owns_importer?
        c->importer->storage_result:M3_CHUNK_STORE_OK;
    c->task_result=m3_object_transfer_complete_v1(c->task,&c->request.cid,rc,storage);
    c->result=rc;
    if(rc==MESH_OK && c->task_result!=M3_OBJECT_TRANSFER_OK)
        c->result=MESH_ERR_CONFLICT;
    c->state=M3_OBJECT_PULL_DONE;
    return c->result;
}
static void seal(m3_object_pull_client_v1_t *c,int rc) {
    if(!c->abort_result) c->abort_result=rc;
    if(c->owns_importer) c->importer->sealed=1u;
}
static void check_lifetime(m3_object_pull_client_v1_t *c) {
    if(c->abort_result) return;
    uint64_t now=monotonic_ms();
    if(!now) seal(c,MESH_ERR_NETWORK);
    else if(now>=c->deadline_ms) seal(c,MESH_ERR_TIMEOUT);
    else if(mesh_service_authority_authorize_v1(c->authority,&c->data_claim)!=c->data_grant)
        seal(c,MESH_ERR_UNAUTHORIZED);
}
int m3_object_pull_client_start_v1(m3_object_pull_client_v1_t *c,
    m3_object_transfer_v1_t *task,mesh_service_access_t *access,
    mesh_transport_endpoint_registry_t *endpoints,mesh_service_authority_v1_t *authority,
    m3_chunk_store_v1_t *destination,m3_chunk_stream_import_v1_t *importer,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *pull_ticket,
    const mesh_stream_transport_config_v1_t *pull_stream,size_t max_bytes,uint64_t deadline_ms) {
    if(!c || c->state!=M3_OBJECT_PULL_EMPTY || !task ||
       task->state!=M3_OBJECT_TRANSFER_NEED_REQUEST || !access || !endpoints || !authority ||
       !destination || task->store!=destination || !importer || importer->store ||
       !data_claim || !request || !pull_ticket || !pull_stream ||
       !same_cid(&task->pending_cid,&request->cid)) return MESH_ERR_INVALID_ARG;
    if(!request->cid.size || request->cid.size>max_bytes ||
       request->cid.size>destination->max_chunk_bytes)
        return admission_failed(task,&request->cid,MESH_ERR_RESOURCE_EXHAUSTED);
    uint64_t now=monotonic_ms();
    if(!now) return admission_failed(task,&request->cid,MESH_ERR_NETWORK);
    if(now>=deadline_ms) return admission_failed(task,&request->cid,MESH_ERR_TIMEOUT);
    uint64_t grant=mesh_service_authority_authorize_v1(authority,data_claim);
    if(!grant) return admission_failed(task,&request->cid,MESH_ERR_UNAUTHORIZED);
    m3_object_pull_client_v1_t next={.task=task,.access=access,.endpoints=endpoints,
        .authority=authority,.destination=destination,.importer=importer,.request=*request,
        .data_claim=*data_claim,.data_grant=grant,.deadline_ms=deadline_ms,
        .max_chunk_bytes=max_bytes,.state=M3_OBJECT_PULL_REQUESTING};
    memcpy(next.response_key.stream_id,request->delivery.stream_id,MESH_STREAM_ID_SIZE);
    next.response_key.stream_epoch=request->delivery.stream_epoch;
    next.response_key.admission_generation=request->delivery.admission_generation;
    int rc=m3_chunk_pull_sender_start_v1(&next.request_sender,data_claim,request,
        access,endpoints,pull_ticket,pull_stream);
    if(rc!=MESH_OK) return admission_failed(task,&request->cid,rc);
    /* All exact pending-CID/state preconditions were checked above.
     * Access start queues synchronously, without application callbacks. */
    (void)m3_object_transfer_admit_v1(task,&request->cid,MESH_OK);
    *c=next;
    return MESH_OK;
}
int m3_object_pull_client_begin_response_v1(m3_object_pull_client_v1_t *c,
    const mesh_stream_transport_config_v1_t *stream) {
    if(!c || !stream || c->state!=M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY)
        return MESH_ERR_INVALID_ARG;
    check_lifetime(c);
    if(c->abort_result) return finish(c,c->abort_result);
    if(memcmp(stream->receiver.stream_id,c->response_key.stream_id,MESH_STREAM_ID_SIZE) ||
       stream->receiver.stream_epoch!=c->response_key.stream_epoch)
        return finish(c,MESH_ERR_INVALID_ARG);
    int rc=m3_chunk_stream_import_init_v1(c->importer,c->destination,c->authority,&c->data_claim,
        c->data_grant,c->deadline_ms,&c->request.cid,c->max_chunk_bytes,stream,
        c->response_key.admission_generation);
    if(rc!=MESH_OK) return finish(c,rc);
    c->owns_importer=1u; c->state=M3_OBJECT_PULL_RECEIVING;
    return MESH_OK;
}
static int receive_response(m3_object_pull_client_v1_t *c) {
    const uint8_t *remote=c->data_claim.initiator_node_id;
    if(!c->accepted) {
        mesh_service_stream_info_v1_t pending;
        int observed=mesh_service_access_incoming_query_v1(c->access,remote,&c->response_key,&pending);
        if(observed==MESH_ERR_NOT_FOUND) {
            /* A sealed importer can never be selected by a future ticket. */
            return c->abort_result?finish(c,c->abort_result):MESH_ERR_BUSY;
        }
        if(observed!=MESH_OK) return observed;
        int rc=mesh_service_access_accept_v1(c->access,remote,&c->response_key,&c->response);
        if(rc==MESH_ERR_BUSY) return rc;
        if(rc!=MESH_OK) {
            observed=mesh_service_access_incoming_query_v1(c->access,remote,&c->response_key,&pending);
            if(observed==MESH_OK) return MESH_ERR_BUSY;
            if(observed!=MESH_ERR_NOT_FOUND) return observed;
            seal(c,rc);
            return finish(c,c->abort_result);
        }
        c->accepted=1u;
    }
    mesh_transport_endpoint_info_v1_t info;
    int rc=mesh_transport_endpoint_query_v1(c->endpoints,c->response,&info);
    if(rc!=MESH_OK) return rc;
    if(info.secure_state!=MESH_TRANSPORT_SECURE_CLOSED) {
        if(c->abort_result && info.secure_state!=MESH_TRANSPORT_SECURE_DRAINING) {
            rc=mesh_transport_endpoint_close_v1(c->endpoints,c->response);
            if(rc!=MESH_OK) return rc;
        }
        return MESH_ERR_BUSY;
    }
    int result=c->abort_result;
    if(!result) {
        if(info.receiver.last_application_result) result=info.receiver.last_application_result;
        else if(c->importer->state==M3_CHUNK_STREAM_CANCELLED)
            result=m3_chunk_stream_cancel_result_v1(c->importer->cancel_reason);
        else if(info.result) result=info.result;
        else if(c->importer->state!=M3_CHUNK_STREAM_COMMITTED) result=MESH_ERR_CLOSED;
    }
    rc=mesh_transport_endpoint_release_v1(c->endpoints,c->response);
    if(rc!=MESH_OK) return rc;
    seal(c,result);
    return finish(c,result);
}
int m3_object_pull_client_progress_v1(m3_object_pull_client_v1_t *c) {
    if(!c || c->state==M3_OBJECT_PULL_EMPTY) return MESH_ERR_INVALID_ARG;
    if(c->state==M3_OBJECT_PULL_DONE) return c->result;
    check_lifetime(c);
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
        return receive_response(c);
    default: return MESH_ERR_INVALID_ARG;
    }
}
int m3_object_pull_client_cancel_v1(m3_object_pull_client_v1_t *c) {
    if(!c || c->state==M3_OBJECT_PULL_EMPTY) return MESH_ERR_INVALID_ARG;
    if(c->state==M3_OBJECT_PULL_DONE) return c->result;
    m3_object_transfer_result_t result=m3_object_transfer_cancel_v1(c->task);
    if(result!=M3_OBJECT_TRANSFER_BUSY) return MESH_ERR_CONFLICT;
    seal(c,MESH_ERR_CLOSED);
    return MESH_ERR_BUSY;
}
int m3_object_pull_client_destroy_v1(m3_object_pull_client_v1_t *c) {
    if(!c) return MESH_ERR_INVALID_ARG;
    if(c->state!=M3_OBJECT_PULL_EMPTY && c->state!=M3_OBJECT_PULL_DONE)
        return MESH_ERR_BUSY;
    int rc=m3_chunk_stream_sender_destroy_v1(&c->request_sender);
    if(rc!=MESH_OK) return rc;
    if(c->owns_importer) m3_chunk_stream_import_destroy_v1(c->importer);
    memset(c,0,sizeof(*c));
    return MESH_OK;
}
