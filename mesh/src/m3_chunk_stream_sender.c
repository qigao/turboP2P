#include "m3_chunk_stream_sender.h"
#include <stdlib.h>
#include <string.h>

static size_t min_size(size_t a,size_t b) { return a<b?a:b; }

static int done(m3_chunk_stream_sender_v1_t *s,int result) {
    free(s->bytes); s->bytes=NULL;
    s->state=M3_CHUNK_SENDER_DONE; s->result=result;
    return result;
}
static int storage_error(m3_chunk_store_result_t rc) {
    switch(rc) {
    case M3_CHUNK_STORE_NOT_FOUND: return MESH_ERR_NOT_FOUND;
    case M3_CHUNK_STORE_RESOURCE_EXHAUSTED: return MESH_ERR_RESOURCE_EXHAUSTED;
    case M3_CHUNK_STORE_CORRUPT:
    case M3_CHUNK_STORE_DIGEST_MISMATCH: return MESH_ERR_CONFLICT;
    case M3_CHUNK_STORE_COMMIT_UNKNOWN: return MESH_ERR_UNKNOWN_COMMIT;
    case M3_CHUNK_STORE_INVALID_ARG: return MESH_ERR_INVALID_ARG;
    default: return MESH_ERR_NETWORK;
    }
}
/* One application byte sender for CID data and canonical pull requests. */
static int start_payload(m3_chunk_stream_sender_v1_t *s,uint8_t *bytes,uint64_t length,
    uint16_t failure_reason,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const uint8_t expected_owner[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *stream) {
    size_t frame_limit=min_size(stream->receiver.max_frame_size,stream->send_high_watermark);
    if(frame_limit<MESH_STREAM_FIXED_HEADER_SIZE+MESH_STREAM_OPEN_METADATA_MAX ||
       stream->receiver.max_total_size!=length ||
       stream->receiver.allowed_class_mask!=MESH_STREAM_CLASS_BLOB_MASK ||
       stream->receiver.allow_unknown_total_size) {
        free(bytes); return MESH_ERR_INVALID_ARG;
    }
    int rc=mesh_service_access_start_v1(access,request,stream);
    if(rc!=MESH_OK) { free(bytes); return rc; }
    s->access=access; s->endpoints=endpoints; s->payload_size=length; s->bytes=bytes;
    s->frame_limit=frame_limit; s->source_failure_reason=failure_reason;
    memcpy(s->expected_owner,expected_owner,32u);
    memcpy(s->key.stream_id,request->stream_id,MESH_STREAM_ID_SIZE);
    s->key.stream_epoch=request->stream_epoch; s->key.admission_generation=request->admission_generation;
    s->state=M3_CHUNK_SENDER_ACQUIRING;
    return MESH_OK;
}
static uint16_t source_failure_reason(m3_chunk_store_result_t result) {
    switch(result) {
    case M3_CHUNK_STORE_NOT_FOUND: return M3_CHUNK_CANCEL_SOURCE_NOT_FOUND;
    case M3_CHUNK_STORE_CORRUPT:
    case M3_CHUNK_STORE_DIGEST_MISMATCH: return M3_CHUNK_CANCEL_SOURCE_INTEGRITY;
    case M3_CHUNK_STORE_RESOURCE_EXHAUSTED: return M3_CHUNK_CANCEL_SOURCE_CAPACITY;
    case M3_CHUNK_STORE_IO: return M3_CHUNK_CANCEL_SOURCE_IO;
    case M3_CHUNK_STORE_COMMIT_UNKNOWN: return M3_CHUNK_CANCEL_SOURCE_UNKNOWN_COMMIT;
    default: return 0u;
    }
}
static int start_cid(m3_chunk_stream_sender_v1_t *s,
    const m3_chunk_store_v1_t *source,const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const uint8_t expected_owner[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *stream,int report_failure) {
    if(!s || s->state!=M3_CHUNK_SENDER_EMPTY || !source || !source->open || !cid ||
       !access || !endpoints || !expected_owner || !request || !stream || !max_bytes)
        return MESH_ERR_INVALID_ARG;
    mesh_service_scope_v1_t scope=request->service;
    int rc=m3_chunk_stream_scope_v1(&scope,cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&scope,&request->service)) return MESH_ERR_UNAUTHORIZED;
    uint8_t *bytes=NULL;
    if(cid->size>max_bytes || cid->size>source->max_chunk_bytes)
        s->storage_result=M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
    else {
        bytes=malloc((size_t)cid->size);
        if(!bytes) s->storage_result=M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
        else {
            size_t read=0u;
            s->storage_result=m3_chunk_store_read_range_v1(source,cid,0u,(size_t)cid->size,bytes,&read);
        }
    }
    uint16_t reason=0u;
    if(s->storage_result!=M3_CHUNK_STORE_OK) {
        free(bytes); bytes=NULL;
        reason=source_failure_reason(s->storage_result);
        if(!report_failure || !reason) return storage_error(s->storage_result);
    }
    /* One admission, whether data or an explicit source failure. Never
     * reinterpret an Access admission error as an application result. */
    return start_payload(s,bytes,cid->size,reason,access,endpoints,expected_owner,request,stream);
}
int m3_chunk_stream_sender_start_v1(m3_chunk_stream_sender_v1_t *s,
    const m3_chunk_store_v1_t *source,const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const uint8_t expected_owner[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *stream) {
    return start_cid(s,source,cid,max_bytes,access,endpoints,expected_owner,request,stream,0);
}
static int drain(m3_chunk_stream_sender_v1_t *s,int result) {
    s->state=M3_CHUNK_SENDER_DRAINING; s->result=result;
    return MESH_ERR_BUSY;
}
static int abort_endpoint(m3_chunk_stream_sender_v1_t *s,int result) {
    int rc=mesh_transport_endpoint_close_v1(s->endpoints,s->endpoint);
    if(rc!=MESH_OK) return rc;
    return drain(s,result);
}
static int acquire(m3_chunk_stream_sender_v1_t *s) {
    if(s->response_authority &&
       mesh_service_authority_authorize_v1(s->response_authority,&s->response_claim)!=s->response_grant) {
        s->cancelling=1; s->result=MESH_ERR_UNAUTHORIZED;
    }
    mesh_service_access_info_v1_t info;
    int rc=mesh_service_access_query_v1(s->access,&s->key,&info);
    if(rc!=MESH_OK) return rc;
    if(info.state==MESH_SERVICE_ACCESS_AVAILABLE &&
       memcmp(info.selected_owner,s->expected_owner,32u)) {
        s->cancelling=1; s->result=MESH_ERR_UNAUTHORIZED;
    }
    if(s->cancelling && !s->cancel_sent && info.state!=MESH_SERVICE_ACCESS_FAILED) {
        rc=mesh_service_access_cancel_v1(s->access,&s->key);
        if(rc!=MESH_OK) return rc;
        s->cancel_sent=1;
    }
    if(!s->cancel_sent && info.state!=MESH_SERVICE_ACCESS_FAILED &&
       info.state!=MESH_SERVICE_ACCESS_AVAILABLE) return MESH_ERR_BUSY;
    rc=mesh_service_access_take_v1(s->access,&s->key,&s->endpoint);
    if(rc==MESH_ERR_BUSY) return rc;
    if(rc!=MESH_OK) {
        /* A terminal is not consumed until the exact request disappears. */
        int observed=mesh_service_access_query_v1(s->access,&s->key,&info);
        if(observed==MESH_OK) return MESH_ERR_BUSY;
        if(observed!=MESH_ERR_NOT_FOUND) return observed;
        return done(s,s->result?s->result:rc);
    }
    s->state=M3_CHUNK_SENDER_STREAMING;
    if(s->cancelling) return abort_endpoint(s,s->result?s->result:MESH_ERR_CLOSED);
    return MESH_ERR_BUSY;
}
static int stream_progress(m3_chunk_stream_sender_v1_t *s) {
    mesh_transport_endpoint_info_v1_t info;
    int rc=mesh_transport_endpoint_query_v1(s->endpoints,s->endpoint,&info);
    if(rc!=MESH_OK) return rc;
    s->sent_offset=info.sent_offset;
    if(info.secure_state==MESH_TRANSPORT_SECURE_CLOSED) {
        int result=info.result;
        if(result==MESH_OK && !s->cancelling && s->source_failure_reason &&
           info.sender_state==MESH_STREAM_SESSION_CANCELLED) {
            s->source_failure_sent=1u;
            result=m3_chunk_stream_cancel_result_v1(s->source_failure_reason);
        } else if(result==MESH_OK && (s->cancelling || info.sender_state!=MESH_STREAM_SESSION_CLOSED))
            result=MESH_ERR_CLOSED;
        return drain(s,result);
    }
    if(info.result!=MESH_OK) return abort_endpoint(s,info.result);
    if(s->response_authority &&
       mesh_service_authority_authorize_v1(s->response_authority,&s->response_claim)!=s->response_grant)
        return abort_endpoint(s,MESH_ERR_UNAUTHORIZED);
    if(info.pending) return MESH_ERR_BUSY;
    if(s->cancelling) {
        if(info.secure_state!=MESH_TRANSPORT_SECURE_READY ||
           info.sender_state==MESH_STREAM_SESSION_AWAIT_OPEN)
            return abort_endpoint(s,MESH_ERR_CLOSED);
        rc=mesh_transport_endpoint_cancel_stream_v1(s->endpoints,s->endpoint,s->cancel_reason);
        if(rc==MESH_OK || rc==MESH_ERR_BUSY) return MESH_ERR_BUSY;
        return abort_endpoint(s,rc);
    }
    if(info.secure_state!=MESH_TRANSPORT_SECURE_READY) return MESH_ERR_BUSY;
    switch(info.sender_state) {
    case MESH_STREAM_SESSION_AWAIT_OPEN: {
        const mesh_stream_open_v1_t open={.stream_class=MESH_STREAM_CLASS_BLOB,.total_size_known=1u,
            .total_size=s->payload_size,.content_type_len=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u,
            .content_type=M3_CHUNK_STREAM_CONTENT_TYPE};
        rc=mesh_transport_endpoint_open_stream_v1(s->endpoints,s->endpoint,&open);
        break;
    }
    case MESH_STREAM_SESSION_AWAIT_ACCEPT_SEND: return MESH_ERR_BUSY;
    case MESH_STREAM_SESSION_ACTIVE: {
        /* OPEN has been accepted for the original CID. Report a genuine
         * source error on that endpoint, without admitting any DATA. */
        if(s->source_failure_reason) {
            rc=mesh_transport_endpoint_cancel_stream_v1(s->endpoints,s->endpoint,s->source_failure_reason);
            break;
        }
        size_t limit=min_size(s->frame_limit,info.plain_limit);
        if(limit<=MESH_STREAM_FIXED_HEADER_SIZE) return abort_endpoint(s,MESH_ERR_RESOURCE_EXHAUSTED);
        uint64_t left=s->payload_size-info.sent_offset;
        if(!left || info.send_limit<=info.sent_offset) return MESH_ERR_BUSY;
        uint64_t credit=info.send_limit-info.sent_offset;
        size_t length=(size_t)(left<credit?left:credit);
        length=min_size(length,limit-MESH_STREAM_FIXED_HEADER_SIZE);
        rc=mesh_transport_endpoint_write_v1(s->endpoints,s->endpoint,
            s->bytes+(size_t)info.sent_offset,length,(uint64_t)length==left);
        break;
    }
    case MESH_STREAM_SESSION_END_RECEIVED:
        rc=mesh_transport_endpoint_finish_v1(s->endpoints,s->endpoint,0u);
        break;
    default: return abort_endpoint(s,MESH_ERR_CLOSED);
    }
    if(rc==MESH_OK || rc==MESH_ERR_BUSY) return MESH_ERR_BUSY;
    return abort_endpoint(s,rc);
}
int m3_chunk_stream_sender_progress_v1(m3_chunk_stream_sender_v1_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    switch(s->state) {
    case M3_CHUNK_SENDER_ACQUIRING: return acquire(s);
    case M3_CHUNK_SENDER_STREAMING: return stream_progress(s);
    case M3_CHUNK_SENDER_DRAINING: {
        int rc=mesh_transport_endpoint_release_v1(s->endpoints,s->endpoint);
        if(rc!=MESH_OK) return rc;
        return done(s,s->result);
    }
    case M3_CHUNK_SENDER_DONE: return s->result;
    default: return MESH_ERR_INVALID_ARG;
    }
}
int m3_chunk_stream_sender_cancel_v1(m3_chunk_stream_sender_v1_t *s,uint16_t reason) {
    if(!s || s->state==M3_CHUNK_SENDER_EMPTY) return MESH_ERR_INVALID_ARG;
    if(s->state==M3_CHUNK_SENDER_DONE) return s->result;
    if(s->state==M3_CHUNK_SENDER_DRAINING) return MESH_ERR_BUSY;
    if(!s->cancelling) { s->cancelling=1; s->cancel_reason=reason; }
    return MESH_ERR_BUSY;
}
int m3_chunk_stream_sender_destroy_v1(m3_chunk_stream_sender_v1_t *s) {
    if(!s) return MESH_ERR_INVALID_ARG;
    if(s->state!=M3_CHUNK_SENDER_EMPTY && s->state!=M3_CHUNK_SENDER_DONE) return MESH_ERR_BUSY;
    memset(s,0,sizeof(*s));
    return MESH_OK;
}

/* Canonical M3PULL1: eight magic bytes, hash algorithm + seven zero
 * reserved bytes, size u64 BE, digest[32], existing ticket request TLV. */
static int encode_pull(const m3_chunk_pull_request_v1_t *r,uint8_t wire[M3_CHUNK_PULL_WIRE_SIZE]) {
    static const uint8_t magic[8]={'M','3','P','U','L','L','1',0};
    mesh_service_scope_v1_t expected=r->delivery.service;
    int rc=m3_chunk_stream_scope_v1(&expected,&r->cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&expected,&r->delivery.service)) return MESH_ERR_UNAUTHORIZED;
    memset(wire,0,56u);
    memcpy(wire,magic,sizeof(magic)); wire[8]=r->cid.hash_algorithm;
    for(size_t i=0;i<8u;++i) wire[16u+i]=(uint8_t)(r->cid.size>>(56u-8u*i));
    memcpy(wire+24u,r->cid.digest,32u);
    size_t length=0u;
    return mesh_stream_mgmt_ticket_request_encode_v1(&r->delivery,wire+56u,
        MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE,&length)==MESH_STREAM_MGMT_TICKET_OK?
        MESH_OK:MESH_ERR_INVALID_ARG;
}
static int decode_pull(const uint8_t wire[M3_CHUNK_PULL_WIRE_SIZE],m3_chunk_pull_request_v1_t *out) {
    static const uint8_t magic[8]={'M','3','P','U','L','L','1',0};
    if(memcmp(wire,magic,sizeof(magic))) return MESH_ERR_INVALID_ARG;
    for(size_t i=9u;i<16u;++i) if(wire[i]) return MESH_ERR_INVALID_ARG;
    m3_chunk_pull_request_v1_t r={0};
    r.cid.hash_algorithm=wire[8];
    for(size_t i=0;i<8u;++i) r.cid.size=(r.cid.size<<8u)|wire[16u+i];
    memcpy(r.cid.digest,wire+24u,32u);
    if(mesh_stream_mgmt_ticket_request_decode_v1(wire+56u,MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE,
        &r.delivery)!=MESH_STREAM_MGMT_TICKET_OK) return MESH_ERR_INVALID_ARG;
    uint8_t canonical[M3_CHUNK_PULL_WIRE_SIZE];
    int rc=encode_pull(&r,canonical);
    if(rc!=MESH_OK) return rc;
    if(memcmp(wire,canonical,sizeof(canonical))) return MESH_ERR_INVALID_ARG;
    *out=r; return MESH_OK;
}
int m3_chunk_pull_claim_v1(const mesh_service_claim_v1_t *data_claim,
    const m3_chunk_pull_request_v1_t *r,mesh_service_claim_v1_t *out) {
    if(!data_claim || !r || !out) return MESH_ERR_INVALID_ARG;
    if(!mesh_service_scope_equal_v1(&data_claim->service,&r->delivery.service))
        return MESH_ERR_UNAUTHORIZED;
    uint8_t wire[M3_CHUNK_PULL_WIRE_SIZE];
    int rc=encode_pull(r,wire);
    if(rc!=MESH_OK) return rc;
    m3_chunk_cid_v1_t digest;
    m3_chunk_store_result_t sr=m3_chunk_cid_calculate_v1(wire,sizeof(wire),&digest);
    if(sr!=M3_CHUNK_STORE_OK) return storage_error(sr);
    mesh_service_claim_v1_t pull={.service=data_claim->service};
    memcpy(pull.mesh_id_hash,data_claim->mesh_id_hash,32u);
    memcpy(pull.initiator_node_id,data_claim->responder_node_id,32u);
    memcpy(pull.initiator_principal_key,data_claim->responder_principal_key,32u);
    memcpy(pull.responder_node_id,data_claim->initiator_node_id,32u);
    memcpy(pull.responder_principal_key,data_claim->initiator_principal_key,32u);
    pull.service.capabilities=M3_CHUNK_PULL_CAPABILITY;
    memcpy(pull.service.resource_digest,digest.digest,32u);
    *out=pull; return MESH_OK;
}
int m3_chunk_pull_sender_start_v1(m3_chunk_stream_sender_v1_t *s,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket,const mesh_stream_transport_config_v1_t *stream) {
    if(!s || s->state!=M3_CHUNK_SENDER_EMPTY || !access || !endpoints || !ticket || !stream)
        return MESH_ERR_INVALID_ARG;
    mesh_service_claim_v1_t claim;
    int rc=m3_chunk_pull_claim_v1(data_claim,request,&claim);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&claim.service,&ticket->service)) return MESH_ERR_UNAUTHORIZED;
    uint8_t *bytes=malloc(M3_CHUNK_PULL_WIRE_SIZE);
    if(!bytes) return MESH_ERR_NO_MEMORY;
    rc=encode_pull(request,bytes);
    if(rc!=MESH_OK) { free(bytes); return rc; }
    return start_payload(s,bytes,M3_CHUNK_PULL_WIRE_SIZE,0u,access,endpoints,
        claim.responder_node_id,ticket,stream);
}
int m3_chunk_pull_receiver_init_v1(m3_chunk_pull_receiver_v1_t *r,
    mesh_service_authority_v1_t *authority,const mesh_service_claim_v1_t *data_claim,
    const mesh_service_claim_v1_t *pull_claim,size_t max_bytes,
    const mesh_stream_transport_config_v1_t *config,uint64_t generation) {
    if(!r || !authority || !data_claim || !pull_claim || !max_bytes || !config || !generation ||
       pull_claim->service.capabilities!=M3_CHUNK_PULL_CAPABILITY ||
       data_claim->service.capabilities!=M3_CHUNK_STREAM_IMPORT_CAPABILITY ||
       memcmp(data_claim->mesh_id_hash,pull_claim->mesh_id_hash,32u) ||
       memcmp(data_claim->initiator_node_id,pull_claim->responder_node_id,32u) ||
       memcmp(data_claim->responder_node_id,pull_claim->initiator_node_id,32u) ||
       memcmp(data_claim->initiator_principal_key,pull_claim->responder_principal_key,32u) ||
       memcmp(data_claim->responder_principal_key,pull_claim->initiator_principal_key,32u))
        return MESH_ERR_INVALID_ARG;
    uint64_t data=mesh_service_authority_authorize_v1(authority,data_claim);
    uint64_t pull=mesh_service_authority_authorize_v1(authority,pull_claim);
    if(!data || !pull) return MESH_ERR_UNAUTHORIZED;
    mesh_stream_transport_config_v1_t stream=*config;
    stream.receiver.max_total_size=M3_CHUNK_PULL_WIRE_SIZE;
    stream.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    stream.receiver.allow_unknown_total_size=0u;
    *r=(m3_chunk_pull_receiver_v1_t){.authority=authority,.data_claim=*data_claim,
        .pull_claim=*pull_claim,.config=stream,.data_grant=data,.pull_grant=pull,
        .admission_generation=generation,.max_bytes=max_bytes};
    return MESH_OK;
}
static int pull_current(const m3_chunk_pull_receiver_v1_t *r) {
    return mesh_service_authority_authorize_v1(r->authority,&r->data_claim)==r->data_grant &&
        mesh_service_authority_authorize_v1(r->authority,&r->pull_claim)==r->pull_grant;
}
static int pull_failed(m3_chunk_pull_receiver_v1_t *r,int rc) {
    r->state=M3_CHUNK_PULL_FAILED; r->result=rc;
    return rc;
}
static int consume_pull(void *context,const mesh_stream_receive_event_v1_t *event) {
    m3_chunk_pull_receiver_v1_t *r=context;
    if(!pull_current(r)) return pull_failed(r,MESH_ERR_UNAUTHORIZED);
    switch(event->frame.type) {
    case MESH_STREAM_FRAME_OPEN:
        if(r->state!=M3_CHUNK_PULL_AWAIT_OPEN || event->open.stream_class!=MESH_STREAM_CLASS_BLOB ||
           !event->open.total_size_known || event->open.total_size!=sizeof(r->bytes) ||
           event->open.content_type_len!=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u ||
           memcmp(event->open.content_type,M3_CHUNK_STREAM_CONTENT_TYPE,sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u))
            return pull_failed(r,MESH_ERR_INVALID_ARG);
        r->state=M3_CHUNK_PULL_RECEIVING; return MESH_OK;
    case MESH_STREAM_FRAME_DATA:
        if(r->state!=M3_CHUNK_PULL_RECEIVING || event->frame.payload_len>sizeof(r->bytes)-r->received)
            return pull_failed(r,MESH_ERR_INVALID_ARG);
        if(event->frame.payload_len) memcpy(r->bytes+r->received,event->frame.payload,event->frame.payload_len);
        r->received+=event->frame.payload_len;
        if(event->frame.flags&MESH_STREAM_FLAG_END_STREAM) {
            if(r->received!=sizeof(r->bytes)) return pull_failed(r,MESH_ERR_INVALID_ARG);
            r->state=M3_CHUNK_PULL_END;
        }
        return MESH_OK;
    case MESH_STREAM_FRAME_CLOSE: {
        if(r->state!=M3_CHUNK_PULL_END || event->reason_code)
            return pull_failed(r,MESH_ERR_INVALID_ARG);
        m3_chunk_pull_request_v1_t request;
        int rc=decode_pull(r->bytes,&request);
        if(rc!=MESH_OK) return pull_failed(r,rc);
        if(request.cid.size>r->max_bytes) return pull_failed(r,MESH_ERR_RESOURCE_EXHAUSTED);
        mesh_service_claim_v1_t expected;
        rc=m3_chunk_pull_claim_v1(&r->data_claim,&request,&expected);
        if(rc!=MESH_OK) return pull_failed(r,rc);
        if(!mesh_service_claim_equal_v1(&expected,&r->pull_claim)) return pull_failed(r,MESH_ERR_UNAUTHORIZED);
        r->request=request; r->state=M3_CHUNK_PULL_READY; return MESH_OK;
    }
    case MESH_STREAM_FRAME_CANCEL:
        r->state=M3_CHUNK_PULL_CANCELLED; r->result=MESH_ERR_CLOSED; return MESH_OK;
    default: return pull_failed(r,MESH_ERR_INVALID_ARG);
    }
}
int m3_chunk_pull_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    m3_chunk_pull_receiver_v1_t *r=context;
    mesh_service_claim_v1_t actual;
    if(!r || !r->authority || !config || !event || !event_context ||
       !mesh_stream_bind_service_claim_v1(claims,&actual)) return MESH_ERR_INVALID_ARG;
    if(!mesh_service_claim_equal_v1(&actual,&r->pull_claim) || !pull_current(r) ||
       memcmp(r->config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE) ||
       r->config.receiver.stream_epoch!=claims->stream_epoch ||
       r->admission_generation!=claims->admission_generation)
        return MESH_ERR_UNAUTHORIZED;
    if(r->claimed) return MESH_ERR_ALREADY_EXISTS;
    r->claimed=1;
    *config=r->config; *event=consume_pull; *event_context=r;
    return MESH_OK;
}
int m3_chunk_pull_take_v1(m3_chunk_pull_receiver_v1_t *r,m3_chunk_pull_request_v1_t *out) {
    if(!r || !out || !r->authority) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(r->state==M3_CHUNK_PULL_FAILED || r->state==M3_CHUNK_PULL_CANCELLED) return r->result;
    if(r->state==M3_CHUNK_PULL_TAKEN || r->state==M3_CHUNK_PULL_RESPONDED) return MESH_ERR_NOT_FOUND;
    if(r->state!=M3_CHUNK_PULL_READY) return MESH_ERR_BUSY;
    if(!pull_current(r)) return pull_failed(r,MESH_ERR_UNAUTHORIZED);
    *out=r->request; r->state=M3_CHUNK_PULL_TAKEN; return MESH_OK;
}

int m3_chunk_pull_response_start_v1(m3_chunk_pull_receiver_v1_t *r,
    m3_chunk_stream_sender_v1_t *sender,const m3_chunk_store_v1_t *source,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const mesh_stream_transport_config_v1_t *stream) {
    if(!r || !r->authority || !sender || !source || !access || !endpoints || !stream)
        return MESH_ERR_INVALID_ARG;
    if(r->state!=M3_CHUNK_PULL_TAKEN) return MESH_ERR_CONFLICT;
    r->state=M3_CHUNK_PULL_RESPONDED;
    if(mesh_service_authority_authorize_v1(r->authority,&r->data_claim)!=r->data_grant)
        return MESH_ERR_UNAUTHORIZED;
    int rc=start_cid(sender,source,&r->request.cid,r->max_bytes,
        access,endpoints,r->data_claim.responder_node_id,&r->request.delivery,stream,1);
    if(rc==MESH_OK) {
        sender->response_authority=r->authority;
        sender->response_claim=r->data_claim;
        sender->response_grant=r->data_grant;
    }
    return rc;
}
