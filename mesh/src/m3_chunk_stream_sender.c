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
int m3_chunk_stream_sender_start_v1(m3_chunk_stream_sender_v1_t *s,
    const m3_chunk_store_v1_t *source,const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    mesh_service_access_t *access,mesh_transport_endpoint_registry_t *endpoints,
    const uint8_t expected_owner[32],const mesh_stream_mgmt_ticket_request_v1_t *request,
    const mesh_stream_transport_config_v1_t *stream) {
    if(!s || s->state!=M3_CHUNK_SENDER_EMPTY || !source || !cid ||
       !access || !endpoints || !expected_owner || !request || !stream)
        return MESH_ERR_INVALID_ARG;
    if(!cid->size || cid->size>max_bytes || cid->size>source->max_chunk_bytes)
        return MESH_ERR_RESOURCE_EXHAUSTED;
    mesh_service_scope_v1_t scope=request->service;
    int rc=m3_chunk_stream_scope_v1(&scope,cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&scope,&request->service)) return MESH_ERR_UNAUTHORIZED;
    size_t frame_limit=min_size(stream->receiver.max_frame_size,stream->send_high_watermark);
    if(frame_limit<MESH_STREAM_FIXED_HEADER_SIZE+MESH_STREAM_OPEN_METADATA_MAX ||
       stream->receiver.max_total_size!=cid->size ||
       stream->receiver.allowed_class_mask!=MESH_STREAM_CLASS_BLOB_MASK ||
       stream->receiver.allow_unknown_total_size)
        return MESH_ERR_INVALID_ARG;
    uint8_t *bytes=malloc((size_t)cid->size);
    if(!bytes) return MESH_ERR_NO_MEMORY;
    size_t read=0u;
    s->storage_result=m3_chunk_store_read_range_v1(source,cid,0u,(size_t)cid->size,bytes,&read);
    if(s->storage_result!=M3_CHUNK_STORE_OK) {
        free(bytes); return storage_error(s->storage_result);
    }
    rc=mesh_service_access_start_v1(access,request,stream);
    if(rc!=MESH_OK) { free(bytes); return rc; }
    s->access=access; s->endpoints=endpoints; s->cid=*cid; s->bytes=bytes;
    s->frame_limit=frame_limit;
    memcpy(s->expected_owner,expected_owner,32u);
    memcpy(s->key.stream_id,request->stream_id,MESH_STREAM_ID_SIZE);
    s->key.stream_epoch=request->stream_epoch; s->key.admission_generation=request->admission_generation;
    s->state=M3_CHUNK_SENDER_ACQUIRING;
    return MESH_OK;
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
        if(result==MESH_OK && (s->cancelling || info.sender_state!=MESH_STREAM_SESSION_CLOSED))
            result=MESH_ERR_CLOSED;
        return drain(s,result);
    }
    if(info.result!=MESH_OK) return abort_endpoint(s,info.result);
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
            .total_size=s->cid.size,.content_type_len=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u,
            .content_type=M3_CHUNK_STREAM_CONTENT_TYPE};
        rc=mesh_transport_endpoint_open_stream_v1(s->endpoints,s->endpoint,&open);
        break;
    }
    case MESH_STREAM_SESSION_AWAIT_ACCEPT_SEND: return MESH_ERR_BUSY;
    case MESH_STREAM_SESSION_ACTIVE: {
        size_t limit=min_size(s->frame_limit,info.plain_limit);
        if(limit<=MESH_STREAM_FIXED_HEADER_SIZE) return abort_endpoint(s,MESH_ERR_RESOURCE_EXHAUSTED);
        uint64_t left=s->cid.size-info.sent_offset;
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
