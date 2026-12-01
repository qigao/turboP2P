#include "m3_chunk_stream.h"
#include <turbo_mesh.h>
#include <stdlib.h>
#include <string.h>

static int valid_cid(const m3_chunk_cid_v1_t *cid) {
    if(!cid || cid->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256 || !cid->size)
        return 0;
    uint8_t bits=0u;
    for(size_t i=0;i<sizeof(cid->digest);++i) bits|=cid->digest[i];
    return bits!=0u;
}
int m3_chunk_stream_scope_v1(mesh_service_scope_v1_t *scope,const m3_chunk_cid_v1_t *cid) {
    if(!scope || !valid_cid(cid) || scope->capabilities!=M3_CHUNK_STREAM_IMPORT_CAPABILITY ||
       scope->protocol_id==MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID) return MESH_ERR_INVALID_ARG;
    static const uint8_t domain[]="M3-CHUNK-IMPORT-v1";
    uint8_t bytes[sizeof(domain)-1u+1u+8u+M3_CHUNK_CID_DIGEST_SIZE];
    size_t n=sizeof(domain)-1u;
    memcpy(bytes,domain,n); bytes[n++]=cid->hash_algorithm;
    for(size_t i=0;i<8u;++i) bytes[n++]=(uint8_t)(cid->size>>(56u-8u*i));
    memcpy(bytes+n,cid->digest,sizeof(cid->digest));
    m3_chunk_cid_v1_t binding;
    if(m3_chunk_cid_calculate_v1(bytes,sizeof(bytes),&binding)!=M3_CHUNK_STORE_OK)
        return MESH_ERR_NETWORK;
    mesh_service_scope_v1_t next=*scope;
    memcpy(next.resource_digest,binding.digest,sizeof(next.resource_digest));
    if(!mesh_service_scope_valid_v1(&next)) return MESH_ERR_INVALID_ARG;
    *scope=next;
    return MESH_OK;
}
int m3_chunk_stream_import_init_v1(m3_chunk_stream_import_v1_t *a,
    m3_chunk_store_v1_t *store,const mesh_service_scope_v1_t *scope,
    const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation) {
    if(!a || a->store || !store || !store->open || !scope || !valid_cid(cid) ||
       !config || !admission_generation) return MESH_ERR_INVALID_ARG;
    if(cid->size>max_bytes || cid->size>store->max_chunk_bytes) return MESH_ERR_RESOURCE_EXHAUSTED;
    mesh_service_scope_v1_t expected=*scope;
    int rc=m3_chunk_stream_scope_v1(&expected,cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(scope,&expected)) return MESH_ERR_UNAUTHORIZED;
    mesh_stream_transport_config_v1_t transport=*config;
    transport.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    transport.receiver.allow_unknown_total_size=0u;
    transport.receiver.max_total_size=cid->size;
    uint8_t *bytes=malloc((size_t)cid->size);
    if(!bytes) return MESH_ERR_NO_MEMORY;
    *a=(m3_chunk_stream_import_v1_t){.store=store,.scope=*scope,.cid=*cid,
        .config=transport,.admission_generation=admission_generation,.bytes=bytes};
    return MESH_OK;
}
static int reject(m3_chunk_stream_import_v1_t *a,int rc) {
    a->state=M3_CHUNK_STREAM_FAILED;
    return rc;
}
static int consume(void *context,const mesh_stream_receive_event_v1_t *event) {
    m3_chunk_stream_import_v1_t *a=context;
    switch(event->frame.type) {
    case MESH_STREAM_FRAME_OPEN:
        if(a->state!=M3_CHUNK_STREAM_AWAIT_OPEN ||
           event->open.stream_class!=MESH_STREAM_CLASS_BLOB || !event->open.total_size_known ||
           event->open.total_size!=a->cid.size ||
           event->open.content_type_len!=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u ||
           memcmp(event->open.content_type,M3_CHUNK_STREAM_CONTENT_TYPE,sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u))
            return reject(a,MESH_ERR_UNAUTHORIZED);
        a->state=M3_CHUNK_STREAM_RECEIVING;
        return MESH_OK;
    case MESH_STREAM_FRAME_DATA:
        if(a->state!=M3_CHUNK_STREAM_RECEIVING || event->frame.payload_len>(size_t)a->cid.size-a->received)
            return reject(a,MESH_ERR_RESOURCE_EXHAUSTED);
        if(event->frame.payload_len)
            memcpy(a->bytes+a->received,event->frame.payload,event->frame.payload_len);
        a->received+=event->frame.payload_len;
        if(event->frame.flags&MESH_STREAM_FLAG_END_STREAM) {
            if(a->received!=a->cid.size) return reject(a,MESH_ERR_CONFLICT);
            a->state=M3_CHUNK_STREAM_END;
        }
        return MESH_OK;
    case MESH_STREAM_FRAME_CLOSE:
        if(a->state!=M3_CHUNK_STREAM_END || event->reason_code)
            return reject(a,MESH_ERR_CONFLICT);
        a->storage_result=m3_chunk_store_put_bytes_v1(a->store,&a->cid,a->bytes,a->received,&a->created);
        if(a->storage_result==M3_CHUNK_STORE_OK) { a->state=M3_CHUNK_STREAM_COMMITTED; return MESH_OK; }
        if(a->storage_result==M3_CHUNK_STORE_COMMIT_UNKNOWN)
            return reject(a,MESH_ERR_UNKNOWN_COMMIT);
        if(a->storage_result==M3_CHUNK_STORE_DIGEST_MISMATCH || a->storage_result==M3_CHUNK_STORE_CORRUPT)
            return reject(a,MESH_ERR_CONFLICT);
        if(a->storage_result==M3_CHUNK_STORE_RESOURCE_EXHAUSTED)
            return reject(a,MESH_ERR_RESOURCE_EXHAUSTED);
        return reject(a,MESH_ERR_NETWORK);
    case MESH_STREAM_FRAME_CANCEL:
        a->state=M3_CHUNK_STREAM_CANCELLED;
        return MESH_OK;
    default:
        return reject(a,MESH_ERR_INVALID_ARG);
    }
}
int m3_chunk_stream_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    m3_chunk_stream_import_v1_t *a=context;
    if(!a || !a->store || !claims || !config || !event || !event_context) return MESH_ERR_INVALID_ARG;
    if(!mesh_service_scope_equal_v1(&a->scope,&claims->service) ||
       memcmp(a->config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE) ||
       a->config.receiver.stream_epoch!=claims->stream_epoch ||
       a->admission_generation!=claims->admission_generation) return MESH_ERR_UNAUTHORIZED;
    if(a->claimed) return MESH_ERR_ALREADY_EXISTS;
    a->claimed=1u;
    *config=a->config; *event=consume; *event_context=a;
    return MESH_OK;
}
void m3_chunk_stream_import_destroy_v1(m3_chunk_stream_import_v1_t *a) {
    free(a->bytes); memset(a,0,sizeof(*a));
}
