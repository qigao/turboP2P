#include "m3_object_transfer.h"
#include <string.h>

static int same_cid(const m3_chunk_cid_v1_t *a,const m3_chunk_cid_v1_t *b) {
    return a->hash_algorithm==b->hash_algorithm && a->size==b->size &&
        memcmp(a->digest,b->digest,sizeof(a->digest))==0;
}
static m3_object_transfer_result_t fail(m3_object_transfer_v1_t *t,m3_object_transfer_result_t result) {
    t->state=M3_OBJECT_TRANSFER_FAILED;
    t->result=result;
    return result;
}
m3_object_transfer_result_t m3_object_transfer_init_v1(m3_object_transfer_v1_t *t,
    const m3_chunk_store_v1_t *store,const m3_chunk_cid_v1_t *manifest,
    const m3_chunk_cid_v1_t *object,size_t max_bytes) {
    if(!t || t->state!=M3_OBJECT_TRANSFER_EMPTY || !store || !store->open ||
       !manifest || !object || !max_bytes)
        return M3_OBJECT_TRANSFER_INVALID_ARG;
    *t=(m3_object_transfer_v1_t){.store=store,.manifest_cid=*manifest,.object_cid=*object,
        .max_bytes=max_bytes,.state=M3_OBJECT_TRANSFER_SCANNING};
    return M3_OBJECT_TRANSFER_OK;
}
m3_namespace_lookup_result_t m3_object_transfer_init_resolved_v1(m3_object_transfer_v1_t *t,
    const m3_chunk_store_v1_t *store,m3_namespace_lookup_result_t lookup_result,
    const m3_namespace_lookup_response_v1_t *response,size_t max_bytes) {
    if(!t || t->state!=M3_OBJECT_TRANSFER_EMPTY || !store || !store->open || !max_bytes)
        return M3_NAMESPACE_LOOKUP_INVALID_ARG;
    if(lookup_result!=M3_NAMESPACE_LOOKUP_OK) return lookup_result;
    if(!response || !response->manifest_bytes || !response->manifest_size)
        return M3_NAMESPACE_LOOKUP_CORRUPT;
    if(response->linearizable!=1u || !response->applied_index) return M3_NAMESPACE_LOOKUP_STALE;

    const size_t max_manifest=m3_object_manifest_encoded_size_v2(
        M3_OBJECT_SNAPSHOT_MAX_CHUNKS,M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS);
    if(response->manifest_size>max_manifest) return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
    m3_object_manifest_owned_v2_t decoded={0};
    /* The codec allocates only bounded metadata. Check the object byte
     * budget after decoding so an oversized object has a capacity result. */
    m3_object_manifest_result_t mr=m3_object_manifest_decode_v2(response->manifest_bytes,
        response->manifest_size,UINT64_MAX,M3_OBJECT_SNAPSHOT_MAX_CHUNKS,
        M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS,&decoded);
    if(mr==M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED) return M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
    if(mr==M3_OBJECT_MANIFEST_CRYPTO_FAILED) return M3_NAMESPACE_LOOKUP_UNAVAILABLE;
    if(mr!=M3_OBJECT_MANIFEST_OK) return M3_NAMESPACE_LOOKUP_CORRUPT;

    if(max_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES) max_bytes=M3_OBJECT_SNAPSHOT_MAX_BYTES;
    m3_namespace_lookup_result_t result=M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED;
    if(decoded.manifest.object_cid.size>max_bytes) goto cleanup;
    for(size_t i=0;i<decoded.manifest.chunk_count;++i)
        if(decoded.manifest.chunks[i].size>store->max_chunk_bytes) goto cleanup;
    m3_chunk_cid_v1_t manifest_cid;
    if(m3_chunk_cid_calculate_v1(response->manifest_bytes,response->manifest_size,&manifest_cid)!=M3_CHUNK_STORE_OK) {
        result=M3_NAMESPACE_LOOKUP_UNAVAILABLE;
        goto cleanup;
    }
    if(m3_object_transfer_init_v1(t,store,&manifest_cid,&decoded.manifest.object_cid,max_bytes)!=M3_OBJECT_TRANSFER_OK) {
        result=M3_NAMESPACE_LOOKUP_INVALID_ARG;
        goto cleanup;
    }
    t->manifest=decoded;
    return M3_NAMESPACE_LOOKUP_OK;

cleanup:
    m3_object_manifest_owned_destroy_v2(&decoded);
    return result;
}
static m3_object_transfer_result_t need_request(m3_object_transfer_v1_t *t,const m3_chunk_cid_v1_t *cid) {
    t->pending_cid=*cid;
    t->state=M3_OBJECT_TRANSFER_NEED_REQUEST;
    return M3_OBJECT_TRANSFER_BUSY;
}
m3_object_transfer_result_t m3_object_transfer_pending_v1(const m3_object_transfer_v1_t *t,
    m3_chunk_cid_v1_t *out) {
    if(!t || !out) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(t->state!=M3_OBJECT_TRANSFER_NEED_REQUEST) return M3_OBJECT_TRANSFER_INVALID_STATE;
    *out=t->pending_cid;
    return M3_OBJECT_TRANSFER_OK;
}
m3_object_transfer_result_t m3_object_transfer_admit_v1(m3_object_transfer_v1_t *t,
    const m3_chunk_cid_v1_t *cid,int admission_result) {
    if(!t || !cid) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(t->state!=M3_OBJECT_TRANSFER_NEED_REQUEST) return M3_OBJECT_TRANSFER_INVALID_STATE;
    if(!same_cid(cid,&t->pending_cid)) return M3_OBJECT_TRANSFER_INVALID_ARG;
    t->delivery_result=admission_result;
    t->storage_result=M3_CHUNK_STORE_OK;
    if(admission_result!=0) return fail(t,M3_OBJECT_TRANSFER_DELIVERY_FAILED);
    ++t->admitted_count;
    t->state=M3_OBJECT_TRANSFER_WAITING;
    return M3_OBJECT_TRANSFER_OK;
}
static m3_chunk_store_result_t load_manifest(m3_object_transfer_v1_t *t) {
    return m3_object_manifest_load_cas_v2(t->store,&t->manifest_cid,&t->object_cid,
        t->max_bytes,&t->manifest);
}
m3_object_transfer_result_t m3_object_transfer_progress_v1(m3_object_transfer_v1_t *t) {
    if(!t) return M3_OBJECT_TRANSFER_INVALID_ARG;
    switch(t->state) {
    case M3_OBJECT_TRANSFER_NEED_REQUEST:
    case M3_OBJECT_TRANSFER_WAITING:
    case M3_OBJECT_TRANSFER_CANCELLING: return M3_OBJECT_TRANSFER_BUSY;
    case M3_OBJECT_TRANSFER_READY: return M3_OBJECT_TRANSFER_OK;
    case M3_OBJECT_TRANSFER_FAILED:
    case M3_OBJECT_TRANSFER_STOPPED: return t->result;
    case M3_OBJECT_TRANSFER_SCANNING: break;
    default: return M3_OBJECT_TRANSFER_INVALID_STATE;
    }
    if(!t->manifest.manifest.version) {
        t->storage_result=load_manifest(t);
        if(t->storage_result==M3_CHUNK_STORE_NOT_FOUND)
            return need_request(t,&t->manifest_cid);
        if(t->storage_result!=M3_CHUNK_STORE_OK) return fail(t,M3_OBJECT_TRANSFER_STORAGE_FAILED);
    }
    t->storage_result=m3_object_manifest_next_missing_v2(t->store,&t->manifest.manifest,&t->cursor);
    if(t->storage_result!=M3_CHUNK_STORE_OK) return fail(t,M3_OBJECT_TRANSFER_STORAGE_FAILED);
    if(t->cursor<t->manifest.manifest.chunk_count)
        return need_request(t,&t->manifest.manifest.chunks[t->cursor]);
    t->snapshot_result=m3_object_snapshot_load_v1(t->store,&t->object_cid,
        &t->manifest.manifest,t->max_bytes,&t->snapshot);
    if(t->snapshot_result!=M3_OBJECT_SNAPSHOT_OK) return fail(t,M3_OBJECT_TRANSFER_SNAPSHOT_FAILED);
    t->state=M3_OBJECT_TRANSFER_READY;
    return M3_OBJECT_TRANSFER_OK;
}
m3_object_transfer_result_t m3_object_transfer_complete_v1(m3_object_transfer_v1_t *t,
    const m3_chunk_cid_v1_t *cid,int delivery_result,m3_chunk_store_result_t storage_result) {
    if(!t || !cid) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(t->state!=M3_OBJECT_TRANSFER_WAITING && t->state!=M3_OBJECT_TRANSFER_CANCELLING)
        return M3_OBJECT_TRANSFER_INVALID_STATE;
    if(!same_cid(cid,&t->pending_cid)) return M3_OBJECT_TRANSFER_INVALID_ARG;
    t->delivery_result=delivery_result;
    t->storage_result=storage_result;
    if(t->state==M3_OBJECT_TRANSFER_CANCELLING) {
        t->state=M3_OBJECT_TRANSFER_STOPPED;
        t->result=M3_OBJECT_TRANSFER_CANCELLED;
        return t->result;
    }
    if(storage_result!=M3_CHUNK_STORE_OK) return fail(t,M3_OBJECT_TRANSFER_STORAGE_FAILED);
    if(delivery_result!=0) return fail(t,M3_OBJECT_TRANSFER_DELIVERY_FAILED);
    if(!t->manifest.manifest.version) t->storage_result=load_manifest(t);
    else {
        size_t verified=0u;
        t->storage_result=m3_chunk_store_read_range_v1(t->store,cid,0u,0u,NULL,&verified);
        if(t->storage_result==M3_CHUNK_STORE_OK) ++t->cursor;
    }
    if(t->storage_result!=M3_CHUNK_STORE_OK) return fail(t,M3_OBJECT_TRANSFER_STORAGE_FAILED);
    t->state=M3_OBJECT_TRANSFER_SCANNING;
    return M3_OBJECT_TRANSFER_OK;
}
m3_object_transfer_result_t m3_object_transfer_cancel_v1(m3_object_transfer_v1_t *t) {
    if(!t) return M3_OBJECT_TRANSFER_INVALID_ARG;
    switch(t->state) {
    case M3_OBJECT_TRANSFER_WAITING:
    case M3_OBJECT_TRANSFER_CANCELLING:
        t->state=M3_OBJECT_TRANSFER_CANCELLING;
        return M3_OBJECT_TRANSFER_BUSY;
    case M3_OBJECT_TRANSFER_SCANNING:
    case M3_OBJECT_TRANSFER_NEED_REQUEST:
        t->state=M3_OBJECT_TRANSFER_STOPPED;
        t->result=M3_OBJECT_TRANSFER_CANCELLED;
        return M3_OBJECT_TRANSFER_CANCELLED;
    case M3_OBJECT_TRANSFER_STOPPED: return t->result;
    default: return M3_OBJECT_TRANSFER_INVALID_STATE;
    }
}
m3_object_transfer_result_t m3_object_transfer_take_v1(m3_object_transfer_v1_t *t,
    m3_object_snapshot_v1_t *out) {
    if(!t || !out || out->initialized || out->bytes) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(t->state==M3_OBJECT_TRANSFER_FAILED || t->state==M3_OBJECT_TRANSFER_STOPPED) return t->result;
    if(t->state!=M3_OBJECT_TRANSFER_READY)
        return t->state==M3_OBJECT_TRANSFER_SCANNING || t->state==M3_OBJECT_TRANSFER_NEED_REQUEST ||
            t->state==M3_OBJECT_TRANSFER_WAITING ||
            t->state==M3_OBJECT_TRANSFER_CANCELLING?M3_OBJECT_TRANSFER_BUSY:M3_OBJECT_TRANSFER_INVALID_STATE;
    *out=t->snapshot;
    memset(&t->snapshot,0,sizeof(t->snapshot));
    t->state=M3_OBJECT_TRANSFER_TAKEN;
    return M3_OBJECT_TRANSFER_OK;
}
m3_object_transfer_result_t m3_object_transfer_destroy_v1(m3_object_transfer_v1_t *t) {
    if(!t) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(t->state==M3_OBJECT_TRANSFER_WAITING || t->state==M3_OBJECT_TRANSFER_CANCELLING)
        return M3_OBJECT_TRANSFER_BUSY;
    m3_object_snapshot_destroy_v1(&t->snapshot);
    m3_object_manifest_owned_destroy_v2(&t->manifest);
    memset(t,0,sizeof(*t));
    return M3_OBJECT_TRANSFER_OK;
}
