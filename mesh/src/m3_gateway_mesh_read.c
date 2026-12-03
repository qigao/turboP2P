#include "m3_gateway_mesh_read.h"

#include <core/clock.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int owner_status(const m3_gateway_mesh_read_v1_t *handoff) {
    return handoff && handoff->owner_generation ?
        sync_thread_affine_check(&handoff->owner,handoff) : SALTS_EINVAL;
}

int m3_gateway_mesh_read_init_v1(m3_gateway_mesh_read_v1_t *handoff,uint64_t owner_generation) {
    if(!handoff || handoff->owner_generation || !owner_generation) return SALTS_EINVAL;
    const int status=sync_thread_affine_init(&handoff->owner,handoff);
    if(status!=SALTS_OK) return status;
    sync_mutex_init(&handoff->mutex);
    sync_cond_init(&handoff->changed);
    handoff->owner_generation=owner_generation;
    return SALTS_OK;
}

int m3_gateway_mesh_read_seal_v1(m3_gateway_mesh_read_v1_t *handoff) {
    const int status=owner_status(handoff);
    if(status!=SALTS_OK) return status;
    sync_mutex_lock(&handoff->mutex);
    handoff->sealed=true;
    sync_cond_signal(&handoff->changed);
    sync_mutex_unlock(&handoff->mutex);
    return SALTS_OK;
}

int m3_gateway_mesh_read_destroy_v1(m3_gateway_mesh_read_v1_t *handoff) {
    const int status=owner_status(handoff);
    if(status!=SALTS_OK) return status;
    sync_mutex_lock(&handoff->mutex);
    const bool drained=handoff->sealed && handoff->state==M3_GATEWAY_MESH_READ_EMPTY;
    sync_mutex_unlock(&handoff->mutex);
    if(!drained) return SALTS_EBUSY;
    sync_cond_destroy(&handoff->changed);
    sync_mutex_destroy(&handoff->mutex);
    memset(handoff,0,sizeof(*handoff));
    return SALTS_OK;
}

static int wait_status(const m3_gateway_mesh_read_v1_t *handoff,uint64_t deadline_ms,uint64_t now) {
    if(handoff->sealed) return SALTS_ECANCELED;
    if(!now) return SALTS_EIO;
    return now>=deadline_ms ? SALTS_ETIMEDOUT : SALTS_OK;
}

static int wait_for_owner(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    const m3_chunk_cid_v1_t *expected,const uint8_t *bytes,
    m3_gateway_read_result_v1_t *out,unsigned *put_status) {
    if(!handoff || !handoff->owner_generation || handoff->owner.thread==sync_thread_current_token() ||
       !name || !name->bucket || !name->object_key || !name->bucket_size || !name->object_key_size ||
       name->bucket_size>sizeof(handoff->names) ||
       name->object_key_size>sizeof(handoff->names)-name->bucket_size ||
       name->require_linearizable!=1u || !max_bytes || max_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES ||
       (expected ? (!put_status || expected->size>max_bytes || (expected->size && !bytes)) :
           (!out || out->snapshot.initialized || out->snapshot.bytes)))
        return SALTS_EINVAL;

    sync_mutex_lock(&handoff->mutex);
    int status=wait_status(handoff,deadline_ms,monotonic_ms());
    if(status==SALTS_OK && handoff->state!=M3_GATEWAY_MESH_READ_EMPTY) status=SALTS_EBUSY;
    if(status==SALTS_OK && handoff->generation==UINT64_MAX) status=SALTS_ENOBUFS;
    if(status==SALTS_OK && expected && expected->size) {
        handoff->put.bytes=malloc((size_t)expected->size);
        if(handoff->put.bytes) memcpy(handoff->put.bytes,bytes,(size_t)expected->size);
        else status=SALTS_ENOMEM;
    }
    if(status!=SALTS_OK) {
        sync_mutex_unlock(&handoff->mutex);
        return status;
    }
    ++handoff->generation;
    handoff->is_put=expected!=NULL;
    if(expected) handoff->put.expected=*expected;
    handoff->deadline_ms=deadline_ms;
    handoff->max_bytes=max_bytes;
    handoff->name=*name;
    handoff->name.bucket=handoff->names;
    handoff->name.object_key=handoff->names+name->bucket_size;
    memcpy(handoff->names,name->bucket,name->bucket_size);
    memcpy(handoff->names+name->bucket_size,name->object_key,name->object_key_size);
    handoff->state=M3_GATEWAY_MESH_READ_QUEUED;

    for(;;) {
        const uint64_t now=monotonic_ms();
        status=wait_status(handoff,deadline_ms,now);
        if(status!=SALTS_OK || handoff->state==M3_GATEWAY_MESH_READ_REPLIED) break;
        const uint64_t remaining=deadline_ms-now;
        const uint64_t wait_ms=remaining>UINT32_MAX ? UINT32_MAX : remaining;
        const int woke=sync_cond_timedwait(&handoff->changed,&handoff->mutex,wait_ms*UINT64_C(1000000));
        if(woke && woke!=-ETIMEDOUT) {
            status=SALTS_EIO;
            break;
        }
    }
    m3_gateway_read_result_v1_t reply={0};
    if(handoff->state==M3_GATEWAY_MESH_READ_REPLIED) {
        reply=handoff->reply;
        handoff->reply=(m3_gateway_read_result_v1_t){0};
        if(status==SALTS_OK && put_status) *put_status=handoff->put_status;
    }
    free(handoff->put.bytes);
    handoff->put=(m3_gateway_put_body_v1_t){0};
    handoff->state=handoff->state==M3_GATEWAY_MESH_READ_CLAIMED ?
        M3_GATEWAY_MESH_READ_ABANDONED : M3_GATEWAY_MESH_READ_EMPTY;
    sync_mutex_unlock(&handoff->mutex);
    if(status==SALTS_OK && out) *out=reply;
    else m3_object_snapshot_destroy_v1(&reply.snapshot);
    return status;
}

int m3_gateway_mesh_read_wait_v1(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    m3_gateway_read_result_v1_t *out) {
    return wait_for_owner(handoff,name,max_bytes,deadline_ms,NULL,NULL,out,NULL);
}

int m3_gateway_mesh_put_wait_v1(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    const m3_chunk_cid_v1_t *expected,const uint8_t *bytes,unsigned *out_status) {
    return wait_for_owner(handoff,name,max_bytes,deadline_ms,expected,bytes,NULL,out_status);
}

static int claim_work(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out,m3_gateway_put_body_v1_t *put) {
    const int owner=owner_status(handoff);
    if(owner!=SALTS_OK) return owner;
    if(!out) return SALTS_EINVAL;
    sync_mutex_lock(&handoff->mutex);
    int status=handoff->sealed ? SALTS_ECANCELED : SALTS_ENOENT;
    if(handoff->state==M3_GATEWAY_MESH_READ_QUEUED && handoff->is_put==(put!=NULL))
        status=wait_status(handoff,handoff->deadline_ms,monotonic_ms());
    if(status==SALTS_OK) {
        handoff->state=M3_GATEWAY_MESH_READ_CLAIMED;
        if(put) {
            *put=handoff->put;
            handoff->put=(m3_gateway_put_body_v1_t){0};
        }
        *out=(m3_gateway_mesh_read_work_v1_t){
            .ticket={handoff,handoff->owner_generation,handoff->generation},
            .name=handoff->name,.deadline_ms=handoff->deadline_ms,.max_bytes=handoff->max_bytes};
    }
    sync_mutex_unlock(&handoff->mutex);
    return status;
}

int m3_gateway_mesh_read_claim_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out) {
    return claim_work(handoff,out,NULL);
}

int m3_gateway_mesh_put_claim_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out,m3_gateway_put_body_v1_t *body) {
    return body ? claim_work(handoff,out,body) : SALTS_EINVAL;
}

static bool has_claim(const m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket) {
    return ticket.handoff==handoff && ticket.owner_generation==handoff->owner_generation &&
        ticket.generation==handoff->generation &&
        (handoff->state==M3_GATEWAY_MESH_READ_CLAIMED || handoff->state==M3_GATEWAY_MESH_READ_ABANDONED);
}

int m3_gateway_mesh_read_cancel_requested_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,bool *out) {
    const int owner=owner_status(handoff);
    if(owner!=SALTS_OK) return owner;
    if(!out) return SALTS_EINVAL;
    sync_mutex_lock(&handoff->mutex);
    const bool claimed=has_claim(handoff,ticket);
    if(claimed)
        *out=handoff->state==M3_GATEWAY_MESH_READ_ABANDONED ||
            wait_status(handoff,handoff->deadline_ms,monotonic_ms())!=SALTS_OK;
    sync_mutex_unlock(&handoff->mutex);
    return claimed ? SALTS_OK : SALTS_ENOENT;
}

static int complete_work(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,m3_gateway_read_result_v1_t *reply,unsigned put_status) {
    const int owner=owner_status(handoff);
    if(owner!=SALTS_OK) return owner;
    sync_mutex_lock(&handoff->mutex);
    int status=SALTS_ENOENT;
    if(has_claim(handoff,ticket) && handoff->is_put==(reply==NULL)) {
        if(handoff->state==M3_GATEWAY_MESH_READ_ABANDONED) {
            handoff->state=M3_GATEWAY_MESH_READ_EMPTY;
            status=SALTS_ECANCELED;
        } else if(reply && reply->snapshot.size>handoff->max_bytes) {
            status=SALTS_EMSGSIZE;
        } else {
            if(reply) {
                handoff->reply=*reply;
                *reply=(m3_gateway_read_result_v1_t){0};
            } else handoff->put_status=put_status;
            handoff->state=M3_GATEWAY_MESH_READ_REPLIED;
            sync_cond_signal(&handoff->changed);
            status=SALTS_OK;
        }
    }
    sync_mutex_unlock(&handoff->mutex);
    return status;
}

int m3_gateway_mesh_read_complete_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,m3_gateway_read_result_v1_t *reply) {
    if(!reply || reply->result==M3_OBJECT_TRANSFER_BUSY) return SALTS_EINVAL;
    const m3_object_snapshot_v1_t *snapshot=&reply->snapshot;
    if(reply->result==M3_OBJECT_TRANSFER_OK ?
        (!snapshot->initialized || (snapshot->size && !snapshot->bytes)) :
        (snapshot->initialized || snapshot->bytes || snapshot->size))
        return SALTS_EINVAL;
    return complete_work(handoff,ticket,reply,0u);
}

int m3_gateway_mesh_put_complete_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,unsigned http_status) {
    return complete_work(handoff,ticket,NULL,http_status);
}
