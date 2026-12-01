#include "m3_gateway_mesh_read.h"

#include <core/clock.h>
#include <errno.h>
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

int m3_gateway_mesh_read_wait_v1(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    m3_gateway_read_result_v1_t *out) {
    if(!handoff || !handoff->owner_generation || handoff->owner.thread==sync_thread_current_token() ||
       !name || !name->bucket || !name->object_key || !name->bucket_size || !name->object_key_size ||
       name->bucket_size>sizeof(handoff->names) ||
       name->object_key_size>sizeof(handoff->names)-name->bucket_size ||
       name->require_linearizable!=1u || !max_bytes || max_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES ||
       !out || out->snapshot.initialized || out->snapshot.bytes)
        return SALTS_EINVAL;

    sync_mutex_lock(&handoff->mutex);
    int status=wait_status(handoff,deadline_ms,monotonic_ms());
    if(status==SALTS_OK && handoff->state!=M3_GATEWAY_MESH_READ_EMPTY) status=SALTS_EBUSY;
    if(status==SALTS_OK && handoff->generation==UINT64_MAX) status=SALTS_ENOBUFS;
    if(status!=SALTS_OK) {
        sync_mutex_unlock(&handoff->mutex);
        return status;
    }
    ++handoff->generation;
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
    }
    handoff->state=handoff->state==M3_GATEWAY_MESH_READ_CLAIMED ?
        M3_GATEWAY_MESH_READ_ABANDONED : M3_GATEWAY_MESH_READ_EMPTY;
    sync_mutex_unlock(&handoff->mutex);
    if(status==SALTS_OK) *out=reply;
    else m3_object_snapshot_destroy_v1(&reply.snapshot);
    return status;
}

int m3_gateway_mesh_read_claim_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out) {
    const int owner=owner_status(handoff);
    if(owner!=SALTS_OK) return owner;
    if(!out) return SALTS_EINVAL;
    sync_mutex_lock(&handoff->mutex);
    int status=handoff->sealed ? SALTS_ECANCELED : SALTS_ENOENT;
    if(handoff->state==M3_GATEWAY_MESH_READ_QUEUED)
        status=wait_status(handoff,handoff->deadline_ms,monotonic_ms());
    if(status==SALTS_OK) {
        handoff->state=M3_GATEWAY_MESH_READ_CLAIMED;
        *out=(m3_gateway_mesh_read_work_v1_t){
            .ticket={handoff,handoff->owner_generation,handoff->generation},
            .name=handoff->name,.deadline_ms=handoff->deadline_ms,.max_bytes=handoff->max_bytes};
    }
    sync_mutex_unlock(&handoff->mutex);
    return status;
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

int m3_gateway_mesh_read_complete_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,m3_gateway_read_result_v1_t *reply) {
    const int owner=owner_status(handoff);
    if(owner!=SALTS_OK) return owner;
    if(!reply || reply->result==M3_OBJECT_TRANSFER_BUSY) return SALTS_EINVAL;
    const m3_object_snapshot_v1_t *snapshot=&reply->snapshot;
    if(reply->result==M3_OBJECT_TRANSFER_OK ?
        (!snapshot->initialized || (snapshot->size && !snapshot->bytes)) :
        (snapshot->initialized || snapshot->bytes || snapshot->size))
        return SALTS_EINVAL;
    sync_mutex_lock(&handoff->mutex);
    int status=SALTS_ENOENT;
    if(has_claim(handoff,ticket)) {
        if(handoff->state==M3_GATEWAY_MESH_READ_ABANDONED) {
            handoff->state=M3_GATEWAY_MESH_READ_EMPTY;
            status=SALTS_ECANCELED;
        } else if(snapshot->size>handoff->max_bytes) {
            status=SALTS_EMSGSIZE;
        } else {
            handoff->reply=*reply;
            *reply=(m3_gateway_read_result_v1_t){0};
            handoff->state=M3_GATEWAY_MESH_READ_REPLIED;
            sync_cond_signal(&handoff->changed);
            status=SALTS_OK;
        }
    }
    sync_mutex_unlock(&handoff->mutex);
    return status;
}
