#include "m3_gateway_chttp.h"
#include "m3_namespace_raft_adapter.h"

#include <stdlib.h>
#include <string.h>

static unsigned storage_status(m3_chunk_store_result_t result) {
    if(result==M3_CHUNK_STORE_DIGEST_MISMATCH) return 400u;
    if(result==M3_CHUNK_STORE_CORRUPT) return 500u;
    return 503u;
}

static unsigned propose_object(m3_gateway_chttp_v1_t *owner,
    const m3_gateway_mesh_read_work_v1_t *work,const m3_gateway_put_body_v1_t *body,
    tr_raft_operation_status_t *receipt) {
    m3_namespace_raft_adapter_v1_t *adapter=owner->config.raft_writer;
    const m3_namespace_local_store_v1_t *store=m3_namespace_raft_wal_store_v1(adapter);
    tr_raft_service_status_t service;
    if(!store || tr_raft_service_status(m3_namespace_raft_adapter_service_v1(adapter),&service)!=SALTS_OK ||
       service.core.role!=TR_RAFT_LEADER || service.faulted || service.backup_prepared)
        return 503u;
    const m3_namespace_lookup_request_v1_t *name=&work->name;
    if(name->bucket_size>store->max_bucket_bytes || name->object_key_size>store->max_object_key_bytes)
        return 400u;
    m3_chunk_store_v1_t *cas=owner->config.cas;
    const size_t chunk_bytes=cas->max_chunk_bytes<work->max_bytes ? (size_t)cas->max_chunk_bytes : work->max_bytes;
    const size_t size=(size_t)body->expected.size;
    const size_t chunks=size ? 1u+(size-1u)/chunk_bytes : 0u;
    const size_t manifest_size=m3_object_manifest_encoded_size_v2(chunks,0u);
    size_t frame_size;
    if(!manifest_size || m3_namespace_raft_frame_size_v1(name->bucket_size,name->object_key_size,
        manifest_size,&frame_size)!=SALTS_OK) return 413u;

    m3_chunk_cid_v1_t manifest={0};
    m3_chunk_store_result_t storage=m3_object_prepare_local_v1(cas,&body->expected,body->bytes,size,
        work->max_bytes,chunk_bytes,NULL,&manifest);
    if(storage!=M3_CHUNK_STORE_OK) return storage_status(storage);
    uint8_t encoded[M3_NAMESPACE_RAFT_COMMAND_MAX_BYTES];
    size_t read=0u;
    if(manifest.size!=manifest_size || manifest.size>sizeof(encoded)) return 500u;
    storage=m3_chunk_store_read_range_v1(cas,&manifest,0u,manifest_size,encoded,&read);
    if(storage!=M3_CHUNK_STORE_OK) return storage_status(storage);
    if(read!=manifest_size) return 500u;
    bool cancelled=false;
    if(m3_gateway_mesh_read_cancel_requested_v1(&owner->read_handoff,work->ticket,&cancelled)!=SALTS_OK ||
       cancelled) return 503u;
    m3_namespace_raft_command_v1_t command={.type=M3_NAMESPACE_RAFT_COMMAND_PUT,
        .bucket=name->bucket,.bucket_size=name->bucket_size,
        .object_key=name->object_key,.object_key_size=name->object_key_size,
        .manifest_bytes=encoded,.manifest_size=read};
    memcpy(command.tenant_id,name->tenant_id,sizeof(command.tenant_id));
    /* Raft identifies the exact proposal by its returned (term,index).
     * The nonzero command ID distinguishes namespace entries from membership. */
    if(m3_namespace_raft_propose_v1(adapter,work->ticket.generation,&command,receipt)!=SALTS_OK)
        return 503u;
    return 0u;
}

int m3_gateway_chttp_poll_raft_put_v1(m3_gateway_chttp_v1_t *owner) {
    if(!owner || !owner->config.raft_writer) return SALTS_EINVAL;
    m3_gateway_mesh_read_v1_t *handoff=&owner->read_handoff;
    const int affinity=sync_thread_affine_check(&handoff->owner,handoff);
    if(affinity!=SALTS_OK) return affinity;
    tr_raft_operation_status_t receipt={0};
    unsigned http_status=0u;
    if(!owner->put_ticket.generation) {
        m3_gateway_mesh_read_work_v1_t work;
        m3_gateway_put_body_v1_t body;
        const int claim=m3_gateway_mesh_put_claim_v1(handoff,&work,&body);
        if(claim!=SALTS_OK) return claim;
        owner->put_ticket=work.ticket;
        http_status=propose_object(owner,&work,&body,&receipt);
        free(body.bytes);
        owner->put_term=receipt.term;
        owner->put_index=receipt.index;
    } else {
        bool cancelled=false;
        const int status=m3_gateway_mesh_read_cancel_requested_v1(handoff,owner->put_ticket,&cancelled);
        if(status!=SALTS_OK) return status;
        tr_raft_service_t *service=m3_namespace_raft_adapter_service_v1(owner->config.raft_writer);
        tr_raft_service_status_t status_now;
        if(cancelled || tr_raft_service_status(service,&status_now)!=SALTS_OK || status_now.faulted ||
           tr_raft_service_operation_status(service,owner->put_term,owner->put_index,&receipt)!=SALTS_OK)
            http_status=503u;
    }
    if(!http_status) {
        if(receipt.state==TR_RAFT_OPERATION_PENDING || receipt.state==TR_RAFT_OPERATION_COMMITTED)
            return SALTS_EBUSY;
        http_status=receipt.state==TR_RAFT_OPERATION_APPLIED ? 200u : 503u;
    }
    const int result=m3_gateway_mesh_put_complete_v1(handoff,owner->put_ticket,http_status);
    owner->put_ticket=(m3_gateway_mesh_read_ticket_v1_t){0};
    owner->put_term=owner->put_index=0u;
    return result;
}
