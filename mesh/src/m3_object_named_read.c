#include "m3_object_named_read.h"

m3_namespace_lookup_result_t m3_object_named_read_start_v1(m3_object_named_read_v1_t *read,
    m3_object_pull_client_registry_v1_t *clients,m3_chunk_store_v1_t *destination,
    const m3_namespace_lookup_adapter_v1_t *adapter,const m3_namespace_lookup_request_v1_t *name,
    size_t max_bytes,uint64_t deadline_ms) {
    if(!read || read->clients || read->pull.registry || !clients || !clients->slots)
        return M3_NAMESPACE_LOOKUP_INVALID_ARG;
    const m3_namespace_lookup_result_t result=m3_object_transfer_start_named_v1(&read->transfer,
        destination,adapter,name,max_bytes,deadline_ms);
    if(result==M3_NAMESPACE_LOOKUP_OK) {
        read->clients=clients;
        read->destination=destination;
    }
    return result;
}

int m3_object_named_read_start_pull_v1(m3_object_named_read_v1_t *read,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket,const mesh_stream_transport_config_v1_t *stream,
    uint64_t deadline_ms) {
    if(!read || !read->clients) return MESH_ERR_INVALID_ARG;
    if(read->pull.registry) return MESH_ERR_BUSY;
    return m3_object_pull_client_registry_start_v1(read->clients,&read->transfer,read->destination,
        data_claim,request,ticket,stream,deadline_ms,&read->pull);
}

static int settle_pull(m3_object_named_read_v1_t *read,int cancel) {
    if(!read->pull.registry) return MESH_OK;
    m3_object_pull_client_info_v1_t child;
    int result=m3_object_pull_client_registry_query_v1(read->clients,read->pull,&child);
    if(result!=MESH_OK) return result;
    if(child.state!=M3_OBJECT_PULL_DONE) {
        return cancel ? m3_object_pull_client_registry_cancel_v1(read->clients,read->pull) :
            MESH_ERR_BUSY;
    }
    result=m3_object_pull_client_registry_release_v1(read->clients,read->pull);
    if(result==MESH_OK) read->pull=(m3_object_pull_client_handle_v1_t){0};
    return result;
}

int m3_object_named_read_progress_v1(m3_object_named_read_v1_t *read,
    m3_object_transfer_result_t *out) {
    if(!read || !read->clients || !out) return MESH_ERR_INVALID_ARG;
    const int result=settle_pull(read,0);
    if(result!=MESH_OK && result!=MESH_ERR_BUSY) return result;
    *out=result==MESH_ERR_BUSY ? M3_OBJECT_TRANSFER_BUSY :
        m3_object_transfer_progress_v1(&read->transfer);
    return MESH_OK;
}

int m3_object_named_read_cancel_v1(m3_object_named_read_v1_t *read) {
    if(!read || !read->clients) return MESH_ERR_INVALID_ARG;
    const int status=settle_pull(read,1);
    if(status!=MESH_OK) return status;
    switch(m3_object_transfer_cancel_v1(&read->transfer)) {
    case M3_OBJECT_TRANSFER_CANCELLED: return MESH_OK;
    case M3_OBJECT_TRANSFER_BUSY: return MESH_ERR_BUSY;
    default: return MESH_ERR_CONFLICT;
    }
}

m3_object_transfer_result_t m3_object_named_read_take_v1(m3_object_named_read_v1_t *read,
    m3_object_snapshot_v1_t *out) {
    if(!read || !read->clients || !out) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(read->pull.registry) return M3_OBJECT_TRANSFER_BUSY;
    return m3_object_transfer_take_v1(&read->transfer,out);
}

m3_object_transfer_result_t m3_object_named_read_destroy_v1(m3_object_named_read_v1_t *read) {
    if(!read) return M3_OBJECT_TRANSFER_INVALID_ARG;
    if(read->pull.registry) return M3_OBJECT_TRANSFER_BUSY;
    const m3_object_transfer_result_t result=m3_object_transfer_destroy_v1(&read->transfer);
    if(result==M3_OBJECT_TRANSFER_OK) *read=(m3_object_named_read_v1_t){0};
    return result;
}
