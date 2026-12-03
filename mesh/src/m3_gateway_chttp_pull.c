#include "m3_gateway_chttp_pull.h"

static int admit_missing(m3_gateway_mesh_read_v1_t *handoff,m3_gateway_chttp_pull_reader_v1_t *reader) {
    m3_object_transfer_v1_t *task=&reader->read.transfer;
    const m3_chunk_cid_v1_t cid=task->pending_cid;
    m3_gateway_pull_plan_v1_t plan={0};
    int result=reader->select(reader->context,&reader->work,&cid,&plan);
    if(result==MESH_ERR_BUSY) return SALTS_EBUSY;
    if(result==MESH_OK) {
        /* Selection may take time while the HTTP worker expires. */
        bool cancelled=false;
        const int checked=m3_gateway_mesh_read_cancel_requested_v1(handoff,reader->work.ticket,&cancelled);
        if(checked!=SALTS_OK) return checked;
        if(cancelled) return SALTS_EBUSY;
        result=m3_object_named_read_start_pull_v1(&reader->read,&plan.data_claim,
            &plan.request,&plan.ticket,&plan.stream,plan.deadline_ms);
        if(result==MESH_OK) return SALTS_EBUSY;
    }
    /* Registry capacity and malformed plans can fail before it changes the
     * task. Record the failure against the original CID exactly once. */
    if(task->state==M3_OBJECT_TRANSFER_NEED_REQUEST)
        (void)m3_object_transfer_admit_v1(task,&cid,result);
    return SALTS_OK;
}

int m3_gateway_chttp_poll_pull_read_v1(m3_gateway_chttp_v1_t *gateway,
    m3_gateway_chttp_pull_reader_v1_t *reader) {
    if(!gateway || !reader || !gateway->read_handoff.owner_generation) return SALTS_EINVAL;
    m3_gateway_mesh_read_v1_t *handoff=&gateway->read_handoff;
    const int affinity=sync_thread_affine_check(&handoff->owner,handoff);
    if(affinity!=SALTS_OK) return affinity;
    m3_object_named_read_v1_t *read=&reader->read;
    m3_gateway_read_result_v1_t reply={0};
    if(!reader->work.ticket.generation) {
        if(!reader->lookup.start || !reader->destination || !reader->destination->open ||
           !reader->clients || !reader->clients->slots || !reader->select) return SALTS_EINVAL;
        const int claim=m3_gateway_mesh_read_claim_v1(handoff,&reader->work);
        if(claim!=SALTS_OK) return claim;
        reply.lookup_result=m3_object_named_read_start_v1(read,reader->clients,reader->destination,
            &reader->lookup,&reader->work.name,reader->work.max_bytes,reader->work.deadline_ms);
        if(reply.lookup_result!=M3_NAMESPACE_LOOKUP_OK) reply.result=M3_OBJECT_TRANSFER_LOOKUP_FAILED;
    }
    if(read->clients) {
        bool cancelled=false;
        const int checked=m3_gateway_mesh_read_cancel_requested_v1(handoff,reader->work.ticket,&cancelled);
        if(checked!=SALTS_OK) return checked;
        if(cancelled) {
            const int result=m3_object_named_read_cancel_v1(read);
            if(result==MESH_ERR_BUSY) return SALTS_EBUSY;
            if(result!=MESH_OK && result!=MESH_ERR_CONFLICT) return SALTS_EPROTO;
            reply.result=M3_OBJECT_TRANSFER_CANCELLED;
        } else {
            if(m3_object_named_read_progress_v1(read,&reply.result)!=MESH_OK) return SALTS_EPROTO;
            if(reply.result==M3_OBJECT_TRANSFER_BUSY && read->transfer.state==M3_OBJECT_TRANSFER_NEED_REQUEST) {
                const int admitted=admit_missing(handoff,reader);
                if(admitted!=SALTS_OK) return admitted;
                reply.result=read->transfer.result;
            }
            if(reply.result==M3_OBJECT_TRANSFER_BUSY) return SALTS_EBUSY;
            if(reply.result==M3_OBJECT_TRANSFER_OK) reply.result=m3_object_named_read_take_v1(read,&reply.snapshot);
        }
        reply.lookup_result=read->transfer.lookup_result;
        reply.snapshot_result=read->transfer.snapshot_result;
        reply.storage_result=read->transfer.storage_result;
    }
    if(m3_object_named_read_destroy_v1(read)!=M3_OBJECT_TRANSFER_OK) return SALTS_EPROTO;
    const int result=m3_gateway_mesh_read_complete_v1(handoff,reader->work.ticket,&reply);
    m3_object_snapshot_destroy_v1(&reply.snapshot);
    reader->work=(m3_gateway_mesh_read_work_v1_t){0};
    return result;
}
