#include "m3_chunk_stream.h"
#include <turbo_mesh.h>
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

int m3_chunk_stream_cancel_result_v1(uint16_t reason) {
    switch(reason) {
    case M3_CHUNK_CANCEL_SOURCE_NOT_FOUND: return MESH_ERR_NOT_FOUND;
    case M3_CHUNK_CANCEL_SOURCE_INTEGRITY: return MESH_ERR_CONFLICT;
    case M3_CHUNK_CANCEL_SOURCE_CAPACITY: return MESH_ERR_RESOURCE_EXHAUSTED;
    case M3_CHUNK_CANCEL_SOURCE_IO: return MESH_ERR_NETWORK;
    case M3_CHUNK_CANCEL_SOURCE_UNKNOWN_COMMIT: return MESH_ERR_UNKNOWN_COMMIT;
    default: return MESH_ERR_CLOSED;
    }
}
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
static int import_current(mesh_service_authority_v1_t *authority,const mesh_service_claim_v1_t *claim,
    uint64_t generation,uint64_t deadline_ms) {
    uint64_t now=monotonic_ms();
    if(!now) return MESH_ERR_NETWORK;
    if(now>=deadline_ms) return MESH_ERR_TIMEOUT;
    if(mesh_service_authority_authorize_v1(authority,claim)!=generation) return MESH_ERR_UNAUTHORIZED;
    return MESH_OK;
}
int m3_chunk_stream_import_init_v1(m3_chunk_stream_import_v1_t *a,
    m3_chunk_store_v1_t *store,mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim,uint64_t grant_generation,uint64_t deadline_ms,
    const m3_chunk_cid_v1_t *cid,size_t max_bytes,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation) {
    if(!a || a->store || !store || !store->open || !authority || !claim || !grant_generation ||
       !valid_cid(cid) || !config || !admission_generation) return MESH_ERR_INVALID_ARG;
    int current=import_current(authority,claim,grant_generation,deadline_ms);
    if(current!=MESH_OK) return current;
    if(cid->size>max_bytes || cid->size>store->max_chunk_bytes) return MESH_ERR_RESOURCE_EXHAUSTED;
    mesh_service_scope_v1_t expected=claim->service;
    int rc=m3_chunk_stream_scope_v1(&expected,cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&claim->service,&expected)) return MESH_ERR_UNAUTHORIZED;
    mesh_stream_transport_config_v1_t transport=*config;
    transport.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    transport.receiver.allow_unknown_total_size=0u;
    transport.receiver.max_total_size=cid->size;
    uint8_t *bytes=malloc((size_t)cid->size);
    if(!bytes) return MESH_ERR_NO_MEMORY;
    *a=(m3_chunk_stream_import_v1_t){.store=store,.authority=authority,.claim=*claim,.cid=*cid,
        .config=transport,.admission_generation=admission_generation,.grant_generation=grant_generation,
        .deadline_ms=deadline_ms,.bytes=bytes};
    return MESH_OK;
}
static int reject(m3_chunk_stream_import_v1_t *a,int rc) {
    a->state=M3_CHUNK_STREAM_FAILED;
    return rc;
}
static int consume(void *context,const mesh_stream_receive_event_v1_t *event) {
    m3_chunk_stream_import_v1_t *a=context;
    if(a->sealed && event->frame.type!=MESH_STREAM_FRAME_CANCEL)
        return reject(a,MESH_ERR_CLOSED);
    int current=import_current(a->authority,&a->claim,a->grant_generation,a->deadline_ms);
    if(current!=MESH_OK) return reject(a,current);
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
        if(a->storage_result==M3_CHUNK_STORE_OK) {
            a->committed_at_ms=realtime_ms();
            a->state=M3_CHUNK_STREAM_COMMITTED;
            return MESH_OK;
        }
        if(a->storage_result==M3_CHUNK_STORE_COMMIT_UNKNOWN)
            return reject(a,MESH_ERR_UNKNOWN_COMMIT);
        if(a->storage_result==M3_CHUNK_STORE_DIGEST_MISMATCH || a->storage_result==M3_CHUNK_STORE_CORRUPT)
            return reject(a,MESH_ERR_CONFLICT);
        if(a->storage_result==M3_CHUNK_STORE_RESOURCE_EXHAUSTED)
            return reject(a,MESH_ERR_RESOURCE_EXHAUSTED);
        return reject(a,MESH_ERR_NETWORK);
    case MESH_STREAM_FRAME_CANCEL:
        a->cancel_reason=event->reason_code;
        a->state=M3_CHUNK_STREAM_CANCELLED;
        return MESH_OK;
    default:
        return reject(a,MESH_ERR_INVALID_ARG);
    }
}
int m3_chunk_stream_receipt_request_id_v1(const mesh_stream_bind_claims_v1_t *claims,uuid_t out) {
    mesh_service_claim_v1_t claim;
    if(!out || !mesh_stream_bind_service_claim_v1(claims,&claim)) return MESH_ERR_INVALID_ARG;
    static const uint8_t domain[]="M3-CHUNK-RECEIPT-REQUEST-v1";
    uint8_t bytes[sizeof(domain)-1u+5u*32u+MESH_SERVICE_SCOPE_WIRE_SIZE+MESH_STREAM_ID_SIZE+16u];
    size_t n=sizeof(domain)-1u;
    memcpy(bytes,domain,n);
    memcpy(bytes+n,claim.mesh_id_hash,32u); n+=32u;
    memcpy(bytes+n,claim.initiator_node_id,32u); n+=32u;
    memcpy(bytes+n,claim.initiator_principal_key,32u); n+=32u;
    memcpy(bytes+n,claim.responder_node_id,32u); n+=32u;
    memcpy(bytes+n,claim.responder_principal_key,32u); n+=32u;
    if(!mesh_service_scope_encode_v1(&claim.service,bytes+n)) return MESH_ERR_INVALID_ARG;
    n+=MESH_SERVICE_SCOPE_WIRE_SIZE;
    memcpy(bytes+n,claims->stream_id,MESH_STREAM_ID_SIZE); n+=MESH_STREAM_ID_SIZE;
    for(size_t i=0;i<8u;++i) bytes[n++]=(uint8_t)(claims->stream_epoch>>(56u-8u*i));
    for(size_t i=0;i<8u;++i) bytes[n++]=(uint8_t)(claims->admission_generation>>(56u-8u*i));
    m3_chunk_cid_v1_t digest;
    if(m3_chunk_cid_calculate_v1(bytes,n,&digest)!=M3_CHUNK_STORE_OK) return MESH_ERR_NETWORK;
    memcpy(out,digest.digest,sizeof(uuid_t));
    /* UUIDv8 custom application identifier in canonical byte order. */
    out[6]=(uint8_t)((out[6]&0x0fu)|0x80u);
    out[8]=(uint8_t)((out[8]&0x3fu)|0x80u);
    return MESH_OK;
}
int m3_chunk_stream_import_receipt_v1(const m3_chunk_stream_import_v1_t *a,
    const uint8_t principal_private_key[32],m3_chunk_receipt_v1_t *out) {
    if(!a || !a->store || !principal_private_key || !out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(a->state==M3_CHUNK_STREAM_CANCELLED || a->state==M3_CHUNK_STREAM_FAILED) return MESH_ERR_CLOSED;
    if(a->state!=M3_CHUNK_STREAM_COMMITTED) return MESH_ERR_BUSY;
    if(!a->committed_at_ms) return MESH_ERR_NETWORK;
    uint8_t key[32];
    if(mesh_mgmt_ed25519_public_from_private(principal_private_key,key)!=MESH_MGMT_CRYPTO_OK)
        return MESH_ERR_NETWORK;
    if(!mesh_mgmt_crypto_equal_32(key,a->claim.responder_principal_key)) return MESH_ERR_UNAUTHORIZED;
    m3_chunk_receipt_v1_t receipt={.cid=a->cid,.issued_at_ms=a->committed_at_ms};
    memcpy(receipt.store_node_id,a->claim.responder_node_id,32u);
    memcpy(receipt.request_id,a->receipt_request_id,sizeof(receipt.request_id));
    if(m3_chunk_receipt_sign_v1(principal_private_key,&receipt)!=M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_NETWORK;
    *out=receipt;
    return MESH_OK;
}
int m3_chunk_stream_select_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    m3_chunk_stream_import_v1_t *a=context;
    if(!a || !a->store || !claims || !config || !event || !event_context) return MESH_ERR_INVALID_ARG;
    mesh_service_claim_v1_t actual;
    if(!mesh_stream_bind_service_claim_v1(claims,&actual)) return MESH_ERR_INVALID_ARG;
    if(a->sealed) return MESH_ERR_CLOSED;
    if(!mesh_service_claim_equal_v1(&a->claim,&actual) ||
       memcmp(a->config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE) ||
       a->config.receiver.stream_epoch!=claims->stream_epoch ||
       a->admission_generation!=claims->admission_generation) return MESH_ERR_UNAUTHORIZED;
    if(a->claimed) return MESH_ERR_ALREADY_EXISTS;
    int rc=import_current(a->authority,&a->claim,a->grant_generation,a->deadline_ms);
    if(rc!=MESH_OK) return rc;
    rc=m3_chunk_stream_receipt_request_id_v1(claims,a->receipt_request_id);
    if(rc!=MESH_OK) return rc;
    a->claimed=1u;
    *config=a->config; *event=consume; *event_context=a;
    return MESH_OK;
}
void m3_chunk_stream_import_destroy_v1(m3_chunk_stream_import_v1_t *a) {
    free(a->bytes); memset(a,0,sizeof(*a));
}

int m3_chunk_stream_receipt_claim_v1(const mesh_stream_bind_claims_v1_t *original,
    const m3_chunk_cid_v1_t *cid,mesh_service_claim_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    mesh_service_claim_v1_t claim;
    if(!mesh_stream_bind_service_claim_v1(original,&claim)) return MESH_ERR_INVALID_ARG;
    mesh_service_scope_v1_t scope=claim.service;
    int rc=m3_chunk_stream_scope_v1(&scope,cid);
    if(rc!=MESH_OK) return rc;
    if(!mesh_service_scope_equal_v1(&scope,&claim.service)) return MESH_ERR_UNAUTHORIZED;
    uuid_t request_id;
    rc=m3_chunk_stream_receipt_request_id_v1(original,request_id);
    if(rc!=MESH_OK) return rc;
    static const uint8_t domain[]="M3-CHUNK-RECEIPT-DELIVERY-v1";
    uint8_t bytes[sizeof(domain)-1u+sizeof(uuid_t)];
    memcpy(bytes,domain,sizeof(domain)-1u);
    memcpy(bytes+sizeof(domain)-1u,request_id,sizeof(uuid_t));
    m3_chunk_cid_v1_t digest;
    if(m3_chunk_cid_calculate_v1(bytes,sizeof(bytes),&digest)!=M3_CHUNK_STORE_OK)
        return MESH_ERR_NETWORK;
    scope.capabilities=M3_CHUNK_STREAM_RECEIPT_CAPABILITY;
    memcpy(scope.resource_digest,digest.digest,32u);
    mesh_service_claim_v1_t reverse={.service=scope};
    memcpy(reverse.mesh_id_hash,claim.mesh_id_hash,32u);
    memcpy(reverse.initiator_node_id,claim.responder_node_id,32u);
    memcpy(reverse.initiator_principal_key,claim.responder_principal_key,32u);
    memcpy(reverse.responder_node_id,claim.initiator_node_id,32u);
    memcpy(reverse.responder_principal_key,claim.initiator_principal_key,32u);
    *out=reverse;
    return MESH_OK;
}
int m3_chunk_stream_receipt_receiver_init_v1(m3_chunk_stream_receipt_receiver_v1_t *r,
    const mesh_stream_bind_claims_v1_t *original,const m3_chunk_cid_v1_t *cid,
    const mesh_stream_transport_config_v1_t *config,uint64_t admission_generation,uint64_t max_age_ms) {
    if(!r || !config || !admission_generation || !max_age_ms) return MESH_ERR_INVALID_ARG;
    m3_chunk_stream_receipt_receiver_v1_t next={0};
    int rc=m3_chunk_stream_receipt_claim_v1(original,cid,&next.claim);
    if(rc!=MESH_OK) return rc;
    rc=m3_chunk_stream_receipt_request_id_v1(original,next.request_id);
    if(rc!=MESH_OK) return rc;
    next.cid=*cid; next.config=*config;
    next.config.receiver.allowed_class_mask=MESH_STREAM_CLASS_BLOB_MASK;
    next.config.receiver.allow_unknown_total_size=0u;
    next.config.receiver.max_total_size=M3_CHUNK_RECEIPT_ENCODED_SIZE;
    next.admission_generation=admission_generation; next.max_age_ms=max_age_ms;
    *r=next;
    return MESH_OK;
}
static int receipt_fail(m3_chunk_stream_receipt_receiver_v1_t *r,m3_chunk_receipt_result_t result) {
    r->state=M3_CHUNK_RECEIPT_FAILED; r->result=result;
    return MESH_ERR_UNAUTHORIZED;
}
static int consume_receipt(void *context,const mesh_stream_receive_event_v1_t *event) {
    m3_chunk_stream_receipt_receiver_v1_t *r=context;
    switch(event->frame.type) {
    case MESH_STREAM_FRAME_OPEN:
        if(r->state!=M3_CHUNK_RECEIPT_AWAIT_OPEN ||
           event->open.stream_class!=MESH_STREAM_CLASS_BLOB || !event->open.total_size_known ||
           event->open.total_size!=sizeof(r->bytes) ||
           event->open.content_type_len!=sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u ||
           memcmp(event->open.content_type,M3_CHUNK_STREAM_CONTENT_TYPE,sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u))
            return receipt_fail(r,M3_CHUNK_RECEIPT_CORRUPT);
        r->state=M3_CHUNK_RECEIPT_RECEIVING;
        return MESH_OK;
    case MESH_STREAM_FRAME_DATA:
        if(r->state!=M3_CHUNK_RECEIPT_RECEIVING || event->frame.payload_len>sizeof(r->bytes)-r->received)
            return receipt_fail(r,M3_CHUNK_RECEIPT_CORRUPT);
        if(event->frame.payload_len) memcpy(r->bytes+r->received,event->frame.payload,event->frame.payload_len);
        r->received+=event->frame.payload_len;
        if(event->frame.flags&MESH_STREAM_FLAG_END_STREAM) {
            if(r->received!=sizeof(r->bytes)) return receipt_fail(r,M3_CHUNK_RECEIPT_CORRUPT);
            r->state=M3_CHUNK_RECEIPT_END;
        }
        return MESH_OK;
    case MESH_STREAM_FRAME_CLOSE: {
        if(r->state!=M3_CHUNK_RECEIPT_END || event->reason_code)
            return receipt_fail(r,M3_CHUNK_RECEIPT_CORRUPT);
        m3_chunk_receipt_v1_t receipt;
        m3_chunk_receipt_result_t rc=m3_chunk_receipt_decode_v1(r->bytes,r->received,&receipt);
        if(rc==M3_CHUNK_RECEIPT_OK)
            rc=m3_chunk_receipt_verify_v1(r->claim.initiator_principal_key,&receipt);
        if(rc==M3_CHUNK_RECEIPT_OK)
            rc=m3_chunk_receipt_check_binding_v1(&receipt,r->claim.initiator_node_id,
                &r->cid,r->request_id,realtime_ms(),r->max_age_ms);
        if(rc!=M3_CHUNK_RECEIPT_OK) return receipt_fail(r,rc);
        r->receipt=receipt; r->result=M3_CHUNK_RECEIPT_OK;
        r->state=M3_CHUNK_RECEIPT_VERIFIED;
        return MESH_OK;
    }
    case MESH_STREAM_FRAME_CANCEL:
        r->state=M3_CHUNK_RECEIPT_CANCELLED;
        return MESH_OK;
    default:
        return receipt_fail(r,M3_CHUNK_RECEIPT_CORRUPT);
    }
}
int m3_chunk_stream_select_receipt_receiver_v1(void *context,const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config,mesh_stream_transport_event_fn *event,void **event_context) {
    m3_chunk_stream_receipt_receiver_v1_t *r=context;
    mesh_service_claim_v1_t actual;
    if(!r || !config || !event || !event_context ||
       !mesh_stream_bind_service_claim_v1(claims,&actual)) return MESH_ERR_INVALID_ARG;
    const mesh_service_claim_v1_t *expected=&r->claim;
    if(!mesh_service_claim_equal_v1(&actual,expected) ||
       memcmp(r->config.receiver.stream_id,claims->stream_id,MESH_STREAM_ID_SIZE) ||
       r->config.receiver.stream_epoch!=claims->stream_epoch ||
       r->admission_generation!=claims->admission_generation) return MESH_ERR_UNAUTHORIZED;
    if(r->claimed) return MESH_ERR_ALREADY_EXISTS;
    r->claimed=1u;
    *config=r->config; *event=consume_receipt; *event_context=r;
    return MESH_OK;
}
int m3_chunk_stream_received_receipt_v1(const m3_chunk_stream_receipt_receiver_v1_t *r,
    m3_chunk_receipt_v1_t *out) {
    if(!r || !out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(r->state==M3_CHUNK_RECEIPT_FAILED || r->state==M3_CHUNK_RECEIPT_CANCELLED) return MESH_ERR_CLOSED;
    if(r->state!=M3_CHUNK_RECEIPT_VERIFIED) return MESH_ERR_BUSY;
    *out=r->receipt;
    return MESH_OK;
}

int m3_chunk_stream_received_placement_v1(const m3_chunk_stream_receipt_receiver_v1_t *receiver,
    const m3_object_manifest_v2_t *manifest, size_t chunk_index,
    const uint8_t target_store_id[M3_OBJECT_MANIFEST_STORE_NODE_ID_SIZE],
    m3_object_manifest_placement_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_object_manifest_placement_v1_t){0};
    if (!manifest || manifest->version != M3_OBJECT_MANIFEST_VERSION_2 || !manifest->chunks ||
        chunk_index >= manifest->chunk_count || chunk_index > UINT32_MAX || !target_store_id)
        return MESH_ERR_INVALID_ARG;

    m3_chunk_receipt_v1_t receipt;
    int result = m3_chunk_stream_received_receipt_v1(receiver, &receipt);
    if (result != MESH_OK) return result;
    /* CLOSE already enforced issuance age for this acquisition. */
    if (m3_chunk_receipt_check_binding_v1(&receipt, target_store_id, &manifest->chunks[chunk_index],
            receiver->request_id, 0u, 0u) != M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_CONFLICT;
    if (m3_chunk_receipt_digest_v1(&receipt, out->receipt_digest) != M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_NETWORK;
    out->chunk_index = (uint32_t)chunk_index;
    memcpy(out->store_node_id, receipt.store_node_id, sizeof(out->store_node_id));
    return MESH_OK;
}
