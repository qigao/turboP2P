#include "m3_gateway_chttp.h"
#ifdef M3_GATEWAY_HAS_RAFT
#include "m3_namespace_raft_adapter.h"
#endif
#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

enum {
    GATEWAY_WORK_CAPACITY=4u,
    GATEWAY_REPLY_OVERHEAD=64u,
    GATEWAY_MIN_RESPONSE_BYTES=128u,
    GATEWAY_WIRE_OVERHEAD=128u*1024u,
    GATEWAY_HANDLER_SLACK_MS=2000u
};

static const char EMPTY_PAYLOAD_SHA256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
static const char OBJECT_PATH[] = "/:bucket/:object";

_Static_assert(M3_OBJECT_SNAPSHOT_MAX_BYTES <= INT_MAX, "CMeta object byte limit fits in int");

typedef struct M3GatewayBean {
    m3_gateway_chttp_v1_t *gateway;
    int object_byte_limit;
} M3GatewayBean;
cmeta_reflect_data(M3GatewayBean,"turbop2p.M3GatewayBean",cmeta_field(int,object_byte_limit));
cmeta_component_empty(M3GatewayComponent);

static void destroy_bean(void *context,void *object) {
    (void)context;
    free(object);
}

static const cmeta_object_lifecycle bean_lifecycle={
    sizeof(bean_lifecycle),NULL,NULL,NULL,destroy_bean
};

static cmeta_status create_bean(void *context,const cmeta_data_desc *data,const void *config,
    const salts_configurator_dependency *dependencies,size_t count,cmeta_object_ref *out) {
    m3_gateway_chttp_v1_t *gateway=context;
    (void)data; (void)config; (void)dependencies;
    if(!gateway || count) return CMETA_INVALID_ARGUMENT;
    M3GatewayBean *bean=malloc(sizeof(*bean));
    if(!bean) return CMETA_OUT_OF_MEMORY;
    *bean=(M3GatewayBean){.gateway=gateway,.object_byte_limit=(int)gateway->config.max_object_bytes};
    cmeta_status result=cmeta_object_borrow(out,bean,cmeta_reflected_data(M3GatewayBean),NULL);
    if(result==CMETA_OK) result=cmeta_object_take(out,&bean_lifecycle);
    if(result!=CMETA_OK) {
        (void)cmeta_object_release(out);
        free(bean);
    }
    return result;
}

static int literal_name(const char *bytes,size_t size) {
    if(!size || (size<=2u && bytes[0]=='.' && (size==1u || bytes[1]=='.'))) return 0;
    for(size_t i=0;i<size;++i) {
        const char c=bytes[i];
        if(!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') ||
             c=='.' || c=='-' || c=='_' || c=='~')) return 0;
    }
    return 1;
}

static int parse_object_name(const chttp_server_request_view *request,
    const m3_gateway_chttp_config_v1_t *config,m3_namespace_lookup_request_v1_t *lookup) {
    if(!request || !request->path || !request->target || request->path[0]!='/' ||
       strcmp(request->path,request->target) || request->body_streamed ||
       chttp_server_request_header(request,"Range")) return 0;
    const char *bucket=request->path+1;
    const char *separator=strchr(bucket,'/');
    if(!separator) return 0;
    const char *key=separator+1;
    const size_t bucket_size=(size_t)(separator-bucket),key_size=strlen(key);
    const m3_namespace_local_store_v1_t *local=config->namespace_store;
    if((local && (bucket_size>local->max_bucket_bytes || key_size>local->max_object_key_bytes)) ||
       !literal_name(bucket,bucket_size) || !literal_name(key,key_size)) return 0;
    *lookup=(m3_namespace_lookup_request_v1_t){.bucket=(const uint8_t *)bucket,.bucket_size=bucket_size,
        .object_key=(const uint8_t *)key,.object_key_size=key_size,.require_linearizable=1u};
    memcpy(lookup->tenant_id,config->tenant_id,sizeof(lookup->tenant_id));
    return 1;
}

static const char *request_header(void *context,const char *name) {
    return chttp_server_request_header(context,name);
}

static int verify_request(const chttp_server_request_view *request,
    const m3_sigv4_credential_v1_t *credential,const char *method,uint64_t wall) {
    const char *authorization=chttp_server_request_header(request,"Authorization");
    const char *date=chttp_server_request_header(request,"x-amz-date");
    return credential && authorization && date &&
        m3_sigv4_verify_request_v1(credential,method,request->path,NULL,authorization,date,NULL,
            request_header,(void *)request,(int64_t)(wall/1000u))==M3_SIGV4_OK;
}

static int respond(const chttp_invocation *inv,unsigned status,const char *message) {
    return chttp_invocation_respond(inv,status,"text/plain",message,strlen(message));
}

static int lookup_error(const chttp_invocation *inv,m3_namespace_lookup_result_t result) {
    switch(result) {
    case M3_NAMESPACE_LOOKUP_NOT_FOUND: return respond(inv,404u,"object not found");
    case M3_NAMESPACE_LOOKUP_DENIED: return respond(inv,403u,"object read denied");
    case M3_NAMESPACE_LOOKUP_TIMEOUT: return respond(inv,504u,"object read deadline");
    case M3_NAMESPACE_LOOKUP_CORRUPT: return respond(inv,500u,"invalid object metadata");
    default: return respond(inv,503u,"object metadata unavailable");
    }
}

static int reply_object(const chttp_invocation *inv,m3_gateway_read_result_v1_t *reply) {
    switch(reply->result) {
    case M3_OBJECT_TRANSFER_OK: {
        int rc=chttp_invocation_respond(inv,200u,"application/octet-stream",
            reply->snapshot.bytes,reply->snapshot.size);
        m3_object_snapshot_destroy_v1(&reply->snapshot);
        return rc;
    }
    case M3_OBJECT_TRANSFER_LOOKUP_FAILED: return lookup_error(inv,reply->lookup_result);
    case M3_OBJECT_TRANSFER_TIMEOUT: return respond(inv,504u,"object read deadline");
    case M3_OBJECT_TRANSFER_STORAGE_FAILED:
        if(reply->storage_result==M3_CHUNK_STORE_CORRUPT || reply->storage_result==M3_CHUNK_STORE_DIGEST_MISMATCH)
            return respond(inv,500u,"invalid object data");
        return respond(inv,503u,"object store unavailable");
    case M3_OBJECT_TRANSFER_SNAPSHOT_FAILED:
        if(reply->snapshot_result==M3_OBJECT_SNAPSHOT_INTEGRITY)
            return respond(inv,500u,"invalid object data");
        return respond(inv,503u,"object snapshot unavailable");
    default: return respond(inv,503u,"object unavailable on this store");
    }
}

static m3_gateway_read_result_v1_t local_read_result(m3_object_transfer_v1_t *task) {
    m3_gateway_read_result_v1_t reply={0};
    reply.result=m3_object_transfer_progress_v1(task);
    /* This owner serves local bytes and cannot admit a Pull for a missing CID. */
    if(reply.result==M3_OBJECT_TRANSFER_BUSY && task->state==M3_OBJECT_TRANSFER_NEED_REQUEST)
        reply.result=m3_object_transfer_admit_v1(task,&task->pending_cid,SALTS_ENOENT);
    if(reply.result==M3_OBJECT_TRANSFER_OK)
        reply.result=m3_object_transfer_take_v1(task,&reply.snapshot);
    reply.lookup_result=task->lookup_result;
    reply.snapshot_result=task->snapshot_result;
    reply.storage_result=task->storage_result;
    return reply;
}

static int read_on_mesh_owner(const chttp_invocation *inv,m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms) {
    bool cancelled=false;
    if(chttp_invocation_cancelled(inv,&cancelled)!=SALTS_OK || cancelled) return SALTS_ECANCELED;
    m3_gateway_read_result_v1_t reply={0};
    const int status=m3_gateway_mesh_read_wait_v1(handoff,name,max_bytes,deadline_ms,&reply);
    if(status==SALTS_ETIMEDOUT) return respond(inv,504u,"object read deadline");
    if(status==SALTS_ECANCELED) return respond(inv,503u,"object read closing");
    if(status!=SALTS_OK) return respond(inv,503u,"object read unavailable");
    if(chttp_invocation_cancelled(inv,&cancelled)!=SALTS_OK || cancelled) {
        m3_object_snapshot_destroy_v1(&reply.snapshot);
        return SALTS_ECANCELED;
    }
    return reply_object(inv,&reply);
}

CHTTP_ACTION(m3_gateway_get_action);
int m3_gateway_get_action(void *self,const chttp_invocation *inv) {
    const M3GatewayBean *bean=self;
    const m3_gateway_chttp_config_v1_t *config=&bean->gateway->config;
    const chttp_server_request_view *request=chttp_invocation_request(inv);
    m3_namespace_lookup_request_v1_t lookup;
    if(!parse_object_name(request,config,&lookup) || request->method!=CHTTP_METHOD_GET ||
       request->body_size) return respond(inv,400u,"invalid object GET");

    const uint64_t started=monotonic_ms(),wall=realtime_ms();
    if(!started || !wall || started>UINT64_MAX-config->read_timeout_ms)
        return respond(inv,503u,"object clock unavailable");
    const char *payload_hash=chttp_server_request_header(request,"x-amz-content-sha256");
    if(!payload_hash || strcmp(payload_hash,EMPTY_PAYLOAD_SHA256) ||
       !verify_request(request,config->read_credential,"GET",wall))
        return respond(inv,403u,"object read denied");

    const uint64_t deadline_ms=started+config->read_timeout_ms;
    if(config->mesh_read_owner_generation)
        return read_on_mesh_owner(inv,&bean->gateway->read_handoff,&lookup,
            (size_t)bean->object_byte_limit,deadline_ms);

    /* The local adapter completes inline on this serialized worker. */
    const m3_namespace_lookup_adapter_v1_t adapter=m3_namespace_local_store_adapter_v1(config->namespace_store);
    m3_object_transfer_v1_t task={0};
    const m3_namespace_lookup_result_t admission=m3_object_transfer_start_named_v1(&task,config->cas,
        &adapter,&lookup,(size_t)bean->object_byte_limit,deadline_ms);
    if(admission!=M3_NAMESPACE_LOOKUP_OK) return lookup_error(inv,admission);
    m3_gateway_read_result_v1_t reply=local_read_result(&task);
    const int result=reply_object(inv,&reply);
    return m3_object_transfer_destroy_v1(&task)==M3_OBJECT_TRANSFER_OK?result:SALTS_EPROTO;
}

static size_t put_chunk_bytes(const m3_gateway_chttp_config_v1_t *config) {
    return config->cas->max_chunk_bytes < config->max_object_bytes ?
        (size_t)config->cas->max_chunk_bytes : config->max_object_bytes;
}

static int put_storage_error(const chttp_invocation *inv,m3_chunk_store_result_t result) {
    switch(result) {
    case M3_CHUNK_STORE_DIGEST_MISMATCH: return respond(inv,400u,"object digest mismatch");
    case M3_CHUNK_STORE_CORRUPT: return respond(inv,500u,"invalid object data");
    case M3_CHUNK_STORE_COMMIT_UNKNOWN: return respond(inv,503u,"object storage commit unknown");
    default: return respond(inv,503u,"object store unavailable");
    }
}

static int commit_object_name(const chttp_invocation *inv,const m3_gateway_chttp_config_v1_t *config,
    const m3_namespace_lookup_request_v1_t *name,const m3_chunk_cid_v1_t *manifest_cid) {
    if(!manifest_cid->size || manifest_cid->size > config->namespace_store->max_manifest_bytes)
        return respond(inv,500u,"invalid prepared manifest size");
    const size_t size=(size_t)manifest_cid->size;
    uint8_t *encoded=malloc(size);
    if(!encoded) return respond(inv,503u,"object metadata unavailable");

    size_t read=0u;
    const m3_chunk_store_result_t storage=m3_chunk_store_read_range_v1(
        config->cas,manifest_cid,0u,size,encoded,&read);
    if(storage!=M3_CHUNK_STORE_OK || read!=size) {
        free(encoded);
        return put_storage_error(inv,storage!=M3_CHUNK_STORE_OK?storage:M3_CHUNK_STORE_CORRUPT);
    }
    const m3_namespace_local_result_t committed=m3_namespace_local_store_commit_put_v1(
        config->namespace_store,config->cas->root,name->tenant_id,name->bucket,name->bucket_size,
        name->object_key,name->object_key_size,encoded,size);
    free(encoded);
    if(committed!=M3_NAMESPACE_LOCAL_OK)
        return respond(inv,503u,"object namespace commit failed");
    return chttp_invocation_respond(inv,200u,NULL,NULL,0u);
}

CHTTP_ACTION(m3_gateway_put_action);
int m3_gateway_put_action(void *self,const chttp_invocation *inv) {
    const M3GatewayBean *bean=self;
    const m3_gateway_chttp_config_v1_t *config=&bean->gateway->config;
    const chttp_server_request_view *request=chttp_invocation_request(inv);
    m3_namespace_lookup_request_v1_t name;
    if(!parse_object_name(request,config,&name) || request->method!=CHTTP_METHOD_PUT ||
       chttp_server_request_header(request,"If-Match") ||
       chttp_server_request_header(request,"If-None-Match") ||
       chttp_server_request_header(request,"x-amz-copy-source"))
        return respond(inv,400u,"invalid object PUT");
    if(request->body_size>(size_t)bean->object_byte_limit)
        return respond(inv,413u,"object exceeds configured limit");

    const uint64_t wall=realtime_ms();
    if(!wall) return respond(inv,503u,"object clock unavailable");
    if(!verify_request(request,config->write_credential,"PUT",wall))
        return respond(inv,403u,"object write denied");
    m3_chunk_cid_v1_t expected={
        .hash_algorithm=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,.size=request->body_size};
    const char *payload_hash=chttp_server_request_header(request,"x-amz-content-sha256");
    if(m3_sigv4_sha256_decode_v1(payload_hash,expected.digest)!=0)
        return respond(inv,400u,"invalid object digest");

    if(config->raft_writer) {
        const uint64_t now=monotonic_ms();
        if(!now || now>UINT64_MAX-config->read_timeout_ms)
            return respond(inv,503u,"object clock unavailable");
        bool cancelled=false;
        if(chttp_invocation_cancelled(inv,&cancelled)!=SALTS_OK || cancelled) return SALTS_ECANCELED;
        unsigned http_status=0u;
        const int rc=m3_gateway_mesh_put_wait_v1(&bean->gateway->read_handoff,&name,
            config->max_object_bytes,now+config->read_timeout_ms,&expected,request->body,&http_status);
        if(rc==SALTS_ETIMEDOUT) return respond(inv,504u,"object write deadline");
        if(rc!=SALTS_OK) return respond(inv,503u,"object write unavailable");
        switch(http_status) {
        case 200u: return chttp_invocation_respond(inv,200u,NULL,NULL,0u);
        case 400u: return respond(inv,400u,"invalid object PUT");
        case 413u: return respond(inv,413u,"object metadata exceeds configured limit");
        case 500u: return respond(inv,500u,"invalid object data");
        default: return respond(inv,503u,"object write unavailable");
        }
    }

    m3_chunk_cid_v1_t manifest_cid={0};
    const m3_chunk_store_result_t prepared=m3_object_prepare_local_v1(config->cas,&expected,
        request->body,request->body_size,(size_t)bean->object_byte_limit,put_chunk_bytes(config),
        NULL,&manifest_cid);
    if(prepared!=M3_CHUNK_STORE_OK) return put_storage_error(inv,prepared);
    return commit_object_name(inv,config,&name,&manifest_cid);
}

static int valid_credential(const m3_sigv4_credential_v1_t *credential) {
    return credential && credential->access_key[0] &&
        memchr(credential->access_key,0,sizeof(credential->access_key)) &&
        credential->region && credential->region[0] &&
        credential->service && !strcmp(credential->service,"s3");
}

static int valid_write_limits(const m3_gateway_chttp_config_v1_t *config,
    const m3_namespace_local_store_v1_t *store) {
    if(!config->write_credential) return 1;
    const size_t chunk_bytes=put_chunk_bytes(config);
    if(!valid_credential(config->write_credential) || !chunk_bytes ||
       config->max_object_bytes>store->max_object_bytes)
        return 0;
    const size_t chunks=1u+(config->max_object_bytes-1u)/chunk_bytes;
    if(chunks>store->max_chunks || chunks>M3_OBJECT_SNAPSHOT_MAX_CHUNKS)
        return 0;
    const size_t manifest_bytes=m3_object_manifest_encoded_size_v2(chunks,0u);
    return manifest_bytes && manifest_bytes<=config->cas->max_chunk_bytes &&
        manifest_bytes<=store->max_manifest_bytes;
}

static int valid_store_profile(const m3_gateway_chttp_config_v1_t *config) {
    if(config->raft_writer) {
#ifdef M3_GATEWAY_HAS_RAFT
        const m3_namespace_local_store_v1_t *store=m3_namespace_raft_wal_store_v1(config->raft_writer);
        return config->mesh_read_owner_generation && !config->namespace_store && store &&
            config->cas && config->cas->open && config->write_credential && valid_write_limits(config,store);
#else
        return 0;
#endif
    }
    if(config->mesh_read_owner_generation)
        return !config->namespace_store && !config->cas && !config->write_credential;
    return config->namespace_store && config->namespace_store->open && config->cas &&
        config->cas->open && valid_write_limits(config,config->namespace_store);
}

int m3_gateway_chttp_start_v1(m3_gateway_chttp_v1_t *owner,
    const m3_gateway_chttp_config_v1_t *config) {
    if(!owner || owner->app.impl || owner->read_handoff.owner_generation ||
       !config || !config->host || !config->tls ||
       config->tls->size!=sizeof(*config->tls) || !config->tls->cert_file || !config->tls->key_file ||
       !valid_credential(config->read_credential) ||
       !config->max_object_bytes || config->max_object_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES ||
       !config->read_timeout_ms || config->read_timeout_ms>UINT32_MAX-GATEWAY_HANDLER_SLACK_MS ||
       !valid_store_profile(config))
        return SALTS_EINVAL;
    uint8_t tenant=0u;
    for(size_t i=0;i<sizeof(config->tenant_id);++i) tenant|=config->tenant_id[i];
    if(!tenant) return SALTS_EINVAL;

    memset(owner,0,sizeof(*owner));
    owner->config=*config;
    if(config->mesh_read_owner_generation) {
        const int status=m3_gateway_mesh_read_init_v1(&owner->read_handoff,config->mesh_read_owner_generation);
        if(status!=SALTS_OK) return status;
    }
    owner->provider=(salts_configurator_provider_binding){sizeof(owner->provider),
        SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION,cmeta_component_meta(M3GatewayComponent),
        owner,NULL,create_bean,NULL,NULL};
    owner->deployment=(salts_configurator_deployment){&owner->provider,NULL,NULL};
    owner->actions[0]=(chttp_action)CHTTP_GET(OBJECT_PATH,m3_gateway_get_action);
    if(config->write_credential)
        owner->actions[1]=(chttp_action)CHTTP_MAPPING(CHTTP_METHOD_PUT,OBJECT_PATH,m3_gateway_put_action);
    owner->controller=(chttp_controller){.component_id="M3GatewayComponent",
        .receiver=cmeta_reflected_data(M3GatewayBean),.actions=owner->actions,
        .action_count=config->write_credential?2u:1u};

    chttp_application_config app=chttp_application_config_default();
    const size_t body_limit=config->max_object_bytes>GATEWAY_MIN_RESPONSE_BYTES?
        config->max_object_bytes:GATEWAY_MIN_RESPONSE_BYTES;
    app.http.host=config->host;
    app.http.port=config->port;
    app.http.tls=config->tls;
    app.http.network.tls_io_buffer_bytes=CNET_TLS_MIN_IO_BUFFER_BYTES;
    app.http.network.tls_handshake_timeout_ms=app.http.network.connect_timeout_ms;
    app.http.network.max_send_bytes=body_limit+GATEWAY_WIRE_OVERHEAD;
    app.http.max_target_bytes=M3_GATEWAY_READ_NAME_MAX;
    app.http.max_route_param_bytes=M3_GATEWAY_READ_NAME_MAX;
    app.http.max_request_body_bytes=config->write_credential?config->max_object_bytes:1u;
    app.http.max_response_body_bytes=body_limit;
    app.http.max_buffered_response_body_bytes=body_limit;
    app.workers.workers=1u;
    app.workers.capacity=GATEWAY_WORK_CAPACITY;
    app.workers.reply_bytes=body_limit+GATEWAY_REPLY_OVERHEAD;
    app.workers.retained_bytes=GATEWAY_WORK_CAPACITY*
        (app.http.max_request_body_bytes+app.workers.reply_bytes+GATEWAY_WIRE_OVERHEAD);
    app.deadlines.handler_ms=config->read_timeout_ms+GATEWAY_HANDLER_SLACK_MS;
    /* HTTP/1 can already be waiting for more input while the Mesh owner is
     * resolving the current request. Keep the socket alive for its reply. */
    if(config->mesh_read_owner_generation && app.http.network.read_timeout_ms<app.deadlines.handler_ms)
        app.http.network.read_timeout_ms=app.deadlines.handler_ms;
    app.components=&owner->deployment;
    app.component_count=1u;
    app.dependency_capacity=1u;
    app.controllers=&owner->controller;
    app.controller_count=1u;
    int result=chttp_application_init(&owner->app,&app);
    return result==SALTS_OK?chttp_application_start(&owner->app):result;
}

int m3_gateway_chttp_port_v1(const m3_gateway_chttp_v1_t *owner,uint16_t *port) {
    return owner?chttp_application_port(&owner->app,port):SALTS_EINVAL;
}

int m3_gateway_chttp_poll_local_read_v1(m3_gateway_chttp_v1_t *owner,
    const m3_namespace_lookup_adapter_v1_t *lookup,const m3_chunk_store_v1_t *cas) {
    if(!owner || !owner->read_handoff.owner_generation) return SALTS_EINVAL;
    m3_gateway_mesh_read_v1_t *handoff=&owner->read_handoff;
    const int affinity=sync_thread_affine_check(&handoff->owner,handoff);
    if(affinity!=SALTS_OK) return affinity;
    m3_object_transfer_v1_t *task=&owner->local_read;
    m3_gateway_read_result_v1_t reply={0};
    if(!owner->local_read_ticket.generation) {
        if(!lookup || !lookup->start || !cas || !cas->open) return SALTS_EINVAL;
        m3_gateway_mesh_read_work_v1_t work;
        const int claim=m3_gateway_mesh_read_claim_v1(handoff,&work);
        if(claim!=SALTS_OK) return claim;
        owner->local_read_ticket=work.ticket;
        reply.lookup_result=m3_object_transfer_start_named_v1(task,cas,lookup,&work.name,
            work.max_bytes,work.deadline_ms);
        if(reply.lookup_result!=M3_NAMESPACE_LOOKUP_OK) reply.result=M3_OBJECT_TRANSFER_LOOKUP_FAILED;
    }
    if(reply.result==M3_OBJECT_TRANSFER_OK) {
        bool cancelled=false;
        const int status=m3_gateway_mesh_read_cancel_requested_v1(handoff,owner->local_read_ticket,&cancelled);
        if(status!=SALTS_OK) return status;
        if(cancelled) {
            /* The namespace still owns its callback until provider progress or close. */
            if(task->state==M3_OBJECT_TRANSFER_LOOKUP_PENDING || task->state==M3_OBJECT_TRANSFER_LOOKUP_DRAINING)
                return m3_object_transfer_cancel_v1(task)==M3_OBJECT_TRANSFER_BUSY ? SALTS_EBUSY : SALTS_EPROTO;
            reply.result=M3_OBJECT_TRANSFER_CANCELLED;
        } else {
            reply=local_read_result(task);
            if(reply.result==M3_OBJECT_TRANSFER_BUSY) return SALTS_EBUSY;
        }
    }
    const m3_object_transfer_result_t destroyed=m3_object_transfer_destroy_v1(task);
    if(destroyed==M3_OBJECT_TRANSFER_BUSY) return SALTS_EBUSY;
    if(destroyed!=M3_OBJECT_TRANSFER_OK) return SALTS_EPROTO;
    const int status=m3_gateway_mesh_read_complete_v1(handoff,owner->local_read_ticket,&reply);
    m3_object_snapshot_destroy_v1(&reply.snapshot);
    owner->local_read_ticket=(m3_gateway_mesh_read_ticket_v1_t){0};
    return status;
}

int m3_gateway_chttp_close_v1(m3_gateway_chttp_v1_t *owner,uint32_t timeout_ms) {
    if(!owner) return SALTS_EINVAL;
    const bool routed=owner->read_handoff.owner_generation!=0u;
    if(routed) {
        const int sealed=m3_gateway_mesh_read_seal_v1(&owner->read_handoff);
        if(sealed!=SALTS_OK) return sealed;
    }
    const int result=owner->app.impl?chttp_application_close(&owner->app,timeout_ms):SALTS_OK;
    if(owner->app.impl) return result;
    if(routed) {
        const int drained=m3_gateway_mesh_read_destroy_v1(&owner->read_handoff);
        if(drained!=SALTS_OK) return result==SALTS_OK ? drained : result;
    }
    memset(owner,0,sizeof(*owner));
    return result;
}
