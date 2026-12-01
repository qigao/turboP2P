#include "m3_gateway_read_chttp.h"
#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

enum {
    GATEWAY_TARGET_BYTES=1023u,
    GATEWAY_WORK_CAPACITY=4u,
    GATEWAY_REPLY_OVERHEAD=64u,
    GATEWAY_MIN_RESPONSE_BYTES=128u,
    GATEWAY_WIRE_OVERHEAD=128u*1024u,
    GATEWAY_HANDLER_SLACK_MS=2000u
};

static const char EMPTY_PAYLOAD_SHA256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

_Static_assert(M3_OBJECT_SNAPSHOT_MAX_BYTES <= INT_MAX, "CMeta object byte limit fits in int");

typedef struct M3GatewayReadBean {
    const m3_gateway_read_chttp_config_v1_t *config;
    int object_byte_limit;
} M3GatewayReadBean;
cmeta_reflect_data(M3GatewayReadBean,"turbop2p.M3GatewayReadBean",cmeta_field(int,object_byte_limit));
cmeta_component_empty(M3GatewayReadComponent);

static void destroy_bean(void *context,void *object) {
    (void)context;
    free(object);
}

static const cmeta_object_lifecycle bean_lifecycle={
    sizeof(bean_lifecycle),NULL,NULL,NULL,destroy_bean
};

static cmeta_status create_bean(void *context,const cmeta_data_desc *data,const void *config,
    const salts_configurator_dependency *dependencies,size_t count,cmeta_object_ref *out) {
    const m3_gateway_read_chttp_config_v1_t *source=context;
    (void)data; (void)config; (void)dependencies;
    if(!source || count) return CMETA_INVALID_ARGUMENT;
    M3GatewayReadBean *bean=malloc(sizeof(*bean));
    if(!bean) return CMETA_OUT_OF_MEMORY;
    *bean=(M3GatewayReadBean){.config=source,.object_byte_limit=(int)source->max_object_bytes};
    cmeta_status result=cmeta_object_borrow(out,bean,cmeta_reflected_data(M3GatewayReadBean),NULL);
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

static int parse_lookup(const chttp_server_request_view *request,
    const m3_gateway_read_chttp_config_v1_t *config,m3_namespace_lookup_request_v1_t *lookup) {
    if(!request || request->method!=CHTTP_METHOD_GET || !request->path || !request->target ||
       request->path[0]!='/' ||
       strcmp(request->path,request->target) || request->body_size || request->body_streamed ||
       chttp_server_request_header(request,"Range")) return 0;
    const char *bucket=request->path+1;
    const char *separator=strchr(bucket,'/');
    if(!separator) return 0;
    const char *key=separator+1;
    const size_t bucket_size=(size_t)(separator-bucket),key_size=strlen(key);
    if(bucket_size>config->namespace_store->max_bucket_bytes ||
       key_size>config->namespace_store->max_object_key_bytes ||
       !literal_name(bucket,bucket_size) || !literal_name(key,key_size)) return 0;
    *lookup=(m3_namespace_lookup_request_v1_t){.bucket=(const uint8_t *)bucket,.bucket_size=bucket_size,
        .object_key=(const uint8_t *)key,.object_key_size=key_size,.require_linearizable=1u};
    memcpy(lookup->tenant_id,config->tenant_id,sizeof(lookup->tenant_id));
    return 1;
}

static const char *request_header(void *context,const char *name) {
    return chttp_server_request_header(context,name);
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

static int reply_object(const chttp_invocation *inv,m3_object_transfer_v1_t *task) {
    m3_object_snapshot_v1_t snapshot={0};
    m3_object_transfer_result_t result=m3_object_transfer_progress_v1(task);
    if(result==M3_OBJECT_TRANSFER_OK) result=m3_object_transfer_take_v1(task,&snapshot);
    switch(result) {
    case M3_OBJECT_TRANSFER_OK: {
        int rc=chttp_invocation_respond(inv,200u,"application/octet-stream",snapshot.bytes,snapshot.size);
        m3_object_snapshot_destroy_v1(&snapshot);
        return rc;
    }
    case M3_OBJECT_TRANSFER_LOOKUP_FAILED: return lookup_error(inv,task->lookup_result);
    case M3_OBJECT_TRANSFER_TIMEOUT: return respond(inv,504u,"object read deadline");
    case M3_OBJECT_TRANSFER_STORAGE_FAILED:
        if(task->storage_result==M3_CHUNK_STORE_CORRUPT || task->storage_result==M3_CHUNK_STORE_DIGEST_MISMATCH)
            return respond(inv,500u,"invalid object data");
        return respond(inv,503u,"object store unavailable");
    case M3_OBJECT_TRANSFER_SNAPSHOT_FAILED:
        if(task->snapshot_result==M3_OBJECT_SNAPSHOT_INTEGRITY)
            return respond(inv,500u,"invalid object data");
        return respond(inv,503u,"object snapshot unavailable");
    default: return respond(inv,503u,"object unavailable on this store");
    }
}

CHTTP_ACTION(m3_gateway_get_action);
int m3_gateway_get_action(void *self,const chttp_invocation *inv) {
    const M3GatewayReadBean *bean=self;
    const m3_gateway_read_chttp_config_v1_t *config=bean->config;
    const chttp_server_request_view *request=chttp_invocation_request(inv);
    m3_namespace_lookup_request_v1_t lookup;
    if(!parse_lookup(request,config,&lookup)) return respond(inv,400u,"invalid object GET");

    const uint64_t started=monotonic_ms(),wall=realtime_ms();
    if(!started || !wall || started>UINT64_MAX-config->read_timeout_ms)
        return respond(inv,503u,"object clock unavailable");
    const char *payload_hash=chttp_server_request_header(request,"x-amz-content-sha256");
    const char *authorization=chttp_server_request_header(request,"Authorization");
    const char *date=chttp_server_request_header(request,"x-amz-date");
    if(!authorization || !date || !payload_hash || strcmp(payload_hash,EMPTY_PAYLOAD_SHA256) ||
       m3_sigv4_verify_request_v1(config->credential,"GET",request->path,NULL,authorization,date,NULL,
           request_header,(void *)request,(int64_t)(wall/1000u))!=M3_SIGV4_OK)
        return respond(inv,403u,"object read denied");

    /* The local adapter completes inline on this serialized worker. */
    const m3_namespace_lookup_adapter_v1_t adapter=m3_namespace_local_store_adapter_v1(config->namespace_store);
    m3_object_transfer_v1_t task={0};
    const m3_namespace_lookup_result_t admission=m3_object_transfer_start_named_v1(&task,config->cas,
        &adapter,&lookup,(size_t)bean->object_byte_limit,started+config->read_timeout_ms);
    if(admission!=M3_NAMESPACE_LOOKUP_OK) return lookup_error(inv,admission);
    const int result=reply_object(inv,&task);
    return m3_object_transfer_destroy_v1(&task)==M3_OBJECT_TRANSFER_OK?result:SALTS_EPROTO;
}

int m3_gateway_read_chttp_start_v1(m3_gateway_read_chttp_v1_t *owner,
    const m3_gateway_read_chttp_config_v1_t *config) {
    if(!owner || owner->app.impl || !config || !config->host || !config->tls ||
       config->tls->size!=sizeof(*config->tls) || !config->tls->cert_file || !config->tls->key_file ||
       !config->namespace_store || !config->namespace_store->open || !config->cas || !config->cas->open ||
       !config->credential || !config->credential->access_key[0] || !config->credential->region ||
       !config->credential->service || strcmp(config->credential->service,"s3") ||
       !memchr(config->credential->access_key,0,sizeof(config->credential->access_key)) ||
       !config->max_object_bytes || config->max_object_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES ||
       !config->read_timeout_ms || config->read_timeout_ms>UINT32_MAX-GATEWAY_HANDLER_SLACK_MS)
        return SALTS_EINVAL;
    uint8_t tenant=0u;
    for(size_t i=0;i<sizeof(config->tenant_id);++i) tenant|=config->tenant_id[i];
    if(!tenant) return SALTS_EINVAL;

    memset(owner,0,sizeof(*owner));
    owner->config=*config;
    owner->provider=(salts_configurator_provider_binding){sizeof(owner->provider),
        SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION,cmeta_component_meta(M3GatewayReadComponent),
        &owner->config,NULL,create_bean,NULL,NULL};
    owner->deployment=(salts_configurator_deployment){&owner->provider,NULL,NULL};
    owner->action=(chttp_action)CHTTP_GET("/:bucket/:object",m3_gateway_get_action);
    owner->controller=(chttp_controller){.component_id="M3GatewayReadComponent",
        .receiver=cmeta_reflected_data(M3GatewayReadBean),.actions=&owner->action,.action_count=1u};

    chttp_application_config app=chttp_application_config_default();
    const size_t body_limit=config->max_object_bytes>GATEWAY_MIN_RESPONSE_BYTES?
        config->max_object_bytes:GATEWAY_MIN_RESPONSE_BYTES;
    app.http.host=config->host;
    app.http.port=config->port;
    app.http.tls=config->tls;
    app.http.network.tls_io_buffer_bytes=CNET_TLS_MIN_IO_BUFFER_BYTES;
    app.http.network.tls_handshake_timeout_ms=app.http.network.connect_timeout_ms;
    app.http.network.max_send_bytes=body_limit+GATEWAY_WIRE_OVERHEAD;
    app.http.max_target_bytes=GATEWAY_TARGET_BYTES;
    app.http.max_route_param_bytes=GATEWAY_TARGET_BYTES;
    app.http.max_request_body_bytes=1u;
    app.http.max_response_body_bytes=body_limit;
    app.http.max_buffered_response_body_bytes=body_limit;
    app.workers.workers=1u;
    app.workers.capacity=GATEWAY_WORK_CAPACITY;
    app.workers.reply_bytes=body_limit+GATEWAY_REPLY_OVERHEAD;
    app.workers.retained_bytes=GATEWAY_WORK_CAPACITY*(app.workers.reply_bytes+GATEWAY_WIRE_OVERHEAD);
    app.deadlines.handler_ms=config->read_timeout_ms+GATEWAY_HANDLER_SLACK_MS;
    app.components=&owner->deployment;
    app.component_count=1u;
    app.dependency_capacity=1u;
    app.controllers=&owner->controller;
    app.controller_count=1u;
    int result=chttp_application_init(&owner->app,&app);
    return result==SALTS_OK?chttp_application_start(&owner->app):result;
}

int m3_gateway_read_chttp_port_v1(const m3_gateway_read_chttp_v1_t *owner,uint16_t *port) {
    return owner?chttp_application_port(&owner->app,port):SALTS_EINVAL;
}

int m3_gateway_read_chttp_close_v1(m3_gateway_read_chttp_v1_t *owner,uint32_t timeout_ms) {
    if(!owner) return SALTS_EINVAL;
    const int result=owner->app.impl?chttp_application_close(&owner->app,timeout_ms):SALTS_OK;
    if(!owner->app.impl) memset(owner,0,sizeof(*owner));
    return result;
}
