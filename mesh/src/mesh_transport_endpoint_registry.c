#include "mesh_transport_endpoint_registry.h"
#include "mesh_mgmt_crypto.h"
#include "turbo_mesh_routing.h"
#include <core/clock.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    mesh_transport_secure_t *secure;
    mesh_transport_secure_endpoint_v1_t route;
    mesh_stream_transport_config_v1_t config;
    mesh_stream_registry_v1_t *streams;
    mesh_stream_channel_handle_v1_t channel;
    mesh_stream_receiver_session_v1_t sender;
    mesh_stream_receive_preparation_v1_t prepared;
    mesh_stream_transport_event_fn on_event;
    void *event_context;
    uint8_t *scratch;
    uint64_t generation,last_receive,control_token;
    size_t pending_size;
    int result,channel_registered,channel_retired,ready,closed,activated;
    int pending_kind; /* 1: receiver control, 2: initiator frame */
} endpoint_t;

struct mesh_transport_endpoint_registry_s {
    mesh_network_t *network;
    mesh_stream_registry_v1_t streams;
    endpoint_t *slots;
    int registered;
};

static int lookup(mesh_transport_endpoint_registry_t *r,mesh_transport_endpoint_handle_v1_t h,
                  endpoint_t **out) {
    if(!r || !out) return MESH_ERR_INVALID_ARG;
    if(h.registry!=r || h.owner_generation!=r->streams.config.owner_generation ||
       h.slot>=r->streams.config.capacity || !h.generation) return MESH_ERR_STALE_EPOCH;
    endpoint_t *e=&r->slots[h.slot];
    if(!e->secure || e->generation!=h.generation) return MESH_ERR_STALE_EPOCH;
    *out=e; return MESH_OK;
}
static void close_endpoint(endpoint_t *e,int result) {
    if(!e->result && result!=MESH_OK) e->result=result;
    e->closed=1;
    mesh_transport_secure_close_v1(e->secure);
    if(e->channel_registered) (void)mesh_stream_registry_close_v1(e->streams,e->channel);
    if(!mesh_transport_secure_pending_v1(e->secure)) e->pending_kind=0;
}
static void stream_retire(void *context) {
    endpoint_t *e=context;
    /* Observe retirement only; the owner distinguishes successful CLOSE from
     * error after the registry operation returns, never reenter the registry. */
    e->channel_retired=1;
}
static int verify_hwm(void *context,size_t bytes) {
    endpoint_t *e=context;
    /* All sends below check this bound and the exact Noise/Fabric record limit. */
    return bytes==e->config.send_high_watermark?MESH_OK:MESH_ERR_INVALID_ARG;
}
static int verify_timeout(void *context,uint64_t ms) {
    endpoint_t *e=context;
    /* Enforced by progress against last authenticated receive. */
    return ms==e->config.receive_timeout_ms?MESH_OK:MESH_ERR_INVALID_ARG;
}
static int send_control(void *context,const uint8_t *bytes,size_t len,uint64_t token) {
    endpoint_t *e=context;
    if(e->pending_kind || len>e->config.send_high_watermark) return MESH_ERR_BUSY;
    int rc=mesh_transport_secure_send_record_v1(e->secure,bytes,len);
    if(rc==MESH_OK) {
        e->pending_kind=1; e->control_token=token; e->pending_size=len;
    }
    return rc;
}
static int stream_error(mesh_stream_registry_result_t rc) {
    switch(rc) {
    case MESH_STREAM_REGISTRY_OK: return MESH_OK;
    case MESH_STREAM_REGISTRY_DUPLICATE: return MESH_ERR_ALREADY_EXISTS;
    case MESH_STREAM_REGISTRY_CAPACITY_EXHAUSTED:
    case MESH_STREAM_REGISTRY_PEER_LIMIT: return MESH_ERR_RESOURCE_EXHAUSTED;
    case MESH_STREAM_REGISTRY_AUTH_REQUIRED: return MESH_ERR_UNAUTHORIZED;
    case MESH_STREAM_REGISTRY_STALE_HANDLE: return MESH_ERR_STALE_EPOCH;
    default: return MESH_ERR_NETWORK;
    }
}
static int publish_ready(endpoint_t *e) {
    if(e->ready || mesh_transport_secure_state_v1(e->secure)!=MESH_TRANSPORT_SECURE_READY)
        return MESH_OK;
    if(!e->route.initiator) {
        mesh_stream_registry_async_open_v1_t req={0};
        req.channel.admission=e->route.admission; req.channel.transport=e->config;
        req.channel.io.context=e; req.channel.io.set_send_hwm=verify_hwm;
        req.channel.io.set_receive_timeout=verify_timeout;
        req.channel.on_event=e->on_event; req.channel.event_context=e->event_context;
        req.send_async=send_control; req.on_retire=stream_retire; req.retire_context=e;
        mesh_stream_registry_result_t rc=mesh_stream_registry_open_async_v1(e->streams,&req,&e->channel);
        if(rc!=MESH_STREAM_REGISTRY_OK) return stream_error(rc);
        e->channel_registered=1;
    }
    e->last_receive=monotonic_ms(); e->ready=1;
    return MESH_OK;
}
/* The sender's mirror uses the existing receive preparation/commit and window
 * preparation/commit functions, not a separate encoding or credit algorithm.
 * ACCEPT supplies the initial absolute credit (within the explicit sender
 * policy); WINDOW_UPDATE advances only the expected peer control sequence. */
static int receive_control(endpoint_t *e,const mesh_stream_frame_view_t *f) {
    mesh_stream_receiver_session_v1_t next=e->sender;
    mesh_stream_control_preparation_v1_t prep;
    mesh_stream_session_result_t rc;
    if(f->flags || f->metadata_len || f->payload_len) return MESH_ERR_UNAUTHORIZED;
    if(f->sequence!=next.next_control_sequence ||
       memcmp(f->stream_id,next.config.stream_id,MESH_STREAM_ID_SIZE) ||
       f->stream_epoch!=next.config.stream_epoch) return MESH_ERR_STALE_EPOCH;
    mesh_stream_session_state_t state=next.state;
    if(f->type==MESH_STREAM_FRAME_ACCEPT) {
        uint64_t total=next.total_size_known?next.total_size:next.config.max_total_size;
        if(f->offset>total || f->offset>next.config.max_receive_window ||
           (!f->offset && total)) return MESH_ERR_UNAUTHORIZED;
        next.receive_limit=f->offset;
        rc=mesh_stream_receiver_prepare_accept_v1(&next,&prep);
    } else if(f->type==MESH_STREAM_FRAME_WINDOW_UPDATE) {
        if(f->offset<=next.receive_limit) return MESH_ERR_STALE_EPOCH;
        /* A valid in-flight update can arrive after our final DATA terminal. */
        if(state==MESH_STREAM_SESSION_END_RECEIVED) next.state=MESH_STREAM_SESSION_ACTIVE;
        rc=mesh_stream_receiver_prepare_window_v1(&next,f->offset-next.receive_limit,&prep);
    } else return MESH_ERR_UNAUTHORIZED;
    if(rc!=MESH_STREAM_SESSION_OK ||
       mesh_stream_receiver_commit_control_v1(&next,&prep)!=MESH_STREAM_SESSION_OK)
        return MESH_ERR_UNAUTHORIZED;
    if(state==MESH_STREAM_SESSION_END_RECEIVED) next.state=state;
    e->sender=next;
    return MESH_OK;
}
static int receive_plain(endpoint_t *e,const uint8_t *bytes,size_t len) {
    mesh_stream_frame_view_t f; size_t used=0u,required=0u;
    if(mesh_stream_frame_decode(bytes,len,e->config.receiver.max_frame_size,&f,&used,&required)
       !=MESH_STREAM_CODEC_OK || used!=len) return MESH_ERR_UNAUTHORIZED;
    if(e->route.initiator) return receive_control(e,&f);
    size_t frames=0u;
    int rc=stream_error(mesh_stream_registry_feed_v1(e->streams,e->channel,bytes,len,&frames));
    if(rc==MESH_OK && e->channel_retired) rc=mesh_transport_secure_drain_v1(e->secure);
    return rc;
}
static int settle(endpoint_t *e) {
    if(!e->pending_kind) return MESH_OK;
    mesh_fabric_send_terminal_v1_t terminal;
    int result; size_t record_size=0u;
    int rc=mesh_transport_secure_get_terminal_v1(e->secure,&terminal,&result,&record_size);
    if(rc!=MESH_OK) return rc;
    if(result!=MESH_OK) return result;
    if(record_size!=e->pending_size+MESH_TRANSPORT_SECURE_TAG)
        return MESH_ERR_NETWORK;
    int kind=e->pending_kind;
    size_t len=e->pending_size;
    e->pending_kind=0;
    if(kind==1) {
        size_t frames=0u;
        int rc=stream_error(mesh_stream_registry_complete_send_v1(e->streams,e->channel,
            e->route.admission.generation,e->control_token,0,len,&frames));
        if(rc==MESH_OK && e->channel_retired) rc=mesh_transport_secure_drain_v1(e->secure);
        return rc;
    }
    if(mesh_stream_receiver_commit_v1(&e->sender,&e->prepared)!=MESH_STREAM_SESSION_OK)
        return MESH_ERR_NETWORK;
    if(e->sender.state==MESH_STREAM_SESSION_CLOSED || e->sender.state==MESH_STREAM_SESSION_CANCELLED)
        close_endpoint(e,MESH_OK);
    return MESH_OK;
}
static void progress_endpoint(endpoint_t *e) {
    if(e->closed) {
        if(!mesh_transport_secure_pending_v1(e->secure)) e->pending_kind=0;
        return;
    }
    if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) {
        mesh_fabric_send_terminal_v1_t terminal;
        int result=MESH_ERR_CLOSED,actual; size_t record_size=0u;
        if(mesh_transport_secure_get_terminal_v1(e->secure,&terminal,&actual,&record_size)==MESH_OK &&
           actual!=MESH_OK) result=actual;
        close_endpoint(e,result);
        return;
    }
    int rc=mesh_transport_secure_revalidate_v1(e->secure);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return; }
    if(!e->activated) return;
    if(e->ready && mesh_transport_secure_state_v1(e->secure)!=MESH_TRANSPORT_SECURE_DRAINING &&
       monotonic_ms()-e->last_receive>=e->config.receive_timeout_ms) {
        close_endpoint(e,MESH_ERR_TIMEOUT); return;
    }
    rc=mesh_transport_secure_progress_v1(e->secure);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return; }
    if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) {
        close_endpoint(e,MESH_OK); return;
    }
    if(mesh_transport_secure_pending_v1(e->secure)) return;
    rc=settle(e);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return; }
    if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) return;
    rc=publish_ready(e);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return; }
    while(mesh_transport_secure_receive_ready_v1(e->secure) && !mesh_transport_secure_pending_v1(e->secure)) {
        size_t plain_len=0u;
        rc=mesh_transport_secure_receive_v1(e->secure,e->scratch,e->route.scratch_limit,&plain_len);
        if(rc==MESH_OK) rc=publish_ready(e);
        if(rc==MESH_OK && plain_len) {
            e->last_receive=monotonic_ms();
            rc=e->ready?receive_plain(e,e->scratch,plain_len):MESH_ERR_UNAUTHORIZED;
        }
        mesh_mgmt_crypto_wipe(e->scratch,plain_len);
        if(rc!=MESH_OK) { close_endpoint(e,rc); return; }
        if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) return;
    }
    if(mesh_transport_secure_wants_handshake_v1(e->secure)) {
        rc=mesh_transport_secure_send_handshake_v1(e->secure);
        if(rc!=MESH_OK) close_endpoint(e,rc);
    }
}
static endpoint_t *match(mesh_transport_endpoint_registry_t *r,mesh_network_t *network,
    const uint8_t remote[32],const uint8_t *wire,size_t len,mesh_delivery_mode_v1_t mode) {
    if(!r->registered || network!=r->network || !remote || !wire ||
       len<20u || memcmp(wire,"MTS1",4u)) return NULL;
    for(size_t i=0;i<r->streams.config.capacity;++i) {
        endpoint_t *e=&r->slots[i];
        if(e->secure && e->route.delivery_mode==mode &&
           mesh_transport_secure_state_v1(e->secure)!=MESH_TRANSPORT_SECURE_CLOSED &&
           !memcmp(remote,e->route.remote_member,32u) &&
           !memcmp(wire+4u,e->route.ticket_prefix,16u)) return e;
    }
    return NULL;
}
static int authorize(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *wire,size_t len,void *context) {
    endpoint_t *e=match(context,network,remote,wire,len,MESH_DELIVERY_DIRECT);
    return e && (direction!=MESH_NETWORK_PACKET_OUT || len<=e->route.wire_limit);
}
static void receive(mesh_network_t *network,const uint8_t remote[32],
    const uint8_t *wire,size_t len,void *context) {
    endpoint_t *e=match(context,network,remote,wire,len,MESH_DELIVERY_DIRECT);
    if(!e) return;
    (void)mesh_transport_secure_ingress_v1(e->secure,network,remote,wire,len);
}
void mesh_transport_endpoint_registry_routed_receive_v1(
    const struct mesh_routing_data_view_v1_s *view,void *network_context) {
    mesh_network_t *network=network_context;
    if(!view || view->hops_remaining || view->protocol_id!=MESH_TRANSPORT_SECURE_PROTOCOL_ID ||
       view->major!=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR || view->minor!=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR)
        return;
    mesh_fabric_protocol_v1_t p;
    if(mesh_network_get_protocol_v1(network,MESH_TRANSPORT_SECURE_PROTOCOL_ID,&p)!=MESH_OK ||
       p.major!=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR || p.minor!=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR ||
       p.authorize!=authorize || p.receive!=receive || !p.context) return;
    endpoint_t *e=match(p.context,network,view->source,view->payload,view->payload_length,MESH_DELIVERY_ROUTED);
    if(!e || view->topology_sequence!=e->route.route_generation ||
       memcmp(view->destination,e->route.local_member,32u) ||
       memcmp(view->mesh_id,e->route.admission.mesh_id_hash,32u) ||
       memcmp(view->network_uid.bytes,e->route.admission.service.network_uid,16u)) return;
    (void)mesh_transport_secure_ingress_v1(e->secure,network,view->source,view->payload,view->payload_length);
}
static void progress(mesh_network_t *network,void *context) {
    (void)network;
    mesh_transport_endpoint_registry_t *r=context;
    for(size_t i=0;i<r->streams.config.capacity;++i)
        if(r->slots[i].secure) progress_endpoint(&r->slots[i]);
}
static void retire(mesh_network_t *network,void *context) {
    (void)network;
    mesh_transport_endpoint_registry_t *r=context;
    r->registered=0;
    for(size_t i=0;i<r->streams.config.capacity;++i)
        if(r->slots[i].secure && !r->slots[i].closed)
            close_endpoint(&r->slots[i],MESH_ERR_CLOSED);
}
int mesh_transport_endpoint_registry_create_v1(mesh_network_t *network,
    const mesh_stream_registry_config_v1_t *config,mesh_transport_endpoint_registry_t **out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    *out=NULL;
    if(!network || !config) return MESH_ERR_INVALID_ARG;
    mesh_transport_endpoint_registry_t *r=calloc(1u,sizeof(*r));
    if(!r) return MESH_ERR_NO_MEMORY;
    mesh_stream_registry_result_t sr=mesh_stream_registry_init_v1(&r->streams,config);
    if(sr!=MESH_STREAM_REGISTRY_OK) { free(r); return sr==MESH_STREAM_REGISTRY_INVALID_ARG?
        MESH_ERR_INVALID_ARG:stream_error(sr); }
    r->slots=calloc(config->capacity,sizeof(*r->slots));
    if(!r->slots) { mesh_stream_registry_destroy_v1(&r->streams); free(r); return MESH_ERR_NO_MEMORY; }
    r->network=network;
    mesh_fabric_protocol_v1_t p={.protocol_id=MESH_TRANSPORT_SECURE_PROTOCOL_ID,
        .major=MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR,.minor=MESH_TRANSPORT_SECURE_PROTOCOL_MINOR,
        .authorize=authorize,.receive=receive,
        .context=r,.progress=progress,.retire=retire};
    int rc=mesh_network_register_protocol_v1(network,&p);
    if(rc!=MESH_OK) { free(r->slots); mesh_stream_registry_destroy_v1(&r->streams); free(r); return rc; }
    r->registered=1; *out=r; return MESH_OK;
}
static int free_endpoint(endpoint_t *e) {
    if(mesh_transport_secure_pending_v1(e->secure)) return MESH_ERR_BUSY;
    if(e->channel_registered) {
        mesh_stream_registry_result_t rc=mesh_stream_registry_release_v1(e->streams,e->channel);
        if(rc!=MESH_STREAM_REGISTRY_OK) return stream_error(rc);
    }
    int rc=mesh_transport_secure_destroy_v1(e->secure);
    if(rc!=MESH_OK) return rc;
    free(e->scratch);
    uint64_t generation=e->generation;
    memset(e,0,sizeof(*e)); e->generation=generation;
    return MESH_OK;
}
int mesh_transport_endpoint_registry_destroy_v1(mesh_transport_endpoint_registry_t *r) {
    if(!r) return MESH_OK;
    if(r->registered) {
        int rc=mesh_network_unregister_protocol_v1(r->network,MESH_TRANSPORT_SECURE_PROTOCOL_ID);
        if(rc!=MESH_OK) return rc;
    }
    for(size_t i=0;i<r->streams.config.capacity;++i)
        if(r->slots[i].secure && mesh_transport_secure_pending_v1(r->slots[i].secure))
            return MESH_ERR_BUSY;
    for(size_t i=0;i<r->streams.config.capacity;++i) if(r->slots[i].secure) {
        int rc=free_endpoint(&r->slots[i]);
        if(rc!=MESH_OK) return rc;
    }
    mesh_stream_registry_destroy_v1(&r->streams); free(r->slots); free(r); return MESH_OK;
}
int mesh_transport_endpoint_provision_v1(mesh_transport_endpoint_registry_t *r,
    const mesh_transport_secure_config_v1_t *secure,const uint8_t member_key[32],
    const uint8_t principal_key[32],const mesh_stream_transport_config_v1_t *stream,
    mesh_stream_transport_event_fn on_event,void *context,mesh_transport_endpoint_handle_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    if(!r || !secure || !stream || secure->network!=r->network ||
       !secure->delivery || (secure->delivery->mode!=MESH_DELIVERY_DIRECT &&
       secure->delivery->mode!=MESH_DELIVERY_ROUTED) ||
       (!secure->requester && !on_event) ||
       stream->send_high_watermark<MESH_STREAM_FIXED_HEADER_SIZE ||
       stream->send_high_watermark>MESH_STREAM_SEND_HWM_MAX ||
       stream->receive_timeout_ms<MESH_STREAM_RECV_TIMEOUT_MIN_MS ||
       stream->receive_timeout_ms>MESH_STREAM_RECV_TIMEOUT_MAX_MS ||
       !stream->window_update_threshold ||
       stream->window_update_threshold>stream->receiver.initial_receive_window)
        return MESH_ERR_INVALID_ARG;
    if(!r->registered) return MESH_ERR_CLOSED;
    mesh_transport_secure_t *session=NULL;
    mesh_transport_secure_config_v1_t selected=*secure;
    selected.record_plain_limit=stream->receiver.max_frame_size;
    int rc=mesh_transport_secure_create_v1(&selected,member_key,principal_key,&session);
    if(rc!=MESH_OK) return rc;
    mesh_transport_secure_endpoint_v1_t route;
    rc=mesh_transport_secure_endpoint_v1(session,&route);
    if(rc!=MESH_OK) goto bad;
    mesh_stream_receiver_session_v1_t sender;
    if(memcmp(stream->receiver.stream_id,route.admission.stream_id,MESH_STREAM_ID_SIZE) ||
       stream->receiver.stream_epoch!=route.admission.stream_epoch ||
       stream->receiver.max_frame_size>route.plain_limit ||
       mesh_stream_receiver_init_v1(&sender,&stream->receiver)!=MESH_STREAM_SESSION_OK) {
        rc=MESH_ERR_INVALID_ARG; goto bad;
    }
    endpoint_t *slot=NULL; size_t index=0u,peers=0u;
    for(size_t i=0;i<r->streams.config.capacity;++i) {
        endpoint_t *e=&r->slots[i];
        if(!e->secure) {
            if(!slot && e->generation!=UINT64_MAX) { slot=e; index=i; }
            continue;
        }
        if(!memcmp(e->route.ticket_prefix,route.ticket_prefix,16u)) {
            rc=MESH_ERR_ALREADY_EXISTS; goto bad;
        }
        if(!memcmp(e->route.admission.remote_peer_id,route.admission.remote_peer_id,32u)) {
            ++peers;
            if(e->route.admission.generation==route.admission.generation &&
               e->route.admission.stream_epoch==route.admission.stream_epoch &&
               !memcmp(e->route.admission.stream_id,route.admission.stream_id,MESH_STREAM_ID_SIZE)) {
                rc=MESH_ERR_ALREADY_EXISTS; goto bad;
            }
        }
    }
    if(!slot || peers>=r->streams.config.max_channels_per_peer) {
        rc=MESH_ERR_RESOURCE_EXHAUSTED; goto bad;
    }
    uint8_t *scratch=malloc(route.scratch_limit);
    if(!scratch) { rc=MESH_ERR_NO_MEMORY; goto bad; }
    slot->secure=session; slot->route=route; slot->config=*stream; slot->streams=&r->streams;
    slot->sender=sender; slot->on_event=on_event; slot->event_context=context;
    slot->scratch=scratch; ++slot->generation;
    out->registry=r; out->owner_generation=r->streams.config.owner_generation;
    out->slot=index; out->generation=slot->generation;
    return MESH_OK;
bad:
    (void)mesh_transport_secure_destroy_v1(session); return rc;
}
int mesh_transport_endpoint_activate_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h) {
    endpoint_t *e;
    int rc=lookup(r,h,&e); if(rc!=MESH_OK) return rc;
    if(e->closed) return e->result?e->result:MESH_ERR_CLOSED;
    if(e->activated) return MESH_ERR_ALREADY_EXISTS;
    rc=mesh_transport_secure_revalidate_v1(e->secure);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return rc; }
    e->activated=1;
    return MESH_OK;
}
static int send_frame(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,mesh_stream_frame_input_t *frame) {
    endpoint_t *e;
    int rc=lookup(r,h,&e); if(rc!=MESH_OK) return rc;
    if(!e->route.initiator) return MESH_ERR_INVALID_ARG;
    if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_CLOSED;
    rc=mesh_transport_secure_revalidate_v1(e->secure);
    if(rc!=MESH_OK) { close_endpoint(e,rc); return rc; }
    if(!e->ready || e->pending_kind || mesh_transport_secure_receive_pending_v1(e->secure) ||
       mesh_transport_secure_pending_v1(e->secure)) return MESH_ERR_BUSY;
    memcpy(frame->stream_id,e->sender.config.stream_id,MESH_STREAM_ID_SIZE);
    frame->stream_epoch=e->sender.config.stream_epoch;
    frame->sequence=e->sender.next_receive_sequence;
    frame->offset=e->sender.committed_offset;
    size_t len=0u,used=0u,required=0u;
    mesh_stream_receive_event_v1_t event;
    mesh_stream_receive_preparation_v1_t prep;
    mesh_stream_codec_result_t encoded=mesh_stream_frame_encode(frame,e->config.receiver.max_frame_size,
        e->scratch,e->route.scratch_limit,&len);
    if(encoded!=MESH_STREAM_CODEC_OK)
        return encoded==MESH_STREAM_CODEC_RESOURCE_EXHAUSTED?MESH_ERR_RESOURCE_EXHAUSTED:MESH_ERR_INVALID_ARG;
    mesh_stream_session_result_t sr=mesh_stream_receiver_prepare_v1(&e->sender,e->scratch,len,
        &event,&prep,&used,&required);
    if(sr!=MESH_STREAM_SESSION_OK || used!=len) {
        mesh_mgmt_crypto_wipe(e->scratch,len);
        if(sr==MESH_STREAM_SESSION_FLOW_CONTROL || sr==MESH_STREAM_SESSION_RESOURCE_EXHAUSTED)
            return MESH_ERR_RESOURCE_EXHAUSTED;
        if(sr==MESH_STREAM_SESSION_UNAUTHORIZED) return MESH_ERR_UNAUTHORIZED;
        return MESH_ERR_INVALID_ARG;
    }
    if(len>e->config.send_high_watermark) { mesh_mgmt_crypto_wipe(e->scratch,len); return MESH_ERR_RESOURCE_EXHAUSTED; }
    rc=mesh_transport_secure_send_record_v1(e->secure,e->scratch,len);
    mesh_mgmt_crypto_wipe(e->scratch,len);
    if(rc==MESH_OK) {
        e->prepared=prep; e->pending_size=len; e->pending_kind=2;
    } else if(mesh_transport_secure_state_v1(e->secure)==MESH_TRANSPORT_SECURE_CLOSED) close_endpoint(e,rc);
    return rc;
}
int mesh_transport_endpoint_open_stream_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,const mesh_stream_open_v1_t *open) {
    uint8_t metadata[MESH_STREAM_OPEN_METADATA_MAX];
    size_t length=0u;
    if(mesh_stream_open_metadata_encode_v1(open,metadata,&length)!=MESH_STREAM_SESSION_OK)
        return MESH_ERR_INVALID_ARG;
    mesh_stream_frame_input_t frame={.type=MESH_STREAM_FRAME_OPEN,.metadata=metadata,.metadata_len=length};
    return send_frame(r,h,&frame);
}
int mesh_transport_endpoint_write_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,const void *bytes,size_t length,uint8_t end_stream) {
    if(end_stream>1u) return MESH_ERR_INVALID_ARG;
    mesh_stream_frame_input_t frame={.type=MESH_STREAM_FRAME_DATA,
        .flags=end_stream?MESH_STREAM_FLAG_END_STREAM:0u,.payload=bytes,.payload_len=length};
    return send_frame(r,h,&frame);
}
static int send_terminal(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,uint8_t type,uint16_t reason) {
    uint8_t metadata[MESH_STREAM_REASON_METADATA_SIZE];
    mesh_stream_reason_metadata_encode_v1(reason,metadata);
    mesh_stream_frame_input_t frame={.type=type,.metadata=metadata,.metadata_len=sizeof(metadata)};
    return send_frame(r,h,&frame);
}
int mesh_transport_endpoint_finish_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,uint16_t reason) {
    return send_terminal(r,h,MESH_STREAM_FRAME_CLOSE,reason);
}
int mesh_transport_endpoint_cancel_stream_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,uint16_t reason) {
    return send_terminal(r,h,MESH_STREAM_FRAME_CANCEL,reason);
}
int mesh_transport_endpoint_query_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h,mesh_transport_endpoint_info_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    endpoint_t *e; int rc=lookup(r,h,&e); if(rc!=MESH_OK) return rc;
    memset(out,0,sizeof(*out));
    out->secure_state=mesh_transport_secure_state_v1(e->secure); out->result=e->result;
    out->pending=mesh_transport_secure_pending_v1(e->secure) || (!e->closed && e->pending_kind);
    out->initiator=e->route.initiator; out->activated=e->activated; out->plain_limit=e->route.plain_limit;
    if(e->route.initiator) {
        out->sender_state=e->sender.state; out->sent_offset=e->sender.committed_offset;
        out->send_limit=e->sender.state==MESH_STREAM_SESSION_AWAIT_OPEN ||
            e->sender.state==MESH_STREAM_SESSION_AWAIT_ACCEPT_SEND?0u:e->sender.receive_limit;
        out->next_send_sequence=e->sender.next_receive_sequence;
    }
    if(e->channel_registered) return stream_error(mesh_stream_registry_query_channel_v1(e->streams,e->channel,&out->receiver));
    return MESH_OK;
}
int mesh_transport_endpoint_close_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h) {
    endpoint_t *e; int rc=lookup(r,h,&e); if(rc!=MESH_OK) return rc;
    close_endpoint(e,MESH_OK); return MESH_OK;
}
int mesh_transport_endpoint_release_v1(mesh_transport_endpoint_registry_t *r,
    mesh_transport_endpoint_handle_v1_t h) {
    endpoint_t *e; int rc=lookup(r,h,&e); if(rc!=MESH_OK) return rc;
    if(mesh_transport_secure_state_v1(e->secure)!=MESH_TRANSPORT_SECURE_CLOSED) return MESH_ERR_BUSY;
    close_endpoint(e,MESH_OK); return free_endpoint(e);
}
