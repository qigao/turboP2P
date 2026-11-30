#include "mesh_service_scope.h"
#include <string.h>

static int nonzero(const uint8_t *p,size_t n) {
    uint8_t bits=0u;
    for (size_t i=0u;i<n;++i) bits|=p[i];
    return bits!=0u;
}
static void write_be(uint8_t *p,size_t n,uint64_t value) {
    for (size_t i=n;i>0u;--i) {
        p[i-1u]=(uint8_t)value;
        value>>=8u;
    }
}
static uint64_t read_be(const uint8_t *p,size_t n) {
    uint64_t value=0u;
    for (size_t i=0u;i<n;++i) value=(value<<8u)|p[i];
    return value;
}
int mesh_service_scope_valid_v1(const mesh_service_scope_v1_t *s) {
    return s && nonzero(s->network_uid,sizeof(s->network_uid)) &&
        nonzero(s->service_id,sizeof(s->service_id)) && s->protocol_id &&
        s->protocol_major && s->network_generation && s->policy_epoch &&
        s->capabilities && nonzero(s->resource_digest,sizeof(s->resource_digest));
}
int mesh_service_scope_encode_v1(const mesh_service_scope_v1_t *s,
                                  uint8_t out[MESH_SERVICE_SCOPE_WIRE_SIZE]) {
    if (!out || !mesh_service_scope_valid_v1(s)) return 0;
    memcpy(out,s->network_uid,16u);
    memcpy(out+16u,s->service_id,32u);
    write_be(out+48u,4u,s->protocol_id);
    write_be(out+52u,2u,s->protocol_major);
    write_be(out+54u,2u,s->protocol_minor);
    write_be(out+56u,8u,s->network_generation);
    write_be(out+64u,8u,s->policy_epoch);
    write_be(out+72u,8u,s->capabilities);
    memcpy(out+80u,s->resource_digest,32u);
    return 1;
}
int mesh_service_scope_decode_v1(const uint8_t *in,size_t length,
                                  mesh_service_scope_v1_t *s) {
    if (!s) return 0;
    memset(s,0,sizeof(*s));
    if (!in || length!=MESH_SERVICE_SCOPE_WIRE_SIZE) return 0;
    memcpy(s->network_uid,in,16u);
    memcpy(s->service_id,in+16u,32u);
    s->protocol_id=(uint32_t)read_be(in+48u,4u);
    s->protocol_major=(uint16_t)read_be(in+52u,2u);
    s->protocol_minor=(uint16_t)read_be(in+54u,2u);
    s->network_generation=read_be(in+56u,8u);
    s->policy_epoch=read_be(in+64u,8u);
    s->capabilities=read_be(in+72u,8u);
    memcpy(s->resource_digest,in+80u,32u);
    if (!mesh_service_scope_valid_v1(s)) {
        memset(s,0,sizeof(*s));
        return 0;
    }
    return 1;
}
int mesh_service_scope_equal_v1(const mesh_service_scope_v1_t *a,
                                 const mesh_service_scope_v1_t *b) {
    uint8_t x[MESH_SERVICE_SCOPE_WIRE_SIZE],y[MESH_SERVICE_SCOPE_WIRE_SIZE];
    return mesh_service_scope_encode_v1(a,x) &&
           mesh_service_scope_encode_v1(b,y) && memcmp(x,y,sizeof(x))==0;
}
