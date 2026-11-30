#include "mesh_fabric_state.h"
#include "mesh_mgmt_crypto.h"
#include <stdlib.h>
#include <string.h>

#define MESH_VPN_MEMBERSHIP_BODY_SIZE 20u
#define MESH_VPN_MEMBERSHIP_MAGIC "MVP1"

static void mesh_network_write_u16(uint8_t *out, uint16_t value) {
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void mesh_network_write_u32(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint16_t mesh_network_read_u16(const uint8_t *in) {
    return (uint16_t)(((uint16_t)in[0] << 8) | in[1]);
}

static uint32_t mesh_network_read_u32(const uint8_t *in) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}


static int mesh_network_bytes_are_zero(const uint8_t *bytes, size_t length) {
    uint8_t value = 0;
    size_t index;
    if (!bytes) {
        return 1;
    }
    for (index = 0; index < length; ++index) {
        value |= bytes[index];
    }
    return value == 0;
}


static int vpn_profile_valid(const mesh_vpn_membership_v1_t *p) {
    return p && p->ipv4_address && p->ipv4_prefix<=32u &&
        (p->roles & MESH_VPN_ROLE_ACCESS) &&
        !(p->roles & ~((uint32_t)MESH_VPN_ROLE_KNOWN_MASK));
}
static void vpn_profile_body(const mesh_vpn_membership_v1_t *p,uint8_t out[20]) {
    memset(out,0,20u);
    memcpy(out,MESH_VPN_MEMBERSHIP_MAGIC,4u);
    mesh_network_write_u16(out+4u,1u);
    mesh_network_write_u16(out+6u,MESH_VPN_MEMBERSHIP_WIRE_SIZE);
    mesh_network_write_u32(out+8u,p->ipv4_address);
    out[12]=p->ipv4_prefix;
    mesh_network_write_u32(out+16u,p->roles);
}
int mesh_vpn_membership_encode_v1(const mesh_vpn_membership_v1_t *p,uint8_t *out,
                                  size_t capacity,size_t *out_len) {
    if(!out_len) return MESH_ERR_INVALID_ARG;
    *out_len=0u;
    if(!vpn_profile_valid(p) || mesh_network_bytes_are_zero(p->signature,sizeof(p->signature)))
        return MESH_ERR_INVALID_ARG;
    if(!out || capacity<MESH_VPN_MEMBERSHIP_WIRE_SIZE) return MESH_ERR_RESOURCE_EXHAUSTED;
    vpn_profile_body(p,out);
    memcpy(out+MESH_VPN_MEMBERSHIP_BODY_SIZE,p->signature,sizeof(p->signature));
    *out_len=MESH_VPN_MEMBERSHIP_WIRE_SIZE;
    return MESH_OK;
}
int mesh_vpn_membership_decode_v1(const uint8_t *in,size_t length,mesh_vpn_membership_v1_t *p) {
    if(!p) return MESH_ERR_INVALID_ARG;
    memset(p,0,sizeof(*p));
    if(!in || length!=MESH_VPN_MEMBERSHIP_WIRE_SIZE ||
       memcmp(in,MESH_VPN_MEMBERSHIP_MAGIC,4u)!=0 ||
       mesh_network_read_u16(in+4u)!=1u ||
       mesh_network_read_u16(in+6u)!=MESH_VPN_MEMBERSHIP_WIRE_SIZE ||
       in[13] || in[14] || in[15]) return MESH_ERR_INVALID_ARG;
    p->ipv4_address=mesh_network_read_u32(in+8u);
    p->ipv4_prefix=in[12];
    p->roles=mesh_network_read_u32(in+16u);
    memcpy(p->signature,in+MESH_VPN_MEMBERSHIP_BODY_SIZE,sizeof(p->signature));
    if(!vpn_profile_valid(p) || mesh_network_bytes_are_zero(p->signature,sizeof(p->signature))) {
        memset(p,0,sizeof(*p));
        return MESH_ERR_INVALID_ARG;
    }
    return MESH_OK;
}
int mesh_vpn_membership_sign_v1(mesh_vpn_membership_v1_t *p,
    const mesh_network_membership_ticket_v1_t *member,const uint8_t private_key[32]) {
    uint8_t bytes[MESH_VPN_MEMBERSHIP_BODY_SIZE+MESH_NETWORK_SIGNATURE_SIZE];
    if(!vpn_profile_valid(p) || !member || !private_key ||
       mesh_network_bytes_are_zero(member->signature,sizeof(member->signature))) return MESH_ERR_INVALID_ARG;
    vpn_profile_body(p,bytes);
    memcpy(bytes+MESH_VPN_MEMBERSHIP_BODY_SIZE,member->signature,sizeof(member->signature));
    int rc=mesh_mgmt_ed25519_sign(private_key,bytes,sizeof(bytes),p->signature)
           ==MESH_MGMT_CRYPTO_OK ? MESH_OK : MESH_ERR_NETWORK;
    mesh_mgmt_crypto_wipe(bytes,sizeof(bytes));
    return rc;
}
int mesh_vpn_membership_verify_v1(const mesh_vpn_membership_v1_t *p,
    const mesh_network_membership_ticket_v1_t *member,const mesh_network_issuer_v1_t *issuer) {
    uint8_t bytes[MESH_VPN_MEMBERSHIP_BODY_SIZE+MESH_NETWORK_SIGNATURE_SIZE];
    if(!vpn_profile_valid(p) || !member || !issuer ||
       !mesh_mgmt_crypto_equal_32(member->issuer_key_id,issuer->key_id))
        return MESH_ERR_UNAUTHORIZED;
    vpn_profile_body(p,bytes);
    memcpy(bytes+MESH_VPN_MEMBERSHIP_BODY_SIZE,member->signature,sizeof(member->signature));
    int rc=mesh_mgmt_ed25519_verify(issuer->public_key,bytes,sizeof(bytes),p->signature)
           ==MESH_MGMT_CRYPTO_OK ? MESH_OK : MESH_ERR_UNAUTHORIZED;
    mesh_mgmt_crypto_wipe(bytes,sizeof(bytes));
    return rc;
}


static int mesh_network_prefix_contains(uint32_t network_address,
                                        uint8_t prefix,
                                        uint32_t candidate) {
    uint32_t mask;
    if (prefix > 32u) {
        return 0;
    }
    mask = prefix == 0u ? 0u : UINT32_MAX << (32u - prefix);
    return (network_address & mask) == (candidate & mask);
}

static uint32_t mesh_network_route_required_role(
    const mesh_vpn_route_v1_t *route) {
    if (!route) {
        return 0u;
    }
    return route->kind == MESH_VPN_ROUTE_SUBNET
               ? MESH_VPN_ROLE_SUBNET_ROUTER
               : route->kind == MESH_VPN_ROUTE_EXIT
                     ? MESH_VPN_ROLE_EXIT
                     : 0u;
}

static int mesh_network_route_compare(const void *left_value,
                                      const void *right_value) {
    const mesh_vpn_route_v1_t *left =
        (const mesh_vpn_route_v1_t *)left_value;
    const mesh_vpn_route_v1_t *right =
        (const mesh_vpn_route_v1_t *)right_value;
    int node_order;
    if (left->destination_network != right->destination_network) {
        return left->destination_network < right->destination_network ? -1 : 1;
    }
    if (left->prefix_length != right->prefix_length) {
        return left->prefix_length > right->prefix_length ? -1 : 1;
    }
    if (left->metric != right->metric) {
        return left->metric < right->metric ? -1 : 1;
    }
    node_order = memcmp(left->next_hop_node_id, right->next_hop_node_id,
                        MESH_NETWORK_IDENTITY_SIZE);
    if (node_order != 0) {
        return node_order;
    }
    return (int)left->kind - (int)right->kind;
}

static int mesh_network_route_is_better(
    const mesh_vpn_route_v1_t *candidate,
    const mesh_vpn_route_v1_t *current) {
    if (!current) {
        return 1;
    }
    if (candidate->prefix_length != current->prefix_length) {
        return candidate->prefix_length > current->prefix_length;
    }
    if (candidate->metric != current->metric) {
        return candidate->metric < current->metric;
    }
    return memcmp(candidate->next_hop_node_id, current->next_hop_node_id,
                  MESH_NETWORK_IDENTITY_SIZE) < 0;
}

static int mesh_network_spec_peer_authorized(
    const mesh_network_spec_v2_t *spec,
    const uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE]) {
    size_t peer_index;
    if (!spec || !node_id) {
        return 0;
    }
    for (peer_index = 0; peer_index < spec->authorized_peer_count;
         ++peer_index) {
        if (mesh_mgmt_crypto_equal_32(
                node_id, spec->authorized_peer_node_ids +
                             peer_index * MESH_NETWORK_IDENTITY_SIZE)) {
            return 1;
        }
    }
    return 0;
}

static int mesh_network_routes_validate(
    const mesh_fabric_t *fabric, const mesh_network_spec_v2_t *spec) {
    size_t index;
    const mesh_vpn_profile_spec_v1_t *vpn=spec->vpn;
    if (vpn->route_epoch == 0u ||
        vpn->route_count > MESH_VPN_ROUTE_HARD_LIMIT ||
        (vpn->route_count != 0u && !vpn->routes)) {
        return MESH_ERR_INVALID_ARG;
    }
    for (index = 0; index < vpn->route_count; ++index) {
        const mesh_vpn_route_v1_t *route = &vpn->routes[index];
        uint32_t required_role = mesh_network_route_required_role(route);
        uint32_t mask;
        size_t previous;
        if (route->prefix_length > 32u || required_role == 0u) {
            return MESH_ERR_INVALID_ARG;
        }
        mask = route->prefix_length == 0u
                   ? 0u
                   : UINT32_MAX << (32u - route->prefix_length);
        if (route->destination_network !=
                (route->destination_network & mask) ||
            (route->kind == MESH_VPN_ROUTE_EXIT &&
             (route->prefix_length != 0u ||
              route->destination_network != 0u)) ||
            (route->kind == MESH_VPN_ROUTE_SUBNET &&
             route->prefix_length == 0u) ||
            mesh_network_bytes_are_zero(route->next_hop_node_id,
                                        MESH_NETWORK_IDENTITY_SIZE)) {
            return MESH_ERR_INVALID_ARG;
        }
        if (mesh_mgmt_crypto_equal_32(route->next_hop_node_id,
                                      fabric->local_node_id)) {
            if ((vpn->membership.roles & required_role) == 0u) {
                return MESH_ERR_UNAUTHORIZED;
            }
        } else if (!mesh_network_spec_peer_authorized(
                       spec, route->next_hop_node_id)) {
            return MESH_ERR_UNAUTHORIZED;
        }
        for (previous = 0; previous < index; ++previous) {
            const mesh_vpn_route_v1_t *seen = &vpn->routes[previous];
            if (seen->destination_network == route->destination_network &&
                seen->prefix_length == route->prefix_length &&
                mesh_mgmt_crypto_equal_32(seen->next_hop_node_id,
                                          route->next_hop_node_id)) {
                return MESH_ERR_INVALID_ARG;
            }
        }
    }
    return MESH_OK;
}

static mesh_vpn_route_v1_t *mesh_network_routes_copy(
    const mesh_network_spec_v2_t *spec) {
    mesh_vpn_route_v1_t *routes;
    const mesh_vpn_profile_spec_v1_t *vpn=spec->vpn;
    if (vpn->route_count == 0u) {
        return NULL;
    }
    routes = (mesh_vpn_route_v1_t *)malloc(
        vpn->route_count * sizeof(*routes));
    if (!routes) {
        return NULL;
    }
    memcpy(routes, vpn->routes, vpn->route_count * sizeof(*routes));
    qsort(routes, vpn->route_count, sizeof(*routes),
          mesh_network_route_compare);
    return routes;
}

static int mesh_network_resolve_gateway(
    mesh_network_state_v2_t *network, uint32_t destination,
    uint64_t now_unix_s, const mesh_vpn_route_v1_t **out_route,
    mesh_network_binding_v2_t **out_binding) {
    const mesh_vpn_route_v1_t *best = NULL;
    mesh_network_binding_v2_t *best_binding = NULL;
    int saw_route = 0;
    int saw_local = 0;
    int saw_unauthorized = 0;
    size_t index;
    if (!network || !out_route || !out_binding) {
        return MESH_ERR_INVALID_ARG;
    }
    *out_route = NULL;
    *out_binding = NULL;
    for (index = 0; index < network->vpn.route_count; ++index) {
        const mesh_vpn_route_v1_t *route = &network->vpn.routes[index];
        mesh_network_binding_v2_t *binding;
        uint32_t required_role;
        if (!mesh_network_prefix_contains(route->destination_network,
                                          route->prefix_length,
                                          destination)) {
            continue;
        }
        saw_route = 1;
        if (mesh_mgmt_crypto_equal_32(route->next_hop_node_id,
                                      network->fabric->local_node_id)) {
            saw_local = 1;
            continue;
        }
        binding=mesh_fabric_find_binding(network->fabric,network,route->next_hop_node_id);
        if(!mesh_fabric_binding_current(binding,now_unix_s)) {
            continue;
        }
        required_role = mesh_network_route_required_role(route);
        if ((binding->vpn.roles & required_role) == 0u) {
            saw_unauthorized = 1;
            continue;
        }
        if (mesh_network_route_is_better(route, best)) {
            best = route;
            best_binding = binding;
        }
    }
    if (best) {
        *out_route = best;
        *out_binding = best_binding;
        return MESH_OK;
    }
    if (saw_unauthorized) {
        return MESH_ERR_UNAUTHORIZED;
    }
    if (saw_local && saw_route) {
        return MESH_ERR_UNSUPPORTED;
    }
    return MESH_ERR_NOT_FOUND;
}

static int mesh_network_accepts_gateway_destination(
    const mesh_network_state_v2_t *network, uint32_t destination) {
    size_t index;
    if (!network || !network->fabric) {
        return 0;
    }
    for (index = 0; index < network->vpn.route_count; ++index) {
        const mesh_vpn_route_v1_t *route = &network->vpn.routes[index];
        uint32_t required_role = mesh_network_route_required_role(route);
        if (mesh_mgmt_crypto_equal_32(route->next_hop_node_id,
                                      network->fabric->local_node_id) &&
            (network->vpn.membership.roles & required_role) != 0u &&
            mesh_network_prefix_contains(route->destination_network,
                                         route->prefix_length,
                                         destination)) {
            return 1;
        }
    }
    return 0;
}


static int mesh_network_ipv4_packet_valid(const uint8_t *packet,
                                          size_t packet_len,
                                          uint32_t expected_source,
                                          uint32_t expected_destination) {
    size_t header_len;
    uint16_t total_len;
    uint32_t source;
    uint32_t destination;
    if (!packet || packet_len < 20u || (packet[0] >> 4) != 4u) {
        return 0;
    }
    header_len = (size_t)(packet[0] & 0x0fu) * 4u;
    total_len = mesh_network_read_u16(packet + 2u);
    if (header_len < 20u || header_len > packet_len ||
        total_len < header_len || total_len != packet_len) {
        return 0;
    }
    source = mesh_network_read_u32(packet + 12u);
    destination = mesh_network_read_u32(packet + 16u);
    return source == expected_source && destination == expected_destination;
}



int mesh_vpn_profile_present(const mesh_vpn_profile_state_t *p) {
    return p->membership.ipv4_address!=0u;
}
void mesh_vpn_profile_destroy(mesh_vpn_profile_state_t *p) {
    free(p->routes);
    memset(p,0,sizeof(*p));
}
void mesh_vpn_profile_replace(mesh_vpn_profile_state_t *profile,mesh_vpn_profile_state_t *prepared) {
    if(mesh_vpn_profile_present(prepared)) {
        prepared->routed_packets_tx=profile->routed_packets_tx;
        prepared->routed_packets_rx=profile->routed_packets_rx;
        prepared->route_misses=profile->route_misses;
    }
    mesh_vpn_profile_destroy(profile);
    *profile=*prepared;
    memset(prepared,0,sizeof(*prepared));
}
int mesh_vpn_profile_prepare(const mesh_fabric_t *fabric,const mesh_network_spec_v2_t *spec,
                             mesh_vpn_profile_state_t *out) {
    memset(out,0,sizeof(*out));
    if(!spec->vpn) return MESH_OK;
    const mesh_vpn_profile_spec_v1_t *vpn=spec->vpn;
    if(spec->mtu<MESH_VPN_MTU_MIN || spec->mtu>MESH_VPN_MTU_MAX)
        return MESH_ERR_INVALID_ARG;
    const mesh_network_issuer_v1_t *issuer=mesh_fabric_find_issuer(fabric,spec->local_membership.issuer_key_id);
    if(!issuer || mesh_vpn_membership_verify_v1(&vpn->membership,&spec->local_membership,issuer)!=MESH_OK)
        return MESH_ERR_UNAUTHORIZED;
    int rc=mesh_network_routes_validate(fabric,spec);
    if(rc!=MESH_OK) return rc;
    mesh_vpn_route_v1_t *routes=mesh_network_routes_copy(spec);
    if(vpn->route_count && !routes) return MESH_ERR_NO_MEMORY;
    out->membership=vpn->membership;
    out->routes=routes; out->route_count=vpn->route_count; out->route_epoch=vpn->route_epoch;
    out->authorize_packet=vpn->authorize_packet;
    out->on_packet_received=vpn->on_packet_received; out->user_data=vpn->user_data;
    return MESH_OK;
}
int mesh_vpn_profile_encode(const mesh_vpn_profile_state_t *p,uint8_t *out,size_t capacity,size_t *length) {
    *length=0u;
    return mesh_vpn_profile_present(p) ? mesh_vpn_membership_encode_v1(&p->membership,out,capacity,length) : MESH_OK;
}
int mesh_vpn_peer_equal(const mesh_vpn_peer_state_t *a,const mesh_vpn_peer_state_t *b) {
    return a->ipv4_address==b->ipv4_address && a->ipv4_prefix==b->ipv4_prefix && a->roles==b->roles;
}
int mesh_vpn_peer_verify(const mesh_network_state_v2_t *network,const uint8_t remote[32],
    const mesh_network_membership_ticket_v1_t *member,const mesh_network_issuer_v1_t *issuer,
    const uint8_t *extension,size_t length,mesh_vpn_peer_state_t *out) {
    memset(out,0,sizeof(*out));
    if(!length) return MESH_OK;
    mesh_vpn_membership_v1_t vpn;
    if(mesh_vpn_membership_decode_v1(extension,length,&vpn)!=MESH_OK ||
       mesh_vpn_membership_verify_v1(&vpn,member,issuer)!=MESH_OK) return MESH_ERR_UNAUTHORIZED;
    if(mesh_vpn_profile_present(&network->vpn) &&
       !mesh_network_prefix_contains(network->vpn.membership.ipv4_address,
           network->vpn.membership.ipv4_prefix,vpn.ipv4_address)) return MESH_ERR_UNAUTHORIZED;
    for(mesh_network_binding_v2_t *b=network->fabric->bindings;b;b=b->next) {
        if(b->network==network && b->vpn.ipv4_address==vpn.ipv4_address &&
           !mesh_mgmt_crypto_equal_32(b->node_id,remote)) return MESH_ERR_CONFLICT;
    }
    out->ipv4_address=vpn.ipv4_address; out->ipv4_prefix=vpn.ipv4_prefix; out->roles=vpn.roles;
    return MESH_OK;
}
static mesh_network_binding_v2_t *vpn_find_destination(mesh_network_state_v2_t *network,uint32_t dest) {
    for(mesh_network_binding_v2_t *p=network->fabric->bindings;p;p=p->next)
        if(p->network==network && p->vpn.ipv4_address && p->vpn.ipv4_address==dest) return p;
    return NULL;
}
/* VPN is an ordinary registered upper protocol. It owns IPv4 parsing,
 * member-to-address resolution and one-hop terminal gateway policy. */
static int vpn_authorize(mesh_network_t *handle,mesh_network_packet_direction_v2_t direction,
                         const uint8_t remote[32],const uint8_t *packet,size_t len,void *context) {
    mesh_network_state_v2_t *network=context;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    mesh_network_binding_v2_t *b=mesh_fabric_find_binding(network->fabric,network,remote);
    if(!mesh_vpn_profile_present(vpn) || !b || !b->vpn.ipv4_address || len<20u) return 0;
    uint32_t destination=mesh_network_read_u32(packet+16u);
    if(direction==MESH_NETWORK_PACKET_IN) {
        if(!mesh_network_ipv4_packet_valid(packet,len,b->vpn.ipv4_address,destination) ||
           (destination!=vpn->membership.ipv4_address &&
            !mesh_network_accepts_gateway_destination(network,destination))) return 0;
    } else {
        if(!mesh_network_ipv4_packet_valid(packet,len,vpn->membership.ipv4_address,destination)) return 0;
        if(destination!=b->vpn.ipv4_address) {
            /* A known member destination is not a gateway destination.
             * Do not reinterpret an expired admitted member as a route miss. */
            mesh_network_binding_v2_t *direct=vpn_find_destination(network,destination);
            if(direct && direct->active) return 0;
            /* Only a configured and role-authorized gateway may receive
             * a non-member destination. Fabric never interprets IP. */
            const mesh_vpn_route_v1_t *route=NULL;
            mesh_network_binding_v2_t *gateway=NULL;
            if(mesh_network_resolve_gateway(network,destination,mesh_fabric_now_unix_s(),&route,&gateway)!=MESH_OK ||
               gateway!=b) return 0;
        }
    }
    return !vpn->authorize_packet ||
        vpn->authorize_packet(handle,direction,remote,packet,len,vpn->user_data);
}
static void vpn_receive(mesh_network_t *handle,const uint8_t remote[32],const uint8_t *packet,
                        size_t len,void *context) {
    mesh_network_state_v2_t *network=context;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    if(mesh_network_read_u32(packet+16u)!=vpn->membership.ipv4_address) vpn->routed_packets_rx++;
    if(vpn->on_packet_received) vpn->on_packet_received(handle,remote,packet,len,vpn->user_data);
}
mesh_fabric_protocol_v1_t mesh_vpn_profile_protocol(mesh_network_state_v2_t *network) {
    mesh_fabric_protocol_v1_t p={.protocol_id=MESH_VPN_PROTOCOL_ID,.major=1u,
        .authorize=vpn_authorize,.receive=vpn_receive,.context=network};
    return p;
}
int mesh_vpn_send_packet_v1(mesh_network_t *handle,const uint8_t *packet,size_t len,
                            mesh_fabric_send_terminal_fn complete,void *context) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !packet || !complete) return MESH_ERR_INVALID_ARG;
    if(!mesh_vpn_profile_present(&network->vpn)) return MESH_ERR_UNSUPPORTED;
    if(len<20u || len>network->mtu) return MESH_ERR_INVALID_ARG;
    uint32_t destination=mesh_network_read_u32(packet+16u);
    if(!mesh_network_ipv4_packet_valid(packet,len,network->vpn.membership.ipv4_address,destination))
        return MESH_ERR_INVALID_ARG;
    mesh_network_binding_v2_t *b=vpn_find_destination(network,destination);
    const uint64_t now=mesh_fabric_now_unix_s();
    int routed=0;
    if(b && b->active && !mesh_fabric_binding_current(b,now)) return MESH_ERR_UNAUTHORIZED;
    if(!b || !b->active) {
        const mesh_vpn_route_v1_t *route=NULL;
        int rc=mesh_network_resolve_gateway(network,destination,now,&route,&b);
        if(rc!=MESH_OK) { network->vpn.route_misses++; return rc; }
        routed=1;
    }
    int rc=mesh_network_send_frame_v1(handle,b->node_id,b->service_member_generation,
        MESH_VPN_PROTOCOL_ID,1u,0u,packet,len,complete,context);
    if(rc==MESH_OK && routed) network->vpn.routed_packets_tx++;
    return rc;
}
int mesh_vpn_get_status_v1(mesh_network_t *handle,mesh_vpn_status_v1_t *out) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !out) return MESH_ERR_INVALID_ARG;
    const mesh_vpn_profile_state_t *p=&network->vpn;
    memset(out,0,sizeof(*out));
    if(!mesh_vpn_profile_present(p)) return MESH_ERR_UNSUPPORTED;
    out->ipv4_address=p->membership.ipv4_address; out->ipv4_prefix=p->membership.ipv4_prefix;
    out->route_epoch=p->route_epoch; out->route_count=p->route_count;
    out->routed_packets_tx=p->routed_packets_tx; out->routed_packets_rx=p->routed_packets_rx;
    out->route_misses=p->route_misses;
    return MESH_OK;
}

int mesh_vpn_get_route_v1(mesh_network_t *network_handle, size_t index,
                              mesh_vpn_route_v1_t *out_route) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    if (!network || !out_route) {
        return MESH_ERR_INVALID_ARG;
    }
    if (network->lifecycle == MESH_NETWORK_TOMBSTONED) {
        return MESH_ERR_CLOSED;
    }
    if (index >= network->vpn.route_count) {
        return MESH_ERR_NOT_FOUND;
    }
    *out_route = network->vpn.routes[index];
    return MESH_OK;
}

int mesh_vpn_lookup_route_v1(mesh_network_t *network_handle,
                                 uint32_t destination_ipv4,
                                 mesh_vpn_route_v1_t *out_route) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    const mesh_vpn_route_v1_t *best = NULL;
    size_t index;
    if (!network || !out_route) {
        return MESH_ERR_INVALID_ARG;
    }
    if (network->lifecycle == MESH_NETWORK_TOMBSTONED) {
        return MESH_ERR_CLOSED;
    }
    for (index = 0u; index < network->vpn.route_count; ++index) {
        const mesh_vpn_route_v1_t *candidate = &network->vpn.routes[index];
        if (mesh_network_prefix_contains(candidate->destination_network,
                                         candidate->prefix_length,
                                         destination_ipv4) &&
            mesh_network_route_is_better(candidate, best)) {
            best = candidate;
        }
    }
    if (!best) {
        return MESH_ERR_NOT_FOUND;
    }
    *out_route = *best;
    return MESH_OK;
}

