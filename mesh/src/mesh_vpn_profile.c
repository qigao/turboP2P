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

/* One verified VPN credential per current Fabric link. No remote address
 * or VPN role is stored in the generic binding. */
struct mesh_vpn_enroll_terminal_s {
    unsigned refs;
    int settled,success;
};
static void enrollment_release(mesh_vpn_enroll_terminal_t *p) {
    if(p && --p->refs==0u) free(p);
}
static void enrollment_terminal(void *context,const mesh_fabric_send_terminal_v1_t *t) {
    mesh_vpn_enroll_terminal_t *p=context;
    p->settled=1;
    p->success=t->native_status==P2P_OK && t->admission_current;
    enrollment_release(p);
}
static void peer_clear(mesh_vpn_peer_state_t *peer) {
    enrollment_release(peer->pending);
    memset(peer,0,sizeof(*peer));
}
static int peer_current(mesh_network_t *network,const mesh_vpn_peer_state_t *peer) {
    mesh_fabric_member_link_v1_t link;
    return peer->link_generation &&
        mesh_network_get_member_link_v1(network,peer->member_id,&link)==MESH_OK &&
        link.state==MESH_FABRIC_MEMBER_READY && link.generation==peer->link_generation;
}
static mesh_vpn_peer_state_t *peer_find(mesh_vpn_profile_state_t *vpn,const uint8_t remote[32]) {
    for(size_t i=0;i<vpn->peer_capacity;++i) {
        mesh_vpn_peer_state_t *p=&vpn->peers[i];
        if(p->link_generation && mesh_mgmt_crypto_equal_32(p->member_id,remote)) return p;
    }
    return NULL;
}
static mesh_vpn_peer_state_t *peer_ensure(mesh_network_t *network,mesh_vpn_profile_state_t *vpn,
                                        const mesh_fabric_member_link_v1_t *link) {
    mesh_vpn_peer_state_t *p=peer_find(vpn,link->remote_member_id);
    if(p && p->link_generation==link->generation) return p;
    if(p) peer_clear(p);
    for(size_t i=0;i<vpn->peer_capacity;++i) {
        mesh_vpn_peer_state_t *entry=&vpn->peers[i];
        if(entry->link_generation && !peer_current(network,entry)) peer_clear(entry);
        if(!entry->link_generation) {
            memcpy(entry->member_id,link->remote_member_id,32u);
            entry->link_generation=link->generation;
            return entry;
        }
    }
    return NULL;
}
static int peer_ready(mesh_network_t *network,const mesh_vpn_peer_state_t *p) {
    return p && p->verified && p->local_sent && !p->failed && peer_current(network,p);
}
static mesh_vpn_peer_state_t *vpn_find_destination(mesh_vpn_profile_state_t *vpn,uint32_t dest) {
    for(size_t i=0;i<vpn->peer_capacity;++i)
        if(vpn->peers[i].verified && vpn->peers[i].credential.ipv4_address==dest) return &vpn->peers[i];
    return NULL;
}
static int mesh_network_resolve_gateway(mesh_network_state_v2_t *network,uint32_t dest,
                                         mesh_vpn_peer_state_t **out) {
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    const mesh_vpn_route_v1_t *best=NULL;
    int local=0,denied=0;
    *out=NULL;
    for(size_t i=0;i<vpn->route_count;++i) {
        const mesh_vpn_route_v1_t *route=&vpn->routes[i];
        if(!mesh_network_prefix_contains(route->destination_network,route->prefix_length,dest)) continue;
        if(mesh_mgmt_crypto_equal_32(route->next_hop_node_id,network->fabric->local_node_id)) {
            local=1;
            continue;
        }
        mesh_vpn_peer_state_t *p=peer_find(vpn,route->next_hop_node_id);
        if(!peer_ready(network->handle,p)) continue;
        if(!(p->credential.roles & mesh_network_route_required_role(route))) {
            denied=1; continue;
        }
        if(mesh_network_route_is_better(route,best)) { best=route; *out=p; }
    }
    if(best) return MESH_OK;
    if(denied) return MESH_ERR_UNAUTHORIZED;
    return local ? MESH_ERR_UNSUPPORTED : MESH_ERR_NOT_FOUND;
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
    for(size_t i=0;i<p->peer_capacity;++i) peer_clear(&p->peers[i]);
    free(p->peers);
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
    if(spec->mtu<=MESH_VPN_MTU_MIN || spec->mtu>MESH_VPN_MTU_MAX+1u)
        return MESH_ERR_INVALID_ARG;
    const mesh_network_issuer_v1_t *issuer=mesh_fabric_find_issuer(fabric,spec->local_membership.issuer_key_id);
    if(!issuer || mesh_vpn_membership_verify_v1(&vpn->membership,&spec->local_membership,issuer)!=MESH_OK)
        return MESH_ERR_UNAUTHORIZED;
    int rc=mesh_network_routes_validate(fabric,spec);
    if(rc!=MESH_OK) return rc;
    mesh_vpn_route_v1_t *routes=mesh_network_routes_copy(spec);
    if(vpn->route_count && !routes) return MESH_ERR_NO_MEMORY;
    size_t wire_len=0u;
    rc=mesh_vpn_membership_encode_v1(&vpn->membership,out->local_wire,sizeof(out->local_wire),&wire_len);
    if(rc!=MESH_OK) { free(routes); return rc; }
    if(spec->authorized_peer_count) {
        out->peers=calloc(spec->authorized_peer_count,sizeof(*out->peers));
        if(!out->peers) { free(routes); return MESH_ERR_NO_MEMORY; }
    }
    out->peer_capacity=spec->authorized_peer_count;
    out->membership=vpn->membership;
    out->routes=routes; out->route_count=vpn->route_count; out->route_epoch=vpn->route_epoch;
    out->authorize_packet=vpn->authorize_packet;
    out->on_packet_received=vpn->on_packet_received; out->user_data=vpn->user_data;
    return MESH_OK;
}
/* The VPN wire is protocol 1/2.0, with one explicit kind byte.
 * ENROLL_REQUEST/RESPONSE carry exactly one MVP1 credential; IPv4
 * carries one validated packet. No raw-IP or extended-OPEN fallback. */
static int accept_enrollment(mesh_network_t *handle,mesh_vpn_profile_state_t *vpn,
    const uint8_t remote[32],const uint8_t *wire,size_t len) {
    if(len!=1u+MESH_VPN_MEMBERSHIP_WIRE_SIZE) return 0;
    mesh_fabric_member_link_v1_t link;
    mesh_fabric_membership_proof_v1_t proof;
    mesh_vpn_membership_v1_t credential;
    if(mesh_network_get_member_link_v1(handle,remote,&link)!=MESH_OK ||
       link.state!=MESH_FABRIC_MEMBER_READY ||
       mesh_network_get_member_proof_v1(handle,remote,link.generation,&proof)!=MESH_OK ||
       mesh_vpn_membership_decode_v1(wire+1u,len-1u,&credential)!=MESH_OK ||
       mesh_vpn_membership_verify_v1(&credential,&proof.member,&proof.issuer)!=MESH_OK ||
       credential.ipv4_address==vpn->membership.ipv4_address ||
       !mesh_network_prefix_contains(vpn->membership.ipv4_address,vpn->membership.ipv4_prefix,
                                    credential.ipv4_address)) return 0;
    for(size_t i=0;i<vpn->peer_capacity;++i) {
        mesh_vpn_peer_state_t *p=&vpn->peers[i];
        if(!p->verified || !peer_current(handle,p)) continue;
        if(mesh_mgmt_crypto_equal_32(p->member_id,remote)) {
            /* An existing link cannot acquire a different VPN credential. */
            if(memcmp(p->credential.signature,credential.signature,64u)!=0) return 0;
        } else if(p->credential.ipv4_address==credential.ipv4_address) return 0;
    }
    mesh_vpn_peer_state_t *p=peer_ensure(handle,vpn,&link);
    if(!p) return 0;
    p->credential=credential;
    p->verified=1;
    if(wire[0]==MESH_VPN_KIND_ENROLL_REQUEST && !p->replied) p->reply_due=1;
    return 1;
}
static int vpn_authorize(mesh_network_t *handle,mesh_network_packet_direction_v2_t direction,
                         const uint8_t remote[32],const uint8_t *wire,size_t len,void *context) {
    mesh_network_state_v2_t *network=context;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    if(!len) return 0;
    if(wire[0]==MESH_VPN_KIND_ENROLL_REQUEST || wire[0]==MESH_VPN_KIND_ENROLL_RESPONSE) {
        if(direction==MESH_NETWORK_PACKET_IN) return accept_enrollment(handle,vpn,remote,wire,len);
        return len==1u+sizeof(vpn->local_wire) && memcmp(wire+1u,vpn->local_wire,sizeof(vpn->local_wire))==0;
    }
    if(wire[0]!=MESH_VPN_KIND_IPV4 || len<21u) return 0;
    const uint8_t *packet=wire+1u;
    --len;
    mesh_vpn_peer_state_t *p=peer_find(vpn,remote);
    if(!p || !p->verified || p->failed || !peer_current(handle,p)) return 0;
    const uint32_t dest=mesh_network_read_u32(packet+16u);
    if(direction==MESH_NETWORK_PACKET_IN) {
        if(!mesh_network_ipv4_packet_valid(packet,len,p->credential.ipv4_address,dest) ||
           (dest!=vpn->membership.ipv4_address &&
            !mesh_network_accepts_gateway_destination(network,dest))) return 0;
    } else {
        if(!p->local_sent ||
           !mesh_network_ipv4_packet_valid(packet,len,vpn->membership.ipv4_address,dest)) return 0;
        if(dest!=p->credential.ipv4_address) {
            mesh_vpn_peer_state_t *direct=vpn_find_destination(vpn,dest);
            if(direct && peer_current(handle,direct)) return 0;
            mesh_vpn_peer_state_t *gateway=NULL;
            if(mesh_network_resolve_gateway(network,dest,&gateway)!=MESH_OK || gateway!=p) return 0;
        }
    }
    return !vpn->authorize_packet ||
        vpn->authorize_packet(handle,direction,remote,packet,len,vpn->user_data);
}
static void vpn_receive(mesh_network_t *handle,const uint8_t remote[32],const uint8_t *wire,
                        size_t len,void *context) {
    if(wire[0]!=MESH_VPN_KIND_IPV4) return; /* enrollment committed by authorization */
    mesh_network_state_v2_t *network=context;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    const uint8_t *packet=wire+1u;
    if(mesh_network_read_u32(packet+16u)!=vpn->membership.ipv4_address) vpn->routed_packets_rx++;
    if(vpn->on_packet_received) vpn->on_packet_received(handle,remote,packet,len-1u,vpn->user_data);
}
static void vpn_progress(mesh_network_t *handle,void *context) {
    mesh_network_state_v2_t *network=context;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    mesh_fabric_member_link_v1_t links[MESH_NETWORK_PEER_HARD_LIMIT];
    size_t count=0u;
    if(mesh_network_copy_member_links_v1(handle,links,MESH_NETWORK_PEER_HARD_LIMIT,&count)!=MESH_OK) return;
    for(size_t i=0;i<vpn->peer_capacity;++i) {
        mesh_vpn_peer_state_t *p=&vpn->peers[i];
        if(p->link_generation && !peer_current(handle,p)) peer_clear(p);
        if(p->pending && p->pending->settled) {
            if(p->pending->success) p->local_sent=1;
            else p->failed=1;
            enrollment_release(p->pending);
            p->pending=NULL;
        }
    }
    for(size_t i=0;i<count;++i) {
        if(links[i].state!=MESH_FABRIC_MEMBER_READY) continue;
        mesh_vpn_peer_state_t *p=peer_ensure(handle,vpn,&links[i]);
        if(!p || p->failed || p->pending) continue;
        const int reply=p->reply_due && !p->replied;
        if(!reply && p->requested) continue;
        /* Do not enter native admission when the Fabric callback budget is
         * already full. This schedules unsent work, not a wire retry. */
        mesh_fabric_status_v2_t status={.struct_size=sizeof(status)};
        if(mesh_fabric_get_status_v2(network->fabric,&status)!=MESH_OK ||
           status.pending_sends>=status.max_pending_sends) return;
        mesh_vpn_enroll_terminal_t *pending=calloc(1,sizeof(*pending));
        if(!pending) { p->failed=1; return; }
        pending->refs=2u;
        p->pending=pending;
        p->requested=1;
        if(reply) { p->replied=1; p->reply_due=0; }
        uint8_t wire[1u+MESH_VPN_MEMBERSHIP_WIRE_SIZE];
        wire[0]=reply ? MESH_VPN_KIND_ENROLL_RESPONSE : MESH_VPN_KIND_ENROLL_REQUEST;
        memcpy(wire+1u,vpn->local_wire,sizeof(vpn->local_wire));
        const int rc=mesh_network_send_frame_v1(handle,p->member_id,p->link_generation,
            MESH_VPN_PROTOCOL_ID,MESH_VPN_PROTOCOL_MAJOR,0u,wire,sizeof(wire),enrollment_terminal,pending);
        if(rc!=MESH_OK) {
            p->pending=NULL;
            p->failed=1;
            /* No native terminal on rejected admission. */
            enrollment_release(pending);
            enrollment_release(pending);
        }
        return; /* bounded: one new enrollment frame per profile per poll */
    }
}
mesh_fabric_protocol_v1_t mesh_vpn_profile_protocol(mesh_network_state_v2_t *network) {
    mesh_fabric_protocol_v1_t p={.protocol_id=MESH_VPN_PROTOCOL_ID,.major=MESH_VPN_PROTOCOL_MAJOR,
        .authorize=vpn_authorize,.receive=vpn_receive,.context=network,.progress=vpn_progress};
    return p;
}
int mesh_vpn_send_packet_v1(mesh_network_t *handle,const uint8_t *packet,size_t len,
                            mesh_fabric_send_terminal_fn complete,void *context) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !packet || !complete) return MESH_ERR_INVALID_ARG;
    mesh_vpn_profile_state_t *vpn=&network->vpn;
    if(!mesh_vpn_profile_present(vpn)) return MESH_ERR_UNSUPPORTED;
    if(len<20u || len>=network->mtu) return MESH_ERR_INVALID_ARG;
    const uint32_t dest=mesh_network_read_u32(packet+16u);
    if(!mesh_network_ipv4_packet_valid(packet,len,vpn->membership.ipv4_address,dest)) return MESH_ERR_INVALID_ARG;
    mesh_vpn_peer_state_t *p=vpn_find_destination(vpn,dest);
    int routed=0;
    if(p && !peer_ready(handle,p)) return MESH_ERR_UNAUTHORIZED;
    if(!p) {
        const int rc=mesh_network_resolve_gateway(network,dest,&p);
        if(rc!=MESH_OK) { vpn->route_misses++; return rc; }
        routed=1;
    }
    uint8_t wire[MESH_VPN_MTU_MAX+1u];
    wire[0]=MESH_VPN_KIND_IPV4;
    memcpy(wire+1u,packet,len);
    const int rc=mesh_network_send_frame_v1(handle,p->member_id,p->link_generation,
        MESH_VPN_PROTOCOL_ID,MESH_VPN_PROTOCOL_MAJOR,0u,wire,len+1u,complete,context);
    if(rc==MESH_OK && routed) vpn->routed_packets_tx++;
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
    for(size_t i=0;i<p->peer_capacity;++i)
        if(peer_ready(handle,&p->peers[i])) out->ready_members++;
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

