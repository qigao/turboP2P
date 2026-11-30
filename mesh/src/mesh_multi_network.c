#include "turbo_mesh_multi_network.h"
#include "mesh_multi_network_internal.h"
#include "mesh_mgmt_crypto.h"

#include <crypto/sha256.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MESH_NETWORK_TICKET_MAGIC "MFM1"
#define MESH_NETWORK_TICKET_VERSION 1u
#define MESH_NETWORK_TICKET_BODY_SIZE 224u
#define MESH_NETWORK_TICKET_WIRE_SIZE MESH_MEMBERSHIP_WIRE_SIZE
#define MESH_VPN_MEMBERSHIP_BODY_SIZE 20u
#define MESH_VPN_MEMBERSHIP_MAGIC "MVP1"

#define MESH_NETWORK_FRAME_MAGIC "TMF2"
#define MESH_NETWORK_FRAME_VERSION 2u
#define MESH_NETWORK_FRAME_HEADER_SIZE 144u
#define MESH_NETWORK_FRAME_KIND_OPEN 1u
#define MESH_NETWORK_FRAME_KIND_DATA 2u
#define MESH_NETWORK_FRAME_KIND_CLOSE 3u
#define MESH_NETWORK_FRAME_KIND_ACCEPT 4u
typedef enum {
    MESH_FABRIC_CREATED = 1,
    MESH_FABRIC_RUNNING = 2,
    MESH_FABRIC_DRAINING = 3,
    MESH_FABRIC_CLOSED = 4,
} mesh_fabric_lifecycle_v2_t;

typedef struct mesh_network_state_v2_s mesh_network_state_v2_t;

typedef struct mesh_network_binding_v2_s {
    mesh_network_state_v2_t *network;
    uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE];
    uint32_t ipv4_address;
    uint8_t ipv4_prefix;
    uint64_t membership_generation;
    uint64_t node_key_epoch;
    uint64_t not_before_unix_s;
    uint64_t not_after_unix_s;
    uint64_t service_member_generation;
    uint32_t roles;
    uint64_t last_rx_sequence;
    uint64_t next_tx_sequence;
    uint64_t local_link_id,remote_link_id;
    uint8_t remote_open_digest[32];
    int active;
    int open_sent,accept_sent,accept_received;
    struct mesh_network_binding_v2_s *next;
} mesh_network_binding_v2_t;

struct mesh_network_state_v2_s {
    mesh_fabric_t *fabric;
    mesh_network_t *handle;
    mesh_network_uid_t uid;
    char name[MESH_NETWORK_NAME_MAX + 1u];
    uint64_t generation;
    uint64_t policy_epoch;
    uint16_t mtu;
    mesh_network_lifecycle_v2_t lifecycle;
    mesh_network_attach_mode_v2_t attach_mode;
    mesh_network_membership_ticket_v1_t local_membership;
    mesh_vpn_membership_v1_t local_vpn;
    uint8_t *authorized_peer_node_ids;
    size_t authorized_peer_count;
    uint64_t route_epoch;
    mesh_network_route_v2_t *routes;
    size_t route_count;
    mesh_network_packet_authorizer_v2_fn authorize_packet;
    mesh_network_packet_received_v2_fn on_packet_received;
    void *user_data;
    mesh_fabric_protocol_v1_t protocols[MESH_FABRIC_PROTOCOL_LIMIT];
    uint64_t protocol_generations[MESH_FABRIC_PROTOCOL_LIMIT];
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t rejected_frames;
    uint64_t replay_drops;
    uint64_t routed_packets_tx;
    uint64_t routed_packets_rx;
    uint64_t route_misses;
    struct mesh_network_state_v2_s *next;
};

struct mesh_fabric_s {
    mesh_network_t *underlay;
    uint8_t mesh_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t local_node_id[MESH_NETWORK_IDENTITY_SIZE];
    mesh_network_issuer_v1_t *issuers;
    size_t issuer_count;
    mesh_network_state_v2_t *networks;
    mesh_network_binding_v2_t *bindings;
    size_t network_count;
    size_t binding_count;
    uint64_t next_service_member_generation;
    uint64_t next_link_id;
    uint64_t next_protocol_generation;
    size_t pending_sends,max_pending_sends;
    size_t max_networks;
    size_t max_bindings;
    size_t max_packet_size;
    mesh_fabric_lifecycle_v2_t lifecycle;
    unsigned int dispatch_depth;
    uint64_t rejected_frames;
    uint64_t unauthorized_opens;
    uint64_t capacity_rejections;
};

typedef struct {
    uint8_t kind;
    mesh_network_uid_t network_uid;
    uint64_t generation;
    uint64_t policy_epoch;
    uint8_t source_node_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t destination_node_id[MESH_NETWORK_IDENTITY_SIZE];
    uint64_t sequence;
    uint32_t protocol_id;
    uint16_t protocol_major,protocol_minor;
    uint64_t source_link_id,destination_link_id;
    const uint8_t *payload;
    size_t payload_len;
} mesh_network_frame_view_v2_t;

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

static void mesh_network_write_u64(uint8_t *out, uint64_t value) {
    size_t index;
    for (index = 0; index < 8u; ++index) {
        out[index] = (uint8_t)(value >> (56u - index * 8u));
    }
}

static uint16_t mesh_network_read_u16(const uint8_t *in) {
    return (uint16_t)(((uint16_t)in[0] << 8) | in[1]);
}

static uint32_t mesh_network_read_u32(const uint8_t *in) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static uint64_t mesh_network_read_u64(const uint8_t *in) {
    uint64_t value = 0;
    size_t index;
    for (index = 0; index < 8u; ++index) {
        value = (value << 8) | in[index];
    }
    return value;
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

static int mesh_network_uid_equal(const mesh_network_uid_t *left,
                                  const mesh_network_uid_t *right) {
    return left && right &&
           mesh_mgmt_crypto_equal_16(left->bytes, right->bytes);
}

static uint64_t mesh_network_now_unix_s(void) {
    time_t now = time(NULL);
    return now < 0 ? 0u : (uint64_t)now;
}

static int mesh_network_ticket_is_current(
    const mesh_network_membership_ticket_v1_t *ticket, uint64_t now_unix_s) {
    return ticket && now_unix_s >= ticket->not_before_unix_s &&
           now_unix_s <= ticket->not_after_unix_s;
}

static int mesh_network_name_valid(const char *name) {
    size_t length;
    size_t index;
    if (!name) {
        return 0;
    }
    length = strlen(name);
    if (length == 0u || length > MESH_NETWORK_NAME_MAX) {
        return 0;
    }
    for (index = 0; index < length; ++index) {
        unsigned char ch = (unsigned char)name[index];
        if (ch < 0x20u || ch == 0x7fu || ch == '/' || ch == '\\') {
            return 0;
        }
    }
    return 1;
}

static int mesh_network_ticket_encode_body(
    const mesh_network_membership_ticket_v1_t *ticket,
    uint8_t out[MESH_NETWORK_TICKET_BODY_SIZE]) {
    size_t offset = 0;
    if (!ticket || !out) {
        return MESH_ERR_INVALID_ARG;
    }

    memcpy(out + offset, MESH_NETWORK_TICKET_MAGIC, 4u);
    offset += 4u;
    mesh_network_write_u16(out + offset, MESH_NETWORK_TICKET_VERSION);
    offset += 2u;
    mesh_network_write_u16(out + offset, MESH_NETWORK_TICKET_WIRE_SIZE);
    offset += 2u;
    memcpy(out + offset, ticket->mesh_id, sizeof(ticket->mesh_id));
    offset += sizeof(ticket->mesh_id);
    memcpy(out + offset, ticket->network_uid.bytes,
           sizeof(ticket->network_uid.bytes));
    offset += sizeof(ticket->network_uid.bytes);
    memcpy(out + offset, ticket->membership_id, sizeof(ticket->membership_id));
    offset += sizeof(ticket->membership_id);
    memcpy(out + offset, ticket->managed_node_id,
           sizeof(ticket->managed_node_id));
    offset += sizeof(ticket->managed_node_id);
    memcpy(out + offset, ticket->node_public_key_digest,
           sizeof(ticket->node_public_key_digest));
    offset += sizeof(ticket->node_public_key_digest);
    mesh_network_write_u64(out + offset, ticket->network_generation);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->membership_generation);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->node_key_epoch);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->policy_epoch);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->issued_at_unix_s);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->not_before_unix_s);
    offset += 8u;
    mesh_network_write_u64(out + offset, ticket->not_after_unix_s);
    offset += 8u;
    memcpy(out + offset, ticket->issuer_key_id,
           sizeof(ticket->issuer_key_id));
    offset += sizeof(ticket->issuer_key_id);
    return offset == MESH_NETWORK_TICKET_BODY_SIZE ? MESH_OK
                                                   : MESH_ERR_NETWORK;
}

static int mesh_network_ticket_decode(
    const uint8_t *wire, size_t wire_len,
    mesh_network_membership_ticket_v1_t *ticket) {
    size_t offset = 0;
    if (!wire || !ticket || wire_len != MESH_NETWORK_TICKET_WIRE_SIZE ||
        memcmp(wire, MESH_NETWORK_TICKET_MAGIC, 4u) != 0 ||
        mesh_network_read_u16(wire + 4u) != MESH_NETWORK_TICKET_VERSION ||
        mesh_network_read_u16(wire + 6u) != MESH_NETWORK_TICKET_WIRE_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    memset(ticket, 0, sizeof(*ticket));
    offset = 8u;
    memcpy(ticket->mesh_id, wire + offset, sizeof(ticket->mesh_id));
    offset += sizeof(ticket->mesh_id);
    memcpy(ticket->network_uid.bytes, wire + offset,
           sizeof(ticket->network_uid.bytes));
    offset += sizeof(ticket->network_uid.bytes);
    memcpy(ticket->membership_id, wire + offset, sizeof(ticket->membership_id));
    offset += sizeof(ticket->membership_id);
    memcpy(ticket->managed_node_id, wire + offset,
           sizeof(ticket->managed_node_id));
    offset += sizeof(ticket->managed_node_id);
    memcpy(ticket->node_public_key_digest, wire + offset,
           sizeof(ticket->node_public_key_digest));
    offset += sizeof(ticket->node_public_key_digest);
    ticket->network_generation = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->membership_generation = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->node_key_epoch = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->policy_epoch = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->issued_at_unix_s = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->not_before_unix_s = mesh_network_read_u64(wire + offset);
    offset += 8u;
    ticket->not_after_unix_s = mesh_network_read_u64(wire + offset);
    offset += 8u;
    memcpy(ticket->issuer_key_id, wire + offset,
           sizeof(ticket->issuer_key_id));
    offset += sizeof(ticket->issuer_key_id);
    memcpy(ticket->signature, wire + offset, sizeof(ticket->signature));
    offset += sizeof(ticket->signature);
    return offset == wire_len ? MESH_OK : MESH_ERR_INVALID_ARG;
}

int mesh_network_membership_ticket_decode_v1(
    const uint8_t *input, size_t input_len,
    mesh_network_membership_ticket_v1_t *out_ticket) {
    return mesh_network_ticket_decode(input, input_len, out_ticket);
}

void mesh_fabric_config_init_v2(mesh_fabric_config_v2_t *config) {
    if (!config) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(*config);
    config->underlay.listen_port=MESH_DEFAULT_PORT;
    config->max_networks = MESH_NETWORK_DEFAULT_LIMIT;
    config->max_peer_network_bindings = MESH_NETWORK_BINDING_DEFAULT_LIMIT;
    config->max_pending_sends=MESH_FABRIC_SEND_DEFAULT_LIMIT;
    config->max_packet_size = MESH_NETWORK_PACKET_DEFAULT_MAX;
}

int mesh_network_default_uid_v2(const char *network_id,
                                mesh_network_uid_t *out_uid) {
    static const char domain[] = "mesh-default-network/v1";
    uint8_t mesh_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t digest[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t input[(sizeof(domain) - 1u) + MESH_NETWORK_IDENTITY_SIZE];
    const char *effective_id = network_id ? network_id : "default";
    int result = MESH_ERR_NETWORK;

    if (!out_uid || effective_id[0] == '\0') {
        return MESH_ERR_INVALID_ARG;
    }
    if (salts_crypto_sha256(effective_id, strlen(effective_id), mesh_id) !=
        SALTS_CRYPTO_OK) {
        goto cleanup;
    }
    memcpy(input, domain, sizeof(domain) - 1u);
    memcpy(input + sizeof(domain) - 1u, mesh_id, sizeof(mesh_id));
    if (salts_crypto_sha256(input, sizeof(input), digest) != SALTS_CRYPTO_OK) {
        goto cleanup;
    }
    memcpy(out_uid->bytes, digest, sizeof(out_uid->bytes));
    result = MESH_OK;

cleanup:
    mesh_mgmt_crypto_wipe(mesh_id, sizeof(mesh_id));
    mesh_mgmt_crypto_wipe(digest, sizeof(digest));
    mesh_mgmt_crypto_wipe(input, sizeof(input));
    return result;
}

int mesh_network_public_key_digest_v1(
    const uint8_t public_key[MESH_NETWORK_IDENTITY_SIZE],
    uint8_t out_digest[MESH_NETWORK_IDENTITY_SIZE]) {
    if (!public_key || !out_digest) {
        return MESH_ERR_INVALID_ARG;
    }
    return salts_crypto_sha256(public_key, MESH_NETWORK_IDENTITY_SIZE,
                               out_digest) == SALTS_CRYPTO_OK
               ? MESH_OK
               : MESH_ERR_NETWORK;
}

int mesh_network_membership_ticket_encode_v1(
    const mesh_network_membership_ticket_v1_t *ticket,
    uint8_t *out, size_t out_capacity, size_t *out_len) {
    int result;
    if (!ticket || !out || !out_len ||
        out_capacity < MESH_NETWORK_TICKET_WIRE_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    *out_len = 0u;
    result = mesh_network_ticket_encode_body(ticket, out);
    if (result != MESH_OK) {
        return result;
    }
    memcpy(out + MESH_NETWORK_TICKET_BODY_SIZE, ticket->signature,
           sizeof(ticket->signature));
    *out_len = MESH_NETWORK_TICKET_WIRE_SIZE;
    return MESH_OK;
}

int mesh_network_membership_ticket_sign_v1(
    mesh_network_membership_ticket_v1_t *ticket,
    const uint8_t private_key[MESH_NETWORK_IDENTITY_SIZE]) {
    uint8_t body[MESH_NETWORK_TICKET_BODY_SIZE];
    int result;
    if (!ticket || !private_key) {
        return MESH_ERR_INVALID_ARG;
    }
    result = mesh_network_ticket_encode_body(ticket, body);
    if (result == MESH_OK &&
        mesh_mgmt_ed25519_sign(private_key, body, sizeof(body),
                               ticket->signature) != MESH_MGMT_CRYPTO_OK) {
        result = MESH_ERR_NETWORK;
    }
    mesh_mgmt_crypto_wipe(body, sizeof(body));
    return result;
}

int mesh_network_membership_ticket_verify_v1(
    const mesh_network_membership_ticket_v1_t *ticket,
    const mesh_network_issuer_v1_t *issuer,
    uint64_t now_unix_s) {
    uint8_t body[MESH_NETWORK_TICKET_BODY_SIZE];
    int result = MESH_ERR_UNAUTHORIZED;
    if (!ticket || !issuer || ticket->network_generation == 0u ||
        ticket->membership_generation == 0u || ticket->node_key_epoch == 0u ||
        ticket->policy_epoch == 0u || ticket->issued_at_unix_s == 0u ||
        ticket->not_before_unix_s < ticket->issued_at_unix_s ||
        ticket->not_after_unix_s < ticket->not_before_unix_s ||
        now_unix_s < ticket->not_before_unix_s ||
        now_unix_s > ticket->not_after_unix_s ||
        mesh_network_bytes_are_zero(ticket->network_uid.bytes,
                                    sizeof(ticket->network_uid.bytes)) ||
        mesh_network_bytes_are_zero(ticket->membership_id,
                                    sizeof(ticket->membership_id)) ||
        mesh_network_bytes_are_zero(ticket->managed_node_id,
                                    sizeof(ticket->managed_node_id)) ||
        !mesh_mgmt_crypto_equal_32(ticket->issuer_key_id, issuer->key_id)) {
        return MESH_ERR_UNAUTHORIZED;
    }
    if (mesh_network_ticket_encode_body(ticket, body) == MESH_OK &&
        mesh_mgmt_ed25519_verify(issuer->public_key, body, sizeof(body),
                                 ticket->signature) == MESH_MGMT_CRYPTO_OK) {
        result = MESH_OK;
    }
    mesh_mgmt_crypto_wipe(body, sizeof(body));
    return result;
}

static int vpn_profile_valid(const mesh_vpn_membership_v1_t *p) {
    return p && p->ipv4_address && p->ipv4_prefix<=32u &&
        (p->roles & MESH_VPN_ROLE_ACCESS) &&
        !(p->roles & ~((uint32_t)MESH_VPN_ROLE_KNOWN_MASK));
}
static int vpn_profile_absent(const mesh_vpn_membership_v1_t *p) {
    return !p->ipv4_address && !p->ipv4_prefix && !p->roles &&
        mesh_network_bytes_are_zero(p->signature,sizeof(p->signature));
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

static mesh_network_state_v2_t *mesh_network_find(
    mesh_fabric_t *fabric, const mesh_network_uid_t *uid) {
    mesh_network_state_v2_t *network;
    if (!fabric || !uid) {
        return NULL;
    }
    for (network = fabric->networks; network; network = network->next) {
        if (mesh_network_uid_equal(&network->uid, uid)) {
            return network;
        }
    }
    return NULL;
}

static const mesh_network_issuer_v1_t *mesh_network_find_issuer(
    const mesh_fabric_t *fabric,
    const uint8_t key_id[MESH_NETWORK_IDENTITY_SIZE]) {
    size_t index;
    if (!fabric || !key_id) {
        return NULL;
    }
    for (index = 0; index < fabric->issuer_count; ++index) {
        if (mesh_mgmt_crypto_equal_32(fabric->issuers[index].key_id, key_id)) {
            return &fabric->issuers[index];
        }
    }
    return NULL;
}

static mesh_network_binding_v2_t *mesh_network_find_binding(
    mesh_fabric_t *fabric, mesh_network_state_v2_t *network,
    const uint8_t *node_id, uint32_t ipv4_address) {
    mesh_network_binding_v2_t *binding;
    if (!fabric || !network) {
        return NULL;
    }
    for (binding = fabric->bindings; binding; binding = binding->next) {
        if (binding->network != network) {
            continue;
        }
        if (node_id && mesh_mgmt_crypto_equal_32(binding->node_id, node_id)) {
            return binding;
        }
        if (!node_id && ipv4_address != 0u &&
            binding->ipv4_address == ipv4_address) {
            return binding;
        }
    }
    return NULL;
}

static int mesh_network_peer_authorized(
    const mesh_network_state_v2_t *network,
    const uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE]) {
    size_t index;
    if (!network || !node_id) {
        return 0;
    }
    for (index = 0; index < network->authorized_peer_count; ++index) {
        if (mesh_mgmt_crypto_equal_32(
                network->authorized_peer_node_ids + index * 32u, node_id)) {
            return 1;
        }
    }
    return 0;
}

/* Read the live membership fact, not a second ACL or a cached ticket. The
 * unique generation is local to this Fabric lifetime, and never reused. */
uint64_t mesh_fabric_service_member_generation_v1(
    mesh_fabric_t *fabric,const uint8_t mesh_id[32],const uint8_t network_uid[16],
    uint64_t network_generation,uint64_t policy_epoch,
    const uint8_t initiator_node_id[32],const uint8_t responder_node_id[32]) {
    if(!fabric || !mesh_id || !network_uid || !initiator_node_id || !responder_node_id ||
       fabric->lifecycle!=MESH_FABRIC_RUNNING ||
       !mesh_mgmt_crypto_equal_32(fabric->mesh_id,mesh_id)) return 0u;
    const uint8_t *remote;
    if(mesh_mgmt_crypto_equal_32(fabric->local_node_id,initiator_node_id))
        remote=responder_node_id;
    else if(mesh_mgmt_crypto_equal_32(fabric->local_node_id,responder_node_id))
        remote=initiator_node_id;
    else return 0u;
    mesh_network_uid_t uid;
    memcpy(uid.bytes,network_uid,sizeof(uid.bytes));
    mesh_network_state_v2_t *network=mesh_network_find(fabric,&uid);
    const uint64_t now=mesh_network_now_unix_s();
    if(!network || network->lifecycle!=MESH_NETWORK_ACTIVE ||
       network->generation!=network_generation || network->policy_epoch!=policy_epoch ||
       !mesh_network_ticket_is_current(&network->local_membership,now) ||
       !mesh_network_peer_authorized(network,remote)) return 0u;
    mesh_network_binding_v2_t *binding=mesh_network_find_binding(fabric,network,remote,0u);
    if(!binding || !binding->active ||
       now<binding->not_before_unix_s || now>binding->not_after_unix_s) return 0u;
    return binding->service_member_generation;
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
    const mesh_network_route_v2_t *route) {
    if (!route) {
        return 0u;
    }
    return route->kind == MESH_NETWORK_ROUTE_SUBNET
               ? MESH_VPN_ROLE_SUBNET_ROUTER
               : route->kind == MESH_NETWORK_ROUTE_EXIT
                     ? MESH_VPN_ROLE_EXIT
                     : 0u;
}

static int mesh_network_route_compare(const void *left_value,
                                      const void *right_value) {
    const mesh_network_route_v2_t *left =
        (const mesh_network_route_v2_t *)left_value;
    const mesh_network_route_v2_t *right =
        (const mesh_network_route_v2_t *)right_value;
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
    const mesh_network_route_v2_t *candidate,
    const mesh_network_route_v2_t *current) {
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
    if (!fabric || !spec) return MESH_ERR_INVALID_ARG;
    if (!spec->local_vpn.ipv4_address)
        return !spec->route_epoch && !spec->route_count && !spec->routes &&
            !spec->authorize_packet && !spec->on_packet_received ? MESH_OK : MESH_ERR_INVALID_ARG;
    if (spec->route_epoch == 0u ||
        spec->route_count > MESH_NETWORK_ROUTE_HARD_LIMIT ||
        (spec->route_count != 0u && !spec->routes)) {
        return MESH_ERR_INVALID_ARG;
    }
    for (index = 0; index < spec->route_count; ++index) {
        const mesh_network_route_v2_t *route = &spec->routes[index];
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
            (route->kind == MESH_NETWORK_ROUTE_EXIT &&
             (route->prefix_length != 0u ||
              route->destination_network != 0u)) ||
            (route->kind == MESH_NETWORK_ROUTE_SUBNET &&
             route->prefix_length == 0u) ||
            mesh_network_bytes_are_zero(route->next_hop_node_id,
                                        MESH_NETWORK_IDENTITY_SIZE)) {
            return MESH_ERR_INVALID_ARG;
        }
        if (mesh_mgmt_crypto_equal_32(route->next_hop_node_id,
                                      fabric->local_node_id)) {
            if ((spec->local_vpn.roles & required_role) == 0u) {
                return MESH_ERR_UNAUTHORIZED;
            }
        } else if (!mesh_network_spec_peer_authorized(
                       spec, route->next_hop_node_id)) {
            return MESH_ERR_UNAUTHORIZED;
        }
        for (previous = 0; previous < index; ++previous) {
            const mesh_network_route_v2_t *seen = &spec->routes[previous];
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

static mesh_network_route_v2_t *mesh_network_routes_copy(
    const mesh_network_spec_v2_t *spec) {
    mesh_network_route_v2_t *routes;
    if (!spec || spec->route_count == 0u) {
        return NULL;
    }
    routes = (mesh_network_route_v2_t *)malloc(
        spec->route_count * sizeof(*routes));
    if (!routes) {
        return NULL;
    }
    memcpy(routes, spec->routes, spec->route_count * sizeof(*routes));
    qsort(routes, spec->route_count, sizeof(*routes),
          mesh_network_route_compare);
    return routes;
}

static int mesh_network_resolve_gateway(
    mesh_network_state_v2_t *network, uint32_t destination,
    uint64_t now_unix_s, const mesh_network_route_v2_t **out_route,
    mesh_network_binding_v2_t **out_binding) {
    const mesh_network_route_v2_t *best = NULL;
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
    for (index = 0; index < network->route_count; ++index) {
        const mesh_network_route_v2_t *route = &network->routes[index];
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
        binding = mesh_network_find_binding(network->fabric, network,
                                            route->next_hop_node_id, 0u);
        if (!binding || !binding->active ||
            now_unix_s > binding->not_after_unix_s) {
            continue;
        }
        required_role = mesh_network_route_required_role(route);
        if ((binding->roles & required_role) == 0u) {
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
    for (index = 0; index < network->route_count; ++index) {
        const mesh_network_route_v2_t *route = &network->routes[index];
        uint32_t required_role = mesh_network_route_required_role(route);
        if (mesh_mgmt_crypto_equal_32(route->next_hop_node_id,
                                      network->fabric->local_node_id) &&
            (network->local_vpn.roles & required_role) != 0u &&
            mesh_network_prefix_contains(route->destination_network,
                                         route->prefix_length,
                                         destination)) {
            return 1;
        }
    }
    return 0;
}

static int mesh_network_frame_encode(
    const mesh_network_frame_view_v2_t *view, uint8_t *out,
    size_t out_capacity, size_t *out_len) {
    size_t total;
    if (!view || !out || !out_len ||
        view->payload_len > UINT32_MAX ||
        view->payload_len > SIZE_MAX - MESH_NETWORK_FRAME_HEADER_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    total = MESH_NETWORK_FRAME_HEADER_SIZE + view->payload_len;
    if (total > out_capacity || total > MESH_NETWORK_FRAME_MAX) {
        return MESH_ERR_RESOURCE_EXHAUSTED;
    }
    memset(out, 0, MESH_NETWORK_FRAME_HEADER_SIZE);
    memcpy(out, MESH_NETWORK_FRAME_MAGIC, 4u);
    out[4] = MESH_NETWORK_FRAME_VERSION;
    out[5] = view->kind;
    mesh_network_write_u16(out + 8u, MESH_NETWORK_FRAME_HEADER_SIZE);
    mesh_network_write_u32(out + 12u, (uint32_t)view->payload_len);
    memcpy(out + 16u, view->network_uid.bytes,
           sizeof(view->network_uid.bytes));
    mesh_network_write_u64(out + 32u, view->generation);
    mesh_network_write_u64(out + 40u, view->policy_epoch);
    memcpy(out + 48u, view->source_node_id,
           sizeof(view->source_node_id));
    memcpy(out + 80u, view->destination_node_id,
           sizeof(view->destination_node_id));
    mesh_network_write_u64(out + 112u, view->sequence);
    mesh_network_write_u32(out+120u,view->protocol_id);
    mesh_network_write_u16(out+124u,view->protocol_major);
    mesh_network_write_u16(out+126u,view->protocol_minor);
    mesh_network_write_u64(out+128u,view->source_link_id);
    mesh_network_write_u64(out+136u,view->destination_link_id);
    if (view->payload_len > 0u) {
        memcpy(out + MESH_NETWORK_FRAME_HEADER_SIZE, view->payload,
               view->payload_len);
    }
    *out_len = total;
    return MESH_OK;
}

static int mesh_network_frame_decode(const uint8_t *frame, size_t frame_len,
                                     mesh_network_frame_view_v2_t *view) {
    size_t payload_len;
    if (!frame || !view || frame_len < MESH_NETWORK_FRAME_HEADER_SIZE ||
        frame_len > MESH_NETWORK_FRAME_MAX ||
        memcmp(frame, MESH_NETWORK_FRAME_MAGIC, 4u) != 0 ||
        frame[4] != MESH_NETWORK_FRAME_VERSION || frame[6] != 0u ||
        frame[7] != 0u ||
        mesh_network_read_u16(frame + 8u) != MESH_NETWORK_FRAME_HEADER_SIZE ||
        frame[10] != 0u || frame[11] != 0u) {
        return MESH_ERR_INVALID_ARG;
    }
    payload_len = mesh_network_read_u32(frame + 12u);
    if (payload_len != frame_len - MESH_NETWORK_FRAME_HEADER_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    memset(view, 0, sizeof(*view));
    view->kind = frame[5];
    memcpy(view->network_uid.bytes, frame + 16u,
           sizeof(view->network_uid.bytes));
    view->generation = mesh_network_read_u64(frame + 32u);
    view->policy_epoch = mesh_network_read_u64(frame + 40u);
    memcpy(view->source_node_id, frame + 48u,
           sizeof(view->source_node_id));
    memcpy(view->destination_node_id, frame + 80u,
           sizeof(view->destination_node_id));
    view->sequence = mesh_network_read_u64(frame + 112u);
    view->protocol_id=mesh_network_read_u32(frame+120u);
    view->protocol_major=mesh_network_read_u16(frame+124u);
    view->protocol_minor=mesh_network_read_u16(frame+126u);
    view->source_link_id=mesh_network_read_u64(frame+128u);
    view->destination_link_id=mesh_network_read_u64(frame+136u);
    view->payload = frame + MESH_NETWORK_FRAME_HEADER_SIZE;
    view->payload_len = payload_len;
    if (mesh_network_bytes_are_zero(view->network_uid.bytes,
                                    sizeof(view->network_uid.bytes)) ||
        mesh_network_bytes_are_zero(view->source_node_id,32u) ||
        mesh_network_bytes_are_zero(view->destination_node_id,32u) ||
        !view->generation || !view->policy_epoch || !view->source_link_id ||
        (view->kind==MESH_NETWORK_FRAME_KIND_OPEN
             ? view->destination_link_id!=0u : view->destination_link_id==0u) ||
        (view->kind==MESH_NETWORK_FRAME_KIND_DATA
           ? (!view->protocol_id || !view->protocol_major || !view->sequence || !payload_len)
           : ((view->kind!=MESH_NETWORK_FRAME_KIND_OPEN &&
               view->kind!=MESH_NETWORK_FRAME_KIND_CLOSE &&
               view->kind!=MESH_NETWORK_FRAME_KIND_ACCEPT) ||
              view->protocol_id || view->protocol_major || view->protocol_minor || view->sequence ||
              (view->kind!=MESH_NETWORK_FRAME_KIND_OPEN && payload_len)))) {
        return MESH_ERR_INVALID_ARG;
    }
    return MESH_OK;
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

static int mesh_network_send_frame(mesh_fabric_t *fabric,
                                   const uint8_t destination_node_id[32],
                                   const mesh_network_frame_view_v2_t *view,
                                   p2p_app_send_terminal_fn complete,void *context) {
    uint8_t *frame;
    size_t frame_len = 0;
    size_t capacity;
    int result;
    if (!fabric || !destination_node_id || !view ||
        view->payload_len > SIZE_MAX - MESH_NETWORK_FRAME_HEADER_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    capacity = MESH_NETWORK_FRAME_HEADER_SIZE + view->payload_len;
    frame = (uint8_t *)malloc(capacity);
    if (!frame) {
        return MESH_ERR_NO_MEMORY;
    }
    result = mesh_network_frame_encode(view, frame, capacity, &frame_len);
    if (result == MESH_OK) {
        result = mesh_internal_send_to_node_v2(
            fabric->underlay,destination_node_id,frame,frame_len,complete,context);
    }
    free(frame);
    return result;
}

/* Pending OPEN consumes one bounded binding slot, but grants no data or
 * service admission until both sides acknowledge the exact link pair. */
static int ensure_link(mesh_network_state_v2_t *network,const uint8_t remote[32],
                       mesh_network_binding_v2_t **out) {
    mesh_fabric_t *fabric=network->fabric;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(fabric,network,remote,0u);
    *out=NULL;
    if(b) { *out=b; return MESH_OK; }
    if(fabric->binding_count>=fabric->max_bindings || fabric->next_link_id==UINT64_MAX) {
        fabric->capacity_rejections++;
        return MESH_ERR_RESOURCE_EXHAUSTED;
    }
    b=calloc(1,sizeof(*b));
    if(!b) return MESH_ERR_NO_MEMORY;
    b->network=network;
    memcpy(b->node_id,remote,32u);
    b->local_link_id=++fabric->next_link_id;
    b->next=fabric->bindings;
    fabric->bindings=b;
    fabric->binding_count++;
    *out=b;
    return MESH_OK;
}
static int activate_link(mesh_network_binding_v2_t *b) {
    if(b->active || !b->open_sent || !b->remote_link_id || !b->accept_sent || !b->accept_received)
        return MESH_OK;
    mesh_fabric_t *fabric=b->network->fabric;
    uint64_t now=mesh_network_now_unix_s();
    if(!mesh_network_ticket_is_current(&b->network->local_membership,now) ||
       now<b->not_before_unix_s || now>b->not_after_unix_s) return MESH_ERR_UNAUTHORIZED;
    if(fabric->next_service_member_generation==UINT64_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    b->service_member_generation=++fabric->next_service_member_generation;
    b->active=1;
    return MESH_OK;
}
static int send_member_accept(mesh_network_binding_v2_t *b) {
    if(b->accept_sent) return activate_link(b);
    mesh_network_state_v2_t *network=b->network;
    mesh_network_frame_view_v2_t frame={0};
    frame.kind=MESH_NETWORK_FRAME_KIND_ACCEPT;
    frame.network_uid=network->uid;
    frame.generation=network->generation;
    frame.policy_epoch=network->policy_epoch;
    memcpy(frame.source_node_id,network->fabric->local_node_id,32u);
    memcpy(frame.destination_node_id,b->node_id,32u);
    frame.source_link_id=b->local_link_id;
    frame.destination_link_id=b->remote_link_id;
    int rc=mesh_network_send_frame(network->fabric,b->node_id,&frame,NULL,NULL);
    /* On a failed native admission the physical peer may already be gone. */
    if(rc!=MESH_OK) return rc;
    b->accept_sent=1;
    return activate_link(b);
}

static int mesh_network_send_open_to_peer(
    mesh_network_state_v2_t *network,
    const uint8_t destination_node_id[MESH_NETWORK_IDENTITY_SIZE]) {
    mesh_network_frame_view_v2_t frame;
    uint8_t ticket[MESH_NETWORK_TICKET_WIRE_SIZE+MESH_VPN_MEMBERSHIP_WIRE_SIZE];
    size_t ticket_len = 0;
    int result;
    if (!network || !destination_node_id ||
        !mesh_network_peer_authorized(network, destination_node_id) ||
        network->lifecycle != MESH_NETWORK_ACTIVE ||
        !mesh_network_ticket_is_current(&network->local_membership,
                                        mesh_network_now_unix_s())) {
        return network && network->lifecycle == MESH_NETWORK_ACTIVE
                   ? MESH_ERR_UNAUTHORIZED
                   : MESH_ERR_CLOSED;
    }
    result = mesh_network_membership_ticket_encode_v1(
        &network->local_membership, ticket, sizeof(ticket), &ticket_len);
    if (result != MESH_OK) return result;
    if(!vpn_profile_absent(&network->local_vpn)) {
        size_t profile_len=0u;
        result=mesh_vpn_membership_encode_v1(&network->local_vpn,ticket+ticket_len,
            sizeof(ticket)-ticket_len,&profile_len);
        if(result!=MESH_OK) return result;
        ticket_len+=profile_len;
    }
    mesh_network_binding_v2_t *b=NULL;
    result=ensure_link(network,destination_node_id,&b);
    if(result!=MESH_OK) return result;
    memset(&frame, 0, sizeof(frame));
    frame.kind = MESH_NETWORK_FRAME_KIND_OPEN;
    frame.source_link_id=b->local_link_id;
    frame.network_uid = network->uid;
    frame.generation = network->generation;
    frame.policy_epoch = network->policy_epoch;
    memcpy(frame.source_node_id, network->fabric->local_node_id,
           sizeof(frame.source_node_id));
    memcpy(frame.destination_node_id, destination_node_id,
           sizeof(frame.destination_node_id));
    frame.payload = ticket;
    frame.payload_len = ticket_len;
    result=mesh_network_send_frame(network->fabric,destination_node_id,&frame,NULL,NULL);
    mesh_mgmt_crypto_wipe(ticket, sizeof(ticket));
    if(result==MESH_OK) b->open_sent=1;
    return result;
}

static int mesh_network_peer_visit_send_open(
    const uint8_t node_id[MESH_NETWORK_IDENTITY_SIZE], void *user_data) {
    mesh_network_state_v2_t *network = (mesh_network_state_v2_t *)user_data;
    (void)mesh_network_send_open_to_peer(network, node_id);
    return 1;
}

static int mesh_network_validate_local_ticket(
    mesh_fabric_t *fabric, const mesh_network_spec_v2_t *spec) {
    const mesh_network_membership_ticket_v1_t *ticket;
    const mesh_network_issuer_v1_t *issuer;
    uint8_t digest[MESH_NETWORK_IDENTITY_SIZE];
    int result = MESH_ERR_UNAUTHORIZED;
    if (!fabric || !spec) {
        return MESH_ERR_INVALID_ARG;
    }
    ticket = &spec->local_membership;
    issuer = mesh_network_find_issuer(fabric, ticket->issuer_key_id);
    if (!issuer ||
        mesh_network_membership_ticket_verify_v1(
            ticket, issuer, mesh_network_now_unix_s()) != MESH_OK ||
        !mesh_mgmt_crypto_equal_32(ticket->mesh_id, fabric->mesh_id) ||
        !mesh_network_uid_equal(&ticket->network_uid, &spec->network_uid) ||
        ticket->network_generation != spec->generation ||
        ticket->policy_epoch != spec->policy_epoch ||
        !mesh_mgmt_crypto_equal_32(ticket->managed_node_id,
                                   fabric->local_node_id) ||
        mesh_network_public_key_digest_v1(fabric->local_node_id, digest) !=
            MESH_OK ||
        !mesh_mgmt_crypto_equal_32(ticket->node_public_key_digest, digest) ||
        (!vpn_profile_absent(&spec->local_vpn) &&
         mesh_vpn_membership_verify_v1(&spec->local_vpn,ticket,issuer)!=MESH_OK)) {
        goto cleanup;
    }
    result = MESH_OK;
cleanup:
    mesh_mgmt_crypto_wipe(digest, sizeof(digest));
    return result;
}

int mesh_fabric_create_v2(const mesh_fabric_config_v2_t *config,
                          mesh_fabric_t **out_fabric) {
    mesh_fabric_t *fabric = NULL;
    char node_id_hex[65];
    const char *network_id;
    size_t index;
    if (!config || !out_fabric || config->struct_size != sizeof(*config) ||
        (config->underlay.network_id &&
         (!config->underlay.network_id[0] || strlen(config->underlay.network_id)>=64u)) ||
        !config->trusted_issuers || config->trusted_issuer_count == 0u ||
        config->trusted_issuer_count > MESH_NETWORK_ISSUER_HARD_LIMIT ||
        config->max_networks == 0u ||
        config->max_networks > MESH_NETWORK_HARD_LIMIT ||
        config->max_peer_network_bindings == 0u ||
        config->max_peer_network_bindings > MESH_NETWORK_BINDING_HARD_LIMIT ||
        config->max_pending_sends==0u || config->max_pending_sends>MESH_FABRIC_SEND_HARD_LIMIT ||
        config->max_packet_size == 0u ||
        config->max_packet_size >
            MESH_NETWORK_FRAME_MAX - MESH_NETWORK_FRAME_HEADER_SIZE) {
        return MESH_ERR_INVALID_ARG;
    }
    *out_fabric = NULL;
    fabric = (mesh_fabric_t *)calloc(1, sizeof(*fabric));
    if (!fabric) {
        return MESH_ERR_NO_MEMORY;
    }
    fabric->issuers = (mesh_network_issuer_v1_t *)calloc(
        config->trusted_issuer_count, sizeof(*fabric->issuers));
    if (!fabric->issuers) {
        free(fabric);
        return MESH_ERR_NO_MEMORY;
    }
    memcpy(fabric->issuers, config->trusted_issuers,
           config->trusted_issuer_count * sizeof(*fabric->issuers));
    fabric->issuer_count = config->trusted_issuer_count;
    for (index = 0; index < fabric->issuer_count; ++index) {
        if (mesh_network_bytes_are_zero(fabric->issuers[index].key_id, 32u) ||
            mesh_network_bytes_are_zero(fabric->issuers[index].public_key, 32u)) {
            mesh_fabric_destroy_v2(fabric);
            return MESH_ERR_INVALID_ARG;
        }
    }
    fabric->max_networks = config->max_networks;
    fabric->max_bindings = config->max_peer_network_bindings;
    fabric->max_pending_sends=config->max_pending_sends;
    fabric->max_packet_size = config->max_packet_size;
    fabric->lifecycle = MESH_FABRIC_CREATED;
    fabric->underlay=mesh_internal_create_fabric_underlay_v1(&config->underlay,fabric);
    if (!fabric->underlay) {
        mesh_fabric_destroy_v2(fabric);
        return MESH_ERR_NETWORK;
    }
    if (mesh_get_node_id(fabric->underlay, node_id_hex, sizeof(node_id_hex)) !=
            MESH_OK ||
        strlen(node_id_hex) != 64u) {
        mesh_fabric_destroy_v2(fabric);
        return MESH_ERR_NETWORK;
    }
    for (index = 0; index < 32u; ++index) {
        unsigned int byte = 0;
        if (sscanf(node_id_hex + index * 2u, "%2x", &byte) != 1) {
            mesh_fabric_destroy_v2(fabric);
            return MESH_ERR_NETWORK;
        }
        fabric->local_node_id[index] = (uint8_t)byte;
    }
    network_id = config->underlay.network_id
                     ? config->underlay.network_id
                     : "default";
    if (salts_crypto_sha256(network_id, strlen(network_id), fabric->mesh_id) !=
            SALTS_CRYPTO_OK) {
        mesh_fabric_destroy_v2(fabric);
        return MESH_ERR_NETWORK;
    }
    *out_fabric = fabric;
    return MESH_OK;
}

mesh_network_t *mesh_internal_fabric_underlay_v2(mesh_fabric_t *fabric) {
    return fabric ? fabric->underlay : NULL;
}

int mesh_fabric_start_v2(mesh_fabric_t *fabric) {
    int result;
    if (!fabric) {
        return MESH_ERR_INVALID_ARG;
    }
    if (fabric->lifecycle != MESH_FABRIC_CREATED) {
        return fabric->lifecycle == MESH_FABRIC_CLOSED ? MESH_ERR_CLOSED
                                                       : MESH_ERR_BUSY;
    }
    fabric->lifecycle=MESH_FABRIC_RUNNING;
    result=mesh_start(fabric->underlay);
    if(result!=MESH_OK) fabric->lifecycle=MESH_FABRIC_CREATED;
    return result;
}

int mesh_fabric_poll_v2(mesh_fabric_t *fabric, int timeout_ms) {
    if (!fabric || timeout_ms < 0) {
        return MESH_ERR_INVALID_ARG;
    }
    if (fabric->lifecycle != MESH_FABRIC_RUNNING) {
        return MESH_ERR_CLOSED;
    }
    if(fabric->dispatch_depth) return MESH_ERR_BUSY;
    return mesh_poll(fabric->underlay, timeout_ms);
}

static void mesh_network_remove_bindings(mesh_fabric_t *fabric,
                                         mesh_network_state_v2_t *network,
                                         const uint8_t *node_id) {
    mesh_network_binding_v2_t **link;
    if (!fabric) {
        return;
    }
    link = &fabric->bindings;
    while (*link) {
        mesh_network_binding_v2_t *binding = *link;
        if ((!network || binding->network == network) &&
            (!node_id || mesh_mgmt_crypto_equal_32(binding->node_id, node_id))) {
            *link = binding->next;
            mesh_mgmt_crypto_wipe(binding, sizeof(*binding));
            free(binding);
            fabric->binding_count--;
            continue;
        }
        link = &binding->next;
    }
}

static void mesh_network_send_close(mesh_network_binding_v2_t *binding) {
    mesh_network_frame_view_v2_t frame;
    if (!binding || !binding->remote_link_id || !binding->network ||
        !binding->network->fabric) {
        return;
    }
    memset(&frame, 0, sizeof(frame));
    frame.kind = MESH_NETWORK_FRAME_KIND_CLOSE;
    frame.network_uid = binding->network->uid;
    frame.generation = binding->network->generation;
    frame.policy_epoch = binding->network->policy_epoch;
    memcpy(frame.source_node_id, binding->network->fabric->local_node_id, 32u);
    memcpy(frame.destination_node_id, binding->node_id, 32u);
    frame.source_link_id=binding->local_link_id;
    frame.destination_link_id=binding->remote_link_id;
    (void)mesh_network_send_frame(binding->network->fabric,binding->node_id,&frame,NULL,NULL);
}

int mesh_fabric_stop_v2(mesh_fabric_t *fabric) {
    mesh_network_binding_v2_t *binding;
    mesh_network_state_v2_t *network;
    int result;
    if (!fabric) return MESH_ERR_INVALID_ARG;
    if (fabric->dispatch_depth != 0u) return MESH_ERR_BUSY;
    if (fabric->lifecycle == MESH_FABRIC_CLOSED) return MESH_OK;
    fabric->lifecycle = MESH_FABRIC_DRAINING;
    for (network = fabric->networks; network; network = network->next) {
        if (network->lifecycle == MESH_NETWORK_ACTIVE) {
            network->lifecycle = MESH_NETWORK_DRAINING;
        }
    }
    for (binding = fabric->bindings; binding; binding = binding->next) {
        mesh_network_send_close(binding);
    }
    mesh_network_remove_bindings(fabric, NULL, NULL);
    result = mesh_stop(fabric->underlay);
    if (result != MESH_OK) return result;
    /* Never release the callback owner while native DATA terminals remain. */
    if(fabric->pending_sends) return MESH_ERR_BUSY;
    for (network = fabric->networks; network; network = network->next) {
        network->lifecycle = MESH_NETWORK_TOMBSTONED;
    }
    fabric->lifecycle = MESH_FABRIC_CLOSED;
    return MESH_OK;
}

int mesh_fabric_destroy_v2(mesh_fabric_t *fabric) {
    mesh_network_state_v2_t *network;
    int result;
    if (!fabric) return MESH_OK;
    if (fabric->dispatch_depth != 0u) return MESH_ERR_BUSY;
    if (fabric->underlay) {
        result = mesh_fabric_stop_v2(fabric);
        if (result != MESH_OK) return result;
        result = mesh_destroy(fabric->underlay);
        if (result != MESH_OK) return result;
        fabric->underlay = NULL;
    }
    mesh_network_remove_bindings(fabric, NULL, NULL);
    network = fabric->networks;
    while (network) {
        mesh_network_state_v2_t *next = network->next;
        mesh_internal_network_handle_destroy_v2(network->handle);
        if (network->authorized_peer_node_ids) {
            mesh_mgmt_crypto_wipe(network->authorized_peer_node_ids,
                                  network->authorized_peer_count * 32u);
            free(network->authorized_peer_node_ids);
        }
        if (network->routes) {
            mesh_mgmt_crypto_wipe(
                network->routes,
                network->route_count * sizeof(*network->routes));
            free(network->routes);
        }
        mesh_mgmt_crypto_wipe(&network->local_membership,
                              sizeof(network->local_membership));
        free(network);
        network = next;
    }
    fabric->networks = NULL;
    fabric->network_count = 0u;
    if (fabric->issuers) {
        mesh_mgmt_crypto_wipe(fabric->issuers,
                              fabric->issuer_count * sizeof(*fabric->issuers));
        free(fabric->issuers);
    }
    mesh_mgmt_crypto_wipe(fabric, sizeof(*fabric));
    free(fabric);
    return MESH_OK;
}

int mesh_fabric_attach_network_v2(mesh_fabric_t *fabric,
                                  const mesh_network_spec_v2_t *spec,
                                  mesh_network_t **out_network) {
    mesh_network_state_v2_t *network;
    mesh_network_state_v2_t *existing;
    size_t name_len;
    size_t peer_index;
    int route_result;
    if (!fabric || !spec || !out_network ||
        spec->struct_size != sizeof(*spec) ||
        !mesh_network_name_valid(spec->name) || spec->generation == 0u ||
        spec->policy_epoch == 0u || spec->mtu == 0u ||
        (spec->local_vpn.ipv4_address &&
         (spec->mtu < MESH_NETWORK_MTU_MIN || spec->mtu > MESH_NETWORK_MTU_MAX)) ||
        spec->lifecycle != MESH_NETWORK_ACTIVE ||
        spec->authorized_peer_count > MESH_NETWORK_PEER_HARD_LIMIT ||
        (spec->authorized_peer_count != 0u &&
         !spec->authorized_peer_node_ids) ||
        (spec->attach_mode != MESH_NETWORK_ATTACH_USERSPACE &&
         spec->attach_mode != MESH_NETWORK_ATTACH_OS_SHARED &&
         spec->attach_mode != MESH_NETWORK_ATTACH_OS_ISOLATED) ||
        mesh_network_bytes_are_zero(spec->network_uid.bytes,
                                    sizeof(spec->network_uid.bytes))) {
        return MESH_ERR_INVALID_ARG;
    }
    *out_network = NULL;
    if (fabric->dispatch_depth != 0u) {
        return MESH_ERR_BUSY;
    }
    if (spec->attach_mode != MESH_NETWORK_ATTACH_USERSPACE) {
        return MESH_ERR_UNSUPPORTED;
    }
    if (fabric->lifecycle == MESH_FABRIC_DRAINING ||
        fabric->lifecycle == MESH_FABRIC_CLOSED) {
        return MESH_ERR_CLOSED;
    }
    if (fabric->network_count >= fabric->max_networks) {
        fabric->capacity_rejections++;
        return MESH_ERR_RESOURCE_EXHAUSTED;
    }
    if (mesh_network_find(fabric, &spec->network_uid)) {
        return MESH_ERR_ALREADY_EXISTS;
    }
    if (mesh_network_validate_local_ticket(fabric, spec) != MESH_OK) {
        return MESH_ERR_UNAUTHORIZED;
    }
    for (peer_index = 0; peer_index < spec->authorized_peer_count;
         ++peer_index) {
        const uint8_t *peer_id = spec->authorized_peer_node_ids +
                                 peer_index * MESH_NETWORK_IDENTITY_SIZE;
        size_t previous;
        if (mesh_network_bytes_are_zero(peer_id,
                                        MESH_NETWORK_IDENTITY_SIZE) ||
            mesh_mgmt_crypto_equal_32(peer_id, fabric->local_node_id)) {
            return MESH_ERR_INVALID_ARG;
        }
        for (previous = 0; previous < peer_index; ++previous) {
            if (mesh_mgmt_crypto_equal_32(
                    peer_id, spec->authorized_peer_node_ids +
                                 previous * MESH_NETWORK_IDENTITY_SIZE)) {
                return MESH_ERR_INVALID_ARG;
            }
        }
    }
    route_result = mesh_network_routes_validate(fabric, spec);
    if (route_result != MESH_OK) {
        return route_result;
    }
    for (existing = fabric->networks; existing; existing = existing->next) {
        if (strcmp(existing->name, spec->name) == 0) {
            return MESH_ERR_CONFLICT;
        }
    }
    network = (mesh_network_state_v2_t *)calloc(1, sizeof(*network));
    if (!network) {
        return MESH_ERR_NO_MEMORY;
    }
    network->handle = mesh_internal_network_handle_create_v2(network);
    if (!network->handle) {
        free(network);
        return MESH_ERR_NO_MEMORY;
    }
    network->fabric = fabric;
    network->uid = spec->network_uid;
    name_len = strlen(spec->name);
    memcpy(network->name, spec->name, name_len + 1u);
    network->generation = spec->generation;
    network->policy_epoch = spec->policy_epoch;
    network->mtu = spec->mtu;
    network->lifecycle = spec->lifecycle;
    network->attach_mode = spec->attach_mode;
    network->local_membership = spec->local_membership;
    network->local_vpn = spec->local_vpn;
    if (spec->authorized_peer_count != 0u) {
        network->authorized_peer_node_ids = (uint8_t *)malloc(
            spec->authorized_peer_count * MESH_NETWORK_IDENTITY_SIZE);
        if (!network->authorized_peer_node_ids) {
            mesh_internal_network_handle_destroy_v2(network->handle);
            mesh_mgmt_crypto_wipe(&network->local_membership,
                                  sizeof(network->local_membership));
            free(network);
            return MESH_ERR_NO_MEMORY;
        }
        memcpy(network->authorized_peer_node_ids,
               spec->authorized_peer_node_ids,
               spec->authorized_peer_count * MESH_NETWORK_IDENTITY_SIZE);
        network->authorized_peer_count = spec->authorized_peer_count;
    }
    network->routes = mesh_network_routes_copy(spec);
    if (spec->route_count != 0u && !network->routes) {
        if (network->authorized_peer_node_ids) {
            mesh_mgmt_crypto_wipe(
                network->authorized_peer_node_ids,
                network->authorized_peer_count * MESH_NETWORK_IDENTITY_SIZE);
            free(network->authorized_peer_node_ids);
        }
        mesh_internal_network_handle_destroy_v2(network->handle);
        mesh_mgmt_crypto_wipe(&network->local_membership,
                              sizeof(network->local_membership));
        free(network);
        return MESH_ERR_NO_MEMORY;
    }
    network->route_epoch = spec->route_epoch;
    network->route_count = spec->route_count;
    network->authorize_packet = spec->authorize_packet;
    network->on_packet_received = spec->on_packet_received;
    network->user_data = spec->user_data;
    network->next = fabric->networks;
    fabric->networks = network;
    fabric->network_count++;
    *out_network = network->handle;
    if (fabric->lifecycle == MESH_FABRIC_RUNNING) {
        (void)mesh_internal_visit_v2_peers(fabric->underlay,
                                           mesh_network_peer_visit_send_open,
                                           network);
    }
    return MESH_OK;
}

int mesh_network_apply_snapshot_v2(mesh_network_t *network_handle,
                                   uint64_t expected_generation,
                                   const mesh_network_spec_v2_t *spec,
                                   uint64_t *out_generation) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    mesh_fabric_t *fabric;
    mesh_network_state_v2_t *other;
    mesh_network_binding_v2_t *binding;
    uint8_t *new_peer_ids = NULL;
    mesh_network_route_v2_t *new_routes = NULL;
    size_t peer_index;
    size_t name_len;
    int route_result;
    if (!network || !spec || !out_generation ||
        spec->struct_size != sizeof(*spec) ||
        !mesh_network_uid_equal(&network->uid, &spec->network_uid) ||
        !mesh_network_name_valid(spec->name) ||
        spec->lifecycle != MESH_NETWORK_ACTIVE ||
        spec->generation == 0u || spec->policy_epoch == 0u ||
        spec->mtu == 0u ||
        (spec->local_vpn.ipv4_address &&
         (spec->mtu < MESH_NETWORK_MTU_MIN || spec->mtu > MESH_NETWORK_MTU_MAX)) ||
        spec->authorized_peer_count > MESH_NETWORK_PEER_HARD_LIMIT ||
        (spec->authorized_peer_count != 0u &&
         !spec->authorized_peer_node_ids) ||
        (spec->attach_mode != MESH_NETWORK_ATTACH_USERSPACE &&
         spec->attach_mode != MESH_NETWORK_ATTACH_OS_SHARED &&
         spec->attach_mode != MESH_NETWORK_ATTACH_OS_ISOLATED)) {
        return MESH_ERR_INVALID_ARG;
    }
    *out_generation = network->generation;
    fabric = network->fabric;
    if (!fabric || fabric->dispatch_depth != 0u) {
        return MESH_ERR_BUSY;
    }
    if (spec->attach_mode != MESH_NETWORK_ATTACH_USERSPACE) {
        return MESH_ERR_UNSUPPORTED;
    }
    if (fabric->lifecycle == MESH_FABRIC_DRAINING ||
        fabric->lifecycle == MESH_FABRIC_CLOSED ||
        network->lifecycle != MESH_NETWORK_ACTIVE) {
        return MESH_ERR_CLOSED;
    }
    if (expected_generation != network->generation ||
        spec->generation <= network->generation) {
        return MESH_ERR_STALE_EPOCH;
    }
    if (mesh_network_validate_local_ticket(fabric, spec) != MESH_OK) {
        return MESH_ERR_UNAUTHORIZED;
    }
    for (peer_index = 0; peer_index < spec->authorized_peer_count;
         ++peer_index) {
        const uint8_t *peer_id = spec->authorized_peer_node_ids +
                                 peer_index * MESH_NETWORK_IDENTITY_SIZE;
        size_t previous;
        if (mesh_network_bytes_are_zero(peer_id, 32u) ||
            mesh_mgmt_crypto_equal_32(peer_id, fabric->local_node_id)) {
            return MESH_ERR_INVALID_ARG;
        }
        for (previous = 0; previous < peer_index; ++previous) {
            if (mesh_mgmt_crypto_equal_32(
                    peer_id, spec->authorized_peer_node_ids + previous * 32u)) {
                return MESH_ERR_INVALID_ARG;
            }
        }
    }
    route_result = mesh_network_routes_validate(fabric, spec);
    if (route_result != MESH_OK) {
        return route_result;
    }
    for (other = fabric->networks; other; other = other->next) {
        if (other == network) {
            continue;
        }
        if (strcmp(other->name, spec->name) == 0) {
            return MESH_ERR_CONFLICT;
        }
    }
    if (spec->authorized_peer_count != 0u) {
        new_peer_ids = (uint8_t *)malloc(spec->authorized_peer_count * 32u);
        if (!new_peer_ids) {
            return MESH_ERR_NO_MEMORY;
        }
        memcpy(new_peer_ids, spec->authorized_peer_node_ids,
               spec->authorized_peer_count * 32u);
    }
    new_routes = mesh_network_routes_copy(spec);
    if (spec->route_count != 0u && !new_routes) {
        if (new_peer_ids) {
            mesh_mgmt_crypto_wipe(new_peer_ids,
                                  spec->authorized_peer_count * 32u);
            free(new_peer_ids);
        }
        return MESH_ERR_NO_MEMORY;
    }

    /* Close under the old generation before the atomic local replacement.
     * A lost CLOSE is harmless: the new generation fences all old data. */
    for (binding = fabric->bindings; binding; binding = binding->next) {
        if (binding->network == network) {
            mesh_network_send_close(binding);
        }
    }
    mesh_network_remove_bindings(fabric, network, NULL);
    if (network->authorized_peer_node_ids) {
        mesh_mgmt_crypto_wipe(network->authorized_peer_node_ids,
                              network->authorized_peer_count * 32u);
        free(network->authorized_peer_node_ids);
    }
    if (network->routes) {
        mesh_mgmt_crypto_wipe(
            network->routes,
            network->route_count * sizeof(*network->routes));
        free(network->routes);
    }
    mesh_mgmt_crypto_wipe(&network->local_membership,
                          sizeof(network->local_membership));
    network->authorized_peer_node_ids = new_peer_ids;
    network->authorized_peer_count = spec->authorized_peer_count;
    network->routes = new_routes;
    network->route_count = spec->route_count;
    network->route_epoch = spec->route_epoch;
    network->local_membership = spec->local_membership;
    network->local_vpn = spec->local_vpn;
    network->generation = spec->generation;
    network->policy_epoch = spec->policy_epoch;
    network->mtu = spec->mtu;
    network->attach_mode = spec->attach_mode;
    name_len = strlen(spec->name);
    memset(network->name, 0, sizeof(network->name));
    memcpy(network->name, spec->name, name_len + 1u);
    network->authorize_packet = spec->authorize_packet;
    network->on_packet_received = spec->on_packet_received;
    network->user_data = spec->user_data;
    *out_generation = network->generation;
    if (fabric->lifecycle == MESH_FABRIC_RUNNING) {
        (void)mesh_internal_visit_v2_peers(fabric->underlay,
                                           mesh_network_peer_visit_send_open,
                                           network);
    }
    return MESH_OK;
}

int mesh_fabric_detach_network_v2(mesh_fabric_t *fabric,
                                  const mesh_network_uid_t *network_uid,
                                  uint64_t drain_timeout_ms) {
    mesh_network_state_v2_t **link;
    mesh_network_state_v2_t *network;
    mesh_network_binding_v2_t *binding;
    if (!fabric || !network_uid || drain_timeout_ms == 0u) {
        return MESH_ERR_INVALID_ARG;
    }
    if (fabric->dispatch_depth != 0u) {
        return MESH_ERR_BUSY;
    }
    link = &fabric->networks;
    while (*link && !mesh_network_uid_equal(&(*link)->uid, network_uid)) {
        link = &(*link)->next;
    }
    if (!*link) {
        return MESH_ERR_NOT_FOUND;
    }
    network = *link;
    network->lifecycle = MESH_NETWORK_DRAINING;
    for (binding = fabric->bindings; binding; binding = binding->next) {
        if (binding->network == network) {
            mesh_network_send_close(binding);
        }
    }
    mesh_network_remove_bindings(fabric, network, NULL);
    *link = network->next;
    fabric->network_count--;
    network->lifecycle = MESH_NETWORK_TOMBSTONED;
    mesh_internal_network_handle_destroy_v2(network->handle);
    if (network->authorized_peer_node_ids) {
        mesh_mgmt_crypto_wipe(network->authorized_peer_node_ids,
                              network->authorized_peer_count * 32u);
        free(network->authorized_peer_node_ids);
    }
    if (network->routes) {
        mesh_mgmt_crypto_wipe(
            network->routes,
            network->route_count * sizeof(*network->routes));
        free(network->routes);
    }
    mesh_mgmt_crypto_wipe(&network->local_membership,
                          sizeof(network->local_membership));
    free(network);
    return MESH_OK;
}

static mesh_fabric_protocol_v1_t *find_protocol(mesh_network_state_v2_t *network,uint32_t id) {
    for(size_t i=0;i<MESH_FABRIC_PROTOCOL_LIMIT;++i)
        if(network->protocols[i].protocol_id==id) return &network->protocols[i];
    return NULL;
}
int mesh_network_register_protocol_v1(mesh_network_t *handle,const mesh_fabric_protocol_v1_t *p) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !p || !p->protocol_id || p->protocol_id==MESH_FABRIC_PROTOCOL_IPV4 ||
       !p->major || !p->authorize || !p->receive) return MESH_ERR_INVALID_ARG;
    if(network->fabric->dispatch_depth) return MESH_ERR_BUSY;
    if(network->lifecycle!=MESH_NETWORK_ACTIVE) return MESH_ERR_CLOSED;
    if(find_protocol(network,p->protocol_id)) return MESH_ERR_ALREADY_EXISTS;
    if(network->fabric->next_protocol_generation==UINT64_MAX) return MESH_ERR_RESOURCE_EXHAUSTED;
    for(size_t i=0;i<MESH_FABRIC_PROTOCOL_LIMIT;++i) {
        if(!network->protocols[i].protocol_id) {
            network->protocols[i]=*p;
            network->protocol_generations[i]=++network->fabric->next_protocol_generation;
            return MESH_OK;
        }
    }
    return MESH_ERR_RESOURCE_EXHAUSTED;
}
int mesh_network_unregister_protocol_v1(mesh_network_t *handle,uint32_t id) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !id || id==MESH_FABRIC_PROTOCOL_IPV4) return MESH_ERR_INVALID_ARG;
    if(network->fabric->dispatch_depth) return MESH_ERR_BUSY;
    mesh_fabric_protocol_v1_t *p=find_protocol(network,id);
    if(!p) return MESH_ERR_NOT_FOUND;
    network->protocol_generations[(size_t)(p-network->protocols)]=0u;
    memset(p,0,sizeof(*p));
    return MESH_OK;
}
static int data_admission(mesh_network_state_v2_t *network,size_t len,uint64_t now) {
    if(!network || !network->fabric || !len) return MESH_ERR_INVALID_ARG;
    if(network->fabric->dispatch_depth) return MESH_ERR_BUSY;
    if(network->lifecycle!=MESH_NETWORK_ACTIVE || network->fabric->lifecycle!=MESH_FABRIC_RUNNING)
        return MESH_ERR_CLOSED;
    if(!mesh_network_ticket_is_current(&network->local_membership,now)) return MESH_ERR_UNAUTHORIZED;
    if(len>network->fabric->max_packet_size || len>network->mtu) return MESH_ERR_INVALID_ARG;
    return MESH_OK;
}
static int binding_current(const mesh_network_binding_v2_t *b,uint64_t now) {
    return b && b->active && b->network->lifecycle==MESH_NETWORK_ACTIVE &&
        b->network->fabric->lifecycle==MESH_FABRIC_RUNNING &&
        now>=b->not_before_unix_s && now<=b->not_after_unix_s &&
        mesh_network_peer_authorized(b->network,b->node_id);
}
/* Native P2P retains this small record, never a Network, binding, protocol
 * slot or payload pointer. Its Fabric outlives every accepted terminal. */
typedef struct {
    mesh_fabric_t *fabric;
    mesh_fabric_send_terminal_fn complete;
    void *context;
    uint64_t protocol_generation;
    mesh_fabric_send_terminal_v1_t terminal;
} mesh_fabric_pending_send_t;

static void native_data_terminal(void *context,int status) {
    mesh_fabric_pending_send_t *pending=context;
    mesh_fabric_t *fabric=pending->fabric;
    mesh_fabric_send_terminal_v1_t *t=&pending->terminal;
    t->native_status=status;
    mesh_network_state_v2_t *network=mesh_network_find(fabric,&t->link.network_uid);
    if(network && network->generation==t->link.network_generation &&
       network->policy_epoch==t->link.policy_epoch) {
        mesh_network_binding_v2_t *b=mesh_network_find_binding(fabric,network,t->link.remote_member_id,0u);
        const uint64_t now=mesh_network_now_unix_s();
        mesh_fabric_protocol_v1_t *p=find_protocol(network,t->protocol_id);
        t->admission_current=binding_current(b,now) &&
            mesh_network_ticket_is_current(&network->local_membership,now) &&
            b->service_member_generation==t->link.generation &&
            b->local_link_id==t->link.local_link_id && b->remote_link_id==t->link.remote_link_id &&
            p && p->major==t->major && p->minor==t->minor &&
            network->protocol_generations[(size_t)(p-network->protocols)]==pending->protocol_generation;
    }
    fabric->pending_sends--;
    ++fabric->dispatch_depth;
    pending->complete(pending->context,t);
    --fabric->dispatch_depth;
    free(pending);
}

/* Shared generic DATA framing; the temporary IPv4 profile still exposes
 * its existing admission-only API until F2. Generic protocol callers use
 * exactly one native-terminal API. */
static int send_data(mesh_network_state_v2_t *network,mesh_network_binding_v2_t *b,
    uint32_t id,uint16_t major,uint16_t minor,const uint8_t *payload,size_t len,
    mesh_fabric_pending_send_t *pending) {
    if(b->next_tx_sequence==UINT64_MAX) return MESH_ERR_STALE_EPOCH;
    mesh_network_frame_view_v2_t frame={0};
    frame.kind=MESH_NETWORK_FRAME_KIND_DATA;
    frame.network_uid=network->uid;
    frame.generation=network->generation;
    frame.policy_epoch=network->policy_epoch;
    memcpy(frame.source_node_id,network->fabric->local_node_id,32u);
    memcpy(frame.destination_node_id,b->node_id,32u);
    frame.sequence=++b->next_tx_sequence;
    frame.source_link_id=b->local_link_id;
    frame.destination_link_id=b->remote_link_id;
    frame.protocol_id=id; frame.protocol_major=major; frame.protocol_minor=minor;
    frame.payload=payload; frame.payload_len=len;
    if(pending) pending->terminal.sequence=frame.sequence;
    /* Reject reentrant owner mutation during a synchronous P2P failure.
     * CNet terminal observers are never called inline on accepted admission. */
    ++network->fabric->dispatch_depth;
    int rc=mesh_network_send_frame(network->fabric,frame.destination_node_id,&frame,
                                   pending ? native_data_terminal : NULL,pending);
    --network->fabric->dispatch_depth;
    if(rc==MESH_OK) { network->packets_tx++; network->bytes_tx+=len; }
    return rc;
}
int mesh_network_send_frame_v1(mesh_network_t *handle,const uint8_t remote[32],
    uint64_t expected_link_generation,uint32_t id,uint16_t major,uint16_t minor,
    const uint8_t *payload,size_t len,mesh_fabric_send_terminal_fn complete,void *context) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !remote || !payload || !complete || !id || id==MESH_FABRIC_PROTOCOL_IPV4 || !major)
        return MESH_ERR_INVALID_ARG;
    uint64_t now=mesh_network_now_unix_s();
    int rc=data_admission(network,len,now);
    if(rc!=MESH_OK) return rc;
    mesh_fabric_protocol_v1_t *p=find_protocol(network,id);
    if(!p || p->major!=major || p->minor!=minor) return MESH_ERR_UNSUPPORTED;
    if(!mesh_network_peer_authorized(network,remote)) return MESH_ERR_UNAUTHORIZED;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(network->fabric,network,remote,0u);
    if(!b) return MESH_ERR_NOT_FOUND;
    if(!binding_current(b,now)) return MESH_ERR_UNAUTHORIZED;
    if(expected_link_generation!=b->service_member_generation) return MESH_ERR_STALE_EPOCH;
    mesh_fabric_t *fabric=network->fabric;
    if(fabric->pending_sends>=fabric->max_pending_sends) {
        fabric->capacity_rejections++;
        return MESH_ERR_RESOURCE_EXHAUSTED;
    }
    ++fabric->dispatch_depth;
    int permit=p->authorize(handle,MESH_NETWORK_PACKET_OUT,b->node_id,payload,len,p->context);
    --fabric->dispatch_depth;
    if(!permit) return MESH_ERR_UNAUTHORIZED;
    mesh_fabric_pending_send_t *pending=calloc(1,sizeof(*pending));
    if(!pending) return MESH_ERR_NO_MEMORY;
    pending->fabric=fabric;
    pending->complete=complete;
    pending->context=context;
    pending->protocol_generation=network->protocol_generations[(size_t)(p-network->protocols)];
    mesh_fabric_send_terminal_v1_t *t=&pending->terminal;
    t->link.network_uid=network->uid;
    memcpy(t->link.remote_member_id,b->node_id,32u);
    t->link.network_generation=network->generation;
    t->link.policy_epoch=network->policy_epoch;
    t->link.local_link_id=b->local_link_id;
    t->link.remote_link_id=b->remote_link_id;
    t->link.generation=b->service_member_generation;
    t->link.state=MESH_FABRIC_MEMBER_READY;
    t->protocol_id=id;
    t->major=major;
    t->minor=minor;
    t->payload_size=len;
    fabric->pending_sends++;
    rc=send_data(network,b,id,major,minor,payload,len,pending);
    if(rc!=MESH_OK) {
        fabric->pending_sends--;
        free(pending);
    }
    return rc;
}
int mesh_network_send_packet_v2(mesh_network_t *handle,const uint8_t *packet,
    size_t packet_len,uint64_t deadline_after_ms) {
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !packet) return MESH_ERR_INVALID_ARG;
    if(!deadline_after_ms) return MESH_ERR_TIMEOUT;
    if(!network->local_vpn.ipv4_address) return MESH_ERR_UNSUPPORTED;
    uint64_t now=mesh_network_now_unix_s();
    int rc=data_admission(network,packet_len,now);
    if(rc!=MESH_OK) return rc;
    if(packet_len<20u) return MESH_ERR_INVALID_ARG;
    uint32_t destination=mesh_network_read_u32(packet+16u);
    if(!mesh_network_ipv4_packet_valid(packet,packet_len,network->local_vpn.ipv4_address,destination))
        return MESH_ERR_INVALID_ARG;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(network->fabric,network,NULL,destination);
    const mesh_network_route_v2_t *route=NULL;
    int routed=0;
    if(!b || !b->active) {
        rc=mesh_network_resolve_gateway(network,destination,now,&route,&b);
        if(rc!=MESH_OK) { network->route_misses++; return rc; }
        routed=1;
    }
    if(!binding_current(b,now) || !b->ipv4_address) return MESH_ERR_UNAUTHORIZED;
    if(network->authorize_packet) {
        ++network->fabric->dispatch_depth;
        int permit=network->authorize_packet(handle,MESH_NETWORK_PACKET_OUT,b->node_id,
            packet,packet_len,network->user_data);
        --network->fabric->dispatch_depth;
        if(!permit) return MESH_ERR_UNAUTHORIZED;
    }
    rc=send_data(network,b,MESH_FABRIC_PROTOCOL_IPV4,1u,0u,packet,packet_len,NULL);
    if(rc==MESH_OK && routed) network->routed_packets_tx++;
    return rc;
}

static int mesh_network_accept_open(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const mesh_network_frame_view_v2_t *frame) {
    mesh_network_state_v2_t *network;
    mesh_network_membership_ticket_v1_t ticket;
    mesh_vpn_membership_v1_t vpn={0};
    const mesh_network_issuer_v1_t *issuer;
    mesh_network_binding_v2_t *binding;
    mesh_network_binding_v2_t *address_owner;
    uint8_t digest[32],open_digest[32];
    int result = MESH_ERR_UNAUTHORIZED;
    memset(&ticket, 0, sizeof(ticket));
    memset(digest, 0, sizeof(digest));
    network = mesh_network_find(fabric, &frame->network_uid);
    if (!network || network->lifecycle != MESH_NETWORK_ACTIVE ||
        !mesh_network_peer_authorized(network, authenticated_node_id) ||
        !mesh_network_ticket_is_current(&network->local_membership,mesh_network_now_unix_s()) ||
        (frame->payload_len != MESH_NETWORK_TICKET_WIRE_SIZE &&
         frame->payload_len != MESH_NETWORK_TICKET_WIRE_SIZE+MESH_VPN_MEMBERSHIP_WIRE_SIZE) ||
        frame->generation != network->generation ||
        frame->policy_epoch != network->policy_epoch ||
        frame->sequence != 0u ||
        !mesh_mgmt_crypto_equal_32(frame->source_node_id,
                                   authenticated_node_id) ||
        !mesh_mgmt_crypto_equal_32(frame->destination_node_id,
                                   fabric->local_node_id) ||
        mesh_network_ticket_decode(frame->payload,MESH_NETWORK_TICKET_WIRE_SIZE,
                                   &ticket) != MESH_OK) {
        goto cleanup;
    }
    issuer = mesh_network_find_issuer(fabric, ticket.issuer_key_id);
    if (!issuer ||
        mesh_network_membership_ticket_verify_v1(
            &ticket, issuer, mesh_network_now_unix_s()) != MESH_OK ||
        !mesh_mgmt_crypto_equal_32(ticket.mesh_id, fabric->mesh_id) ||
        !mesh_network_uid_equal(&ticket.network_uid, &network->uid) ||
        ticket.network_generation != network->generation ||
        ticket.policy_epoch != network->policy_epoch ||
        !mesh_mgmt_crypto_equal_32(ticket.managed_node_id,
                                   authenticated_node_id) ||
        mesh_network_public_key_digest_v1(authenticated_node_id, digest) !=
            MESH_OK ||
        !mesh_mgmt_crypto_equal_32(ticket.node_public_key_digest, digest)) {
        goto cleanup;
    }
    if(frame->payload_len>MESH_NETWORK_TICKET_WIRE_SIZE &&
       (mesh_vpn_membership_decode_v1(frame->payload+MESH_NETWORK_TICKET_WIRE_SIZE,
            MESH_VPN_MEMBERSHIP_WIRE_SIZE,&vpn)!=MESH_OK ||
        mesh_vpn_membership_verify_v1(&vpn,&ticket,issuer)!=MESH_OK))
        goto cleanup;
    if(network->local_vpn.ipv4_address && vpn.ipv4_address &&
       !mesh_network_prefix_contains(network->local_vpn.ipv4_address,
           network->local_vpn.ipv4_prefix,vpn.ipv4_address)) goto cleanup;
    address_owner = mesh_network_find_binding(fabric, network, NULL,
                                              vpn.ipv4_address);
    if (address_owner &&
        !mesh_mgmt_crypto_equal_32(address_owner->node_id,
                                   authenticated_node_id)) {
        result = MESH_ERR_CONFLICT;
        goto cleanup;
    }
    binding=mesh_network_find_binding(fabric,network,authenticated_node_id,0u);
    if(salts_crypto_sha256(frame->payload,frame->payload_len,open_digest)!=SALTS_CRYPTO_OK) {
        result=MESH_ERR_NETWORK;
        goto cleanup;
    }
    if(binding && binding->remote_link_id) {
        if(frame->source_link_id<binding->remote_link_id ||
           ticket.membership_generation<binding->membership_generation ||
           ticket.node_key_epoch<binding->node_key_epoch) {
            result=MESH_ERR_STALE_EPOCH;
            goto cleanup;
        }
        if(frame->source_link_id==binding->remote_link_id) {
            /* Same OPEN is idempotent; it cannot change a credential or
             * restart a lifetime/replay window. No reply loop. */
            result=mesh_mgmt_crypto_equal_32(open_digest,binding->remote_open_digest)
                   ? MESH_OK : MESH_ERR_CONFLICT;
            goto cleanup;
        }
        if(ticket.membership_generation==binding->membership_generation &&
           ticket.node_key_epoch==binding->node_key_epoch &&
           (binding->ipv4_address!=vpn.ipv4_address || binding->ipv4_prefix!=vpn.ipv4_prefix ||
            binding->roles!=vpn.roles)) {
            result=MESH_ERR_CONFLICT;
            goto cleanup;
        }
    }
    result=ensure_link(network,authenticated_node_id,&binding);
    if(result!=MESH_OK) goto cleanup;
    /* A new remote lifetime fences every old DATA/CLOSE and grant. Keep
     * our local token until our own snapshot/detach/physical close. */
    binding->active=0;
    binding->service_member_generation=0u;
    binding->remote_link_id=frame->source_link_id;
    memcpy(binding->remote_open_digest,open_digest,32u);
    binding->accept_sent=0;
    binding->accept_received=0;
    binding->last_rx_sequence=0u;
    binding->next_tx_sequence=0u;
    binding->ipv4_address=vpn.ipv4_address;
    binding->ipv4_prefix=vpn.ipv4_prefix;
    binding->membership_generation=ticket.membership_generation;
    binding->node_key_epoch=ticket.node_key_epoch;
    binding->not_before_unix_s=ticket.not_before_unix_s;
    binding->not_after_unix_s=ticket.not_after_unix_s;
    binding->roles=vpn.roles;
    /* The peer might have attached after our initial OPEN. Advertise our
     * existing token once in response to its new OPEN before ACCEPT. */
    result=mesh_network_send_open_to_peer(network,authenticated_node_id);
    if(result==MESH_OK) result=send_member_accept(binding);

cleanup:
    mesh_mgmt_crypto_wipe(&ticket, sizeof(ticket));
    mesh_mgmt_crypto_wipe(&vpn,sizeof(vpn));
    mesh_mgmt_crypto_wipe(digest, sizeof(digest));
    return result;
}

static int mesh_network_accept_member(mesh_fabric_t *fabric,const uint8_t remote[32],
                                     const mesh_network_frame_view_v2_t *frame) {
    mesh_network_state_v2_t *network=mesh_network_find(fabric,&frame->network_uid);
    if(!network || network->lifecycle!=MESH_NETWORK_ACTIVE ||
       frame->generation!=network->generation || frame->policy_epoch!=network->policy_epoch ||
       !mesh_mgmt_crypto_equal_32(frame->source_node_id,remote) ||
       !mesh_mgmt_crypto_equal_32(frame->destination_node_id,fabric->local_node_id))
        return MESH_ERR_UNAUTHORIZED;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(fabric,network,remote,0u);
    if(!b || !b->open_sent || !b->remote_link_id ||
       frame->source_link_id!=b->remote_link_id || frame->destination_link_id!=b->local_link_id)
        return MESH_ERR_STALE_EPOCH;
    b->accept_received=1;
    return activate_link(b);
}

/* Only the explicit IPv4 profile interprets addresses and gateway routes. */
static int accept_ipv4(mesh_network_state_v2_t *network,mesh_network_binding_v2_t *b,
    const mesh_network_frame_view_v2_t *frame) {
    if(frame->protocol_major!=1u || frame->protocol_minor || !network->local_vpn.ipv4_address ||
       !b->ipv4_address || frame->payload_len<20u) return MESH_ERR_UNAUTHORIZED;
    uint32_t dest=mesh_network_read_u32(frame->payload+16u);
    int routed=dest!=network->local_vpn.ipv4_address;
    if((routed && !mesh_network_accepts_gateway_destination(network,dest)) ||
       !mesh_network_ipv4_packet_valid(frame->payload,frame->payload_len,b->ipv4_address,dest))
        return MESH_ERR_UNAUTHORIZED;
    if(network->authorize_packet && !network->authorize_packet(network->handle,MESH_NETWORK_PACKET_IN,
        b->node_id,frame->payload,frame->payload_len,network->user_data)) return MESH_ERR_UNAUTHORIZED;
    if(routed) network->routed_packets_rx++;
    if(network->on_packet_received) network->on_packet_received(network->handle,b->node_id,
        frame->payload,frame->payload_len,network->user_data);
    return MESH_OK;
}
static int mesh_network_accept_data(mesh_fabric_t *fabric,const uint8_t authenticated_node_id[32],
    const mesh_network_frame_view_v2_t *frame) {
    mesh_network_state_v2_t *network=mesh_network_find(fabric,&frame->network_uid);
    if(!network || network->lifecycle!=MESH_NETWORK_ACTIVE) return MESH_ERR_NOT_FOUND;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(fabric,network,authenticated_node_id,0u);
    uint64_t now=mesh_network_now_unix_s();
    if(!binding_current(b,now) || !mesh_network_ticket_is_current(&network->local_membership,now) ||
       frame->generation!=network->generation || frame->policy_epoch!=network->policy_epoch ||
       frame->source_link_id!=b->remote_link_id || frame->destination_link_id!=b->local_link_id ||
       !mesh_mgmt_crypto_equal_32(frame->source_node_id,authenticated_node_id) ||
       !mesh_mgmt_crypto_equal_32(frame->destination_node_id,fabric->local_node_id) ||
       frame->payload_len>fabric->max_packet_size || frame->payload_len>network->mtu) {
        network->rejected_frames++;
        return MESH_ERR_UNAUTHORIZED;
    }
    if(frame->sequence<=b->last_rx_sequence) {
        network->replay_drops++;
        return MESH_ERR_STALE_EPOCH;
    }
    b->last_rx_sequence=frame->sequence;
    ++fabric->dispatch_depth;
    int rc=MESH_ERR_UNSUPPORTED;
    if(frame->protocol_id==MESH_FABRIC_PROTOCOL_IPV4) rc=accept_ipv4(network,b,frame);
    else {
        mesh_fabric_protocol_v1_t *p=find_protocol(network,frame->protocol_id);
        if(p && p->major==frame->protocol_major && p->minor==frame->protocol_minor) {
            rc=MESH_ERR_UNAUTHORIZED;
            if(p->authorize(network->handle,MESH_NETWORK_PACKET_IN,b->node_id,
                frame->payload,frame->payload_len,p->context)) {
                p->receive(network->handle,b->node_id,frame->payload,frame->payload_len,p->context);
                rc=MESH_OK;
            }
        }
    }
    --fabric->dispatch_depth;
    if(rc!=MESH_OK) { network->rejected_frames++; return rc; }
    network->packets_rx++; network->bytes_rx+=frame->payload_len;
    return MESH_OK;
}

static int mesh_network_accept_close(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const mesh_network_frame_view_v2_t *frame) {
    mesh_network_state_v2_t *network =
        mesh_network_find(fabric, &frame->network_uid);
    if (!network || frame->payload_len != 0u || frame->sequence != 0u ||
        frame->generation != network->generation ||
        frame->policy_epoch != network->policy_epoch ||
        !mesh_mgmt_crypto_equal_32(frame->source_node_id,
                                   authenticated_node_id) ||
        !mesh_mgmt_crypto_equal_32(frame->destination_node_id,
                                   fabric->local_node_id)) {
        return MESH_ERR_UNAUTHORIZED;
    }
    mesh_network_binding_v2_t *b=mesh_network_find_binding(fabric,network,authenticated_node_id,0u);
    if(!b || frame->source_link_id!=b->remote_link_id ||
       frame->destination_link_id!=b->local_link_id) return MESH_ERR_STALE_EPOCH;
    mesh_network_remove_bindings(fabric, network, authenticated_node_id);
    return MESH_OK;
}

int mesh_multi_network_offer_message_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE],
    const uint8_t *frame, size_t frame_len) {
    mesh_network_frame_view_v2_t view;
    int result;
    if (!frame || frame_len < 4u ||
        memcmp(frame, MESH_NETWORK_FRAME_MAGIC, 4u) != 0) {
        return 0;
    }
    if (!fabric || !authenticated_node_id ||
        fabric->lifecycle != MESH_FABRIC_RUNNING ||
        mesh_network_frame_decode(frame, frame_len, &view) != MESH_OK) {
        if (fabric) {
            fabric->rejected_frames++;
        }
        return 1;
    }
    switch (view.kind) {
        case MESH_NETWORK_FRAME_KIND_OPEN:
            result = mesh_network_accept_open(fabric, authenticated_node_id,
                                              &view);
            if (result == MESH_ERR_UNAUTHORIZED) {
                fabric->unauthorized_opens++;
            }
            break;
        case MESH_NETWORK_FRAME_KIND_ACCEPT:
            result=mesh_network_accept_member(fabric,authenticated_node_id,&view);
            break;
        case MESH_NETWORK_FRAME_KIND_DATA:
            result = mesh_network_accept_data(fabric, authenticated_node_id,
                                              &view);
            break;
        case MESH_NETWORK_FRAME_KIND_CLOSE:
            result = mesh_network_accept_close(fabric, authenticated_node_id,
                                               &view);
            break;
        default:
            result = MESH_ERR_INVALID_ARG;
            break;
    }
    if (result != MESH_OK) {
        fabric->rejected_frames++;
    }
    return 1;
}

void mesh_multi_network_peer_ready_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE]) {
    mesh_network_state_v2_t *network;
    if (!fabric || !authenticated_node_id ||
        fabric->lifecycle != MESH_FABRIC_RUNNING) {
        return;
    }
    for (network = fabric->networks; network; network = network->next) {
        (void)mesh_network_send_open_to_peer(network, authenticated_node_id);
    }
}

void mesh_multi_network_peer_closed_v2(
    mesh_fabric_t *fabric,
    const uint8_t authenticated_node_id[MESH_NETWORK_IDENTITY_SIZE]) {
    if (!fabric || !authenticated_node_id) {
        return;
    }
    mesh_network_remove_bindings(fabric, NULL, authenticated_node_id);
}

int mesh_network_get_member_link_v1(mesh_network_t *handle,const uint8_t remote[32],
                                    mesh_fabric_member_link_v1_t *out) {
    if(!out) return MESH_ERR_INVALID_ARG;
    memset(out,0,sizeof(*out));
    mesh_network_state_v2_t *network=mesh_internal_network_handle_state_v2(handle);
    if(!network || !remote) return MESH_ERR_INVALID_ARG;
    mesh_network_binding_v2_t *b=mesh_network_find_binding(network->fabric,network,remote,0u);
    if(!b) return MESH_ERR_NOT_FOUND;
    const uint64_t now=mesh_network_now_unix_s();
    out->network_uid=network->uid;
    memcpy(out->remote_member_id,b->node_id,32u);
    out->network_generation=network->generation;
    out->policy_epoch=network->policy_epoch;
    out->local_link_id=b->local_link_id;
    out->remote_link_id=b->remote_link_id;
    out->state=MESH_FABRIC_MEMBER_OPENING;
    if(binding_current(b,now) && mesh_network_ticket_is_current(&network->local_membership,now)) {
        out->state=MESH_FABRIC_MEMBER_READY;
        out->generation=b->service_member_generation;
    } else if(b->remote_link_id &&
              (now<b->not_before_unix_s || now>b->not_after_unix_s ||
               !mesh_network_ticket_is_current(&network->local_membership,now))) {
        out->state=MESH_FABRIC_MEMBER_EXPIRED;
    }
    return MESH_OK;
}

int mesh_network_get_status_v2(mesh_network_t *network_handle,
                               mesh_network_status_v2_t *out_status) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    mesh_network_binding_v2_t *binding;
    if (!network || !out_status ||
        out_status->struct_size != sizeof(*out_status)) {
        return MESH_ERR_INVALID_ARG;
    }
    memset(out_status, 0, sizeof(*out_status));
    out_status->struct_size = sizeof(*out_status);
    out_status->network_uid = network->uid;
    out_status->generation = network->generation;
    out_status->policy_epoch = network->policy_epoch;
    out_status->lifecycle = network->lifecycle;
    out_status->ipv4_address = network->local_vpn.ipv4_address;
    out_status->ipv4_prefix = network->local_vpn.ipv4_prefix;
    out_status->mtu = network->mtu;
    for (binding = network->fabric->bindings; binding; binding = binding->next) {
        if (binding->network == network &&
            binding_current(binding,mesh_network_now_unix_s()) &&
            mesh_network_ticket_is_current(&network->local_membership,mesh_network_now_unix_s())) {
            out_status->active_bindings++;
        }
    }
    out_status->packets_tx = network->packets_tx;
    out_status->packets_rx = network->packets_rx;
    out_status->bytes_tx = network->bytes_tx;
    out_status->bytes_rx = network->bytes_rx;
    out_status->rejected_frames = network->rejected_frames;
    out_status->replay_drops = network->replay_drops;
    out_status->route_epoch = network->route_epoch;
    out_status->route_count = network->route_count;
    out_status->routed_packets_tx = network->routed_packets_tx;
    out_status->routed_packets_rx = network->routed_packets_rx;
    out_status->route_misses = network->route_misses;
    return MESH_OK;
}

int mesh_network_get_route_v2(mesh_network_t *network_handle, size_t index,
                              mesh_network_route_v2_t *out_route) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    if (!network || !out_route) {
        return MESH_ERR_INVALID_ARG;
    }
    if (network->lifecycle == MESH_NETWORK_TOMBSTONED) {
        return MESH_ERR_CLOSED;
    }
    if (index >= network->route_count) {
        return MESH_ERR_NOT_FOUND;
    }
    *out_route = network->routes[index];
    return MESH_OK;
}

int mesh_network_lookup_route_v2(mesh_network_t *network_handle,
                                 uint32_t destination_ipv4,
                                 mesh_network_route_v2_t *out_route) {
    mesh_network_state_v2_t *network =
        (mesh_network_state_v2_t *)mesh_internal_network_handle_state_v2(
            network_handle);
    const mesh_network_route_v2_t *best = NULL;
    size_t index;
    if (!network || !out_route) {
        return MESH_ERR_INVALID_ARG;
    }
    if (network->lifecycle == MESH_NETWORK_TOMBSTONED) {
        return MESH_ERR_CLOSED;
    }
    for (index = 0u; index < network->route_count; ++index) {
        const mesh_network_route_v2_t *candidate = &network->routes[index];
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

int mesh_fabric_get_status_v2(mesh_fabric_t *fabric,
                              mesh_fabric_status_v2_t *out_status) {
    if (!fabric || !out_status ||
        out_status->struct_size != sizeof(*out_status)) {
        return MESH_ERR_INVALID_ARG;
    }
    memset(out_status, 0, sizeof(*out_status));
    out_status->struct_size = sizeof(*out_status);
    out_status->attached_networks = fabric->network_count;
    const uint64_t now=mesh_network_now_unix_s();
    for(mesh_network_binding_v2_t *b=fabric->bindings;b;b=b->next) {
        if(binding_current(b,now) && mesh_network_ticket_is_current(&b->network->local_membership,now))
            out_status->active_bindings++;
    }
    out_status->max_networks = fabric->max_networks;
    out_status->max_bindings = fabric->max_bindings;
    out_status->pending_sends=fabric->pending_sends;
    out_status->max_pending_sends=fabric->max_pending_sends;
    out_status->rejected_frames = fabric->rejected_frames;
    out_status->unauthorized_opens = fabric->unauthorized_opens;
    out_status->capacity_rejections = fabric->capacity_rejections;
    return MESH_OK;
}
