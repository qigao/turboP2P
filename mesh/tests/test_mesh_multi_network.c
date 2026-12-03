#include <tinytest.h>

#include <turbo_mesh_multi_network.h>
#include <turbo_mesh_vpn.h>
#include "mesh_service_authority.h"
#include "mesh_test_service_certificate.h"
#include "mesh_multi_network_internal.h"
#include <p2p.h>
#include <crypto/sha256.h>

#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#define mesh_test_sleep_ms(value) Sleep(value)
#else
#include <unistd.h>
#define mesh_test_sleep_ms(value) usleep((value) * 1000)
#endif

static const uint8_t CONTROLLER_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

static const uint8_t CONTROLLER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

typedef struct {
    unsigned int received;
    uint8_t last_packet[64];
    size_t last_packet_len;
} mesh_multi_test_receiver_t;

static void mesh_multi_test_hex(const uint8_t bytes[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    size_t index;
    for (index = 0; index < 32u; ++index) {
        out[index * 2u] = digits[bytes[index] >> 4u];
        out[index * 2u + 1u] = digits[bytes[index] & 0x0fu];
    }
    out[64] = '\0';
}

static void mesh_multi_test_packet_received(
    mesh_network_t *network, const uint8_t remote_node_id[32],
    const uint8_t *packet, size_t packet_len, void *user_data) {
    mesh_multi_test_receiver_t *receiver =
        (mesh_multi_test_receiver_t *)user_data;
    (void)network;
    (void)remote_node_id;
    if (!receiver || !packet || packet_len > sizeof(receiver->last_packet)) {
        return;
    }
    receiver->received++;
    receiver->last_packet_len = packet_len;
    memcpy(receiver->last_packet, packet, packet_len);
}

typedef struct {
    unsigned received;
    int allow;
    uint8_t bytes[64],peer[32];
    size_t length;
} fabric_probe_t;
static int fabric_probe_authorize(mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *payload,size_t length,void *context) {
    (void)network;(void)direction;(void)remote;(void)payload;(void)length;
    return ((fabric_probe_t *)context)->allow;
}
typedef struct {
    mesh_fabric_t *owner;
    unsigned calls,successful,current,retired;
    mesh_fabric_send_terminal_v1_t last;
} terminal_probe_t;
static void fabric_terminal(void *context,const mesh_fabric_send_terminal_v1_t *terminal) {
    terminal_probe_t *probe=context;
    probe->calls++;
    if(terminal->native_status==P2P_OK) probe->successful++;
    if(terminal->admission_current) probe->current++;
    else probe->retired++;
    probe->last=*terminal;
    check_equal(MESH_ERR_BUSY,mesh_fabric_destroy_v2(probe->owner));
}

static void fabric_probe_receive(mesh_network_t *network,const uint8_t remote[32],
    const uint8_t *payload,size_t length,void *context) {
    fabric_probe_t *probe=context;
    check_equal(mesh_network_unregister_protocol_v1(network,17u),MESH_ERR_BUSY);
    check_true(length<=sizeof(probe->bytes));
    if(length<=sizeof(probe->bytes)) {
        memcpy(probe->bytes,payload,length); memcpy(probe->peer,remote,32u);
        probe->length=length; probe->received++;
    }
}

typedef struct {
    fabric_probe_t receiver; /* Same callback context prefix as fabric_probe_t. */
    terminal_probe_t terminal;
    uint8_t peer[32];
    unsigned armed,retired,progress_calls;
    int send_result;
} protocol_owner_probe_t;
static void protocol_progress(mesh_network_t *network,void *context) {
    protocol_owner_probe_t *p=context;
    ++p->progress_calls;
    if(!p->armed) return;
    p->armed=0u;
    mesh_fabric_member_link_v1_t link={0};
    check_equal(MESH_OK,mesh_network_get_member_link_v1(network,p->peer,&link));
    check_equal(MESH_FABRIC_MEMBER_READY,link.state);
    check_equal(MESH_ERR_BUSY,mesh_network_unregister_protocol_v1(network,19u));
    check_equal(MESH_ERR_BUSY,mesh_fabric_poll_v2(p->terminal.owner,0));
    check_equal(MESH_ERR_BUSY,mesh_fabric_stop_v2(p->terminal.owner));
    check_equal(MESH_ERR_BUSY,mesh_fabric_start_v2(p->terminal.owner));
    static const uint8_t bytes[]={0x91u,0x00u,0x92u};
    p->send_result=mesh_network_send_frame_v1(network,p->peer,link.generation,19u,1u,0u,
        bytes,sizeof(bytes),fabric_terminal,&p->terminal);
}
static void protocol_retire(mesh_network_t *network,void *context) {
    protocol_owner_probe_t *p=context;
    ++p->retired;
    check_equal(MESH_ERR_BUSY,mesh_network_unregister_protocol_v1(network,19u));
    check_equal(MESH_ERR_BUSY,mesh_fabric_destroy_v2(p->terminal.owner));
}

/* Deliberate stale wire injection over the real encrypted physical owner,
 * not a mocked ingress. These offsets are the normative TMF2 header. */
static void test_put_u64(uint8_t *out,uint64_t value) {
    for(size_t i=0;i<8u;++i) out[i]=(uint8_t)(value>>(56u-8u*i));
}
static void stale_link_frame(uint8_t *wire,uint8_t kind,const mesh_fabric_member_link_v1_t *old,
                             const uint8_t source[32],const uint8_t *payload,size_t length) {
    memset(wire,0,144u+length);
    memcpy(wire,"TMF2",4u);
    wire[4]=2u; wire[5]=kind; wire[9]=144u; wire[15]=(uint8_t)length;
    memcpy(wire+16u,old->network_uid.bytes,16u);
    test_put_u64(wire+32u,old->network_generation);
    test_put_u64(wire+40u,old->policy_epoch);
    memcpy(wire+48u,source,32u); memcpy(wire+80u,old->remote_member_id,32u);
    if(kind==2u) {
        test_put_u64(wire+112u,999u);
        wire[123]=17u; wire[125]=1u;
    }
    test_put_u64(wire+128u,old->local_link_id);
    test_put_u64(wire+136u,old->remote_link_id);
    if(length) memcpy(wire+144u,payload,length);
}

static void mesh_multi_test_make_packet(uint8_t packet[20],
                                        uint32_t source,
                                        uint32_t destination) {
    memset(packet, 0, 20u);
    packet[0] = 0x45u;
    packet[2] = 0u;
    packet[3] = 20u;
    packet[8] = 64u;
    packet[9] = 1u;
    packet[12] = (uint8_t)(source >> 24);
    packet[13] = (uint8_t)(source >> 16);
    packet[14] = (uint8_t)(source >> 8);
    packet[15] = (uint8_t)source;
    packet[16] = (uint8_t)(destination >> 24);
    packet[17] = (uint8_t)(destination >> 16);
    packet[18] = (uint8_t)(destination >> 8);
    packet[19] = (uint8_t)destination;
}

static void sign_enrollment(mesh_network_membership_ticket_v1_t *ticket,mesh_vpn_membership_v1_t *vpn) {
    check_equal(MESH_OK,mesh_network_membership_ticket_sign_v1(ticket,CONTROLLER_PRIVATE_KEY));
    if(vpn->ipv4_address)
        check_equal(MESH_OK,mesh_vpn_membership_sign_v1(vpn,ticket,CONTROLLER_PRIVATE_KEY));
}
static void mesh_multi_test_fill_ticket(
    mesh_network_membership_ticket_v1_t *ticket,mesh_vpn_membership_v1_t *vpn,
    const uint8_t mesh_id[32], const mesh_network_uid_t *network_uid,
    const uint8_t node_id[32], uint32_t ipv4_address,
    uint8_t membership_marker, const mesh_network_issuer_v1_t *issuer) {
    uint64_t now = (uint64_t)time(NULL);
    memset(ticket, 0, sizeof(*ticket));
    memset(vpn,0,sizeof(*vpn));
    memcpy(ticket->mesh_id, mesh_id, 32u);
    ticket->network_uid = *network_uid;
    memset(ticket->membership_id, membership_marker,
           sizeof(ticket->membership_id));
    memcpy(ticket->managed_node_id, node_id, 32u);
    check_equal(MESH_OK, mesh_network_public_key_digest_v1(
                                node_id, ticket->node_public_key_digest));
    ticket->network_generation = 1u;
    ticket->membership_generation = 1u;
    ticket->node_key_epoch = 1u;
    ticket->policy_epoch = 1u;
    if(ipv4_address) {
        vpn->ipv4_address=ipv4_address;
        vpn->ipv4_prefix=24u;
        vpn->roles=MESH_VPN_ROLE_ACCESS;
    }
    ticket->issued_at_unix_s = now - 1u;
    ticket->not_before_unix_s = now - 1u;
    ticket->not_after_unix_s = now + 3600u;
    memcpy(ticket->issuer_key_id, issuer->key_id, 32u);
    sign_enrollment(ticket,vpn);
}

static void mesh_multi_test_ticket_round_trip_and_tamper(void) {
    mesh_network_membership_ticket_v1_t ticket;
    mesh_vpn_membership_v1_t vpn;
    mesh_network_issuer_v1_t issuer;
    mesh_network_uid_t uid;
    uint8_t mesh_id[32];
    uint8_t node_id[32];
    uint8_t wire[512];
    size_t wire_len = 0;
    uint64_t now = (uint64_t)time(NULL);

    memset(&issuer, 0, sizeof(issuer));
    memset(&uid, 0x31, sizeof(uid));
    memset(mesh_id, 0x41, sizeof(mesh_id));
    memset(node_id, 0x51, sizeof(node_id));
    memset(issuer.key_id, 0x61, sizeof(issuer.key_id));
    memcpy(issuer.public_key, CONTROLLER_PUBLIC_KEY,
           sizeof(issuer.public_key));

    mesh_multi_test_fill_ticket(&ticket,&vpn, mesh_id, &uid, node_id,
                                0x0a640001u, 0x71u, &issuer);
    check_equal(MESH_OK, mesh_network_membership_ticket_verify_v1(
                                &ticket, &issuer, now));
    check_equal(MESH_OK, mesh_network_membership_ticket_encode_v1(
                                &ticket, wire, sizeof(wire), &wire_len));
    check_equal(MESH_MEMBERSHIP_WIRE_SIZE, wire_len);
    check_equal(MESH_OK,mesh_vpn_membership_verify_v1(&vpn,&ticket,&issuer));

    ticket.signature[0] ^= 1u;
    check_equal(MESH_ERR_UNAUTHORIZED,
                 mesh_network_membership_ticket_verify_v1(
                     &ticket, &issuer, now));
    ticket.signature[0] ^= 1u;
    mesh_vpn_membership_v1_t decoded={0};
    check_equal(MESH_OK,mesh_vpn_membership_encode_v1(&vpn,wire,sizeof(wire),&wire_len));
    check_equal(MESH_VPN_MEMBERSHIP_WIRE_SIZE,wire_len);
    check_equal(MESH_OK,mesh_vpn_membership_decode_v1(wire,wire_len,&decoded));
    check_equal(MESH_OK,mesh_vpn_membership_verify_v1(&decoded,&ticket,&issuer));
    decoded.ipv4_address^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_vpn_membership_verify_v1(&decoded,&ticket,&issuer));
    decoded=vpn; decoded.roles|=0x80000000u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_vpn_membership_verify_v1(&decoded,&ticket,&issuer));
    mesh_network_membership_ticket_v1_t replacement=ticket;
    replacement.membership_generation++;
    check_equal(MESH_OK,mesh_network_membership_ticket_sign_v1(&replacement,CONTROLLER_PRIVATE_KEY));
    check_equal(MESH_OK,mesh_network_membership_ticket_verify_v1(&replacement,&issuer,now));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_vpn_membership_verify_v1(&vpn,&replacement,&issuer));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_membership_ticket_verify_v1(
        &ticket,&issuer,ticket.not_after_unix_s+1u));
}

static void mesh_multi_test_default_uid_is_stable(void) {
    static const uint8_t expected[MESH_NETWORK_UID_SIZE] = {
        0x9f, 0xd1, 0x92, 0x40, 0xb4, 0xa4, 0xf4, 0x07,
        0xce, 0x0f, 0x19, 0x5b, 0x15, 0x3a, 0x53, 0x4c,
    };
    mesh_network_uid_t uid;
    memset(&uid, 0, sizeof(uid));
    check_equal(MESH_OK, mesh_network_default_uid_v2("multi-test", &uid));
    check_equal(expected, uid.bytes, sizeof(expected));
}

static int mesh_multi_test_wait_bindings(mesh_fabric_t *left,
                                         mesh_fabric_t *right,
                                         mesh_network_t **networks,
                                         size_t network_count) {
    size_t round;
    for (round = 0; round < 500u; ++round) {
        size_t index;
        int ready = 1;
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        for (index = 0; index < network_count; ++index) {
            mesh_network_status_v2_t status;
            memset(&status, 0, sizeof(status));
            status.struct_size = sizeof(status);
            if (mesh_network_get_status_v2(networks[index], &status) !=
                    MESH_OK ||
                status.active_bindings != 1u) {
                ready = 0;
                break;
            }
        }
        if (ready) {
            return 1;
        }
        mesh_test_sleep_ms(2);
    }
    return 0;
}

static int wait_vpn_ready(mesh_fabric_t *left,mesh_fabric_t *right,
                          mesh_network_t **networks,size_t count) {
    for(size_t round=0;round<500u;++round) {
        if(mesh_fabric_poll_v2(left,0)!=MESH_OK || mesh_fabric_poll_v2(right,0)!=MESH_OK) return 0;
        int ready=1;
        for(size_t i=0;i<count;++i) {
            mesh_vpn_status_v1_t status;
            if(mesh_vpn_get_status_v1(networks[i],&status)!=MESH_OK || status.ready_members!=1u) {
                ready=0; break;
            }
        }
        mesh_fabric_status_v2_t ls={.struct_size=sizeof(ls)},rs={.struct_size=sizeof(rs)};
        if(ready && mesh_fabric_get_status_v2(left,&ls)==MESH_OK &&
           mesh_fabric_get_status_v2(right,&rs)==MESH_OK && !ls.pending_sends && !rs.pending_sends)
            return 1;
        mesh_test_sleep_ms(2);
    }
    return 0;
}

static void mesh_multi_test_shared_underlay_isolates_networks(void) {
    static const char *left_bootstrap[] = {"127.0.0.1:23992"};
    uint8_t left_private[32];
    uint8_t right_private[32];
    uint8_t left_public[32];
    uint8_t right_public[32];
    char left_public_hex[65];
    char right_public_hex[65];
    const char *trusted_nodes[2];
    mesh_network_issuer_v1_t issuer;
    mesh_fabric_config_v2_t left_config;
    mesh_fabric_config_v2_t right_config;
    mesh_fabric_t *left = NULL;
    mesh_fabric_t *right = NULL;
    mesh_network_uid_t network_a_uid;
    mesh_network_uid_t network_b_uid;
    mesh_network_uid_t network_os_uid;
    mesh_network_spec_v2_t spec;
    mesh_vpn_profile_spec_v1_t vpn={0};
    mesh_fabric_protocol_factory_v1_t vpn_factory=mesh_vpn_profile_factory_v1(&vpn);
    mesh_vpn_status_v1_t vpn_status={0};
    mesh_vpn_route_v1_t gateway_routes[2];
    mesh_vpn_route_v1_t route_info;
    mesh_network_t *left_a = NULL;
    mesh_network_t *right_a = NULL;
    mesh_network_t *left_b = NULL;
    mesh_network_t *right_b = NULL;
    mesh_network_t *unsupported_network = NULL;
    mesh_network_t *all_networks[4];
    mesh_multi_test_receiver_t left_a_rx = {0};
    mesh_multi_test_receiver_t right_a_rx = {0};
    mesh_multi_test_receiver_t left_b_rx = {0};
    mesh_multi_test_receiver_t right_b_rx = {0};
    uint8_t mesh_id[32];
    uint8_t packet[20];
    mesh_fabric_status_v2_t fabric_status;

    memset(left_private, 0x11, sizeof(left_private));
    memset(right_private, 0x22, sizeof(right_private));
    check_equal(P2P_OK, p2p_public_key_from_private_key(left_private,
                                                         left_public));
    check_equal(P2P_OK, p2p_public_key_from_private_key(right_private,
                                                         right_public));
    mesh_multi_test_hex(left_public, left_public_hex);
    mesh_multi_test_hex(right_public, right_public_hex);
    trusted_nodes[0] = left_public_hex;
    trusted_nodes[1] = right_public_hex;

    memset(&issuer, 0, sizeof(issuer));
    memset(issuer.key_id, 0x61, sizeof(issuer.key_id));
    memcpy(issuer.public_key, CONTROLLER_PUBLIC_KEY,
           sizeof(issuer.public_key));
    check_equal(SALTS_CRYPTO_OK,
                 salts_crypto_sha256("multi-test", strlen("multi-test"),
                                     mesh_id));
    memset(&network_a_uid, 0xa1, sizeof(network_a_uid));
    memset(&network_b_uid, 0xb2, sizeof(network_b_uid));
    memset(&network_os_uid, 0xc3, sizeof(network_os_uid));
    memset(gateway_routes, 0, sizeof(gateway_routes));
    gateway_routes[0].kind = MESH_VPN_ROUTE_EXIT;
    gateway_routes[0].metric = 1u;
    memcpy(gateway_routes[0].next_hop_node_id, right_public,
           sizeof(gateway_routes[0].next_hop_node_id));
    gateway_routes[1].destination_network = 0xcb007100u;
    gateway_routes[1].prefix_length = 24u;
    gateway_routes[1].kind = MESH_VPN_ROUTE_SUBNET;
    gateway_routes[1].metric = 10u;
    memcpy(gateway_routes[1].next_hop_node_id, right_public,
           sizeof(gateway_routes[1].next_hop_node_id));

    mesh_fabric_config_init_v2(&left_config);
    left_config.underlay.listen_port = 23991;
    left_config.underlay.network_id = "multi-test";
    left_config.underlay.identity_private_key = left_private;
    left_config.underlay.identity_private_key_size = sizeof(left_private);
    left_config.underlay.peer_allow_node_ids = trusted_nodes;
    left_config.underlay.peer_allow_node_id_count = 2;
    left_config.underlay.bootstrap_peers = left_bootstrap;
    left_config.underlay.bootstrap_count = 1;
    left_config.trusted_issuers = &issuer;
    left_config.trusted_issuer_count = 1u;
    left_config.max_pending_sends=3u;

    mesh_fabric_config_init_v2(&right_config);
    right_config.underlay.listen_port = 23992;
    right_config.underlay.network_id = "multi-test";
    right_config.underlay.identity_private_key = right_private;
    right_config.underlay.identity_private_key_size = sizeof(right_private);
    right_config.underlay.peer_allow_node_ids = trusted_nodes;
    right_config.underlay.peer_allow_node_id_count = 2;
    right_config.trusted_issuers = &issuer;
    right_config.trusted_issuer_count = 1u;

    check_equal(MESH_OK, mesh_fabric_create_v2(&right_config, &right));
    check_equal(MESH_OK, mesh_fabric_create_v2(&left_config, &left));

    memset(&spec, 0, sizeof(spec));
    spec.struct_size = sizeof(spec);
    spec.network_uid = network_a_uid;
    spec.protocols=&vpn_factory;
    spec.protocol_count=1u;
    spec.name = "production";
    spec.generation = 1u;
    spec.policy_epoch = 1u;
    vpn.route_epoch = 1u;
    spec.mtu = 1280u;
    spec.lifecycle = MESH_NETWORK_ACTIVE;
    spec.attach_mode = MESH_NETWORK_ATTACH_USERSPACE;
    spec.authorized_peer_node_ids = left_public;
    spec.authorized_peer_count = 1u;
    vpn.routes = gateway_routes;
    vpn.route_count = 2u;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_a_uid, right_public, 0x0a640002u,
                                0x12u, &issuer);
    vpn.membership.roles |=
        MESH_VPN_ROLE_SUBNET_ROUTER | MESH_VPN_ROLE_EXIT;
    sign_enrollment(&spec.local_membership,&vpn.membership);
    vpn.on_packet_received = mesh_multi_test_packet_received;
    vpn.user_data = &right_a_rx;
    check_equal(MESH_OK, mesh_fabric_attach_network_v2(
                                right, &spec, &right_a));

    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_a_uid, left_public, 0x0a640001u,
                                0x11u, &issuer);
    spec.authorized_peer_node_ids = right_public;
    vpn.user_data = &left_a_rx;
    check_equal(MESH_OK, mesh_fabric_attach_network_v2(left, &spec, &left_a));

    spec.network_uid = network_b_uid;
    spec.name = "backup";
    vpn.routes = NULL;
    vpn.route_count = 0u;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_b_uid, right_public, 0x0a640002u,
                                0x22u, &issuer);
    spec.authorized_peer_node_ids = left_public;
    vpn.user_data = &right_b_rx;
    check_equal(MESH_OK, mesh_fabric_attach_network_v2(
                                right, &spec, &right_b));

    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_b_uid, left_public, 0x0a640001u,
                                0x21u, &issuer);
    spec.authorized_peer_node_ids = right_public;
    vpn.routes = &gateway_routes[1];
    vpn.route_count = 1u;
    vpn.user_data = &left_b_rx;
    check_equal(MESH_OK, mesh_fabric_attach_network_v2(left, &spec, &left_b));

    spec.network_uid = network_os_uid;
    spec.name = "os-shared";
    vpn.routes = NULL;
    vpn.route_count = 0u;
    spec.mtu = MESH_VPN_MTU_MIN - 1u;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_os_uid, left_public, 0x0a650001u,
                                0x31u, &issuer);
    check_equal(MESH_ERR_INVALID_ARG,
                 mesh_fabric_attach_network_v2(left, &spec,
                                               &unsupported_network));
    spec.mtu = 1280u;
    vpn.routes = &gateway_routes[1];
    vpn.route_count = MESH_VPN_ROUTE_HARD_LIMIT + 1u;
    check_equal(MESH_ERR_INVALID_ARG,
                 mesh_fabric_attach_network_v2(left, &spec,
                                               &unsupported_network));
    vpn.route_count = 1u;
    gateway_routes[1].destination_network = 0xcb007101u;
    check_equal(MESH_ERR_INVALID_ARG,
                 mesh_fabric_attach_network_v2(left, &spec,
                                               &unsupported_network));
    gateway_routes[1].destination_network = 0xcb007100u;
    memcpy(gateway_routes[1].next_hop_node_id, left_public,
           sizeof(gateway_routes[1].next_hop_node_id));
    check_equal(MESH_ERR_UNAUTHORIZED,
                 mesh_fabric_attach_network_v2(left, &spec,
                                               &unsupported_network));
    memcpy(gateway_routes[1].next_hop_node_id, right_public,
           sizeof(gateway_routes[1].next_hop_node_id));
    vpn.routes = NULL;
    vpn.route_count = 0u;
    spec.attach_mode = MESH_NETWORK_ATTACH_OS_SHARED;
    check_equal(MESH_ERR_UNSUPPORTED,
                 mesh_fabric_attach_network_v2(left, &spec,
                                               &unsupported_network));
    check_null(unsupported_network);
    spec.attach_mode = MESH_NETWORK_ATTACH_USERSPACE;
    {
        mesh_fabric_status_v2_t attached_status;
        memset(&attached_status, 0, sizeof(attached_status));
        attached_status.struct_size = sizeof(attached_status);
        check_equal(MESH_OK,
                     mesh_fabric_get_status_v2(left, &attached_status));
        check_equal(2u, attached_status.attached_networks);
    }

    check_equal(MESH_OK, mesh_fabric_start_v2(right));
    check_equal(MESH_OK, mesh_fabric_start_v2(left));
    all_networks[0] = left_a;
    all_networks[1] = right_a;
    all_networks[2] = left_b;
    all_networks[3] = right_b;
    check(mesh_multi_test_wait_bindings(left, right, all_networks, 4u));
    check(wait_vpn_ready(left,right,all_networks,4u));

    /* The same actual native P2P owners admit both logical VPN profiles
     * without any physical virtual IP, VPN HELLO or VPN route publication. */
    mesh_network_t *left_owner=mesh_internal_fabric_underlay_v2(left);
    mesh_network_t *right_owner=mesh_internal_fabric_underlay_v2(right);
    mesh_peer_info_t peer_info={0};
    check_equal(1,mesh_get_peer_count(left_owner));
    check_equal(1,mesh_get_peer_count(right_owner));
    check_equal(MESH_OK,mesh_get_peer_info(left_owner,0,&peer_info));
    check_equal(right_public_hex,peer_info.node_id);
    check_equal(0,peer_info.virtual_ip[0]);
    check_equal(MESH_OK,mesh_get_peer_info(right_owner,0,&peer_info));
    check_equal(left_public_hex,peer_info.node_id);
    check_equal(0,peer_info.virtual_ip[0]);
    mesh_multi_test_make_packet(packet,0x0a640001u,0x0a640002u);
    check_equal(MESH_ERR_UNSUPPORTED,mesh_send_packet(left_owner,packet,sizeof(packet)));
    check_equal(MESH_ERR_UNSUPPORTED,mesh_connect_peer(left_owner,"10.90.0.2"));
    check_equal(MESH_ERR_UNSUPPORTED,mesh_stream_admission_enable(left_owner));
    /* Cross the former 100-poll route refresh boundary, then examine the
     * actual DHT cache. Neither a synthetic empty virtual address nor the
     * previous VPN underlay address may be published. */
    for(size_t round=0;round<105u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0));
    }
    const char *old_keys[]={"mesh:multi-test:ip:","mesh:multi-test:routes:",
        "mesh:multi-test:ip:10.90.0.1","mesh:multi-test:ip:10.90.0.2",
        "mesh:multi-test:routes:10.90.0.1","mesh:multi-test:routes:10.90.0.2"};
    for(size_t j=0;j<sizeof(old_keys)/sizeof(old_keys[0]);++j) {
        uint8_t value[64];
        size_t value_len=sizeof(value);
        check_equal(MESH_ERR_NOT_FOUND,mesh_get_cached_dht_value(left_owner,old_keys[j],value,&value_len));
        value_len=sizeof(value);
        check_equal(MESH_ERR_NOT_FOUND,mesh_get_cached_dht_value(right_owner,old_keys[j],value,&value_len));
    }
    check_equal(0,mesh_get_route_count(left_owner));
    check_equal(0,mesh_get_route_count(right_owner));

    mesh_service_authority_v1_t authority={0};
    mesh_service_claim_v1_t grant_a={0},grant_b={0};
    uint64_t grant_a_generation=0u,grant_b_generation=0u,new_grant=0u;
    check_equal(MESH_OK,mesh_service_authority_init_v1(&authority,left,mesh_id,CONTROLLER_PUBLIC_KEY,4u,2u));
    memcpy(grant_a.mesh_id_hash,mesh_id,32u);
    /* Application identities deliberately differ from actual Fabric member IDs. */
    memset(grant_a.initiator_node_id,0x21,32u);
    memset(grant_a.responder_node_id,0x32,32u);
    memset(grant_a.initiator_principal_key,0x44,32u);
    memset(grant_a.responder_principal_key,0x55,32u);
    memcpy(grant_a.service.network_uid,network_a_uid.bytes,16u);
    grant_a.service.service_id[0]=1u;
    grant_a.service.protocol_id=7u;
    grant_a.service.protocol_major=1u;
    grant_a.service.network_generation=1u;
    grant_a.service.policy_epoch=1u;
    grant_a.service.capabilities=1u;
    grant_a.service.resource_digest[0]=9u;
    grant_b=grant_a;
    memcpy(grant_b.service.network_uid,network_b_uid.bytes,16u);
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&new_grant));
    const uint64_t cert_now=realtime_ms();
    uint8_t initiator_cert[MESH_MGMT_CERTIFICATE_V1_SIZE],responder_cert[MESH_MGMT_CERTIFICATE_V1_SIZE];
    uint8_t old_cert[MESH_MGMT_CERTIFICATE_V1_SIZE],unknown_member[32];
    memcpy(unknown_member,right_public,32u); unknown_member[0]^=1u;
    service_test_certificate(&grant_a,0,left_public,CONTROLLER_PRIVATE_KEY,1u,1u,
        cert_now-1000u,cert_now+3600000u,initiator_cert);
    service_test_certificate(&grant_a,1,unknown_member,CONTROLLER_PRIVATE_KEY,1u,2u,
        cert_now-1000u,cert_now+3600000u,old_cert);
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority,initiator_cert,sizeof(initiator_cert)));
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority,old_cert,sizeof(old_cert)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&new_grant));
    service_test_certificate(&grant_a,1,right_public,CONTROLLER_PRIVATE_KEY,2u,3u,
        cert_now-1000u,cert_now+3600000u,responder_cert);
    check_equal(MESH_OK,mesh_service_authority_enroll_v1(&authority,responder_cert,sizeof(responder_cert)));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_service_authority_enroll_v1(&authority,old_cert,sizeof(old_cert)));
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_service_authority_enroll_v1(&authority,responder_cert,sizeof(responder_cert)));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_service_authority_revoke_identity_v1(&authority,
        grant_a.responder_node_id,1u,2u));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&grant_a_generation));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority,&grant_b,mesh_delivery_direct_backend_v1(),&grant_b_generation));
    check_equal(grant_a_generation,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(grant_b_generation,mesh_service_authority_authorize_v1(&authority,&grant_b));
    mesh_service_claim_v1_t wrong=grant_a;
    wrong.service.service_id[0]++;
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&wrong));
    wrong=grant_a; wrong.initiator_principal_key[0]++;
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&wrong));
    wrong=grant_a; wrong.service.capabilities|=2u;
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&wrong));
    wrong=grant_a; wrong.service.network_uid[0]^=1u;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority,&wrong,mesh_delivery_direct_backend_v1(),&new_grant));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority,grant_a_generation));
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&new_grant));
    check_true(new_grant!=grant_a_generation);
    grant_a_generation=new_grant;
    check_equal(grant_b_generation,mesh_service_authority_authorize_v1(&authority,&grant_b));

    mesh_multi_test_make_packet(packet, 0x0a640001u, 0x0a640002u);
    /* VPN uses the same real terminal contract; no synthetic deadline. */
    terminal_probe_t vpn_terminal={.owner=left};
    check_equal(MESH_ERR_INVALID_ARG,
                 mesh_vpn_send_packet_v1(left_a,packet,sizeof(packet),NULL,NULL));
    check_equal(MESH_OK,
                 mesh_vpn_send_packet_v1(left_a,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    for (size_t round = 0; right_a_rx.received == 0u && round < 200u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(1u, right_a_rx.received);
    check_equal(0u, right_b_rx.received);

    mesh_multi_test_make_packet(packet, 0x0a640001u, 0xcb007107u);
    check_equal(MESH_OK,
                 mesh_vpn_send_packet_v1(left_a,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    for (size_t round = 0; right_a_rx.received < 2u && round < 200u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(2u, right_a_rx.received);
    check_equal(0u, right_b_rx.received);
    memset(&route_info, 0, sizeof(route_info));
    check_equal(MESH_OK, mesh_vpn_get_route_v1(left_a, 0u,
                                                    &route_info));
    check_equal(0u, route_info.destination_network);
    check_equal(MESH_VPN_ROUTE_EXIT, route_info.kind);
    check_equal(MESH_OK, mesh_vpn_get_route_v1(left_a, 1u,
                                                    &route_info));
    check_equal(0xcb007100u, route_info.destination_network);
    check_equal(24u, route_info.prefix_length);
    check_equal(right_public, route_info.next_hop_node_id,
                 sizeof(route_info.next_hop_node_id));
    check_equal(MESH_ERR_NOT_FOUND,
                 mesh_vpn_get_route_v1(left_a, 2u, &route_info));
    check_equal(MESH_OK, mesh_vpn_lookup_route_v1(
                                left_a, 0xcb007107u, &route_info));
    check_equal(MESH_VPN_ROUTE_SUBNET, route_info.kind);
    check_equal(24u, route_info.prefix_length);
    check_equal(MESH_OK,mesh_vpn_get_status_v1(left_a,&vpn_status));
    check_equal(2u,vpn_status.route_count);
    check_equal(1u,vpn_status.routed_packets_tx);

    mesh_multi_test_make_packet(packet, 0x0a640001u, 0xc6336407u);
    check_equal(MESH_OK,
                 mesh_vpn_send_packet_v1(left_a,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    for (size_t round = 0; right_a_rx.received < 3u && round < 200u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(3u, right_a_rx.received);
    check_equal(MESH_OK, mesh_vpn_lookup_route_v1(
                                left_a, 0xc6336407u, &route_info));
    check_equal(MESH_VPN_ROUTE_EXIT, route_info.kind);

    /* Network B has the same addresses and route prefix, but the target's
     * signed membership lacks SUBNET_ROUTER. The sender must fail closed. */
    mesh_multi_test_make_packet(packet, 0x0a640001u, 0xcb007107u);
    check_equal(MESH_ERR_UNAUTHORIZED,
                 mesh_vpn_send_packet_v1(left_b,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    check_equal(0u, right_b_rx.received);

    mesh_multi_test_make_packet(packet, 0x0a640001u, 0x0a640002u);
    check_equal(MESH_OK, mesh_vpn_send_packet_v1(left_b,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    for (size_t round = 0; right_b_rx.received == 0u && round < 200u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(3u, right_a_rx.received);
    check_equal(1u, right_b_rx.received);
    for(size_t round=0;vpn_terminal.calls<4u && round<500u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0));
        mesh_test_sleep_ms(2);
    }
    check_equal(4u,vpn_terminal.calls);
    check_equal(4u,vpn_terminal.successful);
    check_equal(4u,vpn_terminal.current);
    check_equal(MESH_VPN_PROTOCOL_ID,vpn_terminal.last.protocol_id);
    /* Even a caller of the generic frame API cannot bypass the installed
     * VPN authorizer or the signed gateway role by selecting protocol 1. */
    mesh_fabric_member_link_v1_t vpn_link={0};
    check_equal(MESH_OK,mesh_network_get_member_link_v1(left_b,right_public,&vpn_link));
    mesh_multi_test_make_packet(packet,0x0a640001u,0xcb007107u);
    check_equal(MESH_ERR_UNSUPPORTED,mesh_network_send_frame_v1(left_b,right_public,
        vpn_link.generation,MESH_VPN_PROTOCOL_ID,1u,0u,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    uint8_t vpn_wire[1u+sizeof(packet)];
    vpn_wire[0]=MESH_VPN_KIND_IPV4;
    memcpy(vpn_wire+1u,packet,sizeof(packet));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_send_frame_v1(left_b,right_public,
        vpn_link.generation,MESH_VPN_PROTOCOL_ID,MESH_VPN_PROTOCOL_MAJOR,0u,
        vpn_wire,sizeof(vpn_wire),fabric_terminal,&vpn_terminal));
    check_equal(4u,vpn_terminal.calls);

    /* A committed snapshot generation fences all bindings from the old
     * generation. Both nodes must apply before the Network reopens. */
    spec.network_uid = network_b_uid;
    spec.name = "backup";
    spec.generation = 2u;
    spec.policy_epoch = 2u;
    vpn.route_epoch = 2u;
    vpn.routes = NULL;
    vpn.route_count = 0u;
    spec.authorized_peer_node_ids = left_public;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_b_uid, right_public, 0x0a640002u,
                                0x22u, &issuer);
    spec.local_membership.network_generation = 2u;
    spec.local_membership.membership_generation = 2u;
    spec.local_membership.policy_epoch = 2u;
    sign_enrollment(&spec.local_membership,&vpn.membership);
    vpn.user_data = &right_b_rx;
    {
        uint64_t applied_generation = 0u;
        check_equal(MESH_ERR_STALE_EPOCH,
                     mesh_network_apply_snapshot_v2(
                         right_b, 0u, &spec, &applied_generation));
        check_equal(1u, applied_generation);
        check_equal(MESH_OK, mesh_network_apply_snapshot_v2(
                                right_b, 1u, &spec, &applied_generation));
        check_equal(2u, applied_generation);
    }

    spec.authorized_peer_node_ids = right_public;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership, mesh_id,
                                &network_b_uid, left_public, 0x0a640001u,
                                0x21u, &issuer);
    spec.local_membership.network_generation = 2u;
    spec.local_membership.membership_generation = 2u;
    spec.local_membership.policy_epoch = 2u;
    sign_enrollment(&spec.local_membership,&vpn.membership);
    vpn.user_data = &left_b_rx;
    {
        uint64_t applied_generation = 0u;
        mesh_network_t *updated_networks[2] = {left_b, right_b};
        check_equal(MESH_OK, mesh_network_apply_snapshot_v2(
                                left_b, 1u, &spec, &applied_generation));
        check_equal(2u, applied_generation);
        check(mesh_multi_test_wait_bindings(left, right, updated_networks,
                                            2u));
        check(wait_vpn_ready(left,right,updated_networks,2u));
    }
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_b));
    check_equal(grant_a_generation,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority,grant_b_generation));
    grant_b.service.network_generation=2u;
    grant_b.service.policy_epoch=2u;
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority,&grant_b,mesh_delivery_direct_backend_v1(),&grant_b_generation));
    check_equal(grant_b_generation,mesh_service_authority_authorize_v1(&authority,&grant_b));
    mesh_multi_test_make_packet(packet, 0x0a640001u, 0xcb007107u);
    check_equal(MESH_ERR_NOT_FOUND,
                 mesh_vpn_send_packet_v1(left_b,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    check_equal(MESH_OK,mesh_vpn_get_status_v1(left_b,&vpn_status));
    check_equal(2u,vpn_status.route_epoch);
    check_equal(0u,vpn_status.route_count);
    mesh_multi_test_make_packet(packet, 0x0a640001u, 0x0a640002u);

    check_equal(MESH_ERR_INVALID_ARG, mesh_fabric_detach_network_v2(
                                left, &network_a_uid, 0u));
    check_equal(MESH_OK, mesh_fabric_detach_network_v2(
                                left, &network_a_uid, 100u));
    left_a = NULL;
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(grant_b_generation,mesh_service_authority_authorize_v1(&authority,&grant_b));
    for (size_t round = 0; round < 20u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(MESH_OK, mesh_vpn_send_packet_v1(left_b,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    for (size_t round = 0; right_b_rx.received < 2u && round < 200u; ++round) {
        (void)mesh_fabric_poll_v2(left, 0);
        (void)mesh_fabric_poll_v2(right, 0);
        mesh_test_sleep_ms(1);
    }
    check_equal(2u, right_b_rx.received);
    for(size_t round=0;vpn_terminal.calls<5u && round<500u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0));
        mesh_test_sleep_ms(2);
    }
    check_equal(5u,vpn_terminal.calls);
    check_equal(5u,vpn_terminal.successful);
    memset(&fabric_status, 0, sizeof(fabric_status));
    fabric_status.struct_size = sizeof(fabric_status);
    check_equal(MESH_OK, mesh_fabric_get_status_v2(left, &fabric_status));
    check_equal(1u, fabric_status.attached_networks);
    check_equal(1u, fabric_status.active_bindings);

    /* Reattach the same logical UID and epochs. A fresh verified binding must
     * not restore the previous grant, even though the peer keys did not change. */
    spec.network_uid=network_a_uid;
    spec.name="production";
    spec.generation=1u;
    spec.policy_epoch=1u;
    vpn.route_epoch=1u;
    spec.authorized_peer_node_ids=right_public;
    vpn.user_data=&left_a_rx;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership,mesh_id,&network_a_uid,
                                left_public,0x0a640001u,0x11u,&issuer);
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(left,&spec,&left_a));
    {
        mesh_network_t *reattached[2]={left_a,right_a};
        check(mesh_multi_test_wait_bindings(left,right,reattached,2u));
        check(wait_vpn_ready(left,right,reattached,2u));
    }
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(MESH_OK,mesh_service_authority_revoke_v1(&authority,grant_a_generation));
    check_equal(MESH_OK,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&new_grant));
    check_true(new_grant!=grant_a_generation);
    check_equal(new_grant,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(grant_b_generation,mesh_service_authority_authorize_v1(&authority,&grant_b));
    /* Asymmetric profile: the right member enables VPN, the left member
     * does not. MFM1 OPEN and unrelated upper protocols remain independent. */
    mesh_network_uid_t uid;
    memset(&uid,0xd4,sizeof(uid));
    mesh_network_t *lg=NULL,*rg=NULL;
    memset(&spec,0,sizeof(spec));
    spec.struct_size=sizeof(spec);
    spec.network_uid=uid; spec.name="opaque";
    spec.generation=1u; spec.policy_epoch=1u; spec.mtu=1280u;
    spec.lifecycle=MESH_NETWORK_ACTIVE; spec.attach_mode=MESH_NETWORK_ATTACH_USERSPACE;
    spec.authorized_peer_count=1u; spec.authorized_peer_node_ids=left_public;
    memset(&vpn,0,sizeof(vpn));
    vpn.route_epoch=1u;
    spec.protocols=&vpn_factory;
    spec.protocol_count=1u;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership,mesh_id,&uid,right_public,0x0a660002u,0x41u,&issuer);
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(right,&spec,&rg));
    spec.protocols=NULL;
    spec.protocol_count=0u;
    spec.authorized_peer_node_ids=right_public;
    mesh_multi_test_fill_ticket(&spec.local_membership,&vpn.membership,mesh_id,&uid,left_public,0u,0x42u,&issuer);
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(left,&spec,&lg));
    mesh_fabric_member_link_v1_t opening={0},first_link={0},peer_link={0};
    check_equal(MESH_OK,mesh_network_get_member_link_v1(lg,right_public,&opening));
    check_equal(MESH_FABRIC_MEMBER_OPENING,opening.state);
    check_equal(0u,opening.generation);
    mesh_fabric_membership_proof_v1_t local_proof={0},remote_proof={0};
    check_equal(MESH_OK,mesh_network_get_local_proof_v1(lg,&local_proof));
    check_equal(left_public,local_proof.member.managed_node_id,32u);
    check_equal(spec.local_membership.signature,local_proof.member.signature,64u);
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_get_member_proof_v1(lg,right_public,1u,&remote_proof));
    check_equal(MESH_OK,mesh_network_check_peer_policy_v1(lg,right_public));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_check_peer_policy_v1(lg,left_public));
    fabric_probe_t tx={.allow=1},rx1={.allow=1},rx2={.allow=1};
    mesh_fabric_protocol_v1_t p={.protocol_id=17u,.major=1u,.authorize=fabric_probe_authorize,
        .receive=fabric_probe_receive,.context=&tx};
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&p));
    check_equal(MESH_ERR_ALREADY_EXISTS,mesh_network_register_protocol_v1(lg,&p));
    p.context=&rx1;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(rg,&p));
    p.protocol_id=18u; p.context=&tx;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&p));
    p.context=&rx2;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(rg,&p));
    terminal_probe_t terminal={.owner=left};
    const uint8_t opaque[]={0x45u,0u,0xffu,0u,0xa5u};
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    mesh_network_t *pair[2]={lg,rg};
    check(mesh_multi_test_wait_bindings(left,right,pair,2u));
    check_equal(MESH_OK,mesh_network_get_member_link_v1(lg,right_public,&first_link));
    check_equal(MESH_OK,mesh_network_get_member_link_v1(rg,left_public,&peer_link));
    check_equal(MESH_FABRIC_MEMBER_READY,first_link.state);
    check_equal(MESH_FABRIC_MEMBER_READY,peer_link.state);
    check_true(first_link.generation!=0u && peer_link.generation!=0u);
    check_equal(opening.local_link_id,first_link.local_link_id);
    check_equal(first_link.local_link_id,peer_link.remote_link_id);
    check_equal(first_link.remote_link_id,peer_link.local_link_id);
    check_equal(MESH_OK,mesh_vpn_get_status_v1(rg,&vpn_status));
    check_equal(0u,vpn_status.ready_members);
    check_equal(MESH_ERR_UNSUPPORTED,mesh_vpn_get_status_v1(lg,&vpn_status));
    size_t member_count=0u;
    mesh_fabric_member_link_v1_t member_links[1]={0};
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_network_copy_member_links_v1(lg,NULL,0u,&member_count));
    check_equal(1u,member_count);
    check_equal(MESH_OK,mesh_network_copy_member_links_v1(lg,member_links,1u,&member_count));
    check_equal(1u,member_count);
    check_equal(first_link.generation,member_links[0].generation);
    check_equal(right_public,member_links[0].remote_member_id,32u);
    check_equal(MESH_OK,mesh_network_get_member_proof_v1(lg,right_public,first_link.generation,&remote_proof));
    check_equal(right_public,remote_proof.member.managed_node_id,32u);
    check_equal(issuer.key_id,remote_proof.issuer.key_id,32u);
    check_equal(issuer.public_key,remote_proof.issuer.public_key,32u);
    check_equal(MESH_OK,mesh_network_membership_ticket_verify_v1(&remote_proof.member,&remote_proof.issuer,(uint64_t)time(NULL)));
    check_equal(MESH_ERR_UNSUPPORTED,mesh_vpn_send_packet_v1(lg,packet,sizeof(packet),fabric_terminal,&vpn_terminal));
    check_equal(MESH_ERR_UNSUPPORTED,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,2u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_send_frame_v1(lg,left_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    tx.allow=0;
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    tx.allow=1;
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,18u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(0u,terminal.calls);
    check_equal(MESH_OK,mesh_fabric_get_status_v2(left,&fabric_status));
    check_equal(2u,fabric_status.pending_sends);
    for(size_t round=0;(rx1.received<1u || rx2.received<1u || terminal.calls<2u) && round<500u;++round) {
        (void)mesh_fabric_poll_v2(left,0); (void)mesh_fabric_poll_v2(right,0); mesh_test_sleep_ms(2);
    }
    check_equal(1u,rx1.received); check_equal(1u,rx2.received);
    check_equal(MESH_OK,mesh_vpn_get_status_v1(rg,&vpn_status));
    check_equal(0u,vpn_status.ready_members);
    check_equal(2u,terminal.calls); check_equal(2u,terminal.successful);
    check_equal(2u,terminal.current);
    check_equal(first_link.generation,terminal.last.link.generation);
    check_equal(sizeof(opaque),terminal.last.payload_size);
    check_equal(sizeof(opaque),rx1.length);
    check_equal(rx1.bytes,opaque,sizeof(opaque)); check_equal(rx2.bytes,opaque,sizeof(opaque));
    check_equal(rx1.peer,left_public,32u);
    /* Same protocol on another Network must not dispatch to this one. */
    p.protocol_id=17u; p.context=&tx;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(left_b,&p));
    mesh_network_status_v2_t before={0},after={0};
    before.struct_size=sizeof(before); after.struct_size=sizeof(after);
    mesh_fabric_member_link_v1_t b_link={0};
    check_equal(MESH_OK,mesh_network_get_member_link_v1(left_b,right_public,&b_link));
    check_equal(MESH_OK,mesh_network_get_status_v2(right_b,&before));
    check_equal(MESH_OK,mesh_network_send_frame_v1(left_b,right_public,b_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    rx1.allow=0;
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,18u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(MESH_ERR_RESOURCE_EXHAUSTED,mesh_network_send_frame_v1(lg,right_public,
        first_link.generation,18u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(2u,terminal.calls);
    check_equal(MESH_OK,mesh_fabric_get_status_v2(left,&fabric_status));
    check_equal(3u,fabric_status.pending_sends);
    for(size_t round=0;(rx2.received<2u || terminal.calls<5u) && round<500u;++round) {
        (void)mesh_fabric_poll_v2(left,0); (void)mesh_fabric_poll_v2(right,0); mesh_test_sleep_ms(2);
    }
    check_equal(2u,rx2.received); check_equal(1u,rx1.received);
    check_equal(5u,terminal.calls); check_equal(5u,terminal.successful);
    check_equal(5u,terminal.current); /* Native completion even when receiver denies DATA. */
    check_equal(MESH_OK,mesh_network_get_status_v2(right_b,&after));
    check_equal(before.rejected_frames+1u,after.rejected_frames);
    check_equal(2u,right_b_rx.received);
    /* A native write belonging to an unregistered protocol remains owned by
     * its original completion context; same protocol ID/version cannot revive it. */
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,
        17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    check_equal(MESH_OK,mesh_network_unregister_protocol_v1(lg,17u));
    check_equal(MESH_ERR_UNSUPPORTED,mesh_network_send_frame_v1(lg,right_public,first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    p.protocol_id=17u; p.context=&tx;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&p));
    for(size_t round=0;terminal.calls<6u && round<500u;++round) {
        (void)mesh_fabric_poll_v2(left,0); (void)mesh_fabric_poll_v2(right,0); mesh_test_sleep_ms(2);
    }
    check_equal(6u,terminal.calls);
    check_equal(1u,terminal.retired);
    check_equal(6u,terminal.successful);
    check_equal(first_link.generation,terminal.last.link.generation);
    check_false(terminal.last.admission_current);
    check_equal(MESH_OK,mesh_network_unregister_protocol_v1(left_b,17u));

    /* Detach without waiting for the actual native terminal. The receiver
     * may see these old bytes, but cannot advance the new logical link. */
    terminal_probe_t detached={.owner=left};
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,first_link.generation,
        17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&detached));
    check_equal(0u,detached.calls);
    check_equal(MESH_OK,mesh_fabric_detach_network_v2(left,&uid,100u));
    lg=NULL;
    /* Same UID, same epochs, same member keys, new logical link. */
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(left,&spec,&lg));
    p.protocol_id=17u; p.context=&tx;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&p));
    p.protocol_id=18u;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&p));
    pair[0]=lg;
    check(mesh_multi_test_wait_bindings(left,right,pair,2u));
    mesh_fabric_member_link_v1_t second_link={0};
    check_equal(MESH_OK,mesh_network_get_member_link_v1(lg,right_public,&second_link));
    check_equal(MESH_FABRIC_MEMBER_READY,second_link.state);
    check_true(first_link.local_link_id!=second_link.local_link_id);
    check_true(first_link.generation!=second_link.generation);
    check_equal(MESH_ERR_STALE_EPOCH,mesh_network_get_member_proof_v1(lg,right_public,first_link.generation,&remote_proof));
    check_equal(MESH_OK,mesh_network_get_member_proof_v1(lg,right_public,second_link.generation,&remote_proof));
    check_equal(right_public,remote_proof.member.managed_node_id,32u);
    for(size_t round=0;detached.calls<1u && round<500u;++round) {
        (void)mesh_fabric_poll_v2(left,0); (void)mesh_fabric_poll_v2(right,0); mesh_test_sleep_ms(2);
    }
    check_equal(1u,detached.calls);
    check_equal(1u,detached.retired);
    check_equal(first_link.generation,detached.last.link.generation);
    check_false(detached.last.admission_current);
    check_equal(MESH_ERR_STALE_EPOCH,mesh_network_send_frame_v1(lg,right_public,
        first_link.generation,17u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));

    rx1.allow=1;
    uint8_t old_data[144u+sizeof(opaque)],old_close[144u],old_accept[144u];
    stale_link_frame(old_data,2u,&first_link,left_public,opaque,sizeof(opaque));
    stale_link_frame(old_close,3u,&first_link,left_public,NULL,0u);
    stale_link_frame(old_accept,4u,&first_link,left_public,NULL,0u);
    check_equal(MESH_OK,mesh_network_get_status_v2(rg,&before));
    check_equal(MESH_OK,mesh_fabric_get_status_v2(right,&fabric_status));
    const uint64_t rejected=fabric_status.rejected_frames;
    check_equal(MESH_OK,mesh_internal_send_to_node_v2(left_owner,right_public,old_data,sizeof(old_data),NULL,NULL));
    check_equal(MESH_OK,mesh_internal_send_to_node_v2(left_owner,right_public,old_close,sizeof(old_close),NULL,NULL));
    check_equal(MESH_OK,mesh_internal_send_to_node_v2(left_owner,right_public,old_accept,sizeof(old_accept),NULL,NULL));
    /* The current legitimate DATA is an ordered physical observation barrier. */
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,second_link.generation,18u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&terminal));
    for(size_t round=0;(rx2.received<3u || terminal.calls<7u) && round<500u;++round) {
        (void)mesh_fabric_poll_v2(left,0); (void)mesh_fabric_poll_v2(right,0); mesh_test_sleep_ms(2);
    }
    check_equal(3u,rx2.received);
    check_equal(1u,rx1.received);
    check_equal(MESH_OK,mesh_network_get_status_v2(rg,&after));
    check_equal(before.rejected_frames+1u,after.rejected_frames);
    check_equal(1u,after.active_bindings);
    check_equal(MESH_OK,mesh_fabric_get_status_v2(right,&fabric_status));
    check_equal(rejected+3u,fabric_status.rejected_frames);
    check_equal(7u,terminal.calls);
    check_equal(6u,terminal.current);
    check_equal(second_link.generation,terminal.last.link.generation);
    /* An independent upper-layer owner can progress and admit a real frame
     * without borrowing private Fabric objects or creating a second poller. */
    protocol_owner_probe_t upper={0},upper_remote={0};
    upper.receiver.allow=1; upper.terminal.owner=left; upper.armed=1u;
    upper_remote.receiver.allow=1; upper_remote.terminal.owner=right;
    memcpy(upper.peer,right_public,32u);
    mesh_fabric_protocol_v1_t owned={.protocol_id=19u,.major=1u,
        .authorize=fabric_probe_authorize,.receive=fabric_probe_receive,
        .context=&upper,.progress=protocol_progress,.retire=protocol_retire};
    mesh_fabric_protocol_v1_t receiving=owned;
    receiving.context=&upper_remote; receiving.progress=NULL;
    check_equal(MESH_OK,mesh_network_register_protocol_v1(rg,&receiving));
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&owned));
    check_equal(0u,upper.progress_calls);
    check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
    check_equal(1u,upper.progress_calls);
    check_equal(MESH_OK,upper.send_result);
    check_equal(0u,upper.terminal.calls);
    for(size_t round=0;(upper.terminal.calls<1u || upper_remote.receiver.received<1u) && round<500u;++round) {
        check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
        check_equal(MESH_OK,mesh_fabric_poll_v2(right,0));
        mesh_test_sleep_ms(2);
    }
    check_equal(1u,upper.terminal.calls);
    check_equal(1u,upper.terminal.current);
    check_equal(1u,upper.terminal.successful);
    check_equal(1u,upper_remote.receiver.received);
    const uint8_t progress_payload[]={0x91u,0x00u,0x92u};
    check_equal(sizeof(progress_payload),upper_remote.receiver.length);
    check_equal(progress_payload,upper_remote.receiver.bytes,sizeof(progress_payload));
    check_equal(MESH_OK,mesh_network_unregister_protocol_v1(lg,19u));
    check_equal(1u,upper.retired);
    const unsigned retired_progress=upper.progress_calls;
    check_equal(MESH_OK,mesh_fabric_poll_v2(left,0));
    check_equal(retired_progress,upper.progress_calls);
    check_equal(MESH_OK,mesh_network_register_protocol_v1(lg,&owned));
    terminal_probe_t stopping={.owner=left};
    check_equal(MESH_OK,mesh_network_send_frame_v1(lg,right_public,second_link.generation,
        18u,1u,0u,opaque,sizeof(opaque),fabric_terminal,&stopping));
    check_equal(0u,stopping.calls);
    check_equal(MESH_OK,mesh_service_authority_revoke_identity_v1(&authority,grant_a.responder_node_id,2u,3u));
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_a));
    check_equal(0u,mesh_service_authority_authorize_v1(&authority,&grant_b));
    check_equal(MESH_ERR_STALE_EPOCH,mesh_service_authority_enroll_v1(&authority,responder_cert,sizeof(responder_cert)));
    check_equal(MESH_ERR_UNAUTHORIZED,mesh_service_authority_grant_v1(&authority,&grant_a,mesh_delivery_direct_backend_v1(),&new_grant));
    mesh_service_authority_destroy_v1(&authority);
    check_equal(MESH_OK,mesh_fabric_stop_v2(left));
    check_equal(1u,stopping.calls);
    check_equal(1u,stopping.retired);
    check_equal(second_link.generation,stopping.last.link.generation);
    check_equal(MESH_OK,mesh_fabric_get_status_v2(left,&fabric_status));
    check_equal(0u,fabric_status.pending_sends);
    check_equal(MESH_OK, mesh_fabric_destroy_v2(left));
    check_equal(2u,upper.retired);
    check_equal(MESH_OK,mesh_fabric_detach_network_v2(right,&uid,100u));
    check_equal(1u,upper_remote.retired);
    check_equal(MESH_OK, mesh_fabric_destroy_v2(right));
}

spec("mesh multi-network") {
    describe("membership ticket") {
        it("uses canonical signed bytes and rejects tamper or expiry") {
            mesh_multi_test_ticket_round_trip_and_tamper();
        }
        it("keeps the legacy default Network UID mapping stable") {
            mesh_multi_test_default_uid_is_stable();
        }
    }
    describe("shared underlay") {
        it("isolates overlapping addresses and drains one Network independently") {
            mesh_multi_test_shared_underlay_isolates_networks();
        }
    }
}
