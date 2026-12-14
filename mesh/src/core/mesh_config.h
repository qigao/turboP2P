#ifndef MESH_EXAMPLES_MESH_CONFIG_H
#define MESH_EXAMPLES_MESH_CONFIG_H

#include <turbo_mesh.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_NODE_MAX_BOOTSTRAP_PEERS 8
#define MESH_NODE_MAX_STUN_SERVERS 4
#define MESH_NODE_MAX_ROUTE_RULES 16
#define MESH_NODE_MAX_LOCAL_EGRESS_CIDRS 16
#define MESH_NODE_MAX_LOCAL_EGRESS_ALLOW_CIDRS 16
#define MESH_NODE_MAX_PEER_ALLOW_CIDRS 16
#define MESH_NODE_MAX_PEER_ALLOW_NODE_IDS 16
#define MESH_NODE_MAX_MAGIC_DNS_RECORDS 32
#define MESH_NODE_MAX_MAGIC_DNS_PRIMARIES 4
#define MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS 4
#define MESH_NODE_DNS_ROLE_PRIMARY 1
#define MESH_NODE_DNS_ROLE_SECONDARY 2
#define MESH_NODE_DNS_SYNC_INTERVAL_DEFAULT_MS 5000u
#define MESH_NODE_MAX_PACKET_POLICY_RULES 32

#define MESH_NODE_NETWORK_CONTROL_DEFAULT_PORT 24443
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_NETWORK_CAPACITY 16u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_OPERATION_CAPACITY 256u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_CHANNEL_CAPACITY 256u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_RETAINED_BYTES (16u * 1024u * 1024u)
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_COMMAND_BUDGET 32u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_SEND_BUDGET 32u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_IO_TIMEOUT_MS 1000u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_HEARTBEAT_INTERVAL_MS 1000u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_HEARTBEAT_TIMEOUT_MS 5000u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_DELETE_DRAIN_TIMEOUT_MS 5000u
#define MESH_NODE_NETWORK_CONTROL_DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS 5000u
#define MESH_NODE_NETWORK_CONTROL_MAX_NETWORK_CAPACITY 64u
#define MESH_NODE_NETWORK_CONTROL_MAX_OPERATION_CAPACITY 4096u
#define MESH_NODE_NETWORK_CONTROL_MAX_CHANNEL_CAPACITY 4096u
#define MESH_NODE_NETWORK_CONTROL_MAX_RETAINED_BYTES (64u * 1024u * 1024u)
#define MESH_NODE_NETWORK_CONTROL_MIN_FRAME_BYTES (64u * 1024u)
#define MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS (10u * 60u * 1000u)

typedef struct {
    char node_name[64];
    char network_id[64];
    char virtual_ip[16];
    char advertise_ip[64];
    char identity_private_key_file[260];
    char identity_secret_hex[65];
    char mgmt_private_key_file[260];
    char mgmt_certificate_file[260];
    char mgmt_trusted_issuer_key_file[260];
    char mgmt_execution_grant_issuer_key_file[260];
    char mgmt_mesh_id_hex[65];
    uint64_t mgmt_first_record_epoch;
    char mgmt_record_epoch_file[260];
    int network_control_enabled;
    int network_control_port;
    char network_control_certificate_file[260];
    char network_control_private_key_file[260];
    char network_control_client_ca_file[260];
    char network_control_identity[256];
    char network_control_expected_peer_identity[256];
    char network_control_expected_peer_certificate_sha256[72];
    char network_control_expected_peer_certificate_sha256_next[72];
    uint64_t network_control_identity_policy_generation;
    char network_control_mesh_id_hex[65];
    char network_control_provider_id_hex[65];
    char network_control_membership_issuer_id_hex[65];
    char network_control_membership_issuer_key_file[260];
    size_t network_control_network_capacity;
    size_t network_control_operation_capacity;
    size_t network_control_channel_capacity;
    size_t network_control_channel_max_retained_bytes;
    size_t network_control_command_budget;
    size_t network_control_send_budget;
    uint64_t network_control_io_timeout_ms;
    uint64_t network_control_heartbeat_interval_ms;
    uint64_t network_control_heartbeat_timeout_ms;
    uint64_t network_control_delete_drain_timeout_ms;
    uint64_t network_control_shutdown_drain_timeout_ms;
    unsigned int virtual_prefix;
    int listen_port;
    int ice_enabled;
    int stream_enabled;
    int ice_allow_loopback;
    char bootstrap_storage[MESH_NODE_MAX_BOOTSTRAP_PEERS][128];
    const char *bootstrap_peers[MESH_NODE_MAX_BOOTSTRAP_PEERS];
    int bootstrap_count;
    char stun_storage[MESH_NODE_MAX_STUN_SERVERS][256];
    const char *stun_servers[MESH_NODE_MAX_STUN_SERVERS];
    int stun_count;
    char route_rule_dest_storage[MESH_NODE_MAX_ROUTE_RULES][32];
    char route_rule_next_hop_storage[MESH_NODE_MAX_ROUTE_RULES][16];
    mesh_route_rule_t route_rules[MESH_NODE_MAX_ROUTE_RULES];
    int route_rule_count;
    char local_egress_cidr_storage[MESH_NODE_MAX_LOCAL_EGRESS_CIDRS][32];
    const char *local_egress_cidrs[MESH_NODE_MAX_LOCAL_EGRESS_CIDRS];
    int local_egress_count;
    char local_egress_allow_cidr_storage[MESH_NODE_MAX_LOCAL_EGRESS_ALLOW_CIDRS][32];
    const char *local_egress_allow_cidrs[MESH_NODE_MAX_LOCAL_EGRESS_ALLOW_CIDRS];
    int local_egress_allow_count;
    char magic_dns_domain[64];
    char magic_dns_listen[64];
    char magic_dns_file[260];
    int magic_dns_role; /* MESH_NODE_DNS_ROLE_*; 0 = unset (primary) */
    char magic_dns_api_listen[64];
    char magic_dns_primary_storage[MESH_NODE_MAX_MAGIC_DNS_PRIMARIES][128];
    const char *magic_dns_primaries[MESH_NODE_MAX_MAGIC_DNS_PRIMARIES];
    int magic_dns_primary_count;
    char magic_dns_upstream_storage[MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS][64];
    const char *magic_dns_upstreams[MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS];
    int magic_dns_upstream_count;
    unsigned int magic_dns_sync_interval_ms;
    int magic_dns_auto_register;
    char magic_dns_name_storage[MESH_NODE_MAX_MAGIC_DNS_RECORDS][64];
    char magic_dns_ip_storage[MESH_NODE_MAX_MAGIC_DNS_RECORDS][16];
    mesh_magic_dns_record_t magic_dns_records[MESH_NODE_MAX_MAGIC_DNS_RECORDS];
    int magic_dns_record_count;
    char peer_allow_cidr_storage[MESH_NODE_MAX_PEER_ALLOW_CIDRS][32];
    const char *peer_allow_cidrs[MESH_NODE_MAX_PEER_ALLOW_CIDRS];
    int peer_allow_count;
    char peer_allow_node_id_storage[MESH_NODE_MAX_PEER_ALLOW_NODE_IDS][65];
    const char *peer_allow_node_ids[MESH_NODE_MAX_PEER_ALLOW_NODE_IDS];
    int peer_allow_node_id_count;
    unsigned int peer_protocol_major;
    char packet_policy_src_storage[MESH_NODE_MAX_PACKET_POLICY_RULES][32];
    char packet_policy_dst_storage[MESH_NODE_MAX_PACKET_POLICY_RULES][32];
    mesh_packet_policy_rule_t packet_policy_rules[MESH_NODE_MAX_PACKET_POLICY_RULES];
    int packet_policy_rule_count;
    char status_file[260];
    char pid_file[260];
    unsigned int status_interval_ms;
    int ca_enabled;
    char ca_dir[260];
    char ca_common_name[128];
    unsigned int ca_default_ttl_seconds;
    char ws_listen[128];
    char ws_path[192];
    char ws_tls_cert_file[260];
    char ws_tls_key_file[260];
    char ws_ca_file[260];
    char control_url[192];
    char netmap_cache_file[260];
    unsigned int netmap_sync_interval_ms;
} mesh_node_config_t;

void mesh_node_config_init(mesh_node_config_t *cfg);
int mesh_node_config_load(mesh_node_config_t *cfg, const char *path);
int mesh_node_config_validate(const mesh_node_config_t *cfg);
int mesh_node_config_management_enabled(const mesh_node_config_t *cfg);
int mesh_node_config_network_control_enabled(const mesh_node_config_t *cfg);
void mesh_node_config_print(const mesh_node_config_t *cfg);
/*
 * MagicDNS zone value. `records[i]` points into this object's own storage, so
 * never copy it with plain assignment; use mesh_dns_zone_config_copy().
 * `serial` is the monotonically increasing zone version used for sync: a
 * secondary only adopts a zone whose serial is strictly greater than its own.
 */
#define MESH_DNS_ZONE_TEXT_MAX (64u + MESH_NODE_MAX_MAGIC_DNS_RECORDS * 96u + 128u)

typedef struct {
    char domain[64];
    uint64_t serial;
    char name_storage[MESH_NODE_MAX_MAGIC_DNS_RECORDS][64];
    char ip_storage[MESH_NODE_MAX_MAGIC_DNS_RECORDS][16];
    mesh_magic_dns_record_t records[MESH_NODE_MAX_MAGIC_DNS_RECORDS];
    int record_count;
} mesh_dns_zone_config_t;

void mesh_dns_zone_config_init(mesh_dns_zone_config_t *zone);
/* Deep copy that rebinds records[] to dst storage. */
void mesh_dns_zone_config_copy(mesh_dns_zone_config_t *dst,
                               const mesh_dns_zone_config_t *src);
/* Content equality (domain + records in order), serial ignored. */
int mesh_dns_zone_config_same_content(const mesh_dns_zone_config_t *a,
                                      const mesh_dns_zone_config_t *b);
int mesh_dns_zone_config_load(mesh_dns_zone_config_t *zone, const char *path);
int mesh_dns_zone_config_save(const mesh_dns_zone_config_t *zone, const char *path);
/* Parse zone YAML text of exactly `len` bytes (no NUL required). */
int mesh_dns_zone_config_parse(mesh_dns_zone_config_t *zone,
                               const char *text, size_t len);
/* Format zone YAML into out (NUL-terminated). Fails if it does not fit. */
int mesh_dns_zone_config_format(const mesh_dns_zone_config_t *zone,
                                char *out, size_t cap, size_t *out_len);
int mesh_dns_zone_config_validate(const mesh_dns_zone_config_t *zone);
int mesh_dns_zone_config_set_record(mesh_dns_zone_config_t *zone,
                                    const char *name,
                                    const char *virtual_ip);
int mesh_dns_zone_config_remove_record(mesh_dns_zone_config_t *zone,
                                       const char *name);
int mesh_dns_zone_config_resolve(const mesh_dns_zone_config_t *zone,
                                 const char *name,
                                 char *ip_out,
                                 size_t ip_cap);
int mesh_dns_zone_config_reverse(const mesh_dns_zone_config_t *zone,
                                 const char *virtual_ip,
                                 char *fqdn_out,
                                 size_t fqdn_cap);

int mesh_node_parse_bootstrap_endpoint(const char *value,
                                       char *ip,
                                       size_t ip_size,
                                       int *port_out);

#ifdef __cplusplus
}
#endif

#endif
