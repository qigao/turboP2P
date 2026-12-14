#include "mesh_config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#ifdef _WIN32
#include <windows.h>
#endif

static char *mesh_node_trim(char *s) {
    char *end = NULL;

    while (*s && isspace((unsigned char)*s)) {
        s++;
    }

    if (*s == '\0') {
        return s;
    }

    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) {
        *end-- = '\0';
    }

    return s;
}

static char *mesh_node_strip_quotes(char *s) {
    size_t len = strlen(s);

    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') ||
                     (s[0] == '\'' && s[len - 1] == '\''))) {
        s[len - 1] = '\0';
        return s + 1;
    }

    return s;
}

static int mesh_node_parse_ipv4(const char *ip) {
    unsigned int a = 0;
    unsigned int b = 0;
    unsigned int c = 0;
    unsigned int d = 0;

    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return 0;
    }

    return a <= 255 && b <= 255 && c <= 255 && d <= 255;
}

static int mesh_node_hex_digit_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int mesh_node_parse_identity_secret_hex(const char *hex) {
    size_t i = 0;

    if (!hex || hex[0] == '\0' || strlen(hex) != 64) {
        return 0;
    }

    for (i = 0; i < 64; i++) {
        if (mesh_node_hex_digit_value(hex[i]) < 0) {
            return 0;
        }
    }

    return 1;
}

static int mesh_node_parse_certificate_sha256(const char *fingerprint) {
    static const char prefix[] = "sha256:";
    size_t i;
    if (!fingerprint || strlen(fingerprint) != 71u ||
        memcmp(fingerprint, prefix, sizeof(prefix) - 1u) != 0) {
        return 0;
    }
    for (i = sizeof(prefix) - 1u; i < 71u; ++i) {
        if (!((fingerprint[i] >= '0' && fingerprint[i] <= '9') ||
              (fingerprint[i] >= 'a' && fingerprint[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int mesh_node_parse_u64(const char *value, uint64_t *out) {
    char *end = NULL;
    unsigned long long parsed;

    if (!value || !out || value[0] == '\0' || value[0] == '-') {
        return 0;
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || !end || *end != '\0') {
        return 0;
    }
    *out = (uint64_t)parsed;
    return 1;
}

static int mesh_node_parse_size(const char *value, size_t *out) {
    uint64_t parsed = 0u;
    if (!out || !mesh_node_parse_u64(value, &parsed) || parsed > SIZE_MAX) {
        return 0;
    }
    *out = (size_t)parsed;
    return 1;
}

static int mesh_node_parse_bool(const char *value, int *out) {
    if (!value || !out) {
        return 0;
    }
    if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
        *out = 1;
        return 1;
    }
    if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
        *out = 0;
        return 1;
    }
    return 0;
}

static int mesh_node_parse_cidr(const char *cidr) {
    char ip[32];
    const char *slash = NULL;
    char *end = NULL;
    long prefix = 32;
    size_t ip_len = 0;

    if (!cidr || cidr[0] == '\0') {
        return 0;
    }

    slash = strchr(cidr, '/');
    if (slash) {
        ip_len = (size_t)(slash - cidr);
        if (ip_len == 0 || ip_len >= sizeof(ip)) {
            return 0;
        }
        memcpy(ip, cidr, ip_len);
        ip[ip_len] = '\0';

        prefix = strtol(slash + 1, &end, 10);
        if (!end || *end != '\0' || prefix < 0 || prefix > 32) {
            return 0;
        }
    } else {
        if (strlen(cidr) >= sizeof(ip)) {
            return 0;
        }
        strncpy(ip, cidr, sizeof(ip) - 1);
        ip[sizeof(ip) - 1] = '\0';
    }

    return mesh_node_parse_ipv4(ip);
}

static int mesh_node_parse_ip_proto(const char *value, uint8_t *proto_out) {
    char *end = NULL;
    long proto = 0;

    if (!value || !proto_out) {
        return 0;
    }

    if (strcmp(value, "any") == 0 || strcmp(value, "*") == 0) {
        *proto_out = 0;
        return 1;
    }
    if (strcmp(value, "icmp") == 0) {
        *proto_out = 1;
        return 1;
    }
    if (strcmp(value, "tcp") == 0) {
        *proto_out = 6;
        return 1;
    }
    if (strcmp(value, "udp") == 0) {
        *proto_out = 17;
        return 1;
    }

    proto = strtol(value, &end, 10);
    if (!end || *end != '\0' || proto < 0 || proto > 255) {
        return 0;
    }
    *proto_out = (uint8_t)proto;
    return 1;
}

static int mesh_node_parse_port_range(const char *value,
                                      uint16_t *start_out,
                                      uint16_t *end_out) {
    char tmp[32];
    char *dash = NULL;
    char *end = NULL;
    long start = 0;
    long stop = 0;

    if (!value || !start_out || !end_out) {
        return 0;
    }
    if (strcmp(value, "any") == 0 || strcmp(value, "*") == 0) {
        *start_out = 0;
        *end_out = 0;
        return 1;
    }
    if (strlen(value) >= sizeof(tmp)) {
        return 0;
    }
    strncpy(tmp, value, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    dash = strchr(tmp, '-');
    if (dash) {
        *dash = '\0';
        start = strtol(tmp, &end, 10);
        if (!end || *end != '\0') {
            return 0;
        }
        stop = strtol(dash + 1, &end, 10);
        if (!end || *end != '\0') {
            return 0;
        }
    } else {
        start = strtol(tmp, &end, 10);
        if (!end || *end != '\0') {
            return 0;
        }
        stop = start;
    }

    if (start < 1 || start > 65535 || stop < 1 || stop > 65535 || start > stop) {
        return 0;
    }
    *start_out = (uint16_t)start;
    *end_out = (uint16_t)stop;
    return 1;
}

static int mesh_node_parse_packet_direction(const char *value, uint32_t *directions_out) {
    char tmp[96];
    char *cursor = NULL;
    uint32_t directions = 0;

    if (!value || !directions_out || strlen(value) >= sizeof(tmp)) {
        return 0;
    }

    strncpy(tmp, value, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    cursor = tmp;
    while (cursor && *cursor) {
        char *sep = strchr(cursor, '|');
        char *token = NULL;
        if (sep) {
            *sep = '\0';
        }
        token = mesh_node_trim(cursor);
        if (strcmp(token, "any") == 0 || strcmp(token, "*") == 0) {
            directions |= MESH_PACKET_POLICY_ANY;
        } else if (strcmp(token, "in") == 0 || strcmp(token, "inbound") == 0) {
            directions |= MESH_PACKET_POLICY_IN;
        } else if (strcmp(token, "out") == 0 || strcmp(token, "outbound") == 0) {
            directions |= MESH_PACKET_POLICY_OUT;
        } else if (strcmp(token, "forward") == 0 || strcmp(token, "relay") == 0) {
            directions |= MESH_PACKET_POLICY_FORWARD;
        } else if (strcmp(token, "local-egress") == 0 ||
                   strcmp(token, "local_egress") == 0 ||
                   strcmp(token, "egress") == 0) {
            directions |= MESH_PACKET_POLICY_LOCAL_EGRESS;
        } else {
            return 0;
        }
        cursor = sep ? sep + 1 : NULL;
    }

    if (directions == 0) {
        return 0;
    }
    *directions_out = directions;
    return 1;
}

static int mesh_node_parse_dns_name(const char *name) {
    size_t label_len = 0;
    char prev = '\0';

    if (!name || name[0] == '\0' || strlen(name) > 63) {
        return 0;
    }

    for (const char *p = name; *p; p++) {
        unsigned char ch = (unsigned char)*p;

        if (*p == '.') {
            if (label_len == 0 || prev == '-') {
                return 0;
            }
            label_len = 0;
            prev = *p;
            continue;
        }

        if (!isalnum(ch) && *p != '-') {
            return 0;
        }
        if (label_len == 0 && *p == '-') {
            return 0;
        }
        label_len++;
        if (label_len > 63) {
            return 0;
        }
        prev = *p;
    }

    return label_len > 0 && prev != '-';
}

int mesh_node_parse_bootstrap_endpoint(const char *value,
                                       char *ip,
                                       size_t ip_size,
                                       int *port_out) {
    const char *colon = strrchr(value, ':');
    long port = 0;
    char *end = NULL;
    size_t ip_len = 0;

    if (!colon || colon == value || *(colon + 1) == '\0') {
        return 0;
    }

    ip_len = (size_t)(colon - value);
    if (ip && ip_size > 0) {
        if (ip_len >= ip_size) {
            return 0;
        }
        memcpy(ip, value, ip_len);
        ip[ip_len] = '\0';
    }

    port = strtol(colon + 1, &end, 10);
    if (!end || *end != '\0' || port < 1 || port > 65535) {
        return 0;
    }

    if (port_out) {
        *port_out = (int)port;
    }

    return 1;
}

static int mesh_node_config_add_bootstrap(mesh_node_config_t *cfg, const char *value) {
    if (cfg->bootstrap_count >= MESH_NODE_MAX_BOOTSTRAP_PEERS) {
        return -1;
    }

    strncpy(cfg->bootstrap_storage[cfg->bootstrap_count],
            value,
            sizeof(cfg->bootstrap_storage[cfg->bootstrap_count]) - 1);
    cfg->bootstrap_peers[cfg->bootstrap_count] = cfg->bootstrap_storage[cfg->bootstrap_count];
    cfg->bootstrap_count++;
    return 0;
}

static int mesh_node_config_add_magic_dns_primary(mesh_node_config_t *cfg, const char *value) {
    int port = 0;

    if (!cfg || !value || cfg->magic_dns_primary_count >= MESH_NODE_MAX_MAGIC_DNS_PRIMARIES ||
        strlen(value) >= sizeof(cfg->magic_dns_primary_storage[0]) ||
        !mesh_node_parse_bootstrap_endpoint(value, NULL, 0, &port)) {
        return -1;
    }
    snprintf(cfg->magic_dns_primary_storage[cfg->magic_dns_primary_count],
             sizeof(cfg->magic_dns_primary_storage[0]), "%s", value);
    cfg->magic_dns_primaries[cfg->magic_dns_primary_count] =
        cfg->magic_dns_primary_storage[cfg->magic_dns_primary_count];
    cfg->magic_dns_primary_count++;
    return 0;
}

static int mesh_node_config_add_magic_dns_upstream(mesh_node_config_t *cfg, const char *value) {
    char ip[64] = {0};
    int port = 53;

    if (!cfg || !value || !value[0] ||
        cfg->magic_dns_upstream_count >= MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS) {
        return -1;
    }
    if (strchr(value, ':') != NULL) {
        if (!mesh_node_parse_bootstrap_endpoint(value, ip, sizeof(ip), &port) ||
            !mesh_node_parse_ipv4(ip)) {
            return -1;
        }
    } else {
        if (!mesh_node_parse_ipv4(value)) {
            return -1;
        }
        snprintf(ip, sizeof(ip), "%s", value);
    }
    snprintf(cfg->magic_dns_upstream_storage[cfg->magic_dns_upstream_count],
             sizeof(cfg->magic_dns_upstream_storage[0]), "%s:%d", ip, port);
    cfg->magic_dns_upstreams[cfg->magic_dns_upstream_count] =
        cfg->magic_dns_upstream_storage[cfg->magic_dns_upstream_count];
    cfg->magic_dns_upstream_count++;
    return 0;
}

static int mesh_node_config_add_stun(mesh_node_config_t *cfg, const char *value) {
    if (cfg->stun_count >= MESH_NODE_MAX_STUN_SERVERS) {
        return -1;
    }

    strncpy(cfg->stun_storage[cfg->stun_count],
            value,
            sizeof(cfg->stun_storage[cfg->stun_count]) - 1);
    cfg->stun_servers[cfg->stun_count] = cfg->stun_storage[cfg->stun_count];
    cfg->stun_count++;
    return 0;
}

static int mesh_node_config_add_route_rule(mesh_node_config_t *cfg, const char *value) {
    char rule[128];
    char *equals = NULL;
    char *comma = NULL;
    char *dest = NULL;
    char *next_hop = NULL;
    char *flags = NULL;
    mesh_route_rule_t *route_rule = NULL;

    if (cfg->route_rule_count >= MESH_NODE_MAX_ROUTE_RULES) {
        return -1;
    }

    if (!value || strlen(value) >= sizeof(rule)) {
        return -1;
    }

    strncpy(rule, value, sizeof(rule) - 1);
    rule[sizeof(rule) - 1] = '\0';

    equals = strchr(rule, '=');
    if (!equals) {
        return -1;
    }

    *equals = '\0';
    dest = mesh_node_trim(rule);
    next_hop = mesh_node_trim(equals + 1);
    comma = strchr(next_hop, ',');
    if (comma) {
        *comma = '\0';
        flags = mesh_node_trim(comma + 1);
    }
    next_hop = mesh_node_trim(next_hop);

    if (!mesh_node_parse_cidr(dest) || !mesh_node_parse_ipv4(next_hop)) {
        return -1;
    }

    if (!flags || strcmp(flags, "pin") != 0) {
        return -1;
    }

    strncpy(cfg->route_rule_dest_storage[cfg->route_rule_count],
            dest,
            sizeof(cfg->route_rule_dest_storage[cfg->route_rule_count]) - 1);
    strncpy(cfg->route_rule_next_hop_storage[cfg->route_rule_count],
            next_hop,
            sizeof(cfg->route_rule_next_hop_storage[cfg->route_rule_count]) - 1);

    route_rule = &cfg->route_rules[cfg->route_rule_count];
    route_rule->dest_cidr = cfg->route_rule_dest_storage[cfg->route_rule_count];
    route_rule->next_hop_virtual_ip = cfg->route_rule_next_hop_storage[cfg->route_rule_count];
    route_rule->flags = MESH_ROUTE_RULE_PINNED;
    cfg->route_rule_count++;
    return 0;
}

static int mesh_node_config_add_peer_allow_cidr(mesh_node_config_t *cfg, const char *value) {
    if (cfg->peer_allow_count >= MESH_NODE_MAX_PEER_ALLOW_CIDRS) {
        return -1;
    }

    if (!mesh_node_parse_cidr(value)) {
        return -1;
    }

    strncpy(cfg->peer_allow_cidr_storage[cfg->peer_allow_count],
            value,
            sizeof(cfg->peer_allow_cidr_storage[cfg->peer_allow_count]) - 1);
    cfg->peer_allow_cidrs[cfg->peer_allow_count] =
        cfg->peer_allow_cidr_storage[cfg->peer_allow_count];
    cfg->peer_allow_count++;
    return 0;
}

static int mesh_node_config_add_local_egress_cidr(mesh_node_config_t *cfg, const char *value) {
    if (cfg->local_egress_count >= MESH_NODE_MAX_LOCAL_EGRESS_CIDRS) {
        return -1;
    }

    if (!mesh_node_parse_cidr(value)) {
        return -1;
    }

    strncpy(cfg->local_egress_cidr_storage[cfg->local_egress_count],
            value,
            sizeof(cfg->local_egress_cidr_storage[cfg->local_egress_count]) - 1);
    cfg->local_egress_cidrs[cfg->local_egress_count] =
        cfg->local_egress_cidr_storage[cfg->local_egress_count];
    cfg->local_egress_count++;
    return 0;
}

static int mesh_node_config_add_local_egress_allow_cidr(mesh_node_config_t *cfg,
                                                        const char *value) {
    if (cfg->local_egress_allow_count >= MESH_NODE_MAX_LOCAL_EGRESS_ALLOW_CIDRS) {
        return -1;
    }

    if (!mesh_node_parse_cidr(value)) {
        return -1;
    }

    strncpy(cfg->local_egress_allow_cidr_storage[cfg->local_egress_allow_count],
            value,
            sizeof(cfg->local_egress_allow_cidr_storage[cfg->local_egress_allow_count]) - 1);
    cfg->local_egress_allow_cidrs[cfg->local_egress_allow_count] =
        cfg->local_egress_allow_cidr_storage[cfg->local_egress_allow_count];
    cfg->local_egress_allow_count++;
    return 0;
}

static int mesh_node_config_add_magic_dns_record(mesh_node_config_t *cfg,
                                                 const char *value) {
    char tmp[128];
    char *sep = NULL;
    char *name = NULL;
    char *virtual_ip = NULL;

    if (cfg->magic_dns_record_count >= MESH_NODE_MAX_MAGIC_DNS_RECORDS ||
        !value || strlen(value) >= sizeof(tmp)) {
        return -1;
    }

    strncpy(tmp, value, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    sep = strchr(tmp, '=');
    if (!sep) {
        return -1;
    }

    *sep = '\0';
    name = mesh_node_trim(tmp);
    virtual_ip = mesh_node_trim(sep + 1);
    if (!mesh_node_parse_dns_name(name) || !mesh_node_parse_ipv4(virtual_ip)) {
        return -1;
    }

    strncpy(cfg->magic_dns_name_storage[cfg->magic_dns_record_count],
            name,
            sizeof(cfg->magic_dns_name_storage[cfg->magic_dns_record_count]) - 1);
    strncpy(cfg->magic_dns_ip_storage[cfg->magic_dns_record_count],
            virtual_ip,
            sizeof(cfg->magic_dns_ip_storage[cfg->magic_dns_record_count]) - 1);
    cfg->magic_dns_records[cfg->magic_dns_record_count].name =
        cfg->magic_dns_name_storage[cfg->magic_dns_record_count];
    cfg->magic_dns_records[cfg->magic_dns_record_count].virtual_ip =
        cfg->magic_dns_ip_storage[cfg->magic_dns_record_count];
    cfg->magic_dns_record_count++;
    return 0;
}

static void mesh_node_ascii_lower(char *s) {
    if (!s) {
        return;
    }
    for (; *s; s++) {
        *s = (char)tolower((unsigned char)*s);
    }
}

static int mesh_node_config_add_packet_policy_rule(mesh_node_config_t *cfg,
                                                   const char *value) {
    char tmp[256];
    char src_cidr[32] = "0.0.0.0/0";
    char dst_cidr[32] = "0.0.0.0/0";
    mesh_packet_policy_rule_t *rule = NULL;
    char *cursor = NULL;
    int allow_seen = 0;
    int allow = 0;
    uint32_t directions = MESH_PACKET_POLICY_ANY;
    uint8_t proto = 0;
    uint16_t sport_start = 0;
    uint16_t sport_end = 0;
    uint16_t dport_start = 0;
    uint16_t dport_end = 0;

    if (cfg->packet_policy_rule_count >= MESH_NODE_MAX_PACKET_POLICY_RULES ||
        !value || strlen(value) >= sizeof(tmp)) {
        return -1;
    }

    strncpy(tmp, value, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    cursor = tmp;

    while (cursor && *cursor) {
        char *sep = strchr(cursor, ',');
        char *token = NULL;
        char *equals = NULL;

        if (sep) {
            *sep = '\0';
        }
        token = mesh_node_strip_quotes(mesh_node_trim(cursor));
        equals = strchr(token, '=');

        if (equals) {
            char *key = NULL;
            char *val = NULL;
            *equals = '\0';
            key = mesh_node_trim(token);
            val = mesh_node_strip_quotes(mesh_node_trim(equals + 1));
            mesh_node_ascii_lower(key);

            if (strcmp(key, "src") == 0 || strcmp(key, "src_cidr") == 0) {
                if (!mesh_node_parse_cidr(val) || strlen(val) >= sizeof(src_cidr)) {
                    return -1;
                }
                strncpy(src_cidr, val, sizeof(src_cidr) - 1);
            } else if (strcmp(key, "dst") == 0 || strcmp(key, "dst_cidr") == 0) {
                if (!mesh_node_parse_cidr(val) || strlen(val) >= sizeof(dst_cidr)) {
                    return -1;
                }
                strncpy(dst_cidr, val, sizeof(dst_cidr) - 1);
            } else if (strcmp(key, "proto") == 0 || strcmp(key, "ip_proto") == 0) {
                mesh_node_ascii_lower(val);
                if (!mesh_node_parse_ip_proto(val, &proto)) {
                    return -1;
                }
            } else if (strcmp(key, "sport") == 0 || strcmp(key, "src_port") == 0) {
                if (!mesh_node_parse_port_range(val, &sport_start, &sport_end)) {
                    return -1;
                }
            } else if (strcmp(key, "dport") == 0 || strcmp(key, "dst_port") == 0 ||
                       strcmp(key, "port") == 0) {
                if (!mesh_node_parse_port_range(val, &dport_start, &dport_end)) {
                    return -1;
                }
            } else if (strcmp(key, "direction") == 0 || strcmp(key, "dir") == 0) {
                mesh_node_ascii_lower(val);
                if (!mesh_node_parse_packet_direction(val, &directions)) {
                    return -1;
                }
            } else if (strcmp(key, "action") == 0 || strcmp(key, "effect") == 0) {
                mesh_node_ascii_lower(val);
                if (strcmp(val, "allow") == 0) {
                    allow = 1;
                    allow_seen = 1;
                } else if (strcmp(val, "deny") == 0) {
                    allow = 0;
                    allow_seen = 1;
                } else {
                    return -1;
                }
            } else {
                return -1;
            }
        } else {
            mesh_node_ascii_lower(token);
            if (strcmp(token, "allow") == 0) {
                allow = 1;
                allow_seen = 1;
            } else if (strcmp(token, "deny") == 0) {
                allow = 0;
                allow_seen = 1;
            } else if (!mesh_node_parse_packet_direction(token, &directions)) {
                return -1;
            }
        }

        cursor = sep ? sep + 1 : NULL;
    }

    if (!allow_seen || !mesh_node_parse_cidr(src_cidr) || !mesh_node_parse_cidr(dst_cidr)) {
        return -1;
    }

    strncpy(cfg->packet_policy_src_storage[cfg->packet_policy_rule_count],
            src_cidr,
            sizeof(cfg->packet_policy_src_storage[cfg->packet_policy_rule_count]) - 1);
    strncpy(cfg->packet_policy_dst_storage[cfg->packet_policy_rule_count],
            dst_cidr,
            sizeof(cfg->packet_policy_dst_storage[cfg->packet_policy_rule_count]) - 1);

    rule = &cfg->packet_policy_rules[cfg->packet_policy_rule_count];
    rule->src_cidr = cfg->packet_policy_src_storage[cfg->packet_policy_rule_count];
    rule->dst_cidr = cfg->packet_policy_dst_storage[cfg->packet_policy_rule_count];
    rule->ip_proto = proto;
    rule->src_port_start = sport_start;
    rule->src_port_end = sport_end;
    rule->dst_port_start = dport_start;
    rule->dst_port_end = dport_end;
    rule->directions = directions;
    rule->allow = allow;
    cfg->packet_policy_rule_count++;
    return 0;
}

static int mesh_node_config_add_peer_allow_node_id(mesh_node_config_t *cfg, const char *value) {
    if (cfg->peer_allow_node_id_count >= MESH_NODE_MAX_PEER_ALLOW_NODE_IDS) {
        return -1;
    }

    if (!mesh_node_parse_identity_secret_hex(value)) {
        return -1;
    }

    strncpy(cfg->peer_allow_node_id_storage[cfg->peer_allow_node_id_count],
            value,
            sizeof(cfg->peer_allow_node_id_storage[cfg->peer_allow_node_id_count]) - 1);
    cfg->peer_allow_node_ids[cfg->peer_allow_node_id_count] =
        cfg->peer_allow_node_id_storage[cfg->peer_allow_node_id_count];
    cfg->peer_allow_node_id_count++;
    return 0;
}

void mesh_node_config_init(mesh_node_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    strncpy(cfg->node_name, "mesh-node", sizeof(cfg->node_name) - 1);
    strncpy(cfg->network_id, "dev-mesh", sizeof(cfg->network_id) - 1);
    strncpy(cfg->virtual_ip, "10.42.0.2", sizeof(cfg->virtual_ip) - 1);
    cfg->virtual_prefix = 16;
    cfg->listen_port = MESH_DEFAULT_PORT;
    cfg->ice_enabled = 0;
    cfg->stream_enabled = 0;
    cfg->ice_allow_loopback = 0;
    cfg->status_interval_ms = 1000;
    cfg->magic_dns_sync_interval_ms = MESH_NODE_DNS_SYNC_INTERVAL_DEFAULT_MS;
    cfg->netmap_sync_interval_ms = 5000u;
    cfg->network_control_port = MESH_NODE_NETWORK_CONTROL_DEFAULT_PORT;
    cfg->network_control_identity_policy_generation = 1u;
    cfg->network_control_network_capacity =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_NETWORK_CAPACITY;
    cfg->network_control_operation_capacity =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_OPERATION_CAPACITY;
    cfg->network_control_channel_capacity =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_CHANNEL_CAPACITY;
    cfg->network_control_channel_max_retained_bytes =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_RETAINED_BYTES;
    cfg->network_control_command_budget =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_COMMAND_BUDGET;
    cfg->network_control_send_budget =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_SEND_BUDGET;
    cfg->network_control_io_timeout_ms =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_IO_TIMEOUT_MS;
    cfg->network_control_heartbeat_interval_ms =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_HEARTBEAT_INTERVAL_MS;
    cfg->network_control_heartbeat_timeout_ms =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_HEARTBEAT_TIMEOUT_MS;
    cfg->network_control_delete_drain_timeout_ms =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_DELETE_DRAIN_TIMEOUT_MS;
    cfg->network_control_shutdown_drain_timeout_ms =
        MESH_NODE_NETWORK_CONTROL_DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS;
}

int mesh_node_config_load(mesh_node_config_t *cfg, const char *path) {
    FILE *fp = NULL;
    char line[512];
    int in_bootstrap_list = 0;
    int in_stun_list = 0;
    int in_route_rule_list = 0;
    int in_local_egress_list = 0;
    int in_local_egress_allow_list = 0;
    int in_magic_dns_list = 0;
    int in_packet_policy_list = 0;
    int in_peer_allow_list = 0;
    int in_peer_allow_node_id_list = 0;
    int in_magic_dns_primary_list = 0;
    int in_magic_dns_upstream_list = 0;

    fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open config: %s\n", path);
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        char *content = mesh_node_trim(line);
        char *colon = NULL;

        if (*content == '\0' || *content == '#') {
            continue;
        }

        if (in_bootstrap_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_bootstrap(cfg, value) != 0) {
                fprintf(stderr, "Too many bootstrap peers\n");
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_stun_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_stun(cfg, value) != 0) {
                fprintf(stderr, "Too many stun servers\n");
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_route_rule_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_route_rule(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many route rules: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_local_egress_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_local_egress_cidr(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many local_egress_cidrs: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_local_egress_allow_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_local_egress_allow_cidr(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many local_egress_allow_cidrs: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_magic_dns_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_magic_dns_record(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many magic_dns_names: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_packet_policy_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_packet_policy_rule(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many packet_policy rules: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_peer_allow_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_peer_allow_cidr(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many peer_allow_cidrs: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_peer_allow_node_id_list && content[0] == '-') {
            char *value = mesh_node_trim(content + 1);
            value = mesh_node_strip_quotes(value);
            if (*value != '\0' && mesh_node_config_add_peer_allow_node_id(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many peer_allow_node_ids: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_magic_dns_primary_list && content[0] == '-') {
            char *value = mesh_node_strip_quotes(mesh_node_trim(content + 1));
            if (*value != '\0' && mesh_node_config_add_magic_dns_primary(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many magic_dns_primaries: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        if (in_magic_dns_upstream_list && content[0] == '-') {
            char *value = mesh_node_strip_quotes(mesh_node_trim(content + 1));
            if (*value != '\0' && mesh_node_config_add_magic_dns_upstream(cfg, value) != 0) {
                fprintf(stderr, "Invalid or too many magic_dns_upstreams: %s\n", value);
                fclose(fp);
                return -1;
            }
            continue;
        }

        in_bootstrap_list = 0;
        in_stun_list = 0;
        in_route_rule_list = 0;
        in_local_egress_list = 0;
        in_local_egress_allow_list = 0;
        in_magic_dns_list = 0;
        in_packet_policy_list = 0;
        in_peer_allow_list = 0;
        in_peer_allow_node_id_list = 0;
        in_magic_dns_primary_list = 0;
        in_magic_dns_upstream_list = 0;
        colon = strchr(content, ':');
        if (!colon) {
            continue;
        }

        *colon = '\0';
        {
            char *key = mesh_node_trim(content);
            char *value = mesh_node_trim(colon + 1);

            if (strcmp(key, "magic_dns_primaries") == 0) {
                in_magic_dns_primary_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0 &&
                    mesh_node_config_add_magic_dns_primary(cfg, value) != 0) {
                    fprintf(stderr, "Invalid or too many magic_dns_primaries: %s\n", value);
                    fclose(fp);
                    return -1;
                }
                continue;
            }

            if (strcmp(key, "magic_dns_upstreams") == 0) {
                in_magic_dns_upstream_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0 &&
                    mesh_node_config_add_magic_dns_upstream(cfg, value) != 0) {
                    fprintf(stderr, "Invalid or too many magic_dns_upstreams: %s\n", value);
                    fclose(fp);
                    return -1;
                }
                continue;
            }

            if (strcmp(key, "bootstrap_peers") == 0) {
                in_bootstrap_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_bootstrap(cfg, value) != 0) {
                        fprintf(stderr, "Too many bootstrap peers\n");
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "stun_servers") == 0) {
                in_stun_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_stun(cfg, value) != 0) {
                        fprintf(stderr, "Too many stun servers\n");
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "route_rules") == 0) {
                in_route_rule_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_route_rule(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many route rules: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "local_egress_cidrs") == 0) {
                in_local_egress_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_local_egress_cidr(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many local_egress_cidrs: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "local_egress_allow_cidrs") == 0) {
                in_local_egress_allow_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_local_egress_allow_cidr(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many local_egress_allow_cidrs: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "magic_dns_names") == 0) {
                in_magic_dns_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_magic_dns_record(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many magic_dns_names: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "packet_policy") == 0) {
                in_packet_policy_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_packet_policy_rule(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many packet_policy rules: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "peer_allow_cidrs") == 0) {
                in_peer_allow_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_peer_allow_cidr(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many peer_allow_cidrs: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            if (strcmp(key, "peer_allow_node_ids") == 0) {
                in_peer_allow_node_id_list = 1;
                value = mesh_node_strip_quotes(value);
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_node_config_add_peer_allow_node_id(cfg, value) != 0) {
                        fprintf(stderr, "Invalid or too many peer_allow_node_ids: %s\n", value);
                        fclose(fp);
                        return -1;
                    }
                }
                continue;
            }

            value = mesh_node_strip_quotes(value);

            if (strcmp(key, "node_name") == 0) {
                strncpy(cfg->node_name, value, sizeof(cfg->node_name) - 1);
            } else if (strcmp(key, "network_id") == 0) {
                strncpy(cfg->network_id, value, sizeof(cfg->network_id) - 1);
            } else if (strcmp(key, "magic_dns_domain") == 0) {
                strncpy(cfg->magic_dns_domain, value, sizeof(cfg->magic_dns_domain) - 1);
            } else if (strcmp(key, "magic_dns_listen") == 0) {
                strncpy(cfg->magic_dns_listen, value, sizeof(cfg->magic_dns_listen) - 1);
            } else if (strcmp(key, "magic_dns_file") == 0) {
                strncpy(cfg->magic_dns_file, value, sizeof(cfg->magic_dns_file) - 1);
            } else if (strcmp(key, "magic_dns_role") == 0) {
                if (strcmp(value, "primary") == 0) {
                    cfg->magic_dns_role = MESH_NODE_DNS_ROLE_PRIMARY;
                } else if (strcmp(value, "secondary") == 0) {
                    cfg->magic_dns_role = MESH_NODE_DNS_ROLE_SECONDARY;
                } else {
                    fprintf(stderr, "Invalid magic_dns_role (primary|secondary): %s\n", value);
                    fclose(fp);
                    return -1;
                }
            } else if (strcmp(key, "magic_dns_api_listen") == 0) {
                strncpy(cfg->magic_dns_api_listen, value, sizeof(cfg->magic_dns_api_listen) - 1);
            } else if (strcmp(key, "magic_dns_auto_register") == 0) {
                cfg->magic_dns_auto_register =
                    (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) ? 1 : 0;
            } else if (strcmp(key, "ca_enabled") == 0) {
                cfg->ca_enabled =
                    (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) ? 1 : 0;
            } else if (strcmp(key, "ca_dir") == 0) {
                strncpy(cfg->ca_dir, value, sizeof(cfg->ca_dir) - 1);
            } else if (strcmp(key, "ca_common_name") == 0) {
                strncpy(cfg->ca_common_name, value, sizeof(cfg->ca_common_name) - 1);
            } else if (strcmp(key, "ca_default_ttl_seconds") == 0) {
                uint64_t ttl = 0u;
                if (!mesh_node_parse_u64(value, &ttl) || ttl < 10u ||
                    ttl > (365u * 24u * 3600u)) {
                    fprintf(stderr, "Invalid ca_default_ttl_seconds: %s\n", value);
                    fclose(fp);
                    return -1;
                }
                cfg->ca_default_ttl_seconds = (unsigned int)ttl;
            } else if (strcmp(key, "ws_listen") == 0) {
                strncpy(cfg->ws_listen, value, sizeof(cfg->ws_listen) - 1);
            } else if (strcmp(key, "ws_path") == 0) {
                strncpy(cfg->ws_path, value, sizeof(cfg->ws_path) - 1);
            } else if (strcmp(key, "ws_tls_cert_file") == 0) {
                strncpy(cfg->ws_tls_cert_file, value, sizeof(cfg->ws_tls_cert_file) - 1);
            } else if (strcmp(key, "ws_tls_key_file") == 0) {
                strncpy(cfg->ws_tls_key_file, value, sizeof(cfg->ws_tls_key_file) - 1);
            } else if (strcmp(key, "ws_ca_file") == 0) {
                strncpy(cfg->ws_ca_file, value, sizeof(cfg->ws_ca_file) - 1);
            } else if (strcmp(key, "control_url") == 0) {
                strncpy(cfg->control_url, value, sizeof(cfg->control_url) - 1);
            } else if (strcmp(key, "netmap_cache_file") == 0) {
                strncpy(cfg->netmap_cache_file, value, sizeof(cfg->netmap_cache_file) - 1);
            } else if (strcmp(key, "netmap_sync_interval_ms") == 0) {
                uint64_t interval = 0u;
                if (!mesh_node_parse_u64(value, &interval) || interval < 250u ||
                    interval > 3600000u) {
                    fprintf(stderr, "Invalid netmap_sync_interval_ms: %s\n", value);
                    fclose(fp);
                    return -1;
                }
                cfg->netmap_sync_interval_ms = (unsigned int)interval;
            } else if (strcmp(key, "magic_dns_sync_interval_ms") == 0) {
                uint64_t interval = 0u;
                if (!mesh_node_parse_u64(value, &interval) || interval == 0u ||
                    interval > 3600000u) {
                    fprintf(stderr, "Invalid magic_dns_sync_interval_ms: %s\n", value);
                    fclose(fp);
                    return -1;
                }
                cfg->magic_dns_sync_interval_ms = (unsigned int)interval;
            } else if (strcmp(key, "virtual_ip") == 0) {
                strncpy(cfg->virtual_ip, value, sizeof(cfg->virtual_ip) - 1);
            } else if (strcmp(key, "advertise_ip") == 0) {
                strncpy(cfg->advertise_ip, value, sizeof(cfg->advertise_ip) - 1);
            } else if (strcmp(key, "identity_private_key_file") == 0) {
                strncpy(cfg->identity_private_key_file, value,
                        sizeof(cfg->identity_private_key_file) - 1);
            } else if (strcmp(key, "identity_secret_hex") == 0) {
                strncpy(cfg->identity_secret_hex, value, sizeof(cfg->identity_secret_hex) - 1);
            } else if (strcmp(key, "mgmt_private_key_file") == 0) {
                strncpy(cfg->mgmt_private_key_file, value,
                        sizeof(cfg->mgmt_private_key_file) - 1);
            } else if (strcmp(key, "mgmt_certificate_file") == 0) {
                strncpy(cfg->mgmt_certificate_file, value,
                        sizeof(cfg->mgmt_certificate_file) - 1);
            } else if (strcmp(key, "mgmt_trusted_issuer_key_file") == 0) {
                strncpy(cfg->mgmt_trusted_issuer_key_file, value,
                        sizeof(cfg->mgmt_trusted_issuer_key_file) - 1);
            } else if (strcmp(key, "mgmt_execution_grant_issuer_key_file") == 0) {
                strncpy(cfg->mgmt_execution_grant_issuer_key_file, value,
                        sizeof(cfg->mgmt_execution_grant_issuer_key_file) - 1);
            } else if (strcmp(key, "mgmt_mesh_id_hex") == 0) {
                strncpy(cfg->mgmt_mesh_id_hex, value, sizeof(cfg->mgmt_mesh_id_hex) - 1);
            } else if (strcmp(key, "mgmt_first_record_epoch") == 0) {
                if (!mesh_node_parse_u64(value, &cfg->mgmt_first_record_epoch)) {
                    fprintf(stderr, "Invalid mgmt_first_record_epoch: %s\n", value);
                    fclose(fp);
                    return -1;
                }
            } else if (strcmp(key, "mgmt_record_epoch_file") == 0) {
                strncpy(cfg->mgmt_record_epoch_file, value,
                        sizeof(cfg->mgmt_record_epoch_file) - 1);
            } else if (strcmp(key, "network_control_enabled") == 0) {
                if (!mesh_node_parse_bool(value, &cfg->network_control_enabled)) {
                    fprintf(stderr, "Invalid network_control_enabled: %s\n", value);
                    fclose(fp);
                    return -1;
                }
            } else if (strcmp(key, "network_control_port") == 0) {
                cfg->network_control_port = (int)strtol(value, NULL, 10);
            } else if (strcmp(key, "network_control_certificate_file") == 0) {
                strncpy(cfg->network_control_certificate_file, value,
                        sizeof(cfg->network_control_certificate_file) - 1);
            } else if (strcmp(key, "network_control_private_key_file") == 0) {
                strncpy(cfg->network_control_private_key_file, value,
                        sizeof(cfg->network_control_private_key_file) - 1);
            } else if (strcmp(key, "network_control_client_ca_file") == 0) {
                strncpy(cfg->network_control_client_ca_file, value,
                        sizeof(cfg->network_control_client_ca_file) - 1);
            } else if (strcmp(key, "network_control_identity") == 0) {
                strncpy(cfg->network_control_identity, value,
                        sizeof(cfg->network_control_identity) - 1);
            } else if (strcmp(key, "network_control_expected_peer_identity") == 0) {
                strncpy(cfg->network_control_expected_peer_identity, value,
                        sizeof(cfg->network_control_expected_peer_identity) - 1);
            } else if (strcmp(key, "network_control_expected_peer_certificate_sha256") == 0) {
                strncpy(cfg->network_control_expected_peer_certificate_sha256,
                        value,
                        sizeof(cfg->network_control_expected_peer_certificate_sha256) - 1);
            } else if (strcmp(key, "network_control_expected_peer_certificate_sha256_next") == 0) {
                strncpy(cfg->network_control_expected_peer_certificate_sha256_next,
                        value,
                        sizeof(cfg->network_control_expected_peer_certificate_sha256_next) - 1);
            } else if (strcmp(key, "network_control_identity_policy_generation") == 0) {
                if (!mesh_node_parse_u64(
                        value,
                        &cfg->network_control_identity_policy_generation))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_mesh_id_hex") == 0) {
                strncpy(cfg->network_control_mesh_id_hex, value,
                        sizeof(cfg->network_control_mesh_id_hex) - 1);
            } else if (strcmp(key, "network_control_provider_id_hex") == 0) {
                strncpy(cfg->network_control_provider_id_hex, value,
                        sizeof(cfg->network_control_provider_id_hex) - 1);
            } else if (strcmp(key, "network_control_membership_issuer_id_hex") == 0) {
                strncpy(cfg->network_control_membership_issuer_id_hex, value,
                        sizeof(cfg->network_control_membership_issuer_id_hex) - 1);
            } else if (strcmp(key, "network_control_membership_issuer_key_file") == 0) {
                strncpy(cfg->network_control_membership_issuer_key_file, value,
                        sizeof(cfg->network_control_membership_issuer_key_file) - 1);
            } else if (strcmp(key, "network_control_network_capacity") == 0) {
                if (!mesh_node_parse_size(
                        value, &cfg->network_control_network_capacity))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_operation_capacity") == 0) {
                if (!mesh_node_parse_size(
                        value, &cfg->network_control_operation_capacity))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_channel_capacity") == 0) {
                if (!mesh_node_parse_size(
                        value, &cfg->network_control_channel_capacity))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_channel_max_retained_bytes") == 0) {
                if (!mesh_node_parse_size(
                        value,
                        &cfg->network_control_channel_max_retained_bytes))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_command_budget") == 0) {
                if (!mesh_node_parse_size(
                        value, &cfg->network_control_command_budget))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_send_budget") == 0) {
                if (!mesh_node_parse_size(
                        value, &cfg->network_control_send_budget))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_io_timeout_ms") == 0) {
                if (!mesh_node_parse_u64(
                        value, &cfg->network_control_io_timeout_ms))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_heartbeat_interval_ms") == 0) {
                if (!mesh_node_parse_u64(
                        value,
                        &cfg->network_control_heartbeat_interval_ms))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_heartbeat_timeout_ms") == 0) {
                if (!mesh_node_parse_u64(
                        value,
                        &cfg->network_control_heartbeat_timeout_ms))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_delete_drain_timeout_ms") == 0) {
                if (!mesh_node_parse_u64(
                        value,
                        &cfg->network_control_delete_drain_timeout_ms))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "network_control_shutdown_drain_timeout_ms") == 0) {
                if (!mesh_node_parse_u64(
                        value,
                        &cfg->network_control_shutdown_drain_timeout_ms))
                    goto invalid_network_control_number;
            } else if (strcmp(key, "virtual_prefix") == 0) {
                cfg->virtual_prefix = (unsigned int)strtoul(value, NULL, 10);
            } else if (strcmp(key, "listen_port") == 0) {
                cfg->listen_port = (int)strtol(value, NULL, 10);
            } else if (strcmp(key, "ice_enabled") == 0) {
                cfg->ice_enabled = (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) ? 1 : 0;
            } else if (strcmp(key, "stream_enabled") == 0) {
                cfg->stream_enabled = (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) ? 1 : 0;
            } else if (strcmp(key, "ice_allow_loopback") == 0) {
                cfg->ice_allow_loopback = (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) ? 1 : 0;
            } else if (strcmp(key, "status_file") == 0) {
                strncpy(cfg->status_file, value, sizeof(cfg->status_file) - 1);
            } else if (strcmp(key, "pid_file") == 0) {
                strncpy(cfg->pid_file, value, sizeof(cfg->pid_file) - 1);
            } else if (strcmp(key, "status_interval_ms") == 0) {
                cfg->status_interval_ms = (unsigned int)strtoul(value, NULL, 10);
            } else if (strcmp(key, "peer_protocol_major") == 0) {
                cfg->peer_protocol_major = (unsigned int)strtoul(value, NULL, 10);
            }
            continue;

invalid_network_control_number:
            fprintf(stderr, "Invalid %s: %s\n", key, value);
            fclose(fp);
            return -1;
        }
    }

    fclose(fp);

    if (cfg->magic_dns_file[0] != '\0') {
        mesh_dns_zone_config_t zone;
        char resolved_path[260] = {0};
        const char *dns_path = cfg->magic_dns_file;
        int is_abs = 0;

        if (dns_path[0] == '/' || dns_path[0] == '\\' ||
            (isalpha((unsigned char)dns_path[0]) && dns_path[1] == ':')) {
            is_abs = 1;
        }
        if (!is_abs && path) {
            const char *slash = strrchr(path, '/');
            const char *bslash = strrchr(path, '\\');
            const char *sep = (bslash && (!slash || bslash > slash)) ? bslash : slash;
            if (sep) {
                size_t dir_len = (size_t)(sep - path);
                if (dir_len + 1u + strlen(dns_path) < sizeof(resolved_path)) {
                    memcpy(resolved_path, path, dir_len);
                    resolved_path[dir_len] = '/';
                    strcpy(resolved_path + dir_len + 1u, dns_path);
                    dns_path = resolved_path;
                    strncpy(cfg->magic_dns_file, resolved_path,
                            sizeof(cfg->magic_dns_file) - 1);
                    cfg->magic_dns_file[sizeof(cfg->magic_dns_file) - 1] = '\0';
                }
            }
        }

        mesh_dns_zone_config_init(&zone);
        if (cfg->magic_dns_role == MESH_NODE_DNS_ROLE_SECONDARY) {
            /* A secondary's file is only its sync cache: a first boot without
             * a cache starts empty and is filled by the primary. */
            FILE *probe = fopen(dns_path, "rb");
            if (!probe) {
                return 0;
            }
            fclose(probe);
        }
        if (mesh_dns_zone_config_load(&zone, dns_path) != 0) {
            fprintf(stderr, "Failed to load magic_dns_file: %s\n", dns_path);
            return -1;
        }
        if (cfg->magic_dns_domain[0] == '\0' && zone.domain[0] != '\0') {
            strncpy(cfg->magic_dns_domain, zone.domain,
                    sizeof(cfg->magic_dns_domain) - 1);
            cfg->magic_dns_domain[sizeof(cfg->magic_dns_domain) - 1] = '\0';
        }
        {
            mesh_dns_zone_config_t merged;
            mesh_dns_zone_config_copy(&merged, &zone);
            for (int i = 0; i < cfg->magic_dns_record_count; i++) {
                if (mesh_dns_zone_config_set_record(&merged,
                                                    cfg->magic_dns_records[i].name,
                                                    cfg->magic_dns_records[i].virtual_ip) != 0) {
                    fprintf(stderr, "Too many MagicDNS records when merging magic_dns_file\n");
                    return -1;
                }
            }
            cfg->magic_dns_record_count = 0;
            for (int i = 0; i < merged.record_count; i++) {
                strncpy(cfg->magic_dns_name_storage[i], merged.name_storage[i],
                        sizeof(cfg->magic_dns_name_storage[i]) - 1);
                cfg->magic_dns_name_storage[i][sizeof(cfg->magic_dns_name_storage[i]) - 1] = '\0';
                strncpy(cfg->magic_dns_ip_storage[i], merged.ip_storage[i],
                        sizeof(cfg->magic_dns_ip_storage[i]) - 1);
                cfg->magic_dns_ip_storage[i][sizeof(cfg->magic_dns_ip_storage[i]) - 1] = '\0';
                cfg->magic_dns_records[i].name = cfg->magic_dns_name_storage[i];
                cfg->magic_dns_records[i].virtual_ip = cfg->magic_dns_ip_storage[i];
            }
            cfg->magic_dns_record_count = merged.record_count;
        }
    }
    return 0;
}

int mesh_node_config_management_enabled(const mesh_node_config_t *cfg) {
    return cfg && cfg->mgmt_private_key_file[0] != '\0' &&
           cfg->mgmt_certificate_file[0] != '\0' &&
           cfg->mgmt_trusted_issuer_key_file[0] != '\0' &&
           cfg->mgmt_mesh_id_hex[0] != '\0' &&
           cfg->mgmt_first_record_epoch != 0u &&
           cfg->mgmt_record_epoch_file[0] != '\0';
}

int mesh_node_config_network_control_enabled(const mesh_node_config_t *cfg) {
    return cfg && cfg->network_control_enabled != 0;
}

int mesh_node_config_validate(const mesh_node_config_t *cfg) {
    int mgmt_field_count = 0;
    int i = 0;

    if (!mesh_node_parse_ipv4(cfg->virtual_ip)) {
        fprintf(stderr, "Invalid virtual_ip: %s\n", cfg->virtual_ip);
        return -1;
    }

    if (cfg->advertise_ip[0] != '\0' && !mesh_node_parse_ipv4(cfg->advertise_ip)) {
        fprintf(stderr, "Invalid advertise_ip: %s\n", cfg->advertise_ip);
        return -1;
    }

    if (cfg->identity_secret_hex[0] != '\0' &&
        !mesh_node_parse_identity_secret_hex(cfg->identity_secret_hex)) {
        fprintf(stderr, "Invalid identity_secret_hex: expected 64 hex characters\n");
        return -1;
    }
    if (cfg->identity_private_key_file[0] != '\0' &&
        cfg->identity_secret_hex[0] != '\0') {
        fprintf(stderr,
                "identity_private_key_file and identity_secret_hex are mutually exclusive\n");
        return -1;
    }

    mgmt_field_count += cfg->mgmt_private_key_file[0] != '\0';
    mgmt_field_count += cfg->mgmt_certificate_file[0] != '\0';
    mgmt_field_count += cfg->mgmt_trusted_issuer_key_file[0] != '\0';
    mgmt_field_count += cfg->mgmt_mesh_id_hex[0] != '\0';
    mgmt_field_count += cfg->mgmt_first_record_epoch != 0u;
    mgmt_field_count += cfg->mgmt_record_epoch_file[0] != '\0';
    if (mgmt_field_count != 0 && mgmt_field_count != 6) {
        fprintf(stderr, "Management configuration must provide all mgmt_* fields\n");
        return -1;
    }
    if (mesh_node_config_management_enabled(cfg)) {
        if (cfg->identity_private_key_file[0] == '\0') {
            fprintf(stderr,
                    "Management mode requires identity_private_key_file\n");
            return -1;
        }
        if (!mesh_node_parse_identity_secret_hex(cfg->mgmt_mesh_id_hex)) {
            fprintf(stderr, "Invalid mgmt_mesh_id_hex: expected 64 hex characters\n");
            return -1;
        }
    } else if (cfg->mgmt_execution_grant_issuer_key_file[0] != '\0') {
        fprintf(stderr,
                "Execution Grant issuer requires complete management configuration\n");
        return -1;
    }

    if (mesh_node_config_network_control_enabled(cfg)) {
        if (cfg->identity_private_key_file[0] == '\0') {
            fprintf(stderr,
                    "Network control requires identity_private_key_file\n");
            return -1;
        }
        if (cfg->network_control_certificate_file[0] == '\0' ||
            cfg->network_control_private_key_file[0] == '\0' ||
            cfg->network_control_client_ca_file[0] == '\0' ||
            cfg->network_control_membership_issuer_key_file[0] == '\0' ||
            cfg->network_control_identity[0] == '\0' ||
            cfg->network_control_expected_peer_identity[0] == '\0' ||
            cfg->network_control_expected_peer_certificate_sha256[0] == '\0' ||
            cfg->network_control_identity_policy_generation == 0u) {
            fprintf(stderr,
                    "Network control requires TLS files, identities, certificate binding, and membership issuer key\n");
            return -1;
        }
        if (!mesh_node_parse_certificate_sha256(
                cfg->network_control_expected_peer_certificate_sha256) ||
            (cfg->network_control_expected_peer_certificate_sha256_next[0] != '\0' &&
             !mesh_node_parse_certificate_sha256(
                 cfg->network_control_expected_peer_certificate_sha256_next))) {
            fprintf(stderr,
                    "Network control peer certificate fingerprints must use sha256: plus 64 lowercase hex characters\n");
            return -1;
        }
        if (!mesh_node_parse_identity_secret_hex(
                cfg->network_control_mesh_id_hex) ||
            !mesh_node_parse_identity_secret_hex(
                cfg->network_control_provider_id_hex) ||
            !mesh_node_parse_identity_secret_hex(
                cfg->network_control_membership_issuer_id_hex)) {
            fprintf(stderr,
                    "Network control mesh, provider, and issuer IDs must be 64 hex characters\n");
            return -1;
        }
    }
    if (cfg->network_control_port < 1 ||
        cfg->network_control_port > 65535) {
        fprintf(stderr, "Invalid network_control_port: %d\n",
                cfg->network_control_port);
        return -1;
    }
    if (cfg->network_control_network_capacity == 0u ||
        cfg->network_control_network_capacity >
            MESH_NODE_NETWORK_CONTROL_MAX_NETWORK_CAPACITY ||
        cfg->network_control_operation_capacity == 0u ||
        cfg->network_control_operation_capacity >
            MESH_NODE_NETWORK_CONTROL_MAX_OPERATION_CAPACITY ||
        cfg->network_control_channel_capacity == 0u ||
        cfg->network_control_channel_capacity >
            MESH_NODE_NETWORK_CONTROL_MAX_CHANNEL_CAPACITY ||
        cfg->network_control_channel_max_retained_bytes <
            MESH_NODE_NETWORK_CONTROL_MIN_FRAME_BYTES ||
        cfg->network_control_channel_max_retained_bytes >
            MESH_NODE_NETWORK_CONTROL_MAX_RETAINED_BYTES ||
        cfg->network_control_command_budget == 0u ||
        cfg->network_control_command_budget >
            cfg->network_control_channel_capacity ||
        cfg->network_control_send_budget == 0u ||
        cfg->network_control_send_budget >
            cfg->network_control_channel_capacity) {
        fprintf(stderr, "Invalid bounded network_control capacity or budget\n");
        return -1;
    }
    if (cfg->network_control_io_timeout_ms == 0u ||
        cfg->network_control_io_timeout_ms >
            MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS ||
        cfg->network_control_heartbeat_interval_ms == 0u ||
        cfg->network_control_heartbeat_interval_ms >
            MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS ||
        cfg->network_control_heartbeat_timeout_ms <=
            cfg->network_control_heartbeat_interval_ms ||
        cfg->network_control_heartbeat_timeout_ms >
            MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS ||
        cfg->network_control_delete_drain_timeout_ms == 0u ||
        cfg->network_control_delete_drain_timeout_ms >
            MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS ||
        cfg->network_control_shutdown_drain_timeout_ms == 0u ||
        cfg->network_control_shutdown_drain_timeout_ms >
            MESH_NODE_NETWORK_CONTROL_MAX_TIMEOUT_MS) {
        fprintf(stderr, "Invalid network_control timeout configuration\n");
        return -1;
    }

    if (cfg->virtual_prefix < 1 || cfg->virtual_prefix > 32) {
        fprintf(stderr, "Invalid virtual_prefix: %u\n", cfg->virtual_prefix);
        return -1;
    }

    if (cfg->listen_port < 1 || cfg->listen_port > 65535) {
        fprintf(stderr, "Invalid listen_port: %d\n", cfg->listen_port);
        return -1;
    }

    if (cfg->network_id[0] == '\0') {
        fprintf(stderr, "network_id must not be empty\n");
        return -1;
    }

    if (cfg->magic_dns_domain[0] != '\0' &&
        !mesh_node_parse_dns_name(cfg->magic_dns_domain)) {
        fprintf(stderr, "Invalid magic_dns_domain: %s\n", cfg->magic_dns_domain);
        return -1;
    }

    if (cfg->magic_dns_listen[0] != '\0') {
        char dns_ip[64] = {0};
        int dns_port = 0;
        if (!mesh_node_parse_bootstrap_endpoint(cfg->magic_dns_listen,
                                                dns_ip, sizeof(dns_ip),
                                                &dns_port) ||
            !mesh_node_parse_ipv4(dns_ip)) {
            fprintf(stderr, "Invalid magic_dns_listen: %s\n", cfg->magic_dns_listen);
            return -1;
        }
    }

    if (cfg->magic_dns_api_listen[0] != '\0' &&
        !mesh_node_parse_bootstrap_endpoint(cfg->magic_dns_api_listen, NULL, 0, NULL)) {
        fprintf(stderr, "Invalid magic_dns_api_listen: %s\n", cfg->magic_dns_api_listen);
        return -1;
    }
    if (cfg->magic_dns_role == MESH_NODE_DNS_ROLE_SECONDARY) {
        if (cfg->magic_dns_primary_count == 0) {
            fprintf(stderr, "magic_dns_role: secondary requires magic_dns_primaries\n");
            return -1;
        }
        if (cfg->magic_dns_file[0] == '\0') {
            fprintf(stderr, "magic_dns_role: secondary requires magic_dns_file (sync cache)\n");
            return -1;
        }
    } else if (cfg->magic_dns_primary_count > 0) {
        fprintf(stderr, "magic_dns_primaries is only valid with magic_dns_role: secondary\n");
        return -1;
    }

    for (int ui = 0; ui < cfg->magic_dns_upstream_count; ui++) {
        char up_ip[64] = {0};
        int up_port = 0;
        if (!cfg->magic_dns_upstreams[ui] ||
            !mesh_node_parse_bootstrap_endpoint(cfg->magic_dns_upstreams[ui],
                                                up_ip, sizeof(up_ip), &up_port) ||
            !mesh_node_parse_ipv4(up_ip)) {
            fprintf(stderr, "Invalid magic_dns_upstreams entry: %s\n",
                    cfg->magic_dns_upstreams[ui] ? cfg->magic_dns_upstreams[ui] : "");
            return -1;
        }
        if (cfg->magic_dns_listen[0] != '\0') {
            char listen_ip[64] = {0};
            int listen_port = 0;
            if (mesh_node_parse_bootstrap_endpoint(cfg->magic_dns_listen,
                                                   listen_ip, sizeof(listen_ip),
                                                   &listen_port) &&
                strcmp(listen_ip, up_ip) == 0 && listen_port == up_port) {
                fprintf(stderr, "magic_dns_upstreams must not point at magic_dns_listen (%s)\n",
                        cfg->magic_dns_upstreams[ui]);
                return -1;
            }
        }
    }

    if (cfg->status_interval_ms == 0) {
        fprintf(stderr, "status_interval_ms must be > 0\n");
        return -1;
    }

    if (cfg->peer_protocol_major > UINT16_MAX) {
        fprintf(stderr, "Invalid peer_protocol_major: %u\n", cfg->peer_protocol_major);
        return -1;
    }

    for (i = 0; i < cfg->bootstrap_count; i++) {
        if (strncmp(cfg->bootstrap_peers[i], "ws://", 5) == 0 ||
            strncmp(cfg->bootstrap_peers[i], "wss://", 6) == 0) {
            const char *wp = cfg->bootstrap_peers[i] +
                             (cfg->bootstrap_peers[i][2] == 's' ? 6 : 5);
            if (!*wp || strpbrk(cfg->bootstrap_peers[i], " \t\r\n") != NULL) {
                fprintf(stderr, "Invalid WebSocket bootstrap peer: %s\n", cfg->bootstrap_peers[i]);
                return -1;
            }
        } else if (!mesh_node_parse_bootstrap_endpoint(cfg->bootstrap_peers[i], NULL, 0, NULL)) {
            fprintf(stderr, "Invalid bootstrap peer: %s\n", cfg->bootstrap_peers[i]);
            return -1;
        }
    }

    for (i = 0; i < cfg->stun_count; i++) {
        if (strncmp(cfg->stun_servers[i], "stun:", 5) != 0) {
            fprintf(stderr, "Invalid stun server: %s\n", cfg->stun_servers[i]);
            return -1;
        }
        if (!mesh_node_parse_bootstrap_endpoint(cfg->stun_servers[i] + 5, NULL, 0, NULL)) {
            fprintf(stderr, "Invalid stun server: %s\n", cfg->stun_servers[i]);
            return -1;
        }
    }

    for (i = 0; i < cfg->route_rule_count; i++) {
        if (!mesh_node_parse_cidr(cfg->route_rules[i].dest_cidr) ||
            !mesh_node_parse_ipv4(cfg->route_rules[i].next_hop_virtual_ip) ||
            cfg->route_rules[i].flags != MESH_ROUTE_RULE_PINNED) {
            fprintf(stderr, "Invalid route rule: %s=%s,pin\n",
                    cfg->route_rules[i].dest_cidr,
                    cfg->route_rules[i].next_hop_virtual_ip);
            return -1;
        }
    }

    for (i = 0; i < cfg->local_egress_count; i++) {
        if (!mesh_node_parse_cidr(cfg->local_egress_cidrs[i])) {
            fprintf(stderr, "Invalid local_egress_cidrs entry: %s\n",
                    cfg->local_egress_cidrs[i]);
            return -1;
        }
    }

    for (i = 0; i < cfg->local_egress_allow_count; i++) {
        if (!mesh_node_parse_cidr(cfg->local_egress_allow_cidrs[i])) {
            fprintf(stderr, "Invalid local_egress_allow_cidrs entry: %s\n",
                    cfg->local_egress_allow_cidrs[i]);
            return -1;
        }
    }

    for (i = 0; i < cfg->magic_dns_record_count; i++) {
        if (!mesh_node_parse_dns_name(cfg->magic_dns_records[i].name) ||
            !mesh_node_parse_ipv4(cfg->magic_dns_records[i].virtual_ip)) {
            fprintf(stderr, "Invalid magic_dns_names entry: %s=%s\n",
                    cfg->magic_dns_records[i].name,
                    cfg->magic_dns_records[i].virtual_ip);
            return -1;
        }
    }

    for (i = 0; i < cfg->packet_policy_rule_count; i++) {
        const mesh_packet_policy_rule_t *rule = &cfg->packet_policy_rules[i];
        if (!mesh_node_parse_cidr(rule->src_cidr) ||
            !mesh_node_parse_cidr(rule->dst_cidr) ||
            (rule->directions & MESH_PACKET_POLICY_ANY) == 0 ||
            (rule->src_port_start == 0 && rule->src_port_end != 0) ||
            (rule->dst_port_start == 0 && rule->dst_port_end != 0) ||
            (rule->src_port_start != 0 && rule->src_port_start > rule->src_port_end) ||
            (rule->dst_port_start != 0 && rule->dst_port_start > rule->dst_port_end)) {
            fprintf(stderr, "Invalid packet_policy rule at index %d\n", i);
            return -1;
        }
    }

    for (i = 0; i < cfg->peer_allow_count; i++) {
        if (!mesh_node_parse_cidr(cfg->peer_allow_cidrs[i])) {
            fprintf(stderr, "Invalid peer_allow_cidrs entry: %s\n", cfg->peer_allow_cidrs[i]);
            return -1;
        }
    }

    for (i = 0; i < cfg->peer_allow_node_id_count; i++) {
        if (!mesh_node_parse_identity_secret_hex(cfg->peer_allow_node_ids[i])) {
            fprintf(stderr, "Invalid peer_allow_node_ids entry: %s\n", cfg->peer_allow_node_ids[i]);
            return -1;
        }
    }

    return 0;
}

void mesh_node_config_print(const mesh_node_config_t *cfg) {
    int i = 0;

    printf("node_name      : %s\n", cfg->node_name);
    printf("network_id     : %s\n", cfg->network_id);
    printf("magic_dns_domain: %s\n",
           cfg->magic_dns_domain[0] ? cfg->magic_dns_domain : "(unset)");
    printf("magic_dns_listen: %s\n",
           cfg->magic_dns_listen[0] ? cfg->magic_dns_listen : "(disabled)");
    printf("magic_dns_file  : %s\n",
           cfg->magic_dns_file[0] ? cfg->magic_dns_file : "(unset)");
    printf("magic_dns_role  : %s\n",
           cfg->magic_dns_role == MESH_NODE_DNS_ROLE_SECONDARY ? "secondary" : "primary");
    printf("magic_dns_api   : %s\n",
           cfg->magic_dns_api_listen[0] ? cfg->magic_dns_api_listen : "(disabled)");
    for (int pi = 0; pi < cfg->magic_dns_primary_count; pi++) {
        printf("  primary       : %s\n", cfg->magic_dns_primaries[pi]);
    }
    for (int ui = 0; ui < cfg->magic_dns_upstream_count; ui++) {
        printf("  upstream      : %s\n", cfg->magic_dns_upstreams[ui]);
    }
    printf("virtual_ip     : %s/%u\n", cfg->virtual_ip, cfg->virtual_prefix);
    printf("advertise_ip   : %s\n", cfg->advertise_ip[0] ? cfg->advertise_ip : "(unset)");
    printf("identity       : %s\n",
           cfg->identity_private_key_file[0]
               ? "private-key-file"
               : (cfg->identity_secret_hex[0] ? "inline-dev" : "(ephemeral)"));
    printf("management     : %s\n",
           mesh_node_config_management_enabled(cfg) ? "shared-node" : "disabled");
    printf("node_execution : %s\n",
           cfg->mgmt_execution_grant_issuer_key_file[0] != '\0'
               ? "enabled"
               : "disabled");
    printf("network_control: %s\n",
           mesh_node_config_network_control_enabled(cfg)
               ? "flowmq-mtls-loopback"
               : "disabled");
    if (mesh_node_config_network_control_enabled(cfg)) {
        printf("network_control_port: %d\n", cfg->network_control_port);
        printf("network_control_identity_policy_generation: %llu\n",
               (unsigned long long)
                   cfg->network_control_identity_policy_generation);
        printf("network_control_capacity: networks=%zu operations=%zu channels=%zu retained=%zu\n",
               cfg->network_control_network_capacity,
               cfg->network_control_operation_capacity,
               cfg->network_control_channel_capacity,
               cfg->network_control_channel_max_retained_bytes);
    }
    if (mesh_node_config_management_enabled(cfg)) {
        printf("mgmt_epoch     : %llu\n",
               (unsigned long long)cfg->mgmt_first_record_epoch);
    }
    printf("listen_port    : %d\n", cfg->listen_port);
    printf("ice_enabled    : %s\n", cfg->ice_enabled ? "true" : "false");
    printf("stream_enabled : %s\n", cfg->stream_enabled ? "true" : "false");
    printf("ice_loopback   : %s\n", cfg->ice_allow_loopback ? "true" : "false");
    printf("status_file    : %s\n", cfg->status_file[0] ? cfg->status_file : "(unset)");
    printf("pid_file       : %s\n", cfg->pid_file[0] ? cfg->pid_file : "(unset)");
    printf("status_interval: %u ms\n", cfg->status_interval_ms);
    printf("bootstrap_peers: %d\n", cfg->bootstrap_count);

    for (i = 0; i < cfg->bootstrap_count; i++) {
        printf("  - %s\n", cfg->bootstrap_peers[i]);
    }

    printf("stun_servers   : %d\n", cfg->stun_count);
    for (i = 0; i < cfg->stun_count; i++) {
        printf("  - %s\n", cfg->stun_servers[i]);
    }

    printf("route_rules    : %d\n", cfg->route_rule_count);
    for (i = 0; i < cfg->route_rule_count; i++) {
        printf("  - %s=%s,pin\n",
               cfg->route_rules[i].dest_cidr,
               cfg->route_rules[i].next_hop_virtual_ip);
    }

    printf("local_egress_cidrs: %d\n", cfg->local_egress_count);
    for (i = 0; i < cfg->local_egress_count; i++) {
        printf("  - %s\n", cfg->local_egress_cidrs[i]);
    }

    printf("local_egress_allow_cidrs: %d\n", cfg->local_egress_allow_count);
    for (i = 0; i < cfg->local_egress_allow_count; i++) {
        printf("  - %s\n", cfg->local_egress_allow_cidrs[i]);
    }

    printf("magic_dns_names: %d\n", cfg->magic_dns_record_count);
    for (i = 0; i < cfg->magic_dns_record_count; i++) {
        printf("  - %s=%s\n",
               cfg->magic_dns_records[i].name,
               cfg->magic_dns_records[i].virtual_ip);
    }

    printf("packet_policy: %d\n", cfg->packet_policy_rule_count);
    for (i = 0; i < cfg->packet_policy_rule_count; i++) {
        const mesh_packet_policy_rule_t *rule = &cfg->packet_policy_rules[i];
        printf("  - %s,dir=%u,src=%s,dst=%s,proto=%u,sport=%u-%u,dport=%u-%u\n",
               rule->allow ? "allow" : "deny",
               rule->directions,
               rule->src_cidr,
               rule->dst_cidr,
               (unsigned int)rule->ip_proto,
               (unsigned int)rule->src_port_start,
               (unsigned int)rule->src_port_end,
               (unsigned int)rule->dst_port_start,
               (unsigned int)rule->dst_port_end);
    }

    printf("peer_allow_cidrs: %d\n", cfg->peer_allow_count);
    for (i = 0; i < cfg->peer_allow_count; i++) {
        printf("  - %s\n", cfg->peer_allow_cidrs[i]);
    }

    printf("peer_allow_node_ids: %d\n", cfg->peer_allow_node_id_count);
    for (i = 0; i < cfg->peer_allow_node_id_count; i++) {
        printf("  - %s\n", cfg->peer_allow_node_ids[i]);
    }

    if (cfg->peer_protocol_major > 0) {
        printf("peer_protocol_major: %u\n", cfg->peer_protocol_major);
    } else {
        printf("peer_protocol_major: any\n");
    }
}

static int mesh_dns_zone_normalize_name(const char *src, char *dst, size_t dst_cap) {
    size_t len;

    if (!src || !dst || dst_cap < 2u) {
        return 0;
    }
    len = strlen(src);
    while (len > 0u && src[len - 1u] == '.') {
        len--;
    }
    if (len == 0u || len >= dst_cap) {
        return 0;
    }
    for (size_t i = 0u; i < len; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[len] = '\0';
    return mesh_node_parse_dns_name(dst);
}

void mesh_dns_zone_config_init(mesh_dns_zone_config_t *zone) {
    if (!zone) {
        return;
    }
    memset(zone, 0, sizeof(*zone));
}

int mesh_dns_zone_config_set_record(mesh_dns_zone_config_t *zone,
                                    const char *name,
                                    const char *virtual_ip) {
    char norm[64];

    if (!zone || !name || !virtual_ip) {
        return -1;
    }
    if (!mesh_dns_zone_normalize_name(name, norm, sizeof(norm)) ||
        !mesh_node_parse_ipv4(virtual_ip)) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        if (strcmp(zone->name_storage[i], norm) == 0) {
            snprintf(zone->ip_storage[i], sizeof(zone->ip_storage[i]), "%s", virtual_ip);
            zone->records[i].name = zone->name_storage[i];
            zone->records[i].virtual_ip = zone->ip_storage[i];
            return 0;
        }
    }
    if (zone->record_count >= MESH_NODE_MAX_MAGIC_DNS_RECORDS) {
        return -1;
    }
    snprintf(zone->name_storage[zone->record_count],
             sizeof(zone->name_storage[zone->record_count]), "%s", norm);
    snprintf(zone->ip_storage[zone->record_count],
             sizeof(zone->ip_storage[zone->record_count]), "%s", virtual_ip);
    zone->records[zone->record_count].name = zone->name_storage[zone->record_count];
    zone->records[zone->record_count].virtual_ip = zone->ip_storage[zone->record_count];
    zone->record_count++;
    return 0;
}

int mesh_dns_zone_config_remove_record(mesh_dns_zone_config_t *zone,
                                       const char *name) {
    char norm[64];

    if (!zone || !name) {
        return -1;
    }
    if (!mesh_dns_zone_normalize_name(name, norm, sizeof(norm))) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        if (strcmp(zone->name_storage[i], norm) == 0) {
            for (int j = i; j + 1 < zone->record_count; j++) {
                memcpy(zone->name_storage[j], zone->name_storage[j + 1],
                       sizeof(zone->name_storage[j]));
                memcpy(zone->ip_storage[j], zone->ip_storage[j + 1],
                       sizeof(zone->ip_storage[j]));
                zone->records[j].name = zone->name_storage[j];
                zone->records[j].virtual_ip = zone->ip_storage[j];
            }
            zone->record_count--;
            zone->name_storage[zone->record_count][0] = '\0';
            zone->ip_storage[zone->record_count][0] = '\0';
            zone->records[zone->record_count].name = NULL;
            zone->records[zone->record_count].virtual_ip = NULL;
            return 0;
        }
    }
    return -1;
}

int mesh_dns_zone_config_validate(const mesh_dns_zone_config_t *zone) {
    if (!zone || zone->record_count < 0 ||
        zone->record_count > MESH_NODE_MAX_MAGIC_DNS_RECORDS) {
        return -1;
    }
    if (zone->domain[0] != '\0' && !mesh_node_parse_dns_name(zone->domain)) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        if (!mesh_node_parse_dns_name(zone->name_storage[i]) ||
            !mesh_node_parse_ipv4(zone->ip_storage[i])) {
            return -1;
        }
        for (int j = i + 1; j < zone->record_count; j++) {
            if (strcmp(zone->name_storage[i], zone->name_storage[j]) == 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int mesh_dns_zone_add_kv(mesh_dns_zone_config_t *zone, const char *value) {
    char tmp[128];
    char norm[64];
    char *sep;
    char *name;
    char *ip;

    if (!zone || !value || strlen(value) >= sizeof(tmp)) {
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s", value);
    sep = strchr(tmp, '=');
    if (!sep) {
        return -1;
    }
    *sep = '\0';
    name = mesh_node_trim(tmp);
    ip = mesh_node_trim(sep + 1);
    if (!mesh_dns_zone_normalize_name(name, norm, sizeof(norm)) ||
        !mesh_node_parse_ipv4(ip)) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        if (strcmp(zone->name_storage[i], norm) == 0) {
            fprintf(stderr, "Duplicate MagicDNS record in zone file: %s\n", norm);
            return -1;
        }
    }
    return mesh_dns_zone_config_set_record(zone, norm, ip);
}

void mesh_dns_zone_config_copy(mesh_dns_zone_config_t *dst,
                               const mesh_dns_zone_config_t *src) {
    if (!dst || !src || dst == src) {
        return;
    }
    memcpy(dst, src, sizeof(*dst));
    for (int i = 0; i < MESH_NODE_MAX_MAGIC_DNS_RECORDS; i++) {
        if (i < dst->record_count) {
            dst->records[i].name = dst->name_storage[i];
            dst->records[i].virtual_ip = dst->ip_storage[i];
        } else {
            dst->records[i].name = NULL;
            dst->records[i].virtual_ip = NULL;
        }
    }
}

int mesh_dns_zone_config_same_content(const mesh_dns_zone_config_t *a,
                                      const mesh_dns_zone_config_t *b) {
    if (!a || !b || a->record_count != b->record_count ||
        strcmp(a->domain, b->domain) != 0) {
        return 0;
    }
    for (int i = 0; i < a->record_count; i++) {
        if (strcmp(a->name_storage[i], b->name_storage[i]) != 0 ||
            strcmp(a->ip_storage[i], b->ip_storage[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

int mesh_dns_zone_config_parse(mesh_dns_zone_config_t *zone,
                               const char *text, size_t len) {
    size_t pos = 0u;
    int in_records = 0;

    if (!zone || (!text && len > 0u) || len > MESH_DNS_ZONE_TEXT_MAX * 4u) {
        return -1;
    }
    mesh_dns_zone_config_init(zone);
    while (pos < len) {
        char line[512];
        size_t line_len = 0u;
        char *comment;
        char *content;

        while (pos < len && text[pos] != '\n') {
            if (text[pos] == '\0' || line_len + 1u >= sizeof(line)) {
                return -1;
            }
            line[line_len++] = text[pos++];
        }
        if (pos < len) {
            pos++; /* skip '\n' */
        }
        line[line_len] = '\0';
        comment = strchr(line, '#');
        if (comment) {
            *comment = '\0';
        }
        content = mesh_node_trim(line);
        if (*content == '\0') {
            continue;
        }
        if (in_records && content[0] == '-') {
            char *value = mesh_node_strip_quotes(mesh_node_trim(content + 1));
            if (*value != '\0' && mesh_dns_zone_add_kv(zone, value) != 0) {
                return -1;
            }
            continue;
        }
        in_records = 0;
        {
            char *colon = strchr(content, ':');
            char *key;
            char *value;
            if (!colon) {
                return -1;
            }
            *colon = '\0';
            key = mesh_node_trim(content);
            value = mesh_node_strip_quotes(mesh_node_trim(colon + 1));
            if (strcmp(key, "domain") == 0 || strcmp(key, "magic_dns_domain") == 0) {
                char norm_dom[64];
                if (*value != '\0') {
                    if (!mesh_dns_zone_normalize_name(value, norm_dom, sizeof(norm_dom))) {
                        return -1;
                    }
                    snprintf(zone->domain, sizeof(zone->domain), "%s", norm_dom);
                } else {
                    zone->domain[0] = '\0';
                }
            } else if (strcmp(key, "serial") == 0) {
                if (!mesh_node_parse_u64(value, &zone->serial)) {
                    return -1;
                }
            } else if (strcmp(key, "records") == 0 || strcmp(key, "magic_dns_names") == 0) {
                in_records = 1;
                if (*value != '\0' && strcmp(value, "[]") != 0) {
                    if (mesh_dns_zone_add_kv(zone, value) != 0) {
                        return -1;
                    }
                }
            } else {
                fprintf(stderr, "Unknown key in MagicDNS zone: %s\n", key);
                return -1;
            }
        }
    }
    return mesh_dns_zone_config_validate(zone);
}

int mesh_dns_zone_config_load(mesh_dns_zone_config_t *zone, const char *path) {
    FILE *fp = NULL;
    char *text = NULL;
    size_t cap = MESH_DNS_ZONE_TEXT_MAX * 4u;
    size_t len;
    int rc;

    if (!zone || !path || path[0] == '\0') {
        return -1;
    }
    mesh_dns_zone_config_init(zone);
    fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    text = (char *)malloc(cap + 1u);
    if (!text) {
        fclose(fp);
        return -1;
    }
    len = fread(text, 1u, cap + 1u, fp);
    if (ferror(fp) || len > cap) {
        /* Oversized zone files are rejected instead of silently truncated. */
        free(text);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    rc = mesh_dns_zone_config_parse(zone, text, len);
    free(text);
    return rc;
}

int mesh_dns_zone_config_format(const mesh_dns_zone_config_t *zone,
                                char *out, size_t cap, size_t *out_len) {
    size_t pos = 0u;
    int n;

    if (!zone || !out || cap == 0u || mesh_dns_zone_config_validate(zone) != 0) {
        return -1;
    }
#define MESH_DNS_ZONE_EMIT(...)                                              \
    do {                                                                     \
        n = snprintf(out + pos, cap - pos, __VA_ARGS__);                     \
        if (n < 0 || (size_t)n >= cap - pos) {                               \
            out[0] = '\0';                                                   \
            return -1;                                                       \
        }                                                                    \
        pos += (size_t)n;                                                    \
    } while (0)
    if (zone->domain[0] != '\0') {
        MESH_DNS_ZONE_EMIT("domain: %s\n", zone->domain);
    }
    MESH_DNS_ZONE_EMIT("serial: %llu\n", (unsigned long long)zone->serial);
    if (zone->record_count == 0) {
        MESH_DNS_ZONE_EMIT("records: []\n");
    } else {
        MESH_DNS_ZONE_EMIT("records:\n");
        for (int i = 0; i < zone->record_count; i++) {
            MESH_DNS_ZONE_EMIT("  - %s=%s\n", zone->name_storage[i], zone->ip_storage[i]);
        }
    }
#undef MESH_DNS_ZONE_EMIT
    if (out_len) {
        *out_len = pos;
    }
    return 0;
}

int mesh_dns_zone_config_save(const mesh_dns_zone_config_t *zone, const char *path) {
    char tmp_path[320];
    char text[MESH_DNS_ZONE_TEXT_MAX];
    size_t text_len = 0u;
    FILE *fp = NULL;

    if (!zone || !path || path[0] == '\0' ||
        mesh_dns_zone_config_format(zone, text, sizeof(text), &text_len) != 0) {
        return -1;
    }
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path) >= (int)sizeof(tmp_path)) {
        return -1;
    }
    fp = fopen(tmp_path, "wb");
    if (!fp) {
        return -1;
    }
    if (fwrite(text, 1u, text_len, fp) != text_len) {
        fclose(fp);
        remove(tmp_path);
        return -1;
    }
    if (fflush(fp) != 0 || fclose(fp) != 0) {
        remove(tmp_path);
        return -1;
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING)) {
        remove(tmp_path);
        return -1;
    }
#else
    if (rename(tmp_path, path) != 0) {
        remove(tmp_path);
        return -1;
    }
#endif
    return 0;
}

int mesh_dns_zone_config_resolve(const mesh_dns_zone_config_t *zone,
                                 const char *name,
                                 char *ip_out,
                                 size_t ip_cap) {
    char query[128];

    if (!zone || !name || !ip_out || ip_cap < 16u) {
        return -1;
    }
    if (!mesh_dns_zone_normalize_name(name, query, sizeof(query))) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        const char *rec = zone->name_storage[i];
        char fqdn[160];
        if (strcmp(query, rec) == 0) {
            snprintf(ip_out, ip_cap, "%s", zone->ip_storage[i]);
            return 0;
        }
        if (zone->domain[0] != '\0') {
            if (!strchr(rec, '.')) {
                snprintf(fqdn, sizeof(fqdn), "%s.%s", rec, zone->domain);
                if (strcmp(query, fqdn) == 0) {
                    snprintf(ip_out, ip_cap, "%s", zone->ip_storage[i]);
                    return 0;
                }
            }
            if (!strchr(query, '.')) {
                snprintf(fqdn, sizeof(fqdn), "%s.%s", query, zone->domain);
                if (strcmp(fqdn, rec) == 0) {
                    snprintf(ip_out, ip_cap, "%s", zone->ip_storage[i]);
                    return 0;
                }
            }
        }
    }
    return -1;
}

int mesh_dns_zone_config_reverse(const mesh_dns_zone_config_t *zone,
                                 const char *virtual_ip,
                                 char *fqdn_out,
                                 size_t fqdn_cap) {
    if (!zone || !virtual_ip || !fqdn_out || fqdn_cap < 2u ||
        !mesh_node_parse_ipv4(virtual_ip)) {
        return -1;
    }
    for (int i = 0; i < zone->record_count; i++) {
        if (strcmp(zone->ip_storage[i], virtual_ip) == 0) {
            if (zone->domain[0] != '\0' && !strchr(zone->name_storage[i], '.')) {
                if (snprintf(fqdn_out, fqdn_cap, "%s.%s",
                             zone->name_storage[i], zone->domain) >= (int)fqdn_cap) {
                    return -1;
                }
            } else {
                if (snprintf(fqdn_out, fqdn_cap, "%s",
                             zone->name_storage[i]) >= (int)fqdn_cap) {
                    return -1;
                }
            }
            return 0;
        }
    }
    return -1;
}
