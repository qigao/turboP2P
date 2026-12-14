#include <turbo_mesh.h>
#include <p2p.h>
#include <threads/threads.h>
#include <http_client/http.h>
#include <core/tlog.h>
#include <native_io.h>
#include <stdbool.h>
#include "mesh_config.h"
#include "mesh_runtime_health.h"
#include "mesh_pki.h"
#include "mesh_auth.h"
#include "mesh_netmap.h"
#include "mesh_mgmt_crypto.h"
#include "meshctl_product.h"
#include <crypto/symmetric.h>
#include <file/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>

#define MESH_SNAPSHOT_VERSION 1

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define MESHD_CTL_RPC_ADDR_DEFAULT "127.0.0.1:7878"
#define MESHD_CTL_RPC_PORT_DEFAULT 7878
#define MESHD_CTL_RPC_TIMEOUT_MS 5000
#define MESHD_CTL_RPC_MAX_RESPONSE_SIZE (1024u * 1024u)
#define MESHD_CTL_RPC_MAX_HEADER_SIZE (32u * 1024u)
#define MESHD_CTL_RPC_URL_MAX 512u
#define MESHD_CTL_RPC_TOKEN_HEADER_MAX 256u

#define MESHCTL_MAX_COMMAND 256
#define MESHCTL_COMMAND_QUEUE_SIZE 16
typedef mesh_node_config_t meshctl_config_t;
#define meshctl_config_init mesh_node_config_init
#define meshctl_config_load mesh_node_config_load
#define meshctl_config_validate mesh_node_config_validate
#define meshctl_print_config mesh_node_config_print

typedef struct {
    sync_mutex_t mutex;
    char commands[MESHCTL_COMMAND_QUEUE_SIZE][MESHCTL_MAX_COMMAND];
    int head;
    int tail;
    int count;
    int stop;
} meshctl_command_queue_t;

static volatile int g_running = 1;
static mesh_network_t *g_mesh = NULL;
static meshctl_config_t g_config;
static meshctl_command_queue_t g_command_queue;
static unsigned int g_ping_seq = 0;
static unsigned int g_last_ping_seq = 0;
static uint64_t g_last_ping_sent_ms = 0;
static char g_last_ping_target[16];

static void meshctl_bytes_to_hex(const uint8_t *bytes, size_t len, char *out, size_t out_len) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0;

    if (!out || out_len == 0) {
        return;
    }

    if (!bytes || out_len < (len * 2 + 1)) {
        out[0] = '\0';
        return;
    }

    for (i = 0; i < len; i++) {
        out[i * 2] = hex[(bytes[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[bytes[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int meshctl_parse_bool_arg(const char *value, int *out) {
    if (!value || !out) {
        return -1;
    }

    if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0) {
        *out = 1;
        return 0;
    }

    if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0) {
        *out = 0;
        return 0;
    }

    return -1;
}

static int meshctl_parse_host_port(const char *value, char *host, size_t host_size, uint16_t *port) {
    char copy[160] = {0};
    char *colon = NULL;
    char *port_end = NULL;
    const char *normalized_host = NULL;
    size_t host_len = 0;
    size_t value_len = 0;
    unsigned long parsed_port = 0;

    if (!value || !host || !port || host_size == 0) {
        return -1;
    }
    host[0] = '\0';
    *port = 0;

    value_len = strlen(value);
    if (value_len == 0 || value_len >= sizeof(copy)) {
        return -1;
    }
    memcpy(copy, value, value_len + 1);
    colon = strrchr(copy, ':');
    if (!colon) {
        return -1;
    }

    *colon = '\0';
    if (copy[0] == '\0') {
        normalized_host = "127.0.0.1";
    } else {
        normalized_host = copy;
    }
    host_len = strlen(normalized_host);
    if (host_len >= host_size) {
        return -1;
    }

    parsed_port = strtoul(colon + 1, &port_end, 10);
    if (port_end == colon + 1 || *port_end != '\0' ||
        parsed_port == 0 || parsed_port > 65535) {
        return -1;
    }

    memcpy(host, normalized_host, host_len + 1);
    *port = (uint16_t)parsed_port;
    return 0;
}

static int meshctl_build_rpc_node_addr(const char *node,
                                       char *out,
                                       size_t out_size) {
    char normalized_host[128] = {0};
    char candidate[160] = {0};
    uint16_t port = 0;
    int written = 0;

    if (!node || node[0] == '\0' || node[0] == ':' || !out || out_size == 0) {
        return -1;
    }
    out[0] = '\0';

    if (strchr(node, ':')) {
        written = snprintf(candidate, sizeof(candidate), "%s", node);
    } else {
        written = snprintf(candidate,
                           sizeof(candidate),
                           "%s:%u",
                           node,
                           MESHD_CTL_RPC_PORT_DEFAULT);
    }
    if (written < 0 || (size_t)written >= sizeof(candidate) ||
        meshctl_parse_host_port(candidate,
                                normalized_host,
                                sizeof(normalized_host),
                                &port) != 0 ||
        normalized_host[0] == '\0') {
        return -1;
    }

    written = snprintf(out, out_size, "%s:%u", normalized_host, port);
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static int meshctl_build_rpc_resolve_path(const char *node_id,
                                          char *out,
                                          size_t out_size) {
    static const char PREFIX[] = "/v1/node/resolve/";
    size_t index = 0;
    int written = 0;

    if (!node_id || !out || out_size == 0 ||
        strlen(node_id) != 64u) {
        if (out && out_size > 0) {
            out[0] = '\0';
        }
        return -1;
    }
    out[0] = '\0';
    for (index = 0; index < 64u; index++) {
        if (!((node_id[index] >= '0' && node_id[index] <= '9') ||
              (node_id[index] >= 'a' && node_id[index] <= 'f'))) {
            return -1;
        }
    }
    written = snprintf(out, out_size, "%s%s", PREFIX, node_id);
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static int meshctl_rpc_is_task_model_response(const char *body) {
    return body && strstr(body, "\"task\":") && strstr(body, "\"ok\":") && strstr(body, "\"task\":{\"id\":");
}

static void meshctl_rpc_extract_json_field(const char *json, const char *prefix, char *out, size_t out_size) {
    const char *start = NULL;
    const char *value_start = NULL;
    const char *value_end = NULL;
    size_t value_len = 0;

    if (!json || !prefix || !out || out_size == 0) {
        if (out && out_size > 0) {
            out[0] = '\0';
        }
        return;
    }

    out[0] = '\0';
    start = strstr(json, prefix);
    if (!start) {
        return;
    }

    value_start = start + strlen(prefix);
    if (*value_start == '"') {
        value_start++;
        value_end = strchr(value_start, '"');
    } else {
        value_end = value_start;
        while (*value_end != '\0' && *value_end != ',' && *value_end != '}') {
            value_end++;
        }
    }

    if (!value_start || !value_end || value_end <= value_start) {
        return;
    }

    value_len = (size_t)(value_end - value_start);
    if (value_len >= out_size) {
        value_len = out_size - 1;
    }

    memcpy(out, value_start, value_len);
    out[value_len] = '\0';
}

static void meshctl_rpc_print_task_response(const char *body) {
    char task_id[64] = {0};
    char task_type[128] = {0};
    char task_layer[64] = {0};
    char task_impact[32] = {0};
    char task_safe_to_retry[8] = {0};
    char ok_flag[8] = {0};
    const char *control_scope = "unknown";

    meshctl_rpc_extract_json_field(body, "\"ok\":", ok_flag, sizeof(ok_flag));
    meshctl_rpc_extract_json_field(body, "\"id\":\"", task_id, sizeof(task_id));
    meshctl_rpc_extract_json_field(body, "\"type\":\"", task_type, sizeof(task_type));
    meshctl_rpc_extract_json_field(body, "\"target_layer\":\"", task_layer, sizeof(task_layer));
    meshctl_rpc_extract_json_field(body, "\"impact\":\"", task_impact, sizeof(task_impact));
    meshctl_rpc_extract_json_field(body, "\"safe_to_retry\":", task_safe_to_retry, sizeof(task_safe_to_retry));

    if (strcmp(task_layer, "mesh_data_plane") == 0) {
        control_scope = "mesh_data_plane (read/report only, safer)";
    } else if (strcmp(task_layer, "node_control") == 0) {
        control_scope = "node_control (mutating control, privileged)";
    }

    if (ok_flag[0] != '\0') {
        printf("ok=%s task=%s layer=%s impact=%s retry=%s id=%s\n",
               ok_flag[0] == 't' ? "true" : ok_flag,
               task_type[0] ? task_type : "unknown",
               task_layer[0] ? task_layer : "unknown",
               task_impact[0] ? task_impact : "unknown",
               task_safe_to_retry[0] ? task_safe_to_retry : "unknown",
               task_id[0] ? task_id : "unknown");
        printf("scope=%s\n", control_scope);
        if (strncmp(ok_flag, "true", 4) == 0) {
            const char *result = strstr(body, "\"result\":");
            if (result) {
                printf("result=%s\n", result + strlen("\"result\":"));
            }
        } else {
            const char *error = strstr(body, "\"error\":");
            if (error) {
                printf("error=%s\n", error + strlen("\"error\":"));
            }
        }
        return;
    }

    printf("%s\n", body);
}

static int meshctl_rpc_token_is_valid(const char *token) {
    size_t token_len = 0u;

    if (!token || token[0] == '\0') {
        return 1;
    }
    token_len = strlen(token);
    return token_len <= MESHD_CTL_RPC_TOKEN_HEADER_MAX - sizeof("X-Meshd-Token: ") &&
           strchr(token, '\r') == NULL && strchr(token, '\n') == NULL;
}

static native_io_backend_kind meshctl_default_io_backend(void) {
#if defined(_WIN32)
    return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
    return NATIVE_IO_BACKEND_KQUEUE;
#else
    return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int meshctl_rpc_method(const char *method, chttp_method *out_method) {
    if (!method || !out_method) {
        return -1;
    }
    if (strcmp(method, "GET") == 0) {
        *out_method = CHTTP_METHOD_GET;
        return 0;
    }
    if (strcmp(method, "POST") == 0) {
        *out_method = CHTTP_METHOD_POST;
        return 0;
    }
    return -1;
}

static int meshctl_rpc_send(const char *addr, const char *path, const char *method, const char *token, int print_raw) {
    chttp_client_config cfg;
    chttp_client client = {0};
    chttp_options opts;
    chttp_response response = {0};
    chttp_error err = {0};
    chttp_method http_method = CHTTP_METHOD_GET;
    chttp_header headers[1];
    size_t header_count = 0u;
    char host[128] = {0};
    uint16_t port = 0;
    char conn_uri[192] = {0};
    char authority[160] = {0};
    int written = 0;
    int rc = 0;
    int result = 1;

    if (!addr || !path || !method) {
        fprintf(stderr, "RPC call missing arguments\n");
        return 1;
    }

    if (meshctl_parse_host_port(addr, host, sizeof(host), &port) != 0) {
        fprintf(stderr, "Invalid --rpc-address format: %s\n", addr);
        return 1;
    }
    if (path[0] != '/' || meshctl_rpc_method(method, &http_method) != 0) {
        fprintf(stderr, "Invalid RPC method or path\n");
        return 1;
    }
    if (!meshctl_rpc_token_is_valid(token)) {
        fprintf(stderr, "Invalid RPC token: too long or contains a line break\n");
        return 1;
    }

    if (token && token[0] != '\0') {
        headers[0].name = "X-Meshd-Token";
        headers[0].value = token;
        header_count = 1u;
    }

    written = snprintf(conn_uri, sizeof(conn_uri), "tcp://%s:%u", host, (unsigned)port);
    if (written < 0 || (size_t)written >= sizeof(conn_uri)) {
        fprintf(stderr, "RPC URL exceeds the configured limit\n");
        return 1;
    }
    written = snprintf(authority, sizeof(authority), "%s:%u", host, (unsigned)port);
    if (written < 0 || (size_t)written >= sizeof(authority)) {
        fprintf(stderr, "RPC authority exceeds the configured limit\n");
        return 1;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.network.backend = meshctl_default_io_backend();
    cfg.network.connection_capacity = 2u;
    cfg.network.command_capacity = 16u;
    cfg.network.request_capacity = 16u;
    cfg.network.completion_batch_capacity = 16u;
    cfg.network.event_capacity = 32u;
    cfg.network.receive_buffer_bytes = 16384u;
    cfg.network.max_send_bytes = 65536u;
    cfg.network.connect_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.network.read_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.network.write_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.request_capacity = 2u;
    cfg.max_start_line_bytes = 4096u;
    cfg.max_header_count = 64u;
    cfg.max_header_bytes = MESHD_CTL_RPC_MAX_HEADER_SIZE;
    cfg.max_request_body_bytes = 65536u;
    cfg.max_response_body_bytes = MESHD_CTL_RPC_MAX_RESPONSE_SIZE;
    cfg.max_informational_responses = 4u;

    if (chttp_client_init(&client, &cfg) != SALTS_OK) {
        fprintf(stderr, "Failed to create RPC HTTP client\n");
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.connection_uri = conn_uri;
    opts.authority = authority;
    opts.target = path;
    opts.headers = header_count > 0u ? headers : NULL;
    opts.header_count = header_count;
    opts.timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    opts.protocol = CHTTP_HTTP_1_1;

    if (http_method == CHTTP_METHOD_GET) {
        rc = chttp_get(&client, &opts, &response, &err);
    } else {
        rc = chttp_post(&client, &opts, &response, &err);
    }
    if (rc != SALTS_OK) {
        fprintf(stderr, "RPC request failed for %s:%u: status=%d stage=%s\n",
                host, (unsigned)port, err.status != 0 ? err.status : rc,
                err.stage ? err.stage : "transport");
        goto cleanup;
    }

    if (response.body && response.body_size > 0u) {
        char *body_cstr = (char *)malloc(response.body_size + 1u);
        if (!body_cstr) {
            fprintf(stderr, "RPC response copy allocation failed\n");
            goto cleanup;
        }
        memcpy(body_cstr, response.body, response.body_size);
        body_cstr[response.body_size] = '\0';
        if (print_raw) {
            fwrite(body_cstr, 1u, response.body_size, stdout);
            fputc('\n', stdout);
        } else if (meshctl_rpc_is_task_model_response(body_cstr)) {
            meshctl_rpc_print_task_response(body_cstr);
        } else {
            fwrite(body_cstr, 1u, response.body_size, stdout);
            fputc('\n', stdout);
        }
        free(body_cstr);
    } else if (response.header_count > 0u) {
        for (size_t i = 0u; i < response.header_count; ++i) {
            printf("%s: %s\n",
                   response.headers[i].name ? response.headers[i].name : "",
                   response.headers[i].value ? response.headers[i].value : "");
        }
    }
    result = 0;

cleanup:
    chttp_response_destroy(&response);
    (void)chttp_client_destroy(&client, 1000u);
    return result;
}

static int meshctl_config_add_bootstrap(meshctl_config_t *cfg, const char *value) {
    if (!cfg || !value || cfg->bootstrap_count >= MESH_NODE_MAX_BOOTSTRAP_PEERS) {
        return -1;
    }

    strncpy(cfg->bootstrap_storage[cfg->bootstrap_count],
            value,
            sizeof(cfg->bootstrap_storage[cfg->bootstrap_count]) - 1);
    cfg->bootstrap_peers[cfg->bootstrap_count] = cfg->bootstrap_storage[cfg->bootstrap_count];
    cfg->bootstrap_count++;
    return 0;
}

static int meshctl_config_add_stun(meshctl_config_t *cfg, const char *value) {
    if (!cfg || !value || cfg->stun_count >= MESH_NODE_MAX_STUN_SERVERS) {
        return -1;
    }

    strncpy(cfg->stun_storage[cfg->stun_count],
            value,
            sizeof(cfg->stun_storage[cfg->stun_count]) - 1);
    cfg->stun_servers[cfg->stun_count] = cfg->stun_storage[cfg->stun_count];
    cfg->stun_count++;
    return 0;
}

static int meshctl_write_init_config(FILE *fp,
                                     const meshctl_config_t *cfg,
                                     const char *node_id_hex) {
    int i = 0;

    if (!fp || !cfg || !node_id_hex) {
        return -1;
    }

    fprintf(fp, "# generated by meshctl init\n");
    fprintf(fp, "# node_id: %s\n", node_id_hex);
    fprintf(fp, "# keep identity_secret_hex private\n");
    fprintf(fp, "node_name: %s\n", cfg->node_name);
    fprintf(fp, "network_id: %s\n", cfg->network_id);
    if (cfg->magic_dns_domain[0]) {
        fprintf(fp, "magic_dns_domain: %s\n", cfg->magic_dns_domain);
    } else {
        fprintf(fp, "# magic_dns_domain: %s.mesh\n", cfg->network_id);
    }
    if (cfg->magic_dns_listen[0]) {
        fprintf(fp, "magic_dns_listen: %s\n", cfg->magic_dns_listen);
    } else {
        fprintf(fp, "# magic_dns_listen: 127.0.0.55:53\n");
    }
    if (cfg->magic_dns_file[0]) {
        fprintf(fp, "magic_dns_file: %s\n", cfg->magic_dns_file);
    } else {
        fprintf(fp, "# magic_dns_file: mesh-dns.yaml\n");
        fprintf(fp, "# magic_dns_names:\n");
        fprintf(fp, "#   - %s=%s\n", cfg->node_name, cfg->virtual_ip);
    }
    if (cfg->magic_dns_role == MESH_NODE_DNS_ROLE_SECONDARY) {
        fprintf(fp, "magic_dns_role: secondary\n");
        fprintf(fp, "magic_dns_primaries:\n");
        for (i = 0; i < cfg->magic_dns_primary_count; i++) {
            fprintf(fp, "  - %s\n", cfg->magic_dns_primaries[i]);
        }
    } else {
        fprintf(fp, "# magic_dns_role: primary   # or secondary + magic_dns_primaries\n");
    }
    if (cfg->magic_dns_api_listen[0]) {
        fprintf(fp, "magic_dns_api_listen: %s\n", cfg->magic_dns_api_listen);
    }
    if (cfg->magic_dns_auto_register) {
        fprintf(fp, "magic_dns_auto_register: true\n");
    }
    if (cfg->magic_dns_upstream_count > 0) {
        fprintf(fp, "magic_dns_upstreams:\n");
        for (i = 0; i < cfg->magic_dns_upstream_count; i++) {
            fprintf(fp, "  - %s\n", cfg->magic_dns_upstreams[i]);
        }
    } else {
        fprintf(fp, "# magic_dns_api_listen: %s:18446\n", cfg->virtual_ip);
    }
    fprintf(fp, "virtual_ip: %s\n", cfg->virtual_ip);
    if (cfg->advertise_ip[0]) {
        fprintf(fp, "advertise_ip: %s\n", cfg->advertise_ip);
    }
    fprintf(fp, "virtual_prefix: %u\n", cfg->virtual_prefix);
    fprintf(fp, "identity_secret_hex: %s\n", cfg->identity_secret_hex);
    fprintf(fp, "listen_port: %d\n", cfg->listen_port);
    fprintf(fp, "ice_enabled: %s\n", cfg->ice_enabled ? "true" : "false");
    fprintf(fp, "stream_enabled: %s\n", cfg->stream_enabled ? "true" : "false");
    if (cfg->ice_allow_loopback) {
        fprintf(fp, "ice_allow_loopback: true\n");
    }

    if (cfg->bootstrap_count > 0) {
        fprintf(fp, "bootstrap_peers:\n");
        for (i = 0; i < cfg->bootstrap_count; i++) {
            fprintf(fp, "  - %s\n", cfg->bootstrap_peers[i]);
        }
    } else {
        fprintf(fp, "bootstrap_peers: []\n");
    }

    if (cfg->stun_count > 0) {
        fprintf(fp, "stun_servers:\n");
        for (i = 0; i < cfg->stun_count; i++) {
            fprintf(fp, "  - %s\n", cfg->stun_servers[i]);
        }
    } else {
        fprintf(fp, "stun_servers: []\n");
    }

    fprintf(fp, "# route_rules:\n");
    fprintf(fp, "#   - 10.42.0.3/32=10.42.0.1,pin\n");
    fprintf(fp, "# local_egress_cidrs:\n");
    fprintf(fp, "#   - 192.168.50.0/24\n");
    fprintf(fp, "# local_egress_allow_cidrs:\n");
    fprintf(fp, "#   - 10.42.0.0/16\n");
    fprintf(fp, "# packet_policy:\n");
    fprintf(fp, "#   - allow,out,src=%s/32,dst=10.42.0.1/32,proto=tcp,dport=443\n",
            cfg->virtual_ip);
    fprintf(fp, "#   - deny,out,dst=0.0.0.0/0\n");
    fprintf(fp, "# peer_allow_cidrs:\n");
    fprintf(fp, "#   - 10.42.0.1/32\n");
    fprintf(fp, "# peer_allow_node_ids:\n");
    fprintf(fp, "#   - %s\n", node_id_hex);
    fprintf(fp, "# peer_protocol_major: %d\n", MESH_PROTOCOL_MAJOR);
    return 0;
}

static int meshctl_path_exists(const char *path) {
    FILE *fp = NULL;

    if (!path || !*path) {
        return 0;
    }

    fp = fopen(path, "rb");
    if (!fp) {
        return 0;
    }

    fclose(fp);
    return 1;
}

static char *trim(char *s) {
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

static int parse_ipv4(const char *ip) {
    unsigned int a = 0;
    unsigned int b = 0;
    unsigned int c = 0;
    unsigned int d = 0;

    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return 0;
    }

    return a <= 255 && b <= 255 && c <= 255 && d <= 255;
}

static uint64_t meshctl_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static uint32_t parse_ipv4_be(const char *ip) {
    unsigned int a = 0;
    unsigned int b = 0;
    unsigned int c = 0;
    unsigned int d = 0;

    if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
        return 0;
    }

    return (uint32_t)((a & 0xffU) << 24) |
           (uint32_t)((b & 0xffU) << 16) |
           (uint32_t)((c & 0xffU) << 8) |
           (uint32_t)(d & 0xffU);
}

static void format_ipv4_be(uint32_t ip, char *buf, size_t buf_len) {
    snprintf(buf, buf_len, "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xffU),
             (unsigned)((ip >> 16) & 0xffU),
             (unsigned)((ip >> 8) & 0xffU),
             (unsigned)(ip & 0xffU));
}

static void meshctl_print_json_string(const char *value) {
    const unsigned char *p = (const unsigned char *)(value ? value : "");

    putchar('"');
    while (*p) {
        switch (*p) {
            case '\\':
                fputs("\\\\", stdout);
                break;
            case '"':
                fputs("\\\"", stdout);
                break;
            case '\b':
                fputs("\\b", stdout);
                break;
            case '\f':
                fputs("\\f", stdout);
                break;
            case '\n':
                fputs("\\n", stdout);
                break;
            case '\r':
                fputs("\\r", stdout);
                break;
            case '\t':
                fputs("\\t", stdout);
                break;
            default:
                if (*p < 0x20) {
                    printf("\\u%04x", (unsigned int)*p);
                } else {
                    putchar((int)*p);
                }
                break;
        }
        p++;
    }
    putchar('"');
}

static int meshctl_args_want_json(const char *args) {
    return args && (*args != '\0') &&
           (strcmp(args, "json") == 0 || strcmp(args, "--json") == 0 || strcmp(args, "-j") == 0);
}

static const char *meshctl_peer_state(int is_connected) {
    return is_connected ? "connected" : "disconnected";
}

static void meshctl_build_vip_dht_key(char *buf, size_t buf_len) {
    snprintf(buf, buf_len, "mesh:%s:ip:%s", g_config.network_id, g_config.virtual_ip);
}

static int meshctl_build_reverse_dht_key(char *buf, size_t buf_len) {
    if (!g_config.advertise_ip[0]) {
        return 0;
    }

    snprintf(buf, buf_len, "mesh:%s:peer:%s:%d",
             g_config.network_id, g_config.advertise_ip, g_config.listen_port);
    return 1;
}

static void meshctl_build_routes_dht_key(char *buf, size_t buf_len) {
    snprintf(buf, buf_len, "mesh:%s:routes:%s",
             g_config.network_id, g_config.virtual_ip);
}

static void meshctl_print_dht_known_entry_json(mesh_network_t *mesh,
                                               const char *label,
                                               const char *key) {
    char value[1024] = {0};
    size_t value_len = sizeof(value);
    int found = 0;

    printf("{\"label\":");
    meshctl_print_json_string(label);
    printf(",\"key\":");
    meshctl_print_json_string(key ? key : "");

    if (key && mesh_get_cached_dht_value(mesh, key, value, &value_len) == MESH_OK) {
        found = 1;
    }

    printf(",\"present\":%s", found ? "true" : "false");
    printf(",\"value\":");
    meshctl_print_json_string(found ? value : "");
    printf("}");
}

static void meshctl_print_dht_json_fields(mesh_network_t *mesh) {
    mesh_stats_t stats;
    char vip_key[128];
    char reverse_key[128];
    char routes_key[128];
    int emitted = 0;

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }

    meshctl_build_vip_dht_key(vip_key, sizeof(vip_key));
    meshctl_build_routes_dht_key(routes_key, sizeof(routes_key));

    printf("\"dht\":{\"entry_count\":%u,\"known_entries\":[", stats.dht_entries);
    meshctl_print_dht_known_entry_json(mesh, "virtual_ip", vip_key);
    emitted = 1;

    if (meshctl_build_reverse_dht_key(reverse_key, sizeof(reverse_key))) {
        if (emitted) {
            putchar(',');
        }
        meshctl_print_dht_known_entry_json(mesh, "reverse_peer", reverse_key);
        emitted = 1;
    }

    if (emitted) {
        putchar(',');
    }
    meshctl_print_dht_known_entry_json(mesh, "routes", routes_key);
    printf("]}");
}

static void meshctl_print_dht_json(mesh_network_t *mesh) {
    printf("{");
    meshctl_print_dht_json_fields(mesh);
    printf("}\n");
}

static void meshctl_print_dht(mesh_network_t *mesh) {
    mesh_stats_t stats;
    char vip_key[128];
    char reverse_key[128];
    char routes_key[128];
    char value[1024];
    size_t value_len = 0;

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }

    printf("[dht] entries=%u\n", stats.dht_entries);

    meshctl_build_vip_dht_key(vip_key, sizeof(vip_key));
    value_len = sizeof(value);
    if (mesh_get_cached_dht_value(mesh, vip_key, value, &value_len) == MESH_OK) {
        printf("[dht] virtual_ip key=%s value=%s\n", vip_key, value);
    } else {
        printf("[dht] virtual_ip key=%s value=(missing)\n", vip_key);
    }

    if (meshctl_build_reverse_dht_key(reverse_key, sizeof(reverse_key))) {
        value_len = sizeof(value);
        if (mesh_get_cached_dht_value(mesh, reverse_key, value, &value_len) == MESH_OK) {
            printf("[dht] reverse_peer key=%s value=%s\n", reverse_key, value);
        } else {
            printf("[dht] reverse_peer key=%s value=(missing)\n", reverse_key);
        }
    }

    meshctl_build_routes_dht_key(routes_key, sizeof(routes_key));
    value_len = sizeof(value);
    if (mesh_get_cached_dht_value(mesh, routes_key, value, &value_len) == MESH_OK) {
        printf("[dht] routes key=%s value=%s\n", routes_key, value[0] ? value : "(empty)");
    } else {
        printf("[dht] routes key=%s value=(missing)\n", routes_key);
    }
}

static int meshctl_get_health(mesh_network_t *mesh, mesh_runtime_health_t *health) {
    if (mesh_runtime_health_eval(mesh, g_config.bootstrap_count, health) != 0) {
        fprintf(stderr, "Failed to evaluate mesh health\n");
        return -1;
    }

    return 0;
}

static void meshctl_print_health_json_fields(mesh_network_t *mesh) {
    mesh_runtime_health_t health;

    if (meshctl_get_health(mesh, &health) != 0) {
        printf("\"health\":{\"state\":\"unhealthy\",\"reason\":\"no_connected_path\","
               "\"summary\":\"health unavailable\",\"path_mode\":\"isolated\","
               "\"signals\":{\"bootstrap_configured\":false,"
               "\"bootstrap_reconnect_pending\":false,"
               "\"has_direct_peer\":false,\"has_relay_path\":false,"
               "\"has_any_path\":false,\"ice_enabled\":false,"
               "\"ice_progressing\":false,\"ice_failed\":false}}");
        return;
    }

    printf("\"health\":{\"state\":");
    meshctl_print_json_string(mesh_runtime_health_state_string(health.state));
    printf(",\"reason\":");
    meshctl_print_json_string(mesh_runtime_health_reason_string(health.reason));
    printf(",\"summary\":");
    meshctl_print_json_string(mesh_runtime_health_summary(&health));
    printf(",\"path_mode\":");
    meshctl_print_json_string(mesh_path_mode_string(health.path_mode));
    printf(",\"signals\":{\"bootstrap_configured\":%s,"
           "\"bootstrap_reconnect_pending\":%s,"
           "\"has_direct_peer\":%s,\"has_relay_path\":%s,"
           "\"has_any_path\":%s,\"ice_enabled\":%s,"
           "\"ice_progressing\":%s,\"ice_failed\":%s}}",
           health.bootstrap_configured ? "true" : "false",
           health.bootstrap_reconnect_pending ? "true" : "false",
           health.has_direct_peer ? "true" : "false",
           health.has_relay_path ? "true" : "false",
           health.has_any_path ? "true" : "false",
           health.ice_enabled ? "true" : "false",
           health.ice_progressing ? "true" : "false",
           health.ice_failed ? "true" : "false");
}

static void meshctl_print_health(mesh_network_t *mesh) {
    mesh_runtime_health_t health;

    if (meshctl_get_health(mesh, &health) != 0) {
        printf("[health] state=unhealthy reason=no_connected_path "
               "path_mode=isolated direct=false relay=false any_path=false "
               "bootstrap_configured=false bootstrap_pending=false "
               "ice_enabled=false ice_progressing=false ice_failed=false "
               "summary=health unavailable\n");
        return;
    }

    printf("[health] state=%s reason=%s path_mode=%s "
           "direct=%s relay=%s any_path=%s "
           "bootstrap_configured=%s bootstrap_pending=%s "
           "ice_enabled=%s ice_progressing=%s ice_failed=%s "
           "summary=%s\n",
           mesh_runtime_health_state_string(health.state),
           mesh_runtime_health_reason_string(health.reason),
           mesh_path_mode_string(health.path_mode),
           health.has_direct_peer ? "true" : "false",
           health.has_relay_path ? "true" : "false",
           health.has_any_path ? "true" : "false",
           health.bootstrap_configured ? "true" : "false",
           health.bootstrap_reconnect_pending ? "true" : "false",
           health.ice_enabled ? "true" : "false",
           health.ice_progressing ? "true" : "false",
           health.ice_failed ? "true" : "false",
           mesh_runtime_health_summary(&health));
}

static void meshctl_print_diag_json_fields(mesh_network_t *mesh) {
    mesh_diag_info_t diag;

    if (mesh_get_diag_info(mesh, &diag) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh diagnostics\n");
        return;
    }

    printf("\"diagnostics\":{\"path_mode\":");
    meshctl_print_json_string(mesh_path_mode_string(diag.path_mode));
    printf(",\"direct_peer_count\":%u,\"relay_route_count\":%u,"
           "\"connected_relay_route_count\":%u,"
           "\"bootstrap_connect_attempts\":%u,\"bootstrap_retry_rounds\":%u,"
           "\"bootstrap_reconnect_scheduled\":%u,"
           "\"bootstrap_reconnect_pending\":%s,"
           "\"reconnect_poll_count\":%u,"
           "\"direct_connect_attempts\":%u,\"direct_connect_started\":%u,"
           "\"peer_connect_events\":%u,\"peer_disconnect_events\":%u,"
           "\"control_plane_refreshes\":%u,\"last_reconnect_reason\":",
           diag.direct_peer_count,
           diag.relay_route_count,
           diag.connected_relay_route_count,
           diag.bootstrap_connect_attempts,
           diag.bootstrap_retry_rounds,
           diag.bootstrap_reconnect_scheduled,
           diag.bootstrap_reconnect_pending ? "true" : "false",
           diag.reconnect_poll_count,
           diag.direct_connect_attempts,
           diag.direct_connect_started,
           diag.peer_connect_events,
           diag.peer_disconnect_events,
           diag.control_plane_refreshes);
    meshctl_print_json_string(diag.last_reconnect_reason);
    printf(",\"last_direct_attempt_endpoint\":");
    meshctl_print_json_string(diag.last_direct_attempt_endpoint);
    printf(",\"last_active_relay_next_hop\":{\"virtual_ip\":");
    meshctl_print_json_string(diag.last_active_relay_next_hop_virtual_ip);
    printf(",\"real_endpoint\":");
    meshctl_print_json_string(diag.last_active_relay_next_hop_real_ip);
    printf("},\"ice\":{\"enabled\":%s,\"peer_count\":%u,\"connected_peer_count\":%u,"
           "\"auth_tx\":%u,\"auth_rx\":%u,\"candidate_tx\":%u,\"candidate_rx\":%u,"
           "\"eoc_tx\":%u,\"eoc_rx\":%u,\"checks_started\":%u,"
           "\"last_check_local_candidates\":%u,\"last_check_remote_candidates\":%u,"
           "\"last_state\":",
           diag.ice_enabled ? "true" : "false",
           diag.ice_peer_count,
           diag.ice_connected_peer_count,
           diag.ice_auth_messages_tx,
           diag.ice_auth_messages_rx,
           diag.ice_candidate_messages_tx,
           diag.ice_candidate_messages_rx,
           diag.ice_end_of_candidates_tx,
           diag.ice_end_of_candidates_rx,
           diag.ice_checks_started,
           diag.ice_last_check_local_candidate_count,
           diag.ice_last_check_remote_candidate_count);
    meshctl_print_json_string(diag.last_ice_state);
    printf(",\"last_selected_local_endpoint\":");
    meshctl_print_json_string(diag.last_ice_selected_local_endpoint);
    printf(",\"last_selected_remote_endpoint\":");
    meshctl_print_json_string(diag.last_ice_selected_remote_endpoint);
    printf("}}");
}

static void meshctl_print_control_plane_json(mesh_network_t *mesh,
                                             const mesh_stats_t *stats,
                                             int direct_peers,
                                             int relay_routes,
                                             int route_policy,
                                             int peer_admission,
                                             int peer_identity_admission,
                                             unsigned int peer_protocol_major_policy) {
    printf("\"control_plane\":{\"summary\":{\"direct_peers\":%d,\"relay_routes\":%d,"
           "\"route_policy\":%d,\"peer_admission\":%d,\"peer_identity_admission\":%d,"
           "\"peer_protocol_major_policy\":%u,\"peer_count\":%u,"
           "\"tx_packets\":%llu,\"rx_packets\":%llu,\"tx_bytes\":%llu,"
           "\"rx_bytes\":%llu,\"dht_entries\":%u},",
           direct_peers > 0 ? direct_peers : 0,
           relay_routes > 0 ? relay_routes : 0,
           route_policy > 0 ? route_policy : 0,
           peer_admission > 0 ? peer_admission : 0,
           peer_identity_admission > 0 ? peer_identity_admission : 0,
           peer_protocol_major_policy,
           stats->peer_count,
           (unsigned long long)stats->packets_tx,
           (unsigned long long)stats->packets_rx,
           (unsigned long long)stats->bytes_tx,
           (unsigned long long)stats->bytes_rx,
           stats->dht_entries);
    meshctl_print_dht_json_fields(mesh);
    printf(",");
    meshctl_print_health_json_fields(mesh);
    printf(",");
    meshctl_print_diag_json_fields(mesh);
    printf("}");
}

static void meshctl_print_diag_text(mesh_network_t *mesh) {
    mesh_diag_info_t diag;

    if (mesh_get_diag_info(mesh, &diag) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh diagnostics\n");
        return;
    }

    printf("[diag] path_mode=%s direct=%u relay=%u relay_connected=%u "
           "bootstrap_connects=%u bootstrap_retries=%u bootstrap_scheduled=%u "
           "bootstrap_pending=%s reconnect_poll=%u direct_attempts=%u direct_started=%u "
           "peer_connected=%u peer_disconnected=%u control_refreshes=%u "
           "last_reconnect_reason=%s last_direct_endpoint=%s "
           "last_relay_vip=%s last_relay_real=%s "
           "ice_enabled=%s ice_peers=%u ice_connected=%u "
           "ice_auth_tx=%u ice_auth_rx=%u ice_candidate_tx=%u ice_candidate_rx=%u "
           "ice_eoc_tx=%u ice_eoc_rx=%u ice_checks_started=%u "
           "ice_last_check_local=%u ice_last_check_remote=%u "
           "ice_state=%s ice_local=%s ice_remote=%s\n",
           mesh_path_mode_string(diag.path_mode),
           diag.direct_peer_count,
           diag.relay_route_count,
           diag.connected_relay_route_count,
           diag.bootstrap_connect_attempts,
           diag.bootstrap_retry_rounds,
           diag.bootstrap_reconnect_scheduled,
           diag.bootstrap_reconnect_pending ? "true" : "false",
           diag.reconnect_poll_count,
           diag.direct_connect_attempts,
           diag.direct_connect_started,
           diag.peer_connect_events,
           diag.peer_disconnect_events,
           diag.control_plane_refreshes,
           diag.last_reconnect_reason[0] ? diag.last_reconnect_reason : "(none)",
           diag.last_direct_attempt_endpoint[0] ? diag.last_direct_attempt_endpoint : "(none)",
           diag.last_active_relay_next_hop_virtual_ip[0] ? diag.last_active_relay_next_hop_virtual_ip : "(none)",
           diag.last_active_relay_next_hop_real_ip[0] ? diag.last_active_relay_next_hop_real_ip : "(none)",
           diag.ice_enabled ? "true" : "false",
           diag.ice_peer_count,
           diag.ice_connected_peer_count,
           diag.ice_auth_messages_tx,
           diag.ice_auth_messages_rx,
           diag.ice_candidate_messages_tx,
           diag.ice_candidate_messages_rx,
           diag.ice_end_of_candidates_tx,
           diag.ice_end_of_candidates_rx,
           diag.ice_checks_started,
           diag.ice_last_check_local_candidate_count,
           diag.ice_last_check_remote_candidate_count,
           diag.last_ice_state[0] ? diag.last_ice_state : "(none)",
           diag.last_ice_selected_local_endpoint[0] ? diag.last_ice_selected_local_endpoint : "(none)",
           diag.last_ice_selected_remote_endpoint[0] ? diag.last_ice_selected_remote_endpoint : "(none)");
}

static void meshctl_print_status_json(mesh_network_t *mesh) {
    mesh_stats_t stats;
    char node_id[65] = {0};
    int direct_peers = mesh_get_peer_count(mesh);
    int relay_routes = mesh_get_route_count(mesh);
    int route_policy = mesh_get_route_rule_count(mesh);
    int peer_admission = mesh_get_peer_allow_count(mesh);
    int peer_identity_admission = mesh_get_peer_allow_node_id_count(mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(mesh);

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }
    if (mesh_get_node_id(mesh, node_id, sizeof(node_id)) != MESH_OK) {
        node_id[0] = '\0';
    }

    printf("{\"snapshot_version\":%d,\"node\":", MESH_SNAPSHOT_VERSION);
    meshctl_print_json_string(g_config.node_name);
    printf(",\"network_id\":");
    meshctl_print_json_string(g_config.network_id);
    printf(",\"virtual_ip\":");
    meshctl_print_json_string(g_config.virtual_ip);
    printf(",\"virtual_prefix\":%u", g_config.virtual_prefix);
    printf(",\"advertise_ip\":");
    meshctl_print_json_string(g_config.advertise_ip[0] ? g_config.advertise_ip : "");
    printf(",\"identity_configured\":%s",
           g_config.identity_secret_hex[0] ? "true" : "false");
    printf(",\"node_id\":");
    meshctl_print_json_string(node_id);
    printf(",\"listen_port\":%d", g_config.listen_port);
    printf(",\"protocol_major\":%u", (unsigned int)MESH_PROTOCOL_MAJOR);
    printf(",\"protocol_minor\":%u", (unsigned int)MESH_PROTOCOL_MINOR);
    printf(",\"bootstrap_peers\":%d", g_config.bootstrap_count);
    printf(",\"direct_peers\":%d", direct_peers > 0 ? direct_peers : 0);
    printf(",\"relay_routes\":%d", relay_routes > 0 ? relay_routes : 0);
    printf(",\"route_policy\":%d", route_policy > 0 ? route_policy : 0);
    printf(",\"peer_admission\":%d", peer_admission > 0 ? peer_admission : 0);
    printf(",\"peer_identity_admission\":%d", peer_identity_admission > 0 ? peer_identity_admission : 0);
    printf(",\"peer_protocol_major_policy\":%u", peer_protocol_major_policy);
    printf(",");
    meshctl_print_health_json_fields(mesh);
    printf(",\"stats\":{\"peer_count\":%u,\"tx_packets\":%llu,\"rx_packets\":%llu,"
           "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"dht_entries\":%u},",
           stats.peer_count,
           (unsigned long long)stats.packets_tx,
           (unsigned long long)stats.packets_rx,
           (unsigned long long)stats.bytes_tx,
           (unsigned long long)stats.bytes_rx,
           stats.dht_entries);
    meshctl_print_dht_json_fields(mesh);
    printf(",");
    meshctl_print_diag_json_fields(mesh);
    printf(",");
    meshctl_print_control_plane_json(mesh, &stats, direct_peers, relay_routes, route_policy,
                                     peer_admission, peer_identity_admission,
                                     peer_protocol_major_policy);
    printf("}\n");
}

static void meshctl_print_status(mesh_network_t *mesh) {
    mesh_stats_t stats;
    mesh_diag_info_t diag;
    mesh_runtime_health_t health;
    int route_policy = mesh_get_route_rule_count(mesh);
    int peer_admission = mesh_get_peer_allow_count(mesh);
    int peer_identity_admission = mesh_get_peer_allow_node_id_count(mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(mesh);

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }
    if (mesh_get_diag_info(mesh, &diag) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh diagnostics\n");
        return;
    }
    if (meshctl_get_health(mesh, &health) != 0) {
        return;
    }

    printf("[status] node=%s vip=%s/%u peers=%u relay_routes=%u route_policy=%d peer_admission=%d "
           "peer_identity_admission=%d peer_protocol_major_policy=%u path_mode=%s "
           "health=%s reason=%s "
           "tx_packets=%llu rx_packets=%llu tx_bytes=%llu rx_bytes=%llu dht=%u\n",
           g_config.node_name,
           g_config.virtual_ip,
           g_config.virtual_prefix,
           stats.peer_count,
           diag.relay_route_count,
           route_policy,
           peer_admission,
           peer_identity_admission,
           peer_protocol_major_policy,
           mesh_path_mode_string(diag.path_mode),
           mesh_runtime_health_state_string(health.state),
           mesh_runtime_health_reason_string(health.reason),
           (unsigned long long)stats.packets_tx,
           (unsigned long long)stats.packets_rx,
           (unsigned long long)stats.bytes_tx,
           (unsigned long long)stats.bytes_rx,
           stats.dht_entries);
}

static void meshctl_print_peers_json(mesh_network_t *mesh) {
    int count = mesh_get_peer_count(mesh);
    int i = 0;
    int emitted = 0;

    printf("{\"direct_peers\":[");
    for (i = 0; i < count; i++) {
        mesh_peer_info_t info;

        if (mesh_get_peer_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"type\":\"direct\",\"virtual_ip\":", i);
        meshctl_print_json_string(info.virtual_ip);
        printf(",\"real_endpoint\":");
        meshctl_print_json_string(info.real_ip);
        printf(",\"node_id\":");
        meshctl_print_json_string(info.node_id);
        printf(",\"protocol_major\":%u,\"protocol_minor\":%u",
               (unsigned int)info.protocol_major,
               (unsigned int)info.protocol_minor);
        printf(",\"state\":\"%s\",\"is_connected\":%s,\"tx_bytes\":%llu,"
               "\"rx_bytes\":%llu,\"last_seen_ms\":%llu}",
               meshctl_peer_state(info.is_connected),
               info.is_connected ? "true" : "false",
               (unsigned long long)info.bytes_tx,
               (unsigned long long)info.bytes_rx,
               (unsigned long long)info.last_seen_ms);
    }
    printf("]}\n");
}

static void meshctl_print_peers(mesh_network_t *mesh) {
    int count = mesh_get_peer_count(mesh);
    int i = 0;

    if (count <= 0) {
        printf("[peers] no peers connected\n");
        return;
    }

    for (i = 0; i < count; i++) {
        mesh_peer_info_t info;
        if (mesh_get_peer_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        printf("[peer %d] type=direct vip=%s real=%s node_id=%s protocol=%u.%u state=%s tx=%llu rx=%llu last_seen_ms=%llu\n",
               i,
               info.virtual_ip,
               info.real_ip,
               info.node_id[0] ? info.node_id : "(unknown)",
               (unsigned int)info.protocol_major,
               (unsigned int)info.protocol_minor,
               info.is_connected ? "connected" : "disconnected",
               (unsigned long long)info.bytes_tx,
               (unsigned long long)info.bytes_rx,
               (unsigned long long)info.last_seen_ms);
    }
}

static void meshctl_print_routes_json(mesh_network_t *mesh) {
    int count = mesh_get_route_count(mesh);
    int i = 0;
    int emitted = 0;

    printf("{\"relay_routes\":[");
    for (i = 0; i < count; i++) {
        mesh_route_info_t info;

        if (mesh_get_route_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"type\":\"relay\",\"dest_ip\":", i);
        meshctl_print_json_string(info.dest_ip);
        printf(",\"dest_real_endpoint\":");
        meshctl_print_json_string(info.dest_real_ip);
        printf(",\"next_hop_virtual_ip\":");
        meshctl_print_json_string(info.next_hop_virtual_ip);
        printf(",\"next_hop_real_endpoint\":");
        meshctl_print_json_string(info.next_hop_real_ip);
        printf(",\"hop_count\":%u,\"state\":\"%s\",\"is_connected\":%s,"
               "\"last_update_ms\":%llu}",
               (unsigned int)info.hop_count,
               meshctl_peer_state(info.is_connected),
               info.is_connected ? "true" : "false",
               (unsigned long long)info.last_update_ms);
    }
    printf("]}\n");
}

static void meshctl_print_routes(mesh_network_t *mesh) {
    int count = mesh_get_route_count(mesh);
    int i = 0;

    if (count <= 0) {
        printf("[routes] no learned routes\n");
        return;
    }

    for (i = 0; i < count; i++) {
        mesh_route_info_t info;
        if (mesh_get_route_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        printf("[route %d] dest=%s dest_real=%s via=%s next_real=%s hops=%u state=%s last_update_ms=%llu\n",
               i,
               info.dest_ip,
               info.dest_real_ip,
               info.next_hop_virtual_ip,
               info.next_hop_real_ip,
               (unsigned)info.hop_count,
               info.is_connected ? "connected" : "disconnected",
               (unsigned long long)info.last_update_ms);
    }
}

static void meshctl_print_policy_json(mesh_network_t *mesh) {
    int count = mesh_get_route_rule_count(mesh);
    int i = 0;
    int emitted = 0;

    printf("{\"route_policy\":[");
    for (i = 0; i < count; i++) {
        mesh_route_rule_info_t info;

        if (mesh_get_route_rule_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"dest_cidr\":", i);
        meshctl_print_json_string(info.dest_cidr);
        printf(",\"next_hop_virtual_ip\":");
        meshctl_print_json_string(info.next_hop_virtual_ip);
        printf(",\"flags\":[");
        if (info.flags & MESH_ROUTE_RULE_PINNED) {
            meshctl_print_json_string("pin");
        }
        printf("]}");
    }
    printf("]}\n");
}

static void meshctl_print_policy(mesh_network_t *mesh) {
    int count = mesh_get_route_rule_count(mesh);
    int i = 0;

    if (count <= 0) {
        printf("[policy] no configured route policy\n");
        return;
    }

    for (i = 0; i < count; i++) {
        mesh_route_rule_info_t info;
        if (mesh_get_route_rule_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        printf("[policy %d] dest=%s via=%s flags=%s\n",
               i,
               info.dest_cidr,
               info.next_hop_virtual_ip,
               (info.flags & MESH_ROUTE_RULE_PINNED) ? "pin" : "none");
    }
}

static void meshctl_print_admission_json(mesh_network_t *mesh) {
    int count = mesh_get_peer_allow_count(mesh);
    int node_id_count = mesh_get_peer_allow_node_id_count(mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(mesh);
    int i = 0;
    int emitted = 0;

    printf("{\"peer_admission\":{\"cidrs\":[");
    for (i = 0; i < count; i++) {
        mesh_peer_allow_info_t info;

        if (mesh_get_peer_allow_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"cidr\":", i);
        meshctl_print_json_string(info.cidr);
        printf("}");
    }
    printf("],\"node_ids\":[");
    emitted = 0;
    for (i = 0; i < node_id_count; i++) {
        mesh_peer_allow_node_info_t info;

        if (mesh_get_peer_allow_node_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"node_id\":", i);
        meshctl_print_json_string(info.node_id);
        printf("}");
    }
    printf("],\"protocol_major\":%u}}\n", peer_protocol_major_policy);
}

static void meshctl_print_admission(mesh_network_t *mesh) {
    int count = mesh_get_peer_allow_count(mesh);
    int node_id_count = mesh_get_peer_allow_node_id_count(mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(mesh);
    int i = 0;

    if (count <= 0 && node_id_count <= 0 && peer_protocol_major_policy == 0) {
        printf("[admission] no configured peer allowlist\n");
        return;
    }

    for (i = 0; i < count; i++) {
        mesh_peer_allow_info_t info;
        if (mesh_get_peer_allow_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        printf("[admission %d] allow=%s\n", i, info.cidr);
    }

    for (i = 0; i < node_id_count; i++) {
        mesh_peer_allow_node_info_t info;
        if (mesh_get_peer_allow_node_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        printf("[admission node_id %d] allow=%s\n", i, info.node_id);
    }

    if (peer_protocol_major_policy > 0) {
        printf("[admission protocol] require_major=%u\n", peer_protocol_major_policy);
    } else {
        printf("[admission protocol] require_major=any\n");
    }
}

static void meshctl_print_dump_json(mesh_network_t *mesh) {
    mesh_stats_t stats;
    char node_id[65] = {0};
    int peer_count = mesh_get_peer_count(mesh);
    int route_count = mesh_get_route_count(mesh);
    int policy_count = mesh_get_route_rule_count(mesh);
    int admission_count = mesh_get_peer_allow_count(mesh);
    int identity_admission_count = mesh_get_peer_allow_node_id_count(mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(mesh);
    int i = 0;
    int emitted = 0;

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }
    if (mesh_get_node_id(mesh, node_id, sizeof(node_id)) != MESH_OK) {
        node_id[0] = '\0';
    }

    printf("{\"snapshot_version\":%d,\"node\":{", MESH_SNAPSHOT_VERSION);
    printf("\"name\":");
    meshctl_print_json_string(g_config.node_name);
    printf(",\"network_id\":");
    meshctl_print_json_string(g_config.network_id);
    printf(",\"virtual_ip\":");
    meshctl_print_json_string(g_config.virtual_ip);
    printf(",\"virtual_prefix\":%u", g_config.virtual_prefix);
    printf(",\"advertise_ip\":");
    meshctl_print_json_string(g_config.advertise_ip[0] ? g_config.advertise_ip : "");
    printf(",\"identity_configured\":%s",
           g_config.identity_secret_hex[0] ? "true" : "false");
    printf(",\"node_id\":");
    meshctl_print_json_string(node_id);
    printf(",\"listen_port\":%d", g_config.listen_port);
    printf(",\"protocol_major\":%u", (unsigned int)MESH_PROTOCOL_MAJOR);
    printf(",\"protocol_minor\":%u", (unsigned int)MESH_PROTOCOL_MINOR);
    printf(",\"bootstrap_peers\":[");
    for (i = 0; i < g_config.bootstrap_count; i++) {
        if (i > 0) {
            putchar(',');
        }
        meshctl_print_json_string(g_config.bootstrap_peers[i]);
    }
    printf("]},\"status\":{\"direct_peers\":%d,\"relay_routes\":%d,"
           "\"route_policy\":%d,\"peer_admission\":%d,\"tx_packets\":%llu,\"rx_packets\":%llu,\"tx_bytes\":%llu,"
           "\"rx_bytes\":%llu,\"dht_entries\":%u,\"peer_identity_admission\":%d,\"peer_protocol_major_policy\":%u},",
           peer_count > 0 ? peer_count : 0,
           route_count > 0 ? route_count : 0,
           policy_count > 0 ? policy_count : 0,
           admission_count > 0 ? admission_count : 0,
           (unsigned long long)stats.packets_tx,
           (unsigned long long)stats.packets_rx,
           (unsigned long long)stats.bytes_tx,
           (unsigned long long)stats.bytes_rx,
           stats.dht_entries,
           identity_admission_count > 0 ? identity_admission_count : 0,
           peer_protocol_major_policy);
    meshctl_print_dht_json_fields(mesh);
    printf(",");
    meshctl_print_health_json_fields(mesh);
    printf(",");
    meshctl_print_diag_json_fields(mesh);
    printf(",");
    meshctl_print_control_plane_json(mesh, &stats, peer_count, route_count, policy_count,
                                     admission_count, identity_admission_count,
                                     peer_protocol_major_policy);
    printf(",\"direct_peers\":[");

    for (i = 0; i < peer_count; i++) {
        mesh_peer_info_t info;

        if (mesh_get_peer_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"type\":\"direct\",\"virtual_ip\":", i);
        meshctl_print_json_string(info.virtual_ip);
        printf(",\"real_endpoint\":");
        meshctl_print_json_string(info.real_ip);
        printf(",\"node_id\":");
        meshctl_print_json_string(info.node_id);
        printf(",\"protocol_major\":%u,\"protocol_minor\":%u",
               (unsigned int)info.protocol_major,
               (unsigned int)info.protocol_minor);
        printf(",\"state\":\"%s\",\"is_connected\":%s,\"tx_bytes\":%llu,"
               "\"rx_bytes\":%llu,\"last_seen_ms\":%llu}",
               meshctl_peer_state(info.is_connected),
               info.is_connected ? "true" : "false",
               (unsigned long long)info.bytes_tx,
               (unsigned long long)info.bytes_rx,
               (unsigned long long)info.last_seen_ms);
    }

    printf("],\"relay_routes\":[");
    emitted = 0;
    for (i = 0; i < route_count; i++) {
        mesh_route_info_t info;

        if (mesh_get_route_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"type\":\"relay\",\"dest_ip\":", i);
        meshctl_print_json_string(info.dest_ip);
        printf(",\"dest_real_endpoint\":");
        meshctl_print_json_string(info.dest_real_ip);
        printf(",\"next_hop_virtual_ip\":");
        meshctl_print_json_string(info.next_hop_virtual_ip);
        printf(",\"next_hop_real_endpoint\":");
        meshctl_print_json_string(info.next_hop_real_ip);
        printf(",\"hop_count\":%u,\"state\":\"%s\",\"is_connected\":%s,"
               "\"last_update_ms\":%llu}",
               (unsigned int)info.hop_count,
               meshctl_peer_state(info.is_connected),
               info.is_connected ? "true" : "false",
               (unsigned long long)info.last_update_ms);
    }
    printf("],\"route_policy\":[");
    emitted = 0;
    for (i = 0; i < policy_count; i++) {
        mesh_route_rule_info_t info;

        if (mesh_get_route_rule_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"dest_cidr\":", i);
        meshctl_print_json_string(info.dest_cidr);
        printf(",\"next_hop_virtual_ip\":");
        meshctl_print_json_string(info.next_hop_virtual_ip);
        printf(",\"flags\":[");
        if (info.flags & MESH_ROUTE_RULE_PINNED) {
            meshctl_print_json_string("pin");
        }
        printf("]}");
    }
    printf("],\"peer_admission\":{\"cidrs\":[");
    emitted = 0;
    for (i = 0; i < admission_count; i++) {
        mesh_peer_allow_info_t info;

        if (mesh_get_peer_allow_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"cidr\":", i);
        meshctl_print_json_string(info.cidr);
        printf("}");
    }
    printf("],\"node_ids\":[");
    emitted = 0;
    for (i = 0; i < identity_admission_count; i++) {
        mesh_peer_allow_node_info_t info;

        if (mesh_get_peer_allow_node_info(mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            putchar(',');
        }
        emitted++;

        printf("{\"index\":%d,\"node_id\":", i);
        meshctl_print_json_string(info.node_id);
        printf("}");
    }
    printf("],\"protocol_major\":%u}}\n", peer_protocol_major_policy);
}

static void meshctl_print_dump(mesh_network_t *mesh) {
    mesh_stats_t stats;
    int peer_count = mesh_get_peer_count(mesh);
    int route_count = mesh_get_route_count(mesh);

    if (mesh_get_stats(mesh, &stats) != MESH_OK) {
        fprintf(stderr, "Failed to read mesh stats\n");
        return;
    }

    printf("[dump] node=%s network=%s vip=%s/%u advertise=%s listen=%d bootstrap=%d "
           "identity=%s "
           "direct_peers=%d relay_routes=%d route_policy=%d peer_admission=%d peer_identity_admission=%d peer_protocol_major_policy=%u tx_packets=%llu rx_packets=%llu "
           "tx_bytes=%llu rx_bytes=%llu dht=%u\n",
           g_config.node_name,
           g_config.network_id,
           g_config.virtual_ip,
           g_config.virtual_prefix,
           g_config.advertise_ip[0] ? g_config.advertise_ip : "(unset)",
           g_config.listen_port,
           g_config.bootstrap_count,
           g_config.identity_secret_hex[0] ? "configured" : "ephemeral",
           peer_count > 0 ? peer_count : 0,
           route_count > 0 ? route_count : 0,
           mesh_get_route_rule_count(mesh),
           mesh_get_peer_allow_count(mesh),
           mesh_get_peer_allow_node_id_count(mesh),
           mesh_get_peer_protocol_major(mesh),
           (unsigned long long)stats.packets_tx,
           (unsigned long long)stats.packets_rx,
           (unsigned long long)stats.bytes_tx,
           (unsigned long long)stats.bytes_rx,
           stats.dht_entries);
    meshctl_print_dht(mesh);
    meshctl_print_health(mesh);
    meshctl_print_diag_text(mesh);
    meshctl_print_peers(mesh);
    meshctl_print_routes(mesh);
    meshctl_print_policy(mesh);
    meshctl_print_admission(mesh);
}

static void meshctl_print_help(void) {
    printf("Commands:\n");
    printf("  status [json]     Show node statistics\n");
    printf("  health [json]     Show automation-friendly health state\n");
    printf("  dht [json]        Show cached mesh control-plane DHT entries\n");
    printf("  peers [json]      List direct peers\n");
    printf("  routes [json]     List learned relay routes\n");
    printf("  policy [json]     List configured route policy rules\n");
    printf("  admission [json]  List configured peer admission allowlist\n");
    printf("  dump [json]       Export status, peers, and routes together\n");
    printf("  diag [json]       Alias for dump\n");
    printf("  ping [virtual-ip] Send a test packet to a peer\n");
    printf("  help              Show this help\n");
    printf("  quit              Stop meshctl\n");
}

static int meshctl_build_ping_packet(const char *src_ip,
                                     const char *dst_ip,
                                     uint8_t *packet,
                                     size_t packet_len,
                                     size_t *out_len,
                                     int is_reply,
                                     unsigned int seq,
                                     uint64_t sent_ms) {
    char payload[96];
    size_t payload_len = 0;
    uint32_t src = parse_ipv4_be(src_ip);
    uint32_t dst = parse_ipv4_be(dst_ip);

    payload_len = (size_t)snprintf(payload, sizeof(payload),
                                   "%s:%u:%llu",
                                   is_reply ? "meshctl-pong" : "meshctl-ping",
                                   seq,
                                   (unsigned long long)sent_ms);
    if (payload_len >= sizeof(payload)) {
        return -1;
    }

    {
        size_t total_len = 20 + payload_len;

        if (!src || !dst || !packet || !out_len || packet_len < total_len) {
            return -1;
        }

        memset(packet, 0, total_len);
        packet[0] = 0x45;
        packet[2] = (uint8_t)((total_len >> 8) & 0xffU);
        packet[3] = (uint8_t)(total_len & 0xffU);
        packet[8] = 64;
        packet[9] = 253; /* Experimental protocol, enough for mesh routing tests. */
        packet[12] = (uint8_t)((src >> 24) & 0xffU);
        packet[13] = (uint8_t)((src >> 16) & 0xffU);
        packet[14] = (uint8_t)((src >> 8) & 0xffU);
        packet[15] = (uint8_t)(src & 0xffU);
        packet[16] = (uint8_t)((dst >> 24) & 0xffU);
        packet[17] = (uint8_t)((dst >> 16) & 0xffU);
        packet[18] = (uint8_t)((dst >> 8) & 0xffU);
        packet[19] = (uint8_t)(dst & 0xffU);
        memcpy(packet + 20, payload, payload_len);
        *out_len = total_len;
    }
    return 0;
}

static int meshctl_pick_ping_target(mesh_network_t *mesh, char *target, size_t target_len) {
    mesh_peer_info_t info;

    if (mesh_get_peer_count(mesh) <= 0) {
        return -1;
    }

    if (mesh_get_peer_info(mesh, 0, &info) != MESH_OK || !info.is_connected) {
        return -1;
    }

    strncpy(target, info.virtual_ip, target_len - 1);
    target[target_len - 1] = '\0';
    return 0;
}

static void meshctl_send_ping(mesh_network_t *mesh, const char *target_ip) {
    uint8_t packet[128];
    size_t packet_len = 0;
    int ret = 0;
    unsigned int seq = 0;
    uint64_t now_ms = 0;

    if (!target_ip || !parse_ipv4(target_ip)) {
        fprintf(stderr, "Invalid ping target: %s\n", target_ip ? target_ip : "(null)");
        return;
    }

    seq = ++g_ping_seq;
    now_ms = meshctl_now_ms();

    if (meshctl_build_ping_packet(g_config.virtual_ip, target_ip, packet, sizeof(packet),
                                  &packet_len, 0, seq, now_ms) != 0) {
        fprintf(stderr, "Failed to build ping packet\n");
        return;
    }

    ret = mesh_send_packet(mesh, packet, packet_len);
    if (ret != MESH_OK) {
        fprintf(stderr, "Ping send failed: %s\n", mesh_error_string((mesh_error_t)ret));
        return;
    }

    g_last_ping_seq = seq;
    g_last_ping_sent_ms = now_ms;
    strncpy(g_last_ping_target, target_ip, sizeof(g_last_ping_target) - 1);
    g_last_ping_target[sizeof(g_last_ping_target) - 1] = '\0';

    printf("[ping] seq=%u sent %zu bytes from %s to %s\n",
           seq, packet_len, g_config.virtual_ip, target_ip);
}

static void meshctl_handle_command(mesh_network_t *mesh, char *command) {
    char *args = NULL;

    command = trim(command);
    if (*command == '\0') {
        return;
    }

    args = strchr(command, ' ');
    if (args) {
        *args = '\0';
        args = trim(args + 1);
    }

    if (strcmp(command, "status") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_status_json(mesh);
        } else {
            meshctl_print_status(mesh);
        }
        return;
    }

    if (strcmp(command, "health") == 0) {
        if (meshctl_args_want_json(args)) {
            printf("{");
            meshctl_print_health_json_fields(mesh);
            printf("}\n");
        } else {
            meshctl_print_health(mesh);
        }
        return;
    }

    if (strcmp(command, "dht") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_dht_json(mesh);
        } else {
            meshctl_print_dht(mesh);
        }
        return;
    }

    if (strcmp(command, "peers") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_peers_json(mesh);
        } else {
            meshctl_print_peers(mesh);
        }
        return;
    }

    if (strcmp(command, "routes") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_routes_json(mesh);
        } else {
            meshctl_print_routes(mesh);
        }
        return;
    }

    if (strcmp(command, "policy") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_policy_json(mesh);
        } else {
            meshctl_print_policy(mesh);
        }
        return;
    }

    if (strcmp(command, "admission") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_admission_json(mesh);
        } else {
            meshctl_print_admission(mesh);
        }
        return;
    }

    if (strcmp(command, "dump") == 0 || strcmp(command, "diag") == 0) {
        if (meshctl_args_want_json(args)) {
            meshctl_print_dump_json(mesh);
        } else {
            meshctl_print_dump(mesh);
        }
        return;
    }

    if (strcmp(command, "help") == 0) {
        meshctl_print_help();
        return;
    }

    if (strcmp(command, "quit") == 0 || strcmp(command, "exit") == 0) {
        g_running = 0;
        return;
    }

    if (strcmp(command, "ping") == 0) {
        char target[16] = {0};

        if (args && *args) {
            strncpy(target, args, sizeof(target) - 1);
        } else if (meshctl_pick_ping_target(mesh, target, sizeof(target)) != 0) {
            fprintf(stderr, "No connected peer available for ping\n");
            return;
        }

        meshctl_send_ping(mesh, target);
        return;
    }

    fprintf(stderr, "Unknown command: %s\n", command);
    meshctl_print_help();
}

static void meshctl_command_queue_init(meshctl_command_queue_t *queue) {
    memset(queue, 0, sizeof(*queue));
    sync_mutex_init(&queue->mutex);
}

static void meshctl_command_queue_destroy(meshctl_command_queue_t *queue) {
    sync_mutex_destroy(&queue->mutex);
}

static int meshctl_command_queue_push(meshctl_command_queue_t *queue, const char *command) {
    int accepted = 0;

    sync_mutex_lock(&queue->mutex);
    if (queue->count < MESHCTL_COMMAND_QUEUE_SIZE && !queue->stop) {
        strncpy(queue->commands[queue->tail], command, MESHCTL_MAX_COMMAND - 1);
        queue->commands[queue->tail][MESHCTL_MAX_COMMAND - 1] = '\0';
        queue->tail = (queue->tail + 1) % MESHCTL_COMMAND_QUEUE_SIZE;
        queue->count++;
        accepted = 1;
    }
    sync_mutex_unlock(&queue->mutex);
    return accepted;
}

static int meshctl_command_queue_pop(meshctl_command_queue_t *queue, char *command, size_t command_len) {
    int has_command = 0;

    sync_mutex_lock(&queue->mutex);
    if (queue->count > 0) {
        strncpy(command, queue->commands[queue->head], command_len - 1);
        command[command_len - 1] = '\0';
        queue->commands[queue->head][0] = '\0';
        queue->head = (queue->head + 1) % MESHCTL_COMMAND_QUEUE_SIZE;
        queue->count--;
        has_command = 1;
    }
    sync_mutex_unlock(&queue->mutex);
    return has_command;
}

static int meshctl_command_queue_has_pending(meshctl_command_queue_t *queue) {
    int has_pending = 0;

    sync_mutex_lock(&queue->mutex);
    has_pending = queue->count > 0;
    sync_mutex_unlock(&queue->mutex);
    return has_pending;
}

static void meshctl_command_queue_stop(meshctl_command_queue_t *queue) {
    sync_mutex_lock(&queue->mutex);
    queue->stop = 1;
    sync_mutex_unlock(&queue->mutex);
}

static void meshctl_stdin_thread(void *arg) {
    meshctl_command_queue_t *queue = (meshctl_command_queue_t *)arg;
    char line[MESHCTL_MAX_COMMAND];

    while (g_running) {
        if (!fgets(line, sizeof(line), stdin)) {
            meshctl_command_queue_stop(queue);
            g_running = 0;
            break;
        }

        line[strcspn(line, "\r\n")] = '\0';
        if (!meshctl_command_queue_push(queue, line)) {
            fprintf(stderr, "Command dropped, queue is full\n");
        }

        if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0) {
            break;
        }
    }
}

static void on_peer_connected(mesh_peer_t *peer, void *user_data) {
    mesh_peer_info_t info;

    (void)user_data;

    if (!g_mesh) {
        return;
    }

    if (mesh_get_peer_handle_info(peer, &info) == MESH_OK) {
        printf("[event] peer connected: vip=%s real=%s\n", info.virtual_ip, info.real_ip);
    } else {
        printf("[event] peer connected\n");
    }
}

static void on_peer_disconnected(mesh_peer_t *peer, void *user_data) {
    (void)peer;
    (void)user_data;
    printf("[event] peer disconnected\n");
}

static void on_packet_received(const uint8_t *data, size_t len, void *user_data) {
    char src[16];
    char dst[16];
    char payload[64];
    char kind[16];
    size_t payload_len = 0;
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    unsigned int seq = 0;
    unsigned long long sent_ms = 0;
    uint8_t reply[128];
    size_t reply_len = 0;
    int send_ret = 0;
    uint64_t now_ms = meshctl_now_ms();

    (void)user_data;

    if (!data || len < 20) {
        printf("[packet] received short packet: %zu bytes\n", len);
        return;
    }

    src_ip = ((uint32_t)data[12] << 24) |
             ((uint32_t)data[13] << 16) |
             ((uint32_t)data[14] << 8) |
             (uint32_t)data[15];
    dst_ip = ((uint32_t)data[16] << 24) |
             ((uint32_t)data[17] << 16) |
             ((uint32_t)data[18] << 8) |
             (uint32_t)data[19];

    format_ipv4_be(src_ip, src, sizeof(src));
    format_ipv4_be(dst_ip, dst, sizeof(dst));

    payload_len = len > 20 ? len - 20 : 0;
    if (payload_len >= sizeof(payload)) {
        payload_len = sizeof(payload) - 1;
    }

    if (payload_len > 0) {
        memcpy(payload, data + 20, payload_len);
    }
    payload[payload_len] = '\0';

    if (sscanf(payload, "%15[^:]:%u:%llu", kind, &seq, &sent_ms) == 3) {
        if (strcmp(kind, "meshctl-ping") == 0) {
            printf("[ping] request seq=%u %s -> %s\n", seq, src, dst);

            if (meshctl_build_ping_packet(g_config.virtual_ip, src, reply, sizeof(reply),
                                          &reply_len, 1, seq, (uint64_t)sent_ms) == 0) {
                send_ret = mesh_send_packet(g_mesh, reply, reply_len);
                if (send_ret == MESH_OK) {
                    printf("[ping] reply seq=%u %s -> %s\n", seq, g_config.virtual_ip, src);
                } else {
                    fprintf(stderr, "Failed to send ping reply: %s\n",
                            mesh_error_string((mesh_error_t)send_ret));
                }
            }
            return;
        }

        if (strcmp(kind, "meshctl-pong") == 0) {
            printf("[ping] reply seq=%u from %s rtt=%llums\n",
                   seq, src, (unsigned long long)(now_ms - (uint64_t)sent_ms));
            return;
        }
    }

    printf("[packet] proto=%u %s -> %s payload=\"%s\"\n", (unsigned)data[9], src, dst, payload);
}

#ifdef _WIN32
static BOOL WINAPI meshctl_console_handler(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT || signal == CTRL_CLOSE_EVENT) {
        g_running = 0;
        return TRUE;
    }
    return FALSE;
}
#else
static void meshctl_signal_handler(int sig) {
    (void)sig;
    g_running = 0;
}
#endif

static void meshctl_init_signals(void) {
#ifdef _WIN32
    SetConsoleCtrlHandler(meshctl_console_handler, TRUE);
#else
    signal(SIGINT, meshctl_signal_handler);
    signal(SIGTERM, meshctl_signal_handler);
#endif
}

static void meshctl_init_logger(void) {
    tlog_config_t log_config = {0};
    tlog_t *logger = NULL;
    console_sink_opts_t console_opts = {0};

    log_config.min_level = SALTS_LOG_LEVEL_INFO;
    logger = tlog_create(&log_config);
    if (!logger) {
        return;
    }

    console_opts.output = stdout;
    console_opts.use_colors = 1;
    console_opts.pattern = "[{time}] [{level}] {message}";
    tlog_add_sink(logger, sink_console_create(&console_opts));
    tlog_set_default(logger);
}

static int meshctl_run_doctor(const char *config_path) {
    meshctl_config_t cfg;

    meshctl_config_init(&cfg);
    if (meshctl_config_load(&cfg, config_path) != 0) {
        return 1;
    }

    if (meshctl_config_validate(&cfg) != 0) {
        return 1;
    }

    printf("Config check passed\n");
    meshctl_print_config(&cfg);
    return 0;
}

static int meshctl_run_rpc(int argc, char **argv) {
    const char *addr = MESHD_CTL_RPC_ADDR_DEFAULT;
    const char *token = NULL;
    const char *action = NULL;
    const char *method = "GET";
    const char *path = NULL;
    const char *action_arg = NULL;
    char node_addr[160] = {0};
    char resolve_path[128] = {0};
    int raw_output = 0;
    int i = 0;
    int action_found = 0;
    int address_set = 0;

    for (i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "-a") == 0) && i + 1 < argc) {
            if (address_set) {
                fprintf(stderr, "Use only one of --node or --addr\n");
                return 1;
            }
            addr = argv[i + 1];
            address_set = 1;
            i++;
            continue;
        }

        if (strcmp(argv[i], "--node") == 0 && i + 1 < argc) {
            if (address_set) {
                fprintf(stderr, "Use only one of --node or --addr\n");
                return 1;
            }
            if (meshctl_build_rpc_node_addr(argv[i + 1],
                                            node_addr,
                                            sizeof(node_addr)) != 0) {
                fprintf(stderr, "Invalid virtual RPC node: %s\n", argv[i + 1]);
                return 1;
            }
            addr = node_addr;
            address_set = 1;
            i++;
            continue;
        }

        if ((strcmp(argv[i], "--token") == 0 || strcmp(argv[i], "-t") == 0) && i + 1 < argc) {
            token = argv[i + 1];
            i++;
            continue;
        }

        if (strcmp(argv[i], "--raw") == 0) {
            raw_output = 1;
            continue;
        }

        if (!action_found && action == NULL && argv[i][0] != '-') {
            action = argv[i];
            action_found = 1;
            continue;
        }

        if (action_found) {
            if (!action_arg && argv[i][0] != '-') {
                action_arg = argv[i];
                continue;
            }
            fprintf(stderr, "Unexpected extra argument: %s\n", argv[i]);
            return 1;
        }
    }

    if (!action) {
        fprintf(stderr, "meshctl rpc requires an action\n");
        fprintf(stderr, "example: meshctl rpc --node <magic-dns|virtual-ip> [--raw] status\n");
        return 1;
    }

    if (strcmp(action, "resolve") == 0) {
        if (!action_arg ||
            meshctl_build_rpc_resolve_path(action_arg,
                                           resolve_path,
                                           sizeof(resolve_path)) != 0) {
            fprintf(stderr,
                    "resolve requires one 64-character lowercase node id\n");
            return 1;
        }
        path = resolve_path;
    } else if (action_arg) {
        fprintf(stderr, "Unexpected extra argument: %s\n", action_arg);
        return 1;
    } else if (strcmp(action, "status") == 0) {
        path = "/status";
    } else if (strcmp(action, "v1-status") == 0) {
        path = "/v1/status";
    } else if (strcmp(action, "health") == 0) {
        path = "/health";
    } else if (strcmp(action, "dns") == 0) {
        path = "/v1/dns";
    } else if (strcmp(action, "dns-reload") == 0) {
        path = "/v1/dns/reload";
        method = "POST";
    } else if (strcmp(action, "ping") == 0) {
        path = "/ping";
    } else if (strcmp(action, "task-model") == 0 || strcmp(action, "v1-task-model") == 0) {
        path = "/v1/task-model";
    } else if (strcmp(action, "shutdown") == 0) {
        path = "/v1/shutdown";
        method = "POST";
    } else if (action[0] == '/') {
        path = action;
    } else {
        fprintf(stderr, "unsupported rpc action: %s\n", action);
        fprintf(stderr, "example: meshctl rpc --node <magic-dns|virtual-ip> [--raw] status\n");
        return 1;
    }

    return meshctl_rpc_send(addr, path, method, token, raw_output);
}

static int meshctl_run_genkey(void) {
    uint8_t secret_key[P2P_KEY_SIZE] = {0};
    uint8_t public_key[P2P_KEY_SIZE] = {0};
    char secret_key_hex[P2P_KEY_SIZE * 2 + 1] = {0};
    char public_key_hex[P2P_KEY_SIZE * 2 + 1] = {0};
    int ret = 0;

    ret = p2p_generate_private_key(secret_key);
    if (ret != P2P_OK) {
        fprintf(stderr, "Failed to generate identity private key\n");
        return 1;
    }

    ret = p2p_public_key_from_private_key(secret_key, public_key);
    if (ret != P2P_OK) {
        fprintf(stderr, "Failed to derive node id from identity private key\n");
        return 1;
    }

    meshctl_bytes_to_hex(secret_key, sizeof(secret_key), secret_key_hex, sizeof(secret_key_hex));
    meshctl_bytes_to_hex(public_key, sizeof(public_key), public_key_hex, sizeof(public_key_hex));

    printf("identity_secret_hex: %s\n", secret_key_hex);
    printf("node_id: %s\n", public_key_hex);
    printf("# keep identity_secret_hex private\n");
    return 0;
}

static int meshctl_run_init(int argc, char **argv) {
    meshctl_config_t cfg;
    uint8_t secret_key[P2P_KEY_SIZE] = {0};
    uint8_t public_key[P2P_KEY_SIZE] = {0};
    char secret_key_hex[P2P_KEY_SIZE * 2 + 1] = {0};
    char public_key_hex[P2P_KEY_SIZE * 2 + 1] = {0};
    const char *output_path = NULL;
    FILE *fp = NULL;
    int ret = 0;
    int i = 0;

    meshctl_config_init(&cfg);
    cfg.ice_enabled = 1;

    for (i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
            output_path = argv[++i];
        } else if (strcmp(argv[i], "--node-name") == 0 && i + 1 < argc) {
            strncpy(cfg.node_name, argv[++i], sizeof(cfg.node_name) - 1);
        } else if (strcmp(argv[i], "--network-id") == 0 && i + 1 < argc) {
            strncpy(cfg.network_id, argv[++i], sizeof(cfg.network_id) - 1);
        } else if (strcmp(argv[i], "--virtual-ip") == 0 && i + 1 < argc) {
            strncpy(cfg.virtual_ip, argv[++i], sizeof(cfg.virtual_ip) - 1);
        } else if (strcmp(argv[i], "--advertise-ip") == 0 && i + 1 < argc) {
            strncpy(cfg.advertise_ip, argv[++i], sizeof(cfg.advertise_ip) - 1);
        } else if (strcmp(argv[i], "--virtual-prefix") == 0 && i + 1 < argc) {
            cfg.virtual_prefix = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--listen-port") == 0 && i + 1 < argc) {
            cfg.listen_port = (int)strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--magic-dns-auto-register") == 0) {
            cfg.magic_dns_auto_register = 1;
        } else if (strcmp(argv[i], "--magic-dns-upstream") == 0 && i + 1 < argc) {
            const char *upstream = argv[++i];
            char up_ip[64] = {0};
            int up_port = 53;
            if (cfg.magic_dns_upstream_count >= MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS) {
                fprintf(stderr, "Too many --magic-dns-upstream values\n");
                return 1;
            }
            if (strchr(upstream, ':') != NULL) {
                if (!mesh_node_parse_bootstrap_endpoint(upstream, up_ip, sizeof(up_ip), &up_port) ||
                    !parse_ipv4(up_ip)) {
                    fprintf(stderr, "Invalid --magic-dns-upstream (ip[:port]): %s\n", upstream);
                    return 1;
                }
            } else {
                if (!parse_ipv4(upstream)) {
                    fprintf(stderr, "Invalid --magic-dns-upstream (ip[:port]): %s\n", upstream);
                    return 1;
                }
                snprintf(up_ip, sizeof(up_ip), "%s", upstream);
            }
            snprintf(cfg.magic_dns_upstream_storage[cfg.magic_dns_upstream_count],
                     sizeof(cfg.magic_dns_upstream_storage[0]), "%s:%d", up_ip, up_port);
            cfg.magic_dns_upstreams[cfg.magic_dns_upstream_count] =
                cfg.magic_dns_upstream_storage[cfg.magic_dns_upstream_count];
            cfg.magic_dns_upstream_count++;
        } else if (strcmp(argv[i], "--ice-enabled") == 0 && i + 1 < argc) {
            if (meshctl_parse_bool_arg(argv[++i], &cfg.ice_enabled) != 0) {
                fprintf(stderr, "Invalid value for --ice-enabled: expected true/false/1/0\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--ice-allow-loopback") == 0 && i + 1 < argc) {
            if (meshctl_parse_bool_arg(argv[++i], &cfg.ice_allow_loopback) != 0) {
                fprintf(stderr, "Invalid value for --ice-allow-loopback: expected true/false/1/0\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--bootstrap") == 0 && i + 1 < argc) {
            if (meshctl_config_add_bootstrap(&cfg, argv[++i]) != 0) {
                fprintf(stderr, "Too many bootstrap peers\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--magic-dns-domain") == 0 && i + 1 < argc) {
            strncpy(cfg.magic_dns_domain, argv[++i], sizeof(cfg.magic_dns_domain) - 1);
        } else if (strcmp(argv[i], "--magic-dns-listen") == 0 && i + 1 < argc) {
            strncpy(cfg.magic_dns_listen, argv[++i], sizeof(cfg.magic_dns_listen) - 1);
        } else if (strcmp(argv[i], "--magic-dns-file") == 0 && i + 1 < argc) {
            strncpy(cfg.magic_dns_file, argv[++i], sizeof(cfg.magic_dns_file) - 1);
        } else if (strcmp(argv[i], "--magic-dns-role") == 0 && i + 1 < argc) {
            const char *role = argv[++i];
            if (strcmp(role, "primary") == 0) {
                cfg.magic_dns_role = MESH_NODE_DNS_ROLE_PRIMARY;
            } else if (strcmp(role, "secondary") == 0) {
                cfg.magic_dns_role = MESH_NODE_DNS_ROLE_SECONDARY;
            } else {
                fprintf(stderr, "Invalid --magic-dns-role (primary|secondary): %s\n", role);
                return 1;
            }
        } else if (strcmp(argv[i], "--magic-dns-api-listen") == 0 && i + 1 < argc) {
            strncpy(cfg.magic_dns_api_listen, argv[++i], sizeof(cfg.magic_dns_api_listen) - 1);
        } else if (strcmp(argv[i], "--magic-dns-primary") == 0 && i + 1 < argc) {
            const char *primary = argv[++i];
            if (cfg.magic_dns_primary_count >= MESH_NODE_MAX_MAGIC_DNS_PRIMARIES ||
                strlen(primary) >= sizeof(cfg.magic_dns_primary_storage[0])) {
                fprintf(stderr, "Too many or too long --magic-dns-primary values\n");
                return 1;
            }
            snprintf(cfg.magic_dns_primary_storage[cfg.magic_dns_primary_count],
                     sizeof(cfg.magic_dns_primary_storage[0]), "%s", primary);
            cfg.magic_dns_primaries[cfg.magic_dns_primary_count] =
                cfg.magic_dns_primary_storage[cfg.magic_dns_primary_count];
            cfg.magic_dns_primary_count++;
        } else if (strcmp(argv[i], "--stun") == 0 && i + 1 < argc) {
            if (meshctl_config_add_stun(&cfg, argv[++i]) != 0) {
                fprintf(stderr, "Too many stun servers\n");
                return 1;
            }
        } else {
            fprintf(stderr, "Unknown init option: %s\n", argv[i]);
            return 1;
        }
    }

    if (!output_path) {
        fprintf(stderr, "init requires -o <mesh.yaml>\n");
        return 1;
    }

    if (meshctl_path_exists(output_path)) {
        fprintf(stderr, "Refusing to overwrite existing file: %s\n", output_path);
        return 1;
    }

    ret = p2p_generate_private_key(secret_key);
    if (ret != P2P_OK) {
        fprintf(stderr, "Failed to generate identity private key\n");
        return 1;
    }

    ret = p2p_public_key_from_private_key(secret_key, public_key);
    if (ret != P2P_OK) {
        fprintf(stderr, "Failed to derive node id from identity private key\n");
        return 1;
    }

    meshctl_bytes_to_hex(secret_key, sizeof(secret_key), secret_key_hex, sizeof(secret_key_hex));
    meshctl_bytes_to_hex(public_key, sizeof(public_key), public_key_hex, sizeof(public_key_hex));
    strncpy(cfg.identity_secret_hex, secret_key_hex, sizeof(cfg.identity_secret_hex) - 1);

    if (meshctl_config_validate(&cfg) != 0) {
        return 1;
    }

    fp = fopen(output_path, "wb");
    if (!fp) {
        fprintf(stderr, "Failed to open output file: %s\n", output_path);
        return 1;
    }

    if (meshctl_write_init_config(fp, &cfg, public_key_hex) != 0) {
        fclose(fp);
        fprintf(stderr, "Failed to write config file: %s\n", output_path);
        return 1;
    }

    fclose(fp);
    printf("Wrote starter config: %s\n", output_path);
    printf("node_id: %s\n", public_key_hex);
    return 0;
}

static int meshctl_run_up(const char *config_path) {
    mesh_config_t mesh_cfg;
    sync_thread_t stdin_thread = NULL;
    char command[MESHCTL_MAX_COMMAND];
    int ret = 0;
    int ticks = 0;

    meshctl_config_init(&g_config);
    if (meshctl_config_load(&g_config, config_path) != 0) {
        return 1;
    }

    if (meshctl_config_validate(&g_config) != 0) {
        return 1;
    }

    meshctl_init_logger();
    meshctl_init_signals();
    meshctl_command_queue_init(&g_command_queue);

    mesh_config_init(&mesh_cfg);
    mesh_cfg.virtual_ip = g_config.virtual_ip;
    mesh_cfg.virtual_prefix = (uint8_t)g_config.virtual_prefix;
    mesh_cfg.listen_port = g_config.listen_port;
    mesh_cfg.advertise_ip = g_config.advertise_ip[0] ? g_config.advertise_ip : NULL;
    mesh_cfg.identity_secret_hex =
        g_config.identity_secret_hex[0] ? g_config.identity_secret_hex : NULL;
    mesh_cfg.network_id = g_config.network_id;
    mesh_cfg.enable_ice = g_config.ice_enabled;
    mesh_cfg.ice_stun_servers = g_config.stun_servers;
    mesh_cfg.ice_stun_count = g_config.stun_count;
    mesh_cfg.ice_allow_loopback = g_config.ice_allow_loopback;
    mesh_cfg.bootstrap_peers = g_config.bootstrap_peers;
    mesh_cfg.bootstrap_count = g_config.bootstrap_count;
    mesh_cfg.route_rules = g_config.route_rules;
    mesh_cfg.route_rule_count = g_config.route_rule_count;
    mesh_cfg.local_egress_cidrs = g_config.local_egress_cidrs;
    mesh_cfg.local_egress_count = g_config.local_egress_count;
    mesh_cfg.local_egress_allow_cidrs = g_config.local_egress_allow_cidrs;
    mesh_cfg.local_egress_allow_count = g_config.local_egress_allow_count;
    mesh_cfg.magic_dns_domain =
        g_config.magic_dns_domain[0] ? g_config.magic_dns_domain : NULL;
    mesh_cfg.magic_dns_records = g_config.magic_dns_records;
    mesh_cfg.magic_dns_record_count = g_config.magic_dns_record_count;
    mesh_cfg.packet_policy_rules = g_config.packet_policy_rules;
    mesh_cfg.packet_policy_rule_count = g_config.packet_policy_rule_count;
    mesh_cfg.peer_allow_cidrs = g_config.peer_allow_cidrs;
    mesh_cfg.peer_allow_count = g_config.peer_allow_count;
    mesh_cfg.peer_allow_node_ids = g_config.peer_allow_node_ids;
    mesh_cfg.peer_allow_node_id_count = g_config.peer_allow_node_id_count;
    mesh_cfg.peer_protocol_major = g_config.peer_protocol_major;
    mesh_cfg.on_peer_connected = on_peer_connected;
    mesh_cfg.on_peer_disconnected = on_peer_disconnected;
    mesh_cfg.on_packet_received = on_packet_received;

    g_mesh = mesh_create(&mesh_cfg);
    if (!g_mesh) {
        fprintf(stderr, "Failed to create mesh\n");
        meshctl_command_queue_destroy(&g_command_queue);
        return 1;
    }
    if (g_config.stream_enabled &&
        mesh_stream_admission_enable(g_mesh) != MESH_OK) {
        fprintf(stderr, "Failed to enable stream admission\n");
        mesh_destroy(g_mesh);
        g_mesh = NULL;
        meshctl_command_queue_destroy(&g_command_queue);
        return 1;
    }

    printf("Starting node '%s'\n", g_config.node_name);
    meshctl_print_config(&g_config);

    ret = mesh_start(g_mesh);
    if (ret != MESH_OK) {
        fprintf(stderr, "Failed to start mesh: %s\n", mesh_error_string((mesh_error_t)ret));
        mesh_destroy(g_mesh);
        g_mesh = NULL;
        meshctl_command_queue_destroy(&g_command_queue);
        return 1;
    }

    sync_thread_create(&stdin_thread, meshctl_stdin_thread, &g_command_queue);

    printf("Mesh is running. Type 'help' for commands.\n");

    while (g_running || meshctl_command_queue_has_pending(&g_command_queue)) {
        mesh_poll(g_mesh, 100);

        while (meshctl_command_queue_pop(&g_command_queue, command, sizeof(command))) {
            meshctl_handle_command(g_mesh, command);
        }

        ticks++;
        if (ticks >= 50) {
            ticks = 0;
            meshctl_print_status(g_mesh);
        }

#ifdef _WIN32
        Sleep(100);
#else
        usleep(100000);
#endif
    }

    meshctl_command_queue_stop(&g_command_queue);
    sync_thread_destroy(&stdin_thread);
    mesh_stop(g_mesh);
    mesh_destroy(g_mesh);
    g_mesh = NULL;
    meshctl_command_queue_destroy(&g_command_queue);
    return 0;
}

static void meshctl_print_usage(const char *argv0) {
    printf("Usage:\n");
    printf("  %s genkey\n", argv0);
    printf("  %s init -o <mesh.yaml> [--node-name <name>] [--network-id <id>]\n", argv0);
    printf("         [--virtual-ip <ip>] [--virtual-prefix <n>] [--listen-port <port>]\n");
    printf("         [--advertise-ip <ip>] [--bootstrap <host:port>] [--stun <stun:host:port>]\n");
    printf("         [--magic-dns-domain <domain>] [--magic-dns-listen <ip:port>] [--magic-dns-file <dns.yaml>]\n");
    printf("         [--magic-dns-role <primary|secondary>] [--magic-dns-api-listen <host:port>]\n");
    printf("         [--magic-dns-primary <host:port>...] [--magic-dns-upstream <ip[:port]>...] [--magic-dns-auto-register]\n");
    printf("         [--ice-enabled <true|false>] [--ice-allow-loopback <true|false>]\n");
    printf("  %s doctor -c <mesh.yaml>\n", argv0);
    printf("  %s up -c <mesh.yaml>\n", argv0);
    printf("  %s dns init -o <dns.yaml> [--domain <domain>] [--record <name=ip>...] [--force]\n", argv0);
    printf("  %s dns list (-f <dns.yaml> | -c <mesh.yaml>)\n", argv0);
    printf("  %s dns add -f <dns.yaml> <name> <virtual-ip>\n", argv0);
    printf("  %s dns remove -f <dns.yaml> <name>\n", argv0);
    printf("  %s dns resolve (-f <dns.yaml> | -c <mesh.yaml> | --server <ip:port>) <name|virtual-ip>\n", argv0);
    printf("  %s dns export-resolv -c <mesh.yaml> [-o <resolv.conf>]\n", argv0);
    printf("  %s dns export-split-dns -c <mesh.yaml> [--format resolved|nginx]\n", argv0);
    printf("         [--public-domain <host>] [--service <name:port>] [-o <file>]\n");
    printf("  %s dns status (--api <host:port> | --node <host[:port]>) [--token <token>] [--raw]\n", argv0);
    printf("  %s dns reload (--api <host:port> | --node <host[:port]>) --token <token> [--raw]\n", argv0);
    printf("  %s dns set --api <host:port> --token <token> <name> <virtual-ip>\n", argv0);
    printf("  %s dns delete --api <host:port> --token <token> <name>\n", argv0);
    printf("  %s dns zone --api <host:port> --token <token>\n", argv0);
    printf("  %s exit-node status [--node <host[:port]>] [--token <token>]\n", argv0);
    printf("  %s exit-node set [--node <host[:port]>] --token <token> <exit-name|virtual-ip>\n", argv0);
    printf("  %s exit-node clear [--node <host[:port]>] --token <token>\n", argv0);
    printf("  %s exit-node export-script -c <mesh.yaml> --role <client|router>\n", argv0);
    printf("         [--peer-public-ip <ip>] [--wan-if <iface>] [-o <script.sh>]\n");
    printf("  %s rpc [--node <magic-dns|virtual-ip>[:port]] [--token <token>] [--raw]\n", argv0);
    printf("         <status|v1-status|health|dns|dns-reload|ping|task-model|v1-task-model|resolve <node-id>|shutdown>\n");
    printf("         compatibility: --addr <host:port>\n");
    printf("  rpc scope: status/health/dns/ping/task-model/resolve => mesh_data_plane; dns-reload/shutdown => node_control\n");
}

/* ---- meshctl dns --------------------------------------------------------- */

static void meshctl_dns_print_usage(void) {
    fprintf(stderr,
            "Usage: meshctl dns <init|list|add|remove|resolve|export-resolv|status|reload|set|delete|zone> ...\n"
            "  local zone files:\n"
            "  init          -o <dns.yaml> [--domain <domain>] [--record <name=ip>...] [--force]\n"
            "  list          (-f <dns.yaml> | -c <mesh.yaml>)\n"
            "  add           -f <dns.yaml> <name> <virtual-ip>\n"
            "  remove        -f <dns.yaml> <name>\n"
            "  resolve       (-f <dns.yaml> | -c <mesh.yaml> | --server <ip:port>) <name|virtual-ip>\n"
            "  export-resolv -c <mesh.yaml> [-o <resolv.conf>]\n"
            "  export-split-dns -c <mesh.yaml> [--format resolved|nginx] [--public-domain <h> --service <n:p>] [-o <file>]\n"
            "  managed DNS API (magic_dns_api_listen):\n"
            "  set           --api <host:port> --token <t> <name> <virtual-ip>   (primary)\n"
            "  delete        --api <host:port> --token <t> <name>                (primary)\n"
            "  zone          --api <host:port> --token <t>\n"
            "  status        (--api <host:port> | --node <host[:port]>) [--token <t>] [--raw]\n"
            "  reload        (--api <host:port> | --node <host[:port]>) --token <t> [--raw]\n");
}

static int meshctl_dns_load_from_node_config(const char *config_path,
                                             mesh_dns_zone_config_t *zone);

/* Managed DNS API client (meshd magic_dns_api_listen, CHttp::App). Prints the
 * response body; returns 0 only for 2xx. */
static int meshctl_dns_api_call(const char *api, const char *method, const char *path,
                                const char *token, const char *body) {
    chttp_client_config cfg;
    chttp_client client;
    chttp_options opts;
    chttp_response response;
    chttp_error err;
    chttp_header headers[1];
    char host[128] = {0};
    int port = 0;
    char uri[192];
    int rc;
    int result = 1;

    if (!api || !mesh_node_parse_bootstrap_endpoint(api, host, sizeof(host), &port)) {
        fprintf(stderr, "Invalid --api endpoint (host:port): %s\n", api ? api : "");
        return 1;
    }
    if (!meshctl_rpc_token_is_valid(token)) {
        fprintf(stderr, "Invalid token\n");
        return 1;
    }
    memset(&client, 0, sizeof(client));
    memset(&cfg, 0, sizeof(cfg));
    cfg.network.backend = meshctl_default_io_backend();
    cfg.network.connection_capacity = 2u;
    cfg.network.command_capacity = 16u;
    cfg.network.request_capacity = 16u;
    cfg.network.completion_batch_capacity = 16u;
    cfg.network.event_capacity = 32u;
    cfg.network.receive_buffer_bytes = 16384u;
    cfg.network.max_send_bytes = 65536u;
    cfg.network.connect_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.network.read_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.network.write_timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    cfg.request_capacity = 2u;
    cfg.max_start_line_bytes = 4096u;
    cfg.max_header_count = 64u;
    cfg.max_header_bytes = MESHD_CTL_RPC_MAX_HEADER_SIZE;
    cfg.max_request_body_bytes = 4096u;
    cfg.max_response_body_bytes = MESHD_CTL_RPC_MAX_RESPONSE_SIZE;
    cfg.max_informational_responses = 4u;
    if (chttp_client_init(&client, &cfg) != SALTS_OK) {
        fprintf(stderr, "Failed to create DNS API HTTP client\n");
        return 1;
    }
    snprintf(uri, sizeof(uri), "tcp://%s:%d", host, port);
    headers[0].name = "X-Meshd-Token";
    headers[0].value = token;
    memset(&opts, 0, sizeof(opts));
    memset(&response, 0, sizeof(response));
    memset(&err, 0, sizeof(err));
    opts.connection_uri = uri;
    opts.authority = api;
    opts.target = path;
    opts.headers = (token && token[0]) ? headers : NULL;
    opts.header_count = (token && token[0]) ? 1u : 0u;
    opts.body = body;
    opts.body_size = body ? strlen(body) : 0u;
    opts.timeout_ms = MESHD_CTL_RPC_TIMEOUT_MS;
    opts.protocol = CHTTP_HTTP_1_1;
    if (strcmp(method, "PUT") == 0) {
        rc = chttp_put(&client, &opts, &response, &err);
    } else if (strcmp(method, "DELETE") == 0) {
        rc = chttp_delete(&client, &opts, &response, &err);
    } else if (strcmp(method, "POST") == 0) {
        rc = chttp_post(&client, &opts, &response, &err);
    } else {
        rc = chttp_get(&client, &opts, &response, &err);
    }
    if (rc != SALTS_OK) {
        fprintf(stderr, "DNS API request failed for %s: status=%d stage=%s\n", api,
                err.status != 0 ? err.status : rc, err.stage ? err.stage : "transport");
    } else {
        if (response.body && response.body_size > 0u) {
            fwrite(response.body, 1u, response.body_size, stdout);
            if (((const char *)response.body)[response.body_size - 1u] != '\n') {
                fputc('\n', stdout);
            }
        }
        if (response.status_code >= 200u && response.status_code < 300u) {
            result = 0;
        } else {
            fprintf(stderr, "DNS API %s %s -> HTTP %u\n", method, path,
                    (unsigned)response.status_code);
        }
    }
    chttp_response_destroy(&response);
    (void)chttp_client_destroy(&client, 1000u);
    return result;
}

static int meshctl_dns_load_from_node_config(const char *config_path,
                                             mesh_dns_zone_config_t *zone) {
    meshctl_config_t cfg;

    meshctl_config_init(&cfg);
    if (meshctl_config_load(&cfg, config_path) != 0 ||
        meshctl_config_validate(&cfg) != 0) {
        return -1;
    }
    mesh_dns_zone_config_init(zone);
    snprintf(zone->domain, sizeof(zone->domain), "%s", cfg.magic_dns_domain);
    for (int i = 0; i < cfg.magic_dns_record_count; i++) {
        if (mesh_dns_zone_config_set_record(zone, cfg.magic_dns_records[i].name,
                                            cfg.magic_dns_records[i].virtual_ip) != 0) {
            return -1;
        }
    }
    return 0;
}

static int meshctl_dns_encode_qname(const char *name, uint8_t *out, size_t cap,
                                    size_t *out_len) {
    const char *p = name;
    size_t pos = 0u;

    if (!name || !out || !out_len || !name[0]) return -1;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0u || len > 63u || pos + 1u + len >= cap) return -1;
        out[pos++] = (uint8_t)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
        if (*p == '\0') break;
    }
    if (pos + 1u > cap) return -1;
    out[pos++] = 0u;
    *out_len = pos;
    return 0;
}

static int meshctl_dns_decode_name(const uint8_t *pkt, size_t pkt_len,
                                   size_t offset, char *out, size_t cap,
                                   size_t *next_offset) {
    size_t pos = offset;
    size_t out_pos = 0u;
    int jumped = 0;
    int hops = 0;

    if (!pkt || !out || cap < 2u || pos >= pkt_len) return -1;
    while (pos < pkt_len && hops < 16) {
        uint8_t b = pkt[pos];
        if (b == 0u) {
            if (!jumped && next_offset) *next_offset = pos + 1u;
            out[out_pos] = '\0';
            return 0;
        }
        if ((b & 0xc0u) == 0xc0u) {
            if (pos + 1u >= pkt_len) return -1;
            if (!jumped && next_offset) *next_offset = pos + 2u;
            pos = (size_t)(((b & 0x3fu) << 8u) | pkt[pos + 1u]);
            jumped = 1;
            hops++;
            continue;
        }
        if (b > 63u || pos + 1u + b > pkt_len) return -1;
        if (out_pos > 0u) {
            if (out_pos + 1u >= cap) return -1;
            out[out_pos++] = '.';
        }
        if (out_pos + b >= cap) return -1;
        memcpy(out + out_pos, pkt + pos + 1u, b);
        out_pos += b;
        pos += 1u + b;
    }
    return -1;
}

static int meshctl_dns_query_udp(const char *server_endpoint, const char *target) {
    char ip[64] = {0};
    int port = 53;
    char qname[256] = {0};
    uint16_t qtype = 1u; /* A */
    uint8_t req[512];
    uint8_t resp[512];
    size_t qname_len = 0u;
    size_t req_len = 0u;
    struct sockaddr_in dst;
    int rc = 1;
#ifdef _WIN32
    WSADATA wsa;
    SOCKET fd = INVALID_SOCKET;
    int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#else
    int fd = -1;
#endif

    if (!mesh_node_parse_bootstrap_endpoint(server_endpoint, ip, sizeof(ip), &port)) {
        if (parse_ipv4(server_endpoint)) {
            snprintf(ip, sizeof(ip), "%s", server_endpoint);
            port = 53;
        } else {
            fprintf(stderr, "Invalid --server endpoint: %s\n", server_endpoint);
            goto done;
        }
    }
    if (parse_ipv4(target)) {
        unsigned a, b, c, d;
        sscanf(target, "%u.%u.%u.%u", &a, &b, &c, &d);
        snprintf(qname, sizeof(qname), "%u.%u.%u.%u.in-addr.arpa", d, c, b, a);
        qtype = 12u; /* PTR */
    } else {
        snprintf(qname, sizeof(qname), "%s", target);
        qtype = 1u; /* A */
    }

    memset(req, 0, sizeof(req));
    req[0] = 0x4du; req[1] = 0x44u; /* ID "MD" */
    req[2] = 0x01u; req[3] = 0x00u; /* RD=1 */
    req[4] = 0x00u; req[5] = 0x01u; /* QDCOUNT=1 */
    if (meshctl_dns_encode_qname(qname, req + 12u, sizeof(req) - 16u, &qname_len) != 0) {
        fprintf(stderr, "Invalid DNS query name: %s\n", target);
        goto done;
    }
    req_len = 12u + qname_len;
    req[req_len++] = (uint8_t)(qtype >> 8u);
    req[req_len++] = (uint8_t)(qtype & 0xffu);
    req[req_len++] = 0x00u;
    req[req_len++] = 0x01u; /* IN */

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) {
        fprintf(stderr, "Invalid --server IPv4 address: %s\n", ip);
        goto done;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET) goto done;
#else
    if (fd < 0) goto done;
#endif
    if (sendto(fd, (const char *)req, (int)req_len, 0,
               (const struct sockaddr *)&dst, sizeof(dst)) != (int)req_len) {
        fprintf(stderr, "Failed to send DNS query to %s:%d\n", ip, port);
        goto done;
    }
    {
        fd_set rfds;
        struct timeval tv = {2, 0};
        int n;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        if (select((int)fd + 1, &rfds, NULL, NULL, &tv) <= 0) {
            fprintf(stderr, "DNS query timed out waiting for %s:%d\n", ip, port);
            goto done;
        }
        n = (int)recvfrom(fd, (char *)resp, (int)sizeof(resp), 0, NULL, NULL);
        if (n < 12) {
            fprintf(stderr, "Truncated DNS response\n");
            goto done;
        }
        uint16_t rcode = (uint16_t)(resp[3] & 0x0fu);
        uint16_t qdcount = (uint16_t)(((uint16_t)resp[4] << 8u) | resp[5]);
        uint16_t ancount = (uint16_t)(((uint16_t)resp[6] << 8u) | resp[7]);
        if (rcode != 0u || ancount == 0u) {
            fprintf(stderr, "DNS lookup failed for %s (rcode=%u answers=%u)\n",
                    target, (unsigned)rcode, (unsigned)ancount);
            goto done;
        }
        size_t pos = 12u;
        char skip_name[256];
        for (uint16_t q = 0u; q < qdcount; q++) {
            if (meshctl_dns_decode_name(resp, (size_t)n, pos, skip_name, sizeof(skip_name), &pos) != 0 ||
                pos + 4u > (size_t)n) {
                fprintf(stderr, "Malformed DNS question section\n");
                goto done;
            }
            pos += 4u;
        }
        for (uint16_t a = 0u; a < ancount; a++) {
            if (meshctl_dns_decode_name(resp, (size_t)n, pos, skip_name, sizeof(skip_name), &pos) != 0 ||
                pos + 10u > (size_t)n) {
                fprintf(stderr, "Malformed DNS answer section\n");
                goto done;
            }
            uint16_t rtype = (uint16_t)(((uint16_t)resp[pos] << 8u) | resp[pos + 1u]);
            uint16_t rdlen = (uint16_t)(((uint16_t)resp[pos + 8u] << 8u) | resp[pos + 9u]);
            pos += 10u;
            if (pos + rdlen > (size_t)n) goto done;
            if (rtype == 1u && rdlen == 4u) {
                printf("%u.%u.%u.%u\n", resp[pos], resp[pos + 1u], resp[pos + 2u], resp[pos + 3u]);
                rc = 0;
                goto done;
            }
            if (rtype == 12u) {
                char fqdn[256];
                if (meshctl_dns_decode_name(resp, (size_t)n, pos, fqdn, sizeof(fqdn), NULL) == 0) {
                    printf("%s\n", fqdn);
                    rc = 0;
                    goto done;
                }
            }
            pos += rdlen;
        }
    }
done:
#ifdef _WIN32
    if (fd != INVALID_SOCKET) closesocket(fd);
    if (wsa_ok) WSACleanup();
#else
    if (fd >= 0) close(fd);
#endif
    return rc;
}

static int meshctl_run_dns(int argc, char **argv) {
    const char *sub;

    if (argc < 1) {
        meshctl_dns_print_usage();
        return 1;
    }
    sub = argv[0];

    if (strcmp(sub, "self-set") == 0) {
        const char *api = NULL;
        const char *cfg_path = NULL;
        const char *name = NULL;
        const char *vip_override = NULL;
        uint8_t seed[32];
        char node_name[64] = {0};
        char vip[32] = {0};
        int rc;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--api") == 0 || strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--control") == 0) && i + 1 < argc) {
                api = argv[++i];
            } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                cfg_path = argv[++i];
            } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
                name = argv[++i];
            } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
                vip_override = argv[++i];
            } else if (argv[i][0] != '-' && !name) {
                name = argv[i];
            } else {
                fprintf(stderr, "Unknown dns self-set argument: %s\n", argv[i]);
                return 1;
            }
        }
        if (!api || !cfg_path || !name) {
            fprintf(stderr, "dns self-set requires --node <host:port> -c <mesh.yaml> --name <label>\n");
            return 1;
        }
        if (mesh_auth_load_seed_from_config(cfg_path, seed, node_name, sizeof(node_name), vip, sizeof(vip)) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to load node Ed25519 identity from %s\n", cfg_path);
            return 1;
        }
        rc = mesh_netmap_client_self_dns_set(api, seed, node_name,
                                             vip_override ? vip_override : vip,
                                             name, MESHD_CTL_RPC_TIMEOUT_MS);
        memset(seed, 0, sizeof(seed));
        if (rc == MESH_NETMAP_FORBIDDEN) {
            fprintf(stderr, "Forbidden: node '%s' is not authorized to set DNS name '%s'\n",
                    node_name, name);
            return 1;
        }
        if (rc != MESH_NETMAP_OK) {
            fprintf(stderr, "Failed to self-register DNS name '%s' via %s (rc=%d)\n",
                    name, api, rc);
            return 1;
        }
        printf("Registered DNS record %s -> %s via %s (node-auth)\n",
               name, vip_override ? vip_override : vip, api);
        return 0;
    }

    if (strcmp(sub, "set") == 0 || strcmp(sub, "delete") == 0 || strcmp(sub, "zone") == 0) {
        const char *api = NULL;
        const char *token = NULL;
        const char *name = NULL;
        const char *vip = NULL;
        char path[192];
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--api") == 0 && i + 1 < argc) {
                api = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (argv[i][0] != '-' && !name) {
                name = argv[i];
            } else if (argv[i][0] != '-' && !vip) {
                vip = argv[i];
            } else {
                fprintf(stderr, "Unknown dns %s argument: %s\n", sub, argv[i]);
                return 1;
            }
        }
        if (!api) {
            fprintf(stderr, "dns %s requires --api <host:port>\n", sub);
            return 1;
        }
        if (strcmp(sub, "zone") == 0) {
            return meshctl_dns_api_call(api, "GET", "/v1/dns/zone", token, NULL);
        }
        if (!name || (strcmp(sub, "set") == 0 && !vip) || strlen(name) > 120u ||
            strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") !=
                strlen(name)) {
            fprintf(stderr, "dns %s requires a valid <name>%s\n", sub,
                    strcmp(sub, "set") == 0 ? " <virtual-ip>" : "");
            return 1;
        }
        snprintf(path, sizeof(path), "/v1/dns/records/%s", name);
        if (strcmp(sub, "set") == 0) {
            return meshctl_dns_api_call(api, "PUT", path, token, vip);
        }
        return meshctl_dns_api_call(api, "DELETE", path, token, NULL);
    }

    if (strcmp(sub, "init") == 0) {
        mesh_dns_zone_config_t zone;
        const char *output_path = NULL;
        int force = 0;
        mesh_dns_zone_config_init(&zone);
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc) {
                snprintf(zone.domain, sizeof(zone.domain), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--record") == 0 && i + 1 < argc) {
                char buf[128];
                char *eq;
                snprintf(buf, sizeof(buf), "%s", argv[++i]);
                eq = strchr(buf, '=');
                if (!eq) {
                    fprintf(stderr, "Invalid --record (expected name=ip): %s\n", argv[i]);
                    return 1;
                }
                *eq = '\0';
                if (mesh_dns_zone_config_set_record(&zone, trim(buf), trim(eq + 1)) != 0) {
                    fprintf(stderr, "Invalid MagicDNS record: %s=%s\n", buf, eq + 1);
                    return 1;
                }
            } else if (strcmp(argv[i], "--force") == 0) {
                force = 1;
            } else {
                fprintf(stderr, "Unknown dns init option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!output_path) {
            fprintf(stderr, "dns init requires -o <dns.yaml>\n");
            return 1;
        }
        if (!force && meshctl_path_exists(output_path)) {
            fprintf(stderr, "Refusing to overwrite existing file (pass --force): %s\n", output_path);
            return 1;
        }
        zone.serial = 1u;
        if (mesh_dns_zone_config_save(&zone, output_path) != 0) {
            fprintf(stderr, "Failed to save MagicDNS zone file: %s\n", output_path);
            return 1;
        }
        printf("Wrote MagicDNS zone: %s (domain=%s records=%d)\n",
               output_path, zone.domain[0] ? zone.domain : "(unset)", zone.record_count);
        return 0;
    }

    if (strcmp(sub, "list") == 0) {
        mesh_dns_zone_config_t zone;
        const char *dns_file = NULL;
        const char *config_path = NULL;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
                dns_file = argv[++i];
            } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                config_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown dns list option: %s\n", argv[i]);
                return 1;
            }
        }
        if (dns_file) {
            if (mesh_dns_zone_config_load(&zone, dns_file) != 0) {
                fprintf(stderr, "Failed to load MagicDNS zone file: %s\n", dns_file);
                return 1;
            }
        } else if (config_path) {
            if (meshctl_dns_load_from_node_config(config_path, &zone) != 0) {
                return 1;
            }
        } else {
            fprintf(stderr, "dns list requires -f <dns.yaml> or -c <mesh.yaml>\n");
            return 1;
        }
        printf("domain: %s\n", zone.domain[0] ? zone.domain : "(unset)");
        printf("records: %d\n", zone.record_count);
        for (int i = 0; i < zone.record_count; i++) {
            char fqdn[160];
            if (zone.domain[0] != '\0' && !strchr(zone.name_storage[i], '.')) {
                snprintf(fqdn, sizeof(fqdn), "%s.%s", zone.name_storage[i], zone.domain);
            } else {
                snprintf(fqdn, sizeof(fqdn), "%s", zone.name_storage[i]);
            }
            printf("  %s\t%s\t-> %s\n", zone.name_storage[i], fqdn, zone.ip_storage[i]);
        }
        return 0;
    }

    if (strcmp(sub, "add") == 0) {
        mesh_dns_zone_config_t zone;
        const char *dns_file = NULL;
        const char *name = NULL;
        const char *vip = NULL;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
                dns_file = argv[++i];
            } else if (argv[i][0] != '-') {
                if (!name) name = argv[i];
                else if (!vip) vip = argv[i];
                else {
                    fprintf(stderr, "Unexpected argument: %s\n", argv[i]);
                    return 1;
                }
            } else {
                fprintf(stderr, "Unknown dns add option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!dns_file || !name || !vip) {
            fprintf(stderr, "dns add requires -f <dns.yaml> <name> <virtual-ip>\n");
            return 1;
        }
        if (mesh_dns_zone_config_load(&zone, dns_file) != 0) {
            fprintf(stderr, "Failed to load MagicDNS zone file: %s\n", dns_file);
            return 1;
        }
        if (mesh_dns_zone_config_set_record(&zone, name, vip) != 0 ||
            mesh_dns_zone_config_save(&zone, dns_file) != 0) {
            fprintf(stderr, "Failed to set MagicDNS record %s=%s\n", name, vip);
            return 1;
        }
        printf("DNS SET %s -> %s (records=%d)\n", name, vip, zone.record_count);
        return 0;
    }

    if (strcmp(sub, "remove") == 0) {
        mesh_dns_zone_config_t zone;
        const char *dns_file = NULL;
        const char *name = NULL;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
                dns_file = argv[++i];
            } else if (argv[i][0] != '-' && !name) {
                name = argv[i];
            } else {
                fprintf(stderr, "Unknown dns remove option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!dns_file || !name) {
            fprintf(stderr, "dns remove requires -f <dns.yaml> <name>\n");
            return 1;
        }
        if (mesh_dns_zone_config_load(&zone, dns_file) != 0) {
            fprintf(stderr, "Failed to load MagicDNS zone file: %s\n", dns_file);
            return 1;
        }
        if (mesh_dns_zone_config_remove_record(&zone, name) != 0 ||
            mesh_dns_zone_config_save(&zone, dns_file) != 0) {
            fprintf(stderr, "Failed to remove MagicDNS record: %s\n", name);
            return 1;
        }
        printf("DNS REMOVED %s (records=%d)\n", name, zone.record_count);
        return 0;
    }

    if (strcmp(sub, "resolve") == 0) {
        const char *dns_file = NULL;
        const char *config_path = NULL;
        const char *server = NULL;
        const char *target = NULL;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) && i + 1 < argc) {
                dns_file = argv[++i];
            } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                config_path = argv[++i];
            } else if ((strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--server") == 0) && i + 1 < argc) {
                server = argv[++i];
            } else if (argv[i][0] != '-' && !target) {
                target = argv[i];
            } else {
                fprintf(stderr, "Unknown dns resolve option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!target) {
            fprintf(stderr, "dns resolve requires <name|virtual-ip>\n");
            return 1;
        }
        if (server) {
            return meshctl_dns_query_udp(server, target);
        }
        {
            mesh_dns_zone_config_t zone;
            char out[160] = {0};
            if (dns_file) {
                if (mesh_dns_zone_config_load(&zone, dns_file) != 0) {
                    fprintf(stderr, "Failed to load MagicDNS zone file: %s\n", dns_file);
                    return 1;
                }
            } else if (config_path) {
                if (meshctl_dns_load_from_node_config(config_path, &zone) != 0) {
                    return 1;
                }
            } else {
                fprintf(stderr, "dns resolve requires -f <dns.yaml>, -c <mesh.yaml>, or --server <ip:port>\n");
                return 1;
            }
            if (parse_ipv4(target)) {
                if (mesh_dns_zone_config_reverse(&zone, target, out, sizeof(out)) != 0) {
                    fprintf(stderr, "No MagicDNS reverse record for %s\n", target);
                    return 1;
                }
            } else {
                if (mesh_dns_zone_config_resolve(&zone, target, out, sizeof(out)) != 0) {
                    fprintf(stderr, "No MagicDNS record for %s\n", target);
                    return 1;
                }
            }
            printf("%s\n", out);
            return 0;
        }
    }

    if (strcmp(sub, "export-resolv") == 0) {
        meshctl_config_t cfg;
        const char *config_path = NULL;
        const char *output_path = NULL;
        char dns_ip[64] = {0};
        int dns_port = 0;
        FILE *fp = stdout;

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                config_path = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown dns export-resolv option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!config_path) {
            fprintf(stderr, "dns export-resolv requires -c <mesh.yaml>\n");
            return 1;
        }
        meshctl_config_init(&cfg);
        if (meshctl_config_load(&cfg, config_path) != 0 ||
            meshctl_config_validate(&cfg) != 0) {
            return 1;
        }
        if (cfg.magic_dns_listen[0] == '\0' ||
            !mesh_node_parse_bootstrap_endpoint(cfg.magic_dns_listen, dns_ip, sizeof(dns_ip), &dns_port)) {
            fprintf(stderr, "Config does not define a valid magic_dns_listen endpoint\n");
            return 1;
        }
        if (dns_port != 53) {
            fprintf(stderr, "Warning: standard resolv.conf uses UDP port 53 (configured magic_dns_listen port is %d)\n",
                    dns_port);
        }
        if (output_path) {
            fp = fopen(output_path, "wb");
            if (!fp) {
                fprintf(stderr, "Failed to open output file: %s\n", output_path);
                return 1;
            }
        }
        if (cfg.magic_dns_domain[0] != '\0') {
            fprintf(fp, "search %s\n", cfg.magic_dns_domain);
        }
        fprintf(fp, "nameserver %s\n", dns_ip);
        if (output_path) {
            fclose(fp);
            printf("Wrote resolv.conf: %s (nameserver=%s domain=%s)\n",
                   output_path, dns_ip, cfg.magic_dns_domain[0] ? cfg.magic_dns_domain : "(unset)");
        }
        return 0;
    }

    if (strcmp(sub, "export-split-dns") == 0) {
        meshctl_config_t cfg;
        const char *config_path = NULL;
        const char *output_path = NULL;
        const char *format = "resolved";
        const char *public_domain = NULL;
        const char *service = NULL;
        char dns_ip[64] = {0};
        int dns_port = 0;
        FILE *fp = stdout;

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                config_path = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
                format = argv[++i];
            } else if (strcmp(argv[i], "--public-domain") == 0 && i + 1 < argc) {
                public_domain = argv[++i];
            } else if (strcmp(argv[i], "--service") == 0 && i + 1 < argc) {
                service = argv[++i];
            } else {
                fprintf(stderr, "Unknown dns export-split-dns option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!config_path) {
            fprintf(stderr, "dns export-split-dns requires -c <mesh.yaml>\n");
            return 1;
        }
        meshctl_config_init(&cfg);
        if (meshctl_config_load(&cfg, config_path) != 0 ||
            meshctl_config_validate(&cfg) != 0) {
            return 1;
        }
        if (cfg.magic_dns_listen[0] == '\0' || cfg.magic_dns_domain[0] == '\0' ||
            !mesh_node_parse_bootstrap_endpoint(cfg.magic_dns_listen, dns_ip, sizeof(dns_ip), &dns_port)) {
            fprintf(stderr, "Config must define both magic_dns_domain and magic_dns_listen\n");
            return 1;
        }
        if (strcmp(format, "resolved") != 0 && strcmp(format, "nginx") != 0) {
            fprintf(stderr, "Invalid --format (resolved|nginx): %s\n", format);
            return 1;
        }
        if (strcmp(format, "nginx") == 0) {
            char svc_name[128] = {0};
            int svc_port = 0;
            if (!public_domain || !public_domain[0] || !service ||
                !mesh_node_parse_bootstrap_endpoint(service, svc_name, sizeof(svc_name), &svc_port)) {
                fprintf(stderr, "nginx format requires --public-domain <host> and --service <name:port>\n");
                return 1;
            }
            if (output_path) {
                fp = fopen(output_path, "wb");
                if (!fp) {
                    fprintf(stderr, "Failed to open output file: %s\n", output_path);
                    return 1;
                }
            }
            fprintf(fp,
                    "# Generated by meshctl dns export-split-dns --format nginx\n"
                    "server {\n"
                    "    listen 80;\n"
                    "    server_name %s;\n"
                    "    resolver %s:%d valid=5s ipv6=off;\n"
                    "    location / {\n"
                    "        set $mesh_upstream http://%s.%s:%d;\n"
                    "        proxy_pass $mesh_upstream;\n"
                    "        proxy_set_header Host $host;\n"
                    "        proxy_set_header X-Real-IP $remote_addr;\n"
                    "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
                    "    }\n"
                    "}\n",
                    public_domain, dns_ip, dns_port, svc_name, cfg.magic_dns_domain, svc_port);
            if (output_path) {
                fclose(fp);
                printf("Wrote nginx gateway config: %s (%s -> %s.%s:%d)\n",
                       output_path, public_domain, svc_name, cfg.magic_dns_domain, svc_port);
            }
            return 0;
        }
        if (output_path) {
            fp = fopen(output_path, "wb");
            if (!fp) {
                fprintf(stderr, "Failed to open output file: %s\n", output_path);
                return 1;
            }
        }
        fprintf(fp,
                "# Install to /etc/systemd/resolved.conf.d/turbop2p-magicdns.conf\n"
                "# then run: systemctl restart systemd-resolved\n"
                "[Resolve]\n");
        if (dns_port == 53) {
            fprintf(fp, "DNS=%s\n", dns_ip);
        } else {
            fprintf(fp, "DNS=%s:%d\n", dns_ip, dns_port);
        }
        fprintf(fp, "Domains=~%s\n", cfg.magic_dns_domain);
        if (output_path) {
            fclose(fp);
            printf("Wrote systemd-resolved Split-DNS config: %s (domain=~%s dns=%s:%d)\n",
                   output_path, cfg.magic_dns_domain, dns_ip, dns_port);
        }
        return 0;
    }

    if (strcmp(sub, "status") == 0 || strcmp(sub, "reload") == 0) {
        const char *node = MESHD_CTL_RPC_ADDR_DEFAULT;
        const char *api = NULL;
        const char *token = NULL;
        int raw = 0;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--api") == 0 && i + 1 < argc) {
                api = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (strcmp(argv[i], "--raw") == 0) {
                raw = 1;
            } else {
                fprintf(stderr, "Unknown dns %s option: %s\n", sub, argv[i]);
                return 1;
            }
        }
        if (api) {
            return strcmp(sub, "reload") == 0
                       ? meshctl_dns_api_call(api, "POST", "/v1/dns/reload", token, "")
                       : meshctl_dns_api_call(api, "GET", "/v1/dns", token, NULL);
        }
        if (strcmp(sub, "reload") == 0) {
            return meshctl_rpc_send(node, "/v1/dns/reload", "POST", token, raw);
        }
        return meshctl_rpc_send(node, "/v1/dns", "GET", token, raw);
    }

    meshctl_dns_print_usage();
    return 1;
}

/* ---- meshctl cluster (turbo_cmd) -----------------------------------------
 * Multi-node management: query a set of node RPC endpoints and aggregate, or
 * list the configured node inventory. Parsing is delegated to turbo_cmd from
 * turbo_parser.h so flags/help/validation follow the shared TurboUtils CLI
 * conventions. */

#define MESHCTL_CLUSTER_MAX_NODES 16u
#define MESHCTL_CLUSTER_VERSION "1.0"

typedef struct {
    int subcommand; /* 0 = status, 1 = list */
    char *nodes[MESHCTL_CLUSTER_MAX_NODES];
    uint32_t node_count;
    char *nodes_csv; /* comma-separated --node value (turbo_cmd single string) */
    char scratch[MESHCTL_CLUSTER_MAX_NODES][128]; /* split copies (input may be read-only) */
    char *token;
    bool raw;
} meshctl_cluster_opts_t;

static void meshctl_cluster_append_nodes(meshctl_cluster_opts_t *opts, const char *csv) {
    const char *cursor = csv;

    if (!opts || !csv || csv[0] == '\0')
        return;
    while (*cursor != '\0' && opts->node_count < MESHCTL_CLUSTER_MAX_NODES) {
        const char *start;
        size_t len;

        while (*cursor == ',' || *cursor == ' ')
            cursor++;
        start = cursor;
        while (*cursor != '\0' && *cursor != ',')
            cursor++;
        len = (size_t)(cursor - start);
        while (len > 0u && start[len - 1u] == ' ')
            len--;
        if (len > 0u && len < sizeof(opts->scratch[0])) {
            uint32_t index = opts->node_count;

            memcpy(opts->scratch[index], start, len);
            opts->scratch[index][len] = '\0';
            opts->nodes[index] = opts->scratch[index];
            opts->node_count++;
        }
    }
}

static int meshctl_cluster_parse(int argc, char **argv, meshctl_cluster_opts_t *opts) {
    int i;

    if (!opts || argc < 2 || !argv)
        return -1;
    memset(opts, 0, sizeof(*opts));

    if (strcmp(argv[1], "status") == 0) {
        opts->subcommand = 0;
    } else if (strcmp(argv[1], "list") == 0) {
        opts->subcommand = 1;
    } else {
        return -1;
    }

    for (i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--node") == 0 || strcmp(arg, "-n") == 0) {
            if (i + 1 >= argc)
                return -1;
            opts->nodes_csv = argv[++i];
            meshctl_cluster_append_nodes(opts, opts->nodes_csv);
        } else if (strncmp(arg, "--node=", 7) == 0) {
            opts->nodes_csv = (char *)(arg + 7);
            meshctl_cluster_append_nodes(opts, opts->nodes_csv);
        } else if (opts->subcommand == 0 &&
                   (strcmp(arg, "--token") == 0 || strcmp(arg, "-t") == 0)) {
            if (i + 1 >= argc)
                return -1;
            opts->token = argv[++i];
        } else if (opts->subcommand == 0 && strncmp(arg, "--token=", 8) == 0) {
            opts->token = (char *)(arg + 8);
        } else if (opts->subcommand == 0 && strcmp(arg, "--raw") == 0) {
            opts->raw = true;
        } else {
            return -1;
        }
    }
    return 0;
}

static int meshctl_run_cluster_status(meshctl_cluster_opts_t *opts) {
    uint32_t up = 0u;
    uint32_t down = 0u;

    if (opts->node_count == 0u) {
        fprintf(stderr, "cluster status requires at least one --node\n");
        return 1;
    }
    for (uint32_t i = 0u; i < opts->node_count; i++) {
        int ok = meshctl_rpc_send(opts->nodes[i], "/v1/status", "GET", opts->token,
                                  opts->raw);

        if (ok == 0) {
            printf("NODE %s: UP\n", opts->nodes[i]);
            up++;
        } else {
            printf("NODE %s: DOWN\n", opts->nodes[i]);
            down++;
        }
    }
    printf("CLUSTER STATUS nodes=%u up=%u down=%u\n", opts->node_count, up, down);
    return down > 0u ? 1 : 0;
}

static int meshctl_run_cluster(int argc, char **argv) {
    meshctl_cluster_opts_t opts;

    if (meshctl_cluster_parse(argc, argv, &opts) != 0)
        return 1;
    if (opts.subcommand == 1) {
        if (opts.node_count == 0u) {
            printf("CLUSTER LIST no nodes configured\n");
            return 0;
        }
        for (uint32_t i = 0u; i < opts.node_count; i++)
            printf("%u %s\n", i, opts.nodes[i]);
        return 0;
    }
    return meshctl_run_cluster_status(&opts);
}
static int meshctl_run_exit_node(int argc, char **argv) {
    const char *sub;
    const char *node = MESHD_CTL_RPC_ADDR_DEFAULT;
    const char *token = NULL;
    char endpoint[160] = {0};

    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl exit-node <status|set|clear|export-script> ...\n"
                "  status        [--node <host[:port]>] [--token <t>]\n"
                "  set           [--node <host[:port]>] --token <t> <exit-name|virtual-ip>\n"
                "  clear         [--node <host[:port]>] --token <t>\n"
                "  export-script -c <mesh.yaml> --role <client|router> [--peer-public-ip <ip>] [--wan-if <eth0>] [-o <script.sh>]\n");
        return 1;
    }
    sub = argv[0];

    if (strcmp(sub, "export-script") == 0) {
        meshctl_config_t cfg;
        const char *config_path = NULL;
        const char *role = NULL;
        const char *peer_public_ip = NULL;
        const char *wan_if = "eth0";
        const char *output_path = NULL;
        FILE *fp = stdout;

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                config_path = argv[++i];
            } else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
                role = argv[++i];
            } else if (strcmp(argv[i], "--peer-public-ip") == 0 && i + 1 < argc) {
                peer_public_ip = argv[++i];
            } else if (strcmp(argv[i], "--wan-if") == 0 && i + 1 < argc) {
                wan_if = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown exit-node export-script option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!config_path || !role ||
            (strcmp(role, "client") != 0 && strcmp(role, "router") != 0)) {
            fprintf(stderr, "export-script requires -c <mesh.yaml> and --role <client|router>\n");
            return 1;
        }
        meshctl_config_init(&cfg);
        if (meshctl_config_load(&cfg, config_path) != 0 ||
            meshctl_config_validate(&cfg) != 0) {
            return 1;
        }
        if (output_path) {
            fp = fopen(output_path, "wb");
            if (!fp) {
                fprintf(stderr, "Failed to open output file: %s\n", output_path);
                return 1;
            }
        }
        if (strcmp(role, "router") == 0) {
            fprintf(fp,
                    "#!/usr/bin/env bash\n"
                    "# Generated by meshctl exit-node export-script --role router\n"
                    "set -euo pipefail\n"
                    "ACTION=\"${1:-up}\"\n"
                    "WAN_IF=\"%s\"\n"
                    "MESH_CIDR=\"%s/%u\"\n"
                    "if [ \"$ACTION\" = \"down\" ]; then\n"
                    "  iptables -t nat -D POSTROUTING -s \"$MESH_CIDR\" -o \"$WAN_IF\" -j MASQUERADE 2>/dev/null || true\n"
                    "  echo \"Exit router NAT removed ($MESH_CIDR -> $WAN_IF)\"\n"
                    "  exit 0\n"
                    "fi\n"
                    "sysctl -w net.ipv4.ip_forward=1 >/dev/null\n"
                    "iptables -t nat -C POSTROUTING -s \"$MESH_CIDR\" -o \"$WAN_IF\" -j MASQUERADE 2>/dev/null || \\\n"
                    "  iptables -t nat -A POSTROUTING -s \"$MESH_CIDR\" -o \"$WAN_IF\" -j MASQUERADE\n"
                    "echo \"Exit router NAT active ($MESH_CIDR -> $WAN_IF)\"\n",
                    wan_if, cfg.virtual_ip, cfg.virtual_prefix);
        } else {
            fprintf(fp,
                    "#!/usr/bin/env bash\n"
                    "# Generated by meshctl exit-node export-script --role client\n"
                    "# Usage: sudo bash exit-client.sh [up|down]\n"
                    "set -euo pipefail\n"
                    "ACTION=\"${1:-up}\"\n"
                    "PEER_IP=\"%s\"\n"
                    "GW=\"$(ip route show default | awk '/default/ {print $3; exit}')\"\n"
                    "DEV=\"$(ip route show default | awk '/default/ {print $5; exit}')\"\n"
                    "if [ \"$ACTION\" = \"down\" ]; then\n"
                    "  ip route del 0.0.0.0/1 dev tun0 2>/dev/null || true\n"
                    "  ip route del 128.0.0.0/1 dev tun0 2>/dev/null || true\n"
                    "  if [ -n \"$PEER_IP\" ]; then ip route del \"$PEER_IP/32\" 2>/dev/null || true; fi\n"
                    "  echo \"Client exit-node routes removed\"\n"
                    "  exit 0\n"
                    "fi\n"
                    "if [ -n \"$PEER_IP\" ] && [ -n \"$GW\" ] && [ -n \"$DEV\" ]; then\n"
                    "  ip route replace \"$PEER_IP/32\" via \"$GW\" dev \"$DEV\"\n"
                    "fi\n"
                    "ip route replace 0.0.0.0/1 dev tun0\n"
                    "ip route replace 128.0.0.0/1 dev tun0\n"
                    "echo \"Client default egress routed via tun0 (bypass=$PEER_IP)\"\n",
                    peer_public_ip ? peer_public_ip : "");
        }
        if (output_path) {
            fclose(fp);
            printf("Wrote exit-node %s script: %s\n", role, output_path);
        }
        return 0;
    }

    if (strcmp(sub, "status") == 0 || strcmp(sub, "clear") == 0) {
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else {
                fprintf(stderr, "Unknown exit-node %s option: %s\n", sub, argv[i]);
                return 1;
            }
        }
        if (strchr(node, ':') != NULL) {
            snprintf(endpoint, sizeof(endpoint), "%s", node);
        } else {
            snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        }
        if (strcmp(sub, "clear") == 0) {
            if (!token || !token[0]) {
                fprintf(stderr, "exit-node clear requires --token <token>\n");
                return 1;
            }
            return meshctl_dns_api_call(endpoint, "DELETE", "/v1/exit-node", token, NULL);
        }
        return meshctl_dns_api_call(endpoint, "GET", "/v1/exit-node", token, NULL);
    }

    if (strcmp(sub, "set") == 0) {
        const char *target = NULL;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (argv[i][0] != '-' && !target) {
                target = argv[i];
            } else {
                fprintf(stderr, "Unknown exit-node set argument: %s\n", argv[i]);
                return 1;
            }
        }
        if (!token || !token[0] || !target || !target[0]) {
            fprintf(stderr, "exit-node set requires --token <token> <exit-name|virtual-ip>\n");
            return 1;
        }
        if (strchr(node, ':') != NULL) {
            snprintf(endpoint, sizeof(endpoint), "%s", node);
        } else {
            snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        }
        return meshctl_dns_api_call(endpoint, "POST", "/v1/exit-node", token, target);
    }

    fprintf(stderr, "Unknown exit-node subcommand: %s\n", sub);
    return 1;
}

static int meshctl_run_ca(int argc, char **argv) {
    const char *sub = NULL;
    const char *node = "127.0.0.1:18445";
    const char *token = NULL;
    char endpoint[160] = {0};

    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl ca <status|root|issue|revoke|trust-script> ...\n"
                "  status        [--node <host[:port]>]\n"
                "  root          [--node <host[:port]>] [-o <root-ca.pem>]\n"
                "  issue         [--node <host[:port]>] --token <t> <common-name> [--ip <ipv4>] [--ttl <sec>] [--cert-out <p>] [--key-out <p>]\n"
                "  revoke        [--node <host[:port]>] --token <t> <serial>\n"
                "  trust-script  --ca-file <root-ca.pem> [--os linux|macos|windows] [-o <script>]\n");
        return 1;
    }
    sub = argv[0];

    if (strcmp(sub, "trust-script") == 0) {
        const char *ca_file = NULL;
        const char *os_name = "linux";
        const char *output_path = NULL;
        FILE *fp = stdout;

        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--ca-file") == 0 && i + 1 < argc) {
                ca_file = argv[++i];
            } else if (strcmp(argv[i], "--os") == 0 && i + 1 < argc) {
                os_name = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown ca trust-script option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!ca_file || !ca_file[0]) {
            fprintf(stderr, "ca trust-script requires --ca-file <root-ca.pem>\n");
            return 1;
        }
        if (output_path) {
            fp = fopen(output_path, "wb");
            if (!fp) {
                fprintf(stderr, "Failed to open output file: %s\n", output_path);
                return 1;
            }
        }
        if (strcmp(os_name, "macos") == 0) {
            fprintf(fp,
                    "#!/usr/bin/env bash\n"
                    "# Generated by meshctl ca trust-script --os macos\n"
                    "set -euo pipefail\n"
                    "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"%s\"\n"
                    "echo \"Installed TurboP2P Mesh Root CA into macOS System Keychain\"\n",
                    ca_file);
        } else if (strcmp(os_name, "windows") == 0) {
            fprintf(fp,
                    "# Generated by meshctl ca trust-script --os windows (run in elevated PowerShell)\n"
                    "Import-Certificate -FilePath \"%s\" -CertStoreLocation Cert:\\LocalMachine\\Root\n",
                    ca_file);
        } else {
            fprintf(fp,
                    "#!/usr/bin/env bash\n"
                    "# Generated by meshctl ca trust-script --os linux\n"
                    "set -euo pipefail\n"
                    "if [ -d /usr/local/share/ca-certificates ]; then\n"
                    "  cp \"%s\" /usr/local/share/ca-certificates/turbop2p-mesh-ca.crt\n"
                    "  update-ca-certificates\n"
                    "elif [ -d /etc/pki/ca-trust/source/anchors ]; then\n"
                    "  cp \"%s\" /etc/pki/ca-trust/source/anchors/turbop2p-mesh-ca.crt\n"
                    "  update-ca-trust extract\n"
                    "else\n"
                    "  echo \"Unsupported Linux CA store; pass --cacert %s to curl\" >&2\n"
                    "  exit 1\n"
                    "fi\n"
                    "echo \"Installed TurboP2P Mesh Root CA into Linux system trust store\"\n",
                    ca_file, ca_file, ca_file);
        }
        if (output_path) {
            fclose(fp);
            printf("Wrote CA trust script (%s): %s\n", os_name, output_path);
        }
        return 0;
    }

    if (strcmp(sub, "status") == 0) {
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else {
                fprintf(stderr, "Unknown ca status option: %s\n", argv[i]);
                return 1;
            }
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        return meshctl_dns_api_call(endpoint, "GET", "/v1/ca/status", token, NULL);
    }

    if (strcmp(sub, "root") == 0) {
        const char *output_path = NULL;
        char pem[MESH_PKI_PEM_MAX_BYTES];
        size_t pem_len = 0u;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                output_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown ca root option: %s\n", argv[i]);
                return 1;
            }
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        if (mesh_pki_client_fetch_root(endpoint, 5000u, pem, sizeof(pem), &pem_len) != MESH_PKI_OK) {
            fprintf(stderr, "Failed to fetch root CA from %s\n", endpoint);
            return 1;
        }
        if (output_path) {
            FILE *fp = fopen(output_path, "wb");
            if (!fp || fwrite(pem, 1u, pem_len, fp) != pem_len) {
                if (fp) fclose(fp);
                fprintf(stderr, "Failed to write %s\n", output_path);
                return 1;
            }
            fclose(fp);
            printf("Wrote Root CA PEM: %s\n", output_path);
        } else {
            fwrite(pem, 1u, pem_len, stdout);
        }
        return 0;
    }

    if (strcmp(sub, "issue") == 0) {
        const char *cn = NULL;
        const char *ip_san = NULL;
        const char *cfg_path = NULL;
        const char *cert_out = NULL;
        const char *key_out = NULL;
        const char *ca_out = NULL;
        uint32_t ttl_sec = 0u;
        mesh_pki_bundle_v1_t leaf;
        const char *ips[1];
        char ca_pem[MESH_PKI_PEM_MAX_BYTES] = {0};

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0 || strcmp(argv[i], "--control") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                cfg_path = argv[++i];
            } else if (strcmp(argv[i], "--cn") == 0 && i + 1 < argc) {
                cn = argv[++i];
            } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
                ip_san = argv[++i];
            } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
                ttl_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--cert-out") == 0 && i + 1 < argc) {
                cert_out = argv[++i];
            } else if (strcmp(argv[i], "--key-out") == 0 && i + 1 < argc) {
                key_out = argv[++i];
            } else if (strcmp(argv[i], "--ca-out") == 0 && i + 1 < argc) {
                ca_out = argv[++i];
            } else if (argv[i][0] != '-' && !cn) {
                cn = argv[i];
            } else {
                fprintf(stderr, "Unknown ca issue argument: %s\n", argv[i]);
                return 1;
            }
        }
        if ((!token || !token[0]) && (!cfg_path || !cfg_path[0])) {
            fprintf(stderr, "ca issue requires (--token <admin-token> | -c <mesh.yaml>) <common-name>\n");
            return 1;
        }
        if (!cn || !cn[0]) {
            fprintf(stderr, "ca issue requires <common-name>\n");
            return 1;
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        ips[0] = ip_san;
        if (cfg_path && cfg_path[0] && (!token || !token[0])) {
            uint8_t seed[32];
            char node_name[64] = {0};
            char vip[32] = {0};
            int rc;
            if (mesh_auth_load_seed_from_config(cfg_path, seed, node_name, sizeof(node_name), vip, sizeof(vip)) != MESH_AUTH_OK) {
                fprintf(stderr, "Failed to load node Ed25519 identity from %s\n", cfg_path);
                return 1;
            }
            rc = mesh_netmap_client_self_ca_issue(
                endpoint, seed, node_name, vip, cn, NULL, 0u,
                ip_san ? ips : NULL, ip_san ? 1u : 0u, ttl_sec, 5000u,
                &leaf, ca_pem, sizeof(ca_pem));
            memset(seed, 0, sizeof(seed));
            if (rc == MESH_NETMAP_FORBIDDEN) {
                fprintf(stderr, "Forbidden: node '%s' is not authorized to issue cert for '%s'\n",
                        node_name, cn);
                return 1;
            }
            if (rc != MESH_NETMAP_OK) {
                fprintf(stderr, "Failed to self-issue certificate for %s via %s (rc=%d)\n",
                        cn, endpoint, rc);
                return 1;
            }
        } else {
            if (mesh_pki_client_issue(endpoint, token, cn, NULL, 0u,
                                      ip_san ? ips : NULL, ip_san ? 1u : 0u,
                                      ttl_sec, 5000u, &leaf, ca_pem, sizeof(ca_pem), NULL) != MESH_PKI_OK) {
                fprintf(stderr, "Failed to issue certificate for %s via %s\n", cn, endpoint);
                return 1;
            }
        }
        if (ca_out && ca_pem[0]) {
            FILE *fp = fopen(ca_out, "wb");
            if (fp) {
                (void)fwrite(ca_pem, 1u, strlen(ca_pem), fp);
                fclose(fp);
            }
        }
        if (cert_out) {
            FILE *fp = fopen(cert_out, "wb");
            if (!fp || fwrite(leaf.cert_pem, 1u, leaf.cert_pem_len, fp) != leaf.cert_pem_len) {
                if (fp) fclose(fp);
                mesh_pki_bundle_wipe(&leaf);
                fprintf(stderr, "Failed to write %s\n", cert_out);
                return 1;
            }
            fclose(fp);
        }
        if (key_out) {
            FILE *fp = fopen(key_out, "wb");
            if (!fp || fwrite(leaf.key_pem, 1u, leaf.key_pem_len, fp) != leaf.key_pem_len) {
                if (fp) fclose(fp);
                mesh_pki_bundle_wipe(&leaf);
                fprintf(stderr, "Failed to write %s\n", key_out);
                return 1;
            }
            fclose(fp);
        }
        printf("{\"serial\":%llu,\"sha256\":\"%s\",\"not_before_ms\":%llu,\"expires_at_ms\":%llu}\n",
               (unsigned long long)leaf.serial, leaf.sha256_hex,
               (unsigned long long)leaf.not_before_ms,
               (unsigned long long)leaf.expires_at_ms);
        mesh_pki_bundle_wipe(&leaf);
        return 0;
    }

    if (strcmp(sub, "revoke") == 0) {
        const char *serial_str = NULL;
        char body[64];
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (argv[i][0] != '-' && !serial_str) {
                serial_str = argv[i];
            } else {
                fprintf(stderr, "Unknown ca revoke argument: %s\n", argv[i]);
                return 1;
            }
        }
        if (!token || !token[0] || !serial_str || !serial_str[0]) {
            fprintf(stderr, "ca revoke requires --token <t> <serial>\n");
            return 1;
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        snprintf(body, sizeof(body), "{\"serial\":%llu}",
                 (unsigned long long)strtoull(serial_str, NULL, 10));
        return meshctl_dns_api_call(endpoint, "POST", "/v1/ca/revoke", token, body);
    }

    fprintf(stderr, "Unknown ca subcommand: %s\n", sub);
    return 1;
}

static int meshctl_run_auth(int argc, char **argv) {
    const char *sub = NULL;
    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl auth <token|register|verify> ...\n"
                "  token    -c <mesh.yaml> [--aud <service>] [--ttl <sec>]\n"
                "  register -c <mesh.yaml> [--node <host[:port]>] [--token <rpc-token>]\n"
                "  verify   --token <mesh1...> (--allow-node <hex64> | --node <host[:port]> [--rpc-token <t>]) [--aud <service>]\n");
        return 1;
    }
    sub = argv[0];
    if (strcmp(sub, "token") == 0) {
        const char *cfg_path = NULL;
        const char *aud = "*";
        uint32_t ttl = 0u;
        uint8_t seed[32];
        char name[64] = {0};
        char vip[32] = {0};
        mesh_auth_token_issue_v1_t req;
        char tok[MESH_AUTH_TOKEN_MAX_BYTES];

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                cfg_path = argv[++i];
            } else if (strcmp(argv[i], "--aud") == 0 && i + 1 < argc) {
                aud = argv[++i];
            } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
                ttl = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else {
                fprintf(stderr, "Unknown auth token option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!cfg_path) {
            fprintf(stderr, "auth token requires -c <mesh.yaml>\n");
            return 1;
        }
        if (mesh_auth_load_seed_from_config(cfg_path, seed, name, sizeof(name), vip, sizeof(vip)) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to load Ed25519 identity from %s\n", cfg_path);
            return 1;
        }
        memset(&req, 0, sizeof(req));
        req.private_key_32 = seed;
        req.node_name = name;
        req.virtual_ip = vip;
        req.audience = aud;
        req.ttl_seconds = ttl;
        {
            int rc = mesh_auth_issue_token(&req, tok, sizeof(tok));
            memset(seed, 0, sizeof(seed));
            if (rc != MESH_AUTH_OK) {
                fprintf(stderr, "Failed to sign Ed25519 token (rc=%d)\n", rc);
                return 1;
            }
            printf("%s\n", tok);
            return 0;
        }
    }
    if (strcmp(sub, "register") == 0) {
        const char *cfg_path = NULL;
        const char *node = "127.0.0.1:7878";
        const char *rpc_token = NULL;
        uint8_t seed[32];
        char name[64] = {0};
        char vip[32] = {0};
        char endpoint[160] = {0};
        int rc;

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                cfg_path = argv[++i];
            } else if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if ((strcmp(argv[i], "--token") == 0 || strcmp(argv[i], "--rpc-token") == 0) && i + 1 < argc) {
                rpc_token = argv[++i];
            } else {
                fprintf(stderr, "Unknown auth register option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!cfg_path) {
            fprintf(stderr, "auth register requires -c <mesh.yaml>\n");
            return 1;
        }
        if (mesh_auth_load_seed_from_config(cfg_path, seed, name, sizeof(name), vip, sizeof(vip)) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to load Ed25519 identity from %s\n", cfg_path);
            return 1;
        }
        if (strncmp(node, "http://", 7u) == 0) node += 7u;
        snprintf(endpoint, sizeof(endpoint), "%s", node);
        if (!strchr(endpoint, ':')) {
            snprintf(endpoint, sizeof(endpoint), "%s:%d", node, MESHD_CTL_RPC_PORT_DEFAULT);
        }
        rc = mesh_auth_register_identity_http(endpoint, rpc_token, seed, name, vip,
                                              MESHD_CTL_RPC_TIMEOUT_MS);
        memset(seed, 0, sizeof(seed));
        if (rc != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to register Ed25519 identity with %s (rc=%d)\n", endpoint, rc);
            return 1;
        }
        printf("Registered Ed25519 identity for %s (%s) at %s\n",
               name[0] ? name : "node", vip[0] ? vip : "-", endpoint);
        return 0;
    }
    if (strcmp(sub, "verify") == 0) {
        const char *tok = NULL;
        const char *aud = NULL;
        const char *api_node = NULL;
        const char *rpc_token = NULL;
        const char *nodes[MESH_AUTH_MAX_TRUSTED_NODES];
        char fetched[MESH_AUTH_MAX_TRUSTED_NODES][65];
        size_t fetched_count = 0u;
        size_t node_count = 0u;
        mesh_auth_verify_policy_v1_t pol;
        mesh_auth_claims_v1_t claims;

        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                tok = argv[++i];
            } else if (strcmp(argv[i], "--allow-node") == 0 && i + 1 < argc) {
                if (node_count < MESH_AUTH_MAX_TRUSTED_NODES) nodes[node_count++] = argv[++i];
            } else if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                api_node = argv[++i];
            } else if (strcmp(argv[i], "--rpc-token") == 0 && i + 1 < argc) {
                rpc_token = argv[++i];
            } else if (strcmp(argv[i], "--aud") == 0 && i + 1 < argc) {
                aud = argv[++i];
            } else {
                fprintf(stderr, "Unknown auth verify option: %s\n", argv[i]);
                return 1;
            }
        }
        if (api_node && api_node[0]) {
            char endpoint[160] = {0};
            if (strncmp(api_node, "http://", 7u) == 0) api_node += 7u;
            snprintf(endpoint, sizeof(endpoint), "%s", api_node);
            if (!strchr(endpoint, ':')) {
                snprintf(endpoint, sizeof(endpoint), "%s:%d", api_node, MESHD_CTL_RPC_PORT_DEFAULT);
            }
            if (mesh_auth_fetch_trusted_nodes_http(endpoint, rpc_token,
                                                   MESHD_CTL_RPC_TIMEOUT_MS,
                                                   fetched, MESH_AUTH_MAX_TRUSTED_NODES,
                                                   &fetched_count) != MESH_AUTH_OK) {
                fprintf(stderr, "Failed to fetch trusted Ed25519 identities from %s\n", endpoint);
                return 1;
            }
            for (size_t i = 0u; i < fetched_count && node_count < MESH_AUTH_MAX_TRUSTED_NODES; i++) {
                nodes[node_count++] = fetched[i];
            }
        }
        if (!tok || node_count == 0u) {
            fprintf(stderr, "auth verify requires --token <tok> and (--allow-node <hex64> | --node <host[:port]>)\n");
            return 1;
        }
        memset(&pol, 0, sizeof(pol));
        pol.trusted_node_ids = nodes;
        pol.trusted_node_id_count = node_count;
        pol.expected_audience = aud;
        {
            int rc = mesh_auth_verify_token(tok, &pol, &claims);
            if (rc != MESH_AUTH_OK) {
                fprintf(stderr, "Token verification failed (rc=%d)\n", rc);
                return 1;
            }
            printf("{\"ok\":true,\"node_name\":\"%s\",\"node_id\":\"%s\",\"virtual_ip\":\"%s\",\"audience\":\"%s\",\"expires_sec\":%llu}\n",
                   claims.node_name, claims.node_id_hex, claims.virtual_ip,
                   claims.audience, (unsigned long long)claims.expires_sec);
            return 0;
        }
    }
    fprintf(stderr, "Unknown auth subcommand: %s\n", sub);
    return 1;
}

static int meshctl_run_ssh(int argc, char **argv) {
    const char *sub = NULL;
    const char *node = "127.0.0.1:18445";
    const char *token = NULL;
    char endpoint[160] = {0};

    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl ssh <export-key|authorized-keys|sync-keys> ...\n"
                "  export-key       -c <mesh.yaml> [--priv-out <path>] [--pub-out <path>]\n"
                "  authorized-keys  [--node <host[:port]>] [--token <t>] [-o <path>]\n"
                "  sync-keys        [--node <host[:port]>] [--token <t>] --target <authorized_keys>\n");
        return 1;
    }
    sub = argv[0];

    if (strcmp(sub, "export-key") == 0) {
        const char *cfg_path = NULL;
        const char *priv_out = NULL;
        const char *pub_out = NULL;
        uint8_t seed[32];
        uint8_t pub32[32];
        char name[64] = {0};
        char vip[32] = {0};
        char comment[128];
        char priv_pem[2048];
        size_t priv_len = 0u;
        char pub_line[256];

        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
                cfg_path = argv[++i];
            } else if (strcmp(argv[i], "--priv-out") == 0 && i + 1 < argc) {
                priv_out = argv[++i];
            } else if (strcmp(argv[i], "--pub-out") == 0 && i + 1 < argc) {
                pub_out = argv[++i];
            } else {
                fprintf(stderr, "Unknown ssh export-key option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!cfg_path) {
            fprintf(stderr, "ssh export-key requires -c <mesh.yaml>\n");
            return 1;
        }
        if (mesh_auth_load_seed_from_config(cfg_path, seed, name, sizeof(name), vip, sizeof(vip)) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to load Ed25519 identity from %s\n", cfg_path);
            return 1;
        }
        snprintf(comment, sizeof(comment), "turbop2p:%s%s%s",
                 name[0] ? name : "node", vip[0] ? "@" : "", vip);
        if (mesh_mgmt_ed25519_public_from_private(seed, pub32) != MESH_MGMT_CRYPTO_OK ||
            mesh_auth_format_openssh_pubkey(pub32, comment, pub_line, sizeof(pub_line)) != MESH_AUTH_OK ||
            mesh_auth_export_openssh_privkey(seed, comment, priv_pem, sizeof(priv_pem), &priv_len) != MESH_AUTH_OK) {
            memset(seed, 0, sizeof(seed));
            fprintf(stderr, "Failed to export OpenSSH Ed25519 key\n");
            return 1;
        }
        memset(seed, 0, sizeof(seed));
        if (priv_out) {
            FILE *fp = fopen(priv_out, "wb");
            if (!fp || fwrite(priv_pem, 1u, priv_len, fp) != priv_len) {
                if (fp) fclose(fp);
                memset(priv_pem, 0, sizeof(priv_pem));
                fprintf(stderr, "Failed to write %s\n", priv_out);
                return 1;
            }
            fclose(fp);
#ifndef _WIN32
            (void)chmod(priv_out, 0600);
#endif
            printf("Wrote OpenSSH private key: %s\n", priv_out);
        }
        memset(priv_pem, 0, sizeof(priv_pem));
        if (pub_out) {
            FILE *fp = fopen(pub_out, "wb");
            if (!fp || fputs(pub_line, fp) == EOF) {
                if (fp) fclose(fp);
                fprintf(stderr, "Failed to write %s\n", pub_out);
                return 1;
            }
            fclose(fp);
            printf("Wrote OpenSSH public key: %s\n", pub_out);
        } else {
            fputs(pub_line, stdout);
        }
        return 0;
    }

    if (strcmp(sub, "authorized-keys") == 0 || strcmp(sub, "sync-keys") == 0) {
        const char *out_path = NULL;
        const char *target_path = NULL;
        char text[32768];
        size_t text_len = 0u;
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--addr") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                out_path = argv[++i];
            } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
                target_path = argv[++i];
            } else {
                fprintf(stderr, "Unknown ssh %s option: %s\n", sub, argv[i]);
                return 1;
            }
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:18445", node);
        if (mesh_auth_fetch_ssh_keys_http(endpoint, token, 5000u, text, sizeof(text), &text_len) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to fetch SSH authorized keys from %s\n", endpoint);
            return 1;
        }
        if (strcmp(sub, "sync-keys") == 0) {
            const char *lines[MESH_AUTH_MAX_TRUSTED_NODES];
            size_t line_count = 0u;
            char *cur = text;
            if (!target_path || !target_path[0]) {
                fprintf(stderr, "ssh sync-keys requires --target <authorized_keys>\n");
                return 1;
            }
            while (cur && *cur && line_count < MESH_AUTH_MAX_TRUSTED_NODES) {
                char *nl = strchr(cur, '\n');
                if (nl) *nl = '\0';
                if (strncmp(cur, "ssh-ed25519 ", 12u) == 0) {
                    lines[line_count++] = cur;
                }
                cur = nl ? (nl + 1) : NULL;
            }
            if (mesh_auth_sync_authorized_keys(target_path, lines, line_count) != MESH_AUTH_OK) {
                fprintf(stderr, "Failed to sync authorized_keys at %s\n", target_path);
                return 1;
            }
            printf("Synced %zu mesh SSH key(s) into %s\n", line_count, target_path);
            return 0;
        }
        if (out_path) {
            FILE *fp = fopen(out_path, "wb");
            if (!fp || fwrite(text, 1u, text_len, fp) != text_len) {
                if (fp) fclose(fp);
                fprintf(stderr, "Failed to write %s\n", out_path);
                return 1;
            }
            fclose(fp);
            printf("Wrote authorized_keys: %s\n", out_path);
        } else {
            fwrite(text, 1u, text_len, stdout);
        }
        return 0;
    }

    fprintf(stderr, "Unknown ssh subcommand: %s\n", sub);
    return 1;
}

static int meshctl_run_auth_key(int argc, char **argv) {
    const char *sub = NULL;
    const char *node = "127.0.0.1:7878";
    const char *token = NULL;
    char endpoint[160] = {0};

    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl auth-key <create|list|revoke> ...\n"
                "  create --node <host:port> --token <admin-token> [--reusable] [--max-uses <n>] [--ttl <sec>] [--allow-dns <csv>]\n"
                "  list   --node <host:port> --token <admin-token>\n"
                "  revoke --node <host:port> --token <admin-token> <key-id>\n");
        return 1;
    }
    sub = argv[0];
    if (strcmp(sub, "create") == 0) {
        int reusable = 0;
        uint32_t max_uses = 1u;
        uint32_t ttl_sec = 3600u;
        const char *allow_dns = NULL;
        char kid[24] = {0};
        char secret[MESH_NETMAP_AUTHKEY_MAX_LEN] = {0};
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--api") == 0 || strcmp(argv[i], "--control") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (strcmp(argv[i], "--reusable") == 0) {
                reusable = 1;
            } else if (strcmp(argv[i], "--max-uses") == 0 && i + 1 < argc) {
                max_uses = (uint32_t)strtoul(argv[++i], NULL, 10);
                if (max_uses > 1u) reusable = 1;
            } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
                ttl_sec = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--allow-dns") == 0 && i + 1 < argc) {
                allow_dns = argv[++i];
            } else {
                fprintf(stderr, "Unknown auth-key create option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!token || !token[0]) {
            fprintf(stderr, "auth-key create requires --token <admin-token>\n");
            return 1;
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:%d", node, MESHD_CTL_RPC_PORT_DEFAULT);
        if (mesh_netmap_client_create_authkey(endpoint, token, reusable, max_uses,
                                              ttl_sec, allow_dns, MESHD_CTL_RPC_TIMEOUT_MS,
                                              kid, sizeof(kid), secret, sizeof(secret)) != MESH_NETMAP_OK) {
            fprintf(stderr, "Failed to create auth key via %s\n", endpoint);
            return 1;
        }
        printf("{\"id\":\"%s\",\"auth_key\":\"%s\",\"reusable\":%s,\"ttl_seconds\":%u}\n",
               kid, secret, reusable ? "true" : "false", (unsigned)ttl_sec);
        memset(secret, 0, sizeof(secret));
        return 0;
    }
    if (strcmp(sub, "list") == 0) {
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--api") == 0 || strcmp(argv[i], "--control") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else {
                fprintf(stderr, "Unknown auth-key list option: %s\n", argv[i]);
                return 1;
            }
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:%d", node, MESHD_CTL_RPC_PORT_DEFAULT);
        return meshctl_dns_api_call(endpoint, "GET", "/v1/auth-keys", token, NULL);
    }
    if (strcmp(sub, "revoke") == 0) {
        const char *kid = NULL;
        char path[96];
        for (int i = 1; i < argc; i++) {
            if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--api") == 0 || strcmp(argv[i], "--control") == 0) && i + 1 < argc) {
                node = argv[++i];
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                token = argv[++i];
            } else if (argv[i][0] != '-' && !kid) {
                kid = argv[i];
            } else {
                fprintf(stderr, "Unknown auth-key revoke option: %s\n", argv[i]);
                return 1;
            }
        }
        if (!token || !kid) {
            fprintf(stderr, "auth-key revoke requires --token <admin-token> <key-id>\n");
            return 1;
        }
        if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
        else snprintf(endpoint, sizeof(endpoint), "%s:%d", node, MESHD_CTL_RPC_PORT_DEFAULT);
        snprintf(path, sizeof(path), "/v1/auth-keys/%s", kid);
        return meshctl_dns_api_call(endpoint, "DELETE", path, token, NULL);
    }
    fprintf(stderr, "Unknown auth-key subcommand: %s\n", sub);
    return 1;
}

static int meshctl_load_or_create_seed_file(const char *key_path, uint8_t out_seed32[32]) {
    FILE *fp = fopen(key_path, "rb");
    if (fp) {
        char raw[128] = {0};
        size_t n = fread(raw, 1u, sizeof(raw) - 1u, fp);
        fclose(fp);
        while (n > 0u && isspace((unsigned char)raw[n - 1u])) raw[--n] = '\0';
        if (n == 64u) {
            for (size_t i = 0u; i < 32u; i++) {
                unsigned int byte_val = 0u;
                if (sscanf(raw + i * 2u, "%2x", &byte_val) != 1) return -1;
                out_seed32[i] = (uint8_t)byte_val;
            }
            memset(raw, 0, sizeof(raw));
            return 0;
        }
        memset(raw, 0, sizeof(raw));
        return -1;
    }
    if (salts_crypto_random(out_seed32, 32u) != SALTS_CRYPTO_OK) return -1;
    fp = fopen(key_path, "wb");
    if (!fp) return -1;
    for (size_t i = 0u; i < 32u; i++) {
        fprintf(fp, "%02x", (unsigned)out_seed32[i]);
    }
    fputc('\n', fp);
    fclose(fp);
#ifndef _WIN32
    (void)chmod(key_path, 0600);
#endif
    return 0;
}

static int meshctl_run_enroll(int argc, char **argv) {
    const char *control = NULL;
    const char *auth_key = NULL;
    const char *node_name = NULL;
    const char *state_dir = NULL;
    const char *endpoint = NULL;
    const char *advertise_ip = NULL;
    const char *magic_dns_listen = NULL;
    uint16_t listen_port = 8084u;
    int is_relay = 0;
    int offline = 0;
    char key_path[320];
    char netmap_path[320];
    char yaml_path[320];
    char ca_path[320];
    uint8_t seed[32];
    char ed_hex[65];
    char x_hex[65];
    mesh_netmap_node_v1_t enrolled;
    mesh_netmap_snapshot_v1_t snap;
    char *netmap_json = NULL;
    size_t netmap_len = 0u;
    char *yaml_buf = NULL;
    size_t yaml_len = 0u;

    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--control") == 0 || strcmp(argv[i], "--node") == 0) && i + 1 < argc) {
            control = argv[++i];
        } else if (strcmp(argv[i], "--auth-key") == 0 && i + 1 < argc) {
            auth_key = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            node_name = argv[++i];
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) {
            endpoint = argv[++i];
        } else if (strcmp(argv[i], "--advertise-ip") == 0 && i + 1 < argc) {
            advertise_ip = argv[++i];
        } else if (strcmp(argv[i], "--listen-port") == 0 && i + 1 < argc) {
            listen_port = (uint16_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--magic-dns-listen") == 0 && i + 1 < argc) {
            magic_dns_listen = argv[++i];
        } else if (strcmp(argv[i], "--relay") == 0) {
            is_relay = 1;
        } else if (strcmp(argv[i], "--offline") == 0) {
            offline = 1;
        } else {
            fprintf(stderr, "Unknown enroll option: %s\n", argv[i]);
            return 1;
        }
    }
    if (!state_dir || (!offline && !control)) {
        fprintf(stderr,
                "Usage: meshctl enroll --control <host:port> --dir <state-dir> [--auth-key <tskey-mesh-...>] [--name <node>]\n"
                "                      [--endpoint <ip:port>] [--advertise-ip <ip>] [--listen-port <port>] [--magic-dns-listen <ip:port>] [--relay]\n"
                "   or: meshctl enroll --offline --dir <state-dir>   (rebuild mesh.yaml from cached netmap.json)\n");
        return 1;
    }

    (void)fs_mkdir(state_dir, 0755);
    snprintf(key_path, sizeof(key_path), "%s/transport.key", state_dir);
    snprintf(netmap_path, sizeof(netmap_path), "%s/netmap.json", state_dir);
    snprintf(yaml_path, sizeof(yaml_path), "%s/mesh.yaml", state_dir);
    snprintf(ca_path, sizeof(ca_path), "%s/ca-root.pem", state_dir);

    if (meshctl_load_or_create_seed_file(key_path, seed) != 0 ||
        mesh_netmap_derive_keypair_hex(seed, ed_hex, x_hex) != MESH_NETMAP_OK) {
        fprintf(stderr, "Failed to initialize node identity key in %s\n", key_path);
        return 1;
    }

    memset(&enrolled, 0, sizeof(enrolled));
    if (!offline) {
        char ep_buf[128] = {0};
        if (endpoint && endpoint[0]) {
            snprintf(ep_buf, sizeof(ep_buf), "%s", endpoint);
        } else if (advertise_ip && advertise_ip[0]) {
            snprintf(ep_buf, sizeof(ep_buf), "%s:%u", advertise_ip, (unsigned)listen_port);
        }
        if (auth_key || node_name) {
            int rc;
            if (!node_name || !node_name[0]) {
                memset(seed, 0, sizeof(seed));
                fprintf(stderr, "enroll requires --name <node>\n");
                return 1;
            }
            rc = mesh_netmap_client_enroll(control, auth_key, seed, node_name,
                                           ep_buf[0] ? ep_buf : NULL, is_relay,
                                           MESHD_CTL_RPC_TIMEOUT_MS, &enrolled);
            if (rc != MESH_NETMAP_OK) {
                memset(seed, 0, sizeof(seed));
                fprintf(stderr, "Enrollment failed against %s (rc=%d)\n", control, rc);
                return 1;
            }
            printf("Enrolled node '%s' -> %s (%s)\n",
                   enrolled.node_name, enrolled.virtual_ip, enrolled.fqdn);
        }

        netmap_json = (char *)calloc(1u, 65536u);
        if (!netmap_json) {
            memset(seed, 0, sizeof(seed));
            return 1;
        }
        if (mesh_netmap_client_fetch_netmap(
                control, seed,
                enrolled.node_name[0] ? enrolled.node_name : (node_name ? node_name : "node"),
                enrolled.virtual_ip, NULL, MESHD_CTL_RPC_TIMEOUT_MS,
                netmap_json, 65536u, &netmap_len) != MESH_NETMAP_OK) {
            free(netmap_json);
            memset(seed, 0, sizeof(seed));
            fprintf(stderr, "Failed to fetch Network Map from %s\n", control);
            return 1;
        }
        if (mesh_netmap_snapshot_save_file(netmap_path, netmap_json, netmap_len) != MESH_NETMAP_OK ||
            mesh_netmap_snapshot_parse_json(netmap_json, netmap_len, &snap) != MESH_NETMAP_OK) {
            free(netmap_json);
            memset(seed, 0, sizeof(seed));
            fprintf(stderr, "Failed to save/parse Network Map in %s\n", netmap_path);
            return 1;
        }
        free(netmap_json);

        if (snap.ca_enabled) {
            char ca_pem[MESH_PKI_PEM_MAX_BYTES];
            size_t ca_len = 0u;
            if (mesh_pki_client_fetch_root(control, MESHD_CTL_RPC_TIMEOUT_MS,
                                           ca_pem, sizeof(ca_pem), &ca_len) == MESH_PKI_OK) {
                FILE *fp = fopen(ca_path, "wb");
                if (fp) {
                    (void)fwrite(ca_pem, 1u, ca_len, fp);
                    fclose(fp);
                    printf("Saved root CA certificate: %s\n", ca_path);
                }
            }
        }
    } else {
        if (mesh_netmap_snapshot_load_file(netmap_path, &snap) != MESH_NETMAP_OK) {
            memset(seed, 0, sizeof(seed));
            fprintf(stderr, "Failed to load cached Network Map from %s\n", netmap_path);
            return 1;
        }
        printf("Loaded offline cached Network Map (generation=%llu, nodes=%zu)\n",
               (unsigned long long)snap.generation, snap.node_count);
    }
    memset(seed, 0, sizeof(seed));

    if (!advertise_ip && endpoint && endpoint[0] &&
        strncmp(endpoint, "ws://", 5u) != 0 &&
        strncmp(endpoint, "wss://", 6u) != 0) {
        static char adv_buf[96];
        const char *colon = strchr(endpoint, ':');
        if (colon && (size_t)(colon - endpoint) < sizeof(adv_buf)) {
            memcpy(adv_buf, endpoint, (size_t)(colon - endpoint));
            adv_buf[colon - endpoint] = '\0';
            advertise_ip = adv_buf;
        }
    }

    yaml_buf = (char *)calloc(1u, 32768u);
    if (!yaml_buf) return 1;
    if (mesh_netmap_generate_node_yaml(&snap, ed_hex, key_path, listen_port,
                                       advertise_ip, magic_dns_listen, NULL,
                                       yaml_buf, 32768u, &yaml_len) != MESH_NETMAP_OK) {
        free(yaml_buf);
        fprintf(stderr, "Failed to generate node mesh.yaml from Network Map\n");
        return 1;
    }
    if (control && control[0] && yaml_len + 512u < 32768u) {
        int extra = snprintf(yaml_buf + yaml_len, 32768u - yaml_len,
                             "control_url: %s\nnetmap_cache_file: %s\n",
                             control, netmap_path);
        if (extra > 0) yaml_len += (size_t)extra;
    }
    if (mesh_netmap_snapshot_save_file(yaml_path, yaml_buf, yaml_len) != MESH_NETMAP_OK) {
        free(yaml_buf);
        fprintf(stderr, "Failed to write %s\n", yaml_path);
        return 1;
    }
    free(yaml_buf);
    printf("Synced Network Map (generation=%llu, nodes=%zu) -> %s\n",
           (unsigned long long)snap.generation, snap.node_count, yaml_path);
    return 0;
}

static int meshctl_run_netmap(int argc, char **argv) {
    const char *node = "127.0.0.1:7878";
    const char *cfg_path = NULL;
    const char *admin_token = NULL;
    const char *out_path = NULL;
    char endpoint[160];
    char *json_buf;
    size_t json_len = 0u;
    uint8_t seed[32];
    char name[64] = {0};
    char vip[32] = {0};
    int has_seed = 0;

    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "--node") == 0 || strcmp(argv[i], "--control") == 0 || strcmp(argv[i], "--api") == 0) && i + 1 < argc) {
            node = argv[++i];
        } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            admin_token = argv[++i];
        } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown netmap option: %s\n", argv[i]);
            return 1;
        }
    }
    if (cfg_path) {
        if (mesh_auth_load_seed_from_config(cfg_path, seed, name, sizeof(name), vip, sizeof(vip)) != MESH_AUTH_OK) {
            fprintf(stderr, "Failed to load node identity from %s\n", cfg_path);
            return 1;
        }
        has_seed = 1;
    }
    if (strchr(node, ':') != NULL) snprintf(endpoint, sizeof(endpoint), "%s", node);
    else snprintf(endpoint, sizeof(endpoint), "%s:%d", node, MESHD_CTL_RPC_PORT_DEFAULT);
    json_buf = (char *)calloc(1u, 65536u);
    if (!json_buf) {
        if (has_seed) memset(seed, 0, sizeof(seed));
        return 1;
    }
    if (mesh_netmap_client_fetch_netmap(endpoint, has_seed ? seed : NULL, name, vip,
                                        admin_token, MESHD_CTL_RPC_TIMEOUT_MS,
                                        json_buf, 65536u, &json_len) != MESH_NETMAP_OK) {
        free(json_buf);
        if (has_seed) memset(seed, 0, sizeof(seed));
        fprintf(stderr, "Failed to fetch Network Map from %s\n", endpoint);
        return 1;
    }
    if (has_seed) memset(seed, 0, sizeof(seed));
    if (out_path) {
        if (mesh_netmap_snapshot_save_file(out_path, json_buf, json_len) != MESH_NETMAP_OK) {
            free(json_buf);
            fprintf(stderr, "Failed to write %s\n", out_path);
            return 1;
        }
        printf("Saved Network Map to %s (%zu bytes)\n", out_path, json_len);
    } else {
        fwrite(json_buf, 1u, json_len, stdout);
        fputc('\n', stdout);
    }
    free(json_buf);
    return 0;
}

static int meshctl_run_ws(int argc, char **argv) {
    const char *sub = NULL;
    const char *domain = "bj.my-photo.xyz";
    const char *ws_listen = "127.0.0.1:18444";
    const char *ws_path = "/mesh-ws";
    const char *control_listen = NULL;

    if (argc < 1) {
        fprintf(stderr,
                "Usage: meshctl ws nginx-snippet [--domain <host>] [--ws-listen <ip:port>] [--ws-path </path>] [--control-listen <ip:port>]\n");
        return 1;
    }
    sub = argv[0];
    if (strcmp(sub, "nginx-snippet") != 0) {
        fprintf(stderr, "Unknown ws subcommand: %s\n", sub);
        return 1;
    }
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc) {
            domain = argv[++i];
        } else if (strcmp(argv[i], "--ws-listen") == 0 && i + 1 < argc) {
            ws_listen = argv[++i];
        } else if (strcmp(argv[i], "--ws-path") == 0 && i + 1 < argc) {
            ws_path = argv[++i];
        } else if (strcmp(argv[i], "--control-listen") == 0 && i + 1 < argc) {
            control_listen = argv[++i];
        } else {
            fprintf(stderr, "Unknown ws nginx-snippet option: %s\n", argv[i]);
            return 1;
        }
    }
    printf("# Add inside your existing port-443 HTTPS server { server_name %s; ... } block\n"
           "# Zero new firewall ports required: P2P Noise XX tunnels over wss://%s%s\n"
           "location = %s {\n"
           "    proxy_pass http://%s;\n"
           "    proxy_http_version 1.1;\n"
           "    proxy_set_header Upgrade $http_upgrade;\n"
           "    proxy_set_header Connection \"upgrade\";\n"
           "    proxy_set_header Host $host;\n"
           "    proxy_read_timeout 3600s;\n"
           "    proxy_send_timeout 3600s;\n"
           "    proxy_buffering off;\n"
           "}\n",
           domain, domain, ws_path, ws_path, ws_listen);
    if (control_listen && control_listen[0]) {
        printf("\n# Optional: also expose Control Plane API over port 443\n"
               "location /v1/ {\n"
               "    proxy_pass http://%s;\n"
               "    proxy_http_version 1.1;\n"
               "    proxy_set_header Host $host;\n"
               "}\n",
               control_listen);
    }
    return 0;
}

#ifndef MESHCTL_NO_MAIN
int main(int argc, char **argv) {
    const char *command = NULL;
    const char *config_path = NULL;
    int i = 0;

    if (argc < 2) {
        meshctl_print_usage(argv[0]);
        return 1;
    }

    command = argv[1];

    if (meshctl_product_is_command(command)) {
        return meshctl_product_run(argc, argv);
    }
    if (strcmp(command, "genkey") == 0) {
        return meshctl_run_genkey();
    }

    if (strcmp(command, "init") == 0) {
        return meshctl_run_init(argc - 2, argv + 2);
    }

    if (strcmp(command, "dns") == 0) {
        return meshctl_run_dns(argc - 2, argv + 2);
    }

    if (strcmp(command, "exit-node") == 0) {
        return meshctl_run_exit_node(argc - 2, argv + 2);
    }

    if (strcmp(command, "ca") == 0) {
        return meshctl_run_ca(argc - 2, argv + 2);
    }

    if (strcmp(command, "auth") == 0) {
        return meshctl_run_auth(argc - 2, argv + 2);
    }

    if (strcmp(command, "ssh") == 0) {
        return meshctl_run_ssh(argc - 2, argv + 2);
    }

    if (strcmp(command, "auth-key") == 0) {
        return meshctl_run_auth_key(argc - 2, argv + 2);
    }

    if (strcmp(command, "enroll") == 0) {
        return meshctl_run_enroll(argc - 2, argv + 2);
    }

    if (strcmp(command, "netmap") == 0) {
        return meshctl_run_netmap(argc - 2, argv + 2);
    }

    if (strcmp(command, "ws") == 0) {
        return meshctl_run_ws(argc - 2, argv + 2);
    }

    if (strcmp(command, "rpc") == 0) {
        return meshctl_run_rpc(argc - 2, argv + 2);
    }

    if (strcmp(command, "cluster") == 0) {
        return meshctl_run_cluster(argc - 1, argv + 1);
    }

    for (i = 2; i < argc; i++) {
        if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            config_path = argv[i + 1];
            i++;
        }
    }

    if (!config_path) {
        meshctl_print_usage(argv[0]);
        return 1;
    }

    if (strcmp(command, "doctor") == 0) {
        return meshctl_run_doctor(config_path);
    }

    if (strcmp(command, "up") == 0) {
        return meshctl_run_up(config_path);
    }

    meshctl_print_usage(argv[0]);
    return 1;
}
#endif
