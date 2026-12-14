#include <turbo_mesh.h>
#include <turbo_tunnel.h>
#include <file/fs.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <core/platform.h>
#include <core/tlog.h>
#include <threads/threads.h>
#include "mesh_mgmt_agent_runtime.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_execution_rpc_control.h"
#include "mesh_mgmt_execution_wire.h"
#include "mesh_mgmt_identity.h"
#include "mesh_mgmt_mesh_bridge.h"
#include "mesh_config.h"
#include "mesh_runtime_health.h"
#include "meshd_key_file.h"
#include "mesh_dns_service.h"
#include "mesh_pki.h"
#include "mesh_auth.h"
#include "mesh_netmap.h"
#include "mesh_ws_tunnel.h"
#include "meshd_dashboard_html.h"
#include <json_parser.h>
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
#include "meshd_network_control.h"
#include <core/error_codes.h>
#endif
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
#include "mesh_mgmt_execution_node.h"
#include "meshd_execution_config.h"
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#ifndef _WIN32
#include <sys/file.h>
#endif

static int meshd_try_lock_exclusive_file(file_t fd) {
#ifdef _WIN32
    return fs_lock(fd, SALTS_FS_LOCK_EXCLUSIVE | SALTS_FS_LOCK_NONBLOCK, 0, 1u);
#else
    return flock((int)fd, LOCK_EX | LOCK_NB) == 0 ? 0 : -1;
#endif
}

static void meshd_unlock_exclusive_file(file_t fd) {
#ifdef _WIN32
    (void)fs_unlock(fd, 0, 1u);
#else
    (void)flock((int)fd, LOCK_UN);
#endif
}

#define MESH_SNAPSHOT_VERSION 2

#define MESHD_MGMT_HTTP_HEADER_MAX_SIZE 8192u
#define MESHD_MGMT_HTTP_RECV_CHUNK_SIZE 2048u
#define MESHD_MGMT_HTTP_READ_TIMEOUT_MS 10000u
/* Concurrent partially-read RPC requests progressed by the owner loop. */
#define MESHD_MGMT_MAX_PENDING 8u
#define MESHD_MGMT_SEND_TIMEOUT_MS 2000u
#define MESHD_MGMT_HTTP_BODY_MAX_SIZE \
    MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1
#define MESHD_MGMT_RESPONSE_BUF_SIZE 16384
#define MESHD_SECURITY_JSON_MAX_SIZE 8192u
#define MESHD_NETWORK_CONTROL_JSON_MAX_SIZE 2048u
#define MESHD_NODE_ID_HEX_LENGTH 64
#define MESHD_MGMT_FRAME_TTL_MS 30000u
#define MESHD_MGMT_SERVICE_PUBLISH_INTERVAL_MS 10000u
#define MESHD_MGMT_REPLAY_CAPACITY 256u
#define MESHD_MGMT_REPLAY_TTL_MS 60000u
#define MESHD_MGMT_RUNTIME_MAX_PEERS 64u
#define MESHD_EXECUTION_RPC_CAPACITY 256u
#define MESHD_EXECUTION_RPC_RETENTION_MS 60000u
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
#define MESHD_EXECUTION_EGRESS_DRAIN_BATCH 16u
#endif

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define MESHD_INVALID_SOCKET INVALID_SOCKET
#define MESHD_SOCKET_CMP(a, b) ((a) == (b))
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define MESHD_INVALID_SOCKET (-1)
#define MESHD_SOCKET_CMP(a, b) ((a) == (b))
#endif

#ifdef _WIN32
typedef SOCKET meshd_socket_t;
#else
typedef int meshd_socket_t;
#endif

typedef enum {
    MESHD_SERVICE_RESOLVE_OK = 0,
    MESHD_SERVICE_RESOLVE_NOT_FOUND = -1,
    MESHD_SERVICE_RESOLVE_UNAVAILABLE = -2,
    MESHD_SERVICE_RESOLVE_VERIFICATION_FAILED = -3
} meshd_service_resolve_result_t;

typedef struct {
    char virtual_host[128];
    char virtual_ip[64];
    uint16_t port;
    uint64_t record_epoch;
    uint64_t expires_at_ms;
} meshd_verified_service_snapshot_t;

typedef meshd_service_resolve_result_t (*meshd_service_resolver_fn)(
    void *context,
    const char node_id_hex[MESHD_NODE_ID_HEX_LENGTH + 1],
    meshd_verified_service_snapshot_t *out_snapshot);

typedef struct {
    meshd_socket_t listen_socket;
    char bind_host[64];
    uint16_t bind_port;
    char virtual_host[128];
    uint16_t service_port;
    char service_endpoint[160];
    char token[128];
    meshd_service_resolver_fn resolve_service;
    void *resolve_service_context;
} meshd_mgmt_server_t;

#define MESHD_MAGIC_DNS_MAX_PACKET_SIZE 512u
#define MESHD_MAGIC_DNS_POLL_BATCH 32u
#define MESHD_MAGIC_DNS_DEFAULT_TTL 60u
#define MESHD_MAGIC_DNS_MAX_PENDING 32u
#define MESHD_MAGIC_DNS_FORWARD_TIMEOUT_MS 2000u

typedef struct {
    int in_use;
    uint16_t client_id;
    uint16_t upstream_id;
    struct sockaddr_in client_addr;
#ifdef _WIN32
    int client_addr_len;
#else
    socklen_t client_addr_len;
#endif
    uint64_t started_ms;
    size_t upstream_index;
    uint8_t req[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
    size_t req_len;
} meshd_magic_dns_pending_t;

typedef struct {
    meshd_socket_t socket_fd;
    meshd_socket_t upstream_fd;
    char bind_host[64];
    uint16_t bind_port;
    char listen_endpoint[80];
    struct sockaddr_in upstreams[MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS];
    size_t upstream_count;
    uint32_t virtual_net;
    uint32_t virtual_mask;
    uint16_t next_txid;
    meshd_magic_dns_pending_t pending[MESHD_MAGIC_DNS_MAX_PENDING];
    int wsa_started;
    uint64_t queries_total;
    uint64_t hits_total;
    uint64_t nxdomain_total;
    uint64_t forwarded_total;
    uint64_t forwarded_hits_total;
    uint64_t errors_total;
} meshd_magic_dns_server_t;

typedef enum {
    MESHD_MGMT_HTTP_NEED_MORE = 0,
    MESHD_MGMT_HTTP_COMPLETE = 1,
    MESHD_MGMT_HTTP_INVALID = -1,
    MESHD_MGMT_HTTP_RESOURCE_EXHAUSTED = -2
} meshd_mgmt_http_parse_result_t;

typedef struct {
    char header[MESHD_MGMT_HTTP_HEADER_MAX_SIZE + 1u];
    uint8_t body[MESHD_MGMT_HTTP_BODY_MAX_SIZE];
    size_t header_size;
    size_t body_size;
    size_t content_length;
    int headers_complete;
    meshd_mgmt_http_parse_result_t result;
} meshd_mgmt_http_request_t;

static int meshd_ascii_name_equal(const char *value,
                                  size_t value_size,
                                  const char *expected) {
    size_t index;
    size_t expected_size;

    if (!value || !expected) {
        return 0;
    }
    expected_size = strlen(expected);
    if (value_size != expected_size) {
        return 0;
    }
    for (index = 0u; index < value_size; index++) {
        if (tolower((unsigned char)value[index]) !=
            tolower((unsigned char)expected[index])) {
            return 0;
        }
    }
    return 1;
}

static int meshd_http_header_name_char_is_valid(unsigned char value) {
    return isalnum(value) ||
           value == '!' || value == '#' || value == '$' || value == '%' ||
           value == '&' || value == '\'' || value == '*' || value == '+' ||
           value == '-' || value == '.' || value == '^' || value == '_' ||
           value == '`' || value == '|' || value == '~';
}

static int meshd_http_find_crlf(const char *header,
                                size_t header_size,
                                size_t begin,
                                size_t *out_end) {
    size_t index;

    if (!header || !out_end || begin >= header_size) {
        return 0;
    }
    for (index = begin; index + 1u < header_size; index++) {
        if (header[index] == '\r' && header[index + 1u] == '\n') {
            *out_end = index;
            return 1;
        }
    }
    return 0;
}

static meshd_mgmt_http_parse_result_t
meshd_http_parse_content_length(const char *value,
                                size_t value_size,
                                size_t *out_length) {
    size_t begin = 0u;
    size_t end = value_size;
    size_t parsed = 0u;
    size_t index;

    if (!value || !out_length) {
        return MESHD_MGMT_HTTP_INVALID;
    }
    while (begin < end &&
           (value[begin] == ' ' || value[begin] == '\t')) {
        begin++;
    }
    while (end > begin &&
           (value[end - 1u] == ' ' || value[end - 1u] == '\t')) {
        end--;
    }
    if (begin == end) {
        return MESHD_MGMT_HTTP_INVALID;
    }
    for (index = begin; index < end; index++) {
        size_t digit;

        if (value[index] < '0' || value[index] > '9') {
            return MESHD_MGMT_HTTP_INVALID;
        }
        digit = (size_t)(value[index] - '0');
        if (parsed > (MESHD_MGMT_HTTP_BODY_MAX_SIZE - digit) / 10u) {
            return MESHD_MGMT_HTTP_RESOURCE_EXHAUSTED;
        }
        parsed = parsed * 10u + digit;
    }
    *out_length = parsed;
    return MESHD_MGMT_HTTP_COMPLETE;
}

static meshd_mgmt_http_parse_result_t
meshd_http_parse_headers(meshd_mgmt_http_request_t *request) {
    size_t line_begin = 0u;
    size_t line_end = 0u;
    int content_length_seen = 0;

    if (!request ||
        !meshd_http_find_crlf(request->header, request->header_size,
                              line_begin, &line_end) ||
        line_end == 0u) {
        return MESHD_MGMT_HTTP_INVALID;
    }
    line_begin = line_end + 2u;
    while (line_begin < request->header_size) {
        size_t colon;
        size_t index;
        meshd_mgmt_http_parse_result_t length_result;

        if (!meshd_http_find_crlf(request->header, request->header_size,
                                  line_begin, &line_end)) {
            return MESHD_MGMT_HTTP_INVALID;
        }
        if (line_end == line_begin) {
            return line_end + 2u == request->header_size
                       ? MESHD_MGMT_HTTP_COMPLETE
                       : MESHD_MGMT_HTTP_INVALID;
        }
        if (request->header[line_begin] == ' ' ||
            request->header[line_begin] == '\t') {
            return MESHD_MGMT_HTTP_INVALID;
        }
        colon = line_begin;
        while (colon < line_end && request->header[colon] != ':') {
            if (!meshd_http_header_name_char_is_valid(
                    (unsigned char)request->header[colon])) {
                return MESHD_MGMT_HTTP_INVALID;
            }
            colon++;
        }
        if (colon == line_begin || colon == line_end) {
            return MESHD_MGMT_HTTP_INVALID;
        }
        for (index = colon + 1u; index < line_end; index++) {
            unsigned char value =
                (unsigned char)request->header[index];
            if ((value < 0x20u && value != '\t') || value == 0x7fu) {
                return MESHD_MGMT_HTTP_INVALID;
            }
        }
        if (meshd_ascii_name_equal(request->header + line_begin,
                                   colon - line_begin,
                                   "Transfer-Encoding")) {
            return MESHD_MGMT_HTTP_INVALID;
        }
        if (meshd_ascii_name_equal(request->header + line_begin,
                                   colon - line_begin,
                                   "Content-Length")) {
            if (content_length_seen) {
                return MESHD_MGMT_HTTP_INVALID;
            }
            content_length_seen = 1;
            length_result = meshd_http_parse_content_length(
                request->header + colon + 1u,
                line_end - colon - 1u,
                &request->content_length);
            if (length_result != MESHD_MGMT_HTTP_COMPLETE) {
                return length_result;
            }
        }
        line_begin = line_end + 2u;
    }
    return MESHD_MGMT_HTTP_INVALID;
}

static meshd_mgmt_http_parse_result_t
meshd_mgmt_http_request_feed(meshd_mgmt_http_request_t *request,
                             const uint8_t *bytes,
                             size_t bytes_size) {
    size_t cursor = 0u;

    if (!request || (!bytes && bytes_size != 0u)) {
        return MESHD_MGMT_HTTP_INVALID;
    }
    if (request->result != MESHD_MGMT_HTTP_NEED_MORE) {
        return bytes_size == 0u ? request->result : MESHD_MGMT_HTTP_INVALID;
    }
    while (cursor < bytes_size) {
        if (!request->headers_complete) {
            meshd_mgmt_http_parse_result_t header_result;

            if (request->header_size >= MESHD_MGMT_HTTP_HEADER_MAX_SIZE) {
                request->result = MESHD_MGMT_HTTP_RESOURCE_EXHAUSTED;
                return request->result;
            }
            if (bytes[cursor] == 0u) {
                request->result = MESHD_MGMT_HTTP_INVALID;
                return request->result;
            }
            request->header[request->header_size++] = (char)bytes[cursor++];
            if (request->header_size < 4u ||
                memcmp(request->header + request->header_size - 4u,
                       "\r\n\r\n", 4u) != 0) {
                continue;
            }
            request->header[request->header_size] = '\0';
            header_result = meshd_http_parse_headers(request);
            if (header_result != MESHD_MGMT_HTTP_COMPLETE) {
                request->result = header_result;
                return request->result;
            }
            request->headers_complete = 1;
            if (request->content_length == 0u) {
                request->result =
                    cursor == bytes_size
                        ? MESHD_MGMT_HTTP_COMPLETE
                        : MESHD_MGMT_HTTP_INVALID;
                return request->result;
            }
        } else {
            size_t remaining =
                request->content_length - request->body_size;
            size_t available = bytes_size - cursor;
            size_t copy_size = available < remaining ? available : remaining;

            memcpy(request->body + request->body_size,
                   bytes + cursor, copy_size);
            request->body_size += copy_size;
            cursor += copy_size;
            if (request->body_size == request->content_length) {
                request->result =
                    cursor == bytes_size
                        ? MESHD_MGMT_HTTP_COMPLETE
                        : MESHD_MGMT_HTTP_INVALID;
                return request->result;
            }
        }
    }
    return MESHD_MGMT_HTTP_NEED_MORE;
}

static volatile sig_atomic_t g_running = 1;
#ifndef _WIN32
static volatile sig_atomic_t g_status_flush_requested = 0;
#endif
static mesh_network_t *g_mesh = NULL;
static tunnel_t *g_tunnel = NULL;
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
static meshd_network_control_t g_network_control;
#endif
static mesh_node_config_t g_config;
static uint64_t g_started_ms = 0;
static uint32_t g_mgmt_task_counter = 0;
static meshd_mgmt_server_t g_mgmt_server;
static meshd_magic_dns_server_t g_magic_dns_server;
/* Managed MagicDNS zone owner (primary/secondary). The mesh table is a
 * loop-thread copy applied from service snapshots; never mutated elsewhere. */
static mesh_dns_service_t *g_dns_service = NULL;
static mesh_pki_authority_t *g_pki_authority = NULL;

#define MESHD_MAX_REGISTERED_SERVICES 64u
#define MESHD_SERVICE_DEFAULT_TTL_MS 120000u

typedef struct {
    int in_use;
    char id[96];
    char kind[24];       /* "serve" | "share" | "exit" | custom */
    char name[96];
    char fqdn[160];
    char node_name[64];
    char virtual_ip[32];
    uint16_t port;
    char protocol[32];   /* "tcp" | "https" | "http" | "socks5+http" */
    int tls_enabled;
    uint64_t tls_cert_serial;
    uint64_t tls_cert_expires_at_ms;
    char summary[256];
    uint64_t updated_at_ms;
    uint64_t ttl_ms;
} meshd_registered_service_t;

static meshd_registered_service_t g_dashboard_services[MESHD_MAX_REGISTERED_SERVICES];

typedef struct {
    int in_use;
    char node_id[65];
    char node_name[96];
    char virtual_ip[32];
    uint64_t updated_at_ms;
} meshd_auth_identity_entry_t;

#define MESHD_MAX_WS_BRIDGES 64u

static char g_local_ed25519_id_hex[65] = {0};
static char g_local_x25519_id_hex[65] = {0};
static uint8_t g_local_identity_seed[32] = {0};
static int g_local_identity_seed_valid = 0;
static mesh_netmap_registry_t *g_netmap_registry = NULL;
static mesh_ws_server_t *g_ws_server = NULL;
static mesh_ws_client_bridge_t *g_ws_bridges[MESHD_MAX_WS_BRIDGES];
static size_t g_ws_bridge_count = 0u;
static char g_ws_bridge_endpoints[MESHD_MAX_WS_BRIDGES][64];
static char g_ws_bridge_remote_urls[MESHD_MAX_WS_BRIDGES][192];
static const char *g_effective_bootstrap_peers[MESH_NODE_MAX_BOOTSTRAP_PEERS];

typedef struct {
    int initialized;
    int running;
    volatile int stop;
    thrd_t thread;
    int thread_started;
    sync_mutex_t lock;
    int has_pending;
    mesh_netmap_snapshot_v1_t *pending_snap;
    mesh_netmap_snapshot_v1_t *apply_snap;
    uint64_t applied_generation;
    uint64_t sync_ok;
    uint64_t sync_errors;
    uint64_t hot_dialed_peers;
} meshd_netmap_sync_state_t;

static meshd_netmap_sync_state_t g_netmap_sync;
static meshd_auth_identity_entry_t g_auth_identities[MESH_AUTH_MAX_TRUSTED_NODES];
static uint64_t g_dns_applied_generation = 0u;
static mesh_mgmt_agent_runtime_v1_t g_management_runtime;
static mesh_mgmt_peer_signer_config_v1_t g_management_signer;
static mesh_mgmt_dispatch_config_v1_t g_management_dispatch;
static int g_management_configured = 0;
static uint64_t g_management_last_publish_ms = 0;
static mesh_mgmt_execution_rpc_registry_v1_t g_execution_rpc_registry;
static mesh_mgmt_execution_rpc_control_v1_t g_execution_rpc_control;
static int g_execution_rpc_configured = 0;
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
static meshd_execution_config_t g_execution_local_config;
static mesh_mgmt_execution_node_v1_t g_execution_node;
static mesh_mgmt_execution_process_v1_t g_execution_process;
static int g_execution_node_configured = 0;
#endif

typedef struct {
    char path[SALTS_FS_MAX_PATH];
    uint64_t next_epoch;
    file_t lock_file;
    int lock_file_open;
    int lock_held;
    int initialized;
} meshd_management_epoch_state_t;

static meshd_management_epoch_state_t g_management_epoch_state;

typedef struct {
    const char *type;
    const char *layer;
    const char *impact;
    int requires_token;
    int safe_to_retry;
} meshd_task_model_t;

typedef enum {
    MESHD_TASK_LAYER_UNKNOWN = 0,
    MESHD_TASK_LAYER_MESH_DATA_PLANE = 1,
    MESHD_TASK_LAYER_NODE_CONTROL = 2
} meshd_task_layer_t;

static void meshd_request_shutdown(void) {
    g_running = 0;
}

static int meshd_is_running(void) {
    return g_running != 0;
}

#ifndef _WIN32
static void meshd_request_status_flush(void) {
    g_status_flush_requested = 1;
}

static int meshd_take_status_flush_request(void) {
    if (!g_status_flush_requested) {
        return 0;
    }

    g_status_flush_requested = 0;
    return 1;
}
#endif

static uint64_t meshd_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static void meshd_sleep_ms(uint32_t timeout_ms) {
#ifdef _WIN32
    Sleep(timeout_ms);
#else
    struct timespec req;
    struct timespec rem;

    req.tv_sec = (time_t)(timeout_ms / 1000);
    req.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR && meshd_is_running()) {
        req = rem;
    }
#endif
}

static int meshd_hex_value(int ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static int meshd_decode_hex_exact(const char *text, uint8_t *output, size_t output_size) {
    size_t index;

    if (!text || !output || strlen(text) != output_size * 2u) {
        return -1;
    }
    memset(output, 0, output_size);
    for (index = 0; index < output_size; index++) {
        int high = meshd_hex_value((unsigned char)text[index * 2u]);
        int low = meshd_hex_value((unsigned char)text[index * 2u + 1u]);
        if (high < 0 || low < 0) {
            memset(output, 0, output_size);
            return -1;
        }
        output[index] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int meshd_read_hex_file_exact(const char *path, uint8_t *output, size_t output_size) {
    FILE *fp;
    size_t nibble_count = 0;
    int ch;

    if (!path || path[0] == '\0' || !output || output_size == 0u) {
        return -1;
    }
    fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    memset(output, 0, output_size);
    while ((ch = fgetc(fp)) != EOF) {
        int value;
        size_t byte_index;

        if (isspace((unsigned char)ch)) {
            continue;
        }
        value = meshd_hex_value(ch);
        if (value < 0 || nibble_count >= output_size * 2u) {
            fclose(fp);
            memset(output, 0, output_size);
            return -1;
        }
        byte_index = nibble_count / 2u;
        if ((nibble_count & 1u) == 0u) {
            output[byte_index] = (uint8_t)(value << 4);
        } else {
            output[byte_index] |= (uint8_t)value;
        }
        nibble_count++;
    }
    if (ferror(fp) || fclose(fp) != 0 || nibble_count != output_size * 2u) {
        memset(output, 0, output_size);
        return -1;
    }
    return 0;
}

static int meshd_management_admit_peer(
    void *context,
    p2p_peer_t *peer,
    const uint8_t remote_transport_peer_id[P2P_KEY_SIZE],
    const mesh_mgmt_dispatch_event_v1_t *event) {
    (void)context;
    return peer && remote_transport_peer_id && event &&
                   event->type == MESH_MGMT_DISPATCH_EVENT_SESSION_ESTABLISHED
               ? 0
               : -1;
}

static int meshd_management_epoch_write(const char *path, uint64_t next_epoch) {
    char temp_path[SALTS_FS_MAX_PATH + 5];
    char encoded[32];
    size_t written = 0u;
    int encoded_len;
    int path_len;
    file_t file = SALTS_INVALID_FILE;

    if (!path || path[0] == '\0' || next_epoch == 0u) {
        return -1;
    }
    path_len = snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
    encoded_len = snprintf(encoded, sizeof(encoded), "%llu\n",
                           (unsigned long long)next_epoch);
    if (path_len < 0 || (size_t)path_len >= sizeof(temp_path) ||
        encoded_len < 0 || (size_t)encoded_len >= sizeof(encoded)) {
        return -1;
    }

    file = fs_open(temp_path,
                         SALTS_FS_O_WRONLY | SALTS_FS_O_CREAT | SALTS_FS_O_TRUNC,
                         0600);
    if (file == SALTS_INVALID_FILE) {
        return -1;
    }
    while (written < (size_t)encoded_len) {
        int result = fs_write(file, encoded + written,
                                    (size_t)encoded_len - written);
        if (result <= 0) {
            (void)fs_close(file);
            (void)fs_unlink(temp_path);
            return -1;
        }
        written += (size_t)result;
    }
    if (fs_fsync(file) != 0 || fs_close(file) != 0) {
        (void)fs_unlink(temp_path);
        return -1;
    }
    if (fs_rename(temp_path, path) != 0) {
        (void)fs_unlink(temp_path);
        return -1;
    }
    return 0;
}

static void meshd_management_epoch_close(
    meshd_management_epoch_state_t *state) {
    if (!state) {
        return;
    }
    if (state->lock_held) {
        meshd_unlock_exclusive_file(state->lock_file);
    }
    if (state->lock_file_open) {
        (void)fs_close(state->lock_file);
    }
    memset(state, 0, sizeof(*state));
    state->lock_file = SALTS_INVALID_FILE;
}

static int meshd_management_epoch_open(
    meshd_management_epoch_state_t *state,
    const char *path,
    uint64_t first_record_epoch) {
    fs_buf_t file_data;
    char encoded[64];
    char lock_path[SALTS_FS_MAX_PATH + 6];
    char *cursor;
    char *end;
    unsigned long long parsed;
    int lock_path_len;

    if (!state || !path || path[0] == '\0' || first_record_epoch == 0u ||
        strlen(path) >= sizeof(state->path)) {
        return -1;
    }
    memset(state, 0, sizeof(*state));
    state->lock_file = SALTS_INVALID_FILE;
    memset(&file_data, 0, sizeof(file_data));
    lock_path_len = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (lock_path_len < 0 || (size_t)lock_path_len >= sizeof(lock_path)) {
        return -1;
    }

    state->lock_file = fs_open(
        lock_path, SALTS_FS_O_RDWR | SALTS_FS_O_CREAT, 0600);
    if (state->lock_file == SALTS_INVALID_FILE) {
        fprintf(stderr, "Failed to open management epoch lock: %s\n", lock_path);
        return -1;
    }
    state->lock_file_open = 1;
    if (meshd_try_lock_exclusive_file(state->lock_file) != 0) {
        fprintf(stderr, "Management epoch state is already in use: %s\n", path);
        meshd_management_epoch_close(state);
        return -1;
    }
    state->lock_held = 1;

    if (fs_access(path, SALTS_FS_ACCESS_EXISTS) != 0) {
        if (meshd_management_epoch_write(path, first_record_epoch) != 0) {
            fprintf(stderr, "Failed to initialize management epoch file: %s\n", path);
            meshd_management_epoch_close(state);
            return -1;
        }
        state->next_epoch = first_record_epoch;
    } else {
        if (fs_read_file(path, &file_data) != 0 ||
            file_data.len == 0u || file_data.len >= sizeof(encoded)) {
            fs_buf_free(&file_data);
            fprintf(stderr, "Invalid management epoch file: %s\n", path);
            meshd_management_epoch_close(state);
            return -1;
        }
        memcpy(encoded, file_data.base, file_data.len);
        encoded[file_data.len] = '\0';
        fs_buf_free(&file_data);

        cursor = encoded;
        while (*cursor != '\0' && isspace((unsigned char)*cursor)) {
            cursor++;
        }
        errno = 0;
        parsed = strtoull(cursor, &end, 10);
        if (cursor == end || errno == ERANGE || parsed == 0u ||
            parsed == (unsigned long long)UINT64_MAX) {
            fprintf(stderr, "Invalid management epoch value: %s\n", path);
            meshd_management_epoch_close(state);
            return -1;
        }
        while (*end != '\0' && isspace((unsigned char)*end)) {
            end++;
        }
        if (*end != '\0') {
            fprintf(stderr, "Invalid management epoch value: %s\n", path);
            meshd_management_epoch_close(state);
            return -1;
        }
        state->next_epoch = (uint64_t)parsed;
    }

    memcpy(state->path, path, strlen(path) + 1u);
    state->initialized = 1;
    return 0;
}

static int meshd_management_epoch_allocate(void *context,
                                           uint64_t *out_record_epoch) {
    meshd_management_epoch_state_t *state =
        (meshd_management_epoch_state_t *)context;
    uint64_t reserved_epoch;

    if (!state || !out_record_epoch || !state->initialized ||
        state->next_epoch == 0u || state->next_epoch == UINT64_MAX) {
        return -1;
    }
    *out_record_epoch = 0u;
    reserved_epoch = state->next_epoch;
    if (meshd_management_epoch_write(state->path, reserved_epoch + 1u) != 0) {
        fprintf(stderr, "Failed to reserve management record epoch\n");
        return -1;
    }
    state->next_epoch = reserved_epoch + 1u;
    *out_record_epoch = reserved_epoch;
    return 0;
}

static void meshd_management_reset(void) {
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    if (g_execution_node_configured || g_execution_node.initialized) {
        mesh_mgmt_execution_node_destroy_v1(&g_execution_node);
    }
    memset(&g_execution_node, 0, sizeof(g_execution_node));
    mesh_mgmt_execution_process_destroy_v1(&g_execution_process);
    g_execution_node_configured = 0;
#endif
    meshd_management_epoch_close(&g_management_epoch_state);
    memset(&g_execution_rpc_control, 0, sizeof(g_execution_rpc_control));
    mesh_mgmt_execution_rpc_registry_destroy_v1(&g_execution_rpc_registry);
    mesh_mgmt_crypto_wipe(&g_management_signer, sizeof(g_management_signer));
    mesh_mgmt_crypto_wipe(&g_management_dispatch, sizeof(g_management_dispatch));
    memset(&g_management_runtime, 0, sizeof(g_management_runtime));
    g_management_configured = 0;
    g_execution_rpc_configured = 0;
    g_management_last_publish_ms = 0;
}

static uint64_t meshd_execution_clock_now_ms(void *context) {
    (void)context;
    return realtime_ms();
}

static mesh_mgmt_execution_rpc_transport_result_t
meshd_execution_send(void *context,
                     const uint8_t target_node_id[32],
                     const uint8_t *payload,
                     size_t payload_size) {
    mesh_mgmt_agent_runtime_result_t result;

    (void)context;
    result = mesh_mgmt_agent_runtime_send_execution_request_v1(
        &g_management_runtime, target_node_id, payload, payload_size);
    if (result == MESH_MGMT_AGENT_RUNTIME_OK) {
        return MESH_MGMT_EXECUTION_RPC_TRANSPORT_SENT;
    }
    if (result == MESH_MGMT_AGENT_RUNTIME_DISCOVERY_FAILED) {
        return MESH_MGMT_EXECUTION_RPC_TRANSPORT_UNAVAILABLE;
    }
    return MESH_MGMT_EXECUTION_RPC_TRANSPORT_AMBIGUOUS;
}

static int meshd_management_event(
    void *context,
    p2p_peer_t *peer,
    const uint8_t remote_transport_peer_id[P2P_KEY_SIZE],
    const mesh_mgmt_dispatch_event_v1_t *event) {
    mesh_mgmt_execution_response_v1_t response;
    mesh_mgmt_execution_response_consumer_result_t response_result;
    mesh_mgmt_execution_rpc_control_result_t control_result;

    (void)context;
    (void)remote_transport_peer_id;
    if (!event) {
        return -1;
    }
    if (event->type ==
        MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_REQUEST_SHADOW) {
        if (!g_execution_rpc_configured) {
            return -1;
        }
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
        if (g_execution_node_configured) {
            mesh_mgmt_execution_shadow_command_v1_t command;
            mesh_mgmt_execution_consumer_result_t consumer_result;
            mesh_mgmt_execution_node_result_t submit_result;
            uint16_t status_code;

            memset(&command, 0, sizeof(command));
            consumer_result =
                mesh_mgmt_agent_runtime_execution_command_from_event_v1(
                    &g_management_runtime, peer, event, realtime_ms(),
                    &command);
            if (consumer_result != MESH_MGMT_EXECUTION_CONSUMER_OK) {
                return -1;
            }
            submit_result =
                mesh_mgmt_execution_node_try_submit_v1(&g_execution_node,
                                                       &command);
            if (submit_result == MESH_MGMT_EXECUTION_NODE_OK) {
                return 0;
            }
            status_code =
                submit_result == MESH_MGMT_EXECUTION_NODE_BUSY ||
                        submit_result == MESH_MGMT_EXECUTION_NODE_CLOSED
                    ? MESH_MGMT_EXECUTION_STATUS_BUSY
                    : MESH_MGMT_EXECUTION_STATUS_INTERNAL;
            return mesh_mgmt_agent_runtime_send_execution_status_from_command_v1(
                       &g_management_runtime, peer, &command, status_code) ==
                       MESH_MGMT_EXECUTION_DISABLED_RESPONDER_OK
                       ? 0
                       : -1;
        }
#endif
        return mesh_mgmt_agent_runtime_send_execution_disabled_from_event_v1(
                   &g_management_runtime, peer, event, realtime_ms()) ==
                       MESH_MGMT_EXECUTION_DISABLED_RESPONDER_OK
                   ? 0
                   : -1;
    }
    if (event->type !=
             MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_RESULT_SHADOW &&
        event->type !=
            MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_STATUS_SHADOW) {
        return 0;
    }
    if (!g_execution_rpc_configured) {
        return -1;
    }
    memset(&response, 0, sizeof(response));
    response_result =
        mesh_mgmt_agent_runtime_execution_response_from_event_v1(
            &g_management_runtime, peer, event, &response);
    if (response_result != MESH_MGMT_EXECUTION_RESPONSE_CONSUMER_OK) {
        return -1;
    }
    control_result = mesh_mgmt_execution_rpc_control_complete_v1(
        &g_execution_rpc_control, &response);
    return control_result == MESH_MGMT_EXECUTION_RPC_CONTROL_OK ||
                   control_result ==
                       MESH_MGMT_EXECUTION_RPC_CONTROL_ALREADY_COMPLETE
               ? 0
               : -1;
}

#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
static int meshd_execution_drain(void) {
    size_t drained = 0u;

    if (!g_execution_node_configured) {
        return 0;
    }
    while (drained < MESHD_EXECUTION_EGRESS_DRAIN_BATCH) {
        mesh_mgmt_execution_node_result_t result =
            mesh_mgmt_execution_node_send_next_v1(&g_execution_node,
                                                  &g_management_runtime);
        if (result == MESH_MGMT_EXECUTION_NODE_EMPTY) {
            return 0;
        }
        if (result != MESH_MGMT_EXECUTION_NODE_OK) {
            return -1;
        }
        drained++;
    }
    return 0;
}
#endif

static void meshd_management_stop(void) {
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    if (g_execution_node_configured) {
        mesh_mgmt_execution_node_result_t send_result;

        (void)mesh_mgmt_execution_node_shutdown_v1(&g_execution_node);
        for (;;) {
            send_result = mesh_mgmt_execution_node_send_next_v1(
                &g_execution_node, &g_management_runtime);
            if (send_result == MESH_MGMT_EXECUTION_NODE_EMPTY) {
                break;
            }
            if (send_result != MESH_MGMT_EXECUTION_NODE_OK) {
                break;
            }
        }
        mesh_mgmt_execution_node_destroy_v1(&g_execution_node);
        memset(&g_execution_node, 0, sizeof(g_execution_node));
        g_execution_node_configured = 0;
    }
#endif
    if (g_management_runtime.state == MESH_MGMT_AGENT_RUNTIME_RUNNING) {
        if (mesh_mgmt_agent_runtime_stop_v1(&g_management_runtime) !=
            MESH_MGMT_AGENT_RUNTIME_OK) {
            fprintf(stderr, "Failed to stop shared management runtime\n");
        }
    }
    mesh_mgmt_agent_runtime_destroy_v1(&g_management_runtime);
    meshd_management_reset();
}

static int meshd_management_start(mesh_network_t *mesh,
                                  const mesh_node_config_t *config) {
    mesh_mgmt_agent_runtime_config_v1_t runtime_config;
    mesh_mgmt_execution_rpc_control_config_v1_t execution_config;
    mesh_mgmt_certificate_v1_t certificate;
    p2p_node_t *node;
    uint8_t transport_peer_id[P2P_KEY_SIZE];
    uint8_t management_public_key[32];
    uint8_t issuer_hash[32];
    uint8_t execution_grant_issuer_key[32];
    int execution_enabled;
    uint64_t now_ms;
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    mesh_mgmt_execution_node_config_v1_t node_execution_config;
#endif

    meshd_management_reset();
    if (!mesh_node_config_management_enabled(config)) {
        return 0;
    }

    memset(&runtime_config, 0, sizeof(runtime_config));
    memset(&certificate, 0, sizeof(certificate));
    memset(transport_peer_id, 0, sizeof(transport_peer_id));
    memset(management_public_key, 0, sizeof(management_public_key));
    memset(issuer_hash, 0, sizeof(issuer_hash));
    memset(execution_grant_issuer_key, 0,
           sizeof(execution_grant_issuer_key));
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    memset(&node_execution_config, 0, sizeof(node_execution_config));
#endif
    memset(&execution_config, 0, sizeof(execution_config));
    execution_enabled =
        config->mgmt_execution_grant_issuer_key_file[0] != '\0';

    {
        meshd_key_file_result_t key_result = meshd_private_key_file_read(
            config->mgmt_private_key_file,
            g_management_signer.private_key);
        if (key_result != MESHD_KEY_FILE_OK) {
            fprintf(stderr, "Failed to load management private key: %s\n",
                    meshd_key_file_result_string(key_result));
            goto failed;
        }
    }
    if (meshd_read_hex_file_exact(config->mgmt_certificate_file,
                                  g_management_signer.hello.certificate,
                                  sizeof(g_management_signer.hello.certificate)) != 0 ||
        meshd_read_hex_file_exact(config->mgmt_trusted_issuer_key_file,
                                  g_management_signer.trusted_issuer_key,
                                  sizeof(g_management_signer.trusted_issuer_key)) != 0 ||
        meshd_decode_hex_exact(config->mgmt_mesh_id_hex,
                               g_management_signer.expected_mesh_id_hash,
                               sizeof(g_management_signer.expected_mesh_id_hash)) != 0) {
        fprintf(stderr, "Failed to load exact public management enrollment material\n");
        goto failed;
    }
    if (execution_enabled &&
        meshd_read_hex_file_exact(
            config->mgmt_execution_grant_issuer_key_file,
            execution_grant_issuer_key,
            sizeof(execution_grant_issuer_key)) != 0) {
        fprintf(stderr, "Failed to load exact execution Grant issuer key\n");
        goto failed;
    }

    node = mesh_mgmt_mesh_borrow_p2p_node_v1(mesh);
    if (!node ||
        p2p_node_get_public_key(node, transport_peer_id) != P2P_OK ||
        mesh_mgmt_ed25519_public_from_private(g_management_signer.private_key,
                                              management_public_key) !=
            MESH_MGMT_CRYPTO_OK) {
        fprintf(stderr, "Failed to derive management transport identity\n");
        goto failed;
    }
    now_ms = realtime_ms();
    if (now_ms == 0u ||
        mesh_mgmt_certificate_verify_v1(
            g_management_signer.hello.certificate,
            sizeof(g_management_signer.hello.certificate),
            g_management_signer.trusted_issuer_key,
            g_management_signer.expected_mesh_id_hash,
            now_ms,
            &certificate) != MESH_MGMT_IDENTITY_OK ||
        certificate.principal_type != MESH_MGMT_PRINCIPAL_NODE ||
        !mesh_mgmt_crypto_equal_32(certificate.management_key,
                                   management_public_key) ||
        !mesh_mgmt_crypto_equal_32(certificate.transport_peer_id,
                                   transport_peer_id)) {
        fprintf(stderr, "Management certificate does not match trust, mesh, key, or P2P identity\n");
        goto failed;
    }
    if (execution_enabled &&
        (certificate.roles & MESH_MGMT_ROLE_OPERATOR) == 0u) {
        fprintf(stderr,
                "Node execution control requires an Operator management certificate\n");
        goto failed;
    }
    if (mesh_mgmt_blake2b_256(g_management_signer.trusted_issuer_key,
                              sizeof(g_management_signer.trusted_issuer_key),
                              issuer_hash) != MESH_MGMT_CRYPTO_OK ||
        secure_random(g_management_signer.session_id,
                            sizeof(g_management_signer.session_id)) != 0 ||
        secure_random(g_management_signer.hello.connection_id,
                            sizeof(g_management_signer.hello.connection_id)) != 0) {
        fprintf(stderr, "Failed to initialize management session entropy\n");
        goto failed;
    }

    memcpy(g_management_signer.local_transport_peer_id, transport_peer_id,
           sizeof(g_management_signer.local_transport_peer_id));
    g_management_signer.hello.major = MESH_MGMT_MAJOR_V1;
    g_management_signer.hello.min_minor = MESH_MGMT_MINOR_V1;
    g_management_signer.hello.max_minor = MESH_MGMT_MINOR_V1;
    g_management_signer.hello.features =
        MESH_MGMT_FEATURE_MEMBERSHIP |
        (execution_enabled
             ? MESH_MGMT_FEATURE_TARGETED_RPC |
                   MESH_MGMT_FEATURE_NODE_EXECUTION
             : 0u);
    g_management_signer.hello.platform = MESH_MGMT_PLATFORM_OTHER;
    memcpy(g_management_signer.hello.build_version, "meshd", 5u);
    g_management_signer.hello.build_version_len = 5u;
    memcpy(g_management_signer.hello.issuer_chain_hash, issuer_hash,
           sizeof(g_management_signer.hello.issuer_chain_hash));
    g_management_signer.hello.principal_type = certificate.principal_type;
    memcpy(g_management_signer.hello.management_key, certificate.management_key,
           sizeof(g_management_signer.hello.management_key));
    memcpy(g_management_signer.hello.managed_node_id, certificate.managed_node_id,
           sizeof(g_management_signer.hello.managed_node_id));
    g_management_signer.hello.max_frame =
        execution_enabled ? MESH_MGMT_FRAME_MAX
                          : MESH_MGMT_SESSION_MIN_FRAME;
    g_management_signer.hello.max_digest_entries = 64u;
    g_management_signer.hello.max_delta_batch = 32u;
    g_management_signer.incarnation = now_ms;
    g_management_signer.first_sequence = 1u;
    g_management_signer.frame_ttl_ms = MESHD_MGMT_FRAME_TTL_MS;

    memcpy(g_management_dispatch.session.expected_mesh_id_hash,
           g_management_signer.expected_mesh_id_hash,
           sizeof(g_management_dispatch.session.expected_mesh_id_hash));
    memcpy(g_management_dispatch.session.trusted_issuer_key,
           g_management_signer.trusted_issuer_key,
           sizeof(g_management_dispatch.session.trusted_issuer_key));
    g_management_dispatch.session.min_minor = MESH_MGMT_MINOR_V1;
    g_management_dispatch.session.max_minor = MESH_MGMT_MINOR_V1;
    g_management_dispatch.session.features =
        g_management_signer.hello.features;
    memcpy(g_management_dispatch.session.connection_id,
           g_management_signer.hello.connection_id,
           sizeof(g_management_dispatch.session.connection_id));
    g_management_dispatch.session.max_frame =
        g_management_signer.hello.max_frame;
    g_management_dispatch.session.max_digest_entries = 64u;
    g_management_dispatch.session.max_delta_batch = 32u;
    g_management_dispatch.replay.capacity = MESHD_MGMT_REPLAY_CAPACITY;
    g_management_dispatch.replay.ttl_ms = MESHD_MGMT_REPLAY_TTL_MS;
    if (execution_enabled) {
        g_management_dispatch.enable_node_execution_shadow = 1u;
        memcpy(g_management_dispatch.node_execution_grant_issuer_key,
               execution_grant_issuer_key,
               sizeof(g_management_dispatch.node_execution_grant_issuer_key));
        if (mesh_mgmt_execution_rpc_registry_init_v1(
                &g_execution_rpc_registry,
                MESHD_EXECUTION_RPC_CAPACITY,
                MESHD_EXECUTION_RPC_RETENTION_MS) !=
            MESH_MGMT_EXECUTION_RPC_REGISTRY_OK) {
            fprintf(stderr, "Failed to initialize execution RPC registry\n");
            goto failed;
        }
        execution_config.registry = &g_execution_rpc_registry;
        memcpy(execution_config.expected_mesh_id,
               g_management_signer.expected_mesh_id_hash,
               sizeof(execution_config.expected_mesh_id));
        memcpy(execution_config.local_principal_key,
               management_public_key,
               sizeof(execution_config.local_principal_key));
        memcpy(execution_config.expected_grant_issuer_key,
               execution_grant_issuer_key,
               sizeof(execution_config.expected_grant_issuer_key));
        execution_config.clock_now_ms = meshd_execution_clock_now_ms;
        execution_config.send = meshd_execution_send;
        if (mesh_mgmt_execution_rpc_control_init_v1(
                &g_execution_rpc_control, &execution_config) !=
            MESH_MGMT_EXECUTION_RPC_CONTROL_OK) {
            fprintf(stderr, "Failed to initialize execution RPC control\n");
            goto failed;
        }
        g_execution_rpc_configured = 1;
    }

#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    if (g_execution_local_config.mode ==
        MESHD_EXECUTION_MODE_PRESTAGED_WASM) {
        if (!execution_enabled ||
            meshd_execution_config_build_node(
                &g_execution_local_config,
                g_management_signer.hello.managed_node_id,
                g_management_signer.private_key,
                execution_grant_issuer_key,
                meshd_execution_clock_now_ms,
                NULL,
                &g_execution_process,
                &node_execution_config) != 0 ||
            mesh_mgmt_execution_node_init_v1(
                &g_execution_node,
                &node_execution_config) != MESH_MGMT_EXECUTION_NODE_OK) {
            fprintf(stderr, "Failed to initialize node execution runtime\n");
            goto failed;
        }
        g_execution_node_configured = 1;
    }
#endif

    runtime_config.shared_mesh = mesh;
    runtime_config.max_peers = MESHD_MGMT_RUNTIME_MAX_PEERS;
    runtime_config.signer_template = &g_management_signer;
    runtime_config.dispatch_template = &g_management_dispatch;
    runtime_config.endpoint_capacity = MESHD_MGMT_RUNTIME_MAX_PEERS;
    runtime_config.retry_base_ms = 1000u;
    runtime_config.retry_max_ms = 60000u;
    runtime_config.connect_timeout_ms = 10000u;
    runtime_config.protocol_failure_limit = 2u;
    runtime_config.first_endpoint_record_epoch = config->mgmt_first_record_epoch;
    runtime_config.first_service_record_epoch = config->mgmt_first_record_epoch;
    if (meshd_management_epoch_open(&g_management_epoch_state,
                                    config->mgmt_record_epoch_file,
                                    config->mgmt_first_record_epoch) != 0) {
        goto failed;
    }
    runtime_config.allocate_record_epoch = meshd_management_epoch_allocate;
    runtime_config.record_epoch_context = &g_management_epoch_state;
    runtime_config.admit_peer = meshd_management_admit_peer;
    runtime_config.on_event = meshd_management_event;

    if (mesh_mgmt_agent_runtime_init_v1(&g_management_runtime, &runtime_config) !=
            MESH_MGMT_AGENT_RUNTIME_OK ||
        mesh_mgmt_agent_runtime_start_v1(&g_management_runtime) !=
            MESH_MGMT_AGENT_RUNTIME_OK) {
        fprintf(stderr, "Failed to start shared management runtime\n");
        goto failed;
    }
    g_management_configured = 1;
    mesh_mgmt_crypto_wipe(&certificate, sizeof(certificate));
    mesh_mgmt_crypto_wipe(transport_peer_id, sizeof(transport_peer_id));
    mesh_mgmt_crypto_wipe(management_public_key, sizeof(management_public_key));
    mesh_mgmt_crypto_wipe(issuer_hash, sizeof(issuer_hash));
    mesh_mgmt_crypto_wipe(execution_grant_issuer_key,
                          sizeof(execution_grant_issuer_key));
    return 0;

failed:
    mesh_mgmt_agent_runtime_destroy_v1(&g_management_runtime);
    mesh_mgmt_crypto_wipe(&certificate, sizeof(certificate));
    mesh_mgmt_crypto_wipe(transport_peer_id, sizeof(transport_peer_id));
    mesh_mgmt_crypto_wipe(management_public_key, sizeof(management_public_key));
    mesh_mgmt_crypto_wipe(issuer_hash, sizeof(issuer_hash));
    mesh_mgmt_crypto_wipe(execution_grant_issuer_key,
                          sizeof(execution_grant_issuer_key));
    meshd_management_reset();
    return -1;
}

static meshd_service_resolve_result_t meshd_management_resolve_service(
    void *context,
    const char node_id_hex[MESHD_NODE_ID_HEX_LENGTH + 1],
    meshd_verified_service_snapshot_t *out_snapshot) {
    mesh_mgmt_agent_runtime_v1_t *runtime =
        (mesh_mgmt_agent_runtime_v1_t *)context;
    mesh_mgmt_service_record_v1_t record;
    uint8_t node_id[32];
    mesh_mgmt_agent_runtime_result_t result;

    if (!runtime || !node_id_hex || !out_snapshot ||
        runtime->state != MESH_MGMT_AGENT_RUNTIME_RUNNING ||
        meshd_decode_hex_exact(node_id_hex, node_id, sizeof(node_id)) != 0) {
        return MESHD_SERVICE_RESOLVE_UNAVAILABLE;
    }
    memset(&record, 0, sizeof(record));
    result = mesh_mgmt_agent_runtime_resolve_cached_service_v1(
        runtime, node_id, realtime_ms(),
        MESH_MGMT_SERVICE_RECORD_MAX_TTL_MS, &record);
    mesh_mgmt_crypto_wipe(node_id, sizeof(node_id));
    if (result == MESH_MGMT_AGENT_RUNTIME_DISCOVERY_FAILED) {
        return MESHD_SERVICE_RESOLVE_NOT_FOUND;
    }
    if (result != MESH_MGMT_AGENT_RUNTIME_OK) {
        mesh_mgmt_crypto_wipe(&record, sizeof(record));
        return MESHD_SERVICE_RESOLVE_VERIFICATION_FAILED;
    }
    snprintf(out_snapshot->virtual_host, sizeof(out_snapshot->virtual_host),
             "%s", record.virtual_host);
    snprintf(out_snapshot->virtual_ip, sizeof(out_snapshot->virtual_ip),
             "%s", record.virtual_ip);
    out_snapshot->port = record.port;
    out_snapshot->record_epoch = record.record_epoch;
    out_snapshot->expires_at_ms = record.expires_at_ms;
    mesh_mgmt_crypto_wipe(&record, sizeof(record));
    return MESHD_SERVICE_RESOLVE_OK;
}

static int meshd_management_publish_rpc_service(void) {
    mesh_mgmt_service_publish_v1_t service;
    uint64_t record_epoch = 0u;

    if (!g_management_configured ||
        g_management_runtime.state != MESH_MGMT_AGENT_RUNTIME_RUNNING ||
        g_mgmt_server.service_port == 0u) {
        return -1;
    }
    memset(&service, 0, sizeof(service));
    service.address_family = MESH_MGMT_SERVICE_ADDRESS_IPV4;
    if (inet_pton(AF_INET, g_config.virtual_ip, service.virtual_address) != 1) {
        return -1;
    }
    service.dns_name =
        strcmp(g_mgmt_server.virtual_host, g_config.virtual_ip) == 0
            ? ""
            : g_mgmt_server.virtual_host;
    service.port = g_mgmt_server.service_port;
    if (mesh_mgmt_agent_runtime_publish_cached_service_v1(
            &g_management_runtime, &service, &record_epoch) !=
        MESH_MGMT_AGENT_RUNTIME_OK) {
        return -1;
    }
    g_management_last_publish_ms = meshd_now_ms();
    return 0;
}

static int meshd_socket_is_valid(meshd_socket_t socket_fd) {
    return !MESHD_SOCKET_CMP(socket_fd, MESHD_INVALID_SOCKET);
}

static void meshd_close_socket(meshd_socket_t socket_fd) {
    if (!meshd_socket_is_valid(socket_fd)) {
        return;
    }

#ifdef _WIN32
    closesocket(socket_fd);
#else
    close(socket_fd);
#endif
}

static int meshd_socket_set_nonblocking(meshd_socket_t socket_fd) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(socket_fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(socket_fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

static int meshd_socket_send_all(meshd_socket_t socket_fd, const char *data, size_t len) {
    size_t offset = 0;
    uint64_t deadline_ms = monotonic_ms() + MESHD_MGMT_SEND_TIMEOUT_MS;

    while (offset < len) {
        int sent = send(socket_fd, data + offset, (int)(len - offset), 0);
        if (sent > 0) {
            offset += (size_t)sent;
            continue;
        }

#ifdef _WIN32
        if (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS) {
#else
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
#endif
            /* Bounded wait: a peer that stops reading cannot stall the loop. */
            uint64_t now_ms = monotonic_ms();
            fd_set writefds;
            struct timeval tv;
            if (now_ms >= deadline_ms) {
                return -1;
            }
            tv.tv_sec = (long)((deadline_ms - now_ms) / 1000u);
            tv.tv_usec = (long)(((deadline_ms - now_ms) % 1000u) * 1000u);
            FD_ZERO(&writefds);
            FD_SET(socket_fd, &writefds);
#ifdef _WIN32
            if (select(0, NULL, &writefds, NULL, &tv) <= 0) {
#else
            if (select((int)socket_fd + 1, NULL, &writefds, NULL, &tv) <= 0) {
#endif
                return -1;
            }
            continue;
        }
        return -1;
    }

    return 0;
}

static void meshd_task_generate_id(char *out, size_t out_size) {
    if (!out || out_size == 0) {
        return;
    }

    g_mgmt_task_counter++;
    snprintf(out, out_size, "task-%llu-%u",
             (unsigned long long)meshd_now_ms(),
             g_mgmt_task_counter);
}

static const char *meshd_task_layer_name(meshd_task_layer_t layer) {
    switch (layer) {
        case MESHD_TASK_LAYER_MESH_DATA_PLANE:
            return "mesh_data_plane";
        case MESHD_TASK_LAYER_NODE_CONTROL:
            return "node_control";
        default:
            break;
    }
    return "unknown";
}

static int meshd_parse_node_resolve_path(
    const char *path,
    char out_node_id[MESHD_NODE_ID_HEX_LENGTH + 1]) {
    static const char PREFIX[] = "/v1/node/resolve/";
    const char *node_id = NULL;
    size_t index = 0;

    if (out_node_id) {
        out_node_id[0] = '\0';
    }
    if (!path || strncmp(path, PREFIX, sizeof(PREFIX) - 1) != 0) {
        return -1;
    }
    node_id = path + sizeof(PREFIX) - 1;
    if (strlen(node_id) != MESHD_NODE_ID_HEX_LENGTH) {
        return -1;
    }
    for (index = 0; index < MESHD_NODE_ID_HEX_LENGTH; index++) {
        if (!((node_id[index] >= '0' && node_id[index] <= '9') ||
              (node_id[index] >= 'a' && node_id[index] <= 'f'))) {
            return -1;
        }
    }
    if (out_node_id) {
        memcpy(out_node_id, node_id, MESHD_NODE_ID_HEX_LENGTH + 1);
    }
    return 0;
}

static int meshd_service_host_is_canonical(const char *value,
                                           size_t capacity,
                                           int allow_hyphen) {
    size_t index = 0;

    if (!value || value[0] == '\0') {
        return 0;
    }
    for (index = 0; index < capacity && value[index] != '\0'; index++) {
        char ch = value[index];
        if ((ch >= '0' && ch <= '9') ||
            (ch >= 'a' && ch <= (allow_hyphen ? 'z' : 'f')) ||
            ch == '.' || ch == ':' || (allow_hyphen && ch == '-')) {
            continue;
        }
        return 0;
    }
    return index > 0 && index < capacity;
}

static meshd_service_resolve_result_t meshd_resolve_node_service_json(
    meshd_mgmt_server_t *server,
    const char *path,
    char *out,
    size_t out_size) {
    char node_id[MESHD_NODE_ID_HEX_LENGTH + 1] = {0};
    meshd_verified_service_snapshot_t snapshot = {0};
    meshd_service_resolve_result_t result;
    int written = 0;

    if (!server || !out || out_size == 0 ||
        meshd_parse_node_resolve_path(path, node_id) != 0) {
        return MESHD_SERVICE_RESOLVE_NOT_FOUND;
    }
    out[0] = '\0';
    if (!server->resolve_service) {
        return MESHD_SERVICE_RESOLVE_UNAVAILABLE;
    }
    result = server->resolve_service(server->resolve_service_context,
                                     node_id,
                                     &snapshot);
    if (result != MESHD_SERVICE_RESOLVE_OK) {
        return result;
    }
    if (!meshd_service_host_is_canonical(snapshot.virtual_host,
                                         sizeof(snapshot.virtual_host),
                                         1) ||
        !meshd_service_host_is_canonical(snapshot.virtual_ip,
                                         sizeof(snapshot.virtual_ip),
                                         0) ||
        snapshot.port == 0 || snapshot.record_epoch == 0 ||
        snapshot.expires_at_ms == 0) {
        return MESHD_SERVICE_RESOLVE_VERIFICATION_FAILED;
    }

    written = snprintf(
        out,
        out_size,
        "{\"node_id\":\"%s\",\"service\":\"rpc\",\"virtual_host\":\"%s\","
        "\"virtual_ip\":\"%s\",\"port\":%u,\"record_epoch\":%llu,"
        "\"expires_at_ms\":%llu,\"source\":\"verified_service_record\"}",
        node_id,
        snapshot.virtual_host,
        snapshot.virtual_ip,
        (unsigned)snapshot.port,
        (unsigned long long)snapshot.record_epoch,
        (unsigned long long)snapshot.expires_at_ms);
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return MESHD_SERVICE_RESOLVE_VERIFICATION_FAILED;
    }
    return MESHD_SERVICE_RESOLVE_OK;
}

static void meshd_classify_mgmt_task(const char *method,
                                     const char *path,
                                     meshd_task_model_t *out_task) {
    if (!out_task) {
        return;
    }

    out_task->type = "unknown";
    out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_UNKNOWN);
    out_task->impact = "unknown";
    out_task->requires_token = 1;
    out_task->safe_to_retry = 1;

    if (!method || !path) {
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        out_task->type = "mesh.rpc-ui";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/health") == 0)) {
        out_task->type = "mesh.health.query";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/status") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/status") == 0)) {
        out_task->type = "mesh.status.snapshot";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/dns") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/dns") == 0)) {
        out_task->type = "mesh.dns.query";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/dns/reload") == 0) {
        out_task->type = "node.dns.reload";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/exit-node") == 0) {
        out_task->type = "mesh.exit_node.query";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/exit-node") == 0) {
        out_task->type = "node.exit_node.set";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "DELETE") == 0 && strcmp(path, "/v1/exit-node") == 0) {
        out_task->type = "node.exit_node.clear";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ca/root") == 0) {
        out_task->type = "mesh.ca.root";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ca/status") == 0) {
        out_task->type = "mesh.ca.status";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/issue") == 0) {
        out_task->type = "node.ca.issue";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 0;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/revoke") == 0) {
        out_task->type = "node.ca.revoke";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/ui") == 0) {
        out_task->type = "mesh.ui.dashboard";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/cluster/overview") == 0) {
        out_task->type = "mesh.cluster.overview";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/policy") == 0) {
        out_task->type = "mesh.policy.query";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/services") == 0) {
        out_task->type = "mesh.services.query";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/services") == 0) {
        out_task->type = "node.services.register";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "DELETE") == 0 && strncmp(path, "/v1/services/", 13u) == 0) {
        out_task->type = "node.services.remove";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/auth/identities") == 0) {
        out_task->type = "mesh.auth.identities";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/auth/identities") == 0) {
        out_task->type = "node.auth.identity_register";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ssh/authorized-keys") == 0) {
        out_task->type = "mesh.ssh.authorized_keys";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/enroll") == 0) {
        out_task->type = "mesh.control.enroll";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "mutating";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/netmap") == 0) {
        out_task->type = "mesh.control.netmap";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/dns/self") == 0) {
        out_task->type = "mesh.control.dns_self";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "mutating";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if ((strcmp(method, "GET") == 0 || strcmp(method, "POST") == 0) &&
        strcmp(path, "/v1/auth-keys") == 0) {
        out_task->type = "node.control.auth_keys";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = strcmp(method, "GET") == 0 ? "read" : "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "DELETE") == 0 &&
        strncmp(path, "/v1/auth-keys/", 14u) == 0) {
        out_task->type = "node.control.auth_key_revoke";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/ping") == 0) {
        out_task->type = "mesh.ping";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 &&
        meshd_parse_node_resolve_path(path, NULL) == 0) {
        out_task->type = "node.resolve";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/shutdown") == 0) {
        out_task->type = "node.shutdown";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_NODE_CONTROL);
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 0;
        return;
    }

    if (strcmp(method, "POST") == 0 &&
        strcmp(path, "/v1/executions") == 0) {
        out_task->type = "node.execution.submit";
        out_task->layer = "node_execution";
        out_task->impact = "mutating";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 &&
        strncmp(path, "/v1/executions/", 15u) == 0 &&
        strlen(path) == 15u + MESHD_NODE_ID_HEX_LENGTH) {
        out_task->type = "node.execution.query";
        out_task->layer = "node_execution";
        out_task->impact = "read";
        out_task->requires_token = 1;
        out_task->safe_to_retry = 1;
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/task-model") == 0) {
        out_task->type = "mesh.task-model";
        out_task->layer = meshd_task_layer_name(MESHD_TASK_LAYER_MESH_DATA_PLANE);
        out_task->impact = "read";
        out_task->requires_token = 0;
        out_task->safe_to_retry = 1;
    }
}

static int meshd_build_task_response_json(char *out,
                                         size_t out_size,
                                         const char *task_id,
                                         const meshd_task_model_t *task_model,
                                         int ok,
                                         const char *result_json,
                                         const char *error_code,
                                         const char *error_message) {
    int written = 0;

    if (!out || out_size == 0 || !task_id || !task_model) {
        return -1;
    }
    out[0] = '\0';

    if (ok) {
        if (!result_json) {
            result_json = "null";
        }
        written = snprintf(out, out_size,
                           "{\"ok\":true,\"task\":{\"id\":\"%s\",\"type\":\"%s\",\"target_layer\":\"%s\","
                           "\"impact\":\"%s\",\"safe_to_retry\":%s},\"result\":%s}",
                           task_id,
                           task_model->type,
                           task_model->layer,
                           task_model->impact,
                           task_model->safe_to_retry ? "true" : "false",
                           result_json);
    } else {
        written = snprintf(out, out_size,
                           "{\"ok\":false,\"task\":{\"id\":\"%s\",\"type\":\"%s\",\"target_layer\":\"%s\","
                           "\"impact\":\"%s\",\"safe_to_retry\":%s},\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}",
                           task_id,
                           task_model->type,
                           task_model->layer,
                           task_model->impact,
                           task_model->safe_to_retry ? "true" : "false",
                           error_code ? error_code : "request.failed",
                           error_message ? error_message : "request failed");
    }
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static int meshd_parse_host_port(const char *value,
                                char *host,
                                size_t host_size,
                                uint16_t *port) {
    char copy[128] = {0};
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

static int meshd_mgmt_configure_service_endpoint(meshd_mgmt_server_t *server,
                                                 mesh_network_t *mesh,
                                                 const char *virtual_ip,
                                                 uint16_t service_port) {
    char resolved_host[sizeof(server->virtual_host)] = {0};
    const char *virtual_host = virtual_ip;
    size_t virtual_host_len = 0;
    int written = 0;

    if (!server || !virtual_ip || virtual_ip[0] == '\0' || service_port == 0) {
        return -1;
    }
    if (mesh &&
        mesh_reverse_magic_dns(mesh,
                               virtual_ip,
                               resolved_host,
                               sizeof(resolved_host)) == MESH_OK) {
        virtual_host = resolved_host;
    }

    virtual_host_len = strlen(virtual_host);
    if (virtual_host_len == 0 || virtual_host_len >= sizeof(server->virtual_host)) {
        return -1;
    }
    memcpy(server->virtual_host, virtual_host, virtual_host_len + 1);
    server->service_port = service_port;
    written = snprintf(server->service_endpoint,
                       sizeof(server->service_endpoint),
                       "http://%s:%u",
                       server->virtual_host,
                       server->service_port);
    if (written < 0 || (size_t)written >= sizeof(server->service_endpoint)) {
        server->virtual_host[0] = '\0';
        server->service_port = 0;
        server->service_endpoint[0] = '\0';
        return -1;
    }
    return 0;
}

static int meshd_send_http_response_typed(meshd_socket_t client_socket,
                                          int status_code,
                                          const char *status_text,
                                          const char *content_type,
                                          const char *body,
                                          size_t body_len);

static int meshd_send_http_response(meshd_socket_t client_socket,
                                   int status_code,
                                   const char *status_text,
                                   const char *body,
                                   size_t body_len) {
    return meshd_send_http_response_typed(client_socket,
                                          status_code,
                                          status_text,
                                          "application/json; charset=utf-8",
                                          body,
                                          body_len);
}

static int meshd_send_http_response_typed(meshd_socket_t client_socket,
                                          int status_code,
                                          const char *status_text,
                                          const char *content_type,
                                          const char *body,
                                          size_t body_len) {
    char header[512];
    int ret = 0;

    if (!meshd_socket_is_valid(client_socket) || !status_text ||
        !content_type || !body) {
        return -1;
    }

    snprintf(header, sizeof(header),
             "HTTP/1.1 %d %s\r\n"
             "Content-Type: %s\r\n"
             "Cache-Control: no-store\r\n"
             "X-Content-Type-Options: nosniff\r\n"
             "Referrer-Policy: no-referrer\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n"
             "\r\n",
             status_code,
             status_text,
             content_type,
             body_len);

    ret = meshd_socket_send_all(client_socket, header, strlen(header));
    if (ret != 0) {
        return -1;
    }

    return meshd_socket_send_all(client_socket, body, body_len);
}

static const char *meshd_rpc_ui_page(size_t *out_size) {
    static const char page[] =
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Turbo Mesh Control</title>"
        "<script src=\"https://cdn.jsdelivr.net/npm/htmx.org@2.0.10/dist/htmx.min.js\" "
        "integrity=\"sha384-H5SrcfygHmAuTDZphMHqBJLc3FhssKjG7w/CeCpFReSfwBWDTKpkzPP8c+cLsK+V\" "
        "crossorigin=\"anonymous\"></script>"
        "<style>:root{--ink:#17221e;--paper:#eee9dc;--line:#8a9b91;"
        "--signal:#e34d2f;--wash:#d8e1d8}*{box-sizing:border-box}body{margin:0;"
        "color:var(--ink);background:radial-gradient(circle at 85% 10%,#f6b59d55,transparent 28%),"
        "repeating-linear-gradient(90deg,transparent 0 47px,#17221e0b 48px),var(--paper);"
        "font-family:'IBM Plex Mono','Cascadia Code',monospace}main{max-width:1180px;"
        "margin:auto;padding:clamp(24px,6vw,72px)}header{display:grid;grid-template-columns:1fr auto;"
        "gap:24px;align-items:end;border-bottom:3px solid var(--ink);padding-bottom:20px}"
        "h1{font-size:clamp(38px,8vw,92px);line-height:.88;letter-spacing:-.07em;margin:0}"
        ".kicker{color:var(--signal);font-weight:800;letter-spacing:.18em}.auth{display:flex;"
        "gap:8px;align-items:end}.auth label{font-size:11px}.auth input{display:block;margin-top:6px;"
        "padding:10px;border:2px solid var(--ink);background:#fff9;width:min(320px,60vw)}button{"
        "border:2px solid var(--ink);background:var(--signal);color:white;padding:10px 14px;"
        "font:inherit;font-weight:800;cursor:pointer}.grid{display:grid;grid-template-columns:"
        "repeat(2,minmax(0,1fr));gap:16px;margin-top:24px}.panel{border:2px solid var(--ink);"
        "background:#ffffff70;box-shadow:7px 7px 0 var(--line);padding:18px;min-height:220px}"
        ".panel h2{margin:0 0 12px;font-size:14px;letter-spacing:.12em}.panel pre{margin:0;"
        "white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;line-height:1.5}.danger{"
        "margin-top:28px;border-top:2px solid var(--ink);padding-top:18px}.danger button{"
        "background:var(--ink)}#rpc-result{margin-top:12px;background:var(--wash);padding:12px;"
        "min-height:44px;white-space:pre-wrap}@media(max-width:760px){header{grid-template-columns:1fr}"
        ".grid{grid-template-columns:1fr}.auth{align-items:stretch;flex-direction:column}.auth input{width:100%}}"
        "</style></head><body><main><header><div><div class=\"kicker\">VIRTUAL RPC CONTROL SURFACE</div>"
        "<h1>TURBO<br>MESH</h1></div><div class=\"auth\"><label>RPC TOKEN"
        "<input id=\"rpc-token\" type=\"password\" autocomplete=\"off\" "
        "placeholder=\"kept in this page only\"></label><button type=\"button\" "
        "hx-on:click=\"htmx.trigger(document.body,'refresh')\">REFRESH</button></div></header>"
        "<div class=\"grid\"><section class=\"panel\" hx-get=\"/v1/health\" "
        "hx-trigger=\"load, refresh, every 5s\" hx-swap=\"none\" "
        "hx-headers='js:{\"X-Meshd-Token\":document.getElementById(\"rpc-token\").value}' "
        "hx-on::after-request=\"this.querySelector('pre').textContent=event.detail.xhr.responseText\">"
        "<h2>HEALTH / DATA PLANE</h2><pre>WAITING FOR VIRTUAL NODE</pre></section>"
        "<section class=\"panel\" hx-get=\"/v1/status\" "
        "hx-trigger=\"load, refresh, every 2s\" hx-swap=\"none\" "
        "hx-headers='js:{\"X-Meshd-Token\":document.getElementById(\"rpc-token\").value}' "
        "hx-on::after-request=\"this.querySelector('pre').textContent=event.detail.xhr.responseText\">"
        "<h2>STATUS / VIRTUAL SERVICE</h2><pre>WAITING FOR STATUS</pre></section>"
        "<section class=\"panel\" hx-get=\"/v1/task-model\" "
        "hx-trigger=\"load, refresh\" hx-swap=\"none\" "
        "hx-headers='js:{\"X-Meshd-Token\":document.getElementById(\"rpc-token\").value}' "
        "hx-on::after-request=\"this.querySelector('pre').textContent=event.detail.xhr.responseText\">"
        "<h2>RPC TASK MODEL</h2><pre>WAITING FOR CONTRACT</pre></section>"
        "<section class=\"panel\"><h2>ADDRESSING BOUNDARY</h2><pre>Clients use the signed virtual "
        "host/IP from status or node.resolve. Internal bind addresses are never published by this page.</pre>"
        "</section></div><form class=\"danger\" hx-post=\"/v1/shutdown\" hx-swap=\"none\" "
        "hx-confirm=\"Stop this mesh node?\" "
        "hx-headers='js:{\"X-Meshd-Token\":document.getElementById(\"rpc-token\").value}' "
        "hx-on::after-request=\"document.getElementById('rpc-result').textContent=event.detail.xhr.responseText\">"
        "<button type=\"submit\">SHUT DOWN NODE</button></form><pre id=\"rpc-result\">"
        "UI actions call the authoritative RPC endpoint; this page owns no node state.</pre>"
        "</main></body></html>";

    if (out_size) {
        *out_size = sizeof(page) - 1u;
    }
    return page;
}

static int meshd_ascii_equal_ci(const char *left,
                                const char *right,
                                size_t length) {
    size_t index = 0;

    if (!left || !right) {
        return 0;
    }

    for (index = 0; index < length; index++) {
        unsigned char left_char = (unsigned char)left[index];
        unsigned char right_char = (unsigned char)right[index];

        if (left_char >= 'A' && left_char <= 'Z') {
            left_char = (unsigned char)(left_char + ('a' - 'A'));
        }
        if (right_char >= 'A' && right_char <= 'Z') {
            right_char = (unsigned char)(right_char + ('a' - 'A'));
        }
        if (left_char != right_char) {
            return 0;
        }
    }
    return 1;
}

static int meshd_token_equal(const char *expected,
                             size_t expected_len,
                             const char *actual,
                             size_t actual_len) {
    size_t index = 0;
    unsigned char difference = 0;

    if (!expected || !actual || expected_len != actual_len) {
        return 0;
    }
    for (index = 0; index < expected_len; index++) {
        difference |= (unsigned char)expected[index] ^ (unsigned char)actual[index];
    }
    return difference == 0;
}

static int meshd_check_token(const meshd_mgmt_server_t *server, const char *request_text) {
    static const char token_header_name[] = "X-Meshd-Token";
    const char *token = NULL;
    const char *line = NULL;
    int token_header_found = 0;
    int token_matches = 0;

    if (!server || !request_text) {
        return 0;
    }
    token = server->token[0] ? server->token : NULL;
    if (!token) {
        return 1;
    }

    line = strstr(request_text, "\r\n");
    if (!line) {
        return 0;
    }
    line += 2;

    while (*line) {
        const char *line_end = strstr(line, "\r\n");
        const char *colon = NULL;
        const char *value = NULL;
        const char *value_end = NULL;
        size_t name_len = 0;

        if (!line_end) {
            return 0;
        }
        if (line_end == line) {
            return token_header_found && token_matches;
        }

        colon = (const char *)memchr(line, ':', (size_t)(line_end - line));
        if (colon) {
            name_len = (size_t)(colon - line);
        }
        if (colon &&
            name_len == sizeof(token_header_name) - 1 &&
            meshd_ascii_equal_ci(line, token_header_name, name_len)) {
            if (token_header_found) {
                return 0;
            }
            token_header_found = 1;
            value = colon + 1;
            while (value < line_end && (*value == ' ' || *value == '\t')) {
                value++;
            }
            value_end = line_end;
            while (value_end > value &&
                   (value_end[-1] == ' ' || value_end[-1] == '\t')) {
                value_end--;
            }
            token_matches = meshd_token_equal(token,
                                              strlen(token),
                                              value,
                                              (size_t)(value_end - value));
        }
        line = line_end + 2;
    }
    return 0;
}

static int meshd_build_health_json(char *out, size_t out_size) {
    mesh_runtime_health_t health;
    int ret = mesh_runtime_health_eval(g_mesh, g_config.bootstrap_count, &health);

    if (out == NULL || out_size == 0) {
        return -1;
    }

    if (ret != 0) {
        snprintf(out, out_size, "{\"state\":\"unhealthy\",\"reason\":\"not_ready\",\"summary\":\"mesh unavailable\","
                                 "\"path_mode\":\"isolated\",\"signals\":{\"bootstrap_configured\":false,"
                                 "\"bootstrap_reconnect_pending\":false,\"has_direct_peer\":false,"
                                 "\"has_relay_path\":false,\"has_any_path\":false,\"ice_enabled\":false,"
                                 "\"ice_progressing\":false,\"ice_failed\":false}}");
        return 0;
    }

    snprintf(out, out_size,
             "{\"state\":\"%s\",\"reason\":\"%s\",\"summary\":\"%s\",\"path_mode\":\"%s\","
             "\"signals\":{\"bootstrap_configured\":%s,\"bootstrap_reconnect_pending\":%s,"
             "\"has_direct_peer\":%s,\"has_relay_path\":%s,\"has_any_path\":%s,"
             "\"ice_enabled\":%s,\"ice_progressing\":%s,\"ice_failed\":%s}}",
             mesh_runtime_health_state_string(health.state),
             mesh_runtime_health_reason_string(health.reason),
             mesh_runtime_health_summary(&health),
             mesh_path_mode_string(health.path_mode),
             health.bootstrap_configured ? "true" : "false",
             health.bootstrap_reconnect_pending ? "true" : "false",
             health.has_direct_peer ? "true" : "false",
             health.has_relay_path ? "true" : "false",
             health.has_any_path ? "true" : "false",
             health.ice_enabled ? "true" : "false",
             health.ice_progressing ? "true" : "false",
             health.ice_failed ? "true" : "false");
    return 0;
}

static int meshd_json_buffer_appendf(char *out, size_t out_size,
                                     size_t *length, const char *format, ...) {
    va_list args;
    int written;

    if (!out || !length || !format || *length >= out_size) {
        return -1;
    }
    va_start(args, format);
    written = vsnprintf(out + *length, out_size - *length, format, args);
    va_end(args);
    if (written < 0 || (size_t)written >= out_size - *length) {
        return -1;
    }
    *length += (size_t)written;
    return 0;
}

static int meshd_json_buffer_append_u64_array(char *out, size_t out_size,
                                               size_t *length,
                                               const uint64_t *values,
                                               size_t value_count) {
    size_t index;

    if (meshd_json_buffer_appendf(out, out_size, length, "[") != 0) {
        return -1;
    }
    for (index = 0; index < value_count; ++index) {
        if (meshd_json_buffer_appendf(
                out, out_size, length, "%s%llu", index ? "," : "",
                (unsigned long long)values[index]) != 0) {
            return -1;
        }
    }
    return meshd_json_buffer_appendf(out, out_size, length, "]");
}

static int meshd_json_buffer_append_latency_bounds(
    char *out, size_t out_size, size_t *length,
    const uint64_t bounds[P2P_SECURITY_LATENCY_BUCKET_COUNT_V3]) {
    size_t index;

    if (!bounds ||
        bounds[P2P_SECURITY_LATENCY_BUCKET_COUNT_V3 - 1U] != UINT64_MAX ||
        meshd_json_buffer_appendf(out, out_size, length, "[") != 0) {
        return -1;
    }
    for (index = 0; index + 1U < P2P_SECURITY_LATENCY_BUCKET_COUNT_V3;
         ++index) {
        if (meshd_json_buffer_appendf(
                out, out_size, length, "%s%llu", index ? "," : "",
                (unsigned long long)bounds[index]) != 0) {
            return -1;
        }
    }
    return meshd_json_buffer_appendf(out, out_size, length, ",null]");
}

static int meshd_build_security_json(char *out, size_t out_size,
                                     mesh_network_t *mesh) {
    static const char *const rejection_names
        [P2P_SECURITY_REJECTION_REASON_COUNT] = {
            "pending_global",
            "pending_source",
            "source_rate",
            "source_bucket_capacity",
            "send_budget",
            "handshake_timeout",
            "handshake_protocol",
            "handshake_crypto",
            "handshake_identity",
            "handshake_resource",
            "session_protocol",
            "session_crypto",
            "session_key_limit",
            "session_resource",
            "revalidation_rejected",
            "revalidation_identity_change",
            "revalidation_fail_closed",
            "cookie_gate_capacity",
            "cookie_protocol",
            "cookie_expired",
            "cookie_auth",
        };
    static const char *const role_names
        [P2P_SECURITY_HANDSHAKE_ROLE_COUNT_V3] = {
            "initiator", "responder",
        };
    static const char *const stage_names
        [P2P_SECURITY_HANDSHAKE_STAGE_COUNT_V3] = {
            "cookie", "preface", "noise", "ready",
        };
    p2p_node_security_status_v3_t status = {0};
    size_t length = 0;
    size_t index;
    size_t role;
    size_t stage;

    if (!out || out_size == 0) {
        return -1;
    }
    out[0] = '\0';
    status.struct_size = sizeof(status);
    if (!mesh || mesh_get_security_status_v3(mesh, &status) != MESH_OK) {
        int written =
            snprintf(out, out_size, "{\"available\":false}");
        if (written < 0 || (size_t)written >= out_size) {
            out[0] = '\0';
            return -1;
        }
        return 0;
    }

    if (meshd_json_buffer_appendf(
            out, out_size, &length,
            "{\"available\":true,\"wire_version\":%u,"
            "\"noise_suite_id\":%u,"
            "\"noise_suite\":\"Noise_XX_25519_ChaChaPoly_BLAKE2s\","
            "\"send_budget\":{\"limit_bytes\":%llu,"
            "\"reserved_bytes\":%llu,\"available_bytes\":%llu,"
            "\"transport_reservations\":%llu,\"rejections\":%llu},"
            "\"source_admission\":{\"burst\":%u,\"refill_per_second\":%u,"
            "\"bucket_limit\":%u,\"active_buckets\":%llu},"
            "\"cookie_gate\":{\"limit\":%u,\"active\":%llu,"
            "\"challenges_issued\":%llu,\"verifications_succeeded\":%llu},"
            "\"rejection_counts\":{",
            (unsigned int)status.secure_wire_version,
            (unsigned int)status.noise_suite,
            (unsigned long long)status.security.send_budget_bytes,
            (unsigned long long)status.security.reserved_send_capacity_bytes,
            (unsigned long long)status.security.available_send_capacity_bytes,
            (unsigned long long)status.security.transport_reservations,
            (unsigned long long)status.security.send_budget_rejections,
            (unsigned int)status.security.source_admission_burst,
            (unsigned int)status.security.source_admission_refill_per_second,
            (unsigned int)status.security.source_admission_bucket_limit,
            (unsigned long long)status.security.active_source_admission_buckets,
            (unsigned int)status.security.cookie_gate_limit,
            (unsigned long long)status.security.active_cookie_gates,
            (unsigned long long)status.security.cookie_challenges_issued,
            (unsigned long long)status.security.cookie_verifications_succeeded) !=
        0) {
        goto overflow;
    }
    for (index = 0; index < P2P_SECURITY_REJECTION_REASON_COUNT; ++index) {
        if (meshd_json_buffer_appendf(
                out, out_size, &length, "%s\"%s\":%llu",
                index ? "," : "", rejection_names[index],
                (unsigned long long)status.security.rejection_counts[index]) !=
            0) {
            goto overflow;
        }
    }
    if (meshd_json_buffer_appendf(
            out, out_size, &length,
            "},\"private_key_executor\":{\"available\":%s",
            status.private_key_executor_available ? "true" : "false") != 0) {
        goto overflow;
    }
    if (status.private_key_executor_available &&
        meshd_json_buffer_appendf(
            out, out_size, &length,
            ",\"workers\":%u,\"operation_capacity\":%u,"
            "\"operation_timeout_ms\":%u,\"active_operations\":%llu,"
            "\"queued_operations\":%llu,\"accepting\":%s,"
            "\"submitted\":%llu,\"completed\":%llu,\"rejected\":%llu,"
            "\"timed_out\":%llu,\"cancelled\":%llu,"
            "\"completion_post_failures\":%llu",
            (unsigned int)status.private_key_executor.workers,
            (unsigned int)status.private_key_executor.operation_capacity,
            (unsigned int)status.private_key_executor.operation_timeout_ms,
            (unsigned long long)status.private_key_executor.active_operations,
            (unsigned long long)status.private_key_executor.queued_operations,
            status.private_key_executor.accepting ? "true" : "false",
            (unsigned long long)status.private_key_executor.submitted,
            (unsigned long long)status.private_key_executor.completed,
            (unsigned long long)status.private_key_executor.rejected,
            (unsigned long long)status.private_key_executor.timed_out,
            (unsigned long long)status.private_key_executor.cancelled,
            (unsigned long long)
                status.private_key_executor.completion_post_failures) != 0) {
        goto overflow;
    }
    if (meshd_json_buffer_appendf(
            out, out_size, &length,
            "},\"handshake_latency\":{\"bucket_upper_bounds_ms\":") != 0 ||
        meshd_json_buffer_append_latency_bounds(
            out, out_size, &length,
            status.latency_bucket_upper_bounds_ms) != 0 ||
        meshd_json_buffer_appendf(out, out_size, &length,
                                  ",\"by_role\":{") != 0) {
        goto overflow;
    }
    for (role = 0; role < P2P_SECURITY_HANDSHAKE_ROLE_COUNT_V3; ++role) {
        if (meshd_json_buffer_appendf(
                out, out_size, &length, "%s\"%s\":{",
                role ? "," : "", role_names[role]) != 0) {
            goto overflow;
        }
        for (stage = 0; stage < P2P_SECURITY_HANDSHAKE_STAGE_COUNT_V3;
             ++stage) {
            const p2p_security_handshake_latency_v3_t *latency =
                &status.handshake_latency[role][stage];

            if (meshd_json_buffer_appendf(
                    out, out_size, &length,
                    "%s\"%s\":{\"completed\":%llu,\"total_ms\":%llu,"
                    "\"maximum_ms\":%llu,\"buckets\":",
                    stage ? "," : "", stage_names[stage],
                    (unsigned long long)latency->completed,
                    (unsigned long long)latency->total_ms,
                    (unsigned long long)latency->maximum_ms) != 0 ||
                meshd_json_buffer_append_u64_array(
                    out, out_size, &length, latency->buckets,
                    P2P_SECURITY_LATENCY_BUCKET_COUNT_V3) != 0 ||
                meshd_json_buffer_appendf(out, out_size, &length, "}") != 0) {
                goto overflow;
            }
        }
        if (meshd_json_buffer_appendf(out, out_size, &length, "}") != 0) {
            goto overflow;
        }
    }
    if (meshd_json_buffer_appendf(out, out_size, &length, "}}}") != 0) {
        goto overflow;
    }
    return 0;

overflow:
    out[0] = '\0';
    return -1;
}

static int meshd_build_network_control_json(char *out, size_t out_size) {
    int written;
    if (!out || out_size == 0u) {
        return -1;
    }
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config) &&
        g_network_control.service.lifecycle !=
            MESH_NODE_NETWORK_CONTROL_UNINITIALIZED_V1) {
        mesh_node_network_control_service_stats_v1_t stats;
        memset(&stats, 0, sizeof(stats));
        if (mesh_node_network_control_service_get_stats_v1(
                &g_network_control.service, &stats) != MESH_CONTROL_OK) {
            written = snprintf(
                out, out_size,
                "{\"enabled\":true,\"available\":false}");
        } else {
            written = snprintf(
                out, out_size,
                "{\"enabled\":true,\"available\":true,\"lifecycle\":%u,"
                "\"owned_networks\":%zu,\"network_capacity\":%zu,"
                "\"retained_operations\":%zu,\"operation_capacity\":%zu,"
                "\"inbound_pending\":%zu,\"inbound_retained_bytes\":%zu,"
                "\"outbound_pending\":%zu,\"outbound_retained_bytes\":%zu,"
                "\"received\":%llu,\"receive_rejected\":%llu,"
                "\"sent\":%llu,\"send_failed\":%llu}",
                (unsigned int)stats.lifecycle,
                stats.owned_networks, stats.network_capacity,
                stats.runtime.owner.retained_operations,
                stats.runtime.owner.operation_capacity,
                stats.runtime.inbound.pending,
                stats.runtime.inbound.retained_bytes,
                stats.runtime.outbound.pending,
                stats.runtime.outbound.retained_bytes,
                (unsigned long long)stats.runtime.transport.received,
                (unsigned long long)stats.runtime.transport.receive_rejected,
                (unsigned long long)stats.runtime.transport.sent,
                (unsigned long long)stats.runtime.transport.send_failed);
        }
        if (written < 0 || (size_t)written >= out_size) {
            out[0] = '\0';
            return -1;
        }
        return 0;
    }
#endif
    written = snprintf(out, out_size,
                       "{\"enabled\":false,\"available\":false}");
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static int meshd_build_status_json(char *out, size_t out_size) {
    mesh_stats_t stats;
    mesh_diag_info_t diag;
    char health_body[1024] = {0};
    char security_body[MESHD_SECURITY_JSON_MAX_SIZE] = {0};
    char network_control_body[MESHD_NETWORK_CONTROL_JSON_MAX_SIZE] = {0};
    uint64_t now_ms = meshd_now_ms();
    int written = 0;
    int peer_count = 0;
    int route_count = 0;

    if (out == NULL || out_size == 0) {
        return -1;
    }
    out[0] = '\0';
    if (meshd_build_security_json(security_body, sizeof(security_body),
                                  g_mesh) != 0) {
        return -1;
    }
    if (meshd_build_network_control_json(
            network_control_body, sizeof(network_control_body)) != 0) {
        return -1;
    }

    if (!g_mesh) {
        meshd_build_health_json(health_body, sizeof(health_body));
        written = snprintf(out, out_size,
                           "{\"running\":false,\"node_name\":\"%s\",\"network_id\":\"%s\","
                           "\"virtual_ip\":\"%s\",\"listen_port\":%d,\"uptime_ms\":%llu,"
                           "\"rpc\":{\"enabled\":%s,\"endpoint\":\"%s\",\"virtual_host\":\"%s\",\"port\":%u},"
                           "\"security\":%s,\"network_control\":%s,"
                           "\"peer_count\":0,\"route_count\":0,\"dht_entries\":0,"
                           "\"health\":%s,\"connected_relay_routes\":0,"
                           "\"control_plane_refreshes\":0}",
                           g_config.node_name,
                           g_config.network_id,
                           g_config.virtual_ip,
                           g_config.listen_port,
                           (unsigned long long)(now_ms - g_started_ms),
                           g_mgmt_server.service_endpoint[0] ? "true" : "false",
                           g_mgmt_server.service_endpoint,
                           g_mgmt_server.virtual_host,
                           g_mgmt_server.service_port,
                           security_body,
                           network_control_body,
                           health_body[0] ? health_body : "{\"state\":\"unavailable\",\"reason\":\"not_ready\","
                                                           "\"summary\":\"mesh unavailable\","
                                                           "\"path_mode\":\"isolated\","
                                                           "\"signals\":{\"bootstrap_configured\":false,"
                                                           "\"bootstrap_reconnect_pending\":false,\"has_direct_peer\":false,"
                                                           "\"has_relay_path\":false,\"has_any_path\":false,"
                                                           "\"ice_enabled\":false,\"ice_progressing\":false,\"ice_failed\":false}}");
        if (written < 0 || (size_t)written >= out_size) {
            out[0] = '\0';
            return -1;
        }
        return 0;
    }

    memset(&stats, 0, sizeof(stats));
    memset(&diag, 0, sizeof(diag));
    if (mesh_get_stats(g_mesh, &stats) != MESH_OK) {
        return -1;
    }
    if (mesh_get_diag_info(g_mesh, &diag) != MESH_OK) {
        return -1;
    }
    peer_count = mesh_get_peer_count(g_mesh);
    route_count = mesh_get_route_count(g_mesh);

    if (meshd_build_health_json(health_body, sizeof(health_body)) != 0) {
        snprintf(health_body, sizeof(health_body),
                 "{\"state\":\"unavailable\",\"reason\":\"unknown\",\"summary\":\"health unavailable\",\"path_mode\":\"isolated\","
                 "\"signals\":{\"bootstrap_configured\":false,\"bootstrap_reconnect_pending\":false,"
                 "\"has_direct_peer\":false,\"has_relay_path\":false,\"has_any_path\":false,"
                 "\"ice_enabled\":false,\"ice_progressing\":false,\"ice_failed\":false}}");
    }

    written = snprintf(out, out_size,
                       "{\"running\":%s,\"node_name\":\"%s\",\"network_id\":\"%s\","
                       "\"virtual_ip\":\"%s\",\"listen_port\":%d,\"uptime_ms\":%llu,"
                       "\"rpc\":{\"enabled\":%s,\"endpoint\":\"%s\",\"virtual_host\":\"%s\",\"port\":%u},"
                       "\"security\":%s,\"network_control\":%s,"
                       "\"peer_count\":%d,\"route_count\":%d,\"dht_entries\":%u,"
                       "\"health\":%s,\"connected_relay_routes\":%u,"
                       "\"control_plane_refreshes\":%u}",
                       meshd_is_running() ? "true" : "false",
                       g_config.node_name,
                       g_config.network_id,
                       g_config.virtual_ip,
                       g_config.listen_port,
                       (unsigned long long)(now_ms - g_started_ms),
                       g_mgmt_server.service_endpoint[0] ? "true" : "false",
                       g_mgmt_server.service_endpoint,
                       g_mgmt_server.virtual_host,
                       g_mgmt_server.service_port,
                       security_body,
                       network_control_body,
                       peer_count,
                       route_count,
                       stats.dht_entries,
                       health_body,
                       diag.connected_relay_route_count,
                       diag.control_plane_refreshes);
    if (written < 0 || (size_t)written >= out_size) {
        out[0] = '\0';
        return -1;
    }

    return 0;
}

static int meshd_mgmt_server_start(meshd_mgmt_server_t *server,
                                   const char *listen_arg,
                                   const char *token,
                                   mesh_network_t *mesh,
                                   const char *virtual_ip) {
    struct sockaddr_in bind_addr;
    int reuse = 1;

    if (!server || !listen_arg) {
        return -1;
    }

    memset(server, 0, sizeof(*server));
    server->listen_socket = MESHD_INVALID_SOCKET;

    if (meshd_parse_host_port(listen_arg, server->bind_host,
                              sizeof(server->bind_host), &server->bind_port) != 0) {
        fprintf(stderr, "Invalid --rpc-listen format: %s\n", listen_arg);
        return -1;
    }
    if (meshd_mgmt_configure_service_endpoint(server,
                                              mesh,
                                              virtual_ip,
                                              server->bind_port) != 0) {
        fprintf(stderr, "Failed to configure virtual RPC service endpoint\n");
        return -1;
    }
    if (token && token[0] != '\0') {
        snprintf(server->token, sizeof(server->token), "%s", token);
    }

#ifdef _WIN32
    {
        WSADATA wsa_data;
        if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
            fprintf(stderr, "Failed to initialize Winsock for RPC server\n");
            return -1;
        }
    }
#endif

    server->listen_socket = (meshd_socket_t)socket(AF_INET, SOCK_STREAM, 0);
    if (!meshd_socket_is_valid(server->listen_socket)) {
        fprintf(stderr, "RPC server socket create failed\n");
        return -1;
    }

    if (meshd_socket_set_nonblocking(server->listen_socket) != 0) {
        fprintf(stderr, "RPC server set nonblocking failed\n");
        meshd_close_socket(server->listen_socket);
        server->listen_socket = MESHD_INVALID_SOCKET;
        return -1;
    }

    if (setsockopt(server->listen_socket,
                   SOL_SOCKET,
                   SO_REUSEADDR,
                   (const char *)&reuse,
                   sizeof(reuse)) != 0) {
        fprintf(stderr, "RPC server setsockopt(SO_REUSEADDR) failed\n");
    }

    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(server->bind_port);
    if (inet_pton(AF_INET, server->bind_host, &bind_addr.sin_addr) != 1) {
        char resolved_ip[64] = {0};
        int resolved = 0;

        if (mesh &&
            mesh_resolve_magic_dns(mesh, server->bind_host, resolved_ip,
                                   sizeof(resolved_ip)) == MESH_OK &&
            inet_pton(AF_INET, resolved_ip, &bind_addr.sin_addr) == 1) {
            resolved = 1;
        } else {
            struct addrinfo hints;
            struct addrinfo *res = NULL;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(server->bind_host, NULL, &hints, &res) == 0 && res) {
                for (struct addrinfo *it = res; it; it = it->ai_next) {
                    if (it->ai_family == AF_INET) {
                        bind_addr.sin_addr =
                            ((const struct sockaddr_in *)it->ai_addr)->sin_addr;
                        resolved = 1;
                        break;
                    }
                }
                freeaddrinfo(res);
            }
        }
        if (!resolved) {
            fprintf(stderr, "Invalid RPC bind host: %s\n", server->bind_host);
            meshd_close_socket(server->listen_socket);
            server->listen_socket = MESHD_INVALID_SOCKET;
            return -1;
        }
    }

    if (bind(server->listen_socket, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        fprintf(stderr, "RPC bind failed on %s:%u\n", server->bind_host, server->bind_port);
        meshd_close_socket(server->listen_socket);
        server->listen_socket = MESHD_INVALID_SOCKET;
        return -1;
    }

    if (listen(server->listen_socket, 8) != 0) {
        fprintf(stderr, "RPC listen failed on %s:%u\n", server->bind_host, server->bind_port);
        meshd_close_socket(server->listen_socket);
        server->listen_socket = MESHD_INVALID_SOCKET;
        return -1;
    }

    fprintf(stdout, "RPC management bind: %s:%u\n", server->bind_host, server->bind_port);
    fprintf(stdout, "RPC service endpoint: %s\n", server->service_endpoint);
    return 0;
}

static void meshd_mgmt_pending_close_all(void);

static void meshd_mgmt_server_stop(meshd_mgmt_server_t *server) {
    if (!server) {
        return;
    }

    meshd_mgmt_pending_close_all();
    meshd_close_socket(server->listen_socket);
    server->listen_socket = MESHD_INVALID_SOCKET;
    server->bind_port = 0;
    server->bind_host[0] = '\0';
    server->service_port = 0;
    server->virtual_host[0] = '\0';
    server->service_endpoint[0] = '\0';
    server->token[0] = '\0';
    server->resolve_service = NULL;
    server->resolve_service_context = NULL;

#ifdef _WIN32
    WSACleanup();
#endif
}

static uint16_t meshd_dns_read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8u) | (uint16_t)p[1]);
}

static void meshd_dns_write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8u);
    p[1] = (uint8_t)(v & 0xffu);
}

static void meshd_dns_write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24u) & 0xffu);
    p[1] = (uint8_t)((v >> 16u) & 0xffu);
    p[2] = (uint8_t)((v >> 8u) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

/* Decode an uncompressed RFC 1035 QNAME starting at req[offset].
 * Rejects pointer compression in the question section and out-of-bounds lengths.
 * Returns 0 on success, -1 on malformed input. */
static int meshd_dns_decode_qname(const uint8_t *req, size_t req_len,
                                  size_t offset, char *out_name,
                                  size_t out_cap, size_t *out_next_offset) {
    size_t pos = offset;
    size_t out_pos = 0u;

    if (!req || !out_name || out_cap < 2u || !out_next_offset || pos >= req_len) {
        return -1;
    }
    while (pos < req_len) {
        uint8_t label_len = req[pos++];
        if (label_len == 0u) {
            out_name[out_pos] = '\0';
            *out_next_offset = pos;
            return 0;
        }
        if ((label_len & 0xc0u) != 0u || label_len > 63u) {
            return -1;
        }
        if (pos + label_len > req_len) {
            return -1;
        }
        if (out_pos > 0u) {
            if (out_pos + 1u >= out_cap) {
                return -1;
            }
            out_name[out_pos++] = '.';
        }
        if (out_pos + label_len >= out_cap) {
            return -1;
        }
        for (size_t i = 0u; i < label_len; i++) {
            unsigned char ch = req[pos + i];
            if (ch < 0x21u || ch > 0x7eu) {
                return -1;
            }
            out_name[out_pos++] = (char)tolower(ch);
        }
        pos += label_len;
    }
    return -1;
}

static int meshd_dns_encode_name(const char *name, uint8_t *out, size_t out_cap,
                                 size_t *out_len) {
    const char *p = name;
    size_t pos = 0u;

    if (!name || !out || !out_len || name[0] == '\0') {
        return -1;
    }
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t label_len = dot ? (size_t)(dot - p) : strlen(p);
        if (label_len == 0u || label_len > 63u || pos + 1u + label_len >= out_cap) {
            return -1;
        }
        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, p, label_len);
        pos += label_len;
        if (!dot) {
            break;
        }
        p = dot + 1;
        if (*p == '\0') {
            break;
        }
    }
    if (pos + 1u > out_cap) {
        return -1;
    }
    out[pos++] = 0u;
    *out_len = pos;
    return 0;
}

/* Parse "<d>.<c>.<b>.<a>.in-addr.arpa" into "a.b.c.d". Returns 1 on match. */
static int meshd_dns_parse_in_addr_arpa(const char *qname, char *ip_out,
                                        size_t ip_cap) {
    unsigned int o[4] = {0};
    char suffix[32] = {0};
    char extra = '\0';
    int n;

    if (!qname || !ip_out || ip_cap < 16u) {
        return 0;
    }
    n = sscanf(qname, "%u.%u.%u.%u.%31s%c", &o[3], &o[2], &o[1], &o[0],
               suffix, &extra);
    if (n != 5 || o[0] > 255u || o[1] > 255u || o[2] > 255u || o[3] > 255u) {
        return 0;
    }
    if (strcmp(suffix, "in-addr.arpa") != 0) {
        return 0;
    }
    snprintf(ip_out, ip_cap, "%u.%u.%u.%u", o[0], o[1], o[2], o[3]);
    return 1;
}

/* Build a bounded RFC 1035 UDP DNS response from mesh MagicDNS tables.
 * Returns 0 if a response was produced (*out_resp_len > 0), -1 if packet
 * should be silently ignored (e.g. too short or QR=1 response packet). */
static int meshd_magic_dns_build_response(mesh_network_t *mesh,
                                          const uint8_t *req,
                                          size_t req_len,
                                          uint8_t *resp,
                                          size_t resp_cap,
                                          size_t *out_resp_len,
                                          int *out_hit,
                                          int *out_nxdomain,
                                          int *out_error) {
    uint16_t id;
    uint16_t flags;
    uint16_t opcode;
    uint16_t rd;
    uint16_t qdcount;
    size_t qend = 0u;
    char qname[256] = {0};
    uint16_t qtype = 0u;
    uint16_t qclass = 0u;
    uint16_t rcode = 0u;
    uint16_t ancount = 0u;
    size_t resp_len = 0u;

    if (out_resp_len) *out_resp_len = 0u;
    if (out_hit) *out_hit = 0;
    if (out_nxdomain) *out_nxdomain = 0;
    if (out_error) *out_error = 0;
    if (!mesh || !req || !resp || !out_resp_len || req_len < 12u ||
        req_len > MESHD_MAGIC_DNS_MAX_PACKET_SIZE || resp_cap < 12u) {
        if (out_error) *out_error = 1;
        return -1;
    }

    id = meshd_dns_read_be16(req + 0u);
    flags = meshd_dns_read_be16(req + 2u);
    qdcount = meshd_dns_read_be16(req + 4u);
    if ((flags & 0x8000u) != 0u) {
        return -1;
    }
    opcode = (uint16_t)((flags >> 11u) & 0x0fu);
    rd = (uint16_t)(flags & 0x0100u);

    memset(resp, 0, 12u);
    meshd_dns_write_be16(resp + 0u, id);
    if (opcode != 0u) {
        meshd_dns_write_be16(resp + 2u, (uint16_t)(0x8400u | rd | 4u));
        *out_resp_len = 12u;
        if (out_error) *out_error = 1;
        return 0;
    }
    if (qdcount != 1u ||
        meshd_dns_decode_qname(req, req_len, 12u, qname, sizeof(qname), &qend) != 0 ||
        qend + 4u > req_len) {
        meshd_dns_write_be16(resp + 2u, (uint16_t)(0x8400u | rd | 1u));
        *out_resp_len = 12u;
        if (out_error) *out_error = 1;
        return 0;
    }

    qtype = meshd_dns_read_be16(req + qend);
    qclass = meshd_dns_read_be16(req + qend + 2u);
    {
        size_t question_bytes = (qend + 4u) - 12u;
        if (12u + question_bytes > resp_cap) {
            meshd_dns_write_be16(resp + 2u, (uint16_t)(0x8400u | rd | 1u));
            *out_resp_len = 12u;
            if (out_error) *out_error = 1;
            return 0;
        }
        memcpy(resp + 12u, req + 12u, question_bytes);
        resp_len = 12u + question_bytes;
    }
    meshd_dns_write_be16(resp + 4u, 1u);

    if (qclass != 1u && qclass != 255u) {
        rcode = 3u;
        if (out_nxdomain) *out_nxdomain = 1;
    } else if (qtype == 12u) {
        char rev_ip[32] = {0};
        char fqdn[160] = {0};
        uint8_t wire_name[256];
        size_t wire_len = 0u;
        if (meshd_dns_parse_in_addr_arpa(qname, rev_ip, sizeof(rev_ip)) &&
            mesh_reverse_magic_dns(mesh, rev_ip, fqdn, sizeof(fqdn)) == MESH_OK &&
            meshd_dns_encode_name(fqdn, wire_name, sizeof(wire_name), &wire_len) == 0 &&
            resp_len + 12u + wire_len <= resp_cap) {
            resp[resp_len++] = 0xc0u;
            resp[resp_len++] = 0x0cu;
            meshd_dns_write_be16(resp + resp_len, 12u);
            resp_len += 2u;
            meshd_dns_write_be16(resp + resp_len, 1u);
            resp_len += 2u;
            meshd_dns_write_be32(resp + resp_len, MESHD_MAGIC_DNS_DEFAULT_TTL);
            resp_len += 4u;
            meshd_dns_write_be16(resp + resp_len, (uint16_t)wire_len);
            resp_len += 2u;
            memcpy(resp + resp_len, wire_name, wire_len);
            resp_len += wire_len;
            ancount = 1u;
            rcode = 0u;
            if (out_hit) *out_hit = 1;
        } else {
            rcode = 3u;
            if (out_nxdomain) *out_nxdomain = 1;
        }
    } else {
        char resolved_ip[32] = {0};
        if (mesh_resolve_magic_dns(mesh, qname, resolved_ip, sizeof(resolved_ip)) == MESH_OK) {
            if (qtype == 1u || qtype == 255u) {
                struct in_addr ipv4;
                if (inet_pton(AF_INET, resolved_ip, &ipv4) == 1 &&
                    resp_len + 16u <= resp_cap) {
                    resp[resp_len++] = 0xc0u;
                    resp[resp_len++] = 0x0cu;
                    meshd_dns_write_be16(resp + resp_len, 1u);
                    resp_len += 2u;
                    meshd_dns_write_be16(resp + resp_len, 1u);
                    resp_len += 2u;
                    meshd_dns_write_be32(resp + resp_len, MESHD_MAGIC_DNS_DEFAULT_TTL);
                    resp_len += 4u;
                    meshd_dns_write_be16(resp + resp_len, 4u);
                    resp_len += 2u;
                    memcpy(resp + resp_len, &ipv4.s_addr, 4u);
                    resp_len += 4u;
                    ancount = 1u;
                }
            }
            rcode = 0u;
            if (out_hit) *out_hit = 1;
        } else {
            rcode = 3u;
            if (out_nxdomain) *out_nxdomain = 1;
        }
    }

    meshd_dns_write_be16(resp + 2u, (uint16_t)(0x8400u | rd | (rcode & 0x0fu)));
    meshd_dns_write_be16(resp + 6u, ancount);
    *out_resp_len = resp_len;
    return 0;
}

static int meshd_magic_dns_server_start(meshd_magic_dns_server_t *server,
                                        const char *listen_arg) {
    struct sockaddr_in bind_addr;
    struct sockaddr_in bound_addr;
#ifdef _WIN32
    int bound_len = (int)sizeof(bound_addr);
#else
    socklen_t bound_len = (socklen_t)sizeof(bound_addr);
#endif
    int reuse = 1;
    const char *colon;
    char host_buf[64] = {0};
    long port = 0;
    char *end = NULL;

    if (!server || !listen_arg || listen_arg[0] == '\0') {
        return -1;
    }

    memset(server, 0, sizeof(*server));
    server->socket_fd = MESHD_INVALID_SOCKET;
    server->upstream_fd = MESHD_INVALID_SOCKET;

    colon = strrchr(listen_arg, ':');
    if (!colon || colon == listen_arg || *(colon + 1) == '\0' ||
        (size_t)(colon - listen_arg) >= sizeof(host_buf)) {
        fprintf(stderr, "Invalid magic_dns_listen format: %s\n", listen_arg);
        return -1;
    }
    memcpy(host_buf, listen_arg, (size_t)(colon - listen_arg));
    host_buf[colon - listen_arg] = '\0';
    errno = 0;
    port = strtol(colon + 1, &end, 10);
    if (errno != 0 || !end || *end != '\0' || port < 0 || port > 65535) {
        fprintf(stderr, "Invalid magic_dns_listen port: %s\n", listen_arg);
        return -1;
    }
    snprintf(server->bind_host, sizeof(server->bind_host), "%s", host_buf);
    server->bind_port = (uint16_t)port;

#ifdef _WIN32
    {
        WSADATA wsa_data;
        if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
            fprintf(stderr, "Failed to initialize Winsock for MagicDNS server\n");
            return -1;
        }
        server->wsa_started = 1;
    }
#endif

    server->socket_fd = (meshd_socket_t)socket(AF_INET, SOCK_DGRAM, 0);
    if (!meshd_socket_is_valid(server->socket_fd)) {
        fprintf(stderr, "MagicDNS UDP socket create failed\n");
        if (server->wsa_started) {
#ifdef _WIN32
            WSACleanup();
#endif
            server->wsa_started = 0;
        }
        return -1;
    }

    if (meshd_socket_set_nonblocking(server->socket_fd) != 0) {
        fprintf(stderr, "MagicDNS UDP set nonblocking failed\n");
        meshd_close_socket(server->socket_fd);
        server->socket_fd = MESHD_INVALID_SOCKET;
        if (server->wsa_started) {
#ifdef _WIN32
            WSACleanup();
#endif
            server->wsa_started = 0;
        }
        return -1;
    }

    (void)setsockopt(server->socket_fd, SOL_SOCKET, SO_REUSEADDR,
                     (const char *)&reuse, sizeof(reuse));

    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(server->bind_port);
    if (inet_pton(AF_INET, server->bind_host, &bind_addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid MagicDNS bind host: %s\n", server->bind_host);
        meshd_close_socket(server->socket_fd);
        server->socket_fd = MESHD_INVALID_SOCKET;
        if (server->wsa_started) {
#ifdef _WIN32
            WSACleanup();
#endif
            server->wsa_started = 0;
        }
        return -1;
    }

    if (bind(server->socket_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        fprintf(stderr, "MagicDNS UDP bind failed on %s:%u\n",
                server->bind_host, (unsigned)server->bind_port);
        meshd_close_socket(server->socket_fd);
        server->socket_fd = MESHD_INVALID_SOCKET;
        if (server->wsa_started) {
#ifdef _WIN32
            WSACleanup();
#endif
            server->wsa_started = 0;
        }
        return -1;
    }

    memset(&bound_addr, 0, sizeof(bound_addr));
    if (getsockname(server->socket_fd, (struct sockaddr *)&bound_addr, &bound_len) == 0) {
        server->bind_port = ntohs(bound_addr.sin_port);
    }
    snprintf(server->listen_endpoint, sizeof(server->listen_endpoint),
             "%s:%u", server->bind_host, (unsigned)server->bind_port);
    fprintf(stdout, "MagicDNS UDP listening on %s\n", server->listen_endpoint);
    return 0;
}

static int meshd_magic_dns_parse_ipv4_u32(const char *ip, uint32_t *out) {
    unsigned a, b, c, d;
    char extra;
    if (!ip || !out || sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4 ||
        a > 255u || b > 255u || c > 255u || d > 255u) {
        return -1;
    }
    *out = (a << 24) | (b << 16) | (c << 8) | d;
    return 0;
}

static int meshd_magic_dns_server_configure_upstreams(meshd_magic_dns_server_t *server,
                                                      const char *const *upstreams,
                                                      size_t upstream_count,
                                                      const char *virtual_ip,
                                                      unsigned int virtual_prefix) {
    if (!server || !meshd_socket_is_valid(server->socket_fd)) {
        return -1;
    }
    server->upstream_count = 0u;
    server->virtual_net = 0u;
    server->virtual_mask = 0u;
    if (virtual_ip && virtual_ip[0] && virtual_prefix <= 32u) {
        uint32_t vip = 0u;
        if (meshd_magic_dns_parse_ipv4_u32(virtual_ip, &vip) == 0) {
            server->virtual_mask =
                virtual_prefix == 0u ? 0u : (0xffffffffu << (32u - virtual_prefix));
            server->virtual_net = vip & server->virtual_mask;
        }
    }
    if (!upstreams || upstream_count == 0u) {
        return 0;
    }
    if (upstream_count > MESH_NODE_MAX_MAGIC_DNS_UPSTREAMS) {
        return -1;
    }
    for (size_t i = 0u; i < upstream_count; i++) {
        char host[64] = {0};
        int port = 53;
        struct sockaddr_in addr;
        if (!upstreams[i] || !upstreams[i][0]) {
            return -1;
        }
        if (strchr(upstreams[i], ':') != NULL) {
            if (!mesh_node_parse_bootstrap_endpoint(upstreams[i], host, sizeof(host), &port)) {
                return -1;
            }
        } else {
            snprintf(host, sizeof(host), "%s", upstreams[i]);
        }
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
            return -1;
        }
        server->upstreams[server->upstream_count++] = addr;
    }
    if (!meshd_socket_is_valid(server->upstream_fd)) {
        struct sockaddr_in any_addr;
        server->upstream_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (!meshd_socket_is_valid(server->upstream_fd)) {
            server->upstream_count = 0u;
            return -1;
        }
        if (meshd_socket_set_nonblocking(server->upstream_fd) != 0) {
            meshd_close_socket(server->upstream_fd);
            server->upstream_fd = MESHD_INVALID_SOCKET;
            server->upstream_count = 0u;
            return -1;
        }
        memset(&any_addr, 0, sizeof(any_addr));
        any_addr.sin_family = AF_INET;
        any_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        any_addr.sin_port = 0;
        if (bind(server->upstream_fd, (struct sockaddr *)&any_addr, sizeof(any_addr)) != 0) {
            meshd_close_socket(server->upstream_fd);
            server->upstream_fd = MESHD_INVALID_SOCKET;
            server->upstream_count = 0u;
            return -1;
        }
    }
    server->next_txid = 0x1000u;
    fprintf(stdout, "MagicDNS upstream forwarding enabled (%zu server(s))\n",
            server->upstream_count);
    return 0;
}

static int meshd_magic_dns_strcasecmp_suffix(const char *name, const char *domain) {
    size_t nlen = strlen(name);
    size_t dlen = strlen(domain);
    const char *tail;

    while (nlen > 0u && name[nlen - 1u] == '.') nlen--;
    while (dlen > 0u && domain[dlen - 1u] == '.') dlen--;
    if (dlen == 0u || nlen < dlen) return 0;
    if (nlen > dlen && name[nlen - dlen - 1u] != '.') return 0;
    tail = name + (nlen - dlen);
    for (size_t i = 0u; i < dlen; i++) {
        if (tolower((unsigned char)tail[i]) != tolower((unsigned char)domain[i])) {
            return 0;
        }
    }
    return 1;
}

static int meshd_magic_dns_is_private_query(const meshd_magic_dns_server_t *server,
                                            mesh_network_t *mesh,
                                            const uint8_t *req,
                                            size_t req_len) {
    char qname[256] = {0};
    size_t qend = 0u;
    uint16_t qtype = 0u;
    char domain[128] = {0};

    if (req_len < 12u ||
        meshd_dns_decode_qname(req, req_len, 12u, qname, sizeof(qname), &qend) != 0 ||
        qend + 4u > req_len) {
        return 1;
    }
    (void)mesh_get_magic_dns_domain(mesh, domain, sizeof(domain));
    qtype = meshd_dns_read_be16(req + qend);
    if (qtype == 12u) {
        char rev_ip[32] = {0};
        uint32_t ip_u32 = 0u;
        if (server->virtual_mask != 0u &&
            meshd_dns_parse_in_addr_arpa(qname, rev_ip, sizeof(rev_ip)) &&
            meshd_magic_dns_parse_ipv4_u32(rev_ip, &ip_u32) == 0 &&
            (ip_u32 & server->virtual_mask) == server->virtual_net) {
            return 1;
        }
        return 0;
    }
    /* Single-label names (no dot) stay local; never leak to public DNS. */
    if (strchr(qname, '.') == NULL) {
        return 1;
    }
    if (domain[0] != '\0' && meshd_magic_dns_strcasecmp_suffix(qname, domain)) {
        return 1;
    }
    return 0;
}

static void meshd_magic_dns_send_servfail(meshd_magic_dns_server_t *server,
                                          const uint8_t *req,
                                          size_t req_len,
                                          const struct sockaddr_in *client_addr,
#ifdef _WIN32
                                          int client_addr_len
#else
                                          socklen_t client_addr_len
#endif
) {
    uint8_t resp[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
    uint16_t rd = 0u;
    size_t copy_len = req_len < sizeof(resp) ? req_len : sizeof(resp);
    if (copy_len < 12u) return;
    memcpy(resp, req, copy_len);
    rd = (uint16_t)(meshd_dns_read_be16(req + 2u) & 0x0100u);
    meshd_dns_write_be16(resp + 2u, (uint16_t)(0x8080u | rd | 2u)); /* QR=1 RA=1 SERVFAIL */
    meshd_dns_write_be16(resp + 6u, 0u);
    meshd_dns_write_be16(resp + 8u, 0u);
    meshd_dns_write_be16(resp + 10u, 0u);
    (void)sendto(server->socket_fd, (const char *)resp, (int)copy_len, 0,
                 (const struct sockaddr *)client_addr, client_addr_len);
}

static int meshd_magic_dns_forward_query(meshd_magic_dns_server_t *server,
                                         const uint8_t *req,
                                         size_t req_len,
                                         const struct sockaddr_in *client_addr,
#ifdef _WIN32
                                         int client_addr_len
#else
                                         socklen_t client_addr_len
#endif
) {
    meshd_magic_dns_pending_t *slot = NULL;
    uint16_t up_id;
    uint8_t out[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];

    if (!meshd_socket_is_valid(server->upstream_fd) ||
        server->upstream_count == 0u ||
        req_len < 12u || req_len > sizeof(out)) {
        return -1;
    }
    for (size_t i = 0u; i < MESHD_MAGIC_DNS_MAX_PENDING; i++) {
        if (!server->pending[i].in_use) {
            slot = &server->pending[i];
            break;
        }
    }
    if (!slot) {
        meshd_magic_dns_send_servfail(server, req, req_len, client_addr, client_addr_len);
        server->errors_total++;
        return 0;
    }
    up_id = ++server->next_txid;
    if (up_id == 0u) up_id = ++server->next_txid;
    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    slot->client_id = meshd_dns_read_be16(req + 0u);
    slot->upstream_id = up_id;
    slot->client_addr = *client_addr;
    slot->client_addr_len = client_addr_len;
    slot->started_ms = meshd_now_ms();
    slot->upstream_index = 0u;
    memcpy(slot->req, req, req_len);
    slot->req_len = req_len;

    memcpy(out, req, req_len);
    meshd_dns_write_be16(out + 0u, up_id);
    (void)sendto(server->upstream_fd, (const char *)out, (int)req_len, 0,
                 (const struct sockaddr *)&server->upstreams[0],
                 (int)sizeof(server->upstreams[0]));
    server->forwarded_total++;
    return 0;
}

static int meshd_magic_dns_poll_upstreams(meshd_magic_dns_server_t *server) {
    int handled = 0;
    uint64_t now;

    if (!server || !meshd_socket_is_valid(server->upstream_fd) ||
        server->upstream_count == 0u) {
        return 0;
    }

    for (size_t i = 0u; i < MESHD_MAGIC_DNS_POLL_BATCH; i++) {
        uint8_t reply[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
        struct sockaddr_in from_addr;
#ifdef _WIN32
        int from_len = (int)sizeof(from_addr);
        int recv_len;
#else
        socklen_t from_len = (socklen_t)sizeof(from_addr);
        ssize_t recv_len;
#endif
        uint16_t up_id;

        memset(&from_addr, 0, sizeof(from_addr));
        recv_len = recvfrom(server->upstream_fd, (char *)reply, (int)sizeof(reply), 0,
                            (struct sockaddr *)&from_addr, &from_len);
        if (recv_len <= 0) break;
        if (recv_len < 12) continue;
        up_id = meshd_dns_read_be16(reply + 0u);
        for (size_t k = 0u; k < MESHD_MAGIC_DNS_MAX_PENDING; k++) {
            meshd_magic_dns_pending_t *slot = &server->pending[k];
            const struct sockaddr_in *expected;
            if (!slot->in_use || slot->upstream_id != up_id) continue;
            expected = &server->upstreams[slot->upstream_index];
            if (from_addr.sin_addr.s_addr != expected->sin_addr.s_addr ||
                from_addr.sin_port != expected->sin_port) {
                continue;
            }
            meshd_dns_write_be16(reply + 0u, slot->client_id);
            (void)sendto(server->socket_fd, (const char *)reply, (int)recv_len, 0,
                         (const struct sockaddr *)&slot->client_addr,
                         slot->client_addr_len);
            slot->in_use = 0;
            server->forwarded_hits_total++;
            handled++;
            break;
        }
    }

    now = meshd_now_ms();
    for (size_t k = 0u; k < MESHD_MAGIC_DNS_MAX_PENDING; k++) {
        meshd_magic_dns_pending_t *slot = &server->pending[k];
        if (!slot->in_use) continue;
        if (now - slot->started_ms < MESHD_MAGIC_DNS_FORWARD_TIMEOUT_MS) continue;
        if (slot->upstream_index + 1u < server->upstream_count) {
            uint8_t out[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
            slot->upstream_index++;
            slot->started_ms = now;
            memcpy(out, slot->req, slot->req_len);
            meshd_dns_write_be16(out + 0u, slot->upstream_id);
            (void)sendto(server->upstream_fd, (const char *)out, (int)slot->req_len, 0,
                         (const struct sockaddr *)&server->upstreams[slot->upstream_index],
                         (int)sizeof(server->upstreams[slot->upstream_index]));
        } else {
            meshd_magic_dns_send_servfail(server, slot->req, slot->req_len,
                                          &slot->client_addr, slot->client_addr_len);
            slot->in_use = 0;
            server->errors_total++;
        }
    }
    return handled;
}

static int meshd_magic_dns_poll(meshd_magic_dns_server_t *server,
                                mesh_network_t *mesh) {
    int handled = 0;

    if (!server || !mesh || !meshd_socket_is_valid(server->socket_fd)) {
        return 0;
    }

    handled += meshd_magic_dns_poll_upstreams(server);

    for (size_t i = 0u; i < MESHD_MAGIC_DNS_POLL_BATCH; i++) {
        uint8_t req[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
        uint8_t resp[MESHD_MAGIC_DNS_MAX_PACKET_SIZE];
        struct sockaddr_in peer_addr;
#ifdef _WIN32
        int peer_len = (int)sizeof(peer_addr);
        int recv_len;
#else
        socklen_t peer_len = (socklen_t)sizeof(peer_addr);
        ssize_t recv_len;
#endif
        size_t resp_len = 0u;
        int hit = 0;
        int nxdomain = 0;
        int err = 0;

        memset(&peer_addr, 0, sizeof(peer_addr));
        recv_len = recvfrom(server->socket_fd, (char *)req, (int)sizeof(req), 0,
                            (struct sockaddr *)&peer_addr, &peer_len);
        if (recv_len <= 0) {
            break;
        }

        handled++;
        server->queries_total++;
        if (meshd_magic_dns_build_response(mesh, req, (size_t)recv_len,
                                           resp, sizeof(resp), &resp_len,
                                           &hit, &nxdomain, &err) == 0 &&
            resp_len > 0u) {
            if (nxdomain && !err && server->upstream_count > 0u &&
                !meshd_magic_dns_is_private_query(server, mesh, req, (size_t)recv_len)) {
                (void)meshd_magic_dns_forward_query(server, req, (size_t)recv_len,
                                                    &peer_addr, peer_len);
                continue;
            }
            (void)sendto(server->socket_fd, (const char *)resp, (int)resp_len, 0,
                         (const struct sockaddr *)&peer_addr, peer_len);
        }
        if (hit) server->hits_total++;
        if (nxdomain) server->nxdomain_total++;
        if (err) server->errors_total++;
    }
    return handled;
}

static void meshd_magic_dns_server_stop(meshd_magic_dns_server_t *server) {
    if (!server) {
        return;
    }
    meshd_close_socket(server->upstream_fd);
    server->upstream_fd = MESHD_INVALID_SOCKET;
    server->upstream_count = 0u;
    memset(server->pending, 0, sizeof(server->pending));
    meshd_close_socket(server->socket_fd);
    server->socket_fd = MESHD_INVALID_SOCKET;
    server->bind_port = 0u;
    server->bind_host[0] = '\0';
    server->listen_endpoint[0] = '\0';
    if (server->wsa_started) {
#ifdef _WIN32
        WSACleanup();
#endif
        server->wsa_started = 0;
    }
}

static void meshd_encode_hex(const uint8_t *bytes,
                             size_t bytes_size,
                             char *out,
                             size_t out_size) {
    static const char digits[] = "0123456789abcdef";
    size_t index;

    if (!bytes || !out || out_size < bytes_size * 2u + 1u) {
        if (out && out_size != 0u) {
            out[0] = '\0';
        }
        return;
    }
    for (index = 0u; index < bytes_size; index++) {
        out[index * 2u] = digits[bytes[index] >> 4u];
        out[index * 2u + 1u] = digits[bytes[index] & 0x0fu];
    }
    out[bytes_size * 2u] = '\0';
}

static int meshd_build_execution_json(
    char *out,
    size_t out_size,
    const mesh_mgmt_execution_rpc_completion_v1_t *completion) {
    char command_id[65];
    char correlation_id[65];
    char request_digest[65];
    char target_node_id[65];
    const char *state;
    unsigned int response_kind = 0u;
    unsigned int status_code = 0u;
    int written;

    if (!out || out_size == 0u || !completion) {
        return -1;
    }
    switch (completion->state) {
        case MESH_MGMT_EXECUTION_RPC_PENDING:
            state = "pending";
            break;
        case MESH_MGMT_EXECUTION_RPC_RESULT:
            state = "result";
            response_kind = completion->response.kind;
            break;
        case MESH_MGMT_EXECUTION_RPC_STATUS:
            state = "status";
            response_kind = completion->response.kind;
            status_code = completion->response.status.code;
            break;
        case MESH_MGMT_EXECUTION_RPC_TIMED_OUT:
            state = "timed_out";
            break;
        default:
            return -1;
    }
    meshd_encode_hex(completion->binding.command_id,
                     sizeof(completion->binding.command_id),
                     command_id, sizeof(command_id));
    meshd_encode_hex(completion->binding.correlation_id,
                     sizeof(completion->binding.correlation_id),
                     correlation_id, sizeof(correlation_id));
    meshd_encode_hex(completion->binding.request_digest,
                     sizeof(completion->binding.request_digest),
                     request_digest, sizeof(request_digest));
    meshd_encode_hex(completion->binding.target_node_id,
                     sizeof(completion->binding.target_node_id),
                     target_node_id, sizeof(target_node_id));
    written = snprintf(
        out, out_size,
        "{\"state\":\"%s\",\"command_id\":\"%s\","
        "\"correlation_id\":\"%s\",\"request_digest\":\"%s\","
        "\"target_node_id\":\"%s\",\"deadline_ms\":%llu,"
        "\"response_kind\":%u,\"status_code\":%u}",
        state, command_id, correlation_id, request_digest, target_node_id,
        (unsigned long long)completion->binding.deadline_ms,
        response_kind, status_code);
    return written < 0 || (size_t)written >= out_size ? -1 : 0;
}

static int meshd_send_execution_error(
    meshd_socket_t client_socket,
    const char *task_id,
    const meshd_task_model_t *task_model,
    int status,
    const char *status_text,
    const char *error_code,
    const char *error_message) {
    char body[MESHD_MGMT_RESPONSE_BUF_SIZE];

    if (meshd_build_task_response_json(
            body, sizeof(body), task_id, task_model, 0, NULL,
            error_code, error_message) != 0) {
        return -1;
    }
    return meshd_send_http_response(
        client_socket, status, status_text, body, strlen(body));
}

static int meshd_handle_execution_http(
    meshd_socket_t client_socket,
    const meshd_mgmt_http_request_t *request,
    const char *method,
    const char *path,
    const char *task_id,
    const meshd_task_model_t *task_model) {
    mesh_mgmt_execution_rpc_binding_v1_t binding;
    mesh_mgmt_execution_rpc_completion_v1_t completion;
    mesh_mgmt_execution_rpc_control_result_t result;
    uint8_t correlation_id[32];
    char result_json[1024];
    char body[MESHD_MGMT_RESPONSE_BUF_SIZE];
    int status = 200;
    const char *status_text = "OK";

    if (!g_execution_rpc_configured) {
        return meshd_send_execution_error(
            client_socket, task_id, task_model, 503,
            "Service Unavailable", "execution.unavailable",
            "node execution RPC is not configured");
    }
    memset(&binding, 0, sizeof(binding));
    memset(&completion, 0, sizeof(completion));
    if (strcmp(method, "POST") == 0 &&
        strcmp(path, "/v1/executions") == 0) {
        if (!request || request->body_size == 0u) {
            return meshd_send_execution_error(
                client_socket, task_id, task_model, 400, "Bad Request",
                "execution.request.invalid",
                "canonical COMMAND_REQUEST body is required");
        }
        result = mesh_mgmt_execution_rpc_control_submit_v1(
            &g_execution_rpc_control, request->body, request->body_size,
            &binding);
        if (result == MESH_MGMT_EXECUTION_RPC_CONTROL_OK ||
            result ==
                MESH_MGMT_EXECUTION_RPC_CONTROL_SEND_AMBIGUOUS ||
            result ==
                MESH_MGMT_EXECUTION_RPC_CONTROL_ALREADY_EXISTS) {
            if (mesh_mgmt_execution_rpc_control_get_v1(
                    &g_execution_rpc_control, binding.correlation_id,
                    &completion) !=
                MESH_MGMT_EXECUTION_RPC_CONTROL_OK) {
                return meshd_send_execution_error(
                    client_socket, task_id, task_model, 500,
                    "Internal Server Error", "execution.state.failed",
                    "registered execution state is unavailable");
            }
            status =
                result == MESH_MGMT_EXECUTION_RPC_CONTROL_ALREADY_EXISTS
                    ? 200
                    : 202;
            status_text = status == 200 ? "OK" : "Accepted";
        } else {
            switch (result) {
                case MESH_MGMT_EXECUTION_RPC_CONTROL_INVALID_REQUEST:
                case MESH_MGMT_EXECUTION_RPC_CONTROL_INVALID_ARG:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 400,
                        "Bad Request", "execution.request.invalid",
                        "invalid canonical COMMAND_REQUEST");
                case MESH_MGMT_EXECUTION_RPC_CONTROL_AUTH_FAILED:
                case MESH_MGMT_EXECUTION_RPC_CONTROL_SCOPE_MISMATCH:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 403,
                        "Forbidden", "execution.authorization.denied",
                        "execution Grant authority or scope rejected");
                case MESH_MGMT_EXECUTION_RPC_CONTROL_CONFLICT:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 409,
                        "Conflict", "execution.binding.conflict",
                        "command or correlation binding conflicts");
                case MESH_MGMT_EXECUTION_RPC_CONTROL_RESOURCE_EXHAUSTED:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 429,
                        "Too Many Requests", "execution.capacity.exhausted",
                        "execution RPC registry capacity exhausted");
                case MESH_MGMT_EXECUTION_RPC_CONTROL_SEND_UNAVAILABLE:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 503,
                        "Service Unavailable", "execution.target.unavailable",
                        "authenticated target session is unavailable");
                default:
                    return meshd_send_execution_error(
                        client_socket, task_id, task_model, 500,
                        "Internal Server Error", "execution.submit.failed",
                        "execution submission failed");
            }
        }
    } else if (strcmp(method, "GET") == 0 &&
               strncmp(path, "/v1/executions/", 15u) == 0 &&
               strlen(path) == 15u + MESHD_NODE_ID_HEX_LENGTH) {
        if (!request || request->body_size != 0u ||
            meshd_decode_hex_exact(path + 15u, correlation_id,
                                   sizeof(correlation_id)) != 0) {
            return meshd_send_execution_error(
                client_socket, task_id, task_model, 400, "Bad Request",
                "execution.correlation.invalid",
                "correlation id must be exactly 64 hexadecimal characters");
        }
        result = mesh_mgmt_execution_rpc_control_get_v1(
            &g_execution_rpc_control, correlation_id, &completion);
        if (result == MESH_MGMT_EXECUTION_RPC_CONTROL_NOT_FOUND) {
            return meshd_send_execution_error(
                client_socket, task_id, task_model, 404, "Not Found",
                "execution.not_found", "execution correlation was not found");
        }
        if (result != MESH_MGMT_EXECUTION_RPC_CONTROL_OK) {
            return meshd_send_execution_error(
                client_socket, task_id, task_model, 500,
                "Internal Server Error", "execution.query.failed",
                "execution state query failed");
        }
    } else {
        return meshd_send_execution_error(
            client_socket, task_id, task_model, 404, "Not Found",
            "endpoint.unsupported", "unsupported execution endpoint");
    }
    if (meshd_build_execution_json(
            result_json, sizeof(result_json), &completion) != 0 ||
        meshd_build_task_response_json(
            body, sizeof(body), task_id, task_model, 1, result_json,
            NULL, NULL) != 0) {
        return -1;
    }
    return meshd_send_http_response(
        client_socket, status, status_text, body, strlen(body));
}

static void meshd_buf_append_json_str(char *buf, size_t cap, size_t *pos, const char *s) {
    if (!buf || !pos || *pos >= cap) return;
    if (*pos + 1u < cap) buf[(*pos)++] = '"';
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            if (*p == '"' || *p == '\\') {
                if (*pos + 2u < cap) {
                    buf[(*pos)++] = '\\';
                    buf[(*pos)++] = (char)*p;
                }
            } else if (*p == '\n') {
                if (*pos + 2u < cap) {
                    buf[(*pos)++] = '\\';
                    buf[(*pos)++] = 'n';
                }
            } else if (*p == '\r') {
                if (*pos + 2u < cap) {
                    buf[(*pos)++] = '\\';
                    buf[(*pos)++] = 'r';
                }
            } else if (*p == '\t') {
                if (*pos + 2u < cap) {
                    buf[(*pos)++] = '\\';
                    buf[(*pos)++] = 't';
                }
            } else if (*p >= 0x20u && *p <= 0x7eu) {
                if (*pos + 1u < cap) buf[(*pos)++] = (char)*p;
            }
        }
    }
    if (*pos + 1u < cap) buf[(*pos)++] = '"';
    buf[*pos < cap ? *pos : cap - 1u] = '\0';
}

static void meshd_buf_append_raw(char *buf, size_t cap, size_t *pos, const char *s) {
    if (!buf || !pos || !s || *pos >= cap) return;
    size_t n = strlen(s);
    if (*pos + n >= cap) {
        n = cap - 1u - *pos;
    }
    memcpy(buf + *pos, s, n);
    *pos += n;
    buf[*pos] = '\0';
}

static void meshd_build_magic_dns_json(char *out, size_t out_cap) {
    char domain[64] = {0};
    char num[128];
    size_t pos = 0u;
    int count = 0;

    if (!out || out_cap == 0u) return;
    out[0] = '\0';
    if (g_mesh) {
        (void)mesh_get_magic_dns_domain(g_mesh, domain, sizeof(domain));
        count = mesh_get_magic_dns_count(g_mesh);
    } else {
        snprintf(domain, sizeof(domain), "%s", g_config.magic_dns_domain);
        count = g_config.magic_dns_record_count;
    }
    meshd_buf_append_raw(out, out_cap, &pos, "{\"enabled\":");
    meshd_buf_append_raw(out, out_cap, &pos,
                         meshd_socket_is_valid(g_magic_dns_server.socket_fd) ? "true" : "false");
    meshd_buf_append_raw(out, out_cap, &pos, ",\"listen\":");
    meshd_buf_append_json_str(out, out_cap, &pos, g_magic_dns_server.listen_endpoint);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"domain\":");
    meshd_buf_append_json_str(out, out_cap, &pos, domain);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"file\":");
    meshd_buf_append_json_str(out, out_cap, &pos, g_config.magic_dns_file);
    if (g_dns_service) {
        char role_serial[96];
        mesh_dns_zone_config_t live;
        (void)mesh_dns_service_snapshot(g_dns_service, &live, NULL);
        snprintf(role_serial, sizeof(role_serial), ",\"role\":\"%s\",\"serial\":%llu",
                 mesh_dns_service_role(g_dns_service) == MESH_NODE_DNS_ROLE_SECONDARY
                     ? "secondary" : "primary",
                 (unsigned long long)live.serial);
        meshd_buf_append_raw(out, out_cap, &pos, role_serial);
    }
    snprintf(num, sizeof(num),
             ",\"record_count\":%d,\"queries\":%llu,\"hits\":%llu,\"nxdomain\":%llu,\"forwarded\":%llu,\"forwarded_hits\":%llu,\"errors\":%llu,\"records\":[",
             count,
             (unsigned long long)g_magic_dns_server.queries_total,
             (unsigned long long)g_magic_dns_server.hits_total,
             (unsigned long long)g_magic_dns_server.nxdomain_total,
             (unsigned long long)g_magic_dns_server.forwarded_total,
             (unsigned long long)g_magic_dns_server.forwarded_hits_total,
             (unsigned long long)g_magic_dns_server.errors_total);
    meshd_buf_append_raw(out, out_cap, &pos, num);
    for (int i = 0; i < count; i++) {
        mesh_magic_dns_info_t info;
        char fqdn[160] = {0};
        memset(&info, 0, sizeof(info));
        if (g_mesh) {
            if (mesh_get_magic_dns_info(g_mesh, i, &info) != MESH_OK) continue;
        } else if (i < g_config.magic_dns_record_count) {
            snprintf(info.name, sizeof(info.name), "%s", g_config.magic_dns_records[i].name);
            snprintf(info.virtual_ip, sizeof(info.virtual_ip), "%s", g_config.magic_dns_records[i].virtual_ip);
        }
        if (domain[0] != '\0' && !strchr(info.name, '.')) {
            snprintf(fqdn, sizeof(fqdn), "%s.%s", info.name, domain);
        } else {
            snprintf(fqdn, sizeof(fqdn), "%s", info.name);
        }
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_raw(out, out_cap, &pos, "{\"name\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.name);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"fqdn\":");
        meshd_buf_append_json_str(out, out_cap, &pos, fqdn);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"virtual_ip\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.virtual_ip);
        meshd_buf_append_raw(out, out_cap, &pos, "}");
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]}");
}

/* Numeric IPv4 for a bind host: literal, then MagicDNS (loop thread), then
 * system resolver. Fails closed. */
static int meshd_resolve_ipv4_host(const char *host, char *out, size_t cap) {
    struct in_addr addr;
    char resolved[64] = {0};
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    int ok = 0;

    if (!host || !host[0] || !out || cap < 16u) {
        return -1;
    }
    if (inet_pton(AF_INET, host, &addr) == 1) {
        snprintf(out, cap, "%s", host);
        return 0;
    }
    if (g_mesh && mesh_resolve_magic_dns(g_mesh, host, resolved, sizeof(resolved)) == MESH_OK &&
        inet_pton(AF_INET, resolved, &addr) == 1) {
        snprintf(out, cap, "%s", resolved);
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
        for (struct addrinfo *it = res; it; it = it->ai_next) {
            if (it->ai_family == AF_INET &&
                inet_ntop(AF_INET, &((const struct sockaddr_in *)it->ai_addr)->sin_addr,
                          out, (socklen_t)cap)) {
                ok = 1;
                break;
            }
        }
        freeaddrinfo(res);
    }
    return ok ? 0 : -1;
}

/* Loop thread only: copy a newer service zone into the mesh resolver table. */
static int meshd_dns_apply_pending(void) {
    mesh_dns_zone_config_t zone;
    int changed;

    if (!g_dns_service || !g_mesh) {
        return 0;
    }
    changed = mesh_dns_service_snapshot_if_newer(g_dns_service,
                                                 &g_dns_applied_generation, &zone);
    if (changed != 1) {
        return 0;
    }
    if (mesh_set_magic_dns_records(g_mesh, zone.domain, zone.records,
                                   zone.record_count) != MESH_OK) {
        /* The service validates the same prefix, so this indicates a bug. */
        TLOG_ERRORF("MagicDNS zone serial {} rejected by mesh resolver",
                    (unsigned long long)zone.serial);
        return -1;
    }
    snprintf(g_config.magic_dns_domain, sizeof(g_config.magic_dns_domain), "%s", zone.domain);
    g_config.magic_dns_record_count = zone.record_count;
    TLOG_INFOF("MagicDNS zone applied: serial={} records={}",
               (unsigned long long)zone.serial, zone.record_count);
    return 1;
}

static int meshd_reload_magic_dns(char *err_buf, size_t err_cap) {
    int rc;
    if (err_buf && err_cap > 0u) err_buf[0] = '\0';
    if (!g_dns_service) {
        if (err_buf && err_cap > 0u) snprintf(err_buf, err_cap, "MagicDNS is not configured");
        return -1;
    }
    rc = mesh_dns_service_reload(g_dns_service, err_buf, err_cap);
    if (rc != MESH_DNS_SERVICE_OK) {
        return -1;
    }
    (void)meshd_dns_apply_pending();
    return 0;
}

static int meshd_dns_service_start(const char *token) {
    mesh_dns_service_config_v1_t cfg;
    mesh_dns_zone_config_t seed;
    char api_host[64] = {0};
    char api_numeric[64] = {0};
    int api_port = 0;
    int rc;

    if (g_config.magic_dns_listen[0] == '\0' && g_config.magic_dns_file[0] == '\0' &&
        g_config.magic_dns_api_listen[0] == '\0' && g_config.magic_dns_record_count == 0) {
        return 0; /* MagicDNS not in use */
    }
    mesh_dns_zone_config_init(&seed);
    snprintf(seed.domain, sizeof(seed.domain), "%s", g_config.magic_dns_domain);
    for (int i = 0; i < g_config.magic_dns_record_count; i++) {
        if (mesh_dns_zone_config_set_record(&seed, g_config.magic_dns_records[i].name,
                                            g_config.magic_dns_records[i].virtual_ip) != 0) {
            fprintf(stderr, "Invalid MagicDNS seed record: %s\n",
                    g_config.magic_dns_records[i].name);
            return -1;
        }
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = g_config.magic_dns_role == MESH_NODE_DNS_ROLE_SECONDARY
                   ? MESH_NODE_DNS_ROLE_SECONDARY
                   : MESH_NODE_DNS_ROLE_PRIMARY;
    cfg.zone_file = g_config.magic_dns_file[0] ? g_config.magic_dns_file : NULL;
    if (cfg.role == MESH_NODE_DNS_ROLE_PRIMARY) {
        cfg.initial = &seed;
    } else {
        cfg.bootstrap_hints = &seed;
    }
    cfg.network_ip = g_config.virtual_ip;
    cfg.network_prefix = g_config.virtual_prefix;
    cfg.token = token;
    cfg.primaries = g_config.magic_dns_primaries;
    cfg.primary_count = (size_t)g_config.magic_dns_primary_count;
    cfg.sync_interval_ms = g_config.magic_dns_sync_interval_ms;
    cfg.auto_register = g_config.magic_dns_auto_register;
    cfg.self_name = g_config.node_name;
    cfg.self_virtual_ip = g_config.virtual_ip;
    if (g_config.magic_dns_api_listen[0] != '\0') {
        if (!mesh_node_parse_bootstrap_endpoint(g_config.magic_dns_api_listen, api_host,
                                                sizeof(api_host), &api_port) ||
            meshd_resolve_ipv4_host(api_host, api_numeric, sizeof(api_numeric)) != 0) {
            fprintf(stderr, "Invalid magic_dns_api_listen host: %s\n",
                    g_config.magic_dns_api_listen);
            return -1;
        }
        cfg.listen_host = api_numeric;
        cfg.listen_port = (uint16_t)api_port;
    }
    rc = mesh_dns_service_create(&cfg, &g_dns_service);
    if (rc != MESH_DNS_SERVICE_OK) {
        fprintf(stderr, "Failed to start MagicDNS service (rc=%d)\n", rc);
        g_dns_service = NULL;
        return -1;
    }
    g_dns_applied_generation = 0u;
    (void)meshd_dns_apply_pending();
    if (cfg.listen_host) {
        uint16_t bound = 0u;
        (void)mesh_dns_service_port(g_dns_service, &bound);
        fprintf(stdout, "MagicDNS %s API listening on %s:%u (%s)\n",
                cfg.role == MESH_NODE_DNS_ROLE_SECONDARY ? "secondary" : "primary",
                api_numeric, (unsigned)bound, g_config.magic_dns_api_listen);
    }
    if (!token || !token[0]) {
        fprintf(stdout, "MagicDNS API writes/export disabled: no --rpc-token configured\n");
    }
    return 0;
}

static void meshd_dns_service_stop(void) {
    mesh_dns_service_destroy(g_dns_service);
    g_dns_service = NULL;
    g_dns_applied_generation = 0u;
}

static int meshd_pki_authority_start(void) {
    mesh_pki_authority_config_v1_t cfg;
    char default_cn[128] = {0};
    if (!g_config.ca_enabled && g_config.ca_dir[0] == '\0') {
        return 0;
    }
    if (g_config.ca_dir[0] == '\0') {
        fprintf(stderr, "ca_enabled requires ca_dir to be configured\n");
        return -1;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.ca_dir = g_config.ca_dir;
    if (g_config.ca_common_name[0] != '\0') {
        cfg.common_name = g_config.ca_common_name;
    } else if (g_config.magic_dns_domain[0] != '\0') {
        snprintf(default_cn, sizeof(default_cn), "TurboP2P Mesh Root CA (%s)",
                 g_config.magic_dns_domain);
        cfg.common_name = default_cn;
    } else {
        cfg.common_name = "TurboP2P Mesh Root CA";
    }
    cfg.default_ttl_seconds = g_config.ca_default_ttl_seconds;
    if (mesh_pki_authority_create(&cfg, &g_pki_authority) != MESH_PKI_OK) {
        fprintf(stderr, "Failed to initialize internal Private CA in %s\n",
                g_config.ca_dir);
        g_pki_authority = NULL;
        return -1;
    }
    {
        mesh_pki_authority_status_v1_t st;
        if (mesh_pki_authority_status(g_pki_authority, &st) == MESH_PKI_OK) {
            fprintf(stdout, "Internal Private CA ready: cn=\"%s\" sha256=%.16s... next_serial=%llu\n",
                    st.common_name, st.ca_sha256_hex,
                    (unsigned long long)st.next_serial);
        }
    }
    return 0;
}

static void meshd_pki_authority_stop(void) {
    mesh_pki_authority_destroy(g_pki_authority);
    g_pki_authority = NULL;
}

static int meshd_netmap_start(void) {
    mesh_netmap_config_v1_t cfg;
    char state_path[300] = {0};
    char local_ep[128] = {0};

    memset(&cfg, 0, sizeof(cfg));
    cfg.domain = g_config.magic_dns_domain[0] ? g_config.magic_dns_domain : "mesh.local";
    cfg.network_id = g_config.network_id[0] ? g_config.network_id : "turbo-mesh";
    cfg.subnet_ip = g_config.virtual_ip[0] ? g_config.virtual_ip : "10.42.0.1";
    cfg.subnet_prefix = (uint8_t)(g_config.virtual_prefix > 0 ? g_config.virtual_prefix : 24);
    cfg.ca_enabled = (g_pki_authority != NULL) ? 1 : 0;
    if (g_config.ca_dir[0] != '\0') {
        snprintf(state_path, sizeof(state_path), "%s/netmap-state.json", g_config.ca_dir);
        cfg.state_file = state_path;
    }
    if (mesh_netmap_registry_create(&cfg, &g_netmap_registry) != MESH_NETMAP_OK) {
        g_netmap_registry = NULL;
        return -1;
    }
    if (g_config.advertise_ip[0] != '\0' && g_config.listen_port > 0) {
        snprintf(local_ep, sizeof(local_ep), "%s:%u", g_config.advertise_ip,
                 (unsigned)g_config.listen_port);
    }
    if (strlen(g_local_ed25519_id_hex) == 64u) {
        (void)mesh_netmap_registry_upsert_local(
            g_netmap_registry,
            g_config.node_name[0] ? g_config.node_name : "control",
            g_config.virtual_ip[0] ? g_config.virtual_ip : "10.42.0.1",
            g_local_ed25519_id_hex,
            g_local_x25519_id_hex,
            local_ep[0] ? local_ep : NULL,
            1);
    }
    return 0;
}

static void meshd_sync_netmap_trust_to_mesh(void) {
    char merged[MESH_NETMAP_MAX_NODES][65];
    const char *ptrs[MESH_NETMAP_MAX_NODES];
    size_t count = 0u;
    if (!g_mesh || !g_netmap_registry) return;

    for (int i = 0; i < g_config.peer_allow_node_id_count && count < MESH_NETMAP_MAX_NODES; i++) {
        const char *nid = g_config.peer_allow_node_ids[i];
        if (!nid || strlen(nid) != 64u) continue;
        memcpy(merged[count], nid, 65u);
        ptrs[count] = merged[count];
        count++;
    }
    {
        char nm_x[MESH_NETMAP_MAX_NODES][65];
        size_t nm_n = mesh_netmap_registry_list_x25519(
            g_netmap_registry, nm_x, MESH_NETMAP_MAX_NODES);
        for (size_t i = 0u; i < nm_n && count < MESH_NETMAP_MAX_NODES; i++) {
            int dup = 0;
            if (strcmp(nm_x[i], g_local_x25519_id_hex) == 0) continue;
            for (size_t j = 0u; j < count; j++) {
                if (strcmp(merged[j], nm_x[i]) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (dup) continue;
            memcpy(merged[count], nm_x[i], 65u);
            ptrs[count] = merged[count];
            count++;
        }
    }
    if (count > 0u) {
        (void)mesh_set_peer_allow_node_ids(g_mesh, ptrs, count);
    }
}

static void meshd_netmap_stop(void) {
    mesh_netmap_registry_destroy(g_netmap_registry);
    g_netmap_registry = NULL;
}

static void meshd_ws_stop(void) {
    if (g_ws_server) {
        mesh_ws_server_destroy(g_ws_server);
        g_ws_server = NULL;
    }
    for (size_t i = 0u; i < g_ws_bridge_count; i++) {
        mesh_ws_client_bridge_destroy(g_ws_bridges[i]);
        g_ws_bridges[i] = NULL;
        g_ws_bridge_endpoints[i][0] = '\0';
        g_ws_bridge_remote_urls[i][0] = '\0';
    }
    g_ws_bridge_count = 0u;
}

/* Returns: 0 if newly created, 1 if already bridged, -1 on error. */
static int meshd_ws_bridge_find_or_add(const char *remote_url,
                                       size_t *out_idx,
                                       char *out_local_ep,
                                       size_t out_cap) {
    mesh_ws_client_bridge_config_v1_t bcfg;
    mesh_ws_client_bridge_t *bridge = NULL;
    if (!remote_url || !remote_url[0]) return -1;
    for (size_t i = 0u; i < g_ws_bridge_count; i++) {
        if (strcmp(g_ws_bridge_remote_urls[i], remote_url) == 0) {
            if (out_idx) *out_idx = i;
            if (out_local_ep && out_cap > 0u) {
                snprintf(out_local_ep, out_cap, "%s", g_ws_bridge_endpoints[i]);
            }
            return 1;
        }
    }
    if (g_ws_bridge_count >= MESHD_MAX_WS_BRIDGES) {
        return -1;
    }
    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.remote_url = remote_url;
    bcfg.ca_file = g_config.ws_ca_file[0] ? g_config.ws_ca_file : NULL;
    if (mesh_ws_client_bridge_create(&bcfg, &bridge) != MESH_WS_OK || !bridge) {
        return -1;
    }
    (void)mesh_ws_client_bridge_local_endpoint(
        bridge, g_ws_bridge_endpoints[g_ws_bridge_count],
        sizeof(g_ws_bridge_endpoints[g_ws_bridge_count]));
    snprintf(g_ws_bridge_remote_urls[g_ws_bridge_count],
             sizeof(g_ws_bridge_remote_urls[g_ws_bridge_count]),
             "%s", remote_url);
    g_ws_bridges[g_ws_bridge_count] = bridge;
    if (out_idx) *out_idx = g_ws_bridge_count;
    if (out_local_ep && out_cap > 0u) {
        snprintf(out_local_ep, out_cap, "%s", g_ws_bridge_endpoints[g_ws_bridge_count]);
    }
    g_ws_bridge_count++;
    return 0;
}

static int meshd_ws_prepare_bootstraps(void) {
    g_ws_bridge_count = 0u;
    for (int i = 0; i < g_config.bootstrap_count && i < MESH_NODE_MAX_BOOTSTRAP_PEERS; i++) {
        const char *bp = g_config.bootstrap_peers[i];
        if (mesh_ws_is_url(bp)) {
            size_t bidx = 0u;
            int brc = meshd_ws_bridge_find_or_add(bp, &bidx, NULL, 0u);
            if (brc < 0) {
                fprintf(stderr, "Failed to start WebSocket bootstrap bridge for %s\n", bp);
                meshd_ws_stop();
                return -1;
            }
            g_effective_bootstrap_peers[i] = g_ws_bridge_endpoints[bidx];
            if (brc == 0) {
                fprintf(stdout, "WebSocket bootstrap bridge: %s -> %s\n",
                        g_effective_bootstrap_peers[i], bp);
            }
        } else {
            g_effective_bootstrap_peers[i] = bp;
        }
    }
    return 0;
}

static int meshd_netmap_sync_worker(void *arg) {
    char *json_buf = NULL;
    mesh_netmap_snapshot_v1_t *snap = NULL;
    uint64_t last_gen = 0u;
    int first_fetch = 1;
    unsigned int interval_ms = g_config.netmap_sync_interval_ms >= 250u
                                   ? g_config.netmap_sync_interval_ms
                                   : 5000u;
    (void)arg;

    json_buf = (char *)malloc(65536u);
    snap = (mesh_netmap_snapshot_v1_t *)malloc(sizeof(*snap));
    if (!json_buf || !snap) {
        free(json_buf);
        free(snap);
        return 0;
    }

    while (!g_netmap_sync.stop) {
        size_t json_len = 0u;
        int rc = mesh_netmap_client_fetch_netmap(
            g_config.control_url,
            g_local_identity_seed_valid ? g_local_identity_seed : NULL,
            g_config.node_name,
            g_config.virtual_ip,
            NULL,
            5000u,
            json_buf,
            65536u,
            &json_len);
        if (rc == MESH_NETMAP_OK && json_len > 0u &&
            mesh_netmap_snapshot_parse_json(json_buf, json_len, snap) == MESH_NETMAP_OK) {
            if (first_fetch || snap->generation > last_gen) {
                if (g_config.netmap_cache_file[0] != '\0') {
                    (void)mesh_netmap_snapshot_save_file(
                        g_config.netmap_cache_file, json_buf, json_len);
                }
                sync_mutex_lock(&g_netmap_sync.lock);
                if (g_netmap_sync.pending_snap) {
                    memcpy(g_netmap_sync.pending_snap, snap, sizeof(*snap));
                    g_netmap_sync.has_pending = 1;
                }
                g_netmap_sync.sync_ok++;
                sync_mutex_unlock(&g_netmap_sync.lock);
                last_gen = snap->generation;
                first_fetch = 0;
            } else {
                sync_mutex_lock(&g_netmap_sync.lock);
                g_netmap_sync.sync_ok++;
                sync_mutex_unlock(&g_netmap_sync.lock);
            }
        } else {
            sync_mutex_lock(&g_netmap_sync.lock);
            g_netmap_sync.sync_errors++;
            sync_mutex_unlock(&g_netmap_sync.lock);
        }

        for (unsigned int slept = 0u;
             slept < interval_ms && !g_netmap_sync.stop;
             slept += 100u) {
            sleep_ms(100u);
        }
    }

    free(json_buf);
    free(snap);
    return 0;
}

static int meshd_netmap_sync_start(void) {
    memset(&g_netmap_sync, 0, sizeof(g_netmap_sync));
    if (g_config.control_url[0] == '\0' && g_config.netmap_cache_file[0] == '\0') {
        return 0;
    }
    g_netmap_sync.pending_snap = (mesh_netmap_snapshot_v1_t *)calloc(
        1u, sizeof(mesh_netmap_snapshot_v1_t));
    g_netmap_sync.apply_snap = (mesh_netmap_snapshot_v1_t *)calloc(
        1u, sizeof(mesh_netmap_snapshot_v1_t));
    if (!g_netmap_sync.pending_snap || !g_netmap_sync.apply_snap) {
        free(g_netmap_sync.pending_snap);
        free(g_netmap_sync.apply_snap);
        memset(&g_netmap_sync, 0, sizeof(g_netmap_sync));
        return -1;
    }
    sync_mutex_init(&g_netmap_sync.lock);
    g_netmap_sync.initialized = 1;

    /* Load offline netmap cache immediately for cold-boot survival without control plane. */
    if (g_config.netmap_cache_file[0] != '\0') {
        if (mesh_netmap_snapshot_load_file(
                g_config.netmap_cache_file,
                g_netmap_sync.pending_snap) == MESH_NETMAP_OK) {
            g_netmap_sync.has_pending = 1;
            fprintf(stdout, "Loaded offline netmap cache: %s (gen=%llu nodes=%zu)\n",
                    g_config.netmap_cache_file,
                    (unsigned long long)g_netmap_sync.pending_snap->generation,
                    g_netmap_sync.pending_snap->node_count);
        }
    }

    if (g_config.control_url[0] != '\0') {
        g_netmap_sync.running = 1;
        g_netmap_sync.stop = 0;
        if (thrd_create(&g_netmap_sync.thread, meshd_netmap_sync_worker, NULL) != thrd_success) {
            fprintf(stderr, "Failed to start netmap sync thread for %s\n",
                    g_config.control_url);
            g_netmap_sync.running = 0;
            return -1;
        }
        g_netmap_sync.thread_started = 1;
        fprintf(stdout, "Netmap auto-sync started: %s (interval=%ums)\n",
                g_config.control_url, g_config.netmap_sync_interval_ms);
    }
    return 0;
}

static int meshd_netmap_sync_apply_pending(void) {
    mesh_netmap_snapshot_v1_t *snap = NULL;
    char merged_x[MESH_NETMAP_MAX_NODES][65];
    const char *x_ptrs[MESH_NETMAP_MAX_NODES];
    size_t x_count = 0u;
    char dns_names[MESH_NODE_MAX_MAGIC_DNS_RECORDS][64];
    char dns_ips[MESH_NODE_MAX_MAGIC_DNS_RECORDS][16];
    mesh_magic_dns_record_t dns_recs[MESH_NODE_MAX_MAGIC_DNS_RECORDS];
    int dns_count = 0;
    const char *dns_domain = NULL;

    if (!g_netmap_sync.initialized || !g_mesh) return 0;

    sync_mutex_lock(&g_netmap_sync.lock);
    if (!g_netmap_sync.has_pending || !g_netmap_sync.pending_snap || !g_netmap_sync.apply_snap) {
        sync_mutex_unlock(&g_netmap_sync.lock);
        return 0;
    }
    memcpy(g_netmap_sync.apply_snap, g_netmap_sync.pending_snap,
           sizeof(mesh_netmap_snapshot_v1_t));
    g_netmap_sync.has_pending = 0;
    sync_mutex_unlock(&g_netmap_sync.lock);

    snap = g_netmap_sync.apply_snap;

    /* 1. Merge static + netmap X25519 Noise trust allowlist (hot update). */
    for (int i = 0; i < g_config.peer_allow_node_id_count && x_count < MESH_NETMAP_MAX_NODES; i++) {
        const char *nid = g_config.peer_allow_node_ids[i];
        if (!nid || strlen(nid) != 64u) continue;
        memcpy(merged_x[x_count], nid, 65u);
        x_ptrs[x_count] = merged_x[x_count];
        x_count++;
    }
    for (size_t i = 0u; i < snap->node_count && x_count < MESH_NETMAP_MAX_NODES; i++) {
        const mesh_netmap_node_v1_t *n = &snap->nodes[i];
        int dup = 0;
        if (!n->in_use || !n->approved || n->revoked) continue;
        if (strlen(n->x25519_pubkey_hex) != 64u) continue;
        if (g_local_x25519_id_hex[0] &&
            strcmp(n->x25519_pubkey_hex, g_local_x25519_id_hex) == 0) {
            continue;
        }
        for (size_t j = 0u; j < x_count; j++) {
            if (strcmp(merged_x[j], n->x25519_pubkey_hex) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        memcpy(merged_x[x_count], n->x25519_pubkey_hex, 65u);
        x_ptrs[x_count] = merged_x[x_count];
        x_count++;
    }
    if (x_count > 0u) {
        (void)mesh_set_peer_allow_node_ids(g_mesh, x_ptrs, x_count);
    }

    /* 2. Merge static + netmap MagicDNS records (hot update). */
    for (int i = 0; i < g_config.magic_dns_record_count &&
                    dns_count < MESH_NODE_MAX_MAGIC_DNS_RECORDS; i++) {
        snprintf(dns_names[dns_count], sizeof(dns_names[dns_count]), "%s",
                 g_config.magic_dns_records[i].name);
        snprintf(dns_ips[dns_count], sizeof(dns_ips[dns_count]), "%s",
                 g_config.magic_dns_records[i].virtual_ip);
        dns_recs[dns_count].name = dns_names[dns_count];
        dns_recs[dns_count].virtual_ip = dns_ips[dns_count];
        dns_count++;
    }
    for (size_t i = 0u; i < snap->node_count &&
                        dns_count < MESH_NODE_MAX_MAGIC_DNS_RECORDS; i++) {
        const mesh_netmap_node_v1_t *n = &snap->nodes[i];
        int found = -1;
        if (!n->in_use || !n->approved || n->revoked) continue;
        if (!n->node_name[0] || !n->virtual_ip[0]) continue;
        for (int j = 0; j < dns_count; j++) {
            if (strcmp(dns_names[j], n->node_name) == 0) {
                found = j;
                break;
            }
        }
        if (found >= 0) {
            snprintf(dns_ips[found], sizeof(dns_ips[found]), "%s", n->virtual_ip);
        } else {
            snprintf(dns_names[dns_count], sizeof(dns_names[dns_count]), "%s", n->node_name);
            snprintf(dns_ips[dns_count], sizeof(dns_ips[dns_count]), "%s", n->virtual_ip);
            dns_recs[dns_count].name = dns_names[dns_count];
            dns_recs[dns_count].virtual_ip = dns_ips[dns_count];
            dns_count++;
        }
    }
    dns_domain = g_config.magic_dns_domain[0] ? g_config.magic_dns_domain : snap->domain;
    if (dns_domain && dns_domain[0] && dns_count > 0) {
        (void)mesh_set_magic_dns_records(g_mesh, dns_domain, dns_recs, dns_count);
    }

    /* 3. Hot-dial newly discovered peer direct endpoints (wss://, ws://, or host:port). */
    for (size_t i = 0u; i < snap->node_count; i++) {
        const mesh_netmap_node_v1_t *n = &snap->nodes[i];
        if (!n->in_use || !n->approved || n->revoked) continue;
        if ((g_local_ed25519_id_hex[0] &&
             strcmp(n->ed25519_pubkey_hex, g_local_ed25519_id_hex) == 0) ||
            (g_local_x25519_id_hex[0] &&
             strcmp(n->x25519_pubkey_hex, g_local_x25519_id_hex) == 0)) {
            continue;
        }
        for (size_t e = 0u; e < n->endpoint_count; e++) {
            const char *ep = n->endpoints[e];
            if (!ep || !ep[0]) continue;
            if (mesh_ws_is_url(ep)) {
                char local_ep[64] = {0};
                int brc = meshd_ws_bridge_find_or_add(ep, NULL, local_ep, sizeof(local_ep));
                if (brc == 0) {
                    if (mesh_add_bootstrap_peer(g_mesh, local_ep) == MESH_OK) {
                        g_netmap_sync.hot_dialed_peers++;
                        fprintf(stdout,
                                "Netmap hot-dial WebSocket peer: %s (%s) via %s -> %s\n",
                                n->node_name, n->virtual_ip, local_ep, ep);
                    }
                } else if (brc < 0) {
                    fprintf(stderr, "Failed to start dynamic WS bridge for %s (%s)\n",
                            n->node_name, ep);
                }
            } else {
                if (mesh_add_bootstrap_peer(g_mesh, ep) == MESH_OK) {
                    g_netmap_sync.hot_dialed_peers++;
                }
            }
        }
    }

    g_netmap_sync.applied_generation = snap->generation;
    fprintf(stdout, "Netmap applied: gen=%llu peers=%zu trusted_x25519=%zu hot_dialed=%llu\n",
            (unsigned long long)snap->generation, snap->node_count, x_count,
            (unsigned long long)g_netmap_sync.hot_dialed_peers);
    return 1;
}

static void meshd_netmap_sync_stop(void) {
    if (!g_netmap_sync.initialized) return;
    g_netmap_sync.stop = 1;
    if (g_netmap_sync.thread_started) {
        (void)thrd_join(g_netmap_sync.thread, NULL);
        g_netmap_sync.thread_started = 0;
    }
    sync_mutex_destroy(&g_netmap_sync.lock);
    free(g_netmap_sync.pending_snap);
    free(g_netmap_sync.apply_snap);
    memset(&g_netmap_sync, 0, sizeof(g_netmap_sync));
    mesh_mgmt_crypto_wipe(g_local_identity_seed, sizeof(g_local_identity_seed));
    g_local_identity_seed_valid = 0;
}

static int meshd_ws_server_start(void) {
    char host[128] = {0};
    int port = 0;
    mesh_ws_server_config_v1_t scfg;
    if (g_config.ws_listen[0] == '\0') return 0;
    if (!mesh_node_parse_bootstrap_endpoint(g_config.ws_listen, host, sizeof(host), &port)) {
        fprintf(stderr, "Invalid ws_listen endpoint: %s\n", g_config.ws_listen);
        return -1;
    }
    memset(&scfg, 0, sizeof(scfg));
    scfg.listen_host = host;
    scfg.listen_port = (uint16_t)port;
    scfg.ws_path = g_config.ws_path[0] ? g_config.ws_path : "/mesh-ws";
    scfg.target_host = "127.0.0.1";
    scfg.target_port = (uint16_t)g_config.listen_port;
    scfg.tls_cert_file = g_config.ws_tls_cert_file[0] ? g_config.ws_tls_cert_file : NULL;
    scfg.tls_key_file = g_config.ws_tls_key_file[0] ? g_config.ws_tls_key_file : NULL;
    if (mesh_ws_server_create(&scfg, &g_ws_server) != MESH_WS_OK || !g_ws_server) {
        fprintf(stderr, "Failed to start WebSocket ingress server on %s\n", g_config.ws_listen);
        return -1;
    }
    fprintf(stdout, "WebSocket P2P ingress ready: %s://%s:%u%s -> 127.0.0.1:%d\n",
            (scfg.tls_cert_file && scfg.tls_key_file) ? "wss" : "ws",
            host, (unsigned)mesh_ws_server_port(g_ws_server), scfg.ws_path,
            g_config.listen_port);
    return 0;
}

static int meshd_check_node_ed25519_auth(const char *request_text,
                                         mesh_auth_claims_v1_t *out_claims) {
    const char *line = NULL;
    char tok[MESH_AUTH_TOKEN_MAX_BYTES] = {0};
    char trusted_ids[MESH_AUTH_MAX_TRUSTED_NODES][65];
    const char *trusted_ptrs[MESH_AUTH_MAX_TRUSTED_NODES];
    size_t trusted_count = 0u;
    mesh_auth_verify_policy_v1_t pol;

    if (!request_text || !g_netmap_registry) return 0;
    line = strstr(request_text, "\r\n");
    if (!line) return 0;
    line += 2;
    while (*line) {
        const char *eol = strstr(line, "\r\n");
        size_t llen;
        if (!eol || eol == line) break;
        llen = (size_t)(eol - line);
        if (llen > 14u &&
            tolower((unsigned char)line[0]) == 'a' &&
            tolower((unsigned char)line[1]) == 'u' &&
            tolower((unsigned char)line[13]) == ':') {
            const char *v = line + 14u;
            size_t vlen = llen - 14u;
            while (vlen > 0u && (*v == ' ' || *v == '\t')) { v++; vlen--; }
            if (vlen > 13u &&
                tolower((unsigned char)v[0]) == 'm' &&
                tolower((unsigned char)v[4]) == '-' &&
                tolower((unsigned char)v[5]) == 'e' &&
                v[12] == ' ') {
                v += 13u;
                vlen -= 13u;
                while (vlen > 0u && (*v == ' ' || *v == '\t')) { v++; vlen--; }
                if (vlen > 0u && vlen < sizeof(tok)) {
                    memcpy(tok, v, vlen);
                    tok[vlen] = '\0';
                    break;
                }
            }
        }
        line = eol + 2;
    }
    if (!tok[0]) return 0;

    trusted_count = mesh_netmap_registry_list_ed25519(
        g_netmap_registry, trusted_ids, NULL, NULL, MESH_AUTH_MAX_TRUSTED_NODES);
    if (trusted_count == 0u) return 0;
    for (size_t i = 0u; i < trusted_count; i++) {
        trusted_ptrs[i] = trusted_ids[i];
    }
    memset(&pol, 0, sizeof(pol));
    pol.trusted_node_ids = trusted_ptrs;
    pol.trusted_node_id_count = trusted_count;
    pol.expected_audience = "mesh-control";
    return mesh_auth_verify_token(tok, &pol, out_claims) == MESH_AUTH_OK ? 1 : 0;
}

static void meshd_build_ca_status_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    mesh_pki_authority_status_v1_t st;
    char num[160];

    if (!g_pki_authority ||
        mesh_pki_authority_status(g_pki_authority, &st) != MESH_PKI_OK) {
        snprintf(out, out_cap, "{\"enabled\":false}");
        return;
    }
    meshd_buf_append_raw(out, out_cap, &pos, "{\"enabled\":true,\"common_name\":");
    meshd_buf_append_json_str(out, out_cap, &pos, st.common_name);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"sha256\":");
    meshd_buf_append_json_str(out, out_cap, &pos, st.ca_sha256_hex);
    snprintf(num, sizeof(num),
             ",\"next_serial\":%llu,\"issued_count\":%llu,\"default_ttl_seconds\":%u,\"revoked_serials\":[",
             (unsigned long long)st.next_serial,
             (unsigned long long)st.issued_count,
             (unsigned)st.default_ttl_seconds);
    meshd_buf_append_raw(out, out_cap, &pos, num);
    for (size_t i = 0u; i < st.revoked_serial_count; i++) {
        snprintf(num, sizeof(num), "%s%llu", i > 0u ? "," : "",
                 (unsigned long long)st.revoked_serials[i]);
        meshd_buf_append_raw(out, out_cap, &pos, num);
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]}");
}

static void meshd_build_exit_node_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    int rule_count = g_mesh ? mesh_get_route_rule_count(g_mesh) : 0;
    int egress_count = g_mesh ? mesh_get_local_egress_count(g_mesh) : 0;
    char active_ip[32] = {0};
    char active_name[160] = {0};
    int advertises_exit = 0;

    for (int i = 0; i < egress_count; i++) {
        mesh_local_egress_info_t info;
        if (mesh_get_local_egress_info(g_mesh, i, &info) == MESH_OK &&
            strcmp(info.cidr, "0.0.0.0/0") == 0) {
            advertises_exit = 1;
            break;
        }
    }
    for (int i = 0; i < rule_count; i++) {
        mesh_route_rule_info_t info;
        if (mesh_get_route_rule_info(g_mesh, i, &info) == MESH_OK &&
            strcmp(info.dest_cidr, "0.0.0.0/0") == 0) {
            snprintf(active_ip, sizeof(active_ip), "%s", info.next_hop_virtual_ip);
            break;
        }
    }
    if (active_ip[0] != '\0' && g_mesh) {
        (void)mesh_reverse_magic_dns(g_mesh, active_ip, active_name, sizeof(active_name));
    }

    meshd_buf_append_raw(out, out_cap, &pos, "{\"active_exit_node\":");
    meshd_buf_append_json_str(out, out_cap, &pos, active_ip);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"active_exit_name\":");
    meshd_buf_append_json_str(out, out_cap, &pos, active_name);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"advertises_exit_node\":");
    meshd_buf_append_raw(out, out_cap, &pos, advertises_exit ? "true" : "false");
    meshd_buf_append_raw(out, out_cap, &pos, ",\"route_rules\":[");
    for (int i = 0; i < rule_count; i++) {
        mesh_route_rule_info_t info;
        if (mesh_get_route_rule_info(g_mesh, i, &info) != MESH_OK) continue;
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_raw(out, out_cap, &pos, "{\"dest_cidr\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.dest_cidr);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"next_hop\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.next_hop_virtual_ip);
        meshd_buf_append_raw(out, out_cap, &pos, "}");
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]}");
}

static void meshd_services_prune_expired(uint64_t now_ms) {
    for (size_t i = 0u; i < MESHD_MAX_REGISTERED_SERVICES; i++) {
        meshd_registered_service_t *s = &g_dashboard_services[i];
        if (!s->in_use) continue;
        if (s->ttl_ms > 0u && now_ms > s->updated_at_ms &&
            now_ms - s->updated_at_ms >= s->ttl_ms) {
            memset(s, 0, sizeof(*s));
        }
    }
}

static int meshd_services_upsert_from_json(const char *body, size_t body_len) {
    json_value_t *doc = NULL;
    const char *id = NULL;
    const char *kind = NULL;
    const char *name = NULL;
    const char *fqdn = NULL;
    const char *node_name = NULL;
    const char *vip = NULL;
    const char *proto = NULL;
    const char *summary = NULL;
    int port_i = 0;
    int ttl_ms_i = 0;
    int tls_on = 0;
    uint64_t cert_serial = 0u;
    uint64_t cert_exp = 0u;
    meshd_registered_service_t *slot = NULL;
    uint64_t now_ms = meshd_now_ms();

    if (!body || body_len == 0u) return -1;
    doc = json_parse(body, body_len);
    if (!doc || json_type(doc) != JSON_OBJECT) {
        if (doc) json_free(doc);
        return -1;
    }
    id = json_get_string(doc, "id");
    kind = json_get_string(doc, "kind");
    name = json_get_string(doc, "name");
    fqdn = json_get_string(doc, "fqdn");
    node_name = json_get_string(doc, "node_name");
    vip = json_get_string(doc, "virtual_ip");
    proto = json_get_string(doc, "protocol");
    summary = json_get_string(doc, "summary");
    port_i = json_get_int(doc, "port", 0);
    ttl_ms_i = json_get_int(doc, "ttl_ms", 0);
    tls_on = json_get_bool(doc, "tls_enabled", false) ? 1 : 0;
    {
        json_value_t *sv = json_object_get(doc, "tls_cert_serial");
        if (sv && json_type(sv) == JSON_NUMBER) {
            size_t nlen = 0u;
            const char *ntxt = json_number_text(sv, &nlen);
            cert_serial = (ntxt && nlen > 0u) ? strtoull(ntxt, NULL, 10)
                                              : (uint64_t)json_number(sv);
        }
        sv = json_object_get(doc, "tls_cert_expires_at_ms");
        if (sv && json_type(sv) == JSON_NUMBER) {
            size_t nlen = 0u;
            const char *ntxt = json_number_text(sv, &nlen);
            cert_exp = (ntxt && nlen > 0u) ? strtoull(ntxt, NULL, 10)
                                           : (uint64_t)json_number(sv);
        }
    }
    if (!id || !id[0] || !kind || !kind[0]) {
        json_free(doc);
        return -1;
    }

    meshd_services_prune_expired(now_ms);
    for (size_t i = 0u; i < MESHD_MAX_REGISTERED_SERVICES; i++) {
        if (g_dashboard_services[i].in_use &&
            strcmp(g_dashboard_services[i].id, id) == 0) {
            slot = &g_dashboard_services[i];
            break;
        }
    }
    if (!slot) {
        for (size_t i = 0u; i < MESHD_MAX_REGISTERED_SERVICES; i++) {
            if (!g_dashboard_services[i].in_use) {
                slot = &g_dashboard_services[i];
                break;
            }
        }
    }
    if (!slot) {
        json_free(doc);
        return -2;
    }

    memset(slot, 0, sizeof(*slot));
    slot->in_use = 1;
    snprintf(slot->id, sizeof(slot->id), "%s", id);
    snprintf(slot->kind, sizeof(slot->kind), "%s", kind);
    snprintf(slot->name, sizeof(slot->name), "%s", (name && name[0]) ? name : id);
    snprintf(slot->fqdn, sizeof(slot->fqdn), "%s", (fqdn && fqdn[0]) ? fqdn : slot->name);
    snprintf(slot->node_name, sizeof(slot->node_name), "%s",
             (node_name && node_name[0]) ? node_name : g_config.node_name);
    snprintf(slot->virtual_ip, sizeof(slot->virtual_ip), "%s",
             (vip && vip[0]) ? vip : g_config.virtual_ip);
    slot->port = (port_i > 0 && port_i <= 65535) ? (uint16_t)port_i : 0u;
    snprintf(slot->protocol, sizeof(slot->protocol), "%s",
             (proto && proto[0]) ? proto : (tls_on ? "https" : "tcp"));
    slot->tls_enabled = tls_on;
    slot->tls_cert_serial = cert_serial;
    slot->tls_cert_expires_at_ms = cert_exp;
    if (summary && summary[0]) {
        snprintf(slot->summary, sizeof(slot->summary), "%s", summary);
    }
    slot->updated_at_ms = now_ms;
    slot->ttl_ms = (ttl_ms_i > 0) ? (uint64_t)ttl_ms_i : MESHD_SERVICE_DEFAULT_TTL_MS;
    json_free(doc);
    return 0;
}

static int meshd_services_remove_by_id(const char *id) {
    if (!id || !id[0]) return -1;
    for (size_t i = 0u; i < MESHD_MAX_REGISTERED_SERVICES; i++) {
        if (g_dashboard_services[i].in_use &&
            strcmp(g_dashboard_services[i].id, id) == 0) {
            memset(&g_dashboard_services[i], 0, sizeof(g_dashboard_services[i]));
            return 0;
        }
    }
    return -1;
}

static void meshd_build_services_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    size_t emitted = 0u;
    uint64_t now_ms = meshd_now_ms();
    char num[160];

    meshd_services_prune_expired(now_ms);
    meshd_buf_append_raw(out, out_cap, &pos, "[");
    for (size_t i = 0u; i < MESHD_MAX_REGISTERED_SERVICES; i++) {
        const meshd_registered_service_t *s = &g_dashboard_services[i];
        if (!s->in_use) continue;
        if (emitted > 0u) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_raw(out, out_cap, &pos, "{\"id\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->id);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"kind\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->kind);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"name\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->name);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"fqdn\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->fqdn);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"node_name\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->node_name);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"virtual_ip\":");
        meshd_buf_append_json_str(out, out_cap, &pos, s->virtual_ip);
        snprintf(num, sizeof(num), ",\"port\":%u,\"protocol\":", (unsigned)s->port);
        meshd_buf_append_raw(out, out_cap, &pos, num);
        meshd_buf_append_json_str(out, out_cap, &pos, s->protocol);
        snprintf(num, sizeof(num),
                 ",\"tls_enabled\":%s,\"tls_cert_serial\":%llu,\"tls_cert_expires_at_ms\":%llu,\"summary\":",
                 s->tls_enabled ? "true" : "false",
                 (unsigned long long)s->tls_cert_serial,
                 (unsigned long long)s->tls_cert_expires_at_ms);
        meshd_buf_append_raw(out, out_cap, &pos, num);
        meshd_buf_append_json_str(out, out_cap, &pos, s->summary);
        meshd_buf_append_raw(out, out_cap, &pos, "}");
        emitted++;
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]");
}

static void meshd_format_policy_dirs(uint32_t dirs, char *out, size_t cap) {
    size_t pos = 0u;
    out[0] = '\0';
    if (dirs == MESH_PACKET_POLICY_ANY || dirs == 0u) {
        snprintf(out, cap, "any");
        return;
    }
    if (dirs & MESH_PACKET_POLICY_IN)
        pos += (size_t)snprintf(out + pos, cap - pos, "%sin", pos ? "," : "");
    if (dirs & MESH_PACKET_POLICY_OUT)
        pos += (size_t)snprintf(out + pos, cap - pos, "%sout", pos ? "," : "");
    if (dirs & MESH_PACKET_POLICY_FORWARD)
        pos += (size_t)snprintf(out + pos, cap - pos, "%sfwd", pos ? "," : "");
    if (dirs & MESH_PACKET_POLICY_LOCAL_EGRESS)
        pos += (size_t)snprintf(out + pos, cap - pos, "%segress", pos ? "," : "");
}

static void meshd_build_policy_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    meshd_buf_append_raw(out, out_cap, &pos, "{\"packet_policy\":[");
    for (int i = 0; i < g_config.packet_policy_rule_count; i++) {
        const mesh_packet_policy_rule_t *r = &g_config.packet_policy_rules[i];
        char dirs[48] = {0};
        char proto[16] = {0};
        char dport[32] = {0};
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_format_policy_dirs(r->directions, dirs, sizeof(dirs));
        if (r->ip_proto == 1) snprintf(proto, sizeof(proto), "icmp");
        else if (r->ip_proto == 6) snprintf(proto, sizeof(proto), "tcp");
        else if (r->ip_proto == 17) snprintf(proto, sizeof(proto), "udp");
        else if (r->ip_proto == 0) snprintf(proto, sizeof(proto), "any");
        else snprintf(proto, sizeof(proto), "%u", (unsigned)r->ip_proto);
        if (r->dst_port_start == 0u) snprintf(dport, sizeof(dport), "any");
        else if (r->dst_port_end > r->dst_port_start)
            snprintf(dport, sizeof(dport), "%u-%u", (unsigned)r->dst_port_start, (unsigned)r->dst_port_end);
        else snprintf(dport, sizeof(dport), "%u", (unsigned)r->dst_port_start);

        meshd_buf_append_raw(out, out_cap, &pos, "{\"action\":");
        meshd_buf_append_json_str(out, out_cap, &pos, r->allow ? "allow" : "deny");
        meshd_buf_append_raw(out, out_cap, &pos, ",\"directions\":");
        meshd_buf_append_json_str(out, out_cap, &pos, dirs);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"src_cidr\":");
        meshd_buf_append_json_str(out, out_cap, &pos, r->src_cidr ? r->src_cidr : "");
        meshd_buf_append_raw(out, out_cap, &pos, ",\"dst_cidr\":");
        meshd_buf_append_json_str(out, out_cap, &pos, r->dst_cidr ? r->dst_cidr : "");
        meshd_buf_append_raw(out, out_cap, &pos, ",\"proto\":");
        meshd_buf_append_json_str(out, out_cap, &pos, proto);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"dport\":");
        meshd_buf_append_json_str(out, out_cap, &pos, dport);
        meshd_buf_append_raw(out, out_cap, &pos, "}");
    }
    meshd_buf_append_raw(out, out_cap, &pos, "],\"peer_allow_cidrs\":[");
    for (int i = 0; i < g_config.peer_allow_count; i++) {
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_json_str(out, out_cap, &pos, g_config.peer_allow_cidrs[i]);
    }
    meshd_buf_append_raw(out, out_cap, &pos, "],\"peer_allow_node_ids\":[");
    for (int i = 0; i < g_config.peer_allow_node_id_count; i++) {
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_json_str(out, out_cap, &pos, g_config.peer_allow_node_ids[i]);
    }
    meshd_buf_append_raw(out, out_cap, &pos, "],\"local_egress_cidrs\":[");
    for (int i = 0; i < g_config.local_egress_count; i++) {
        if (i > 0) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_json_str(out, out_cap, &pos, g_config.local_egress_cidrs[i]);
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]}");
}

static int meshd_auth_identities_upsert_from_json(const char *body,
                                                  size_t body_len,
                                                  mesh_auth_claims_v1_t *out_claims) {
    json_value_t *doc = NULL;
    const char *tok = NULL;
    mesh_auth_claims_v1_t claims;
    meshd_auth_identity_entry_t *slot = NULL;
    uint64_t now_ms = monotonic_ms();

    if (!body || body_len == 0u) return -1;
    doc = json_parse(body, body_len);
    if (!doc || json_type(doc) != JSON_OBJECT) {
        if (doc) json_free(doc);
        return -1;
    }
    tok = json_get_string(doc, "token");
    if (!tok || !tok[0]) {
        json_free(doc);
        return -1;
    }
    memset(&claims, 0, sizeof(claims));
    if (mesh_auth_verify_self_signed_token(tok, "mesh-identity-register", 0u,
                                           &claims) != MESH_AUTH_OK) {
        json_free(doc);
        return -2;
    }
    json_free(doc);

    for (size_t i = 0u; i < MESH_AUTH_MAX_TRUSTED_NODES; i++) {
        if (g_auth_identities[i].in_use &&
            strcmp(g_auth_identities[i].node_id, claims.node_id_hex) == 0) {
            slot = &g_auth_identities[i];
            break;
        }
    }
    if (!slot) {
        for (size_t i = 0u; i < MESH_AUTH_MAX_TRUSTED_NODES; i++) {
            if (!g_auth_identities[i].in_use) {
                slot = &g_auth_identities[i];
                break;
            }
        }
    }
    if (!slot) return -3;

    slot->in_use = 1;
    memcpy(slot->node_id, claims.node_id_hex, 65u);
    snprintf(slot->node_name, sizeof(slot->node_name), "%s",
             claims.node_name[0] ? claims.node_name : "peer");
    snprintf(slot->virtual_ip, sizeof(slot->virtual_ip), "%s",
             claims.virtual_ip);
    slot->updated_at_ms = now_ms;
    if (out_claims) *out_claims = claims;
    return 0;
}

static size_t meshd_collect_identities(char ids[][65], char names[][96],
                                       char vips[][32], size_t cap) {
    size_t count = 0u;

    /* 1. Local node's true Ed25519 public key (derived from transport seed). */
    if (strlen(g_local_ed25519_id_hex) == 64u && count < cap) {
        memcpy(ids[count], g_local_ed25519_id_hex, 65u);
        snprintf(names[count], 96u, "%s",
                 g_config.node_name[0] ? g_config.node_name : "local");
        snprintf(vips[count], 32u, "%s", g_config.virtual_ip);
        count++;
    }
    /* 2. Peer nodes that proved Ed25519 key possession via POST /v1/auth/identities. */
    for (size_t i = 0u; i < MESH_AUTH_MAX_TRUSTED_NODES && count < cap; i++) {
        const meshd_auth_identity_entry_t *e = &g_auth_identities[i];
        int dup = 0;
        if (!e->in_use || strlen(e->node_id) != 64u) continue;
        for (size_t j = 0u; j < count; j++) {
            if (strcmp(ids[j], e->node_id) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        memcpy(ids[count], e->node_id, 65u);
        snprintf(names[count], 96u, "%s", e->node_name);
        snprintf(vips[count], 32u, "%s", e->virtual_ip);
        count++;
    }
    /* 3. Enrolled nodes from Tailscale-style netmap registry (auto-trusted). */
    if (g_netmap_registry && count < cap) {
        char nm_ids[MESH_AUTH_MAX_TRUSTED_NODES][65];
        char nm_names[MESH_AUTH_MAX_TRUSTED_NODES][96];
        char nm_vips[MESH_AUTH_MAX_TRUSTED_NODES][32];
        size_t nm_n = mesh_netmap_registry_list_ed25519(
            g_netmap_registry, nm_ids, nm_names, nm_vips,
            MESH_AUTH_MAX_TRUSTED_NODES);
        for (size_t i = 0u; i < nm_n && count < cap; i++) {
            int dup = 0;
            for (size_t j = 0u; j < count; j++) {
                if (strcmp(ids[j], nm_ids[i]) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (dup) continue;
            memcpy(ids[count], nm_ids[i], 65u);
            snprintf(names[count], 96u, "%s", nm_names[i]);
            snprintf(vips[count], 32u, "%s", nm_vips[i]);
            count++;
        }
    }
    return count;
}

static size_t meshd_build_auth_identities_json(char *out, size_t out_cap) {
    char ids[MESH_AUTH_MAX_TRUSTED_NODES][65];
    char names[MESH_AUTH_MAX_TRUSTED_NODES][96];
    char vips[MESH_AUTH_MAX_TRUSTED_NODES][32];
    size_t n = meshd_collect_identities(ids, names, vips,
                                        MESH_AUTH_MAX_TRUSTED_NODES);
    size_t pos = 0u;

    meshd_buf_append_raw(out, out_cap, &pos, "{\"identities\":[");
    for (size_t i = 0u; i < n; i++) {
        char comment[160];
        char ssh_line[256] = {0};
        size_t slen;
        snprintf(comment, sizeof(comment), "turbop2p:%s%s%s", names[i],
                 vips[i][0] ? "@" : "", vips[i]);
        (void)mesh_auth_format_openssh_pubkey_hex(ids[i], comment, ssh_line,
                                                  sizeof(ssh_line));
        slen = strlen(ssh_line);
        while (slen > 0u && (ssh_line[slen - 1u] == '\n' || ssh_line[slen - 1u] == '\r'))
            ssh_line[--slen] = '\0';
        if (i > 0u) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_raw(out, out_cap, &pos, "{\"node_id\":");
        meshd_buf_append_json_str(out, out_cap, &pos, ids[i]);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"node_name\":");
        meshd_buf_append_json_str(out, out_cap, &pos, names[i]);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"virtual_ip\":");
        meshd_buf_append_json_str(out, out_cap, &pos, vips[i]);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"ssh_pubkey\":");
        meshd_buf_append_json_str(out, out_cap, &pos, ssh_line);
        meshd_buf_append_raw(out, out_cap, &pos, "}");
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]}");
    return pos;
}

static size_t meshd_build_ssh_authorized_keys_text(char *out, size_t out_cap) {
    char ids[MESH_AUTH_MAX_TRUSTED_NODES][65];
    char names[MESH_AUTH_MAX_TRUSTED_NODES][96];
    char vips[MESH_AUTH_MAX_TRUSTED_NODES][32];
    size_t n = meshd_collect_identities(ids, names, vips,
                                        MESH_AUTH_MAX_TRUSTED_NODES);
    size_t pos = 0u;
    out[0] = '\0';
    for (size_t i = 0u; i < n; i++) {
        char comment[160];
        char ssh_line[256] = {0};
        snprintf(comment, sizeof(comment), "turbop2p:%s%s%s", names[i],
                 vips[i][0] ? "@" : "", vips[i]);
        if (mesh_auth_format_openssh_pubkey_hex(ids[i], comment, ssh_line,
                                                sizeof(ssh_line)) == MESH_AUTH_OK) {
            meshd_buf_append_raw(out, out_cap, &pos, ssh_line);
        }
    }
    return pos;
}

static void meshd_build_peer_nodes_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    int count = g_mesh ? mesh_get_peer_count(g_mesh) : 0;
    size_t emitted = 0u;
    char num[160];

    meshd_buf_append_raw(out, out_cap, &pos, "[");
    for (int i = 0; i < count; i++) {
        mesh_peer_info_t info;
        char fqdn[160] = {0};
        memset(&info, 0, sizeof(info));
        if (mesh_get_peer_info(g_mesh, i, &info) != MESH_OK) continue;
        if (info.virtual_ip[0]) {
            (void)mesh_reverse_magic_dns(g_mesh, info.virtual_ip, fqdn, sizeof(fqdn));
        }
        if (emitted > 0u) meshd_buf_append_raw(out, out_cap, &pos, ",");
        meshd_buf_append_raw(out, out_cap, &pos, "{\"name\":");
        meshd_buf_append_json_str(out, out_cap, &pos, fqdn[0] ? fqdn : info.virtual_ip);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"virtual_ip\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.virtual_ip);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"real_ip\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.real_ip);
        meshd_buf_append_raw(out, out_cap, &pos, ",\"node_id\":");
        meshd_buf_append_json_str(out, out_cap, &pos, info.node_id);
        snprintf(num, sizeof(num),
                 ",\"connected\":%s,\"direct\":true,\"tx_bytes\":%llu,\"rx_bytes\":%llu}",
                 info.is_connected ? "true" : "false",
                 (unsigned long long)info.bytes_tx,
                 (unsigned long long)info.bytes_rx);
        meshd_buf_append_raw(out, out_cap, &pos, num);
        emitted++;
    }
    meshd_buf_append_raw(out, out_cap, &pos, "]");
}

static size_t meshd_build_cluster_overview_json(char *out, size_t out_cap) {
    size_t pos = 0u;
    char *status_buf = (char *)calloc(1u, MESHD_MGMT_RESPONSE_BUF_SIZE);
    char peer_buf[8192] = {0};
    char dns_buf[8192] = {0};
    char exit_buf[2048] = {0};
    char ca_buf[2048] = {0};
    char pol_buf[8192] = {0};
    char svc_buf[16384] = {0};
    char ts_buf[64];

    if (status_buf && meshd_build_status_json(status_buf, MESHD_MGMT_RESPONSE_BUF_SIZE) != 0) {
        snprintf(status_buf, MESHD_MGMT_RESPONSE_BUF_SIZE,
                 "{\"node_name\":\"%s\",\"virtual_ip\":\"%s\",\"network_id\":\"%s\"}",
                 g_config.node_name, g_config.virtual_ip, g_config.network_id);
    }
    meshd_build_peer_nodes_json(peer_buf, sizeof(peer_buf));
    meshd_build_magic_dns_json(dns_buf, sizeof(dns_buf));
    meshd_build_exit_node_json(exit_buf, sizeof(exit_buf));
    meshd_build_ca_status_json(ca_buf, sizeof(ca_buf));
    meshd_build_policy_json(pol_buf, sizeof(pol_buf));
    meshd_build_services_json(svc_buf, sizeof(svc_buf));

    snprintf(ts_buf, sizeof(ts_buf), "{\"timestamp_ms\":%llu,\"status\":",
             (unsigned long long)mesh_pki_wall_clock_ms());
    meshd_buf_append_raw(out, out_cap, &pos, ts_buf);
    meshd_buf_append_raw(out, out_cap, &pos, status_buf ? status_buf : "{}");
    meshd_buf_append_raw(out, out_cap, &pos, ",\"peer_nodes\":");
    meshd_buf_append_raw(out, out_cap, &pos, peer_buf);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"dns\":");
    meshd_buf_append_raw(out, out_cap, &pos, dns_buf);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"exit_node\":");
    meshd_buf_append_raw(out, out_cap, &pos, exit_buf);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"ca\":");
    meshd_buf_append_raw(out, out_cap, &pos, ca_buf);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"policy\":");
    meshd_buf_append_raw(out, out_cap, &pos, pol_buf);
    meshd_buf_append_raw(out, out_cap, &pos, ",\"services\":");
    meshd_buf_append_raw(out, out_cap, &pos, svc_buf);
    meshd_buf_append_raw(out, out_cap, &pos, "}");
    free(status_buf);
    return pos;
}

static int meshd_apply_exit_node(const char *target, char *err, size_t err_cap) {
    mesh_route_rule_t next_rules[MESH_NODE_MAX_ROUTE_RULES];
    char dest_storage[MESH_NODE_MAX_ROUTE_RULES][32];
    char hop_storage[MESH_NODE_MAX_ROUTE_RULES][16];
    int next_count = 0;
    int existing_count;
    char resolved_ip[32] = {0};
    int clearing = 0;

    if (err && err_cap > 0u) err[0] = '\0';
    if (!g_mesh) {
        if (err && err_cap > 0u) snprintf(err, err_cap, "mesh not initialized");
        return -1;
    }
    if (!target || target[0] == '\0' || strcmp(target, "none") == 0 ||
        strcmp(target, "clear") == 0) {
        clearing = 1;
    } else {
        uint32_t target_u32 = 0u;
        uint32_t self_u32 = 0u;
        uint32_t mask = g_config.virtual_prefix == 0u
                            ? 0u
                            : (0xffffffffu << (32u - g_config.virtual_prefix));
        if (meshd_magic_dns_parse_ipv4_u32(target, &target_u32) == 0) {
            snprintf(resolved_ip, sizeof(resolved_ip), "%s", target);
        } else if (mesh_resolve_magic_dns(g_mesh, target, resolved_ip,
                                          sizeof(resolved_ip)) != MESH_OK ||
                   meshd_magic_dns_parse_ipv4_u32(resolved_ip, &target_u32) != 0) {
            if (err && err_cap > 0u) {
                snprintf(err, err_cap, "cannot resolve exit node '%s'", target);
            }
            return -1;
        }
        if (meshd_magic_dns_parse_ipv4_u32(g_config.virtual_ip, &self_u32) == 0) {
            if ((target_u32 & mask) != (self_u32 & mask)) {
                if (err && err_cap > 0u) {
                    snprintf(err, err_cap, "exit node %s is outside mesh virtual prefix",
                             resolved_ip);
                }
                return -1;
            }
            if (target_u32 == self_u32) {
                if (err && err_cap > 0u) {
                    snprintf(err, err_cap, "cannot select self (%s) as exit node",
                             resolved_ip);
                }
                return -1;
            }
        }
    }

    existing_count = mesh_get_route_rule_count(g_mesh);
    for (int i = 0; i < existing_count; i++) {
        mesh_route_rule_info_t info;
        if (mesh_get_route_rule_info(g_mesh, i, &info) != MESH_OK) continue;
        if (strcmp(info.dest_cidr, "0.0.0.0/0") == 0) continue;
        if (next_count >= MESH_NODE_MAX_ROUTE_RULES) {
            if (err && err_cap > 0u) snprintf(err, err_cap, "route_rules capacity exceeded");
            return -1;
        }
        snprintf(dest_storage[next_count], sizeof(dest_storage[0]), "%s", info.dest_cidr);
        snprintf(hop_storage[next_count], sizeof(hop_storage[0]), "%s", info.next_hop_virtual_ip);
        next_rules[next_count].dest_cidr = dest_storage[next_count];
        next_rules[next_count].next_hop_virtual_ip = hop_storage[next_count];
        next_rules[next_count].flags = MESH_ROUTE_RULE_PINNED;
        next_count++;
    }
    if (!clearing) {
        if (next_count >= MESH_NODE_MAX_ROUTE_RULES) {
            if (err && err_cap > 0u) snprintf(err, err_cap, "route_rules capacity exceeded");
            return -1;
        }
        snprintf(dest_storage[next_count], sizeof(dest_storage[0]), "0.0.0.0/0");
        snprintf(hop_storage[next_count], sizeof(hop_storage[0]), "%s", resolved_ip);
        next_rules[next_count].dest_cidr = dest_storage[next_count];
        next_rules[next_count].next_hop_virtual_ip = hop_storage[next_count];
        next_rules[next_count].flags = MESH_ROUTE_RULE_PINNED;
        next_count++;
    }
    if (mesh_set_route_rules(g_mesh, next_count > 0 ? next_rules : NULL,
                             next_count) != MESH_OK) {
        if (err && err_cap > 0u) snprintf(err, err_cap, "failed to apply route rules");
        return -1;
    }
    return 0;
}

static int meshd_mgmt_handle_request(meshd_mgmt_server_t *server,
                                    meshd_socket_t client_socket,
                                    const meshd_mgmt_http_request_t *request) {
    const char *request_text = request ? request->header : NULL;
    char method[16] = {0};
    char path[128] = {0};
    char health_body[1024] = {0};
    char status_body[MESHD_MGMT_RESPONSE_BUF_SIZE] = {0};
    char resolve_body[1024] = {0};
    char task_body[MESHD_MGMT_RESPONSE_BUF_SIZE] = {0};
    char task_id[64] = {0};
    meshd_task_model_t task_model = {0};
    int status = 200;
    const char *status_text = "OK";
    const char *body = NULL;
    size_t body_len = 0;

    if (!request_text) {
        meshd_task_generate_id(task_id, sizeof(task_id));
        meshd_classify_mgmt_task("UNKNOWN", "", &task_model);
        meshd_build_task_response_json(task_body,
                                      sizeof(task_body),
                                      task_id,
                                      &task_model,
                                      0,
                                      NULL,
                                      "request.invalid",
                                      "bad request");
        body = task_body;
        body_len = strlen(task_body);
        status = 400;
        status_text = "Bad Request";
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (sscanf(request_text, "%15s %127s", method, path) < 2) {
        meshd_task_generate_id(task_id, sizeof(task_id));
        meshd_classify_mgmt_task("UNKNOWN", "", &task_model);
        meshd_build_task_response_json(task_body,
                                      sizeof(task_body),
                                      task_id,
                                      &task_model,
                                      0,
                                      NULL,
                                      "request.invalid",
                                      "invalid request line");
        body = task_body;
        body_len = strlen(task_body);
        status = 400;
        status_text = "Bad Request";
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    meshd_classify_mgmt_task(method, path, &task_model);
    meshd_task_generate_id(task_id, sizeof(task_id));

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        const char *page = meshd_rpc_ui_page(&body_len);
        return meshd_send_http_response_typed(
            client_socket, 200, "OK", "text/html; charset=utf-8", page,
            body_len);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/ui") == 0) {
        const char *page = meshd_dashboard_ui_page(&body_len);
        return meshd_send_http_response_typed(
            client_socket, 200, "OK", "text/html; charset=utf-8", page,
            body_len);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ca/root") == 0) {
        if (!g_pki_authority) {
            const char *err = "{\"error\":\"ca_disabled\",\"message\":\"internal CA is not enabled on this node\"}";
            return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                            err, strlen(err));
        }
        {
            char pem[MESH_PKI_PEM_MAX_BYTES];
            size_t pem_len = 0u;
            if (mesh_pki_authority_root_pem(g_pki_authority, pem, sizeof(pem),
                                            &pem_len) != MESH_PKI_OK) {
                const char *err = "{\"error\":\"ca_error\"}";
                return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                                err, strlen(err));
            }
            return meshd_send_http_response_typed(client_socket, 200, "OK",
                                                  "application/x-pem-file",
                                                  pem, pem_len);
        }
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/enroll") == 0) {
        json_value_t *doc = NULL;
        mesh_netmap_enroll_request_v1_t ereq;
        mesh_netmap_node_v1_t enrolled;
        const char *eps[MESH_NETMAP_MAX_ENDPOINTS];
        size_t ep_count = 0u;
        int rc;

        if (!g_netmap_registry) {
            const char *err = "{\"error\":\"control_plane_unavailable\"}";
            return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                            err, strlen(err));
        }
        if (request->body_size == 0u ||
            !(doc = json_parse((const char *)request->body, request->body_size)) ||
            json_type(doc) != JSON_OBJECT) {
            if (doc) json_free(doc);
            const char *err = "{\"error\":\"invalid_json\"}";
            return meshd_send_http_response(client_socket, 400, "Bad Request",
                                            err, strlen(err));
        }
        memset(&ereq, 0, sizeof(ereq));
        ereq.auth_key = json_get_string(doc, "auth_key");
        ereq.node_name = json_get_string(doc, "node_name");
        ereq.proof_token = json_get_string(doc, "proof_token");
        ereq.x25519_pubkey_hex = json_get_string(doc, "x25519_pubkey");
        ereq.requested_virtual_ip = json_get_string(doc, "requested_virtual_ip");
        ereq.is_relay = json_get_bool(doc, "is_relay", false) ? 1 : 0;
        {
            json_value_t *arr = json_object_get(doc, "endpoints");
            if (arr && json_type(arr) == JSON_ARRAY) {
                size_t n = json_array_size(arr);
                for (size_t i = 0u; i < n && ep_count < MESH_NETMAP_MAX_ENDPOINTS; i++) {
                    json_value_t *it = json_array_get(arr, i);
                    const char *s = (it && json_type(it) == JSON_STRING) ? json_string(it) : NULL;
                    if (s && s[0]) eps[ep_count++] = s;
                }
            }
        }
        ereq.endpoints = eps;
        ereq.endpoint_count = ep_count;
        memset(&enrolled, 0, sizeof(enrolled));
        rc = mesh_netmap_registry_enroll(g_netmap_registry, &ereq, &enrolled);
        json_free(doc);
        if (rc == MESH_NETMAP_OK) {
            char resp[1024];
            size_t rpos = 0u;
            meshd_sync_netmap_trust_to_mesh();
            if (g_dns_service &&
                mesh_dns_service_role(g_dns_service) == MESH_NODE_DNS_ROLE_PRIMARY) {
                (void)mesh_dns_service_set_record(g_dns_service, enrolled.node_name,
                                                  enrolled.virtual_ip, NULL);
            }
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, "{\"ok\":true,\"node_name\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, enrolled.node_name);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"fqdn\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, enrolled.fqdn);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"virtual_ip\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, enrolled.virtual_ip);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"ed25519_pubkey\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, enrolled.ed25519_pubkey_hex);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"x25519_pubkey\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, enrolled.x25519_pubkey_hex);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, "}");
            return meshd_send_http_response(client_socket, 200, "OK", resp, rpos);
        }
        if (rc == MESH_NETMAP_UNAUTHORIZED) {
            const char *err = "{\"ok\":false,\"error\":\"invalid_auth_key_or_proof\"}";
            return meshd_send_http_response(client_socket, 401, "Unauthorized",
                                            err, strlen(err));
        }
        if (rc == MESH_NETMAP_FORBIDDEN) {
            const char *err = "{\"ok\":false,\"error\":\"node_revoked\"}";
            return meshd_send_http_response(client_socket, 403, "Forbidden",
                                            err, strlen(err));
        }
        if (rc == MESH_NETMAP_CONFLICT) {
            const char *err = "{\"ok\":false,\"error\":\"node_name_conflict\"}";
            return meshd_send_http_response(client_socket, 409, "Conflict",
                                            err, strlen(err));
        }
        {
            const char *err = "{\"ok\":false,\"error\":\"enroll_failed\"}";
            return meshd_send_http_response(client_socket, 400, "Bad Request",
                                            err, strlen(err));
        }
    }

    {
        int is_admin_auth = 0;
        int is_node_auth = 0;
        mesh_auth_claims_v1_t node_claims;
        int allows_node_auth =
            (strcmp(method, "GET") == 0 && strcmp(path, "/v1/netmap") == 0) ||
            (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/issue") == 0) ||
            (strcmp(method, "POST") == 0 && strcmp(path, "/v1/dns/self") == 0);
        memset(&node_claims, 0, sizeof(node_claims));

        if (allows_node_auth) {
            is_node_auth = meshd_check_node_ed25519_auth(request_text, &node_claims);
        }
        if (task_model.requires_token && server->token[0] == '\0' && !is_node_auth) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "node_control.requires_token",
                                          "node-control task requires --rpc-token configured on meshd");
            body = task_body;
            body_len = strlen(task_body);
            status = 501;
            status_text = "Not Implemented";
            return meshd_send_http_response(client_socket, status, status_text, body, body_len);
        }
        is_admin_auth = meshd_check_token(server, request_text);
        if (is_node_auth && server->token[0] == '\0') {
            /* Explicit node token present even when admin token is unset -> enforce node scope. */
            is_admin_auth = 0;
        }
        if (!is_admin_auth && !is_node_auth) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "auth.unauthorized",
                                          "missing/invalid X-Meshd-Token");
            body = task_body;
            body_len = strlen(task_body);
            status = 401;
            status_text = "Unauthorized";
            return meshd_send_http_response(client_socket, status, status_text, body, body_len);
        }

        if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/netmap") == 0) {
            char *nm_buf;
            size_t nm_len = 0u;
            if (!g_netmap_registry) {
                const char *err = "{\"error\":\"control_plane_unavailable\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            nm_buf = (char *)calloc(1u, 65536u);
            if (!nm_buf) {
                const char *err = "{\"error\":\"oom\"}";
                return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                                err, strlen(err));
            }
            if (mesh_netmap_registry_export_json(g_netmap_registry, nm_buf, 65536u,
                                                 &nm_len) != MESH_NETMAP_OK) {
                free(nm_buf);
                const char *err = "{\"error\":\"netmap_export_failed\"}";
                return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                                err, strlen(err));
            }
            {
                int send_rc = meshd_send_http_response(client_socket, 200, "OK", nm_buf, nm_len);
                free(nm_buf);
                return send_rc;
            }
        }

        if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/dns/self") == 0) {
            json_value_t *doc = NULL;
            const char *req_name = NULL;
            const char *req_ip = NULL;
            char norm_label[128] = {0};
            char target_ip[32] = {0};
            uint64_t serial = 0u;

            if (!g_dns_service ||
                mesh_dns_service_role(g_dns_service) != MESH_NODE_DNS_ROLE_PRIMARY) {
                const char *err = "{\"ok\":false,\"error\":\"dns_primary_unavailable\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            if (request->body_size == 0u ||
                !(doc = json_parse((const char *)request->body, request->body_size)) ||
                json_type(doc) != JSON_OBJECT) {
                if (doc) json_free(doc);
                const char *err = "{\"ok\":false,\"error\":\"invalid_json\"}";
                return meshd_send_http_response(client_socket, 400, "Bad Request",
                                                err, strlen(err));
            }
            req_name = json_get_string(doc, "name");
            req_ip = json_get_string(doc, "virtual_ip");
            if (!req_name || !req_name[0]) {
                json_free(doc);
                const char *err = "{\"ok\":false,\"error\":\"missing_name\"}";
                return meshd_send_http_response(client_socket, 400, "Bad Request",
                                                err, strlen(err));
            }
            if (!is_admin_auth) {
                mesh_netmap_node_v1_t caller;
                int arc = mesh_netmap_registry_authorize_dns(
                    g_netmap_registry, node_claims.node_id_hex, req_name, req_ip,
                    norm_label, sizeof(norm_label));
                if (arc != MESH_NETMAP_OK ||
                    mesh_netmap_registry_find_by_ed25519(
                        g_netmap_registry, node_claims.node_id_hex, &caller) !=
                        MESH_NETMAP_OK) {
                    json_free(doc);
                    const char *err = "{\"ok\":false,\"error\":\"forbidden_dns_scope\"}";
                    return meshd_send_http_response(client_socket, 403, "Forbidden",
                                                    err, strlen(err));
                }
                snprintf(target_ip, sizeof(target_ip), "%s", caller.virtual_ip);
            } else {
                snprintf(norm_label, sizeof(norm_label), "%s", req_name);
                snprintf(target_ip, sizeof(target_ip), "%s",
                         (req_ip && req_ip[0]) ? req_ip : g_config.virtual_ip);
            }
            json_free(doc);
            if (mesh_dns_service_set_record(g_dns_service, norm_label, target_ip,
                                            &serial) != MESH_DNS_SERVICE_OK) {
                const char *err = "{\"ok\":false,\"error\":\"dns_set_failed\"}";
                return meshd_send_http_response(client_socket, 422, "Unprocessable Entity",
                                                err, strlen(err));
            }
            {
                char resp[512];
                size_t rpos = 0u;
                char num[64];
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, "{\"ok\":true,\"name\":");
                meshd_buf_append_json_str(resp, sizeof(resp), &rpos, norm_label);
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"virtual_ip\":");
                meshd_buf_append_json_str(resp, sizeof(resp), &rpos, target_ip);
                snprintf(num, sizeof(num), ",\"serial\":%llu}", (unsigned long long)serial);
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, num);
                return meshd_send_http_response(client_socket, 200, "OK", resp, rpos);
            }
        }

        if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/auth-keys") == 0) {
            char buf[8192];
            size_t len;
            if (!g_netmap_registry) {
                const char *err = "{\"error\":\"control_plane_unavailable\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            len = mesh_netmap_registry_authkeys_json(g_netmap_registry, buf, sizeof(buf));
            return meshd_send_http_response(client_socket, 200, "OK", buf, len);
        }

        if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/auth-keys") == 0) {
            json_value_t *doc = NULL;
            int reusable = 0;
            uint32_t max_uses = 1u;
            uint32_t ttl_sec = 3600u;
            const char *suffixes = NULL;
            char kid[24] = {0};
            char secret[MESH_NETMAP_AUTHKEY_MAX_LEN] = {0};
            if (!g_netmap_registry) {
                const char *err = "{\"error\":\"control_plane_unavailable\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            if (request->body_size > 0u) {
                doc = json_parse((const char *)request->body, request->body_size);
                if (doc && json_type(doc) == JSON_OBJECT) {
                    reusable = json_get_bool(doc, "reusable", false) ? 1 : 0;
                    {
                        int mu = json_get_int(doc, "max_uses", 0);
                        int tt = json_get_int(doc, "ttl_seconds", 0);
                        if (mu > 0) max_uses = (uint32_t)mu;
                        if (tt > 0) ttl_sec = (uint32_t)tt;
                    }
                    suffixes = json_get_string(doc, "allowed_dns_suffixes");
                }
            }
            if (mesh_netmap_registry_create_authkey(
                    g_netmap_registry, reusable, max_uses, ttl_sec, suffixes, 0u,
                    kid, sizeof(kid), secret, sizeof(secret)) != MESH_NETMAP_OK) {
                if (doc) json_free(doc);
                const char *err = "{\"error\":\"auth_key_create_failed\"}";
                return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                                err, strlen(err));
            }
            if (doc) json_free(doc);
            {
                char resp[512];
                size_t rpos = 0u;
                char num[128];
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, "{\"id\":");
                meshd_buf_append_json_str(resp, sizeof(resp), &rpos, kid);
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"auth_key\":");
                meshd_buf_append_json_str(resp, sizeof(resp), &rpos, secret);
                snprintf(num, sizeof(num), ",\"reusable\":%s,\"ttl_seconds\":%u}",
                         reusable ? "true" : "false", (unsigned)ttl_sec);
                meshd_buf_append_raw(resp, sizeof(resp), &rpos, num);
                mesh_mgmt_crypto_wipe(secret, sizeof(secret));
                {
                    int send_rc = meshd_send_http_response(client_socket, 200, "OK", resp, rpos);
                    mesh_mgmt_crypto_wipe(resp, sizeof(resp));
                    return send_rc;
                }
            }
        }

        if (strcmp(method, "DELETE") == 0 &&
            strncmp(path, "/v1/auth-keys/", 14u) == 0) {
            const char *kid = path + 14u;
            if (!g_netmap_registry) {
                const char *err = "{\"error\":\"control_plane_unavailable\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            if (mesh_netmap_registry_revoke_authkey(g_netmap_registry, kid) ==
                MESH_NETMAP_OK) {
                const char *ok = "{\"ok\":true}";
                return meshd_send_http_response(client_socket, 200, "OK", ok, strlen(ok));
            }
            {
                const char *err = "{\"ok\":false,\"error\":\"not_found\"}";
                return meshd_send_http_response(client_socket, 404, "Not Found",
                                                err, strlen(err));
            }
        }

        if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/issue") == 0 &&
            !is_admin_auth) {
            /* Node-authenticated least-privilege cert issuance: verify CN/SANs/IPs
             * belong strictly to the calling node before delegating to CA. */
            json_value_t *doc = NULL;
            const char *cn = NULL;
            const char *dns_sans[MESH_PKI_MAX_DNS_SANS];
            size_t dns_count = 0u;
            const char *ip_sans[MESH_PKI_MAX_IP_SANS];
            size_t ip_count = 0u;
            int include_client_auth = 0;
            uint32_t ttl_seconds = 0u;
            mesh_pki_bundle_v1_t leaf;
            char ca_pem[MESH_PKI_PEM_MAX_BYTES];
            size_t ca_pem_len = 0u;

            if (!g_pki_authority) {
                const char *err = "{\"error\":\"ca_disabled\"}";
                return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                                err, strlen(err));
            }
            if (request->body_size == 0u ||
                !(doc = json_parse((const char *)request->body, request->body_size)) ||
                json_type(doc) != JSON_OBJECT) {
                if (doc) json_free(doc);
                const char *err = "{\"error\":\"invalid_json\"}";
                return meshd_send_http_response(client_socket, 400, "Bad Request",
                                                err, strlen(err));
            }
            cn = json_get_string(doc, "common_name");
            include_client_auth = json_get_bool(doc, "include_client_auth", false) ? 1 : 0;
            {
                int ttl_i = json_get_int(doc, "ttl_seconds", 0);
                if (ttl_i > 0) ttl_seconds = (uint32_t)ttl_i;
            }
            {
                json_value_t *arr = json_object_get(doc, "dns_names");
                if (arr && json_type(arr) == JSON_ARRAY) {
                    size_t n = json_array_size(arr);
                    for (size_t i = 0u; i < n && dns_count < MESH_PKI_MAX_DNS_SANS; i++) {
                        json_value_t *it = json_array_get(arr, i);
                        const char *s = (it && json_type(it) == JSON_STRING) ? json_string(it) : NULL;
                        if (s && s[0]) dns_sans[dns_count++] = s;
                    }
                }
                arr = json_object_get(doc, "ip_addresses");
                if (arr && json_type(arr) == JSON_ARRAY) {
                    size_t n = json_array_size(arr);
                    for (size_t i = 0u; i < n && ip_count < MESH_PKI_MAX_IP_SANS; i++) {
                        json_value_t *it = json_array_get(arr, i);
                        const char *s = (it && json_type(it) == JSON_STRING) ? json_string(it) : NULL;
                        if (s && s[0]) ip_sans[ip_count++] = s;
                    }
                }
            }
            if (!cn || !cn[0]) {
                json_free(doc);
                const char *err = "{\"error\":\"missing_common_name\"}";
                return meshd_send_http_response(client_socket, 422, "Unprocessable Entity",
                                                err, strlen(err));
            }
            if (mesh_netmap_registry_authorize_cert(
                    g_netmap_registry, node_claims.node_id_hex, cn, dns_sans,
                    dns_count, ip_sans, ip_count) != MESH_NETMAP_OK) {
                json_free(doc);
                const char *err = "{\"error\":\"forbidden_cert_scope\"}";
                return meshd_send_http_response(client_socket, 403, "Forbidden",
                                                err, strlen(err));
            }
            memset(&leaf, 0, sizeof(leaf));
            if (mesh_pki_authority_issue(g_pki_authority, cn, dns_sans, dns_count,
                                         ip_sans, ip_count, include_client_auth,
                                         ttl_seconds, &leaf) != MESH_PKI_OK ||
                mesh_pki_authority_root_pem(g_pki_authority, ca_pem, sizeof(ca_pem),
                                            &ca_pem_len) != MESH_PKI_OK) {
                json_free(doc);
                mesh_pki_bundle_wipe(&leaf);
                const char *err = "{\"error\":\"ca_issue_failed\"}";
                return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                                err, strlen(err));
            }
            json_free(doc);
            {
                size_t pos = 0u;
                char hdr[192];
                snprintf(hdr, sizeof(hdr),
                         "{\"serial\":%llu,\"not_before_ms\":%llu,\"expires_at_ms\":%llu,\"sha256\":",
                         (unsigned long long)leaf.serial,
                         (unsigned long long)leaf.not_before_ms,
                         (unsigned long long)leaf.expires_at_ms);
                meshd_buf_append_raw(task_body, sizeof(task_body), &pos, hdr);
                meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.sha256_hex);
                meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"certificate_pem\":");
                meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.cert_pem);
                meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"private_key_pem\":");
                meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.key_pem);
                meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"ca_certificate_pem\":");
                meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, ca_pem);
                meshd_buf_append_raw(task_body, sizeof(task_body), &pos, "}");
                mesh_pki_bundle_wipe(&leaf);
                {
                    int send_rc = meshd_send_http_response(client_socket, 200, "OK",
                                                           task_body, pos);
                    mesh_mgmt_crypto_wipe(task_body, pos);
                    return send_rc;
                }
            }
        }
    }

    if ((strcmp(method, "POST") == 0 &&
         strcmp(path, "/v1/executions") == 0) ||
        (strcmp(method, "GET") == 0 &&
         strncmp(path, "/v1/executions/", 15u) == 0)) {
        return meshd_handle_execution_http(
            client_socket, request, method, path, task_id, &task_model);
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/health") == 0)) {
        if (meshd_build_health_json(health_body, sizeof(health_body)) == 0) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          1,
                                          health_body,
                                          NULL,
                                          NULL);
            body = task_body;
            body_len = strlen(task_body);
        } else {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "health.unavailable",
                                          "health unavailable");
            body = task_body;
            body_len = strlen(task_body);
            status = 500;
            status_text = "Internal Server Error";
        }
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/status") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/status") == 0)) {
        if (meshd_build_status_json(status_body, sizeof(status_body)) == 0) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          1,
                                          status_body,
                                          NULL,
                                          NULL);
            body = task_body;
            body_len = strlen(task_body);
        } else {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "status.unavailable",
                                          "status unavailable");
            body = task_body;
            body_len = strlen(task_body);
            status = 500;
            status_text = "Internal Server Error";
        }
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/ping") == 0) {
        meshd_build_task_response_json(task_body,
                                      sizeof(task_body),
                                      task_id,
                                      &task_model,
                                      1,
                                      "{\"pong\":\"meshd\"}",
                                      NULL,
                                      NULL);
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "GET") == 0 &&
        meshd_parse_node_resolve_path(path, NULL) == 0) {
        meshd_service_resolve_result_t resolve_result =
            meshd_resolve_node_service_json(server,
                                            path,
                                            resolve_body,
                                            sizeof(resolve_body));
        if (resolve_result == MESHD_SERVICE_RESOLVE_OK) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          1,
                                          resolve_body,
                                          NULL,
                                          NULL);
        } else if (resolve_result == MESHD_SERVICE_RESOLVE_NOT_FOUND) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "service.resolve.not_found",
                                          "verified RPC service record not found");
            status = 404;
            status_text = "Not Found";
        } else if (resolve_result == MESHD_SERVICE_RESOLVE_UNAVAILABLE) {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "service.resolve.unavailable",
                                          "verified service resolver unavailable");
            status = 503;
            status_text = "Service Unavailable";
        } else {
            meshd_build_task_response_json(task_body,
                                          sizeof(task_body),
                                          task_id,
                                          &task_model,
                                          0,
                                          NULL,
                                          "service.resolve.verification_failed",
                                          "RPC service record verification failed");
            status = 502;
            status_text = "Bad Gateway";
        }
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket,
                                        status,
                                        status_text,
                                        body,
                                        body_len);
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/dns") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/v1/dns") == 0)) {
        char dns_json[8192];
        meshd_build_magic_dns_json(dns_json, sizeof(dns_json));
        if (strcmp(path, "/dns") == 0) {
            return meshd_send_http_response(client_socket, 200, "OK",
                                            dns_json, strlen(dns_json));
        }
        meshd_build_task_response_json(task_body,
                                       sizeof(task_body),
                                       task_id,
                                       &task_model,
                                       1,
                                       dns_json,
                                       NULL,
                                       NULL);
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/dns/reload") == 0) {
        char reload_err[160] = {0};
        if (meshd_reload_magic_dns(reload_err, sizeof(reload_err)) == 0) {
            char dns_json[8192];
            meshd_build_magic_dns_json(dns_json, sizeof(dns_json));
            meshd_build_task_response_json(task_body,
                                           sizeof(task_body),
                                           task_id,
                                           &task_model,
                                           1,
                                           dns_json,
                                           NULL,
                                           NULL);
        } else {
            meshd_build_task_response_json(task_body,
                                           sizeof(task_body),
                                           task_id,
                                           &task_model,
                                           0,
                                           NULL,
                                           "dns.reload.failed",
                                           reload_err[0] ? reload_err : "dns reload failed");
            status = 400;
            status_text = "Bad Request";
        }
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/exit-node") == 0) {
        char exit_json[2048] = {0};
        meshd_build_exit_node_json(exit_json, sizeof(exit_json));
        meshd_build_task_response_json(task_body, sizeof(task_body), task_id,
                                       &task_model, 1, exit_json, NULL, NULL);
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, 200, "OK", body, body_len);
    }

    if ((strcmp(method, "POST") == 0 || strcmp(method, "DELETE") == 0) &&
        strcmp(path, "/v1/exit-node") == 0) {
        char target[160] = {0};
        char exit_err[160] = {0};
        if (strcmp(method, "POST") == 0 && request->body_size > 0u) {
            size_t len = request->body_size < sizeof(target) - 1u
                             ? request->body_size
                             : sizeof(target) - 1u;
            size_t start = 0u;
            memcpy(target, request->body, len);
            target[len] = '\0';
            while (len > 0u && isspace((unsigned char)target[len - 1u])) {
                target[--len] = '\0';
            }
            while (target[start] && isspace((unsigned char)target[start])) {
                start++;
            }
            if (start > 0u) memmove(target, target + start, strlen(target + start) + 1u);
        }
        if (meshd_apply_exit_node(strcmp(method, "DELETE") == 0 ? NULL : target,
                                  exit_err, sizeof(exit_err)) == 0) {
            char exit_json[2048] = {0};
            meshd_build_exit_node_json(exit_json, sizeof(exit_json));
            meshd_build_task_response_json(task_body, sizeof(task_body), task_id,
                                           &task_model, 1, exit_json, NULL, NULL);
        } else {
            meshd_build_task_response_json(task_body, sizeof(task_body), task_id,
                                           &task_model, 0, NULL, "exit_node.invalid",
                                           exit_err[0] ? exit_err : "invalid exit node");
            status = 422;
            status_text = "Unprocessable Entity";
        }
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ca/status") == 0) {
        char ca_json[4096] = {0};
        meshd_build_ca_status_json(ca_json, sizeof(ca_json));
        return meshd_send_http_response(client_socket, 200, "OK", ca_json,
                                        strlen(ca_json));
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/issue") == 0) {
        json_value_t *doc = NULL;
        const char *cn = NULL;
        const char *dns_sans[MESH_PKI_MAX_DNS_SANS];
        size_t dns_count = 0u;
        const char *ip_sans[MESH_PKI_MAX_IP_SANS];
        size_t ip_count = 0u;
        int include_client_auth = 0;
        uint32_t ttl_seconds = 0u;
        mesh_pki_bundle_v1_t leaf;
        char ca_pem[MESH_PKI_PEM_MAX_BYTES];
        size_t ca_pem_len = 0u;

        if (!g_pki_authority) {
            const char *err = "{\"error\":\"ca_disabled\"}";
            return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                            err, strlen(err));
        }
        if (request->body_size == 0u ||
            !(doc = json_parse((const char *)request->body, request->body_size)) ||
            json_type(doc) != JSON_OBJECT) {
            if (doc) json_free(doc);
            const char *err = "{\"error\":\"invalid_json\"}";
            return meshd_send_http_response(client_socket, 400, "Bad Request",
                                            err, strlen(err));
        }
        cn = json_get_string(doc, "common_name");
        include_client_auth = json_get_bool(doc, "include_client_auth", false) ? 1 : 0;
        {
            int ttl_i = json_get_int(doc, "ttl_seconds", 0);
            if (ttl_i > 0) ttl_seconds = (uint32_t)ttl_i;
        }
        {
            json_value_t *arr = json_object_get(doc, "dns_names");
            if (arr && json_type(arr) == JSON_ARRAY) {
                size_t n = json_array_size(arr);
                for (size_t i = 0u; i < n && dns_count < MESH_PKI_MAX_DNS_SANS; i++) {
                    json_value_t *it = json_array_get(arr, i);
                    const char *s = (it && json_type(it) == JSON_STRING) ? json_string(it) : NULL;
                    if (s && s[0]) dns_sans[dns_count++] = s;
                }
            }
            arr = json_object_get(doc, "ip_addresses");
            if (arr && json_type(arr) == JSON_ARRAY) {
                size_t n = json_array_size(arr);
                for (size_t i = 0u; i < n && ip_count < MESH_PKI_MAX_IP_SANS; i++) {
                    json_value_t *it = json_array_get(arr, i);
                    const char *s = (it && json_type(it) == JSON_STRING) ? json_string(it) : NULL;
                    if (s && s[0]) ip_sans[ip_count++] = s;
                }
            }
        }
        if (!cn || !cn[0]) {
            json_free(doc);
            const char *err = "{\"error\":\"missing_common_name\"}";
            return meshd_send_http_response(client_socket, 422, "Unprocessable Entity",
                                            err, strlen(err));
        }
        memset(&leaf, 0, sizeof(leaf));
        if (mesh_pki_authority_issue(g_pki_authority, cn, dns_sans, dns_count,
                                     ip_sans, ip_count, include_client_auth,
                                     ttl_seconds, &leaf) != MESH_PKI_OK ||
            mesh_pki_authority_root_pem(g_pki_authority, ca_pem, sizeof(ca_pem),
                                        &ca_pem_len) != MESH_PKI_OK) {
            json_free(doc);
            mesh_pki_bundle_wipe(&leaf);
            const char *err = "{\"error\":\"ca_issue_failed\"}";
            return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                            err, strlen(err));
        }
        json_free(doc);
        {
            size_t pos = 0u;
            char hdr[192];
            snprintf(hdr, sizeof(hdr),
                     "{\"serial\":%llu,\"not_before_ms\":%llu,\"expires_at_ms\":%llu,\"sha256\":",
                     (unsigned long long)leaf.serial,
                     (unsigned long long)leaf.not_before_ms,
                     (unsigned long long)leaf.expires_at_ms);
            meshd_buf_append_raw(task_body, sizeof(task_body), &pos, hdr);
            meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.sha256_hex);
            meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"certificate_pem\":");
            meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.cert_pem);
            meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"private_key_pem\":");
            meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, leaf.key_pem);
            meshd_buf_append_raw(task_body, sizeof(task_body), &pos, ",\"ca_certificate_pem\":");
            meshd_buf_append_json_str(task_body, sizeof(task_body), &pos, ca_pem);
            meshd_buf_append_raw(task_body, sizeof(task_body), &pos, "}");
            mesh_pki_bundle_wipe(&leaf);
            {
                int send_rc = meshd_send_http_response(client_socket, 200, "OK",
                                                       task_body, pos);
                mesh_mgmt_crypto_wipe(task_body, pos);
                return send_rc;
            }
        }
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/ca/revoke") == 0) {
        json_value_t *doc = NULL;
        uint64_t serial = 0u;
        if (!g_pki_authority) {
            const char *err = "{\"error\":\"ca_disabled\"}";
            return meshd_send_http_response(client_socket, 503, "Service Unavailable",
                                            err, strlen(err));
        }
        if (request->body_size > 0u) {
            doc = json_parse((const char *)request->body, request->body_size);
        }
        if (!doc || json_type(doc) != JSON_OBJECT) {
            if (doc) json_free(doc);
            const char *err = "{\"error\":\"invalid_json\"}";
            return meshd_send_http_response(client_socket, 400, "Bad Request",
                                            err, strlen(err));
        }
        {
            json_value_t *sv = json_object_get(doc, "serial");
            if (sv && json_type(sv) == JSON_NUMBER) {
                size_t nlen = 0u;
                const char *ntxt = json_number_text(sv, &nlen);
                serial = (ntxt && nlen > 0u) ? strtoull(ntxt, NULL, 10)
                                             : (uint64_t)json_number(sv);
            }
        }
        json_free(doc);
        if (serial == 0u ||
            mesh_pki_authority_revoke(g_pki_authority, serial) != MESH_PKI_OK) {
            const char *err = "{\"error\":\"invalid_serial\"}";
            return meshd_send_http_response(client_socket, 422, "Unprocessable Entity",
                                            err, strlen(err));
        }
        {
            char ca_json[4096] = {0};
            meshd_build_ca_status_json(ca_json, sizeof(ca_json));
            return meshd_send_http_response(client_socket, 200, "OK", ca_json,
                                            strlen(ca_json));
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/cluster/overview") == 0) {
        char *overview = (char *)calloc(1u, 65536u);
        if (!overview) {
            const char *err = "{\"error\":\"oom\"}";
            return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                            err, strlen(err));
        }
        {
            size_t len = meshd_build_cluster_overview_json(overview, 65536u);
            int send_rc = meshd_send_http_response(client_socket, 200, "OK",
                                                   overview, len);
            free(overview);
            return send_rc;
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/policy") == 0) {
        char pol_json[8192] = {0};
        meshd_build_policy_json(pol_json, sizeof(pol_json));
        return meshd_send_http_response(client_socket, 200, "OK", pol_json,
                                        strlen(pol_json));
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/services") == 0) {
        char svc_json[16384] = {0};
        meshd_build_services_json(svc_json, sizeof(svc_json));
        return meshd_send_http_response(client_socket, 200, "OK", svc_json,
                                        strlen(svc_json));
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/services") == 0) {
        int rc = meshd_services_upsert_from_json((const char *)request->body,
                                                 request->body_size);
        if (rc == 0) {
            char svc_json[16384] = {0};
            meshd_build_services_json(svc_json, sizeof(svc_json));
            return meshd_send_http_response(client_socket, 200, "OK", svc_json,
                                            strlen(svc_json));
        }
        {
            const char *err = (rc == -2) ? "{\"error\":\"registry_full\"}"
                                         : "{\"error\":\"invalid_service_payload\"}";
            return meshd_send_http_response(client_socket,
                                            rc == -2 ? 507 : 422,
                                            rc == -2 ? "Insufficient Storage"
                                                     : "Unprocessable Entity",
                                            err, strlen(err));
        }
    }

    if (strcmp(method, "DELETE") == 0 && strncmp(path, "/v1/services/", 13u) == 0) {
        const char *id = path + 13u;
        if (meshd_services_remove_by_id(id) == 0) {
            char svc_json[16384] = {0};
            meshd_build_services_json(svc_json, sizeof(svc_json));
            return meshd_send_http_response(client_socket, 200, "OK", svc_json,
                                            strlen(svc_json));
        }
        {
            const char *err = "{\"error\":\"service_not_found\"}";
            return meshd_send_http_response(client_socket, 404, "Not Found",
                                            err, strlen(err));
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/auth/identities") == 0) {
        char *buf = (char *)calloc(1u, 32768u);
        if (!buf) {
            const char *err = "{\"error\":\"oom\"}";
            return meshd_send_http_response(client_socket, 500, "Internal Server Error",
                                            err, strlen(err));
        }
        {
            size_t len = meshd_build_auth_identities_json(buf, 32768u);
            int send_rc = meshd_send_http_response(client_socket, 200, "OK", buf, len);
            free(buf);
            return send_rc;
        }
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/auth/identities") == 0) {
        mesh_auth_claims_v1_t claims;
        int rc = meshd_auth_identities_upsert_from_json(
            (const char *)request->body, request->body_size, &claims);
        if (rc == 0) {
            char resp[512];
            size_t rpos = 0u;
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, "{\"ok\":true,\"node_id\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, claims.node_id_hex);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"node_name\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, claims.node_name);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, ",\"virtual_ip\":");
            meshd_buf_append_json_str(resp, sizeof(resp), &rpos, claims.virtual_ip);
            meshd_buf_append_raw(resp, sizeof(resp), &rpos, "}");
            return meshd_send_http_response(client_socket, 200, "OK", resp, rpos);
        }
        if (rc == -2) {
            const char *err = "{\"ok\":false,\"error\":\"invalid_ed25519_proof\"}";
            return meshd_send_http_response(client_socket, 403, "Forbidden",
                                            err, strlen(err));
        }
        {
            const char *err = "{\"ok\":false,\"error\":\"invalid_identity_payload\"}";
            return meshd_send_http_response(client_socket, 400, "Bad Request",
                                            err, strlen(err));
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/v1/ssh/authorized-keys") == 0) {
        char *buf = (char *)calloc(1u, 32768u);
        if (!buf) {
            const char *err = "oom\n";
            return meshd_send_http_response_typed(client_socket, 500,
                                                  "Internal Server Error",
                                                  "text/plain; charset=utf-8",
                                                  err, strlen(err));
        }
        {
            size_t len = meshd_build_ssh_authorized_keys_text(buf, 32768u);
            int send_rc = meshd_send_http_response_typed(
                client_socket, 200, "OK", "text/plain; charset=utf-8", buf, len);
            free(buf);
            return send_rc;
        }
    }

    if ((strcmp(method, "GET") == 0 && strcmp(path, "/v1/task-model") == 0)) {
        meshd_build_task_response_json(task_body,
                                      sizeof(task_body),
                                      task_id,
                                      &task_model,
                                      1,
                                      "{\"data_plane\":[\"mesh.health.query\",\"mesh.status.snapshot\",\"mesh.dns.query\",\"mesh.exit_node.query\",\"mesh.ping\",\"mesh.task-model\",\"node.resolve\"],"
                                      "\"node_execution\":[\"node.execution.submit\",\"node.execution.query\"],"
                                      "\"node_control\":[\"node.dns.reload\",\"node.exit_node.set\",\"node.exit_node.clear\",\"node.shutdown\"]}",
                                      NULL,
                                      NULL);
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/v1/shutdown") == 0) {
        meshd_request_shutdown();
        meshd_build_task_response_json(task_body,
                                      sizeof(task_body),
                                      task_id,
                                      &task_model,
                                      1,
                                      "{\"action\":\"shutdown\"}",
                                      NULL,
                                      NULL);
        body = task_body;
        body_len = strlen(task_body);
        return meshd_send_http_response(client_socket, status, status_text, body, body_len);
    }

    meshd_build_task_response_json(task_body,
                                  sizeof(task_body),
                                  task_id,
                                  &task_model,
                                  0,
                                  NULL,
                                  "endpoint.unsupported",
                                  "unsupported endpoint");
    body = task_body;
    body_len = strlen(task_body);
    status = 404;
    status_text = "Not Found";
    return meshd_send_http_response(client_socket, status, status_text, body, body_len);
}

/* Non-blocking RPC ingress. The owner loop never waits for a slow client:
 * each accepted connection keeps its own bounded parse state and is advanced
 * with zero-timeout reads on every iteration until it completes, fails, or
 * exceeds MESHD_MGMT_HTTP_READ_TIMEOUT_MS. At most MESHD_MGMT_MAX_PENDING
 * requests are in flight; further connections wait in the kernel backlog. */
typedef struct {
    int in_use;
    meshd_socket_t socket_fd;
    uint64_t deadline_ms;
    meshd_mgmt_http_request_t request;
} meshd_mgmt_pending_t;

static meshd_mgmt_pending_t g_mgmt_pending[MESHD_MGMT_MAX_PENDING];

static int meshd_socket_would_block(void) {
#ifdef _WIN32
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static void meshd_mgmt_pending_release(meshd_mgmt_pending_t *slot) {
    meshd_close_socket(slot->socket_fd);
    slot->socket_fd = MESHD_INVALID_SOCKET;
    slot->in_use = 0;
}

static void meshd_mgmt_pending_close_all(void) {
    for (size_t i = 0u; i < MESHD_MGMT_MAX_PENDING; i++) {
        if (g_mgmt_pending[i].in_use) {
            meshd_mgmt_pending_release(&g_mgmt_pending[i]);
        }
    }
}

static int meshd_mgmt_accept_and_serve(meshd_mgmt_server_t *server) {
    int progressed = 0;
    int rc = 0;

    if (!server || !meshd_socket_is_valid(server->listen_socket)) {
        return 0;
    }

    /* 1. Admit new connections into free slots (listen socket is non-blocking). */
    for (size_t i = 0u; i < MESHD_MGMT_MAX_PENDING; i++) {
        meshd_mgmt_pending_t *slot = &g_mgmt_pending[i];
        struct sockaddr_in client_addr;
#ifdef _WIN32
        int client_addr_len = (int)sizeof(client_addr);
#else
        socklen_t client_addr_len = (socklen_t)sizeof(client_addr);
#endif
        meshd_socket_t client;

        if (slot->in_use) {
            continue;
        }
        client = accept(server->listen_socket, (struct sockaddr *)&client_addr, &client_addr_len);
        if (!meshd_socket_is_valid(client)) {
            break; /* no pending connection (or transient error) */
        }
        if (meshd_socket_set_nonblocking(client) != 0) {
            meshd_close_socket(client);
            continue;
        }
        memset(&slot->request, 0, sizeof(slot->request));
        slot->socket_fd = client;
        slot->deadline_ms = monotonic_ms() + MESHD_MGMT_HTTP_READ_TIMEOUT_MS;
        slot->in_use = 1;
        progressed++;
    }

    /* 2. Advance every in-flight request without blocking. */
    for (size_t i = 0u; i < MESHD_MGMT_MAX_PENDING; i++) {
        meshd_mgmt_pending_t *slot = &g_mgmt_pending[i];
        meshd_mgmt_http_parse_result_t parse_result = MESHD_MGMT_HTTP_NEED_MORE;
        uint8_t recv_buffer[MESHD_MGMT_HTTP_RECV_CHUNK_SIZE];

        if (!slot->in_use) {
            continue;
        }
        for (;;) {
            int read_len = (int)recv(slot->socket_fd, (char *)recv_buffer,
                                     (int)sizeof(recv_buffer), 0);
            if (read_len > 0) {
                progressed++;
                parse_result = meshd_mgmt_http_request_feed(&slot->request, recv_buffer,
                                                            (size_t)read_len);
                if (parse_result != MESHD_MGMT_HTTP_NEED_MORE) {
                    break;
                }
                continue;
            }
            if (read_len < 0 && meshd_socket_would_block()) {
                break; /* nothing more right now */
            }
            parse_result = MESHD_MGMT_HTTP_INVALID; /* peer closed or socket error */
            break;
        }

        if (parse_result == MESHD_MGMT_HTTP_NEED_MORE) {
            if (monotonic_ms() < slot->deadline_ms) {
                continue;
            }
            parse_result = MESHD_MGMT_HTTP_INVALID; /* read deadline exceeded */
        }
        if (parse_result == MESHD_MGMT_HTTP_COMPLETE) {
            if (meshd_mgmt_handle_request(server, slot->socket_fd, &slot->request) != 0) {
                rc = -1;
            }
        } else {
            (void)meshd_mgmt_handle_request(server, slot->socket_fd, NULL);
        }
        meshd_mgmt_pending_release(slot);
        progressed++;
    }
    return rc != 0 ? rc : progressed;
}

static void meshd_json_string(FILE *fp, const char *value) {
    const unsigned char *p = (const unsigned char *)(value ? value : "");

    fputc('"', fp);
    while (*p) {
        switch (*p) {
            case '\\':
                fputs("\\\\", fp);
                break;
            case '"':
                fputs("\\\"", fp);
                break;
            case '\b':
                fputs("\\b", fp);
                break;
            case '\f':
                fputs("\\f", fp);
                break;
            case '\n':
                fputs("\\n", fp);
                break;
            case '\r':
                fputs("\\r", fp);
                break;
            case '\t':
                fputs("\\t", fp);
                break;
            default:
                if (*p < 0x20) {
                    fprintf(fp, "\\u%04x", (unsigned int)*p);
                } else {
                    fputc((int)*p, fp);
                }
                break;
        }
        p++;
    }
    fputc('"', fp);
}

static int meshd_write_atomic_file(const char *path, void (*write_body)(FILE *fp, void *user_data), void *user_data) {
    char temp_path[320];
    FILE *fp = NULL;

    if (!path || path[0] == '\0') {
        return 0;
    }

    snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
    fp = fopen(temp_path, "wb");
    if (!fp) {
        fprintf(stderr, "Failed to open temp status file: %s\n", temp_path);
        return -1;
    }

    write_body(fp, user_data);

    if (fclose(fp) != 0) {
        fprintf(stderr, "Failed to flush temp status file: %s\n", temp_path);
        return -1;
    }

#ifdef _WIN32
    if (!MoveFileExA(temp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fprintf(stderr, "Failed to replace status file: %s\n", path);
        remove(temp_path);
        return -1;
    }
#else
    if (rename(temp_path, path) != 0) {
        fprintf(stderr, "Failed to replace status file: %s\n", path);
        remove(temp_path);
        return -1;
    }
#endif

    return 0;
}

static void meshd_write_pid_file(void) {
    FILE *fp = NULL;

    if (g_config.pid_file[0] == '\0') {
        return;
    }

    fp = fopen(g_config.pid_file, "wb");
    if (!fp) {
        fprintf(stderr, "Failed to open pid file: %s\n", g_config.pid_file);
        return;
    }

#ifdef _WIN32
    fprintf(fp, "%lu\n", (unsigned long)GetCurrentProcessId());
#else
    fprintf(fp, "%ld\n", (long)getpid());
#endif

    fclose(fp);
}

static void meshd_remove_pid_file(void) {
    if (g_config.pid_file[0] != '\0') {
        remove(g_config.pid_file);
    }
}

typedef struct {
    mesh_network_t *mesh;
    tunnel_t *tunnel;
} meshd_status_context_t;

static void meshd_write_dht_json(FILE *fp,
                                 mesh_network_t *mesh,
                                 const mesh_stats_t *mesh_stats,
                                 const char *vip_key,
                                 const char *reverse_key,
                                 int has_reverse_key,
                                 const char *routes_key) {
    char dht_value[1024];
    size_t dht_value_len = 0;

    fprintf(fp, "\"dht\":{\"entry_count\":%u,\"known_entries\":[", mesh_stats->dht_entries);
    fputs("{\"label\":", fp);
    meshd_json_string(fp, "virtual_ip");
    fputs(",\"key\":", fp);
    meshd_json_string(fp, vip_key);
    dht_value_len = sizeof(dht_value);
    if (mesh_get_cached_dht_value(mesh, vip_key, dht_value, &dht_value_len) == MESH_OK) {
        fprintf(fp, ",\"present\":true,\"value\":");
        meshd_json_string(fp, dht_value);
    } else {
        fprintf(fp, ",\"present\":false,\"value\":\"\"");
    }
    fputc('}', fp);

    if (has_reverse_key) {
        fputs(",{\"label\":", fp);
        meshd_json_string(fp, "reverse_peer");
        fputs(",\"key\":", fp);
        meshd_json_string(fp, reverse_key);
        dht_value_len = sizeof(dht_value);
        if (mesh_get_cached_dht_value(mesh, reverse_key, dht_value, &dht_value_len) == MESH_OK) {
            fprintf(fp, ",\"present\":true,\"value\":");
            meshd_json_string(fp, dht_value);
        } else {
            fprintf(fp, ",\"present\":false,\"value\":\"\"");
        }
        fputc('}', fp);
    }

    fputs(",{\"label\":", fp);
    meshd_json_string(fp, "routes");
    fputs(",\"key\":", fp);
    meshd_json_string(fp, routes_key);
    dht_value_len = sizeof(dht_value);
    if (mesh_get_cached_dht_value(mesh, routes_key, dht_value, &dht_value_len) == MESH_OK) {
        fprintf(fp, ",\"present\":true,\"value\":");
        meshd_json_string(fp, dht_value);
    } else {
        fprintf(fp, ",\"present\":false,\"value\":\"\"");
    }
    fputs("}]}", fp);
}

static void meshd_write_health_json(FILE *fp, const mesh_runtime_health_t *mesh_health) {
    fprintf(fp, "\"health\":{\"state\":");
    meshd_json_string(fp, mesh_runtime_health_state_string(mesh_health->state));
    fputs(",\"reason\":", fp);
    meshd_json_string(fp, mesh_runtime_health_reason_string(mesh_health->reason));
    fputs(",\"summary\":", fp);
    meshd_json_string(fp, mesh_runtime_health_summary(mesh_health));
    fputs(",\"path_mode\":", fp);
    meshd_json_string(fp, mesh_path_mode_string(mesh_health->path_mode));
    fprintf(fp, ",\"signals\":{\"bootstrap_configured\":%s,"
                "\"bootstrap_reconnect_pending\":%s,"
                "\"has_direct_peer\":%s,\"has_relay_path\":%s,"
                "\"has_any_path\":%s,\"ice_enabled\":%s,"
                "\"ice_progressing\":%s,\"ice_failed\":%s}}",
            mesh_health->bootstrap_configured ? "true" : "false",
            mesh_health->bootstrap_reconnect_pending ? "true" : "false",
            mesh_health->has_direct_peer ? "true" : "false",
            mesh_health->has_relay_path ? "true" : "false",
            mesh_health->has_any_path ? "true" : "false",
            mesh_health->ice_enabled ? "true" : "false",
            mesh_health->ice_progressing ? "true" : "false",
            mesh_health->ice_failed ? "true" : "false");
}

static void meshd_write_diagnostics_json(FILE *fp, const mesh_diag_info_t *mesh_diag) {
    fprintf(fp, "\"diagnostics\":{\"path_mode\":");
    meshd_json_string(fp, mesh_path_mode_string(mesh_diag->path_mode));
    fprintf(fp, ",\"direct_peer_count\":%u,\"relay_route_count\":%u,"
                "\"connected_relay_route_count\":%u,"
                "\"bootstrap_connect_attempts\":%u,\"bootstrap_retry_rounds\":%u,"
                "\"bootstrap_reconnect_scheduled\":%u,"
                "\"bootstrap_reconnect_pending\":%s,"
                "\"reconnect_poll_count\":%u,"
                "\"direct_connect_attempts\":%u,\"direct_connect_started\":%u,"
                "\"peer_connect_events\":%u,\"peer_disconnect_events\":%u,"
                "\"control_plane_refreshes\":%u,"
                "\"last_reconnect_reason\":",
            mesh_diag->direct_peer_count,
            mesh_diag->relay_route_count,
            mesh_diag->connected_relay_route_count,
            mesh_diag->bootstrap_connect_attempts,
            mesh_diag->bootstrap_retry_rounds,
            mesh_diag->bootstrap_reconnect_scheduled,
            mesh_diag->bootstrap_reconnect_pending ? "true" : "false",
            mesh_diag->reconnect_poll_count,
            mesh_diag->direct_connect_attempts,
            mesh_diag->direct_connect_started,
            mesh_diag->peer_connect_events,
            mesh_diag->peer_disconnect_events,
            mesh_diag->control_plane_refreshes);
    meshd_json_string(fp, mesh_diag->last_reconnect_reason);
    fputs(",\"last_direct_attempt_endpoint\":", fp);
    meshd_json_string(fp, mesh_diag->last_direct_attempt_endpoint);
    fputs(",\"last_active_relay_next_hop\":{\"virtual_ip\":", fp);
    meshd_json_string(fp, mesh_diag->last_active_relay_next_hop_virtual_ip);
    fputs(",\"real_endpoint\":", fp);
    meshd_json_string(fp, mesh_diag->last_active_relay_next_hop_real_ip);
    fputs("},\"ice\":{\"enabled\":", fp);
    fputs(mesh_diag->ice_enabled ? "true" : "false", fp);
    fprintf(fp, ",\"peer_count\":%u,\"connected_peer_count\":%u,"
                "\"auth_tx\":%u,\"auth_rx\":%u,"
                "\"candidate_tx\":%u,\"candidate_rx\":%u,"
                "\"eoc_tx\":%u,\"eoc_rx\":%u,"
                "\"checks_started\":%u,"
                "\"last_check_local_candidates\":%u,"
                "\"last_check_remote_candidates\":%u,"
                "\"last_state\":",
            mesh_diag->ice_peer_count,
            mesh_diag->ice_connected_peer_count,
            mesh_diag->ice_auth_messages_tx,
            mesh_diag->ice_auth_messages_rx,
            mesh_diag->ice_candidate_messages_tx,
            mesh_diag->ice_candidate_messages_rx,
            mesh_diag->ice_end_of_candidates_tx,
            mesh_diag->ice_end_of_candidates_rx,
            mesh_diag->ice_checks_started,
            mesh_diag->ice_last_check_local_candidate_count,
            mesh_diag->ice_last_check_remote_candidate_count);
    meshd_json_string(fp, mesh_diag->last_ice_state);
    fputs(",\"last_selected_local_endpoint\":", fp);
    meshd_json_string(fp, mesh_diag->last_ice_selected_local_endpoint);
    fputs(",\"last_selected_remote_endpoint\":", fp);
    meshd_json_string(fp, mesh_diag->last_ice_selected_remote_endpoint);
    fputc('}', fp);
    fputc('}', fp);
}

static void meshd_write_control_plane_json(FILE *fp,
                                           meshd_status_context_t *ctx,
                                           const mesh_stats_t *mesh_stats,
                                           const mesh_diag_info_t *mesh_diag,
                                           const mesh_runtime_health_t *mesh_health,
                                           int peer_count,
                                           int route_count,
                                           int route_policy_count,
                                           int peer_admission_count,
                                           int peer_identity_admission_count,
                                           unsigned int peer_protocol_major_policy,
                                           const char *vip_key,
                                           const char *reverse_key,
                                           int has_reverse_key,
                                           const char *routes_key) {
    fprintf(fp, "\"control_plane\":{\"summary\":{\"direct_peers\":%d,\"relay_routes\":%d,"
                "\"route_policy\":%d,\"peer_admission\":%d,\"peer_identity_admission\":%d,"
                "\"peer_protocol_major_policy\":%u,\"peer_count\":%u,"
                "\"tx_packets\":%llu,\"rx_packets\":%llu,\"tx_bytes\":%llu,"
                "\"rx_bytes\":%llu,\"dht_entries\":%u},",
            peer_count > 0 ? peer_count : 0,
            route_count > 0 ? route_count : 0,
            route_policy_count > 0 ? route_policy_count : 0,
            peer_admission_count > 0 ? peer_admission_count : 0,
            peer_identity_admission_count > 0 ? peer_identity_admission_count : 0,
            peer_protocol_major_policy,
            mesh_stats->peer_count,
            (unsigned long long)mesh_stats->packets_tx,
            (unsigned long long)mesh_stats->packets_rx,
            (unsigned long long)mesh_stats->bytes_tx,
            (unsigned long long)mesh_stats->bytes_rx,
            mesh_stats->dht_entries);
    meshd_write_dht_json(fp, ctx->mesh, mesh_stats, vip_key, reverse_key, has_reverse_key, routes_key);
    fputc(',', fp);
    meshd_write_health_json(fp, mesh_health);
    fputc(',', fp);
    meshd_write_diagnostics_json(fp, mesh_diag);
    fputc('}', fp);
}

static void meshd_write_network_control_json(FILE *fp) {
    char body[MESHD_NETWORK_CONTROL_JSON_MAX_SIZE];
    if (meshd_build_network_control_json(body, sizeof(body)) != 0) {
        fputs("{\"enabled\":false,\"available\":false}", fp);
    } else {
        fputs(body, fp);
    }
}

static void meshd_write_status_json(FILE *fp, void *user_data) {
    meshd_status_context_t *ctx = (meshd_status_context_t *)user_data;
    mesh_stats_t mesh_stats;
    mesh_diag_info_t mesh_diag;
    mesh_runtime_health_t mesh_health;
    tunnel_stats_t tunnel_stats;
    char node_id[65];
    int peer_count = mesh_get_peer_count(ctx->mesh);
    int route_count = mesh_get_route_count(ctx->mesh);
    int route_policy_count = mesh_get_route_rule_count(ctx->mesh);
    int peer_admission_count = mesh_get_peer_allow_count(ctx->mesh);
    int peer_identity_admission_count = mesh_get_peer_allow_node_id_count(ctx->mesh);
    unsigned int peer_protocol_major_policy = mesh_get_peer_protocol_major(ctx->mesh);
    int i = 0;
    int emitted = 0;
    uint64_t now_ms = meshd_now_ms();
    time_t wall_clock = time(NULL);
    char vip_key[128];
    char reverse_key[128];
    char routes_key[128];
    char security_body[MESHD_SECURITY_JSON_MAX_SIZE] = {0};
    int has_reverse_key = 0;

    memset(&mesh_stats, 0, sizeof(mesh_stats));
    memset(&mesh_diag, 0, sizeof(mesh_diag));
    memset(&mesh_health, 0, sizeof(mesh_health));
    memset(&tunnel_stats, 0, sizeof(tunnel_stats));
    memset(node_id, 0, sizeof(node_id));
    mesh_get_stats(ctx->mesh, &mesh_stats);
    mesh_get_diag_info(ctx->mesh, &mesh_diag);
    mesh_runtime_health_eval(ctx->mesh, g_config.bootstrap_count, &mesh_health);
    tunnel_get_stats(ctx->tunnel, &tunnel_stats);
    if (mesh_get_node_id(ctx->mesh, node_id, sizeof(node_id)) != MESH_OK) {
        node_id[0] = '\0';
    }
    if (meshd_build_security_json(security_body, sizeof(security_body),
                                  ctx->mesh) != 0) {
        snprintf(security_body, sizeof(security_body),
                 "{\"available\":false}");
    }
    snprintf(vip_key, sizeof(vip_key), "mesh:%s:ip:%s",
             g_config.network_id, g_config.virtual_ip);
    snprintf(routes_key, sizeof(routes_key), "mesh:%s:routes:%s",
             g_config.network_id, g_config.virtual_ip);
    if (g_config.advertise_ip[0]) {
        snprintf(reverse_key, sizeof(reverse_key), "mesh:%s:peer:%s:%d",
                 g_config.network_id, g_config.advertise_ip, g_config.listen_port);
        has_reverse_key = 1;
    }

    fprintf(fp, "{\"snapshot_version\":%d,", MESH_SNAPSHOT_VERSION);
    fputs("\"node\":{", fp);
    fputs("\"name\":", fp);
    meshd_json_string(fp, g_config.node_name);
    fputs(",\"network_id\":", fp);
    meshd_json_string(fp, g_config.network_id);
    fputs(",\"virtual_ip\":", fp);
    meshd_json_string(fp, g_config.virtual_ip);
    fprintf(fp, ",\"virtual_prefix\":%u", g_config.virtual_prefix);
    fputs(",\"advertise_ip\":", fp);
    meshd_json_string(fp, g_config.advertise_ip[0] ? g_config.advertise_ip : "");
    fprintf(fp, ",\"identity_configured\":%s",
            (g_config.identity_private_key_file[0] ||
             g_config.identity_secret_hex[0])
                ? "true"
                : "false");
    fputs(",\"node_id\":", fp);
    meshd_json_string(fp, node_id);
    fprintf(fp, ",\"listen_port\":%d", g_config.listen_port);
    fprintf(fp, ",\"protocol_major\":%u,\"protocol_minor\":%u",
            (unsigned int)MESH_PROTOCOL_MAJOR,
            (unsigned int)MESH_PROTOCOL_MINOR);
    fputs(",\"status_file\":", fp);
    meshd_json_string(fp, g_config.status_file);
    fputs(",\"pid_file\":", fp);
    meshd_json_string(fp, g_config.pid_file);
    fputs(",\"bootstrap_peers\":[", fp);
    for (i = 0; i < g_config.bootstrap_count; i++) {
        if (i > 0) {
            fputc(',', fp);
        }
        meshd_json_string(fp, g_config.bootstrap_peers[i]);
    }
    fputs("]}", fp);

    fprintf(fp, ",\"runtime\":{\"running\":%s,\"uptime_ms\":%llu,\"timestamp_epoch\":%lld}",
            g_running ? "true" : "false",
            (unsigned long long)(now_ms - g_started_ms),
            (long long)wall_clock);

    fprintf(fp, ",\"security\":%s", security_body);
    fputs(",\"netmap_sync\":{", fp);
    fprintf(fp, "\"enabled\":%s,\"control_url\":",
            g_netmap_sync.initialized ? "true" : "false");
    meshd_json_string(fp, g_config.control_url);
    fprintf(fp, ",\"applied_generation\":%llu,\"sync_ok\":%llu,\"sync_errors\":%llu,\"hot_dialed_peers\":%llu}",
            (unsigned long long)g_netmap_sync.applied_generation,
            (unsigned long long)g_netmap_sync.sync_ok,
            (unsigned long long)g_netmap_sync.sync_errors,
            (unsigned long long)g_netmap_sync.hot_dialed_peers);
    fputs(",\"network_control\":", fp);
    meshd_write_network_control_json(fp);

    fputs(",\"magic_dns\":{", fp);
    fprintf(fp, "\"enabled\":%s,\"listen\":",
            meshd_socket_is_valid(g_magic_dns_server.socket_fd) ? "true" : "false");
    meshd_json_string(fp, g_magic_dns_server.listen_endpoint);
    fputs(",\"domain\":", fp);
    {
        char live_domain[64] = {0};
        int live_records = g_config.magic_dns_record_count;
        if (g_mesh) {
            (void)mesh_get_magic_dns_domain(g_mesh, live_domain, sizeof(live_domain));
            live_records = mesh_get_magic_dns_count(g_mesh);
        } else {
            snprintf(live_domain, sizeof(live_domain), "%s", g_config.magic_dns_domain);
        }
        meshd_json_string(fp, live_domain);
        fputs(",\"file\":", fp);
        meshd_json_string(fp, g_config.magic_dns_file);
        fprintf(fp, ",\"records\":%d,\"queries\":%llu,\"hits\":%llu,\"nxdomain\":%llu,\"forwarded\":%llu,\"forwarded_hits\":%llu,\"errors\":%llu}",
                live_records,
                (unsigned long long)g_magic_dns_server.queries_total,
                (unsigned long long)g_magic_dns_server.hits_total,
                (unsigned long long)g_magic_dns_server.nxdomain_total,
                (unsigned long long)g_magic_dns_server.forwarded_total,
                (unsigned long long)g_magic_dns_server.forwarded_hits_total,
                (unsigned long long)g_magic_dns_server.errors_total);
    }

    fprintf(fp, ",\"mesh\":{\"direct_peers\":%d,\"relay_routes\":%d,\"route_policy\":%d,"
                "\"peer_admission\":%d,\"peer_identity_admission\":%d,\"peer_protocol_major_policy\":%u,"
                "\"peer_count\":%u,\"tx_packets\":%llu,\"rx_packets\":%llu,"
                "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"dht_entries\":%u}",
            peer_count > 0 ? peer_count : 0,
            route_count > 0 ? route_count : 0,
            route_policy_count > 0 ? route_policy_count : 0,
            peer_admission_count > 0 ? peer_admission_count : 0,
            peer_identity_admission_count > 0 ? peer_identity_admission_count : 0,
            peer_protocol_major_policy,
            mesh_stats.peer_count,
            (unsigned long long)mesh_stats.packets_tx,
            (unsigned long long)mesh_stats.packets_rx,
            (unsigned long long)mesh_stats.bytes_tx,
            (unsigned long long)mesh_stats.bytes_rx,
            mesh_stats.dht_entries);

    fputc(',', fp);
    meshd_write_dht_json(fp, ctx->mesh, &mesh_stats, vip_key, reverse_key, has_reverse_key, routes_key);
    fputc(',', fp);
    meshd_write_health_json(fp, &mesh_health);
    fputc(',', fp);
    meshd_write_diagnostics_json(fp, &mesh_diag);
    fputc(',', fp);
    meshd_write_control_plane_json(fp, ctx, &mesh_stats, &mesh_diag, &mesh_health,
                                   peer_count, route_count, route_policy_count, peer_admission_count,
                                   peer_identity_admission_count, peer_protocol_major_policy,
                                   vip_key, reverse_key, has_reverse_key, routes_key);

    fprintf(fp, ",\"tunnel\":{\"tx_packets\":%llu,\"rx_packets\":%llu,"
                "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tcp_sessions\":%u,"
                "\"udp_sessions\":%u,\"total_sessions\":%u,\"connect_errors\":%u,"
                "\"timeout_errors\":%u,\"protocol_errors\":%u}",
            (unsigned long long)tunnel_stats.packets_tx,
            (unsigned long long)tunnel_stats.packets_rx,
            (unsigned long long)tunnel_stats.bytes_tx,
            (unsigned long long)tunnel_stats.bytes_rx,
            tunnel_stats.tcp_sessions,
            tunnel_stats.udp_sessions,
            tunnel_stats.total_sessions,
            tunnel_stats.connect_errors,
            tunnel_stats.timeout_errors,
            tunnel_stats.protocol_errors);

    fputs(",\"direct_peers\":[", fp);
    for (i = 0; i < peer_count; i++) {
        mesh_peer_info_t info;

        if (mesh_get_peer_info(ctx->mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            fputc(',', fp);
        }
        emitted++;

        fputs("{\"virtual_ip\":", fp);
        meshd_json_string(fp, info.virtual_ip);
        fputs(",\"real_endpoint\":", fp);
        meshd_json_string(fp, info.real_ip);
        fputs(",\"node_id\":", fp);
        meshd_json_string(fp, info.node_id);
        fprintf(fp, ",\"protocol_major\":%u,\"protocol_minor\":%u",
                (unsigned int)info.protocol_major,
                (unsigned int)info.protocol_minor);
        fprintf(fp, ",\"is_connected\":%s,\"tx_bytes\":%llu,\"rx_bytes\":%llu,"
                    "\"last_seen_ms\":%llu}",
                info.is_connected ? "true" : "false",
                (unsigned long long)info.bytes_tx,
                (unsigned long long)info.bytes_rx,
                (unsigned long long)info.last_seen_ms);
    }
    fputc(']', fp);

    emitted = 0;
    fputs(",\"relay_routes\":[", fp);
    for (i = 0; i < route_count; i++) {
        mesh_route_info_t info;

        if (mesh_get_route_info(ctx->mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            fputc(',', fp);
        }
        emitted++;

        fputs("{\"dest_ip\":", fp);
        meshd_json_string(fp, info.dest_ip);
        fputs(",\"dest_real_endpoint\":", fp);
        meshd_json_string(fp, info.dest_real_ip);
        fputs(",\"next_hop_virtual_ip\":", fp);
        meshd_json_string(fp, info.next_hop_virtual_ip);
        fputs(",\"next_hop_real_endpoint\":", fp);
        meshd_json_string(fp, info.next_hop_real_ip);
        fprintf(fp, ",\"hop_count\":%u,\"is_connected\":%s,\"last_update_ms\":%llu}",
                (unsigned)info.hop_count,
                info.is_connected ? "true" : "false",
                (unsigned long long)info.last_update_ms);
    }
    fputs("],\"route_policy\":[", fp);
    emitted = 0;
    for (i = 0; i < route_policy_count; i++) {
        mesh_route_rule_info_t info;

        if (mesh_get_route_rule_info(ctx->mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            fputc(',', fp);
        }
        emitted++;

        fputs("{\"dest_cidr\":", fp);
        meshd_json_string(fp, info.dest_cidr);
        fputs(",\"next_hop_virtual_ip\":", fp);
        meshd_json_string(fp, info.next_hop_virtual_ip);
        fputs(",\"flags\":[", fp);
        if (info.flags & MESH_ROUTE_RULE_PINNED) {
            meshd_json_string(fp, "pin");
        }
        fputs("]}", fp);
    }
    fputs("],\"peer_admission\":{\"cidrs\":[", fp);
    emitted = 0;
    for (i = 0; i < peer_admission_count; i++) {
        mesh_peer_allow_info_t info;

        if (mesh_get_peer_allow_info(ctx->mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            fputc(',', fp);
        }
        emitted++;

        fputs("{\"cidr\":", fp);
        meshd_json_string(fp, info.cidr);
        fputs("}", fp);
    }
    fputs("],\"node_ids\":[", fp);
    emitted = 0;
    for (i = 0; i < peer_identity_admission_count; i++) {
        mesh_peer_allow_node_info_t info;

        if (mesh_get_peer_allow_node_info(ctx->mesh, i, &info) != MESH_OK) {
            continue;
        }

        if (emitted > 0) {
            fputc(',', fp);
        }
        emitted++;

        fputs("{\"node_id\":", fp);
        meshd_json_string(fp, info.node_id);
        fputs("}", fp);
    }
    fprintf(fp, "],\"protocol_major\":%u}}\n", peer_protocol_major_policy);
}

static void meshd_flush_status(void) {
    meshd_status_context_t ctx;

    if (g_config.status_file[0] == '\0' || !g_mesh || !g_tunnel) {
        return;
    }

    ctx.mesh = g_mesh;
    ctx.tunnel = g_tunnel;
    meshd_write_atomic_file(g_config.status_file, meshd_write_status_json, &ctx);
}

static void meshd_log_peer_connected(mesh_peer_t *peer, void *user_data) {
    mesh_peer_info_t info;
    (void)user_data;

    if (mesh_get_peer_handle_info(peer, &info) == MESH_OK) {
        TLOG_INFOF("mesh peer connected: {} ({})", info.virtual_ip, info.real_ip);
    } else {
        TLOG_INFO("mesh peer connected");
    }
}

static void meshd_log_peer_disconnected(mesh_peer_t *peer, void *user_data) {
    mesh_peer_info_t info;
    (void)user_data;

    if (mesh_get_peer_handle_info(peer, &info) == MESH_OK) {
        TLOG_INFOF("mesh peer disconnected: {} ({})", info.virtual_ip, info.real_ip);
    } else {
        TLOG_INFO("mesh peer disconnected");
    }
}

static void meshd_on_mesh_packet(const uint8_t *data, size_t len, void *user_data) {
    tunnel_t *tunnel = (tunnel_t *)user_data;
    int ret = tunnel_write_packet(tunnel, data, len);

    if (ret != TUNNEL_OK) {
        TLOG_ERRORF("failed to write packet to tunnel: {}", tunnel_error_string(ret));
    }
}

static void meshd_on_tun_packet(tunnel_t *tunnel, int direction,
                                const uint8_t *data, size_t len,
                                void *user_data) {
    mesh_network_t *mesh = (mesh_network_t *)user_data;
    (void)tunnel;

    if (direction == 0) {
        mesh_send_packet(mesh, data, len);
    }
}

#ifdef _WIN32
static BOOL WINAPI meshd_console_handler(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT || signal == CTRL_CLOSE_EVENT) {
        meshd_request_shutdown();
        return TRUE;
    }
    return FALSE;
}
#else
static void meshd_signal_handler(int sig) {
    if (sig == SIGHUP) {
        meshd_request_status_flush();
        return;
    }

    meshd_request_shutdown();
}
#endif

static void meshd_init_signals(void) {
#ifdef _WIN32
    SetConsoleCtrlHandler(meshd_console_handler, TRUE);
#else
    signal(SIGINT, meshd_signal_handler);
    signal(SIGTERM, meshd_signal_handler);
    signal(SIGHUP, meshd_signal_handler);
#endif
}

static void meshd_init_logger(void) {
    tlog_config_t log_config = {0};
    console_sink_opts_t console_opts = {0};
    tlog_t *logger = NULL;

    log_config.min_level = SALTS_LOG_LEVEL_INFO;
    log_config.buffer_size = 64 * 1024;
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

static void meshd_usage(const char *argv0) {
    printf("Usage:\n");
    printf("  %s doctor -c <mesh.yaml>\n", argv0);
    printf("  %s run -c <mesh.yaml> [--status-file <path>] [--pid-file <path>] [--status-interval-ms <n>]\n",
           argv0);
    printf("             [--rpc-listen <ip:port>] [--rpc-token <token>]\n");
    printf("             [--magic-dns-listen <ip:port>] [--magic-dns-file <dns.yaml>]\n");
    printf("             [--network-control] [--network-control-port <port>]\n");
}

static void meshd_doctor_result(const char *label, int ok, const char *detail) {
    printf("[%s] %s", ok ? "OK" : "FAIL", label);
    if (detail && detail[0] != '\0') {
        printf(": %s", detail);
    }
    printf("\n");
}

static int meshd_doctor_check_path_writable(const char *label, const char *path) {
    char temp_path[512];
    FILE *fp = NULL;

    if (!path || path[0] == '\0') {
        meshd_doctor_result(label, 1, "not configured");
        return 1;
    }

    snprintf(temp_path, sizeof(temp_path), "%s.doctor.tmp", path);
    fp = fopen(temp_path, "wb");
    if (!fp) {
        char detail[256];
        snprintf(detail, sizeof(detail), "cannot create %s (%s)", temp_path, strerror(errno));
        meshd_doctor_result(label, 0, detail);
        return 0;
    }

    fclose(fp);
    remove(temp_path);
    meshd_doctor_result(label, 1, path);
    return 1;
}

static int meshd_doctor_check_listen_port(int port) {
    int ok = 0;
    char detail[128];
#ifdef _WIN32
    SOCKET fd = INVALID_SOCKET;
    struct sockaddr_in addr;
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        meshd_doctor_result("listen_port", 0, "WSAStartup failed");
        return 0;
    }
#else
    int fd = -1;
    struct sockaddr_in addr;
#endif

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    fd = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET) {
        meshd_doctor_result("listen_port", 0, "socket create failed");
        WSACleanup();
        return 0;
    }
#else
    if (fd < 0) {
        meshd_doctor_result("listen_port", 0, "socket create failed");
        return 0;
    }
#endif

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        snprintf(detail, sizeof(detail), "0.0.0.0:%d available", port);
        ok = 1;
    } else {
#ifdef _WIN32
        snprintf(detail, sizeof(detail), "0.0.0.0:%d unavailable (winsock=%d)", port, WSAGetLastError());
#else
        snprintf(detail, sizeof(detail), "0.0.0.0:%d unavailable (%s)", port, strerror(errno));
#endif
    }

#ifdef _WIN32
    closesocket(fd);
    WSACleanup();
#else
    close(fd);
#endif

    meshd_doctor_result("listen_port", ok, detail);
    return ok;
}

static int meshd_doctor_set_nonblocking(
#ifdef _WIN32
    SOCKET fd
#else
    int fd
#endif
) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

static int meshd_doctor_check_bootstrap_peer(const char *endpoint) {
    char label[160];
    char ip[64];
    int port = 0;
    char detail[160];
    int ok = 0;
#ifdef _WIN32
    SOCKET fd = INVALID_SOCKET;
    struct timeval timeout = {1, 0};
    fd_set write_set;
    fd_set error_set;
    int so_error = 0;
    int so_error_len = (int)sizeof(so_error);
    WSADATA wsa_data;

    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        snprintf(label, sizeof(label), "bootstrap[%s]", endpoint);
        meshd_doctor_result(label, 0, "WSAStartup failed");
        return 0;
    }
#else
    int fd = -1;
    struct timeval timeout = {1, 0};
    fd_set write_set;
    fd_set error_set;
    int so_error = 0;
    socklen_t so_error_len = (socklen_t)sizeof(so_error);
#endif
    struct sockaddr_in addr;

    snprintf(label, sizeof(label), "bootstrap[%s]", endpoint);
    if (!mesh_node_parse_bootstrap_endpoint(endpoint, ip, sizeof(ip), &port)) {
        meshd_doctor_result(label, 0, "invalid endpoint");
        return 0;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        int resolved = 0;

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(ip, NULL, &hints, &res) == 0 && res) {
            for (struct addrinfo *it = res; it; it = it->ai_next) {
                if (it->ai_family == AF_INET) {
                    addr.sin_addr =
                        ((const struct sockaddr_in *)it->ai_addr)->sin_addr;
                    resolved = 1;
                    break;
                }
            }
            freeaddrinfo(res);
        }
        if (!resolved) {
            meshd_doctor_result(label, 0, "failed to resolve IPv4 address");
#ifdef _WIN32
            WSACleanup();
#endif
            return 0;
        }
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET) {
        meshd_doctor_result(label, 0, "socket create failed");
        WSACleanup();
        return 0;
    }
#else
    if (fd < 0) {
        meshd_doctor_result(label, 0, "socket create failed");
        return 0;
    }
#endif

    if (meshd_doctor_set_nonblocking(fd) != 0) {
        meshd_doctor_result(label, 0, "failed to set nonblocking");
        goto cleanup;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        snprintf(detail, sizeof(detail), "%s:%d reachable", ip, port);
        meshd_doctor_result(label, 1, detail);
        ok = 1;
        goto cleanup;
    }

#ifdef _WIN32
    if (WSAGetLastError() != WSAEWOULDBLOCK) {
        snprintf(detail, sizeof(detail), "%s:%d connect failed (winsock=%d)", ip, port, WSAGetLastError());
        meshd_doctor_result(label, 0, detail);
        goto cleanup;
    }
#else
    if (errno != EINPROGRESS) {
        snprintf(detail, sizeof(detail), "%s:%d connect failed (%s)", ip, port, strerror(errno));
        meshd_doctor_result(label, 0, detail);
        goto cleanup;
    }
#endif

    FD_ZERO(&write_set);
    FD_ZERO(&error_set);
    FD_SET(fd, &write_set);
    FD_SET(fd, &error_set);
    if (select((int)fd + 1, NULL, &write_set, &error_set, &timeout) <= 0) {
        snprintf(detail, sizeof(detail), "%s:%d timed out", ip, port);
        meshd_doctor_result(label, 0, detail);
        goto cleanup;
    }

    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_error, &so_error_len) != 0 || so_error != 0) {
#ifdef _WIN32
        snprintf(detail, sizeof(detail), "%s:%d connect failed (winsock=%d)", ip, port, so_error);
#else
        snprintf(detail, sizeof(detail), "%s:%d connect failed (%s)", ip, port, strerror(so_error));
#endif
        meshd_doctor_result(label, 0, detail);
        goto cleanup;
    }

    snprintf(detail, sizeof(detail), "%s:%d reachable", ip, port);
    meshd_doctor_result(label, 1, detail);
    ok = 1;

cleanup:
#ifdef _WIN32
    if (fd != INVALID_SOCKET) {
        closesocket(fd);
    }
    WSACleanup();
#else
    if (fd >= 0) {
        close(fd);
    }
#endif
    return ok;
}

static int meshd_doctor_check_bootstrap_peers(const mesh_node_config_t *cfg) {
    int ok = 1;

    if (!cfg || cfg->bootstrap_count <= 0) {
        meshd_doctor_result("bootstrap_peers", 1, "not configured");
        return 1;
    }

    for (int i = 0; i < cfg->bootstrap_count; i++) {
        ok &= meshd_doctor_check_bootstrap_peer(cfg->bootstrap_peers[i]);
    }

    return ok;
}

static int meshd_doctor_check_tunnel_access(void) {
#ifdef __linux__
    if (access("/dev/net/tun", R_OK | W_OK) != 0) {
        char detail[128];
        snprintf(detail, sizeof(detail), "/dev/net/tun unavailable (%s)", strerror(errno));
        meshd_doctor_result("tun_access", 0, detail);
        return 0;
    }
    if (geteuid() != 0) {
        meshd_doctor_result("tun_access", 0, "requires root to open /dev/net/tun");
        return 0;
    }
    meshd_doctor_result("tun_access", 1, "/dev/net/tun ready");
    return 1;
#elif defined(_WIN32)
    char path[MAX_PATH];
    DWORD len = SearchPathA(NULL, "wintun.dll", NULL, MAX_PATH, path, NULL);

    if (len == 0 || len >= MAX_PATH) {
        meshd_doctor_result("tun_access", 0, "wintun.dll not found");
        return 0;
    }

    meshd_doctor_result("tun_access", 1, path);
    printf("[NOTE] tun_access: administrator shell is still required to create the adapter\n");
    return 1;
#else
    meshd_doctor_result("tun_access", 1, "platform-specific check not implemented");
    return 1;
#endif
}

static int meshd_apply_tunnel_config(tunnel_config_t *tun_cfg, const mesh_node_config_t *cfg) {
    uint32_t mask = 0;
    char *netmask = NULL;

    mask = cfg->virtual_prefix == 32
         ? 0xffffffffU
         : ((0xffffffffU << (32 - cfg->virtual_prefix)) & 0xffffffffU);

    netmask = (char *)malloc(16);
    if (!netmask) {
        return -1;
    }

    snprintf(netmask, 16, "%u.%u.%u.%u",
             (unsigned)((mask >> 24) & 0xffU),
             (unsigned)((mask >> 16) & 0xffU),
             (unsigned)((mask >> 8) & 0xffU),
             (unsigned)(mask & 0xffU));

    tunnel_config_init(tun_cfg);
    tun_cfg->tun.name = NULL;
    tun_cfg->tun.ipv4_addr = cfg->virtual_ip;
    tun_cfg->tun.ipv4_netmask = netmask;
    tun_cfg->tun.mtu = 1500;
    tun_cfg->mode = TUNNEL_MODE_PACKET;
    tun_cfg->proxy.type = TUNNEL_PROXY_NONE;
    return 0;
}

static void meshd_free_tunnel_config(tunnel_config_t *tun_cfg) {
    free((void *)tun_cfg->tun.ipv4_netmask);
    tun_cfg->tun.ipv4_netmask = NULL;
}

static int meshd_doctor_check_private_key(const char *label,
                                          const char *path) {
    uint8_t private_key[MESHD_PRIVATE_KEY_SIZE];
    meshd_key_file_result_t result =
        meshd_private_key_file_read(path, private_key);

    mesh_mgmt_crypto_wipe(private_key, sizeof(private_key));
    meshd_doctor_result(label, result == MESHD_KEY_FILE_OK,
                        meshd_key_file_result_string(result));
    return result == MESHD_KEY_FILE_OK;
}

static int meshd_run_doctor(const char *config_path) {
    mesh_node_config_t cfg;
    int ok = 1;

    mesh_node_config_init(&cfg);
    if (mesh_node_config_load(&cfg, config_path) != 0) {
        return 1;
    }

    if (mesh_node_config_validate(&cfg) != 0) {
        return 1;
    }

    meshd_doctor_result("config", 1, "parsed and validated");
    if (cfg.identity_private_key_file[0] != '\0') {
        ok &= meshd_doctor_check_private_key(
            "identity_private_key_file", cfg.identity_private_key_file);
    } else {
        meshd_doctor_result(
            "identity_private_key_file", 1,
            cfg.identity_secret_hex[0] ? "inline-dev identity" : "ephemeral identity");
    }
    if (mesh_node_config_management_enabled(&cfg)) {
        ok &= meshd_doctor_check_private_key("mgmt_private_key_file",
                                             cfg.mgmt_private_key_file);
    }
    if (mesh_node_config_network_control_enabled(&cfg)) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
        uint8_t issuer_key[MESH_NETWORK_IDENTITY_SIZE];
        int issuer_ok = meshd_read_hex_file_exact(
            cfg.network_control_membership_issuer_key_file,
            issuer_key, sizeof(issuer_key)) == 0;
        meshd_doctor_result("network_control_membership_issuer_key_file",
                            issuer_ok,
                            issuer_ok ? "exact public key" : "invalid public key file");
        mesh_mgmt_crypto_wipe(issuer_key, sizeof(issuer_key));
        ok &= issuer_ok;
#else
        meshd_doctor_result("network_control", 0,
                            "binary was built without FlowMQ IPC support");
        ok = 0;
#endif
    }
    ok &= meshd_doctor_check_listen_port(cfg.listen_port);
    ok &= meshd_doctor_check_tunnel_access();
    ok &= meshd_doctor_check_bootstrap_peers(&cfg);
    ok &= meshd_doctor_check_path_writable("status_file", cfg.status_file);
    ok &= meshd_doctor_check_path_writable("pid_file", cfg.pid_file);
    mesh_node_config_print(&cfg);
    return ok ? 0 : 1;
}

static int meshd_mesh_create(const mesh_config_t *mesh_cfg) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        meshd_network_control_config_t control_config;
        memset(&control_config, 0, sizeof(control_config));
        control_config.node = &g_config;
        control_config.underlay = mesh_cfg;
        if (meshd_decode_hex_exact(g_config.network_control_mesh_id_hex,
                                   control_config.mesh_id,
                                   sizeof(control_config.mesh_id)) != 0 ||
            meshd_decode_hex_exact(g_config.network_control_provider_id_hex,
                                   control_config.provider_id,
                                   sizeof(control_config.provider_id)) != 0 ||
            meshd_decode_hex_exact(
                g_config.network_control_membership_issuer_id_hex,
                control_config.issuer_id,
                sizeof(control_config.issuer_id)) != 0 ||
            meshd_read_hex_file_exact(
                g_config.network_control_membership_issuer_key_file,
                control_config.issuer_public_key,
                sizeof(control_config.issuer_public_key)) != 0 ||
            secure_random(control_config.sender_incarnation,
                                sizeof(control_config.sender_incarnation)) != 0) {
            fprintf(stderr,
                    "Failed to load exact Network control identity material\n");
            mesh_mgmt_crypto_wipe(&control_config, sizeof(control_config));
            return -1;
        }
        if (meshd_network_control_init(&g_network_control,
                                       &control_config) != 0) {
            fprintf(stderr,
                    "Failed to initialize Network control fabric and FlowMQ endpoint\n");
            mesh_mgmt_crypto_wipe(&control_config, sizeof(control_config));
            return -1;
        }
        mesh_mgmt_crypto_wipe(&control_config, sizeof(control_config));
        g_mesh = meshd_network_control_borrow_underlay(&g_network_control);
        return g_mesh ? 0 : -1;
    }
#endif
    g_mesh = mesh_create(mesh_cfg);
    return g_mesh ? 0 : -1;
}

static int meshd_mesh_start(void) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        return meshd_network_control_start(&g_network_control) == 0
                   ? MESH_OK
                   : MESH_ERR_NETWORK;
    }
#endif
    return mesh_start(g_mesh);
}

static int meshd_mesh_poll(int timeout_ms) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        return meshd_network_control_poll(&g_network_control, timeout_ms) == 0
                   ? MESH_OK
                   : MESH_ERR_NETWORK;
    }
#endif
    return mesh_poll(g_mesh, timeout_ms);
}

static int meshd_mesh_stop(void) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        size_t abandoned_operations = 0u;
        int result = meshd_network_control_shutdown(
            &g_network_control, &abandoned_operations);
        if (result > 0) {
            fprintf(stderr,
                    "Network control drain deadline expired; abandoned %zu volatile result(s)\n",
                    abandoned_operations);
        }
        return result;
    }
#endif
    mesh_stop(g_mesh);
    return 0;
}

static void meshd_mesh_destroy(void) {
#ifdef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        meshd_network_control_destroy(&g_network_control);
        g_mesh = NULL;
        return;
    }
#endif
    if (g_mesh) {
        mesh_destroy(g_mesh);
        g_mesh = NULL;
    }
}

static int meshd_run(const char *config_path,
                     const mesh_node_config_t *override_cfg,
                     const char *rpc_listen,
                     const char *rpc_token) {
    mesh_config_t mesh_cfg;
    tunnel_config_t tun_cfg;
    uint8_t transport_private_key[MESHD_PRIVATE_KEY_SIZE];
    int ret = 0;
    uint64_t last_status_ms = 0;

    mesh_node_config_init(&g_config);
    if (mesh_node_config_load(&g_config, config_path) != 0) {
        return 1;
    }
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
    if (meshd_execution_config_load(&g_execution_local_config, config_path) !=
        0) {
        fprintf(stderr, "Invalid node execution configuration\n");
        return 1;
    }
#endif

    if (override_cfg) {
        if (override_cfg->status_file[0] != '\0') {
            strncpy(g_config.status_file, override_cfg->status_file, sizeof(g_config.status_file) - 1);
        }
        if (override_cfg->pid_file[0] != '\0') {
            strncpy(g_config.pid_file, override_cfg->pid_file, sizeof(g_config.pid_file) - 1);
        }
        if (override_cfg->status_interval_ms != 0) {
            g_config.status_interval_ms = override_cfg->status_interval_ms;
        }
        if (override_cfg->network_control_enabled) {
            g_config.network_control_enabled = 1;
        }
        if (override_cfg->network_control_port != 0) {
            g_config.network_control_port =
                override_cfg->network_control_port;
        }
        if (override_cfg->magic_dns_listen[0] != '\0') {
            strncpy(g_config.magic_dns_listen, override_cfg->magic_dns_listen,
                    sizeof(g_config.magic_dns_listen) - 1);
            g_config.magic_dns_listen[sizeof(g_config.magic_dns_listen) - 1] = '\0';
        }
        if (override_cfg->ws_listen[0] != '\0') {
            strncpy(g_config.ws_listen, override_cfg->ws_listen,
                    sizeof(g_config.ws_listen) - 1);
            g_config.ws_listen[sizeof(g_config.ws_listen) - 1] = '\0';
        }
        if (override_cfg->ws_path[0] != '\0') {
            strncpy(g_config.ws_path, override_cfg->ws_path,
                    sizeof(g_config.ws_path) - 1);
            g_config.ws_path[sizeof(g_config.ws_path) - 1] = '\0';
        }
        if (override_cfg->ws_tls_cert_file[0] != '\0') {
            strncpy(g_config.ws_tls_cert_file, override_cfg->ws_tls_cert_file,
                    sizeof(g_config.ws_tls_cert_file) - 1);
            g_config.ws_tls_cert_file[sizeof(g_config.ws_tls_cert_file) - 1] = '\0';
        }
        if (override_cfg->ws_tls_key_file[0] != '\0') {
            strncpy(g_config.ws_tls_key_file, override_cfg->ws_tls_key_file,
                    sizeof(g_config.ws_tls_key_file) - 1);
            g_config.ws_tls_key_file[sizeof(g_config.ws_tls_key_file) - 1] = '\0';
        }
        if (override_cfg->ws_ca_file[0] != '\0') {
            strncpy(g_config.ws_ca_file, override_cfg->ws_ca_file,
                    sizeof(g_config.ws_ca_file) - 1);
            g_config.ws_ca_file[sizeof(g_config.ws_ca_file) - 1] = '\0';
        }
        if (override_cfg->control_url[0] != '\0') {
            strncpy(g_config.control_url, override_cfg->control_url,
                    sizeof(g_config.control_url) - 1);
            g_config.control_url[sizeof(g_config.control_url) - 1] = '\0';
        }
        if (override_cfg->netmap_cache_file[0] != '\0') {
            strncpy(g_config.netmap_cache_file, override_cfg->netmap_cache_file,
                    sizeof(g_config.netmap_cache_file) - 1);
            g_config.netmap_cache_file[sizeof(g_config.netmap_cache_file) - 1] = '\0';
        }
        if (override_cfg->netmap_sync_interval_ms >= 250u) {
            g_config.netmap_sync_interval_ms = override_cfg->netmap_sync_interval_ms;
        }
        if (override_cfg->magic_dns_file[0] != '\0') {
            mesh_dns_zone_config_t zone;
            mesh_dns_zone_config_init(&zone);
            if (mesh_dns_zone_config_load(&zone, override_cfg->magic_dns_file) != 0) {
                fprintf(stderr, "Failed to load --magic-dns-file: %s\n",
                        override_cfg->magic_dns_file);
                return 1;
            }
            snprintf(g_config.magic_dns_file, sizeof(g_config.magic_dns_file),
                     "%s", override_cfg->magic_dns_file);
            if (zone.domain[0] != '\0') {
                snprintf(g_config.magic_dns_domain, sizeof(g_config.magic_dns_domain),
                         "%s", zone.domain);
            }
            g_config.magic_dns_record_count = 0;
            for (int zi = 0; zi < zone.record_count; zi++) {
                snprintf(g_config.magic_dns_name_storage[zi],
                         sizeof(g_config.magic_dns_name_storage[zi]),
                         "%s", zone.name_storage[zi]);
                snprintf(g_config.magic_dns_ip_storage[zi],
                         sizeof(g_config.magic_dns_ip_storage[zi]),
                         "%s", zone.ip_storage[zi]);
                g_config.magic_dns_records[zi].name = g_config.magic_dns_name_storage[zi];
                g_config.magic_dns_records[zi].virtual_ip = g_config.magic_dns_ip_storage[zi];
            }
            g_config.magic_dns_record_count = zone.record_count;
        }
    }

    if (mesh_node_config_validate(&g_config) != 0) {
        return 1;
    }
#ifndef TURBOP2P_ENABLE_FLOWMQ_IPC
    if (mesh_node_config_network_control_enabled(&g_config)) {
        fprintf(stderr,
                "network_control_enabled requires a build with TURBOP2P_ENABLE_FLOWMQ_IPC\n");
        return 1;
    }
#endif

    meshd_init_logger();
    meshd_init_signals();
    g_started_ms = meshd_now_ms();
    memset(&g_mgmt_server, 0, sizeof(g_mgmt_server));
    g_mgmt_server.listen_socket = MESHD_INVALID_SOCKET;
    memset(&g_magic_dns_server, 0, sizeof(g_magic_dns_server));
    g_magic_dns_server.socket_fd = MESHD_INVALID_SOCKET;

    if (tunnel_init() != TUNNEL_OK) {
        fprintf(stderr, "Failed to initialize tunnel\n");
        return 1;
    }

    if (meshd_apply_tunnel_config(&tun_cfg, &g_config) != 0) {
        tunnel_shutdown();
        return 1;
    }

    g_tunnel = tunnel_create(&tun_cfg);
    if (!g_tunnel) {
        fprintf(stderr, "Failed to create tunnel\n");
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }

    memset(transport_private_key, 0, sizeof(transport_private_key));
    mesh_config_init(&mesh_cfg);
    mesh_cfg.virtual_ip = g_config.virtual_ip;
    mesh_cfg.virtual_prefix = (uint8_t)g_config.virtual_prefix;
    mesh_cfg.listen_port = g_config.listen_port;
    mesh_cfg.advertise_ip = g_config.advertise_ip[0] ? g_config.advertise_ip : NULL;
    if (g_config.identity_private_key_file[0] != '\0') {
        meshd_key_file_result_t key_result = meshd_private_key_file_read(
            g_config.identity_private_key_file, transport_private_key);
        if (key_result != MESHD_KEY_FILE_OK) {
            fprintf(stderr, "Failed to load transport private key: %s\n",
                    meshd_key_file_result_string(key_result));
            tunnel_destroy(g_tunnel);
            g_tunnel = NULL;
            meshd_free_tunnel_config(&tun_cfg);
            tunnel_shutdown();
            return 1;
        }
        mesh_cfg.identity_private_key = transport_private_key;
        mesh_cfg.identity_private_key_size = sizeof(transport_private_key);
        memcpy(g_local_identity_seed, transport_private_key, 32u);
        g_local_identity_seed_valid = 1;
        (void)mesh_netmap_derive_keypair_hex(transport_private_key,
                                             g_local_ed25519_id_hex,
                                             g_local_x25519_id_hex);
    } else {
        mesh_cfg.identity_secret_hex =
            g_config.identity_secret_hex[0] ? g_config.identity_secret_hex : NULL;
        if (g_config.identity_secret_hex[0] != '\0') {
            uint8_t seed32[32];
            if (meshd_decode_hex_exact(g_config.identity_secret_hex, seed32,
                                       sizeof(seed32)) == 0) {
                memcpy(g_local_identity_seed, seed32, 32u);
                g_local_identity_seed_valid = 1;
                (void)mesh_netmap_derive_keypair_hex(seed32,
                                                     g_local_ed25519_id_hex,
                                                     g_local_x25519_id_hex);
            }
            mesh_mgmt_crypto_wipe(seed32, sizeof(seed32));
        }
    }
    mesh_cfg.network_id = g_config.network_id;
    mesh_cfg.enable_ice = g_config.ice_enabled;
    mesh_cfg.ice_stun_servers = g_config.stun_servers;
    mesh_cfg.ice_stun_count = g_config.stun_count;
    mesh_cfg.ice_allow_loopback = g_config.ice_allow_loopback;
    if (meshd_ws_prepare_bootstraps() != 0) {
        mesh_mgmt_crypto_wipe(transport_private_key, sizeof(transport_private_key));
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }
    mesh_cfg.bootstrap_peers = g_effective_bootstrap_peers;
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
    mesh_cfg.on_peer_connected = meshd_log_peer_connected;
    mesh_cfg.on_peer_disconnected = meshd_log_peer_disconnected;
    mesh_cfg.on_packet_received = meshd_on_mesh_packet;
    mesh_cfg.user_data = g_tunnel;

    ret = meshd_mesh_create(&mesh_cfg);
    mesh_mgmt_crypto_wipe(transport_private_key,
                          sizeof(transport_private_key));
    if (ret != 0 || !g_mesh) {
        fprintf(stderr, "Failed to create mesh\n");
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }
    if (g_config.stream_enabled &&
        mesh_stream_admission_enable(g_mesh) != MESH_OK) {
        fprintf(stderr, "Failed to enable stream admission\n");
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }
    if (meshd_management_start(g_mesh, &g_config) != 0) {
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }

    tunnel_set_traffic_callback(g_tunnel, meshd_on_tun_packet, g_mesh);

    printf("Starting meshd '%s'\n", g_config.node_name);
    mesh_node_config_print(&g_config);

    ret = tunnel_start(g_tunnel);
    if (ret != TUNNEL_OK) {
        fprintf(stderr, "Failed to start tunnel: %s\n", tunnel_error_string(ret));
        meshd_management_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }

    ret = meshd_mesh_start();
    if (ret != MESH_OK) {
        fprintf(stderr, "Failed to start mesh: %s\n", mesh_error_string((mesh_error_t)ret));
        tunnel_stop(g_tunnel);
        meshd_management_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        meshd_magic_dns_server_stop(&g_magic_dns_server);
    meshd_mgmt_server_stop(&g_mgmt_server);
        return 1;
    }

    if (rpc_listen && rpc_listen[0] != '\0' &&
        meshd_mgmt_server_start(&g_mgmt_server,
                                rpc_listen,
                                rpc_token,
                                g_mesh,
                                g_config.virtual_ip) != 0) {
        tunnel_stop(g_tunnel);
        meshd_management_stop();
        (void)meshd_mesh_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        meshd_magic_dns_server_stop(&g_magic_dns_server);
    meshd_mgmt_server_stop(&g_mgmt_server);
        tunnel_shutdown();
        return 1;
    }
    if (g_management_configured && g_mgmt_server.service_port != 0u) {
        g_mgmt_server.resolve_service = meshd_management_resolve_service;
        g_mgmt_server.resolve_service_context = &g_management_runtime;
        if (meshd_management_publish_rpc_service() != 0) {
            fprintf(stderr, "Failed to publish signed RPC virtual service\n");
            meshd_magic_dns_server_stop(&g_magic_dns_server);
    meshd_mgmt_server_stop(&g_mgmt_server);
            tunnel_stop(g_tunnel);
            meshd_management_stop();
            (void)meshd_mesh_stop();
            meshd_mesh_destroy();
            tunnel_destroy(g_tunnel);
            g_tunnel = NULL;
            meshd_free_tunnel_config(&tun_cfg);
            tunnel_shutdown();
            return 1;
        }
    }

    if (g_config.magic_dns_listen[0] != '\0') {
        if (meshd_magic_dns_server_start(&g_magic_dns_server,
                                         g_config.magic_dns_listen) != 0 ||
            meshd_magic_dns_server_configure_upstreams(&g_magic_dns_server,
                                                       g_config.magic_dns_upstreams,
                                                       (size_t)g_config.magic_dns_upstream_count,
                                                       g_config.virtual_ip,
                                                       g_config.virtual_prefix) != 0) {
            meshd_magic_dns_server_stop(&g_magic_dns_server);
            meshd_mgmt_server_stop(&g_mgmt_server);
            tunnel_stop(g_tunnel);
            meshd_management_stop();
            (void)meshd_mesh_stop();
            meshd_mesh_destroy();
            tunnel_destroy(g_tunnel);
            g_tunnel = NULL;
            meshd_free_tunnel_config(&tun_cfg);
            tunnel_shutdown();
            return 1;
        }
    }

    if (meshd_dns_service_start(rpc_token) != 0) {
        meshd_magic_dns_server_stop(&g_magic_dns_server);
        meshd_mgmt_server_stop(&g_mgmt_server);
        tunnel_stop(g_tunnel);
        meshd_management_stop();
        (void)meshd_mesh_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }

    if (meshd_pki_authority_start() != 0) {
        meshd_dns_service_stop();
        meshd_magic_dns_server_stop(&g_magic_dns_server);
        meshd_mgmt_server_stop(&g_mgmt_server);
        tunnel_stop(g_tunnel);
        meshd_management_stop();
        (void)meshd_mesh_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }
    if (meshd_netmap_start() == 0) {
        meshd_sync_netmap_trust_to_mesh();
    }
    if (meshd_ws_server_start() != 0) {
        meshd_netmap_sync_stop();
        meshd_ws_stop();
        meshd_netmap_stop();
        meshd_pki_authority_stop();
        meshd_dns_service_stop();
        meshd_magic_dns_server_stop(&g_magic_dns_server);
        meshd_mgmt_server_stop(&g_mgmt_server);
        tunnel_stop(g_tunnel);
        meshd_management_stop();
        (void)meshd_mesh_stop();
        meshd_mesh_destroy();
        tunnel_destroy(g_tunnel);
        g_tunnel = NULL;
        meshd_free_tunnel_config(&tun_cfg);
        tunnel_shutdown();
        return 1;
    }

    if (meshd_netmap_sync_start() != 0) {
        fprintf(stderr, "Warning: failed to start runtime netmap auto-sync\n");
    }
    (void)meshd_netmap_sync_apply_pending();

    meshd_write_pid_file();
    meshd_flush_status();
    last_status_ms = meshd_now_ms();

    while (meshd_is_running()) {
        int tun_active = tunnel_poll(g_tunnel, 0);
        int dns_active = 0;
        int rpc_active = 0;

        if (meshd_mesh_poll(0) != MESH_OK) {
            fprintf(stderr, "Mesh owner loop failed\n");
            ret = 1;
            break;
        }
        rpc_active = meshd_mgmt_accept_and_serve(&g_mgmt_server);
        (void)meshd_dns_apply_pending();
        (void)meshd_netmap_sync_apply_pending();
        dns_active = meshd_magic_dns_poll(&g_magic_dns_server, g_mesh);
#ifdef TURBO_P2P_ENABLE_NODE_EXECUTION
        (void)meshd_execution_drain();
#endif

        if (g_management_configured &&
            g_mgmt_server.service_port != 0u &&
            meshd_now_ms() - g_management_last_publish_ms >=
                MESHD_MGMT_SERVICE_PUBLISH_INTERVAL_MS) {
            if (meshd_management_publish_rpc_service() != 0) {
                fprintf(stderr, "Failed to refresh signed RPC virtual service\n");
                g_management_last_publish_ms = meshd_now_ms();
            }
        }

        if (g_config.status_file[0] != '\0' &&
            meshd_now_ms() - last_status_ms >= g_config.status_interval_ms) {
            meshd_flush_status();
            last_status_ms = meshd_now_ms();
        }

#ifndef _WIN32
        if (meshd_take_status_flush_request()) {
            meshd_flush_status();
            last_status_ms = meshd_now_ms();
        }
#endif

        if (tun_active <= 0 && dns_active <= 0 && rpc_active <= 0) {
            meshd_sleep_ms(5);
        }
    }

    meshd_flush_status();
    meshd_remove_pid_file();
    meshd_netmap_sync_stop();
    meshd_ws_stop();
    meshd_netmap_stop();
    meshd_pki_authority_stop();
    meshd_dns_service_stop();
    meshd_magic_dns_server_stop(&g_magic_dns_server);
    meshd_mgmt_server_stop(&g_mgmt_server);
    meshd_management_stop();
    if (meshd_mesh_stop() != 0) {
        ret = 1;
    }
    meshd_mesh_destroy();
    tunnel_stop(g_tunnel);
    tunnel_destroy(g_tunnel);
    g_tunnel = NULL;
    meshd_free_tunnel_config(&tun_cfg);
    tunnel_shutdown();
    return ret == 0 ? 0 : 1;
}

#ifndef MESHD_NO_MAIN
int main(int argc, char **argv) {
    const char *command = NULL;
    const char *config_path = NULL;
    mesh_node_config_t override_cfg;
    const char *rpc_listen = NULL;
    const char *rpc_token = NULL;
    int i = 0;

    if (argc < 4) {
        meshd_usage(argv[0]);
        return 1;
    }

    memset(&override_cfg, 0, sizeof(override_cfg));
    command = argv[1];
    for (i = 2; i < argc; i++) {
        if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            config_path = argv[i + 1];
            i++;
            continue;
        }

        if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            strncpy(override_cfg.status_file, argv[i + 1], sizeof(override_cfg.status_file) - 1);
            i++;
            continue;
        }

        if (strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc) {
            strncpy(override_cfg.pid_file, argv[i + 1], sizeof(override_cfg.pid_file) - 1);
            i++;
            continue;
        }

        if (strcmp(argv[i], "--status-interval-ms") == 0 && i + 1 < argc) {
            override_cfg.status_interval_ms = (unsigned int)strtoul(argv[i + 1], NULL, 10);
            i++;
            continue;
        }

        if (strcmp(argv[i], "--network-control") == 0) {
            override_cfg.network_control_enabled = 1;
            continue;
        }

        if (strcmp(argv[i], "--network-control-port") == 0) {
            char *end = NULL;
            long port;
            if (i + 1 >= argc) {
                fprintf(stderr, "--network-control-port requires a value\n");
                return 1;
            }
            errno = 0;
            port = strtol(argv[i + 1], &end, 10);
            if (errno != 0 || !end || *end != '\0' ||
                port < 1 || port > 65535) {
                fprintf(stderr, "Invalid --network-control-port: %s\n",
                        argv[i + 1]);
                return 1;
            }
            override_cfg.network_control_port = (int)port;
            i++;
            continue;
        }

        if (strcmp(argv[i], "--rpc-listen") == 0 && i + 1 < argc) {
            rpc_listen = argv[i + 1];
            i++;
            continue;
        }

        if (strcmp(argv[i], "--rpc-token") == 0 && i + 1 < argc) {
            rpc_token = argv[i + 1];
            i++;
            continue;
        }

        if (strcmp(argv[i], "--magic-dns-listen") == 0 && i + 1 < argc) {
            strncpy(override_cfg.magic_dns_listen, argv[i + 1],
                    sizeof(override_cfg.magic_dns_listen) - 1);
            override_cfg.magic_dns_listen[sizeof(override_cfg.magic_dns_listen) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--magic-dns-file") == 0 && i + 1 < argc) {
            strncpy(override_cfg.magic_dns_file, argv[i + 1],
                    sizeof(override_cfg.magic_dns_file) - 1);
            override_cfg.magic_dns_file[sizeof(override_cfg.magic_dns_file) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--ws-listen") == 0 && i + 1 < argc) {
            strncpy(override_cfg.ws_listen, argv[i + 1],
                    sizeof(override_cfg.ws_listen) - 1);
            override_cfg.ws_listen[sizeof(override_cfg.ws_listen) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--ws-path") == 0 && i + 1 < argc) {
            strncpy(override_cfg.ws_path, argv[i + 1],
                    sizeof(override_cfg.ws_path) - 1);
            override_cfg.ws_path[sizeof(override_cfg.ws_path) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--ws-tls-cert") == 0 && i + 1 < argc) {
            strncpy(override_cfg.ws_tls_cert_file, argv[i + 1],
                    sizeof(override_cfg.ws_tls_cert_file) - 1);
            override_cfg.ws_tls_cert_file[sizeof(override_cfg.ws_tls_cert_file) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--ws-tls-key") == 0 && i + 1 < argc) {
            strncpy(override_cfg.ws_tls_key_file, argv[i + 1],
                    sizeof(override_cfg.ws_tls_key_file) - 1);
            override_cfg.ws_tls_key_file[sizeof(override_cfg.ws_tls_key_file) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--ws-ca-file") == 0 && i + 1 < argc) {
            strncpy(override_cfg.ws_ca_file, argv[i + 1],
                    sizeof(override_cfg.ws_ca_file) - 1);
            override_cfg.ws_ca_file[sizeof(override_cfg.ws_ca_file) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--control-url") == 0 && i + 1 < argc) {
            strncpy(override_cfg.control_url, argv[i + 1],
                    sizeof(override_cfg.control_url) - 1);
            override_cfg.control_url[sizeof(override_cfg.control_url) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--netmap-cache") == 0 && i + 1 < argc) {
            strncpy(override_cfg.netmap_cache_file, argv[i + 1],
                    sizeof(override_cfg.netmap_cache_file) - 1);
            override_cfg.netmap_cache_file[sizeof(override_cfg.netmap_cache_file) - 1] = '\0';
            i++;
            continue;
        }

        if (strcmp(argv[i], "--netmap-sync-interval-ms") == 0 && i + 1 < argc) {
            override_cfg.netmap_sync_interval_ms =
                (unsigned int)strtoul(argv[i + 1], NULL, 10);
            i++;
            continue;
        }
    }

    if (!config_path) {
        meshd_usage(argv[0]);
        return 1;
    }

    if (strcmp(command, "doctor") == 0) {
        return meshd_run_doctor(config_path);
    }

    if (strcmp(command, "run") == 0) {
        return meshd_run(config_path, &override_cfg, rpc_listen, rpc_token);
    }

    meshd_usage(argv[0]);
    return 1;
}
#endif
