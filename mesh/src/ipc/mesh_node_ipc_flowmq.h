#ifndef MESH_NODE_IPC_FLOWMQ_H
#define MESH_NODE_IPC_FLOWMQ_H

#include "mesh_node_ipc_channel.h"

#include <flowmq.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if !defined(FLOWMQ_TRANSPORT_API_VERSION) || \
    FLOWMQ_TRANSPORT_API_VERSION < 1u || \
    !defined(FLOWMQ_TLS_IDENTITY_MAP_API_VERSION) || \
    FLOWMQ_TLS_IDENTITY_MAP_API_VERSION < 1u
#error "MeshNodeIPC requires FlowMQ transport v1 and TLS identity map v1"
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  MESH_NODE_IPC_FLOWMQ_BIND_V1 = 1,
  MESH_NODE_IPC_FLOWMQ_CONNECT_V1 = 2
} mesh_node_ipc_flowmq_mode_v1_t;

#define MESH_NODE_IPC_FLOWMQ_MAX_FRAME_SIZE_V1 \
  (MESH_NODE_IPC_MAX_FRAME_SIZE_V1 + FLOWMQ_PROTOCOL_MAX_IDENTITY_SIZE)

typedef struct {
  size_t size;
  flowmq_transport_t transport;
  const char *host;
  int port;
  const char *path;
  const char *topic;
  const char *identity;
  const flowmq_tls_server_config_t *tls;
  size_t max_frame_size;
  size_t max_connections;
  uint64_t heartbeat_interval_ms;
  uint64_t heartbeat_timeout_ms;
  flowmq_timeout_config_t timeouts;
} mesh_node_ipc_flowmq_bind_config_v1_t;

typedef struct {
  size_t size;
  flowmq_transport_t transport;
  flowmq_protocol_pattern_t pattern;
  const char *host;
  int port;
  const char *path;
  const char *topic;
  const char *identity;
  const flowmq_tls_client_config_t *tls;
  int verify_peer;
  size_t max_frame_size;
  uint64_t reconnect_initial_ms;
  uint64_t reconnect_max_ms;
  uint64_t heartbeat_interval_ms;
  uint64_t heartbeat_timeout_ms;
  flowmq_timeout_config_t timeouts;
} mesh_node_ipc_flowmq_connect_config_v1_t;

static inline void mesh_node_ipc_flowmq_bind_config_init_v1(
    mesh_node_ipc_flowmq_bind_config_v1_t *config) {
  if (!config) return;
  memset(config, 0, sizeof(*config));
  config->size = sizeof(*config);
}

static inline void mesh_node_ipc_flowmq_connect_config_init_v1(
    mesh_node_ipc_flowmq_connect_config_v1_t *config) {
  if (!config) return;
  memset(config, 0, sizeof(*config));
  config->size = sizeof(*config);
  config->verify_peer = 1;
}

typedef struct {
  mesh_node_ipc_flowmq_mode_v1_t mode;
  const mesh_node_ipc_flowmq_bind_config_v1_t *bind_endpoint;
  const mesh_node_ipc_flowmq_connect_config_v1_t *connect_endpoint;
  /** Exact FMQ HELLO identity expected from the sole peer; copied during init. */
  const char *expected_peer_identity;
  /** Primary canonical peer leaf-certificate SHA-256; copied during init. */
  const char *expected_peer_certificate_sha256;
  /** Optional rotation-overlap certificate SHA-256; copied during init. */
  const char *expected_peer_certificate_sha256_next;
  uint64_t identity_policy_generation;
  mesh_node_ipc_channel_v1_t *inbound;
  mesh_node_ipc_channel_v1_t *outbound;
} mesh_node_ipc_flowmq_config_v1_t;

typedef struct {
  uint8_t started;
  uint8_t stopped;
  uint64_t received;
  uint64_t receive_rejected;
  uint64_t sent;
  uint64_t send_failed;
  size_t send_pending;
  size_t send_pending_bytes;
  size_t send_high_water;
  size_t send_high_water_bytes;
  uint64_t send_rejected_full;
  uint64_t send_completed;
  uint64_t send_admission_failed;
  uint64_t route_generation;
  int last_flow_status;
} mesh_node_ipc_flowmq_stats_v1_t;

typedef struct mesh_node_ipc_flowmq_worker_v1_s
    mesh_node_ipc_flowmq_worker_v1_t;

/** Optional adapter built only with TURBOP2P_ENABLE_FLOWMQ_IPC. */
typedef struct {
  mesh_node_ipc_flowmq_worker_v1_t *worker;
  flowmq_tls_identity_map_t *identity_map;
  mesh_node_ipc_channel_v1_t *inbound;
  mesh_node_ipc_channel_v1_t *outbound;
  char own_identity[FLOWMQ_PROTOCOL_MAX_IDENTITY_SIZE + 1u];
  char expected_peer_identity[FLOWMQ_PROTOCOL_MAX_IDENTITY_SIZE + 1u];
  atomic_uint_fast64_t route_generation;
  atomic_uint_fast64_t received;
  atomic_uint_fast64_t receive_rejected;
  uint64_t send_timeout_ms;
  uint64_t sent;
  uint64_t send_failed;
  int last_flow_status;
  uint8_t mode;
  uint8_t started;
  uint8_t stopped;
  uint8_t initialized;
} mesh_node_ipc_flowmq_v1_t;

/** Validate the mandatory loopback TLS/mTLS ROUTER/DEALER profile. */
mesh_control_result_t mesh_node_ipc_flowmq_profile_validate_v1(
    const mesh_node_ipc_flowmq_config_v1_t *config);

/** Adapter and both channels must be zero-initialized before init. */
mesh_control_result_t mesh_node_ipc_flowmq_init_v1(
    mesh_node_ipc_flowmq_v1_t *adapter,
    const mesh_node_ipc_flowmq_config_v1_t *config);
mesh_control_result_t mesh_node_ipc_flowmq_start_v1(
    mesh_node_ipc_flowmq_v1_t *adapter);

/**
 * Send at most budget copied frames. Timeout leaves one fenced in-flight send;
 * a later pump resolves it before considering another queue head.
 */
mesh_control_result_t mesh_node_ipc_flowmq_pump_send_v1(
    mesh_node_ipc_flowmq_v1_t *adapter, size_t budget, size_t *out_sent);

/** Requires no queued or in-flight outbound frame. */
mesh_control_result_t mesh_node_ipc_flowmq_stop_v1(
    mesh_node_ipc_flowmq_v1_t *adapter);
mesh_control_result_t mesh_node_ipc_flowmq_get_stats_v1(
    const mesh_node_ipc_flowmq_v1_t *adapter,
    mesh_node_ipc_flowmq_stats_v1_t *out_stats);
void mesh_node_ipc_flowmq_destroy_v1(mesh_node_ipc_flowmq_v1_t *adapter);

#ifdef __cplusplus
}
#endif

#endif
