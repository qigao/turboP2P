#ifndef TURBO_P2P_MESH_CNET_CONN_H
#define TURBO_P2P_MESH_CNET_CONN_H

#include <cnet/cnet.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_CNET_CONN_RECV_QUEUE_CAP 64u
#define MESH_CNET_CONN_MAX_BUFFERED_BYTES (4u * 1024u * 1024u)
#define MESH_CNET_CONN_DEFAULT_TIMEOUT_MS 5000u

typedef struct {
  uint8_t *bytes;
  size_t len;
} mesh_cnet_conn_chunk_v1_t;

/**
 * Single-owner bounded adapter bridging a live CNet connection onto the
 * pull-based transport IO contracts used by mesh management and stream
 * protocols. Borrows @p client and @p connection; never closes or destroys
 * either. All methods must run on @p client's progress owner thread.
 */
typedef struct {
  cnet_client *client;
  cnet_connection connection;
  cnet_connection_state state;
  int terminal_status;
  uint8_t closed;
  uint8_t failed;
  uint8_t overflowed;
  uint8_t receive_demand_inflight;
  uint64_t recv_timeout_ms;
  size_t send_hwm_bytes;
  uint64_t sends_admitted;
  uint64_t sends_completed;
  mesh_cnet_conn_chunk_v1_t queue[MESH_CNET_CONN_RECV_QUEUE_CAP];
  size_t queue_head;
  size_t queue_count;
  size_t buffered_bytes;
} mesh_cnet_conn_v1_t;

void mesh_cnet_conn_init_v1(mesh_cnet_conn_v1_t *conn, cnet_client *client);

/** Build the CNet observer bound to @p conn before connect/accept. */
cnet_observer mesh_cnet_conn_observer_v1(mesh_cnet_conn_v1_t *conn);

/** Attach the connection handle returned by cnet_connect / cnet_listener_accept*. */
void mesh_cnet_conn_attach_v1(mesh_cnet_conn_v1_t *conn,
                              cnet_connection connection);

/** Release any buffered receive chunks without closing the underlying connection. */
void mesh_cnet_conn_destroy_v1(mesh_cnet_conn_v1_t *conn);

/** Drive @p client until @p conn reaches CNET_CONNECTION_CONNECTED or fails. */
int mesh_cnet_conn_wait_connected_v1(mesh_cnet_conn_v1_t *conn,
                                     uint64_t timeout_ms);

/** Export the 32-byte RFC 9266 TLS channel binding for @p conn. */
int mesh_cnet_conn_export_channel_binding_v1(
    mesh_cnet_conn_v1_t *conn,
    uint8_t output[CNET_TLS_CHANNEL_BINDING_BYTES]);

int mesh_cnet_conn_send_v1(mesh_cnet_conn_v1_t *conn, const uint8_t *bytes,
                           size_t len);

/**
 * Receive one heap-owned chunk from @p conn. Returns SALTS_OK with *out_bytes
 * and *out_len populated on data, SALTS_OK with *out_bytes == NULL and
 * *out_len == 0 on clean EOF, SALTS_ETIMEDOUT on timeout, or negative error.
 */
int mesh_cnet_conn_recv_v1(mesh_cnet_conn_v1_t *conn, uint8_t **out_bytes,
                           size_t *out_len);

/**
 * Receive exactly @p need bytes into @p out, preserving any trailing coalesced
 * bytes at the head of @p conn's receive queue for subsequent reads.
 */
int mesh_cnet_conn_recv_exact_v1(mesh_cnet_conn_v1_t *conn, uint8_t *out,
                                 size_t need);

void mesh_cnet_conn_free_recv_v1(uint8_t *bytes);

int mesh_cnet_conn_set_timeout_v1(mesh_cnet_conn_v1_t *conn,
                                  uint64_t timeout_ms);

int mesh_cnet_conn_set_send_hwm_v1(mesh_cnet_conn_v1_t *conn,
                                   size_t hwm_bytes);

#ifdef __cplusplus
}
#endif

#endif
