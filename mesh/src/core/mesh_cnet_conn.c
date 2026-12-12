#include "mesh_cnet_conn.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <memory/buffer.h>

#include <stdlib.h>
#include <string.h>

static uint32_t poll_slice_from_remaining(uint64_t remaining_ms) {
  if (remaining_ms == 0u)
    return 0u;
  return remaining_ms > 20u ? 20u : (uint32_t)remaining_ms;
}

static void conn_on_state(void *user, cnet_connection connection,
                          cnet_connection_state state,
                          const cnet_error *error) {
  mesh_cnet_conn_v1_t *conn = (mesh_cnet_conn_v1_t *)user;

  if (!conn)
    return;
  if (conn->connection.slot == 0u && conn->connection.generation == 0u)
    conn->connection = connection;
  conn->state = state;
  if (state == CNET_CONNECTION_CLOSED) {
    conn->closed = 1u;
  } else if (state == CNET_CONNECTION_FAILED) {
    conn->failed = 1u;
    conn->terminal_status =
        (error && error->status != 0) ? error->status : SALTS_EIO;
  }
}

static void conn_on_receive(void *user, cnet_connection connection,
                            const cnet_receive_view *view) {
  mesh_cnet_conn_v1_t *conn = (mesh_cnet_conn_v1_t *)user;
  uint8_t *copy;
  size_t tail;

  (void)connection;
  if (!conn)
    return;
  conn->receive_demand_inflight = 0u;
  if (!view || !view->data || view->size == 0u)
    return;
  if (conn->overflowed || conn->queue_count >= MESH_CNET_CONN_RECV_QUEUE_CAP ||
      view->size > MESH_CNET_CONN_MAX_BUFFERED_BYTES ||
      conn->buffered_bytes > MESH_CNET_CONN_MAX_BUFFERED_BYTES - view->size) {
    conn->overflowed = 1u;
    conn->failed = 1u;
    conn->terminal_status = SALTS_ENOBUFS;
    return;
  }
  copy = (uint8_t *)malloc(view->size);
  if (!copy) {
    conn->overflowed = 1u;
    conn->failed = 1u;
    conn->terminal_status = SALTS_ENOMEM;
    return;
  }
  memcpy(copy, view->data, view->size);
  tail = (conn->queue_head + conn->queue_count) % MESH_CNET_CONN_RECV_QUEUE_CAP;
  conn->queue[tail].bytes = copy;
  conn->queue[tail].len = view->size;
  conn->queue_count++;
  conn->buffered_bytes += view->size;
}

static void conn_on_send(void *user, cnet_connection connection, size_t size) {
  mesh_cnet_conn_v1_t *conn = (mesh_cnet_conn_v1_t *)user;

  (void)connection;
  (void)size;
  if (!conn)
    return;
  conn->sends_completed++;
}

void mesh_cnet_conn_init_v1(mesh_cnet_conn_v1_t *conn, cnet_client *client) {
  if (!conn)
    return;
  memset(conn, 0, sizeof(*conn));
  conn->client = client;
  conn->recv_timeout_ms = MESH_CNET_CONN_DEFAULT_TIMEOUT_MS;
}

cnet_observer mesh_cnet_conn_observer_v1(mesh_cnet_conn_v1_t *conn) {
  cnet_observer observer;

  memset(&observer, 0, sizeof(observer));
  observer.on_state = conn_on_state;
  observer.on_receive = conn_on_receive;
  observer.on_send = conn_on_send;
  observer.user = conn;
  return observer;
}

void mesh_cnet_conn_attach_v1(mesh_cnet_conn_v1_t *conn,
                              cnet_connection connection) {
  if (!conn)
    return;
  conn->connection = connection;
}

void mesh_cnet_conn_destroy_v1(mesh_cnet_conn_v1_t *conn) {
  size_t i;

  if (!conn)
    return;
  for (i = 0u; i < conn->queue_count; ++i) {
    size_t idx = (conn->queue_head + i) % MESH_CNET_CONN_RECV_QUEUE_CAP;
    free(conn->queue[idx].bytes);
    conn->queue[idx].bytes = NULL;
    conn->queue[idx].len = 0u;
  }
  memset(conn, 0, sizeof(*conn));
}

int mesh_cnet_conn_wait_connected_v1(mesh_cnet_conn_v1_t *conn,
                                     uint64_t timeout_ms) {
  uint64_t deadline;

  if (!conn || !conn->client)
    return SALTS_EINVAL;
  if (conn->state == CNET_CONNECTION_CONNECTED)
    return SALTS_OK;
  if (conn->failed)
    return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
  if (conn->closed)
    return SALTS_ESHUTDOWN;
  deadline = monotonic_ms() + timeout_ms;
  while (conn->state != CNET_CONNECTION_CONNECTED) {
    uint64_t now;
    size_t events = 0u;
    int rc;

    if (conn->failed)
      return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
    if (conn->closed)
      return SALTS_ESHUTDOWN;
    now = monotonic_ms();
    if (now >= deadline)
      return SALTS_ETIMEDOUT;
    rc = cnet_client_poll(conn->client,
                          poll_slice_from_remaining(deadline - now), &events);
    if (rc != SALTS_OK && rc != SALTS_ETIMEDOUT)
      return rc;
  }
  return SALTS_OK;
}

int mesh_cnet_conn_export_channel_binding_v1(
    mesh_cnet_conn_v1_t *conn,
    uint8_t output[CNET_TLS_CHANNEL_BINDING_BYTES]) {
  if (!conn || !conn->client || !output)
    return SALTS_EINVAL;
  return cnet_tls_export_channel_binding(conn->client, conn->connection,
                                         output);
}

int mesh_cnet_conn_send_v1(mesh_cnet_conn_v1_t *conn, const uint8_t *bytes,
                           size_t len) {
  mem_buffer_t *buffer;
  uint64_t target_send;
  uint64_t deadline;
  int rc;

  if (!conn || !conn->client || (!bytes && len > 0u))
    return SALTS_EINVAL;
  if (len == 0u)
    return SALTS_OK;
  if (conn->failed)
    return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
  if (conn->closed)
    return SALTS_ESHUTDOWN;
  if (conn->send_hwm_bytes != 0u && len > conn->send_hwm_bytes)
    return SALTS_ENOBUFS;

  buffer = mem_get_buffer(mem_global(), len);
  if (!buffer)
    return SALTS_ENOMEM;
  memcpy(buffer->data, bytes, len);
  buffer->used = len;
  rc = cnet_send_buffer(conn->client, conn->connection, buffer);
  mem_buffer_release(buffer);
  if (rc != SALTS_OK)
    return rc;

  conn->sends_admitted++;
  target_send = conn->sends_admitted;
  deadline = monotonic_ms() +
             (conn->recv_timeout_ms != 0u ? conn->recv_timeout_ms
                                          : MESH_CNET_CONN_DEFAULT_TIMEOUT_MS);
  while (conn->sends_completed < target_send) {
    uint64_t now;
    size_t events = 0u;

    if (conn->failed)
      return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
    if (conn->closed)
      return SALTS_ESHUTDOWN;
    now = monotonic_ms();
    if (now >= deadline)
      return SALTS_ETIMEDOUT;
    rc = cnet_client_poll(conn->client,
                          poll_slice_from_remaining(deadline - now), &events);
    if (rc != SALTS_OK && rc != SALTS_ETIMEDOUT)
      return rc;
  }
  return SALTS_OK;
}

int mesh_cnet_conn_recv_v1(mesh_cnet_conn_v1_t *conn, uint8_t **out_bytes,
                           size_t *out_len) {
  uint64_t deadline;

  if (out_bytes)
    *out_bytes = NULL;
  if (out_len)
    *out_len = 0u;
  if (!conn || !conn->client || !out_bytes || !out_len)
    return SALTS_EINVAL;

  if (conn->queue_count > 0u) {
    mesh_cnet_conn_chunk_v1_t chunk = conn->queue[conn->queue_head];
    conn->queue[conn->queue_head].bytes = NULL;
    conn->queue[conn->queue_head].len = 0u;
    conn->queue_head = (conn->queue_head + 1u) % MESH_CNET_CONN_RECV_QUEUE_CAP;
    conn->queue_count--;
    conn->buffered_bytes -= chunk.len;
    *out_bytes = chunk.bytes;
    *out_len = chunk.len;
    return SALTS_OK;
  }

  if (conn->failed)
    return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
  if (conn->closed)
    return SALTS_OK; /* Clean EOF: out_bytes == NULL, out_len == 0 */

  if (!conn->receive_demand_inflight) {
    int rc = cnet_receive(conn->client, conn->connection, 1u);
    if (rc != SALTS_OK)
      return rc;
    conn->receive_demand_inflight = 1u;
  }

  deadline = monotonic_ms() +
             (conn->recv_timeout_ms != 0u ? conn->recv_timeout_ms
                                          : MESH_CNET_CONN_DEFAULT_TIMEOUT_MS);
  for (;;) {
    uint64_t now;
    size_t events = 0u;
    int rc;

    if (conn->queue_count > 0u) {
      mesh_cnet_conn_chunk_v1_t chunk = conn->queue[conn->queue_head];
      conn->queue[conn->queue_head].bytes = NULL;
      conn->queue[conn->queue_head].len = 0u;
      conn->queue_head =
          (conn->queue_head + 1u) % MESH_CNET_CONN_RECV_QUEUE_CAP;
      conn->queue_count--;
      conn->buffered_bytes -= chunk.len;
      *out_bytes = chunk.bytes;
      *out_len = chunk.len;
      return SALTS_OK;
    }
    if (conn->failed)
      return conn->terminal_status != 0 ? conn->terminal_status : SALTS_EIO;
    if (conn->closed)
      return SALTS_OK;
    now = monotonic_ms();
    if (now >= deadline)
      return SALTS_ETIMEDOUT;
    rc = cnet_client_poll(conn->client,
                          poll_slice_from_remaining(deadline - now), &events);
    if (rc != SALTS_OK && rc != SALTS_ETIMEDOUT)
      return rc;
  }
}

int mesh_cnet_conn_recv_exact_v1(mesh_cnet_conn_v1_t *conn, uint8_t *out,
                                 size_t need) {
  size_t used = 0u;

  if (!conn || (!out && need > 0u))
    return SALTS_EINVAL;
  while (used < need) {
    uint8_t *chunk = NULL;
    size_t chunk_len = 0u;
    size_t want = need - used;
    int rc = mesh_cnet_conn_recv_v1(conn, &chunk, &chunk_len);

    if (rc != SALTS_OK) {
      free(chunk);
      return rc;
    }
    if (!chunk || chunk_len == 0u) {
      free(chunk);
      return SALTS_EIO;
    }
    if (chunk_len <= want) {
      memcpy(out + used, chunk, chunk_len);
      used += chunk_len;
      free(chunk);
    } else {
      size_t remain = chunk_len - want;
      uint8_t *tail_copy = (uint8_t *)malloc(remain);
      if (!tail_copy || conn->queue_count >= MESH_CNET_CONN_RECV_QUEUE_CAP) {
        free(tail_copy);
        free(chunk);
        return SALTS_ENOMEM;
      }
      memcpy(out + used, chunk, want);
      memcpy(tail_copy, chunk + want, remain);
      free(chunk);
      conn->queue_head = (conn->queue_head + MESH_CNET_CONN_RECV_QUEUE_CAP - 1u) %
                         MESH_CNET_CONN_RECV_QUEUE_CAP;
      conn->queue[conn->queue_head].bytes = tail_copy;
      conn->queue[conn->queue_head].len = remain;
      conn->queue_count++;
      conn->buffered_bytes += remain;
      used += want;
    }
  }
  return SALTS_OK;
}

void mesh_cnet_conn_free_recv_v1(uint8_t *bytes) { free(bytes); }

int mesh_cnet_conn_set_timeout_v1(mesh_cnet_conn_v1_t *conn,
                                  uint64_t timeout_ms) {
  if (!conn || timeout_ms == 0u)
    return SALTS_EINVAL;
  conn->recv_timeout_ms = timeout_ms;
  return SALTS_OK;
}

int mesh_cnet_conn_set_send_hwm_v1(mesh_cnet_conn_v1_t *conn,
                                   size_t hwm_bytes) {
  if (!conn)
    return SALTS_EINVAL;
  conn->send_hwm_bytes = hwm_bytes;
  return SALTS_OK;
}
