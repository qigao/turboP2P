/**
 * connection.c - Unified connection abstraction implementation
 * Eliminates dual client/conn state with clean polymorphism
 */

#include "connection.h"
#include "p2p_cnet_runtime.h"
#include "../../include/p2p.h"
#include <stdlib.h>

/* =============================================================================
 * Outbound Connection Operations
 * ============================================================================= */

static int outbound_send(void *handle, const void *data, size_t len) {
    return p2p_cnet_stream_send((p2p_cnet_stream_t *)handle, data, len);
}

static void outbound_close(void *handle) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)handle;
    if (stream) {
        p2p_cnet_stream_set_user_data(stream, NULL);
        p2p_cnet_stream_close(stream);
        p2p_cnet_stream_destroy(stream);
    }
}

/* =============================================================================
 * Inbound Connection Operations
 * ============================================================================= */

static int inbound_send(void *handle, const void *data, size_t len) {
    return p2p_cnet_stream_send((p2p_cnet_stream_t *)handle, data, len);
}

static void inbound_close(void *handle) {
    p2p_cnet_stream_t *stream = (p2p_cnet_stream_t *)handle;
    if (stream) {
        p2p_cnet_stream_set_user_data(stream, NULL);
        p2p_cnet_stream_close(stream);
        p2p_cnet_stream_destroy(stream);
    }
}

/* =============================================================================
 * Connection Lifecycle
 * ============================================================================= */

p2p_connection_t *p2p_connection_create_outbound(void *client_handle) {
    if (!client_handle) return NULL;

    p2p_connection_t *conn = (p2p_connection_t *)calloc(1, sizeof(p2p_connection_t));
    if (!conn) return NULL;

    conn->type = P2P_CONN_OUTBOUND;
    conn->ops.handle = client_handle;
    conn->ops.send = outbound_send;
    conn->ops.close = outbound_close;
    conn->is_connected = 1;

    return conn;
}

p2p_connection_t *p2p_connection_create_inbound(void *conn_handle) {
    if (!conn_handle) return NULL;

    p2p_connection_t *conn = (p2p_connection_t *)calloc(1, sizeof(p2p_connection_t));
    if (!conn) return NULL;

    conn->type = P2P_CONN_INBOUND;
    conn->ops.handle = conn_handle;
    conn->ops.send = inbound_send;
    conn->ops.close = inbound_close;
    conn->is_connected = 1;

    return conn;
}

void p2p_connection_destroy(p2p_connection_t *conn) {
    if (!conn) return;
    if (conn->ops.destroy) {
        conn->ops.destroy(conn->ops.handle);
        return;
    }
    p2p_connection_close(conn);
    free(conn);
}

/* =============================================================================
 * Connection Operations
 * ============================================================================= */

int p2p_connection_send(p2p_connection_t *conn, const void *data, size_t len) {
    if (!conn || !conn->is_connected || !conn->ops.send) {
        return P2P_ERR_NETWORK;
    }

    return conn->ops.send(conn->ops.handle, data, len);
}

void p2p_connection_close(p2p_connection_t *conn) {
    if (!conn || !conn->is_connected) return;
    /* Reentrant close must see the closed logical state. */
    conn->is_connected = 0;
    if (conn->ops.close) {
        conn->ops.close(conn->ops.handle);
    }
}
