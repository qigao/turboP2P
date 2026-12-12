#include "m3_raft_node.h"

#include "m3_namespace_local_store.h"

#include <cnet/cnet.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <memory/buffer.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

static uint64_t raft_node_current_thread_id(void) {
#ifdef _WIN32
  return (uint64_t)GetCurrentThreadId();
#else
  return (uint64_t)(uintptr_t)pthread_self();
#endif
}

/* CNet mTLS + TurboRaft peer handshake/transport node.
 * Single-owner non-blocking progress driven strictly from m3_raft_node_poll(). */

#define M3_RAFT_NODE_SOCKET_TIMEOUT_MS 5000u
#define M3_RAFT_NODE_RAFT_POLL_INTERVAL_MS 50u
#define M3_RAFT_NODE_OUTBOUND_QUEUE_CAPACITY 2048u
#define M3_RAFT_NODE_INITIAL_RETRY_MS 100u
#define M3_RAFT_NODE_MAX_RETRY_MS 2000u
#define M3_RAFT_NODE_MAX_CONN_SLOTS 64u
#define M3_RAFT_NODE_DEFAULT_GROUP_ID UINT64_C(1)

typedef enum {
  M3_CONN_FREE = 0,
  M3_CONN_CONNECTING = 1,
  M3_CONN_HANDSHAKING = 2,
  M3_CONN_ACTIVE = 3,
  M3_CONN_CLOSING = 4
} m3_conn_state_t;

typedef struct {
  tr_raft_message_t message;
} m3_queued_msg_t;

typedef struct m3_raft_conn_slot_s {
  struct m3_raft_node *node;
  cnet_connection conn;
  m3_conn_state_t state;
  int outbound;
  tr_raft_node_id_t peer_node_id; /* expected (outbound) or authenticated (inbound) */
  tr_raft_handshake_exchange_t *exchange;
  tr_raft_transport_session_t *session;
  size_t inflight_sends;
  uint64_t handshake_deadline_ms;
} m3_raft_conn_slot_t;

typedef struct {
  m3_raft_node_peer_config_t config;
  cnet_tls_client tls_client;
  int tls_client_initialized;
  int should_dial;
  m3_raft_conn_slot_t *active_slot;
  m3_raft_conn_slot_t *dial_slot;
  uint64_t next_dial_ms;
  uint64_t retry_delay_ms;

  /* Bounded FIFO ring of deep-copied outbound Raft messages. */
  m3_queued_msg_t *queue;
  size_t queue_head;
  size_t queue_count;
  size_t queue_capacity;
} m3_raft_peer_state_t;

struct m3_raft_node {
  m3_raft_node_config_t config;
  tr_raft_cluster_id_t cluster_id;
  tr_raft_handshake_config_t handshake;

  cnet_client cnet;
  int cnet_initialized;
  cnet_tls_server tls_server;
  int tls_server_initialized;
  cnet_listener listener;
  int listener_initialized;

  m3_raft_peer_state_t peers[M3_RAFT_NODE_MAX_PEERS];
  size_t peer_count;
  m3_raft_conn_slot_t slots[M3_RAFT_NODE_MAX_CONN_SLOTS];

  tr_raft_transport_t transport;
  m3_namespace_local_store_v1_t store;
  m3_gateway_raft_v1_t *raft;
  uint64_t owner_thread_id;
  uint64_t last_raft_poll_ms;
  uint64_t dropped_messages;
  int last_pump_error;
  int stop;
};

static native_io_backend_kind default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void free_heap_bytes(void *data, void *user_data) {
  (void)user_data;
  free(data);
}

static int cnet_send_copied(cnet_client *client, cnet_connection conn,
                            const uint8_t *data, size_t size) {
  uint8_t *copy;
  mem_buffer_t *buf;
  int rc;

  if (!client || !data || size == 0u) {
    return SALTS_EINVAL;
  }
  copy = (uint8_t *)malloc(size);
  if (!copy) {
    return SALTS_ENOMEM;
  }
  memcpy(copy, data, size);
  buf = mem_wrap_external(copy, size, free_heap_bytes, NULL);
  if (!buf) {
    free(copy);
    return SALTS_ENOMEM;
  }
  mem_set_used(buf, size);
  rc = cnet_send_buffer(client, conn, buf);
  mem_buffer_release(buf);
  return rc;
}

static void queued_msg_clear(m3_queued_msg_t *item) {
  if (!item) return;
  memset(&item->message, 0, sizeof(item->message));
}

static int queued_msg_copy(m3_queued_msg_t *dst, const tr_raft_message_t *src) {
  if (!dst || !src || src->entry_count > TR_RAFT_MAX_APPEND_ENTRIES) {
    return SALTS_EINVAL;
  }
  dst->message = *src;
  return SALTS_OK;
}

static m3_raft_peer_state_t *find_peer_by_id(m3_raft_node_t *node,
                                             tr_raft_node_id_t peer_id) {
  for (size_t i = 0u; i < node->peer_count; ++i) {
    if (node->peers[i].config.node_id == peer_id) {
      return &node->peers[i];
    }
  }
  return NULL;
}

static m3_raft_peer_state_t *find_peer_by_sha256(m3_raft_node_t *node,
                                                 const char *sha256_text) {
  if (!sha256_text || sha256_text[0] == '\0') return NULL;
  for (size_t i = 0u; i < node->peer_count; ++i) {
    if (strcmp(node->peers[i].config.certificate_sha256, sha256_text) == 0) {
      return &node->peers[i];
    }
  }
  return NULL;
}

static m3_raft_conn_slot_t *alloc_conn_slot(m3_raft_node_t *node) {
  for (size_t i = 0u; i < M3_RAFT_NODE_MAX_CONN_SLOTS; ++i) {
    if (node->slots[i].state == M3_CONN_FREE) {
      memset(&node->slots[i], 0, sizeof(node->slots[i]));
      node->slots[i].node = node;
      return &node->slots[i];
    }
  }
  return NULL;
}

static void slot_close_connection(m3_raft_conn_slot_t *slot) {
  if (!slot || !slot->node || slot->state == M3_CONN_FREE ||
      slot->state == M3_CONN_CLOSING) {
    return;
  }
  slot->state = M3_CONN_CLOSING;
  (void)cnet_close(&slot->node->cnet, slot->conn);
}

static void slot_release_resources(m3_raft_conn_slot_t *slot) {
  m3_raft_node_t *node = slot->node;
  if (node && slot->peer_node_id != 0u) {
    m3_raft_peer_state_t *peer = find_peer_by_id(node, slot->peer_node_id);
    if (peer) {
      if (peer->active_slot == slot) {
        peer->active_slot = NULL;
      }
      if (peer->dial_slot == slot) {
        peer->dial_slot = NULL;
      }
    }
  }
  if (slot->session) {
    (void)tr_raft_transport_session_destroy(slot->session);
    slot->session = NULL;
  }
  if (slot->exchange) {
    tr_raft_handshake_exchange_destroy(slot->exchange);
    slot->exchange = NULL;
  }
  memset(slot, 0, sizeof(*slot));
}

static void flush_peer_outbound(m3_raft_node_t *node, m3_raft_peer_state_t *peer) {
  if (!node || !peer || !peer->active_slot ||
      peer->active_slot->state != M3_CONN_ACTIVE ||
      !peer->active_slot->session) {
    return;
  }
  m3_raft_conn_slot_t *slot = peer->active_slot;
  while (peer->queue_count > 0u && slot->inflight_sends < 8u &&
         slot->state == M3_CONN_ACTIVE) {
    m3_queued_msg_t *head = &peer->queue[peer->queue_head];
    uint8_t packet[TR_RAFT_TRANSPORT_MAX_PACKET_SIZE];
    size_t packet_size = 0u;
    int rc = tr_raft_transport_encode(slot->session, M3_RAFT_NODE_DEFAULT_GROUP_ID,
                                      &head->message, packet, sizeof(packet),
                                      &packet_size);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    rc = cnet_send_copied(&node->cnet, slot->conn, packet, packet_size);
    if (rc == SALTS_OK) {
      queued_msg_clear(head);
      peer->queue_head = (peer->queue_head + 1u) % peer->queue_capacity;
      peer->queue_count--;
      slot->inflight_sends++;
    } else if (rc == SALTS_EBUSY || rc == SALTS_ENOSPC || rc == SALTS_ENOBUFS) {
      break;
    } else {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
  }
}

static int node_on_payload(void *context,
                           const tr_raft_transport_payload_t *payload) {
  m3_raft_conn_slot_t *slot = (m3_raft_conn_slot_t *)context;
  tr_raft_service_t *service;

  if (!slot || !slot->node || !payload) {
    return SALTS_EINVAL;
  }
  if (payload->kind != TR_RAFT_WIRE_PAYLOAD_RAFT) {
    return SALTS_OK;
  }
  service = m3_gateway_raft_service_v1(slot->node->raft);
  if (!service) {
    return SALTS_EPROTO;
  }
  return tr_raft_service_step(service, &payload->data.raft);
}

static void slot_activate_session(m3_raft_conn_slot_t *slot,
                                  const uint8_t *trailing,
                                  size_t trailing_size) {
  m3_raft_node_t *node = slot->node;
  tr_raft_handshake_result_t hs_result;
  tr_raft_transport_session_config_t sess_cfg;
  m3_raft_peer_state_t *peer;
  int rc;

  memset(&hs_result, 0, sizeof(hs_result));
  rc = tr_raft_handshake_exchange_get_result(slot->exchange, &hs_result);
  if (rc != SALTS_OK || !hs_result.complete) {
    slot_close_connection(slot);
    return;
  }
  peer = find_peer_by_id(node, slot->peer_node_id);
  if (!peer) {
    slot_close_connection(slot);
    return;
  }

  memset(&sess_cfg, 0, sizeof(sess_cfg));
  sess_cfg.cluster_id = node->cluster_id;
  sess_cfg.local_node_id = node->config.node_id;
  sess_cfg.peer_node_id = slot->peer_node_id;
  sess_cfg.first_outbound_message_id = 1u;
  sess_cfg.handshake = &hs_result;
  sess_cfg.on_payload = node_on_payload;
  sess_cfg.payload_context = slot;
  rc = tr_raft_transport_session_create(&sess_cfg, &slot->session);
  if (rc != SALTS_OK) {
    slot_close_connection(slot);
    return;
  }

  tr_raft_handshake_exchange_destroy(slot->exchange);
  slot->exchange = NULL;
  slot->state = M3_CONN_ACTIVE;

  if (peer->active_slot && peer->active_slot != slot) {
    m3_raft_conn_slot_t *old_slot = peer->active_slot;
    peer->active_slot = NULL;
    slot_close_connection(old_slot);
  }
  if (peer->dial_slot == slot) {
    peer->dial_slot = NULL;
  }
  peer->active_slot = slot;
  peer->retry_delay_ms = M3_RAFT_NODE_INITIAL_RETRY_MS;

  if (trailing && trailing_size > 0u) {
    rc = tr_raft_transport_feed(slot->session, trailing, trailing_size);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
  }
  flush_peer_outbound(node, peer);
}

static void slot_on_state(void *user, cnet_connection conn,
                          cnet_connection_state state,
                          const cnet_error *error) {
  m3_raft_conn_slot_t *slot = (m3_raft_conn_slot_t *)user;
  m3_raft_node_t *node;
  char hex_buf[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
  char sha256_text[M3_RAFT_NODE_CERT_SHA256_CAPACITY];
  uint8_t hello_packet[TR_RAFT_HANDSHAKE_PACKET_SIZE];
  size_t hello_size = 0u;
  int rc;

  if (!slot || !slot->node) return;
  node = slot->node;
  slot->conn = conn;

  if (state == CNET_CONNECTION_CONNECTED) {
    if (slot->state == M3_CONN_CLOSING) {
      (void)cnet_close(&node->cnet, conn);
      return;
    }
    memset(hex_buf, 0, sizeof(hex_buf));
    rc = cnet_tls_peer_certificate_sha256(&node->cnet, conn, hex_buf);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    snprintf(sha256_text, sizeof(sha256_text), "sha256:%s", hex_buf);

    if (slot->outbound) {
      m3_raft_peer_state_t *peer = find_peer_by_id(node, slot->peer_node_id);
      if (!peer ||
          strcmp(peer->config.certificate_sha256, sha256_text) != 0) {
        node->last_pump_error = SALTS_EPERM;
        slot_close_connection(slot);
        return;
      }
    } else {
      m3_raft_peer_state_t *peer = find_peer_by_sha256(node, sha256_text);
      if (!peer) {
        node->last_pump_error = SALTS_EPERM;
        slot_close_connection(slot);
        return;
      }
      slot->peer_node_id = peer->config.node_id;
    }

    rc = tr_raft_handshake_exchange_create(&node->handshake, slot->peer_node_id,
                                           &slot->exchange);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    rc = tr_raft_handshake_exchange_start(slot->exchange, hello_packet,
                                          sizeof(hello_packet), &hello_size);
    if (rc != SALTS_OK || hello_size == 0u) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    slot->state = M3_CONN_HANDSHAKING;
    slot->handshake_deadline_ms = monotonic_ms() + M3_RAFT_NODE_SOCKET_TIMEOUT_MS;

    rc = cnet_send_copied(&node->cnet, conn, hello_packet, hello_size);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    slot->inflight_sends++;

    rc = cnet_receive(&node->cnet, conn, 8u);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
  } else if (state == CNET_CONNECTION_CLOSED ||
             state == CNET_CONNECTION_FAILED) {
    if (error && error->status != SALTS_OK) {
      node->last_pump_error = error->status;
    }
    if (slot->outbound && slot->peer_node_id != 0u) {
      m3_raft_peer_state_t *peer = find_peer_by_id(node, slot->peer_node_id);
      if (peer) {
        uint64_t delay = peer->retry_delay_ms;
        if (delay == 0u) delay = M3_RAFT_NODE_INITIAL_RETRY_MS;
        peer->next_dial_ms = monotonic_ms() + delay;
        peer->retry_delay_ms = delay * 2u;
        if (peer->retry_delay_ms > M3_RAFT_NODE_MAX_RETRY_MS) {
          peer->retry_delay_ms = M3_RAFT_NODE_MAX_RETRY_MS;
        }
      }
    }
    slot_release_resources(slot);
  }
}

static void slot_on_receive(void *user, cnet_connection conn,
                            const cnet_receive_view *view) {
  m3_raft_conn_slot_t *slot = (m3_raft_conn_slot_t *)user;
  m3_raft_node_t *node;
  int rc;

  if (!slot || !slot->node || !view) return;
  node = slot->node;
  if (slot->state == M3_CONN_CLOSING || slot->state == M3_CONN_FREE) return;

  if (slot->state == M3_CONN_HANDSHAKING) {
    size_t consumed = 0u;
    uint8_t reply_packet[TR_RAFT_HANDSHAKE_PACKET_SIZE];
    size_t reply_size = 0u;
    tr_raft_handshake_exchange_state_t ex_state = TR_RAFT_HANDSHAKE_EXCHANGE_NEW;

    rc = tr_raft_handshake_exchange_feed(slot->exchange,
                                         (const uint8_t *)view->data, view->size,
                                         &consumed, reply_packet,
                                         sizeof(reply_packet), &reply_size);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
    if (reply_size > 0u) {
      rc = cnet_send_copied(&node->cnet, conn, reply_packet, reply_size);
      if (rc != SALTS_OK) {
        node->last_pump_error = rc;
        slot_close_connection(slot);
        return;
      }
      slot->inflight_sends++;
    }
    (void)tr_raft_handshake_exchange_get_state(slot->exchange, &ex_state);
    if (ex_state == TR_RAFT_HANDSHAKE_EXCHANGE_FAULTED) {
      node->last_pump_error = SALTS_EPROTO;
      slot_close_connection(slot);
      return;
    }
    if (ex_state == TR_RAFT_HANDSHAKE_EXCHANGE_COMPLETE) {
      const uint8_t *trailing =
          consumed < view->size ? ((const uint8_t *)view->data + consumed) : NULL;
      size_t trailing_size = consumed < view->size ? (view->size - consumed) : 0u;
      slot_activate_session(slot, trailing, trailing_size);
    }
  } else if (slot->state == M3_CONN_ACTIVE && slot->session) {
    rc = tr_raft_transport_feed(slot->session, (const uint8_t *)view->data,
                                view->size);
    if (rc != SALTS_OK) {
      node->last_pump_error = rc;
      slot_close_connection(slot);
      return;
    }
  }

  if (slot->state == M3_CONN_HANDSHAKING || slot->state == M3_CONN_ACTIVE) {
    (void)cnet_receive(&node->cnet, conn, 1u);
  }
}

static void slot_on_send(void *user, cnet_connection conn, size_t size) {
  m3_raft_conn_slot_t *slot = (m3_raft_conn_slot_t *)user;
  (void)conn;
  (void)size;
  if (!slot || !slot->node) return;
  if (slot->inflight_sends > 0u) {
    slot->inflight_sends--;
  }
  if (slot->state == M3_CONN_ACTIVE && slot->peer_node_id != 0u) {
    m3_raft_peer_state_t *peer = find_peer_by_id(slot->node, slot->peer_node_id);
    if (peer && peer->active_slot == slot) {
      flush_peer_outbound(slot->node, peer);
    }
  }
}

static cnet_observer make_slot_observer(m3_raft_conn_slot_t *slot) {
  cnet_observer obs;
  memset(&obs, 0, sizeof(obs));
  obs.on_state = slot_on_state;
  obs.on_receive = slot_on_receive;
  obs.on_send = slot_on_send;
  obs.user = slot;
  return obs;
}

static void node_accept_inbound(m3_raft_node_t *node) {
  if (!node->listener_initialized) return;
  for (int i = 0; i < 8; ++i) {
    m3_raft_conn_slot_t *slot = alloc_conn_slot(node);
    cnet_observer obs;
    int rc;
    if (!slot) break;
    slot->state = M3_CONN_CONNECTING;
    slot->outbound = 0;
    slot->peer_node_id = 0u;
    obs = make_slot_observer(slot);
    rc = cnet_listener_accept_tls(&node->listener, &node->cnet, &node->tls_server,
                                  &obs, &slot->conn);
    if (rc == SALTS_OK) {
      continue;
    }
    memset(slot, 0, sizeof(*slot));
    if (rc == SALTS_ETIMEDOUT || rc == SALTS_EBUSY) {
      break;
    }
    node->last_pump_error = rc;
    break;
  }
}

static void node_step_outbound_dials(m3_raft_node_t *node, uint64_t now_ms) {
  for (size_t i = 0u; i < node->peer_count; ++i) {
    m3_raft_peer_state_t *peer = &node->peers[i];
    if (peer->active_slot && peer->active_slot->state == M3_CONN_ACTIVE) {
      flush_peer_outbound(node, peer);
      continue;
    }
    if (!peer->should_dial || peer->dial_slot != NULL ||
        now_ms < peer->next_dial_ms) {
      continue;
    }
    m3_raft_conn_slot_t *slot = alloc_conn_slot(node);
    if (!slot) continue;

    char uri[320];
    const char *dial_host =
        strcmp(peer->config.connect_host, "localhost") == 0
            ? "127.0.0.1"
            : peer->config.connect_host;
    if (strchr(dial_host, ':') != NULL) {
      snprintf(uri, sizeof(uri), "tls://[%s]:%d", dial_host, peer->config.port);
    } else {
      snprintf(uri, sizeof(uri), "tls://%s:%d", dial_host, peer->config.port);
    }

    slot->state = M3_CONN_CONNECTING;
    slot->outbound = 1;
    slot->peer_node_id = peer->config.node_id;

    cnet_connect_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.uri = uri;
    opts.observer = make_slot_observer(slot);
    opts.tls_client = &peer->tls_client;

    int rc = cnet_connect(&node->cnet, &opts, &slot->conn);
    if (rc == SALTS_OK) {
      peer->dial_slot = slot;
    } else {
      memset(slot, 0, sizeof(*slot));
      node->last_pump_error = rc;
      uint64_t delay = peer->retry_delay_ms ? peer->retry_delay_ms
                                            : M3_RAFT_NODE_INITIAL_RETRY_MS;
      peer->next_dial_ms = now_ms + delay;
      peer->retry_delay_ms = delay * 2u;
      if (peer->retry_delay_ms > M3_RAFT_NODE_MAX_RETRY_MS) {
        peer->retry_delay_ms = M3_RAFT_NODE_MAX_RETRY_MS;
      }
    }
  }
}

static void node_expire_handshakes(m3_raft_node_t *node, uint64_t now_ms) {
  for (size_t i = 0u; i < M3_RAFT_NODE_MAX_CONN_SLOTS; ++i) {
    m3_raft_conn_slot_t *slot = &node->slots[i];
    if (slot->state == M3_CONN_HANDSHAKING &&
        slot->handshake_deadline_ms != 0u &&
        now_ms >= slot->handshake_deadline_ms) {
      node->last_pump_error = SALTS_ETIMEDOUT;
      slot_close_connection(slot);
    }
  }
}

static void node_fill_cluster_id(tr_raft_cluster_id_t *out) {
  static const uint8_t k_m3_cluster_id[sizeof(tr_raft_cluster_id_t)] = {
      0x4d, 0x33, 0x2d, 0x72, 0x61, 0x66, 0x74, 0x2d,
      0x63, 0x6c, 0x75, 0x73, 0x74, 0x65, 0x72, 0x01};
  memcpy(out->bytes, k_m3_cluster_id, sizeof(out->bytes));
}

static void node_config_release(m3_raft_node_t *node);

static int node_config_copy(m3_raft_node_t *node,
                            const m3_raft_node_config_t *config) {
  node->config = *config;
  node->config.listen_host = config->listen_host ? strdup(config->listen_host) : NULL;
  node->config.sqlite_path = strdup(config->sqlite_path);
  node->config.cert_file = strdup(config->cert_file);
  node->config.key_file = strdup(config->key_file);
  node->config.ca_file = strdup(config->ca_file);
  node->config.voters = NULL;
  node->config.peers = NULL;
  if ((config->listen_host && node->config.listen_host == NULL) ||
      node->config.sqlite_path == NULL || node->config.cert_file == NULL ||
      node->config.key_file == NULL || node->config.ca_file == NULL) {
    node_config_release(node);
    return SALTS_ENOMEM;
  }
  if (config->voters && config->voter_count > 0u) {
    node->config.voters = (tr_raft_node_id_t *)calloc(config->voter_count,
                                                       sizeof(tr_raft_node_id_t));
    if (!node->config.voters) {
      node_config_release(node);
      return SALTS_ENOMEM;
    }
    memcpy((void *)node->config.voters, config->voters,
           config->voter_count * sizeof(tr_raft_node_id_t));
  }
  if (config->peers && config->peer_count > 0u) {
    node->config.peers = (m3_raft_node_peer_config_t *)calloc(
        config->peer_count, sizeof(m3_raft_node_peer_config_t));
    if (!node->config.peers) {
      node_config_release(node);
      return SALTS_ENOMEM;
    }
    memcpy((void *)node->config.peers, config->peers,
           config->peer_count * sizeof(m3_raft_node_peer_config_t));
  }
  return SALTS_OK;
}

static void node_config_release(m3_raft_node_t *node) {
  free((void *)node->config.listen_host);
  free((void *)node->config.sqlite_path);
  free((void *)node->config.cert_file);
  free((void *)node->config.key_file);
  free((void *)node->config.ca_file);
  free((void *)node->config.voters);
  free((void *)node->config.peers);
}

static int node_config_valid(const m3_raft_node_config_t *config) {
  if (!config || config->node_id == 0u || !config->listen_host ||
      config->listen_host[0] == '\0' || config->listen_port <= 0 ||
      config->listen_port > 65535 || !config->sqlite_path ||
      config->sqlite_path[0] == '\0' || !config->cert_file ||
      config->cert_file[0] == '\0' || !config->key_file ||
      config->key_file[0] == '\0' || !config->ca_file ||
      config->ca_file[0] == '\0' || !config->voters ||
      config->voter_count == 0u || config->max_snapshot_bytes == 0u ||
      config->max_pending_reads == 0u) {
    return 0;
  }
  if (config->peer_count > M3_RAFT_NODE_MAX_PEERS ||
      (config->voter_count > 1u && config->peer_count == 0u)) {
    return 0;
  }
  for (size_t i = 0u; i < config->peer_count; ++i) {
    const m3_raft_node_peer_config_t *peer = &config->peers[i];
    if (peer->node_id == 0u || peer->node_id == config->node_id ||
        peer->connect_host[0] == '\0' || peer->request_host[0] == '\0' ||
        peer->port <= 0 || peer->port > 65535 ||
        peer->certificate_sha256[0] == '\0') {
      return 0;
    }
  }
  return 1;
}

static void node_fill_handshake(m3_raft_node_t *node) {
  tr_raft_handshake_config_t *config = &node->handshake;

  memset(config, 0, sizeof(*config));
  node->cluster_id = node->config.cluster_id ? *node->config.cluster_id
                                             : (tr_raft_cluster_id_t){0};
  if (node->config.cluster_id == NULL) {
    node_fill_cluster_id(&node->cluster_id);
  }
  config->cluster_id = node->cluster_id;
  config->local_node_id = node->config.node_id;
  memset(&config->process_incarnation, 0x33, sizeof(config->process_incarnation));
  config->process_incarnation.bytes[0] = (uint8_t)node->config.node_id;
  config->config_epoch = 1u;
  config->feature_bits = 0u;
  config->wire_major_min = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  config->wire_major_max = TR_RAFT_HANDSHAKE_WIRE_MAJOR;
  config->wire_minor_min = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  config->wire_minor_max = TR_RAFT_HANDSHAKE_WIRE_MINOR;
  config->max_frame_size = TR_RAFT_WIRE_MAX_FRAME_SIZE;
  config->max_snapshot_chunk_size = TR_RAFT_WIRE_MAX_SNAPSHOT_CHUNK_BYTES;
}

static int node_init_cnet(m3_raft_node_t *node) {
  cnet_client_config client_cfg;
  cnet_tls_server_config tls_srv_cfg;
  cnet_listener_config listen_cfg;
  int rc;

  memset(&client_cfg, 0, sizeof(client_cfg));
  client_cfg.backend = default_io_backend();
  client_cfg.connection_capacity = M3_RAFT_NODE_MAX_CONN_SLOTS;
  client_cfg.command_capacity = 256u;
  client_cfg.request_capacity = 256u;
  client_cfg.completion_batch_capacity = 64u;
  client_cfg.event_capacity = 256u;
  client_cfg.max_send_bytes = TR_RAFT_TRANSPORT_MAX_PACKET_SIZE;
  client_cfg.receive_buffer_bytes = 65536u;
  client_cfg.tls_io_buffer_bytes = 65536u;
  client_cfg.connect_timeout_ms = M3_RAFT_NODE_SOCKET_TIMEOUT_MS;
  client_cfg.read_timeout_ms = 0u;
  client_cfg.write_timeout_ms = M3_RAFT_NODE_SOCKET_TIMEOUT_MS;
  client_cfg.tls_handshake_timeout_ms = M3_RAFT_NODE_SOCKET_TIMEOUT_MS;

  rc = cnet_client_init(&node->cnet, &client_cfg);
  if (rc != SALTS_OK) {
    return rc;
  }
  node->cnet_initialized = 1;

  memset(&tls_srv_cfg, 0, sizeof(tls_srv_cfg));
  tls_srv_cfg.size = sizeof(tls_srv_cfg);
  tls_srv_cfg.cert_file = node->config.cert_file;
  tls_srv_cfg.key_file = node->config.key_file;
  tls_srv_cfg.ca_file = node->config.ca_file;
  tls_srv_cfg.client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED;
  tls_srv_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
  tls_srv_cfg.minimum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
  tls_srv_cfg.maximum_version = CNET_TLS_PROTOCOL_VERSION_1_3;

  rc = cnet_tls_server_init(&node->tls_server, &tls_srv_cfg);
  if (rc != SALTS_OK) {
    return rc;
  }
  node->tls_server_initialized = 1;

  memset(&listen_cfg, 0, sizeof(listen_cfg));
  listen_cfg.backend = default_io_backend();
  listen_cfg.host = strcmp(node->config.listen_host, "localhost") == 0
                        ? "127.0.0.1"
                        : node->config.listen_host;
  listen_cfg.port = (uint16_t)node->config.listen_port;
  listen_cfg.backlog = 32u;

  rc = cnet_listener_init(&node->listener, &listen_cfg);
  if (rc != SALTS_OK) {
    return rc;
  }
  node->listener_initialized = 1;

  node->peer_count = node->config.peer_count;
  for (size_t i = 0u; i < node->peer_count; ++i) {
    m3_raft_peer_state_t *peer = &node->peers[i];
    peer->config = node->config.peers[i];
    peer->should_dial = peer->config.node_id > node->config.node_id ? 1 : 0;
    peer->retry_delay_ms = M3_RAFT_NODE_INITIAL_RETRY_MS;
    peer->next_dial_ms = 0u;
    peer->queue_capacity = M3_RAFT_NODE_OUTBOUND_QUEUE_CAPACITY;
    peer->queue = (m3_queued_msg_t *)calloc(peer->queue_capacity,
                                            sizeof(m3_queued_msg_t));
    if (!peer->queue) {
      return SALTS_ENOMEM;
    }

    if (peer->should_dial) {
      cnet_tls_client_config tls_cli_cfg;
      memset(&tls_cli_cfg, 0, sizeof(tls_cli_cfg));
      tls_cli_cfg.size = sizeof(tls_cli_cfg);
      tls_cli_cfg.ca_file = node->config.ca_file;
      tls_cli_cfg.cert_file = node->config.cert_file;
      tls_cli_cfg.key_file = node->config.key_file;
      tls_cli_cfg.server_name = peer->config.request_host;
      tls_cli_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;
      tls_cli_cfg.minimum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
      tls_cli_cfg.maximum_version = CNET_TLS_PROTOCOL_VERSION_1_3;
      rc = cnet_tls_client_init(&peer->tls_client, &tls_cli_cfg);
      if (rc != SALTS_OK) {
        return rc;
      }
      peer->tls_client_initialized = 1;
    }
  }
  return SALTS_OK;
}

static int node_transport_enqueue(void *context, const tr_raft_message_t *message) {
  m3_raft_node_t *node = (m3_raft_node_t *)context;
  m3_raft_peer_state_t *peer;
  size_t tail;
  int rc;

  if (!node || !message) {
    return SALTS_EINVAL;
  }
  peer = find_peer_by_id(node, message->to);
  if (!peer) {
    return SALTS_EINVAL;
  }
  if (peer->queue_count >= peer->queue_capacity) {
    ++node->dropped_messages;
    return SALTS_OK;
  }
  tail = (peer->queue_head + peer->queue_count) % peer->queue_capacity;
  rc = queued_msg_copy(&peer->queue[tail], message);
  if (rc != SALTS_OK) {
    return rc;
  }
  peer->queue_count++;
  /* Only touch CNet on the owner thread that created node->cnet; cross-thread
   * proposals/read_index calls enqueue safely and are flushed by the owner's
   * next m3_raft_node_poll(). */
  if (raft_node_current_thread_id() == node->owner_thread_id) {
    flush_peer_outbound(node, peer);
  }
  return SALTS_OK;
}

static int node_open_raft(m3_raft_node_t *node) {
  m3_gateway_raft_config_v1_t config;

  memset(&node->transport, 0, sizeof(node->transport));
  node->transport.context = node;
  node->transport.enqueue = node_transport_enqueue;

  memset(&config, 0, sizeof(config));
  config.sqlite_path = node->config.sqlite_path;
  config.self_id = node->config.node_id;
  config.voters = node->config.voters;
  config.voter_count = node->config.voter_count;
  config.max_snapshot_bytes = node->config.max_snapshot_bytes;
  config.max_pending_reads = node->config.max_pending_reads;
  config.transport = &node->transport;
  return m3_gateway_raft_open_v1(&config, &node->store, &node->raft);
}

int m3_raft_node_create(const m3_raft_node_config_t *config,
                        m3_raft_node_t **out_node) {
  m3_raft_node_t *node;
  int result;

  if (out_node == NULL) {
    return SALTS_EINVAL;
  }
  *out_node = NULL;
  if (!node_config_valid(config)) {
    return SALTS_EINVAL;
  }
  node = (m3_raft_node_t *)calloc(1u, sizeof(*node));
  if (!node) {
    return SALTS_ENOMEM;
  }
  result = node_config_copy(node, config);
  if (result != SALTS_OK) {
    node_config_release(node);
    free(node);
    return result;
  }
  node_fill_handshake(node);

  memset(&node->store, 0, sizeof(node->store));
  if (m3_namespace_local_store_init_v1(&node->store, 64u, 128u, 1024u, 65536u,
                                       UINT64_C(1) << 30, 4096u) !=
      M3_NAMESPACE_LOCAL_OK) {
    result = SALTS_ENOMEM;
    goto fail;
  }
  result = node_init_cnet(node);
  if (result != SALTS_OK) {
    goto fail;
  }
  node->owner_thread_id = raft_node_current_thread_id();
  result = node_open_raft(node);
  if (result != SALTS_OK) {
    goto fail;
  }
  *out_node = node;
  return SALTS_OK;

fail:
  m3_raft_node_destroy(node);
  return result;
}

int m3_raft_node_poll(m3_raft_node_t *node) {
  size_t completed = 0u;
  uint64_t now;

  if (!node || !node->raft) {
    return SALTS_EINVAL;
  }
  now = monotonic_ms();
  node_accept_inbound(node);
  node_step_outbound_dials(node, now);
  node_expire_handshakes(node, now);

  for (size_t i = 0u; i < node->peer_count; ++i) {
    flush_peer_outbound(node, &node->peers[i]);
  }

  for (int i = 0; i < 4; ++i) {
    size_t events = 0u;
    (void)cnet_client_poll(&node->cnet, 0u, &events);
    node_accept_inbound(node);
    if (events == 0u) break;
  }

  now = monotonic_ms();
  {
    uint32_t poll_interval_ms = node->config.raft_poll_interval_ms > 0u
                                    ? node->config.raft_poll_interval_ms
                                    : M3_RAFT_NODE_RAFT_POLL_INTERVAL_MS;
    if (now - node->last_raft_poll_ms < poll_interval_ms) {
      return SALTS_OK;
    }
  }
  node->last_raft_poll_ms = now;
  return m3_gateway_raft_poll_v1(node->raft, &completed);
}

void m3_raft_node_run_until(m3_raft_node_t *node, uint64_t timeout_ms,
                            int (*done)(void *ctx, m3_raft_node_t *node),
                            void *ctx) {
  uint64_t deadline;

  if (!node) {
    return;
  }
  deadline = monotonic_ms() + timeout_ms;
  while (monotonic_ms() < deadline) {
    if (done && done(ctx, node)) {
      return;
    }
    if (m3_raft_node_poll(node) != SALTS_OK) {
      return;
    }
    sleep_ms(1u);
  }
}

static uint64_t g_node_command_sequence = 0u;

int m3_raft_node_propose_put(m3_raft_node_t *node,
                             const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                             const char *bucket, const char *object,
                             const uint8_t *manifest_bytes, size_t manifest_size) {
  m3_namespace_raft_command_v1_t command;
  tr_raft_operation_status_t receipt;

  if (!node || !node->raft || !tenant_id || !bucket || !object ||
      !manifest_bytes || manifest_size == 0u) {
    return SALTS_EINVAL;
  }
  memset(&command, 0, sizeof(command));
  command.type = M3_NAMESPACE_RAFT_COMMAND_PUT;
  memcpy(command.tenant_id, tenant_id, sizeof(command.tenant_id));
  command.bucket = (const uint8_t *)bucket;
  command.bucket_size = strlen(bucket);
  command.object_key = (const uint8_t *)object;
  command.object_key_size = strlen(object);
  command.manifest_bytes = manifest_bytes;
  command.manifest_size = manifest_size;
  return m3_gateway_raft_propose_v1(node->raft, ++g_node_command_sequence,
                                    &command, &receipt);
}

int m3_raft_node_propose_update_placement(
    m3_raft_node_t *node,
    const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
    const char *bucket, const char *object, const uint8_t *manifest_bytes,
    size_t manifest_size) {
  m3_namespace_raft_command_v1_t command;
  tr_raft_operation_status_t receipt;

  if (!node || !node->raft || !tenant_id || !bucket || !object ||
      !manifest_bytes || manifest_size == 0u) {
    return SALTS_EINVAL;
  }
  memset(&command, 0, sizeof(command));
  command.type = M3_NAMESPACE_RAFT_COMMAND_UPDATE_PLACEMENT;
  memcpy(command.tenant_id, tenant_id, sizeof(command.tenant_id));
  command.bucket = (const uint8_t *)bucket;
  command.bucket_size = strlen(bucket);
  command.object_key = (const uint8_t *)object;
  command.object_key_size = strlen(object);
  command.manifest_bytes = manifest_bytes;
  command.manifest_size = manifest_size;
  return m3_gateway_raft_propose_v1(node->raft, ++g_node_command_sequence,
                                    &command, &receipt);
}

int m3_raft_node_propose_tombstone(m3_raft_node_t *node,
                                   const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                                   const char *bucket, const char *object) {
  m3_namespace_raft_command_v1_t command;
  tr_raft_operation_status_t receipt;

  if (!node || !node->raft || !tenant_id || !bucket || !object) {
    return SALTS_EINVAL;
  }
  memset(&command, 0, sizeof(command));
  command.type = M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE;
  memcpy(command.tenant_id, tenant_id, sizeof(command.tenant_id));
  command.bucket = (const uint8_t *)bucket;
  command.bucket_size = strlen(bucket);
  command.object_key = (const uint8_t *)object;
  command.object_key_size = strlen(object);
  return m3_gateway_raft_propose_v1(node->raft, ++g_node_command_sequence,
                                    &command, &receipt);
}

uint64_t m3_raft_node_applied_index(const m3_raft_node_t *node) {
  return node ? m3_gateway_raft_applied_index_v1(node->raft) : 0u;
}

int m3_raft_node_status(const m3_raft_node_t *node, m3_raft_node_status_t *out) {
  tr_raft_service_status_t raft_st;

  if (!node || !out) {
    return SALTS_EINVAL;
  }
  memset(out, 0, sizeof(*out));
  (void)m3_raft_node_is_leader((m3_raft_node_t *)node, &out->leader);
  out->applied_index = m3_raft_node_applied_index(node);
  for (size_t i = 0u; i < node->peer_count; ++i) {
    if (node->peers[i].active_slot &&
        node->peers[i].active_slot->state == M3_CONN_ACTIVE) {
      out->connected_peers++;
    }
    out->queued_messages += node->peers[i].queue_count;
  }
  out->last_pump_error = node->last_pump_error;
  out->dropped_messages = node->dropped_messages;
  if (node->raft) {
    memset(&raft_st, 0, sizeof(raft_st));
    if (m3_gateway_raft_service_status_v1(node->raft, &raft_st) == SALTS_OK) {
      out->raft_faulted = raft_st.faulted;
      out->raft_fault_cause = raft_st.cause;
      out->raft_stage = (int)raft_st.runtime.stage;
    }
  }
  return SALTS_OK;
}

int m3_raft_node_is_leader(const m3_raft_node_t *node, int *out_leader) {
  tr_raft_role_t role;

  if (!node || !out_leader) {
    return SALTS_EINVAL;
  }
  {
    int result = m3_gateway_raft_role_v1(node->raft, &role);
    if (result != SALTS_OK) {
      return result;
    }
  }
  *out_leader = role == TR_RAFT_LEADER ? 1 : 0;
  return SALTS_OK;
}

int m3_raft_node_leader(const m3_raft_node_t *node, tr_raft_node_id_t *out_leader_id) {
  if (!node || !out_leader_id) {
    return SALTS_EINVAL;
  }
  return m3_gateway_raft_leader_v1(node->raft, out_leader_id);
}

m3_gateway_raft_v1_t *m3_raft_node_gateway(const m3_raft_node_t *node) {
  return node ? node->raft : NULL;
}

int m3_raft_node_disconnect_peer(m3_raft_node_t *node, tr_raft_node_id_t peer_node_id) {
  m3_raft_peer_state_t *peer;
  if (node == NULL || peer_node_id == 0u) {
    return SALTS_EINVAL;
  }
  peer = find_peer_by_id(node, peer_node_id);
  if (!peer) {
    return SALTS_ENOENT;
  }
  if (peer->active_slot) {
    m3_raft_conn_slot_t *s = peer->active_slot;
    peer->active_slot = NULL;
    if (peer->dial_slot == s) {
      peer->dial_slot = NULL;
    }
    slot_close_connection(s);
  }
  if (peer->dial_slot) {
    m3_raft_conn_slot_t *s = peer->dial_slot;
    peer->dial_slot = NULL;
    slot_close_connection(s);
  }
  peer->retry_delay_ms = M3_RAFT_NODE_INITIAL_RETRY_MS;
  peer->next_dial_ms = 0u;
  return SALTS_OK;
}

typedef struct {
  int completed;
  int found;
} node_lookup_capture_t;

typedef struct m3_raft_node_lookup_s {
  m3_namespace_lookup_adapter_v1_t lookup;
  node_lookup_capture_t capture;
} m3_raft_node_lookup_t;

static void node_lookup_cb(m3_namespace_lookup_result_t result,
                           const m3_namespace_lookup_response_v1_t *response,
                           void *user_data) {
  node_lookup_capture_t *capture = (node_lookup_capture_t *)user_data;
  capture->completed = 1;
  capture->found = result == M3_NAMESPACE_LOOKUP_OK && response != NULL;
}

static int node_lookup_fill(m3_raft_node_t *node, m3_raft_node_lookup_t *handle,
                            const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                            const char *bucket, const char *object) {
  m3_namespace_lookup_request_v1_t request;
  m3_namespace_lookup_result_t result;

  memset(&request, 0, sizeof(request));
  memcpy(request.tenant_id, tenant_id, sizeof(request.tenant_id));
  request.bucket = (const uint8_t *)bucket;
  request.bucket_size = strlen(bucket);
  request.object_key = (const uint8_t *)object;
  request.object_key_size = strlen(object);
  request.require_linearizable = 1u;
  handle->lookup = m3_gateway_raft_lookup_v1(node->raft);
  result = handle->lookup.start(handle->lookup.context, &request,
                                node_lookup_cb, &handle->capture);
  return result == M3_NAMESPACE_LOOKUP_OK
             ? SALTS_OK
             : (result == M3_NAMESPACE_LOOKUP_INVALID_ARG ? SALTS_EINVAL
                                                          : SALTS_EPROTO);
}

int m3_raft_node_lookup_start(m3_raft_node_t *node,
                              const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                              const char *bucket, const char *object,
                              m3_raft_node_lookup_t **out_handle) {
  m3_raft_node_lookup_t *handle;

  if (!node || !node->raft || !tenant_id || !bucket || !object || !out_handle) {
    return SALTS_EINVAL;
  }
  *out_handle = NULL;
  handle = (m3_raft_node_lookup_t *)calloc(1u, sizeof(*handle));
  if (!handle) {
    return SALTS_ENOMEM;
  }
  {
    int result = node_lookup_fill(node, handle, tenant_id, bucket, object);
    if (result != SALTS_OK) {
      free(handle);
      return result;
    }
  }
  *out_handle = handle;
  return SALTS_OK;
}

int m3_raft_node_lookup_try(m3_raft_node_lookup_t *handle, int *out_found,
                            int *out_done) {
  if (!handle || !out_found || !out_done) {
    return SALTS_EINVAL;
  }
  *out_done = handle->capture.completed;
  *out_found = handle->capture.completed ? handle->capture.found : 0;
  return SALTS_OK;
}

void m3_raft_node_lookup_release(m3_raft_node_lookup_t *handle) {
  free(handle);
}

int m3_raft_node_list(m3_raft_node_t *node,
                      const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                      const uint8_t *bucket, size_t bucket_size, const uint8_t *prefix,
                      size_t prefix_size, m3_raft_node_list_cb callback, void *user_data) {
  if (!node || !node->raft || !tenant_id || callback == NULL ||
      (bucket == NULL && bucket_size != 0u) ||
      (bucket != NULL && bucket_size == 0u)) {
    return SALTS_EINVAL;
  }
  return m3_namespace_local_store_list_v1(&node->store, tenant_id, bucket, bucket_size,
                                          prefix, prefix_size, callback, user_data) ==
                 M3_NAMESPACE_LOCAL_OK
             ? SALTS_OK
             : SALTS_EPROTO;
}

int m3_raft_node_lookup(m3_raft_node_t *node,
                        const uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE],
                        const char *bucket, const char *object, int *out_found) {
  m3_raft_node_lookup_t *handle = NULL;
  uint64_t deadline;
  int found = 0;
  int done = 0;

  if (!out_found) {
    return SALTS_EINVAL;
  }
  *out_found = 0;
  {
    int result = m3_raft_node_lookup_start(node, tenant_id, bucket, object, &handle);
    if (result != SALTS_OK) {
      return result;
    }
  }
  deadline = monotonic_ms() + M3_RAFT_NODE_SOCKET_TIMEOUT_MS;
  while (!done && monotonic_ms() < deadline) {
    if (m3_raft_node_poll(node) != SALTS_OK) {
      break;
    }
    (void)m3_raft_node_lookup_try(handle, &found, &done);
    if (!done) {
      sleep_ms(1u);
    }
  }
  m3_raft_node_lookup_release(handle);
  if (!done) {
    return SALTS_ETIMEDOUT;
  }
  *out_found = found;
  return SALTS_OK;
}

void m3_raft_node_destroy(m3_raft_node_t *node) {
  if (!node) {
    return;
  }
  node->stop = 1;
  if (node->listener_initialized) {
    (void)cnet_listener_close(&node->listener);
    (void)cnet_listener_destroy(&node->listener);
    node->listener_initialized = 0;
  }
  if (node->cnet_initialized) {
    for (size_t i = 0u; i < M3_RAFT_NODE_MAX_CONN_SLOTS; ++i) {
      if (node->slots[i].state != M3_CONN_FREE) {
        slot_close_connection(&node->slots[i]);
      }
    }
    uint64_t drain_deadline = monotonic_ms() + 300u;
    while (monotonic_ms() < drain_deadline) {
      int any_live = 0;
      size_t events = 0u;
      for (size_t i = 0u; i < M3_RAFT_NODE_MAX_CONN_SLOTS; ++i) {
        if (node->slots[i].state != M3_CONN_FREE) {
          any_live = 1;
          break;
        }
      }
      if (!any_live) break;
      (void)cnet_client_poll(&node->cnet, 5u, &events);
    }
    (void)cnet_client_destroy(&node->cnet);
    node->cnet_initialized = 0;
  }
  for (size_t i = 0u; i < M3_RAFT_NODE_MAX_CONN_SLOTS; ++i) {
    if (node->slots[i].state != M3_CONN_FREE) {
      slot_release_resources(&node->slots[i]);
    }
  }
  for (size_t i = 0u; i < node->peer_count; ++i) {
    m3_raft_peer_state_t *peer = &node->peers[i];
    if (peer->tls_client_initialized) {
      cnet_tls_client_destroy(&peer->tls_client);
      peer->tls_client_initialized = 0;
    }
    if (peer->queue) {
      for (size_t q = 0u; q < peer->queue_capacity; ++q) {
        queued_msg_clear(&peer->queue[q]);
      }
      free(peer->queue);
      peer->queue = NULL;
    }
  }
  if (node->tls_server_initialized) {
    cnet_tls_server_destroy(&node->tls_server);
    node->tls_server_initialized = 0;
  }
  if (node->raft) {
    m3_gateway_raft_close_v1(node->raft);
    node->raft = NULL;
  }
  m3_namespace_local_store_destroy_v1(&node->store);
  node_config_release(node);
  free(node);
}
