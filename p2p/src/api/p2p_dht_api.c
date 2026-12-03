#include "p2p.h"
#include "../internal.h"
#include "../core/node_network.h"
#include <core/clock.h>
#include <threads/threads.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

static int p2p_send_dht_store_to_peer(p2p_peer_t *peer,
                                      const kad_id_t *key,
                                      const void *data,
                                      size_t len) {
    p2p_message_t *msg = NULL;
    int ret = 0;

    if (!peer || !peer->is_connected || !key || !data || len == 0 ||
        len > sizeof(((p2p_dht_store_payload_t *)0)->data)) {
        return 0;
    }

    msg = (p2p_message_t *)calloc(1, sizeof(p2p_message_t));
    if (!msg) {
        return 0;
    }

    p2p_message_init(msg, P2P_MSG_DHT_PUT);
    memcpy(msg->payload.dht_store.key, key->bytes, KADEMLIA_ID_BYTES);
    msg->payload.dht_store.data_len = (uint16_t)len;
    memcpy(msg->payload.dht_store.data, data, len);
    msg->header.payload_len =
        (uint16_t)(offsetof(p2p_dht_store_payload_t, data) + len);

    ret = (p2p_peer_send(peer, msg) == P2P_OK) ? 1 : 0;
    free(msg);
    return ret;
}

static int p2p_send_dht_store_to_connected_peers(p2p_node_t *node,
                                                 const kad_id_t *key,
                                                 const void *data,
                                                 size_t len) {
    p2p_peer_t **peers = NULL;
    size_t count = 0;
    int sent = 0;

    if (!node || !key || !data || len == 0 || len > sizeof(((p2p_dht_store_payload_t *)0)->data)) {
        return 0;
    }

    peers = p2p_node_snapshot_connected_peers(node, &count);
    if (count > 0 && !peers) {
        return 0;
    }

    for (size_t i = 0; i < count; i++) {
        if (peers[i]) {
            sent += p2p_send_dht_store_to_peer(peers[i], key, data, len);
            p2p_peer_release(peers[i]);
        }
    }
    free(peers);

    return sent;
}

static int p2p_send_dht_store_to_lookup_candidates(p2p_node_t *node,
                                                   const p2p_dht_lookup_t *lookup,
                                                   const kad_id_t *key,
                                                   const void *data,
                                                   size_t len) {
    p2p_peer_t **peers = NULL;
    size_t count = 0;
    int sent = 0;

    if (!node || !lookup || !key || !data || len == 0) {
        return 0;
    }

    sync_mutex_lock(&node->mutex);
    if (lookup->candidate_count > 0) {
        peers = (p2p_peer_t **)calloc((size_t)lookup->candidate_count, sizeof(*peers));
    }
    if (lookup->candidate_count > 0 && !peers) {
        sync_mutex_unlock(&node->mutex);
        return 0;
    }

    for (int i = 0; i < lookup->candidate_count; i++) {
        p2p_peer_t *peer = p2p_node_find_peer_by_endpoint_locked(node,
                                                                 lookup->candidates[i].ip,
                                                                 lookup->candidates[i].port);
        if (!peer) {
            continue;
        }
        if (!p2p_peer_hold_locked(peer)) {
            continue;
        }
        peers[count++] = peer;
    }
    sync_mutex_unlock(&node->mutex);

    for (size_t i = 0; i < count; i++) {
        if (peers[i]) {
            sent += p2p_send_dht_store_to_peer(peers[i], key, data, len);
            p2p_peer_release(peers[i]);
        }
    }
    free(peers);

    return sent;
}

typedef struct {
    p2p_node_t *node;
    kad_id_t key;
    size_t len;
    uint8_t data[sizeof(((p2p_dht_store_payload_t *)0)->data)];
} p2p_pending_put_t;

static void p2p_dht_put_lookup_complete(void *result, void *user_data) {
    p2p_pending_put_t *put = (p2p_pending_put_t *)user_data;
    p2p_dht_lookup_t *lookup = (p2p_dht_lookup_t *)result;

    if (!lookup || !put || !put->node) {
        return;
    }

    (void)p2p_send_dht_store_to_lookup_candidates(put->node, lookup, &put->key,
                                                  put->data, put->len);
}

static int p2p_try_get_local_dht_value(p2p_node_t *node,
                                       const kad_id_t *key,
                                       void *buf,
                                       size_t *buf_len) {
    int found = -1;
    size_t capacity;

    if (!node || !key || !buf || !buf_len) {
        return P2P_ERR_INVALID_ARG;
    }

    capacity = *buf_len;
    sync_mutex_lock(&node->mutex);
    found = kademlia_find_value(node->kad_dht, key, buf, buf_len);
    sync_mutex_unlock(&node->mutex);

    if (found != 0 && *buf_len > capacity) return P2P_ERR_RESOURCE_EXHAUSTED;
    return (found == 0) ? P2P_OK : P2P_ERR_NOT_FOUND;
}

static int p2p_dht_lookup_is_active(p2p_node_t *node, uint32_t request_id) {
    int active = 0;

    if (!node) {
        return 0;
    }

    sync_mutex_lock(&node->mutex);
    active = p2p_dht_lookup_find(node, request_id) != NULL;
    sync_mutex_unlock(&node->mutex);

    return active;
}

int p2p_dht_put(p2p_node_t *node, const char *key, const void *data, size_t len) {
    int ret = P2P_OK;
    p2p_pending_put_t *pending = NULL;
    p2p_dht_lookup_t *lookup = NULL;
    kad_id_t kkey;

    if (!node || !key || !data) return P2P_ERR_INVALID_ARG;
    if (len == 0 || len > sizeof(((p2p_dht_store_payload_t *)0)->data)) {
        return P2P_ERR_INVALID_ARG;
    }

    kad_id_from_data(key, strlen(key), &kkey);
    sync_mutex_lock(&node->mutex);

    /* Store locally first */
    ret = kademlia_store(node->kad_dht, &kkey, data, len);
    sync_mutex_unlock(&node->mutex);
    if (ret != 0) return P2P_ERR_NO_MEM;
    (void)p2p_send_dht_store_to_connected_peers(node, &kkey, data, len);

    /* Replicate to the discovered neighborhood after FIND_NODE completes. */
    lookup = p2p_dht_lookup_start(node, kkey.bytes, P2P_MSG_DHT_FIND_NODE);
    if (lookup) {
        pending = (p2p_pending_put_t *)calloc(1, sizeof(p2p_pending_put_t));
        if (pending) {
            pending->node = node;
            pending->key = kkey;
            pending->len = len;
            memcpy(pending->data, data, len);
            lookup->callback = p2p_dht_put_lookup_complete;
            lookup->cleanup = free;
            lookup->user_data = pending;
        } else {
            p2p_dht_lookup_finish(node, lookup);
            ret = P2P_ERR_NO_MEM;
        }
    } else {
        ret = P2P_OK;
    }
    return ret;
}

int p2p_dht_put_cached(p2p_node_t *node, const char *key, const void *data, size_t len) {
    kad_id_t kkey;
    int ret;

    if (!node || !key || !data) return P2P_ERR_INVALID_ARG;
    if (len == 0 || len > sizeof(((p2p_dht_store_payload_t *)0)->data)) {
        return P2P_ERR_INVALID_ARG;
    }

    kad_id_from_data(key, strlen(key), &kkey);
    sync_mutex_lock(&node->mutex);
    ret = kademlia_store(node->kad_dht, &kkey, data, len);
    sync_mutex_unlock(&node->mutex);
    if (ret != 0) return P2P_ERR_NO_MEM;

    (void)p2p_send_dht_store_to_connected_peers(node, &kkey, data, len);
    return P2P_OK;
}

static int p2p_dht_poll_owner(p2p_node_t *node) {
    const p2p_node_network_ops_t *ops = node->network_ops;
    int ret = p2p_poll(node);
    if (ret == P2P_OK && node->network_ops != ops) return P2P_ERR_INVALID_STATE;
    return ret;
}

struct p2p_dht_query_s {
    p2p_node_t *node;
    const p2p_node_network_ops_t *ops;
    kad_id_t key;
    uint64_t deadline_ms;
    uint32_t request_id;
    int done;
};

static int query_finish(p2p_dht_query_t *query,int result) {
    if(query->request_id) {
        p2p_dht_lookup_cancel(query->node,query->request_id);
        query->request_id=0u;
    }
    query->done=1;
    return result;
}

int p2p_dht_query_begin_v1(p2p_node_t *node,const char *key,uint64_t deadline_ms,
    p2p_dht_query_t **out) {
    if(!out) return P2P_ERR_INVALID_ARG;
    *out=NULL;
    if(!node || !key || !key[0]) return P2P_ERR_INVALID_ARG;
    uint64_t now=monotonic_ms();
    if(!now) return P2P_ERR_NETWORK;
    if(deadline_ms<=now) return P2P_ERR_TIMEOUT;
    p2p_dht_query_t *q=calloc(1u,sizeof(*q));
    if(!q) return P2P_ERR_NO_MEM;
    q->node=node; q->ops=node->network_ops; q->deadline_ms=deadline_ms;
    kad_id_from_data(key,strlen(key),&q->key);
    uint8_t probe=0u; size_t capacity=0u;
    int rc=p2p_try_get_local_dht_value(node,&q->key,&probe,&capacity);
    if(rc==P2P_ERR_NOT_FOUND) {
        if(!q->ops) { free(q); return P2P_ERR_INVALID_STATE; }
        p2p_dht_lookup_t *lookup=p2p_dht_lookup_start(node,q->key.bytes,P2P_MSG_DHT_GET);
        if(lookup) q->request_id=lookup->request_id;
        /* No active lookup can also mean an immediately exhausted first
         * wave. Read checks the original key cache before reporting miss. */
    } else if(rc!=P2P_OK && rc!=P2P_ERR_RESOURCE_EXHAUSTED) {
        free(q); return rc;
    }
    *out=q; return P2P_OK;
}

int p2p_dht_query_read_v1(p2p_dht_query_t *q,void *buf,size_t *buf_len) {
    if(!q || !buf || !buf_len) return P2P_ERR_INVALID_ARG;
    if(q->done) return P2P_ERR_INVALID_STATE;
    if(q->request_id && q->ops!=q->node->network_ops)
        return query_finish(q,P2P_ERR_INVALID_STATE);
    uint64_t now=monotonic_ms();
    if(!now) return query_finish(q,P2P_ERR_NETWORK);
    if(now>=q->deadline_ms) return query_finish(q,P2P_ERR_TIMEOUT);
    int rc=p2p_try_get_local_dht_value(q->node,&q->key,buf,buf_len);
    if(rc!=P2P_ERR_NOT_FOUND) return query_finish(q,rc);
    if(!q->request_id || !p2p_dht_lookup_is_active(q->node,q->request_id))
        return query_finish(q,P2P_ERR_NOT_FOUND);
    return P2P_DHT_QUERY_PENDING;
}

void p2p_dht_query_destroy_v1(p2p_dht_query_t *q) {
    if(!q) return;
    if(!q->done) (void)query_finish(q,P2P_ERR_INVALID_STATE);
    free(q);
}

int p2p_dht_get(p2p_node_t *node, const char *key, void *buf, size_t *buf_len) {
    if(!node || !key || !buf || !buf_len) return P2P_ERR_INVALID_ARG;
    int rc=p2p_dht_get_cached(node,key,buf,buf_len);
    if(rc!=P2P_ERR_NOT_FOUND) return rc;
    /* The synchronous API alone drives the original owner. Reuse the same
     * nonblocking lookup and cancellation implementation after admission. */
    rc=p2p_dht_poll_owner(node);
    if(rc!=P2P_OK) return rc;
    uint64_t now=monotonic_ms();
    if(!now) return P2P_ERR_NETWORK;
    uint64_t deadline=UINT64_MAX-now<P2P_DHT_GET_TIMEOUT_MS
        ?UINT64_MAX:now+P2P_DHT_GET_TIMEOUT_MS;
    p2p_dht_query_t *q=NULL;
    rc=p2p_dht_query_begin_v1(node,key,deadline,&q);
    if(rc!=P2P_OK) return rc==P2P_ERR_TIMEOUT?P2P_ERR_NOT_FOUND:rc;
    for(;;) {
        rc=p2p_dht_query_read_v1(q,buf,buf_len);
        if(rc!=P2P_DHT_QUERY_PENDING) break;
        rc=p2p_dht_poll_owner(node);
        if(rc!=P2P_OK) break;
        now=monotonic_ms();
        if(now<deadline)
            sleep_ms((uint32_t)(deadline-now<P2P_DHT_POLL_INTERVAL_MS
                ?deadline-now:P2P_DHT_POLL_INTERVAL_MS));
    }
    p2p_dht_query_destroy_v1(q);
    return rc==P2P_ERR_TIMEOUT?P2P_ERR_NOT_FOUND:rc;
}

int p2p_dht_get_cached(p2p_node_t *node, const char *key, void *buf, size_t *buf_len) {
    kad_id_t kkey;

    if (!node || !key || !buf || !buf_len) {
        return P2P_ERR_INVALID_ARG;
    }

    kad_id_from_data(key, strlen(key), &kkey);
    return p2p_try_get_local_dht_value(node, &kkey, buf, buf_len);
}

size_t p2p_dht_get_entry_count(p2p_node_t *node) {
    size_t count = 0;

    if (!node) {
        return 0;
    }

    sync_mutex_lock(&node->mutex);
    count = kademlia_storage_count(node->kad_dht);
    sync_mutex_unlock(&node->mutex);
    return count;
}
