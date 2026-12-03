/**
 * p2p_api.c - P2P Public API implementation
 * Implements the professional interface defined in p2p.h
 */

#include "p2p.h"
#include "../internal.h"
#include "../core/node.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <time.h>

/* =============================================================================
 * Pub/Sub implementation
 * ============================================================================= */

int p2p_subscribe(p2p_node_t *node, const char *topic) {
    p2p_message_t *msg = NULL;

    if (!node || !topic) return P2P_ERR_INVALID_ARG;
    if (!p2p_topic_find_or_create(node, topic)) {
        return P2P_ERR_NO_MEM;
    }

    msg = (p2p_message_t *)calloc(1, sizeof(p2p_message_t));
    if (!msg) {
        return P2P_ERR_NO_MEM;
    }

    p2p_message_init(msg, P2P_MSG_PUBSUB_SUB);
    /* Payload setup would go here */
    p2p_node_broadcast(node, msg);
    free(msg);
    return P2P_OK;
}

int p2p_unsubscribe(p2p_node_t *node, const char *topic) {
    p2p_message_t *msg = NULL;
    int ret = P2P_OK;

    if (!node || !topic) return P2P_ERR_INVALID_ARG;
    ret = p2p_node_remove_topic(node, topic);
    if (ret != P2P_OK) {
        return ret;
    }

    msg = (p2p_message_t *)calloc(1, sizeof(p2p_message_t));
    if (!msg) {
        return P2P_ERR_NO_MEM;
    }

    p2p_message_init(msg, P2P_MSG_PUBSUB_UNSUB);
    p2p_node_broadcast(node, msg);
    free(msg);
    return P2P_OK;
}

int p2p_publish(p2p_node_t *node, const char *topic, const void *data, size_t len) {
    p2p_message_t *msg = NULL;

    if (!node || !topic || !data || len == 0) return P2P_ERR_INVALID;

    if (!p2p_topic_exists(node, topic)) {
        return P2P_ERR_NOT_FOUND;
    }

    msg = (p2p_message_t *)calloc(1, sizeof(p2p_message_t));
    if (!msg) {
        return P2P_ERR_NO_MEM;
    }

    p2p_message_init(msg, P2P_MSG_PUBSUB_PUBLISH);
    p2p_node_broadcast(node, msg);
    free(msg);
    return P2P_OK;
}
