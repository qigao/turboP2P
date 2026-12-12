#ifndef MESH_CONTROL_INTENT_AUTHOR_H
#define MESH_CONTROL_INTENT_AUTHOR_H

#include "mesh_control_document.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Complete Controller-authored intent metadata. sequence must already have
 * been reserved by the Controller's durable fact source; this module never
 * allocates identity, epochs or sequence numbers in memory.
 */
typedef struct {
  mesh_control_desired_action_v1_t action;
  uint16_t resource_kind;
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t request_id[MESH_CONTROL_ID_SIZE];
  uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t origin_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t session_id[MESH_CONTROL_ID_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t resource_id[MESH_CONTROL_DIGEST_SIZE];
  uint64_t epoch;
  uint64_t sequence;
  uint64_t issued_at_ms;
  uint64_t expires_at_ms;
  uint64_t principal_epoch;
  uint64_t incarnation;
  uint64_t certificate_serial;
  uint64_t precondition_epoch;
  uint8_t forward_budget;
  const uint8_t *document;
  size_t document_size;
} mesh_control_intent_author_request_v1_t;

/**
 * Session-independent resource binding shared by durable Controller jobs and
 * the final signed intent author. document is borrowed for the duration of
 * validation. DELETE carries no document bytes.
 */
typedef struct {
  mesh_control_desired_action_v1_t action;
  uint16_t resource_kind;
  uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t resource_id[MESH_CONTROL_DIGEST_SIZE];
  uint64_t epoch;
  const uint8_t *document;
  size_t document_size;
} mesh_control_intent_resource_v1_t;

/** Validates canonical document identity without requiring an online session. */
mesh_control_result_t mesh_control_intent_resource_validate_v1(
    const mesh_control_intent_resource_v1_t *resource);

/**
 * Validates the canonical resource document, binds it to the request metadata,
 * and emits one signed MMP/1 CONTROL frame into caller-owned bounded storage.
 * DELETE/STOP intents carry no document bytes.
 */
mesh_control_result_t mesh_control_intent_author_build_v1(
    const mesh_control_intent_author_request_v1_t *request,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
    uint8_t *output, size_t output_capacity, size_t *out_size);

#ifdef __cplusplus
}
#endif

#endif
