#ifndef MESH_PRODUCT_INTENT_JOB_H
#define MESH_PRODUCT_INTENT_JOB_H

#include "mesh_control_intent_author.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_PRODUCT_INTENT_JOB_SCHEMA_V1 1u
#define MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 192u
#define MESH_PRODUCT_INTENT_JOB_MAX_DOCUMENT_SIZE_V1                      \
  (MESH_CONTROL_MMP_BODY_MAX_V1 - MESH_CONTROL_INTENT_HEADER_SIZE_V1)
#define MESH_PRODUCT_INTENT_JOB_MAX_SIZE_V1                               \
  (MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 +                               \
   MESH_PRODUCT_INTENT_JOB_MAX_DOCUMENT_SIZE_V1)

/**
 * Durable, session-independent Controller authoring job. document is borrowed
 * by both encoder and decoder. A decoded view remains valid only while the
 * encoded input buffer remains alive and unchanged.
 *
 * Private keys, online session identity, message ID, wall-clock TTL and
 * certificate serial are deliberately absent. The dispatcher resolves those
 * values immediately before signing for the current fenced agent session.
 */
typedef struct {
  mesh_control_desired_action_v1_t action;
  uint16_t resource_kind;
  uint8_t request_id[MESH_CONTROL_ID_SIZE];
  uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t resource_id[MESH_CONTROL_DIGEST_SIZE];
  uint64_t generation;
  uint64_t sequence;
  uint64_t precondition_generation;
  const uint8_t *document;
  size_t document_size;
} mesh_product_intent_job_v1_t;

/** Encodes one exact canonical job into caller-owned bounded storage. */
mesh_control_result_t mesh_product_intent_job_encode_v1(
    const mesh_product_intent_job_v1_t *job, uint8_t *output,
    size_t output_capacity, size_t *out_size);

/** Decodes and revalidates one exact canonical job without allocation. */
mesh_control_result_t mesh_product_intent_job_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_product_intent_job_v1_t *out_job);

#ifdef __cplusplus
}
#endif

#endif
