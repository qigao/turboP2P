#include "mesh_product_intent_job.h"

#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_wire.h"

#include <string.h>

static const uint8_t MESH_PRODUCT_INTENT_JOB_MAGIC_V1[4] = {'T', 'P', 'J',
                                                            '1'};

enum {
  MESH_PRODUCT_JOB_OFFSET_SCHEMA_V1 = 4u,
  MESH_PRODUCT_JOB_OFFSET_HEADER_SIZE_V1 = 6u,
  MESH_PRODUCT_JOB_OFFSET_RESOURCE_KIND_V1 = 8u,
  MESH_PRODUCT_JOB_OFFSET_ACTION_V1 = 10u,
  MESH_PRODUCT_JOB_OFFSET_FLAGS_V1 = 12u,
  MESH_PRODUCT_JOB_OFFSET_REQUEST_ID_V1 = 16u,
  MESH_PRODUCT_JOB_OFFSET_MESH_ID_V1 = 32u,
  MESH_PRODUCT_JOB_OFFSET_TARGET_NODE_ID_V1 = 64u,
  MESH_PRODUCT_JOB_OFFSET_RESOURCE_ID_V1 = 96u,
  MESH_PRODUCT_JOB_OFFSET_GENERATION_V1 = 128u,
  MESH_PRODUCT_JOB_OFFSET_SEQUENCE_V1 = 136u,
  MESH_PRODUCT_JOB_OFFSET_PRECONDITION_V1 = 144u,
  MESH_PRODUCT_JOB_OFFSET_DOCUMENT_SIZE_V1 = 152u,
  MESH_PRODUCT_JOB_OFFSET_RESERVED_V1 = 156u,
  MESH_PRODUCT_JOB_OFFSET_DOCUMENT_DIGEST_V1 = 160u
};

static int bytes_zero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t aggregate = 0u;
  if (!bytes) return 1;
  for (index = 0u; index < size; ++index) aggregate |= bytes[index];
  return aggregate == 0u;
}

static mesh_control_result_t validate_job(
    const mesh_product_intent_job_v1_t *job) {
  mesh_control_intent_resource_v1_t resource;
  if (!job || bytes_zero(job->request_id, sizeof(job->request_id)) ||
      job->sequence == 0u ||
      (job->precondition_generation != 0u &&
       job->precondition_generation >= job->generation))
    return MESH_CONTROL_INVALID_ARG;
  memset(&resource, 0, sizeof(resource));
  resource.action = job->action;
  resource.resource_kind = job->resource_kind;
  memcpy(resource.mesh_id, job->mesh_id, sizeof(resource.mesh_id));
  memcpy(resource.target_node_id, job->target_node_id,
         sizeof(resource.target_node_id));
  memcpy(resource.resource_id, job->resource_id,
         sizeof(resource.resource_id));
  resource.epoch = job->generation;
  resource.document = job->document;
  resource.document_size = job->document_size;
  return mesh_control_intent_resource_validate_v1(&resource);
}

mesh_control_result_t mesh_product_intent_job_encode_v1(
    const mesh_product_intent_job_v1_t *job, uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  uint8_t document_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t required_size;
  mesh_control_result_t result;
  if (out_size) *out_size = 0u;
  if (!job || !output || !out_size) return MESH_CONTROL_INVALID_ARG;
  result = validate_job(job);
  if (result != MESH_CONTROL_OK) return result;
  if (job->document_size > MESH_PRODUCT_INTENT_JOB_MAX_DOCUMENT_SIZE_V1)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  required_size = MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 + job->document_size;
  *out_size = required_size;
  if (output_capacity < required_size)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memset(output, 0, required_size);
  memcpy(output, MESH_PRODUCT_INTENT_JOB_MAGIC_V1,
         sizeof(MESH_PRODUCT_INTENT_JOB_MAGIC_V1));
  mesh_mgmt_wire_write_u16(output + MESH_PRODUCT_JOB_OFFSET_SCHEMA_V1,
                           MESH_PRODUCT_INTENT_JOB_SCHEMA_V1);
  mesh_mgmt_wire_write_u16(output + MESH_PRODUCT_JOB_OFFSET_HEADER_SIZE_V1,
                           MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1);
  mesh_mgmt_wire_write_u16(output + MESH_PRODUCT_JOB_OFFSET_RESOURCE_KIND_V1,
                           job->resource_kind);
  mesh_mgmt_wire_write_u16(output + MESH_PRODUCT_JOB_OFFSET_ACTION_V1,
                           (uint16_t)job->action);
  memcpy(output + MESH_PRODUCT_JOB_OFFSET_REQUEST_ID_V1, job->request_id,
         sizeof(job->request_id));
  memcpy(output + MESH_PRODUCT_JOB_OFFSET_MESH_ID_V1, job->mesh_id,
         sizeof(job->mesh_id));
  memcpy(output + MESH_PRODUCT_JOB_OFFSET_TARGET_NODE_ID_V1,
         job->target_node_id, sizeof(job->target_node_id));
  memcpy(output + MESH_PRODUCT_JOB_OFFSET_RESOURCE_ID_V1, job->resource_id,
         sizeof(job->resource_id));
  mesh_mgmt_wire_write_u64(output + MESH_PRODUCT_JOB_OFFSET_GENERATION_V1,
                           job->generation);
  mesh_mgmt_wire_write_u64(output + MESH_PRODUCT_JOB_OFFSET_SEQUENCE_V1,
                           job->sequence);
  mesh_mgmt_wire_write_u64(output + MESH_PRODUCT_JOB_OFFSET_PRECONDITION_V1,
                           job->precondition_generation);
  mesh_mgmt_wire_write_u32(output + MESH_PRODUCT_JOB_OFFSET_DOCUMENT_SIZE_V1,
                           (uint32_t)job->document_size);
  if (job->document_size != 0u) {
    if (mesh_mgmt_blake2b_256(job->document, job->document_size,
                              document_digest) != MESH_MGMT_CRYPTO_OK) {
      memset(output, 0, required_size);
      *out_size = 0u;
      return MESH_CONTROL_INVALID_STATE;
    }
    memcpy(output + MESH_PRODUCT_JOB_OFFSET_DOCUMENT_DIGEST_V1,
           document_digest, sizeof(document_digest));
    memcpy(output + MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1, job->document,
           job->document_size);
  }
  mesh_mgmt_crypto_wipe(document_digest, sizeof(document_digest));
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_job_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_product_intent_job_v1_t *out_job) {
  uint8_t document_digest[MESH_CONTROL_DIGEST_SIZE];
  uint32_t document_size;
  mesh_control_result_t result;
  if (out_job) memset(out_job, 0, sizeof(*out_job));
  if (!input || !out_job ||
      input_size < MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 ||
      memcmp(input, MESH_PRODUCT_INTENT_JOB_MAGIC_V1,
             sizeof(MESH_PRODUCT_INTENT_JOB_MAGIC_V1)) != 0 ||
      mesh_mgmt_wire_read_u16(input + MESH_PRODUCT_JOB_OFFSET_SCHEMA_V1) !=
          MESH_PRODUCT_INTENT_JOB_SCHEMA_V1 ||
      mesh_mgmt_wire_read_u16(input + MESH_PRODUCT_JOB_OFFSET_HEADER_SIZE_V1) !=
          MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 ||
      mesh_mgmt_wire_read_u32(input + MESH_PRODUCT_JOB_OFFSET_FLAGS_V1) != 0u ||
      mesh_mgmt_wire_read_u32(input + MESH_PRODUCT_JOB_OFFSET_RESERVED_V1) !=
          0u)
    return MESH_CONTROL_INVALID_ARG;
  document_size = mesh_mgmt_wire_read_u32(
      input + MESH_PRODUCT_JOB_OFFSET_DOCUMENT_SIZE_V1);
  if (document_size > MESH_PRODUCT_INTENT_JOB_MAX_DOCUMENT_SIZE_V1 ||
      input_size != MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 +
                        (size_t)document_size)
    return MESH_CONTROL_INVALID_ARG;
  out_job->resource_kind = mesh_mgmt_wire_read_u16(
      input + MESH_PRODUCT_JOB_OFFSET_RESOURCE_KIND_V1);
  out_job->action = (mesh_control_desired_action_v1_t)mesh_mgmt_wire_read_u16(
      input + MESH_PRODUCT_JOB_OFFSET_ACTION_V1);
  memcpy(out_job->request_id, input + MESH_PRODUCT_JOB_OFFSET_REQUEST_ID_V1,
         sizeof(out_job->request_id));
  memcpy(out_job->mesh_id, input + MESH_PRODUCT_JOB_OFFSET_MESH_ID_V1,
         sizeof(out_job->mesh_id));
  memcpy(out_job->target_node_id,
         input + MESH_PRODUCT_JOB_OFFSET_TARGET_NODE_ID_V1,
         sizeof(out_job->target_node_id));
  memcpy(out_job->resource_id,
         input + MESH_PRODUCT_JOB_OFFSET_RESOURCE_ID_V1,
         sizeof(out_job->resource_id));
  out_job->generation = mesh_mgmt_wire_read_u64(
      input + MESH_PRODUCT_JOB_OFFSET_GENERATION_V1);
  out_job->sequence = mesh_mgmt_wire_read_u64(
      input + MESH_PRODUCT_JOB_OFFSET_SEQUENCE_V1);
  out_job->precondition_generation = mesh_mgmt_wire_read_u64(
      input + MESH_PRODUCT_JOB_OFFSET_PRECONDITION_V1);
  out_job->document = document_size == 0u
                          ? NULL
                          : input + MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1;
  out_job->document_size = (size_t)document_size;
  if (document_size == 0u) {
    if (!bytes_zero(input + MESH_PRODUCT_JOB_OFFSET_DOCUMENT_DIGEST_V1,
                    MESH_CONTROL_DIGEST_SIZE))
      goto invalid;
  } else {
    if (mesh_mgmt_blake2b_256(out_job->document, out_job->document_size,
                              document_digest) != MESH_MGMT_CRYPTO_OK) {
      result = MESH_CONTROL_INVALID_STATE;
      goto failed;
    }
    if (!mesh_mgmt_crypto_equal_32(
            document_digest,
            input + MESH_PRODUCT_JOB_OFFSET_DOCUMENT_DIGEST_V1))
      goto invalid;
  }
  result = validate_job(out_job);
  if (result == MESH_CONTROL_OK) {
    mesh_mgmt_crypto_wipe(document_digest, sizeof(document_digest));
    return result;
  }
  goto failed;

invalid:
  result = MESH_CONTROL_INVALID_ARG;
failed:
  mesh_mgmt_crypto_wipe(document_digest, sizeof(document_digest));
  memset(out_job, 0, sizeof(*out_job));
  return result;
}
