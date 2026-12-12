#include "mesh_control_document.h"
#include "mesh_product_intent_job.h"
#include "tinytest.h"

#include <string.h>

static size_t make_function_document(uint8_t *output, size_t capacity) {
  mesh_control_function_spec_v1_t spec;
  size_t output_size = 0u;
  memset(&spec, 0, sizeof(spec));
  spec.schema_version = MESH_CONTROL_SCHEMA_V1;
  spec.runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  spec.desired_state = MESH_CONTROL_FUNCTION_RUNNING;
  memset(spec.function_id, 0x31, sizeof(spec.function_id));
  memset(spec.provider_id, 0x32, sizeof(spec.provider_id));
  memset(spec.config_digest, 0x33, sizeof(spec.config_digest));
  memset(spec.network_policy_digest, 0x34,
         sizeof(spec.network_policy_digest));
  spec.generation = 7u;
  spec.limits.memory_bytes = 1024u * 1024u;
  spec.limits.cpu_time_ms = 1000u;
  spec.limits.input_bytes = 4096u;
  spec.limits.output_bytes = 4096u;
  spec.limits.concurrency = 1u;
  spec.limits.host_calls = 8u;
  check_equal(mesh_control_function_document_encode_v1(
                   &spec, output, capacity, &output_size),
               MESH_CONTROL_OK);
  return output_size;
}

static void make_job(mesh_product_intent_job_v1_t *job,
                     const uint8_t *document, size_t document_size) {
  memset(job, 0, sizeof(*job));
  job->action = MESH_CONTROL_DESIRED_APPLY;
  job->resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  memset(job->request_id, 0x21, sizeof(job->request_id));
  memset(job->mesh_id, 0x22, sizeof(job->mesh_id));
  memset(job->target_node_id, 0x23, sizeof(job->target_node_id));
  memset(job->resource_id, 0x31, sizeof(job->resource_id));
  job->generation = 7u;
  job->sequence = 41u;
  job->precondition_generation = 6u;
  job->document = document;
  job->document_size = document_size;
}

static void test_round_trip_and_integrity(void) {
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t encoded[MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 +
                  MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  mesh_product_intent_job_v1_t job;
  mesh_product_intent_job_v1_t decoded;
  size_t document_size = make_function_document(document, sizeof(document));
  size_t encoded_size = 0u;
  make_job(&job, document, document_size);

  check_equal(mesh_product_intent_job_encode_v1(
                   &job, encoded, sizeof(encoded), &encoded_size),
               MESH_CONTROL_OK);
  check_equal(encoded_size,
                MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 + document_size);
  check_equal(mesh_product_intent_job_decode_v1(encoded, encoded_size,
                                                  &decoded),
               MESH_CONTROL_OK);
  check_equal(decoded.action, MESH_CONTROL_DESIRED_APPLY);
  check_equal(decoded.resource_kind, MESH_CONTROL_RESOURCE_FUNCTION);
  check_equal(decoded.generation, 7u);
  check_equal(decoded.sequence, 41u);
  check_equal(decoded.precondition_generation, 6u);
  check_equal(decoded.request_id, job.request_id, sizeof(job.request_id));
  check_equal(decoded.mesh_id, job.mesh_id, sizeof(job.mesh_id));
  check_equal(decoded.target_node_id, job.target_node_id,
               sizeof(job.target_node_id));
  check_equal(decoded.resource_id, job.resource_id,
               sizeof(job.resource_id));
  check_equal(decoded.document_size, document_size);
  check_true(decoded.document ==
             encoded + MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1);
  check_equal(decoded.document, document, document_size);

  encoded[encoded_size - 1u] ^= 0x01u;
  check_equal(mesh_product_intent_job_decode_v1(encoded, encoded_size,
                                                  &decoded),
               MESH_CONTROL_INVALID_ARG);
  check_true(decoded.document == NULL);
  check_equal(decoded.document_size, 0u);
}

static void test_delete_and_bounds(void) {
  uint8_t encoded[MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 +
                  MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  mesh_product_intent_job_v1_t job;
  mesh_product_intent_job_v1_t decoded;
  size_t document_size = make_function_document(document, sizeof(document));
  size_t encoded_size = 0u;
  make_job(&job, document, document_size);

  check_equal(mesh_product_intent_job_encode_v1(
                   &job, encoded,
                   MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1, &encoded_size),
               MESH_CONTROL_RESOURCE_EXHAUSTED);
  check_equal(encoded_size,
                MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1 + document_size);

  job.action = MESH_CONTROL_DESIRED_DELETE;
  job.generation = 8u;
  job.precondition_generation = 7u;
  job.document = NULL;
  job.document_size = 0u;
  check_equal(mesh_product_intent_job_encode_v1(
                   &job, encoded, sizeof(encoded), &encoded_size),
               MESH_CONTROL_OK);
  check_equal(encoded_size, MESH_PRODUCT_INTENT_JOB_HEADER_SIZE_V1);
  check_equal(mesh_product_intent_job_decode_v1(encoded, encoded_size,
                                                  &decoded),
               MESH_CONTROL_OK);
  check_equal(decoded.action, MESH_CONTROL_DESIRED_DELETE);
  check_true(decoded.document == NULL);
  check_equal(decoded.document_size, 0u);

  encoded[156u] = 1u;
  check_equal(mesh_product_intent_job_decode_v1(encoded, encoded_size,
                                                  &decoded),
               MESH_CONTROL_INVALID_ARG);
  encoded[156u] = 0u;
  job.precondition_generation = job.generation;
  check_equal(mesh_product_intent_job_encode_v1(
                   &job, encoded, sizeof(encoded), &encoded_size),
               MESH_CONTROL_INVALID_ARG);
}

spec("Product Controller durable intent job") {
  describe("canonical session-independent job codec") {
    it("round-trips bound resources and rejects payload corruption") {
      test_round_trip_and_integrity();
    }
    it("supports deletes and enforces exact bounds and reserved fields") {
      test_delete_and_bounds();
    }
  }
}
