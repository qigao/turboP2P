#include "mesh_control_intent_author.h"

#include "mesh_control_mmp.h"
#include "mesh_mgmt_envelope.h"
#include "tinytest.h"

#include <string.h>

static const uint8_t TEST_PRIVATE_KEY[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE] = {
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30};

static size_t make_function_document(
    mesh_control_function_spec_v1_t *spec, uint8_t *document,
    size_t document_capacity) {
  size_t document_size = 0u;
  memset(spec, 0, sizeof(*spec));
  spec->schema_version = MESH_CONTROL_SCHEMA_V1;
  spec->runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  spec->desired_state = MESH_CONTROL_FUNCTION_RUNNING;
  memset(spec->function_id, 0x31, sizeof(spec->function_id));
  memset(spec->provider_id, 0x32, sizeof(spec->provider_id));
  memset(spec->config_digest, 0x33, sizeof(spec->config_digest));
  memset(spec->network_policy_digest, 0x34,
         sizeof(spec->network_policy_digest));
  spec->generation = 7u;
  spec->limits.memory_bytes = 1024u * 1024u;
  spec->limits.cpu_time_ms = 1000u;
  spec->limits.input_bytes = 4096u;
  spec->limits.output_bytes = 4096u;
  spec->limits.concurrency = 1u;
  spec->limits.host_calls = 8u;
  check_equal(mesh_control_function_document_encode_v1(
                   spec, document, document_capacity, &document_size),
               MESH_CONTROL_OK);
  return document_size;
}

static void make_request(mesh_control_intent_author_request_v1_t *request,
                         const mesh_control_function_spec_v1_t *spec,
                         const uint8_t *document, size_t document_size) {
  memset(request, 0, sizeof(*request));
  request->action = MESH_CONTROL_DESIRED_APPLY;
  request->resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  memset(request->message_id, 0x41, sizeof(request->message_id));
  memset(request->request_id, 0x42, sizeof(request->request_id));
  memset(request->mesh_id, 0x43, sizeof(request->mesh_id));
  memset(request->origin_node_id, 0x44, sizeof(request->origin_node_id));
  memset(request->session_id, 0x45, sizeof(request->session_id));
  memset(request->target_node_id, 0x46, sizeof(request->target_node_id));
  memcpy(request->resource_id, spec->function_id,
         sizeof(request->resource_id));
  request->epoch = spec->generation;
  request->sequence = 91u;
  request->issued_at_ms = 100000u;
  request->expires_at_ms = 130000u;
  request->principal_epoch = 3u;
  request->incarnation = 5u;
  request->certificate_serial = 11u;
  request->precondition_epoch = 6u;
  request->document = document;
  request->document_size = document_size;
}

spec("Controller typed intent author") {
  it("emits a verified MMP frame bound to canonical Function state") {
    mesh_control_function_spec_v1_t spec;
    mesh_control_intent_author_request_v1_t request;
    mesh_mgmt_verified_envelope_v1_t verified;
    mesh_control_envelope_v1_t envelope;
    mesh_control_intent_view_v1_t intent;
    uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
    uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
    const uint8_t *body = NULL;
    size_t body_size = 0u;
    size_t frame_size = 0u;
    size_t document_size =
        make_function_document(&spec, document, sizeof(document));
    make_request(&request, &spec, document, document_size);

    check_equal(mesh_control_intent_author_build_v1(
                     &request, TEST_PRIVATE_KEY, frame, sizeof(frame),
                     &frame_size),
                 MESH_CONTROL_OK);
    check_true(frame_size > document_size);
    check_equal(mesh_mgmt_envelope_verify_v1(frame, frame_size, &verified),
                 MESH_MGMT_ENVELOPE_OK);
    check_equal(mesh_control_mmp_payload_decode_v1(
                     &verified, &envelope, &body, &body_size),
                 MESH_CONTROL_MMP_OK);
    check_equal(envelope.kind, MESH_CONTROL_MESSAGE_INTENT);
    check_equal(envelope.resource_kind, MESH_CONTROL_RESOURCE_FUNCTION);
    check_equal(envelope.epoch, 7u);
    check_equal(envelope.sequence, 91u);
    check_equal(envelope.precondition_epoch, 6u);
    check_equal(envelope.request_id, request.request_id,
                 sizeof(envelope.request_id));
    check_equal(envelope.target_node_id, request.target_node_id,
                 sizeof(envelope.target_node_id));
    check_equal(mesh_control_intent_decode_v1(body, body_size, &intent),
                 MESH_CONTROL_OK);
    check_equal(intent.action, MESH_CONTROL_DESIRED_APPLY);
    check_equal(intent.document_size, document_size);
    check_equal(intent.document, document, document_size);
  }

  it("rejects metadata that conflicts with the canonical document") {
    mesh_control_function_spec_v1_t spec;
    mesh_control_intent_author_request_v1_t request;
    uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
    uint8_t frame[1024];
    size_t frame_size = 0u;
    size_t document_size =
        make_function_document(&spec, document, sizeof(document));
    make_request(&request, &spec, document, document_size);
    request.epoch++;

    check_equal(mesh_control_intent_author_build_v1(
                     &request, TEST_PRIVATE_KEY, frame, sizeof(frame),
                     &frame_size),
                 MESH_CONTROL_CONFLICT);
    check_equal(frame_size, 0u);
  }

  it("authors document-free fenced deletes") {
    mesh_control_function_spec_v1_t spec;
    mesh_control_intent_author_request_v1_t request;
    mesh_mgmt_verified_envelope_v1_t verified;
    mesh_control_envelope_v1_t envelope;
    mesh_control_intent_view_v1_t intent;
    uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
    uint8_t frame[1024];
    const uint8_t *body = NULL;
    size_t body_size = 0u;
    size_t frame_size = 0u;
    size_t document_size =
        make_function_document(&spec, document, sizeof(document));
    make_request(&request, &spec, document, document_size);
    request.action = MESH_CONTROL_DESIRED_DELETE;
    request.epoch = 8u;
    request.document = NULL;
    request.document_size = 0u;

    check_equal(mesh_control_intent_author_build_v1(
                     &request, TEST_PRIVATE_KEY, frame, sizeof(frame),
                     &frame_size),
                 MESH_CONTROL_OK);
    check_equal(mesh_mgmt_envelope_verify_v1(frame, frame_size, &verified),
                 MESH_MGMT_ENVELOPE_OK);
    check_equal(mesh_control_mmp_payload_decode_v1(
                     &verified, &envelope, &body, &body_size),
                 MESH_CONTROL_MMP_OK);
    check_equal(mesh_control_intent_decode_v1(body, body_size, &intent),
                 MESH_CONTROL_OK);
    check_equal(intent.action, MESH_CONTROL_DESIRED_DELETE);
    check_equal(intent.document_size, 0u);
    check_equal(envelope.precondition_epoch, 6u);
  }
}
