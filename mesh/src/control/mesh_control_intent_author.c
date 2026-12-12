#include "mesh_control_intent_author.h"

#include "mesh_control_artifact.h"
#include "mesh_control_mmp.h"
#include "mesh_mgmt_envelope.h"
#include "mesh_network_resource_id.h"

#include <stdlib.h>
#include <string.h>

static int bytes_zero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t aggregate = 0u;
  if (!bytes) return 1;
  for (index = 0u; index < size; ++index) aggregate |= bytes[index];
  return aggregate == 0u;
}

static mesh_control_result_t validate_apply_document(
    const mesh_control_intent_resource_v1_t *resource) {
  if (!resource->document || resource->document_size == 0u)
    return MESH_CONTROL_INVALID_ARG;
  switch (resource->resource_kind) {
  case MESH_CONTROL_RESOURCE_NETWORK: {
    mesh_control_network_document_v1_t document;
    uint8_t resource_id[MESH_CONTROL_DIGEST_SIZE];
    if (mesh_control_network_document_decode_v1(
            resource->document, resource->document_size, &document) !=
            MESH_CONTROL_OK ||
        mesh_network_resource_id_v1(document.mesh_id, document.network_uid,
                                    resource_id) != MESH_CONTROL_OK ||
        memcmp(document.mesh_id, resource->mesh_id,
               sizeof(document.mesh_id)) != 0 ||
        memcmp(document.managed_node_id, resource->target_node_id,
               sizeof(document.managed_node_id)) != 0 ||
        memcmp(resource_id, resource->resource_id, sizeof(resource_id)) != 0 ||
        document.generation != resource->epoch)
      return MESH_CONTROL_CONFLICT;
    return MESH_CONTROL_OK;
  }
  case MESH_CONTROL_RESOURCE_FUNCTION: {
    mesh_control_function_spec_v1_t document;
    if (mesh_control_function_document_decode_v1(
            resource->document, resource->document_size, &document) !=
            MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    return memcmp(document.function_id, resource->resource_id,
                  sizeof(document.function_id)) == 0 &&
                   document.generation == resource->epoch
               ? MESH_CONTROL_OK
               : MESH_CONTROL_CONFLICT;
  }
  case MESH_CONTROL_RESOURCE_ARTIFACT: {
    mesh_control_artifact_document_v1_t document;
    if (mesh_control_artifact_document_decode_v1(
            resource->document, resource->document_size, &document) !=
            MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    return memcmp(document.artifact_id, resource->resource_id,
                  sizeof(document.artifact_id)) == 0
               ? MESH_CONTROL_OK
               : MESH_CONTROL_CONFLICT;
  }
  case MESH_CONTROL_RESOURCE_DEPLOYMENT: {
    mesh_control_deployment_document_v1_t document;
    if (mesh_control_deployment_document_decode_v1(
            resource->document, resource->document_size, &document) !=
            MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    return memcmp(document.deployment_resource_id, resource->resource_id,
                  sizeof(document.deployment_resource_id)) == 0 &&
                   document.generation == resource->epoch
               ? MESH_CONTROL_OK
               : MESH_CONTROL_CONFLICT;
  }
  default:
    return MESH_CONTROL_UNSUPPORTED;
  }
}

mesh_control_result_t mesh_control_intent_resource_validate_v1(
    const mesh_control_intent_resource_v1_t *resource) {
  if (!resource ||
      (resource->action != MESH_CONTROL_DESIRED_APPLY &&
       resource->action != MESH_CONTROL_DESIRED_DELETE) ||
      resource->resource_kind < MESH_CONTROL_RESOURCE_NETWORK ||
      resource->resource_kind > MESH_CONTROL_RESOURCE_DEPLOYMENT ||
      resource->resource_kind == MESH_CONTROL_RESOURCE_SERVICE ||
      resource->resource_kind == MESH_CONTROL_RESOURCE_ROUTE ||
      resource->resource_kind == MESH_CONTROL_RESOURCE_RELEASE ||
      bytes_zero(resource->mesh_id, sizeof(resource->mesh_id)) ||
      bytes_zero(resource->target_node_id,
                 sizeof(resource->target_node_id)) ||
      bytes_zero(resource->resource_id, sizeof(resource->resource_id)) ||
      resource->epoch == 0u ||
      resource->document_size > MESH_CONTROL_MMP_BODY_MAX_V1 -
                                    MESH_CONTROL_INTENT_HEADER_SIZE_V1)
    return MESH_CONTROL_INVALID_ARG;
  if (resource->action == MESH_CONTROL_DESIRED_DELETE)
    return resource->document == NULL && resource->document_size == 0u
               ? MESH_CONTROL_OK
               : MESH_CONTROL_INVALID_ARG;
  return validate_apply_document(resource);
}

static mesh_control_result_t request_validate(
    const mesh_control_intent_author_request_v1_t *request) {
  mesh_control_intent_resource_v1_t resource;
  mesh_control_result_t result;
  if (!request) return MESH_CONTROL_INVALID_ARG;
  memset(&resource, 0, sizeof(resource));
  resource.action = request->action;
  resource.resource_kind = request->resource_kind;
  memcpy(resource.mesh_id, request->mesh_id, sizeof(resource.mesh_id));
  memcpy(resource.target_node_id, request->target_node_id,
         sizeof(resource.target_node_id));
  memcpy(resource.resource_id, request->resource_id,
         sizeof(resource.resource_id));
  resource.epoch = request->epoch;
  resource.document = request->document;
  resource.document_size = request->document_size;
  result = mesh_control_intent_resource_validate_v1(&resource);
  if (result != MESH_CONTROL_OK) return result;
  if (bytes_zero(request->message_id, sizeof(request->message_id)) ||
      bytes_zero(request->request_id, sizeof(request->request_id)) ||
      bytes_zero(request->origin_node_id, sizeof(request->origin_node_id)) ||
      bytes_zero(request->session_id, sizeof(request->session_id)) ||
      request->sequence == 0u ||
      request->issued_at_ms == 0u ||
      request->expires_at_ms <= request->issued_at_ms ||
      request->expires_at_ms - request->issued_at_ms > 3600000u ||
      request->precondition_epoch >= request->epoch ||
      request->principal_epoch == 0u || request->incarnation == 0u ||
      request->certificate_serial == 0u ||
      request->forward_budget > 1u)
    return MESH_CONTROL_INVALID_ARG;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_intent_author_build_v1(
    const mesh_control_intent_author_request_v1_t *request,
    const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
    uint8_t *output, size_t output_capacity, size_t *out_size) {
  mesh_control_envelope_v1_t envelope;
  mesh_mgmt_sign_input_v1_t sign_input;
  uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  uint8_t *intent = NULL;
  uint8_t *payload = NULL;
  size_t intent_capacity;
  size_t intent_size = 0u;
  size_t payload_capacity;
  size_t payload_size = 0u;
  mesh_control_result_t result;
  if (out_size) *out_size = 0u;
  if (!private_key || !output || output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  result = request_validate(request);
  if (result != MESH_CONTROL_OK) return result;
  if (mesh_mgmt_ed25519_public_from_private(private_key, public_key) !=
      MESH_MGMT_CRYPTO_OK)
    return MESH_CONTROL_INVALID_STATE;
  intent_capacity = MESH_CONTROL_INTENT_HEADER_SIZE_V1 + request->document_size;
  payload_capacity = MESH_CONTROL_MMP_PAYLOAD_HEADER_SIZE_V1 + intent_capacity;
  intent = (uint8_t *)malloc(intent_capacity);
  payload = (uint8_t *)malloc(payload_capacity);
  if (!intent || !payload) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  if (mesh_control_intent_encode_v1(
          request->action, request->document, request->document_size, intent,
          intent_capacity, &intent_size) != MESH_CONTROL_OK) {
    result = MESH_CONTROL_INVALID_ARG;
    goto cleanup;
  }
  memset(&envelope, 0, sizeof(envelope));
  envelope.schema_version = MESH_CONTROL_SCHEMA_V1;
  envelope.kind = MESH_CONTROL_MESSAGE_INTENT;
  envelope.resource_kind = request->resource_kind;
  envelope.epoch = request->epoch;
  envelope.sequence = request->sequence;
  envelope.issued_at_ms = request->issued_at_ms;
  envelope.expires_at_ms = request->expires_at_ms;
  envelope.principal_epoch = request->principal_epoch;
  envelope.incarnation = request->incarnation;
  envelope.certificate_serial = request->certificate_serial;
  envelope.precondition_epoch = request->precondition_epoch;
  envelope.payload_size = intent_size;
  memcpy(envelope.message_id, request->message_id,
         sizeof(envelope.message_id));
  memcpy(envelope.request_id, request->request_id,
         sizeof(envelope.request_id));
  memcpy(envelope.mesh_id, request->mesh_id, sizeof(envelope.mesh_id));
  memcpy(envelope.origin_principal, public_key,
         sizeof(envelope.origin_principal));
  memcpy(envelope.origin_node_id, request->origin_node_id,
         sizeof(envelope.origin_node_id));
  memcpy(envelope.session_id, request->session_id,
         sizeof(envelope.session_id));
  memcpy(envelope.target_node_id, request->target_node_id,
         sizeof(envelope.target_node_id));
  memcpy(envelope.resource_id, request->resource_id,
         sizeof(envelope.resource_id));
  if (mesh_control_mmp_body_digest_v1(intent, intent_size,
                                      envelope.payload_digest) !=
          MESH_CONTROL_MMP_OK ||
      mesh_control_mmp_payload_encode_v1(
          &envelope, intent, intent_size, payload, payload_capacity,
          &payload_size) != MESH_CONTROL_MMP_OK) {
    result = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  memset(&sign_input, 0, sizeof(sign_input));
  sign_input.minor = MESH_MGMT_MINOR_V1;
  sign_input.kind = MESH_MGMT_KIND_CONTROL_FRAME;
  sign_input.private_key = private_key;
  sign_input.payload = payload;
  sign_input.payload_len = payload_size;
  memcpy(sign_input.header.mesh_id_hash, request->mesh_id,
         sizeof(sign_input.header.mesh_id_hash));
  memcpy(sign_input.header.origin_node_id, request->origin_node_id,
         sizeof(sign_input.header.origin_node_id));
  memcpy(sign_input.header.target_node_id, request->target_node_id,
         sizeof(sign_input.header.target_node_id));
  sign_input.header.principal_epoch = request->principal_epoch;
  sign_input.header.incarnation = request->incarnation;
  memcpy(sign_input.header.session_id, request->session_id,
         sizeof(sign_input.header.session_id));
  sign_input.header.origin_sequence = request->sequence;
  memcpy(sign_input.header.message_id, request->message_id,
         sizeof(sign_input.header.message_id));
  sign_input.header.issued_at_ms = request->issued_at_ms;
  sign_input.header.expires_at_ms = request->expires_at_ms;
  sign_input.header.forward_budget = request->forward_budget;
  sign_input.header.certificate_serial = request->certificate_serial;
  if (mesh_mgmt_envelope_sign_v1(&sign_input, output, output_capacity,
                                 out_size) != MESH_MGMT_ENVELOPE_OK) {
    result = *out_size > output_capacity ? MESH_CONTROL_RESOURCE_EXHAUSTED
                                         : MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  result = MESH_CONTROL_OK;

cleanup:
  if (payload) {
    mesh_mgmt_crypto_wipe(payload, payload_capacity);
    free(payload);
  }
  if (intent) {
    mesh_mgmt_crypto_wipe(intent, intent_capacity);
    free(intent);
  }
  mesh_mgmt_crypto_wipe(public_key, sizeof(public_key));
  if (result != MESH_CONTROL_OK && *out_size <= output_capacity)
    memset(output, 0, *out_size);
  return result;
}
