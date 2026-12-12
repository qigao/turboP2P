#include "mesh_product_resource_compiler.h"

#include "mesh_control_artifact.h"
#include "mesh_control_document.h"
#include "mesh_network_resource_id.h"

#include <json_parser.h>

#include <ctype.h>
#include <limits.h>
#include <string.h>

static int identifier_valid(const char *value, size_t size) {
  size_t index;
  if (!value || size == 0u || size >= MESH_PRODUCT_STORE_ID_CAPACITY_V1)
    return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.') return 0;
  }
  return 1;
}

static int hex_value(unsigned char ch) {
  if (ch >= '0' && ch <= '9') return (int)(ch - '0');
  if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a' + 10u);
  return -1;
}

static int bytes_nonzero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t value = 0u;
  for (index = 0u; index < size; ++index) value |= bytes[index];
  return value != 0u;
}

static int decode_hex(const char *text, size_t text_size, uint8_t *output,
                      size_t output_capacity, size_t *out_size) {
  size_t index;
  size_t size;
  if (!text || text_size == 0u || (text_size & 1u) != 0u || !output ||
      !out_size)
    return 0;
  size = text_size / 2u;
  *out_size = size;
  if (size > output_capacity) return 0;
  for (index = 0u; index < size; ++index) {
    int high = hex_value((unsigned char)text[index * 2u]);
    int low = hex_value((unsigned char)text[index * 2u + 1u]);
    if (high < 0 || low < 0) {
      memset(output, 0, size);
      return 0;
    }
    output[index] = (uint8_t)((high << 4) | low);
  }
  return 1;
}

static int json_u64(const json_value_t *value, uint64_t *out_value) {
  const char *text;
  size_t size = 0u;
  size_t index;
  uint64_t parsed = 0u;
  if (!value || json_type(value) != JSON_NUMBER || !out_value)
    return 0;
  text = json_number_text(value, &size);
  if (!text || size == 0u) return 0;
  for (index = 0u; index < size; ++index) {
    uint64_t digit;
    if (text[index] < '0' || text[index] > '9') return 0;
    digit = (uint64_t)(text[index] - '0');
    if (parsed > (UINT64_MAX - digit) / 10u) return 0;
    parsed = parsed * 10u + digit;
  }
  if (parsed == 0u || parsed > (uint64_t)INT64_MAX) return 0;
  *out_value = parsed;
  return 1;
}

static int json_number_is_one(const json_value_t *value) {
  uint64_t parsed = 0u;
  return json_u64(value, &parsed) && parsed == 1u;
}

static mesh_control_result_t validate_document(
    mesh_control_resource_kind_v1_t resource_kind, const uint8_t *document,
    size_t document_size, mesh_product_compiled_resource_v1_t *resource) {
  switch (resource_kind) {
  case MESH_CONTROL_RESOURCE_NETWORK: {
    mesh_control_network_document_v1_t decoded;
    if (mesh_control_network_document_decode_v1(document, document_size,
                                                &decoded) != MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    if (mesh_network_resource_id_v1(decoded.mesh_id, decoded.network_uid,
                                    resource->resource_digest) !=
            MESH_CONTROL_OK ||
        decoded.generation != resource->generation ||
        memcmp(decoded.managed_node_id, resource->target_node_id,
               sizeof(resource->target_node_id)) != 0)
      return MESH_CONTROL_CONFLICT;
    return MESH_CONTROL_OK;
  }
  case MESH_CONTROL_RESOURCE_FUNCTION: {
    mesh_control_function_spec_v1_t decoded;
    if (mesh_control_function_document_decode_v1(document, document_size,
                                                 &decoded) != MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    if (decoded.generation != resource->generation)
      return MESH_CONTROL_CONFLICT;
    memcpy(resource->resource_digest, decoded.function_id,
           sizeof(resource->resource_digest));
    return MESH_CONTROL_OK;
  }
  case MESH_CONTROL_RESOURCE_ARTIFACT: {
    mesh_control_artifact_document_v1_t decoded;
    if (mesh_control_artifact_document_decode_v1(document, document_size,
                                                 &decoded) != MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    memcpy(resource->resource_digest, decoded.artifact_id,
           sizeof(resource->resource_digest));
    return MESH_CONTROL_OK;
  }
  case MESH_CONTROL_RESOURCE_DEPLOYMENT: {
    mesh_control_deployment_document_v1_t decoded;
    if (mesh_control_deployment_document_decode_v1(document, document_size,
                                                   &decoded) !=
        MESH_CONTROL_OK)
      return MESH_CONTROL_INVALID_ARG;
    if (decoded.generation != resource->generation)
      return MESH_CONTROL_CONFLICT;
    memcpy(resource->resource_digest, decoded.deployment_resource_id,
           sizeof(resource->resource_digest));
    return MESH_CONTROL_OK;
  }
  default:
    return MESH_CONTROL_UNSUPPORTED;
  }
}

mesh_control_result_t mesh_product_resource_compile_apply_json_v1(
    mesh_control_resource_kind_v1_t resource_kind, const char *json,
    size_t json_size, uint8_t *document, size_t document_capacity,
    mesh_product_compiled_resource_v1_t *out_resource) {
  json_value_t *root = NULL;
  json_value_t *resource_id_value;
  json_value_t *target_value;
  json_value_t *document_value;
  const char *resource_id;
  const char *target;
  const char *document_hex;
  size_t resource_id_size;
  size_t target_size;
  size_t document_hex_size;
  size_t decoded_size = 0u;
  mesh_control_result_t result = MESH_CONTROL_INVALID_ARG;
  if (out_resource) memset(out_resource, 0, sizeof(*out_resource));
  if (!json || json_size == 0u || !document || document_capacity == 0u ||
      !out_resource ||
      (resource_kind != MESH_CONTROL_RESOURCE_NETWORK &&
       resource_kind != MESH_CONTROL_RESOURCE_FUNCTION &&
       resource_kind != MESH_CONTROL_RESOURCE_ARTIFACT &&
       resource_kind != MESH_CONTROL_RESOURCE_DEPLOYMENT))
    goto cleanup;
  root = json_parse(json, json_size);
  if (!root || json_type(root) != JSON_OBJECT ||
      json_object_size(root) != 5u)
    goto cleanup;
  {
    unsigned int seen = 0u;
    size_t key_index;
    for (key_index = 0u; key_index < json_object_size(root); ++key_index) {
      const char *key = json_object_key(root, key_index);
      unsigned int bit;
      if (!key) goto cleanup;
      if (strcmp(key, "schema_version") == 0)
        bit = 1u;
      else if (strcmp(key, "generation") == 0)
        bit = 2u;
      else if (strcmp(key, "resource_id") == 0)
        bit = 4u;
      else if (strcmp(key, "target_node_id") == 0)
        bit = 8u;
      else if (strcmp(key, "document_hex") == 0)
        bit = 16u;
      else
        goto cleanup;
      if ((seen & bit) != 0u) goto cleanup;
      seen |= bit;
    }
    if (seen != 31u) goto cleanup;
  }
  if (!json_number_is_one(json_object_get(root, "schema_version")) ||
      !json_u64(json_object_get(root, "generation"),
                &out_resource->generation))
    goto cleanup;
  resource_id_value = json_object_get(root, "resource_id");
  target_value = json_object_get(root, "target_node_id");
  document_value = json_object_get(root, "document_hex");
  if (!resource_id_value ||
      json_type(resource_id_value) != JSON_STRING ||
      !target_value || json_type(target_value) != JSON_STRING ||
      !document_value ||
      json_type(document_value) != JSON_STRING)
    goto cleanup;
  resource_id = json_string(resource_id_value);
  resource_id_size = json_string_len(resource_id_value);
  target = json_string(target_value);
  target_size = json_string_len(target_value);
  document_hex = json_string(document_value);
  document_hex_size = json_string_len(document_value);
  if (!identifier_valid(resource_id, resource_id_size) || target_size != 64u ||
      !decode_hex(target, target_size, out_resource->target_node_id,
                  sizeof(out_resource->target_node_id), &decoded_size) ||
      decoded_size != sizeof(out_resource->target_node_id) ||
      !bytes_nonzero(out_resource->target_node_id,
                     sizeof(out_resource->target_node_id)) ||
      !decode_hex(document_hex, document_hex_size, document,
                  document_capacity, &out_resource->document_size))
    goto cleanup;
  memcpy(out_resource->resource_id, resource_id, resource_id_size);
  out_resource->resource_id[resource_id_size] = '\0';
  result = validate_document(resource_kind, document,
                             out_resource->document_size, out_resource);
  if (result != MESH_CONTROL_OK) goto cleanup;
  result = MESH_CONTROL_OK;

cleanup:
  json_free(root);
  if (result != MESH_CONTROL_OK) {
    if (document && document_capacity > 0u)
      memset(document, 0, document_capacity);
    if (out_resource) memset(out_resource, 0, sizeof(*out_resource));
  }
  return result;
}
