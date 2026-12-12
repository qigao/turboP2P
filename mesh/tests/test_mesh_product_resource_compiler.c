#include "mesh_control_document.h"
#include "mesh_product_resource_compiler.h"
#include "tinytest.h"

#include <stdio.h>
#include <string.h>

static void encode_hex(const uint8_t *input, size_t input_size, char *output,
                       size_t output_capacity) {
  static const char HEX[] = "0123456789abcdef";
  size_t index;
  check_true(output_capacity >= input_size * 2u + 1u);
  if (output_capacity < input_size * 2u + 1u) return;
  for (index = 0u; index < input_size; ++index) {
    output[index * 2u] = HEX[input[index] >> 4u];
    output[index * 2u + 1u] = HEX[input[index] & 0x0fu];
  }
  output[input_size * 2u] = '\0';
}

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

static void test_compiler_revalidates_typed_document(void) {
  uint8_t canonical[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t decoded[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  char canonical_hex[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1 * 2u + 1u];
  char target_hex[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char json[2048];
  mesh_product_compiled_resource_v1_t compiled;
  uint8_t target[MESH_CONTROL_NODE_ID_SIZE];
  size_t canonical_size = make_function_document(canonical, sizeof(canonical));
  int json_size;

  memset(target, 0x46, sizeof(target));
  encode_hex(canonical, canonical_size, canonical_hex, sizeof(canonical_hex));
  encode_hex(target, sizeof(target), target_hex, sizeof(target_hex));
  json_size = snprintf(
      json, sizeof(json),
      "{\"schema_version\":1,\"resource_id\":\"edge-cache\","
      "\"target_node_id\":\"%s\",\"generation\":7,"
      "\"document_hex\":\"%s\"}",
      target_hex, canonical_hex);
  check_true(json_size > 0 && (size_t)json_size < sizeof(json));
  check_equal(mesh_product_resource_compile_apply_json_v1(
                   MESH_CONTROL_RESOURCE_FUNCTION, json, (size_t)json_size,
                   decoded, sizeof(decoded), &compiled),
               MESH_CONTROL_OK);
  check_equal(compiled.resource_id, "edge-cache");
  check_equal(compiled.generation, 7u);
  check_equal(compiled.document_size, canonical_size);
  check_equal(compiled.resource_digest[0], 0x31u);
  check_equal(compiled.target_node_id[0], 0x46u);
  check_equal(decoded, canonical, canonical_size);

  json_size = snprintf(
      json, sizeof(json),
      "{\"schema_version\":1,\"resource_id\":\"edge-cache\","
      "\"target_node_id\":\"%s\",\"generation\":8,"
      "\"document_hex\":\"%s\"}",
      target_hex, canonical_hex);
  check_equal(mesh_product_resource_compile_apply_json_v1(
                   MESH_CONTROL_RESOURCE_FUNCTION, json, (size_t)json_size,
                   decoded, sizeof(decoded), &compiled),
               MESH_CONTROL_CONFLICT);

  target_hex[0] = 'A';
  json_size = snprintf(
      json, sizeof(json),
      "{\"schema_version\":1,\"resource_id\":\"edge-cache\","
      "\"target_node_id\":\"%s\",\"generation\":7,"
      "\"document_hex\":\"%s\"}",
      target_hex, canonical_hex);
  check_equal(mesh_product_resource_compile_apply_json_v1(
                   MESH_CONTROL_RESOURCE_FUNCTION, json, (size_t)json_size,
                   decoded, sizeof(decoded), &compiled),
               MESH_CONTROL_INVALID_ARG);
}

spec("Product Controller resource compiler") {
  describe("strict JSON to canonical resource boundary") {
    it("revalidates resource identity, target and generation") {
      test_compiler_revalidates_typed_document();
    }
  }
}
