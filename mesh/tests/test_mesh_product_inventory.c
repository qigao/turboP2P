#include "mesh_product_inventory.h"
#include "tinytest.h"

#include <core/clock.h>
#include <json_parser.h>

#include <stdio.h>
#include <string.h>

static const char TEST_CERTIFICATE_DIGEST[] = "sha256:0123456789abcdef0123456789abcdef"
                                              "0123456789abcdef0123456789abcdef";

typedef struct {
  mesh_product_inventory_node_config_v1_t nodes[3];
  mesh_product_inventory_tag_config_v1_t eu_tags[2];
  mesh_product_inventory_tag_config_v1_t us_tags[1];
  const char *eu_capabilities[2];
  const char *us_capabilities[1];
  const char *storage_capabilities[1];
  mesh_product_inventory_config_v1_t config;
} inventory_fixture_v1_t;

static const char *const SELECTOR_FIELDS[] = {"region",    "role",     "node.id",
                                              "node.name", "platform", "arch"};

static void configure(inventory_fixture_v1_t *fixture) {
  memset(fixture, 0, sizeof(*fixture));
  fixture->eu_tags[0].key = "tier";
  fixture->eu_tags[0].value = "gold";
  fixture->eu_tags[1].key = "site";
  fixture->eu_tags[1].value = "fra";
  fixture->us_tags[0].key = "tier";
  fixture->us_tags[0].value = "silver";
  fixture->eu_capabilities[0] = "native";
  fixture->eu_capabilities[1] = "cdn";
  fixture->us_capabilities[0] = "cdn";
  fixture->storage_capabilities[0] = "storage";

  memset(fixture->nodes[0].node_id, 0x30, MESH_CONTROL_NODE_ID_SIZE);
  fixture->nodes[0].node_name = "storage-eu";
  fixture->nodes[0].region = "eu";
  fixture->nodes[0].role = "storage";
  fixture->nodes[0].platform = "windows";
  fixture->nodes[0].arch = "x86_64";
  fixture->nodes[0].capabilities = fixture->storage_capabilities;
  fixture->nodes[0].capability_count = 1u;
  fixture->nodes[0].identity_policy_generation = 3u;

  memset(fixture->nodes[1].node_id, 0x10, MESH_CONTROL_NODE_ID_SIZE);
  fixture->nodes[1].node_name = "edge-eu-a";
  fixture->nodes[1].region = "eu";
  fixture->nodes[1].role = "edge";
  fixture->nodes[1].platform = "linux";
  fixture->nodes[1].arch = "x86_64";
  fixture->nodes[1].tags = fixture->eu_tags;
  fixture->nodes[1].tag_count = 2u;
  fixture->nodes[1].capabilities = fixture->eu_capabilities;
  fixture->nodes[1].capability_count = 2u;
  fixture->nodes[1].identity_policy_generation = 1u;

  memset(fixture->nodes[2].node_id, 0x20, MESH_CONTROL_NODE_ID_SIZE);
  fixture->nodes[2].node_name = "edge-us-a";
  fixture->nodes[2].region = "us";
  fixture->nodes[2].role = "edge";
  fixture->nodes[2].platform = "linux";
  fixture->nodes[2].arch = "arm64";
  fixture->nodes[2].tags = fixture->us_tags;
  fixture->nodes[2].tag_count = 1u;
  fixture->nodes[2].capabilities = fixture->us_capabilities;
  fixture->nodes[2].capability_count = 1u;
  fixture->nodes[2].identity_policy_generation = 2u;

  fixture->config.mesh = "production";
  fixture->config.inventory_generation = 7u;
  fixture->config.nodes = fixture->nodes;
  fixture->config.node_count = 3u;
  fixture->config.node_capacity = 8u;
  fixture->config.tag_capacity = 8u;
  fixture->config.capability_capacity = 8u;
  fixture->config.string_byte_capacity = 4096u;
  fixture->config.max_plan_targets = 2u;
}

static void make_node_hex(uint8_t byte, char output[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u]) {
  static const char digits[] = "0123456789abcdef";
  size_t index;
  for (index = 0u; index < MESH_CONTROL_NODE_ID_SIZE; ++index) {
    output[index * 2u] = digits[byte >> 4u];
    output[index * 2u + 1u] = digits[byte & 0x0fu];
  }
  output[MESH_CONTROL_NODE_ID_SIZE * 2u] = '\0';
}

static selector_program_t *compile_selector(const char *source, char *canonical,
                                            size_t canonical_capacity,
                                            mesh_product_placement_plan_v1_t *request) {
  selector_schema_v1_t schema;
  selector_diagnostic_v1_t diagnostic;
  selector_program_t *program = NULL;
  size_t canonical_size = 0u;
  memset(&schema, 0, sizeof(schema));
  schema.size = SALTS_SELECTOR_SCHEMA_V1_SIZE;
  schema.allowed_fields = SELECTOR_FIELDS;
  schema.allowed_field_count = sizeof(SELECTOR_FIELDS) / sizeof(SELECTOR_FIELDS[0]);
  schema.allow_tag_fields = 1;
  memset(&diagnostic, 0, sizeof(diagnostic));
  diagnostic.size = SALTS_SELECTOR_DIAGNOSTIC_V1_SIZE;
  check_equal(selector_compile_v1(source, strlen(source), &schema, &program, &diagnostic),
              SALTS_SELECTOR_OK);
  if (!program)
    return NULL;
  check_equal(selector_program_canonical_v1(program, canonical, canonical_capacity,
                                            &canonical_size, &diagnostic),
              SALTS_SELECTOR_OK);
  memset(request, 0, sizeof(*request));
  request->selector_language_version = SALTS_SELECTOR_LANGUAGE_VERSION_V1;
  request->subject = "release:web-v42";
  request->selector = canonical;
  request->selector_program = program;
  request->predicate_count = selector_program_predicate_count(program);
  request->deadline_ms = monotonic_ms() + 1000u;
  /* The Iris adapter owns canonical selector hashing. This lower-layer test
   * supplies an opaque, non-zero digest and verifies that placement binds it. */
  memset(request->selector_digest, 0x5au, sizeof(request->selector_digest));
  return program;
}

static void extract_selection_digest(const char *json,
                                     char output[MESH_CONTROL_DIGEST_SIZE * 2u + 1u]) {
  static const char prefix[] = "\"selection_digest\":\"sha256:";
  const char *start = strstr(json, prefix);
  check_not_null(start);
  if (!start) {
    output[0] = '\0';
    return;
  }
  start += sizeof(prefix) - 1u;
  memcpy(output, start, MESH_CONTROL_DIGEST_SIZE * 2u);
  output[MESH_CONTROL_DIGEST_SIZE * 2u] = '\0';
}

static void check_json(const char *json, size_t json_size) {
  json_value_t *document = json_parse(json, json_size);
  check_not_null(document);
  json_free(document);
}

static mesh_control_result_t authorize_inventory(void *context, const char *peer_certificate_sha256,
                                                 const char *mesh,
                                                 mesh_product_query_kind_v1_t query_kind) {
  (void)context;
  if (!peer_certificate_sha256 || strcmp(peer_certificate_sha256, TEST_CERTIFICATE_DIGEST) != 0 ||
      !mesh || strcmp(mesh, "production") != 0 ||
      (query_kind != MESH_PRODUCT_QUERY_NODES_LIST && query_kind != MESH_PRODUCT_QUERY_NODE_GET &&
       query_kind != MESH_PRODUCT_QUERY_PLACEMENT_PLAN))
    return MESH_CONTROL_CONFLICT;
  return MESH_CONTROL_OK;
}

static void test_queries_owned_sorted_inventory_and_online_snapshot(void) {
  inventory_fixture_v1_t fixture;
  mesh_product_inventory_v1_t inventory = {0};
  mesh_product_inventory_stats_v1_t stats;
  char output[4096];
  char node_10[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char node_20[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  size_t output_size = 0u;
  configure(&fixture);
  make_node_hex(0x10u, node_10);
  make_node_hex(0x20u, node_20);
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config), MESH_CONTROL_OK);
  check_equal(mesh_product_inventory_set_online_v1(&inventory, fixture.nodes[2].node_id, 1u),
               MESH_CONTROL_OK);
  check_equal(mesh_product_inventory_set_online_v1(&inventory, fixture.nodes[2].node_id, 1u),
               MESH_CONTROL_OK);
  check_equal(mesh_product_inventory_query_v1(&inventory, MESH_PRODUCT_QUERY_NODES_LIST,
                                               "production", NULL, 2u, output, sizeof(output),
                                               &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"generation\":7");
  check_contains(output, "\"node_name\":\"edge-eu-a\"");
  check_contains(output, "\"capabilities\":[\"cdn\",\"native\"]");
  check_contains(output, "\"tags\":{\"site\":\"fra\",\"tier\":\"gold\"}");
  check_contains(output, "\"node_name\":\"edge-us-a\",\"online\":true");
  check_contains(output, node_10);
  check_contains(output, node_20);
  check_contains(output, "\"next_cursor\":\"");
  check_true(strstr(output, node_10) < strstr(output, node_20));

  check_equal(mesh_product_inventory_query_v1(&inventory, MESH_PRODUCT_QUERY_NODE_GET,
                                               "production", node_20, 0u, output, sizeof(output),
                                               &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"arch\":\"arm64\"");
  check_contains(output, "\"region\":\"us\"");
  check_contains(output, "\"session_generation\":2");

  memset(output, 'X', sizeof(output));
  check_equal(mesh_product_inventory_query_v1(&inventory, MESH_PRODUCT_QUERY_NODES_LIST,
                                               "production", NULL, 3u, output, 32u, &output_size),
               MESH_CONTROL_RESOURCE_EXHAUSTED);
  check_true(output_size > 32u);
  check_equal(output[0], 'X');
  check_equal(mesh_product_inventory_query_v1(&inventory, MESH_PRODUCT_QUERY_NODES_LIST, "other",
                                               NULL, 3u, output, sizeof(output), &output_size),
               MESH_CONTROL_EMPTY);
  check_equal(mesh_product_inventory_get_stats_v1(&inventory, &stats), MESH_CONTROL_OK);
  check_equal(stats.inventory_generation, 7u);
  check_equal(stats.session_generation, 2u);
  check_equal(stats.nodes, 3u);
  check_equal(stats.online_nodes, 1u);
  check_equal(stats.tags, 3u);
  check_equal(stats.capabilities, 4u);
  {
    uint8_t unknown[MESH_CONTROL_NODE_ID_SIZE];
    memset(unknown, 0x40, sizeof(unknown));
    check_equal(mesh_product_inventory_set_online_v1(&inventory, unknown, 1u), MESH_CONTROL_EMPTY);
  }
  mesh_product_inventory_destroy_v1(&inventory);
}

static void test_plans_deterministically_from_controller_metadata(void) {
  inventory_fixture_v1_t fixture;
  mesh_product_inventory_v1_t inventory = {0};
  mesh_product_placement_plan_v1_t request;
  selector_program_t *program;
  char canonical[512];
  char output[4096];
  char first_digest[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char second_digest[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char node_10[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  size_t output_size = 0u;
  configure(&fixture);
  make_node_hex(0x10u, node_10);
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config), MESH_CONTROL_OK);
  program = compile_selector("region == \"eu\" && capability(\"cdn\")", canonical,
                             sizeof(canonical), &request);
  check_not_null(program);
  if (!program)
    goto cleanup;
  check_equal(mesh_product_inventory_plan_v1(&inventory, "production", &request, output,
                                              sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"inventory_generation\":7");
  check_contains(output, "\"target_count\":1");
  check_contains(output, node_10);
  check_contains(output, "\"online\":false");
  extract_selection_digest(output, first_digest);

  check_equal(mesh_product_inventory_set_online_v1(&inventory, fixture.nodes[1].node_id, 1u),
               MESH_CONTROL_OK);
  check_equal(mesh_product_inventory_plan_v1(&inventory, "production", &request, output,
                                              sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"session_generation\":2");
  check_contains(output, "\"online\":true");
  extract_selection_digest(output, second_digest);
  check_equal(first_digest, second_digest);

  selector_program_destroy(program);
  program = compile_selector("has(node.id)", canonical, sizeof(canonical), &request);
  check_not_null(program);
  check_equal(mesh_product_inventory_plan_v1(&inventory, "production", &request, output,
                                              sizeof(output), &output_size),
               MESH_CONTROL_RESOURCE_EXHAUSTED);
  memset(output, 'X', sizeof(output));
  request.selector_digest[0] = 0u;
  memset(request.selector_digest + 1u, 0u, sizeof(request.selector_digest) - 1u);
  check_equal(mesh_product_inventory_plan_v1(&inventory, "production", &request, output,
                                              sizeof(output), &output_size),
               MESH_CONTROL_INVALID_ARG);
  check_equal(output[0], 'X');
  memset(request.selector_digest, 0x5au, sizeof(request.selector_digest));
  request.deadline_ms = monotonic_ms();
  check_equal(mesh_product_inventory_plan_v1(&inventory, "production", &request, output,
                                              sizeof(output), &output_size),
               MESH_CONTROL_TIMEOUT);

cleanup:
  selector_program_destroy(program);
  mesh_product_inventory_destroy_v1(&inventory);
}

static void test_iris_authorizes_recompiles_and_plans_from_inventory(void) {
  static const char request[] = "{\"schema_version\":1,\"subject\":\"release:web-v42\","
                                "\"selector_language_version\":1,"
                                "\"selector\":\"region == \\\"eu\\\" && capability(\\\"cdn\\\")\"}";
  inventory_fixture_v1_t fixture;
  mesh_product_inventory_v1_t inventory = {0};
  mesh_product_controller_iris_v1_t adapter;
  mesh_product_controller_iris_config_v1_t config;
  mesh_product_controller_iris_stats_v1_t stats;
  char output[4096];
  char node_10[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  size_t output_size = 0u;
  configure(&fixture);
  make_node_hex(0x10u, node_10);
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config), MESH_CONTROL_OK);
  memset(&config, 0, sizeof(config));
  config.authorize = authorize_inventory;
  config.query = mesh_product_inventory_query_v1;
  config.plan = mesh_product_inventory_plan_v1;
  config.context = &inventory;
  config.max_response_bytes = sizeof(output);
  config.max_page_items = 100u;
  config.max_plan_request_bytes = 4096u;
  config.plan_timeout_ms = 30000u;
  check_equal(mesh_product_controller_iris_init_v1(&adapter, &config), MESH_CONTROL_OK);

  check_equal(mesh_product_controller_iris_plan_json_v1(
                   &adapter, TEST_CERTIFICATE_DIGEST, "production", request, sizeof(request) - 1u,
                   output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"target_count\":1");
  check_contains(output, node_10);
  check_contains(output, "\"selector_digest\":\"sha256:");

  check_equal(mesh_product_controller_iris_query_v1(
                   &adapter, TEST_CERTIFICATE_DIGEST, MESH_PRODUCT_QUERY_NODES_LIST, "production",
                   NULL, 3u, output, sizeof(output), &output_size),
               MESH_CONTROL_OK);
  check_json(output, output_size);
  check_contains(output, "\"generation\":7");
  check_contains(output, "\"node_name\":\"edge-eu-a\"");
  check_equal(mesh_product_controller_iris_get_stats_v1(&adapter, &stats), MESH_CONTROL_OK);
  check_equal(stats.received, 2u);
  check_equal(stats.authorized, 2u);
  check_equal(stats.succeeded, 2u);

  check_equal(mesh_product_controller_iris_close_v1(&adapter), MESH_CONTROL_OK);
  mesh_product_controller_iris_destroy_v1(&adapter);
  mesh_product_inventory_destroy_v1(&inventory);
}

static void test_rejects_ambiguous_or_unbounded_inventory(void) {
  inventory_fixture_v1_t fixture;
  mesh_product_inventory_v1_t inventory = {0};
  mesh_product_inventory_tag_config_v1_t duplicate_tags[2] = {{"tier", "gold"}, {"tier", "silver"}};
  configure(&fixture);
  memcpy(fixture.nodes[2].node_id, fixture.nodes[1].node_id, MESH_CONTROL_NODE_ID_SIZE);
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config), MESH_CONTROL_CONFLICT);
  check_null(inventory.impl);

  configure(&fixture);
  fixture.nodes[1].tags = duplicate_tags;
  fixture.nodes[1].tag_count = 2u;
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config), MESH_CONTROL_CONFLICT);
  check_null(inventory.impl);

  configure(&fixture);
  fixture.config.string_byte_capacity = 8u;
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config),
               MESH_CONTROL_INVALID_ARG);
  check_null(inventory.impl);

  configure(&fixture);
  fixture.nodes[0].node_name = "unsafe\"name";
  check_equal(mesh_product_inventory_init_v1(&inventory, &fixture.config),
               MESH_CONTROL_INVALID_ARG);
  check_null(inventory.impl);
}

spec("Product Controller authoritative inventory") {
  describe("bounded immutable metadata and derived session state") {
    it("serves deterministic node queries without trusting HELLO metadata") {
      test_queries_owned_sorted_inventory_and_online_snapshot();
    }
    it("evaluates selector plans over one inventory generation") {
      test_plans_deterministically_from_controller_metadata();
    }
    it("connects Iris authorization and canonical selector compilation to inventory") {
      test_iris_authorizes_recompiles_and_plans_from_inventory();
    }
    it("rejects duplicate, unsafe and over-capacity snapshots") {
      test_rejects_ambiguous_or_unbounded_inventory();
    }
  }
}
