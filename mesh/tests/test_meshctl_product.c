#include "meshctl_product.h"
#include "tinytest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <aclapi.h>
#include <windows.h>
#else
#include <sys/stat.h>
#endif

typedef struct {
  char route[MESHCTL_PRODUCT_ROUTE_CAPACITY];
  char body[4096];
  char request_id[MESHCTL_PRODUCT_REQUEST_ID_CAPACITY];
  meshctl_controller_method_t method;
  uint32_t remaining_ms;
  uint64_t after_cursor;
  int calls;
  meshctl_controller_result_t result;
} fake_controller_t;

static meshctl_controller_result_t fake_watch(
    void *context, const meshctl_product_common_options_t *options,
    const char *route, uint64_t after_cursor, uint32_t remaining_ms,
    meshctl_controller_watch_event_fn event, void *event_context,
    int *out_status_code, uint64_t *out_last_cursor) {
  static const char first[] = "{\"state\":\"running\"}";
  static const char second[] = "{\"state\":\"succeeded\"}";
  fake_controller_t *fake = (fake_controller_t *)context;
  (void)options;
  fake->calls++;
  fake->remaining_ms = remaining_ms;
  fake->after_cursor = after_cursor;
  (void)snprintf(fake->route, sizeof(fake->route), "%s", route);
  if (event(event_context, after_cursor + 1u, first, sizeof(first) - 1u) != 0 ||
      event(event_context, after_cursor + 2u, second, sizeof(second) - 1u) != 0)
    return MESHCTL_CONTROLLER_PROTOCOL_ERROR;
  *out_status_code = 200;
  *out_last_cursor = after_cursor + 2u;
  return fake->result;
}

static meshctl_controller_result_t fake_request(
    void *context, const meshctl_product_common_options_t *options,
    const meshctl_controller_request_t *request, uint32_t remaining_ms,
    meshctl_controller_response_t *out_response) {
  static const char body[] =
      "{\"inventory_generation\":7,\"target_count\":2}";
  fake_controller_t *fake = (fake_controller_t *)context;
  (void)options;
  if (!request || !request->route ||
      request->body_size >= sizeof(fake->body))
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;
  fake->calls++;
  fake->remaining_ms = remaining_ms;
  fake->method = request->method;
  if (request->request_id)
    (void)snprintf(fake->request_id, sizeof(fake->request_id), "%s",
                   request->request_id);
  (void)snprintf(fake->route, sizeof(fake->route), "%s", request->route);
  if (request->body && request->body_size > 0u) {
    memcpy(fake->body, request->body, request->body_size);
    fake->body[request->body_size] = '\0';
  }
  out_response->body = (char *)malloc(sizeof(body));
  if (!out_response->body) return MESHCTL_CONTROLLER_NO_MEMORY;
  memcpy(out_response->body, body, sizeof(body));
  out_response->body_size = sizeof(body) - 1u;
  out_response->status_code = 200;
  return fake->result;
}

static meshctl_controller_result_t fake_query(
    void *context, const meshctl_product_common_options_t *options,
    const char *route, uint32_t remaining_ms,
    meshctl_controller_response_t *out_response) {
  static const char body[] = "{\"nodes\":[],\"generation\":7}";
  fake_controller_t *fake = (fake_controller_t *)context;
  (void)options;
  fake->calls++;
  fake->remaining_ms = remaining_ms;
  (void)snprintf(fake->route, sizeof(fake->route), "%s", route);
  out_response->body = (char *)malloc(sizeof(body));
  if (!out_response->body) return MESHCTL_CONTROLLER_NO_MEMORY;
  memcpy(out_response->body, body, sizeof(body));
  out_response->body_size = sizeof(body) - 1u;
  out_response->status_code = 200;
  return fake->result;
}

static char *make_credential_file(const char *suffix) {
  char *path = tt_make_temp_file("meshctl-product", suffix);
  if (!path) return NULL;
  if (tt_write_file(path, "test", 4u) != 0) {
    free(path);
    return NULL;
  }
#ifdef _WIN32
  {
    BYTE token_user_buffer[512];
    DWORD token_user_size = 0u;
    HANDLE token = NULL;
    PACL dacl = NULL;
    EXPLICIT_ACCESS_A ea;
    int acl_ok = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
        GetTokenInformation(token, TokenUser, token_user_buffer,
                            sizeof(token_user_buffer), &token_user_size)) {
      TOKEN_USER *token_user = (TOKEN_USER *)token_user_buffer;
      memset(&ea, 0, sizeof(ea));
      ea.grfAccessPermissions = GENERIC_ALL;
      ea.grfAccessMode = SET_ACCESS;
      ea.grfInheritance = NO_INHERITANCE;
      ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
      ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
      ea.Trustee.ptstrName = (LPSTR)token_user->User.Sid;
      if (SetEntriesInAclA(1u, &ea, NULL, &dacl) == ERROR_SUCCESS &&
          SetNamedSecurityInfoA(path, SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION |
                                    PROTECTED_DACL_SECURITY_INFORMATION,
                                NULL, NULL, dacl, NULL) == ERROR_SUCCESS) {
        acl_ok = 1;
      }
    }
    if (dacl) LocalFree(dacl);
    if (token) CloseHandle(token);
    if (!acl_ok) {
      (void)tt_remove_file(path);
      free(path);
      return NULL;
    }
  }
#else
  if (chmod(path, S_IRUSR | S_IWUSR) != 0) {
    (void)tt_remove_file(path);
    free(path);
    return NULL;
  }
#endif
  return path;
}

static void remove_credential_file(char *path) {
  if (!path) return;
  (void)tt_remove_file(path);
  free(path);
}

static void set_test_request_id(meshctl_product_command_t *command) {
  (void)snprintf(command->common.request_id,
                 sizeof(command->common.request_id), "%s",
                 "018f2f5e-7f34-7c41-8f30-4f7fc1031d52");
}

spec("meshctl product command core") {
  describe("typed recursive parsing") {
    it("builds an owned bounded nodes-list command") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {
          "meshctl", "nodes", "list", "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file",
          ca, "--cert-file", cert, "--key-file", key, "--timeout-ms",
          "5000", "--page-size", "25"};

      check_not_null(ca);
      check_not_null(cert);
      check_not_null(key);
      check_equal(meshctl_product_parse(17, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_NODES_LIST);
      check_equal(command.common.endpoint, "https://controller.example");
      check_equal(command.common.mesh, "demo");
      check_equal(command.common.timeout_ms, 5000u);
      check_equal(command.common.page_size, 25u);
      check_equal(strlen(command.common.request_id), 36u);

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("returns help without requiring credentials") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *argv[] = {"meshctl", "operations", "get", "--help"};

      check_equal(meshctl_product_parse(4, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_HELP);
      check_contains(diagnostic.message, "meshctl operations get");
      check_contains(diagnostic.message, "operation-id");
    }

    it("rejects plaintext Controller endpoints") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {"meshctl", "nodes", "list", "--endpoint",
                      "http://controller.example", "--mesh", "demo",
                      "--ca-file", ca, "--cert-file", cert, "--key-file",
                      key};

      check_equal(meshctl_product_parse(13, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_INVALID);
      check_equal(diagnostic.error_code, "invalid-context");

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("accepts an HTTPS origin with only a root path") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {"meshctl", "nodes", "list", "--endpoint",
                      "https://controller.example/", "--mesh", "demo",
                      "--ca-file", ca, "--cert-file", cert, "--key-file",
                      key};

      check_equal(meshctl_product_parse(13, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.common.endpoint, "https://controller.example/");

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("builds a canonical bounded placement-plan selector") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {
          "meshctl", "placements", "plan", "release:web-v42",
          "--selector", "role in [\"edge\",\"cache\"] && region==\"eu\"",
          "--endpoint", "https://controller.example", "--mesh", "demo",
          "--ca-file", ca, "--cert-file", cert, "--key-file", key};

      check_equal(meshctl_product_parse(16, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN);
      check_equal(command.args.placements_plan.subject, "release:web-v42");
      check_equal(command.args.placements_plan.selector_language_version,
                  SALTS_SELECTOR_LANGUAGE_VERSION_V1);
      check_equal(command.args.placements_plan.selector,
                  "(role in [\"cache\", \"edge\"] && region == \"eu\")");

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("rejects placement selectors outside the field allowlist") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {
          "meshctl", "placements", "plan", "release:web-v42",
          "--selector", "secret == \"x\"", "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};

      check_equal(meshctl_product_parse(16, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_INVALID);
      check_equal(diagnostic.error_code, "invalid-selector");
      check_contains(diagnostic.message, "not allowed");

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("parses bounded Network apply and drain-delete commands") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *document = make_credential_file("-network.json");
      char *apply_argv[] = {
          "meshctl", "networks", "apply", "-f", document, "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};
      char *delete_argv[] = {
          "meshctl", "networks", "delete", "production", "--drain-timeout-ms",
          "45000", "--endpoint", "https://controller.example", "--mesh", "demo",
          "--ca-file", ca, "--cert-file", cert, "--key-file", key};

      check_equal(meshctl_product_parse(15, apply_argv, &command, &diagnostic),
                  0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY);
      check_equal(command.args.networks_mutation.file, document);
      check_equal(meshctl_product_parse(16, delete_argv, &command, &diagnostic),
                  0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE);
      check_equal(command.args.networks_delete.network, "production");
      check_equal(45000u, command.args.networks_delete.drain_timeout_ms);

      remove_credential_file(document);
      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("parses Artifact Deployment and Function resource commands") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *document = make_credential_file("-resource.json");
      char *artifact_argv[] = {
          "meshctl", "artifacts", "apply", "-f", document, "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};
      char *deployment_argv[] = {
          "meshctl", "deployments", "plan", "-f", document, "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};
      char *function_argv[] = {
          "meshctl", "functions", "status", "edge-cache", "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};

      check_equal(meshctl_product_parse(15, artifact_argv, &command,
                                        &diagnostic),
                  0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY);
      check_equal(command.args.resource_document.file, document);
      check_equal(meshctl_product_parse(15, deployment_argv, &command,
                                        &diagnostic),
                  0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_PLAN);
      check_equal(command.args.resource_document.file, document);
      check_equal(meshctl_product_parse(14, function_argv, &command,
                                        &diagnostic),
                  0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STATUS);
      check_equal(command.args.resource_get.resource_id, "edge-cache");

      remove_credential_file(document);
      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }

    it("parses an operation watch with a nonnegative resume cursor") {
      meshctl_product_command_t command;
      meshctl_product_parse_diagnostic_t diagnostic;
      char *ca = make_credential_file("-ca.pem");
      char *cert = make_credential_file("-cert.pem");
      char *key = make_credential_file("-key.pem");
      char *argv[] = {
          "meshctl", "operations", "watch", "op-rollout-7",
          "--from-cursor", "41", "--endpoint",
          "https://controller.example", "--mesh", "demo", "--ca-file", ca,
          "--cert-file", cert, "--key-file", key};

      check_equal(meshctl_product_parse(16, argv, &command, &diagnostic), 0);
      check_equal(diagnostic.status, MESHCTL_PRODUCT_PARSE_OK);
      check_equal(command.kind, MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH);
      check_equal(command.args.operations_watch.operation_id, "op-rollout-7");
      check_equal(command.args.operations_watch.from_cursor, 41u);

      remove_credential_file(key);
      remove_credential_file(cert);
      remove_credential_file(ca);
    }
  }

  describe("deadline and execution") {
    it("uses one monotonic deadline without resetting its budget") {
      meshctl_deadline_t deadline;

      check_equal(meshctl_deadline_init_at(&deadline, 1000u, 5000u), 0);
      check_equal(meshctl_deadline_remaining_at(&deadline, 1000u), 5000u);
      check_equal(meshctl_deadline_remaining_at(&deadline, 3250u), 2750u);
      check_equal(meshctl_deadline_remaining_at(&deadline, 6000u), 0u);
      check_not_equal(
          meshctl_deadline_init_at(&deadline, UINT64_MAX - 2u, 5000u), 0);
    }

    it("maps a typed query to the documented Controller route") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();
      char output[128];
      size_t output_size;

      check_not_null(out);
      check_not_null(err);
      memset(&command, 0, sizeof(command));
      set_test_request_id(&command);
      memset(&fake, 0, sizeof(fake));
      memset(&client, 0, sizeof(client));
      command.kind = MESHCTL_PRODUCT_COMMAND_NODES_LIST;
      command.common.timeout_ms = 5000u;
      command.common.page_size = 25u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      client.query = fake_query;
      client.context = &fake;

      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.calls, 1);
      check_equal(fake.route, "/v1/meshes/demo/nodes?limit=25");
      check_true(fake.remaining_ms > 0u);
      check_true(fake.remaining_ms <= 5000u);
      rewind(out);
      output_size = fread(output, 1u, sizeof(output) - 1u, out);
      output[output_size] = '\0';
      check_equal(output, "{\"nodes\":[],\"generation\":7}\n");

      fclose(err);
      fclose(out);
    }

    it("sends a placement plan as a typed bounded POST request") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();

      check_not_null(out);
      check_not_null(err);
      memset(&command, 0, sizeof(command));
      set_test_request_id(&command);
      memset(&fake, 0, sizeof(fake));
      memset(&client, 0, sizeof(client));
      command.kind = MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN;
      command.common.timeout_ms = 5000u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      (void)snprintf(command.args.placements_plan.subject,
                     sizeof(command.args.placements_plan.subject),
                     "release:web-v42");
      command.args.placements_plan.selector_language_version =
          SALTS_SELECTOR_LANGUAGE_VERSION_V1;
      (void)snprintf(command.args.placements_plan.selector,
                     sizeof(command.args.placements_plan.selector),
                     "region == \"eu\"");
      client.request = fake_request;
      client.context = &fake;

      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.calls, 1);
      check_equal(fake.method, MESHCTL_CONTROLLER_METHOD_POST);
      check_equal(fake.route, "/v1/meshes/demo/placements:plan");
      check_contains(fake.body, "\"schema_version\":1");
      check_contains(fake.body, "\"subject\":\"release:web-v42\"");
      check_contains(fake.body, "\"selector\":\"region == \\\"eu\\\"\"");
      check_equal(fake.request_id, "018f2f5e-7f34-7c41-8f30-4f7fc1031d52");

      fclose(err);
      fclose(out);
    }

    it("sends Network plan documents and bounded drain-delete requests") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();
      char *document = tt_make_temp_file("meshctl-product", "-network.json");
      static const char json[] = "{\"schema_version\":1,\"name\":\"production\"}";

      check_not_null(out);
      check_not_null(err);
      check_not_null(document);
      check_equal(tt_write_file(document, json, sizeof(json) - 1u), 0);
      memset(&command, 0, sizeof(command));
      set_test_request_id(&command);
      memset(&fake, 0, sizeof(fake));
      memset(&client, 0, sizeof(client));
      command.kind = MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN;
      command.common.timeout_ms = 5000u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      (void)snprintf(command.args.networks_mutation.file,
                     sizeof(command.args.networks_mutation.file), "%s", document);
      client.request = fake_request;
      client.context = &fake;

      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.method, MESHCTL_CONTROLLER_METHOD_POST);
      check_equal(fake.route, "/v1/meshes/demo/networks:plan");
      check_equal(fake.body, json);

      memset(&fake, 0, sizeof(fake));
      command.kind = MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE;
      (void)snprintf(command.args.networks_delete.network,
                     sizeof(command.args.networks_delete.network), "production");
      command.args.networks_delete.drain_timeout_ms = 45000u;
      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.route, "/v1/meshes/demo/networks/production:delete");
      check_contains(fake.body, "\"drain_timeout_ms\":45000");

      (void)tt_remove_file(document);
      free(document);
      fclose(err);
      fclose(out);
    }

    it("maps runtime resource documents and actions to typed routes") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();
      char *document = tt_make_temp_file("meshctl-product", "-resource.json");
      static const char json[] =
          "{\"schema_version\":1,\"resource_id\":\"edge-cache\"}";

      check_not_null(out);
      check_not_null(err);
      check_not_null(document);
      check_equal(tt_write_file(document, json, sizeof(json) - 1u), 0);
      memset(&command, 0, sizeof(command));
      set_test_request_id(&command);
      memset(&fake, 0, sizeof(fake));
      memset(&client, 0, sizeof(client));
      command.common.timeout_ms = 5000u;
      command.common.page_size = 25u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      client.request = fake_request;
      client.context = &fake;

      command.kind = MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY;
      (void)snprintf(command.args.resource_document.file,
                     sizeof(command.args.resource_document.file), "%s",
                     document);
      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.method, MESHCTL_CONTROLLER_METHOD_POST);
      check_equal(fake.route, "/v1/meshes/demo/artifacts:apply");
      check_equal(fake.body, json);

      memset(&fake, 0, sizeof(fake));
      command.kind = MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_DELETE;
      (void)snprintf(command.args.resource_action.resource_id,
                     sizeof(command.args.resource_action.resource_id),
                     "edge-runtime");
      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.route,
                  "/v1/meshes/demo/deployments/edge-runtime:delete");
      check_equal(fake.body, "{\"schema_version\":1}");

      memset(&fake, 0, sizeof(fake));
      command.kind = MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STATUS;
      (void)snprintf(command.args.resource_get.resource_id,
                     sizeof(command.args.resource_get.resource_id),
                     "edge-cache");
      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.method, MESHCTL_CONTROLLER_METHOD_GET);
      check_equal(fake.route, "/v1/meshes/demo/functions/edge-cache:status");

      memset(&fake, 0, sizeof(fake));
      command.kind = MESHCTL_PRODUCT_COMMAND_OPERATIONS_CANCEL;
      (void)snprintf(command.args.resource_action.resource_id,
                     sizeof(command.args.resource_action.resource_id),
                     "op-rollout-7");
      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.method, MESHCTL_CONTROLLER_METHOD_POST);
      check_equal(fake.route, "/v1/meshes/demo/operations/op-rollout-7:cancel");
      check_equal(fake.body, "{\"schema_version\":1}");

      (void)tt_remove_file(document);
      free(document);
      fclose(err);
      fclose(out);
    }

    it("streams operation events as resumable bounded NDJSON") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();
      char output[256];
      size_t output_size;

      check_not_null(out);
      check_not_null(err);
      memset(&command, 0, sizeof(command));
      memset(&client, 0, sizeof(client));
      memset(&fake, 0, sizeof(fake));
      command.kind = MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH;
      command.common.timeout_ms = 5000u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      (void)snprintf(command.args.operations_watch.operation_id,
                     sizeof(command.args.operations_watch.operation_id),
                     "op-rollout-7");
      command.args.operations_watch.from_cursor = 41u;
      client.watch = fake_watch;
      client.context = &fake;

      check_equal(meshctl_product_execute(&command, &client, out, err), 0);
      check_equal(fake.calls, 1);
      check_equal(fake.after_cursor, 41u);
      check_equal(fake.route,
                  "/v1/meshes/demo/operations/op-rollout-7:watch?from_cursor=41");
      rewind(out);
      output_size = fread(output, 1u, sizeof(output) - 1u, out);
      output[output_size] = '\0';
      check_equal(output,
                  "{\"cursor\":42,\"data\":{\"state\":\"running\"}}\n"
                  "{\"cursor\":43,\"data\":{\"state\":\"succeeded\"}}\n");

      fclose(err);
      fclose(out);
    }

    it("releases a failed client response before returning") {
      meshctl_product_command_t command;
      meshctl_controller_client_t client;
      fake_controller_t fake;
      FILE *out = tmpfile();
      FILE *err = tmpfile();

      check_not_null(out);
      check_not_null(err);
      memset(&command, 0, sizeof(command));
      memset(&fake, 0, sizeof(fake));
      memset(&client, 0, sizeof(client));
      command.kind = MESHCTL_PRODUCT_COMMAND_NODES_LIST;
      command.common.timeout_ms = 5000u;
      command.common.page_size = 25u;
      (void)snprintf(command.common.mesh, sizeof(command.common.mesh), "demo");
      fake.result = MESHCTL_CONTROLLER_TIMEOUT;
      client.query = fake_query;
      client.context = &fake;

      check_equal(meshctl_product_execute(&command, &client, out, err), 7);
      check_equal(fake.calls, 1);

      fclose(err);
      fclose(out);
    }
  }
}
