#include "mesh_product_controller_iris.h"

#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <core/uuid.h>
#include <crypto/sha256.h>
#include <json_parser.h>
#include <selector.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  MESH_PRODUCT_CONTROLLER_MAX_RESPONSE_BYTES_V1 = 1024 * 1024,
  MESH_PRODUCT_CONTROLLER_MAX_PAGE_ITEMS_V1 = 1000,
  MESH_PRODUCT_CONTROLLER_MAX_PLAN_REQUEST_BYTES_V1 = 64 * 1024,
  MESH_PRODUCT_CONTROLLER_MAX_PLAN_TIMEOUT_MS_V1 = 120000,
  MESH_PRODUCT_CONTROLLER_SUBJECT_CAPACITY_V1 = 257,
  MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1 = 129,
  MESH_PRODUCT_CONTROLLER_SHA256_HEX_SIZE = 64,
  MESH_PRODUCT_CONTROLLER_MAX_WATCH_EVENT_BYTES_V1 = 64 * 1024,
  MESH_PRODUCT_CONTROLLER_MAX_WATCH_EVENTS_V1 = 1024,
  MESH_PRODUCT_CONTROLLER_MAX_WATCH_TIMEOUT_MS_V1 = 30000,
  MESH_PRODUCT_CONTROLLER_WATCH_FRAME_OVERHEAD_V1 = 128
};

static const char MESH_PRODUCT_CONTROLLER_SHA256_PREFIX[] = "sha256:";
static const char *const MESH_PRODUCT_SELECTOR_FIELDS_V1[] = {"region",    "role",     "node.id",
                                                              "node.name", "platform", "arch"};

static int identifier_valid(const char *value) {
  size_t index;
  size_t size;
  if (!value)
    return 0;
  size = strlen(value);
  if (size == 0u || size >= MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1)
    return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.')
      return 0;
  }
  return 1;
}

static int placement_subject_valid(const char *value) {
  static const char prefix[] = "release:";
  if (!value || strlen(value) >= MESH_PRODUCT_CONTROLLER_SUBJECT_CAPACITY_V1 ||
      strncmp(value, prefix, sizeof(prefix) - 1u) != 0)
    return 0;
  return identifier_valid(value + sizeof(prefix) - 1u);
}

static int certificate_digest_valid(const char *value) {
  size_t index;
  if (!value || strlen(value) != MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1 - 1u)
    return 0;
  if (strncmp(value, MESH_PRODUCT_CONTROLLER_SHA256_PREFIX,
              sizeof(MESH_PRODUCT_CONTROLLER_SHA256_PREFIX) - 1u) != 0)
    return 0;
  for (index = sizeof(MESH_PRODUCT_CONTROLLER_SHA256_PREFIX) - 1u;
       index < MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1 - 1u; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
      return 0;
  }
  return index - (sizeof(MESH_PRODUCT_CONTROLLER_SHA256_PREFIX) - 1u) ==
         MESH_PRODUCT_CONTROLLER_SHA256_HEX_SIZE;
}

static int extract_peer_certificate_sha256(const chttp_server_request_view *req,
                                           char out_cert[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1]) {
  size_t length;
  if (!req || !req->peer_certificate_sha256 || !out_cert)
    return -1;
  out_cert[0] = '\0';
  length = strlen(req->peer_certificate_sha256);
  if (length == MESH_PRODUCT_CONTROLLER_SHA256_HEX_SIZE) {
    int written = snprintf(out_cert, MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1, "sha256:%s",
                           req->peer_certificate_sha256);
    if (written != (int)(MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1 - 1u)) {
      out_cert[0] = '\0';
      return -1;
    }
    return certificate_digest_valid(out_cert) ? 0 : -1;
  }
  if (length == MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1 - 1u &&
      certificate_digest_valid(req->peer_certificate_sha256)) {
    memcpy(out_cert, req->peer_certificate_sha256, MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1);
    return 0;
  }
  return -1;
}

static int extract_query_param(const char *target, const char *name, char *output,
                               size_t output_capacity) {
  const char *query;
  size_t name_len;
  if (!target || !name || !output || output_capacity == 0u)
    return 0;
  output[0] = '\0';
  query = strchr(target, '?');
  if (!query)
    return 0;
  ++query;
  name_len = strlen(name);
  while (*query != '\0') {
    const char *amp = strchr(query, '&');
    size_t pair_len = amp ? (size_t)(amp - query) : strlen(query);
    if (pair_len > name_len && strncmp(query, name, name_len) == 0 && query[name_len] == '=') {
      size_t value_len = pair_len - name_len - 1u;
      if (value_len >= output_capacity)
        return 0;
      memcpy(output, query + name_len + 1u, value_len);
      output[value_len] = '\0';
      return 1;
    }
    if (!amp)
      break;
    query = amp + 1;
  }
  return 0;
}

static int request_id_valid(const char *value) {
  uuid_t uuid;
  char canonical[SALTS_UUID_STRING_SIZE];
  return value && uuid_parse_text(value, uuid) == 0 &&
         uuid_format(uuid, canonical, sizeof(canonical)) == 0 &&
         strcmp(value, canonical) == 0;
}

static int parse_page_limit(const char *value, uint32_t maximum, uint32_t *out_value) {
  uint32_t parsed = 0u;
  const unsigned char *cursor = (const unsigned char *)value;
  if (!value || value[0] == '\0' || !out_value)
    return 0;
  while (*cursor != '\0') {
    uint32_t digit;
    if (*cursor < '0' || *cursor > '9')
      return 0;
    digit = (uint32_t)(*cursor - '0');
    if (parsed > (UINT32_MAX - digit) / 10u)
      return 0;
    parsed = parsed * 10u + digit;
    ++cursor;
  }
  if (parsed == 0u || parsed > maximum)
    return 0;
  *out_value = parsed;
  return 1;
}

static int parse_event_cursor(const char *value, uint64_t *out_value) {
  uint64_t parsed = 0u;
  const unsigned char *cursor = (const unsigned char *)value;
  if (!value || value[0] == '\0' || !out_value)
    return 0;
  while (*cursor != '\0') {
    uint64_t digit;
    if (*cursor < '0' || *cursor > '9')
      return 0;
    digit = (uint64_t)(*cursor - '0');
    if (parsed > (UINT64_MAX - digit) / 10u)
      return 0;
    parsed = parsed * 10u + digit;
    ++cursor;
  }
  *out_value = parsed;
  return 1;
}

static int query_kind_is_list(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_NODES_LIST || kind == MESH_PRODUCT_QUERY_OPERATIONS_LIST ||
         kind == MESH_PRODUCT_QUERY_NETWORKS_LIST || kind == MESH_PRODUCT_QUERY_ARTIFACTS_LIST ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENTS_LIST || kind == MESH_PRODUCT_QUERY_FUNCTION_CATALOG;
}

static int query_kind_is_get(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_NODE_GET || kind == MESH_PRODUCT_QUERY_OPERATION_GET ||
         kind == MESH_PRODUCT_QUERY_NETWORK_GET || kind == MESH_PRODUCT_QUERY_ARTIFACT_GET ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_GET || kind == MESH_PRODUCT_QUERY_FUNCTION_GET ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_STATUS;
}

static mesh_control_result_t validate_json_callback_output(
    mesh_product_controller_iris_v1_t *adapter, mesh_control_result_t callback_result, char *output,
    size_t output_capacity, size_t produced, size_t maximum, size_t *out_size) {
  json_value_t *json = NULL;
  if (callback_result != MESH_CONTROL_OK || produced == 0u || produced > output_capacity ||
      produced > maximum) {
    atomic_fetch_add_explicit(&adapter->rejected_source, 1u, memory_order_relaxed);
    memset(output, 0, output_capacity);
    *out_size = produced;
    return callback_result == MESH_CONTROL_OK ? MESH_CONTROL_INVALID_STATE : callback_result;
  }
  json = json_parse(output, produced);
  if (!json) {
    atomic_fetch_add_explicit(&adapter->rejected_source, 1u, memory_order_relaxed);
    memset(output, 0, produced);
    return MESH_CONTROL_INVALID_STATE;
  }
  json_free(json);
  *out_size = produced;
  atomic_fetch_add_explicit(&adapter->succeeded, 1u, memory_order_relaxed);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_iris_query_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    mesh_product_query_kind_v1_t query_kind, const char *mesh, const char *resource_id,
    uint32_t page_limit, char *output, size_t output_capacity, size_t *out_size) {
  mesh_control_result_t result;
  size_t produced = 0u;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !certificate_digest_valid(peer_certificate_sha256) ||
      !identifier_valid(mesh) || !out_size || !output || output_capacity == 0u ||
      (!query_kind_is_list(query_kind) && !query_kind_is_get(query_kind)) ||
      (query_kind_is_list(query_kind)
           ? page_limit == 0u || page_limit > adapter->config.max_page_items || resource_id != NULL
           : page_limit != 0u || !identifier_valid(resource_id))) {
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result =
      adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh, query_kind);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  result = adapter->config.query(adapter->config.context, query_kind, mesh, resource_id, page_limit,
                                 output, output_capacity, &produced);
  return validate_json_callback_output(adapter, result, output, output_capacity, produced,
                                       adapter->config.max_response_bytes, out_size);
}

static mesh_control_result_t plan_authorized_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *mesh, const char *subject,
    uint32_t selector_language_version, const char *selector, size_t selector_size, char *output,
    size_t output_capacity, size_t *out_size) {
  selector_schema_v1_t schema;
  selector_diagnostic_v1_t selector_diagnostic;
  selector_program_t *program = NULL;
  mesh_product_placement_plan_v1_t request;
  char *canonical = NULL;
  size_t canonical_size = 0u;
  size_t produced = 0u;
  mesh_control_result_t result;
  int selector_result;
  if (!placement_subject_valid(subject) ||
      selector_language_version != SALTS_SELECTOR_LANGUAGE_VERSION_V1 || !selector ||
      selector_size == 0u || selector_size > SALTS_SELECTOR_MAX_SOURCE_BYTES_V1 ||
      memchr(selector, '\0', selector_size) != NULL) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(&schema, 0, sizeof(schema));
  schema.size = SALTS_SELECTOR_SCHEMA_V1_SIZE;
  schema.allowed_fields = MESH_PRODUCT_SELECTOR_FIELDS_V1;
  schema.allowed_field_count =
      sizeof(MESH_PRODUCT_SELECTOR_FIELDS_V1) / sizeof(MESH_PRODUCT_SELECTOR_FIELDS_V1[0]);
  schema.allow_tag_fields = 1;
  memset(&selector_diagnostic, 0, sizeof(selector_diagnostic));
  selector_diagnostic.size = SALTS_SELECTOR_DIAGNOSTIC_V1_SIZE;
  selector_result =
      selector_compile_v1(selector, selector_size, &schema, &program, &selector_diagnostic);
  if (selector_result != SALTS_SELECTOR_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return selector_result == SALTS_SELECTOR_RESOURCE_LIMIT ? MESH_CONTROL_RESOURCE_EXHAUSTED
                                                            : MESH_CONTROL_INVALID_ARG;
  }
  selector_result =
      selector_program_canonical_v1(program, NULL, 0u, &canonical_size, &selector_diagnostic);
  if (selector_result != SALTS_SELECTOR_OK ||
      canonical_size > SALTS_SELECTOR_MAX_CANONICAL_BYTES_V1) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  canonical = (char *)malloc(canonical_size + 1u);
  if (!canonical) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  selector_result = selector_program_canonical_v1(program, canonical, canonical_size + 1u,
                                                  &canonical_size, &selector_diagnostic);
  if (selector_result != SALTS_SELECTOR_OK) {
    result = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  memset(&request, 0, sizeof(request));
  request.selector_language_version = SALTS_SELECTOR_LANGUAGE_VERSION_V1;
  request.subject = subject;
  request.selector = canonical;
  if (salts_crypto_sha256(canonical, canonical_size, request.selector_digest) !=
      SALTS_CRYPTO_OK) {
    result = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  request.selector_program = program;
  request.predicate_count = selector_program_predicate_count(program);
  request.deadline_ms = monotonic_ms();
  if (request.deadline_ms > UINT64_MAX - adapter->config.plan_timeout_ms) {
    result = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  request.deadline_ms += adapter->config.plan_timeout_ms;
  result = adapter->config.plan(adapter->config.context, mesh, &request, output, output_capacity,
                                &produced);
  result = validate_json_callback_output(adapter, result, output, output_capacity, produced,
                                         adapter->config.max_response_bytes, out_size);

cleanup:
  free(canonical);
  selector_program_destroy(program);
  return result;
}

mesh_control_result_t mesh_product_controller_iris_plan_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    const char *mesh, const char *subject, uint32_t selector_language_version, const char *selector,
    size_t selector_size, char *output, size_t output_capacity, size_t *out_size) {
  mesh_control_result_t result;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !adapter->config.plan ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) ||
      !placement_subject_valid(subject) ||
      selector_language_version != SALTS_SELECTOR_LANGUAGE_VERSION_V1 || !selector ||
      selector_size == 0u || selector_size > SALTS_SELECTOR_MAX_SOURCE_BYTES_V1 ||
      memchr(selector, '\0', selector_size) != NULL || !output || output_capacity == 0u ||
      !out_size)
    return MESH_CONTROL_INVALID_ARG;
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh,
                                     MESH_PRODUCT_QUERY_PLACEMENT_PLAN);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  return plan_authorized_v1(adapter, mesh, subject, selector_language_version, selector,
                            selector_size, output, output_capacity, out_size);
}

static int begin_callback(mesh_product_controller_iris_v1_t *adapter) {
  if (!adapter || !adapter->initialized)
    return 0;
  atomic_fetch_add_explicit(&adapter->active_callbacks, 1u, memory_order_acq_rel);
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire)) {
    atomic_fetch_sub_explicit(&adapter->active_callbacks, 1u, memory_order_acq_rel);
    return 0;
  }
  return 1;
}

static void finish_callback(mesh_product_controller_iris_v1_t *adapter) {
  atomic_fetch_sub_explicit(&adapter->active_callbacks, 1u, memory_order_acq_rel);
}

static int send_error(const chttp_invocation *invocation, unsigned int status, const char *code) {
  char body[192];
  int written =
      snprintf(body, sizeof(body), "{\"code\":\"%s\",\"message\":\"request rejected\"}", code);
  if (written < 0 || (size_t)written >= sizeof(body))
    return chttp_invocation_respond(invocation, 500u, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1, NULL,
                                    0u);
  return chttp_invocation_respond(invocation, status, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1, body,
                                  (size_t)written);
}

static int strip_action_suffix(const char *raw, const char *suffix, char *out_id,
                               size_t out_capacity) {
  size_t raw_len;
  size_t suffix_len;
  size_t id_len;
  if (!raw || !suffix || !out_id || out_capacity == 0u)
    return 0;
  raw_len = strlen(raw);
  suffix_len = strlen(suffix);
  if (raw_len <= suffix_len)
    return 0;
  id_len = raw_len - suffix_len;
  if (id_len >= out_capacity || memcmp(raw + id_len, suffix, suffix_len) != 0)
    return 0;
  memcpy(out_id, raw, id_len);
  out_id[id_len] = '\0';
  return 1;
}

static int handle_operation_watch_impl(mesh_product_controller_iris_v1_t *adapter,
                                       const chttp_invocation *invocation,
                                       const char *operation_id);

static int handle_query_with_id(mesh_product_controller_iris_v1_t *adapter,
                                const chttp_invocation *invocation,
                                mesh_product_query_kind_v1_t query_kind,
                                const char *explicit_resource_id) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  char limit_buf[32];
  const char *mesh;
  const char *resource_id = explicit_resource_id;
  uint32_t page_limit = 0u;
  char *output = NULL;
  size_t output_size = 0u;
  mesh_control_result_t result;
  int reply_status;
  if (!req || !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup;
  }
  mesh = chttp_server_request_param(req, "mesh");
  if (!resource_id) {
    if (query_kind == MESH_PRODUCT_QUERY_NODE_GET)
      resource_id = chttp_server_request_param(req, "node");
    else if (query_kind == MESH_PRODUCT_QUERY_OPERATION_GET)
      resource_id = chttp_server_request_param(req, "operation");
    else if (query_kind == MESH_PRODUCT_QUERY_NETWORK_GET)
      resource_id = chttp_server_request_param(req, "network");
    else if (query_kind == MESH_PRODUCT_QUERY_ARTIFACT_GET)
      resource_id = chttp_server_request_param(req, "artifact");
    else if (query_kind == MESH_PRODUCT_QUERY_DEPLOYMENT_GET)
      resource_id = chttp_server_request_param(req, "deployment");
    else if (query_kind == MESH_PRODUCT_QUERY_FUNCTION_GET ||
             query_kind == MESH_PRODUCT_QUERY_FUNCTION_STATUS)
      resource_id = chttp_server_request_param(req, "function");
  }
  if (query_kind_is_list(query_kind)) {
    if (!extract_query_param(req->target, "limit", limit_buf, sizeof(limit_buf)) ||
        !parse_page_limit(limit_buf, adapter->config.max_page_items, &page_limit)) {
      atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
      reply_status = send_error(invocation, 400u, "INVALID_LIMIT");
      goto cleanup;
    }
  }
  output = (char *)malloc(adapter->config.max_response_bytes);
  if (!output) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup;
  }
  result = mesh_product_controller_iris_query_v1(adapter, certificate, query_kind, mesh,
                                                 resource_id, page_limit, output,
                                                 adapter->config.max_response_bytes, &output_size);
  if (result == MESH_CONTROL_OK)
    reply_status = chttp_invocation_respond(invocation, 200u, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1,
                                            output, output_size);
  else if (result == MESH_CONTROL_EMPTY)
    reply_status = send_error(invocation, 404u, "NOT_FOUND");
  else if (result == MESH_CONTROL_CONFLICT || result == MESH_CONTROL_UNAUTHORIZED)
    reply_status = send_error(invocation, 403u, "FORBIDDEN");
  else if (result == MESH_CONTROL_INVALID_ARG)
    reply_status = send_error(invocation, 400u, "INVALID_ARGUMENT");
  else if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
    reply_status = send_error(invocation, 429u, "RESOURCE_EXHAUSTED");
  else
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
cleanup:
  free(output);
  finish_callback(adapter);
  return reply_status;
}

static int handle_query(mesh_product_controller_iris_v1_t *adapter,
                        const chttp_invocation *invocation,
                        mesh_product_query_kind_v1_t query_kind) {
  return handle_query_with_id(adapter, invocation, query_kind, NULL);
}

CHTTP_ACTION(mesh_product_collection_get_action);
int mesh_product_collection_get_action(void *self, const chttp_invocation *invocation) {
  mesh_product_controller_iris_v1_t *adapter = (mesh_product_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  const char *collection = req ? chttp_server_request_param(req, "collection") : NULL;
  if (!collection)
    return send_error(invocation, 404u, "NOT_FOUND");
  if (strcmp(collection, "nodes") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_NODES_LIST);
  if (strcmp(collection, "operations") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_OPERATIONS_LIST);
  if (strcmp(collection, "networks") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_NETWORKS_LIST);
  if (strcmp(collection, "artifacts") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_ARTIFACTS_LIST);
  if (strcmp(collection, "deployments") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_DEPLOYMENTS_LIST);
  if (strcmp(collection, "functions:catalog") == 0)
    return handle_query(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_CATALOG);
  return send_error(invocation, 404u, "NOT_FOUND");
}

CHTTP_ACTION(mesh_product_item_get_action);
int mesh_product_item_get_action(void *self, const chttp_invocation *invocation) {
  mesh_product_controller_iris_v1_t *adapter = (mesh_product_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  const char *collection = req ? chttp_server_request_param(req, "collection") : NULL;
  const char *item = req ? chttp_server_request_param(req, "item") : NULL;
  char id[MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1];
  if (!collection || !item)
    return send_error(invocation, 404u, "NOT_FOUND");
  if (strcmp(collection, "nodes") == 0)
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_NODE_GET, item);
  if (strcmp(collection, "operations") == 0) {
    if (strip_action_suffix(item, ":watch", id, sizeof(id))) {
      if (!adapter || !adapter->config.watch)
        return send_error(invocation, 404u, "NOT_FOUND");
      return handle_operation_watch_impl(adapter, invocation, id);
    }
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_OPERATION_GET, item);
  }
  if (strcmp(collection, "networks") == 0)
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_NETWORK_GET, item);
  if (strcmp(collection, "artifacts") == 0)
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_ARTIFACT_GET, item);
  if (strcmp(collection, "deployments") == 0)
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_DEPLOYMENT_GET, item);
  if (strcmp(collection, "functions") == 0) {
    if (strip_action_suffix(item, ":status", id, sizeof(id)))
      return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_STATUS, id);
    return handle_query_with_id(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_GET, item);
  }
  return send_error(invocation, 404u, "NOT_FOUND");
}

static int json_number_is_one(const json_value_t *value) {
  const char *text;
  size_t size = 0u;
  if (!value || json_type(value) != JSON_NUMBER)
    return 0;
  text = json_number_text(value, &size);
  return text && size == 1u && text[0] == '1';
}

static int json_number_to_u32(const json_value_t *value, uint32_t minimum, uint32_t maximum,
                              uint32_t *out_value) {
  const char *text;
  size_t size = 0u;
  size_t index;
  uint32_t parsed = 0u;
  if (!value || !out_value || minimum > maximum || json_type(value) != JSON_NUMBER)
    return 0;
  text = json_number_text(value, &size);
  if (!text || size == 0u)
    return 0;
  for (index = 0u; index < size; ++index) {
    uint32_t digit;
    if (text[index] < '0' || text[index] > '9')
      return 0;
    digit = (uint32_t)(text[index] - '0');
    if (parsed > (UINT32_MAX - digit) / 10u)
      return 0;
    parsed = parsed * 10u + digit;
  }
  if (parsed < minimum || parsed > maximum)
    return 0;
  *out_value = parsed;
  return 1;
}

static int network_json_shape_valid(const json_value_t *root, mesh_product_query_kind_v1_t kind,
                                    uint32_t *out_drain_timeout_ms) {
  unsigned int seen = 0u;
  size_t index;
  if (!root || !out_drain_timeout_ms || json_type(root) != JSON_OBJECT)
    return 0;
  *out_drain_timeout_ms = 0u;
  for (index = 0u; index < json_object_size(root); ++index) {
    const char *key = json_object_key(root, index);
    unsigned int bit = 0u;
    if (!key)
      return 0;
    if (strcmp(key, "schema_version") == 0)
      bit = 1u;
    else if (strcmp(key, "drain_timeout_ms") == 0) {
      if (kind != MESH_PRODUCT_QUERY_NETWORK_DELETE)
        return 0;
      bit = 2u;
    } else if (kind == MESH_PRODUCT_QUERY_NETWORK_DELETE)
      return 0;
    if (bit != 0u && (seen & bit) != 0u)
      return 0;
    seen |= bit;
  }
  if ((seen & 1u) == 0u)
    return 0;
  if (kind != MESH_PRODUCT_QUERY_NETWORK_DELETE)
    return 1;
  return json_object_size(root) == 2u && seen == 3u &&
         json_number_to_u32(json_object_get(root, "drain_timeout_ms"), 1u,
                            MESH_PRODUCT_NETWORK_DRAIN_MAX_MS_V1, out_drain_timeout_ms);
}

static int placement_plan_json_fields_valid(const json_value_t *root) {
  unsigned int seen = 0u;
  size_t index;
  if (!root || json_type(root) != JSON_OBJECT || json_object_size(root) != 4u)
    return 0;
  for (index = 0u; index < json_object_size(root); ++index) {
    const char *key = json_object_key(root, index);
    unsigned int bit;
    if (!key)
      return 0;
    if (strcmp(key, "schema_version") == 0)
      bit = 1u;
    else if (strcmp(key, "subject") == 0)
      bit = 2u;
    else if (strcmp(key, "selector_language_version") == 0)
      bit = 4u;
    else if (strcmp(key, "selector") == 0)
      bit = 8u;
    else
      return 0;
    if ((seen & bit) != 0u)
      return 0;
    seen |= bit;
  }
  return seen == 15u;
}

mesh_control_result_t
mesh_product_controller_iris_plan_json_v1(mesh_product_controller_iris_v1_t *adapter,
                                          const char *peer_certificate_sha256, const char *mesh,
                                          const char *body, size_t body_size, char *output,
                                          size_t output_capacity, size_t *out_size) {
  json_value_t *json = NULL;
  json_value_t *schema_version;
  json_value_t *language_version;
  json_value_t *subject_value;
  json_value_t *selector_value;
  const char *subject;
  const char *selector;
  size_t subject_size;
  size_t selector_size;
  mesh_control_result_t result;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !adapter->config.plan ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) || !body ||
      body_size == 0u || body_size > adapter->config.max_plan_request_bytes || !output ||
      output_capacity == 0u || !out_size) {
    if (adapter && adapter->initialized)
      atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh,
                                     MESH_PRODUCT_QUERY_PLACEMENT_PLAN);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  json = json_parse(body, body_size);
  if (!json || !placement_plan_json_fields_valid(json)) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  schema_version = json_object_get(json, "schema_version");
  language_version = json_object_get(json, "selector_language_version");
  subject_value = json_object_get(json, "subject");
  selector_value = json_object_get(json, "selector");
  if (!json_number_is_one(schema_version) || !json_number_is_one(language_version) ||
      !subject_value || json_type(subject_value) != JSON_STRING || !selector_value ||
      json_type(selector_value) != JSON_STRING) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  subject = json_string(subject_value);
  subject_size = json_string_len(subject_value);
  selector = json_string(selector_value);
  selector_size = json_string_len(selector_value);
  if (!subject || subject_size == 0u || memchr(subject, '\0', subject_size) != NULL || !selector ||
      selector_size == 0u || memchr(selector, '\0', selector_size) != NULL) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  result = plan_authorized_v1(adapter, mesh, subject, SALTS_SELECTOR_LANGUAGE_VERSION_V1, selector,
                              selector_size, output, output_capacity, out_size);
  json_free(json);
  return result;
}

mesh_control_result_t mesh_product_controller_iris_network_json_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    const char *mesh, mesh_product_query_kind_v1_t kind, const char *request_id,
    const char *network, const char *body, size_t body_size, char *output, size_t output_capacity,
    size_t *out_size) {
  json_value_t *json = NULL;
  json_value_t *schema_version;
  mesh_product_network_request_v1_t request;
  mesh_control_result_t result;
  size_t produced = 0u;
  uint32_t drain_timeout_ms = 0u;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !adapter->config.network ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) ||
      !request_id_valid(request_id) ||
      (kind != MESH_PRODUCT_QUERY_NETWORK_PLAN && kind != MESH_PRODUCT_QUERY_NETWORK_APPLY &&
       kind != MESH_PRODUCT_QUERY_NETWORK_DELETE) ||
      (kind == MESH_PRODUCT_QUERY_NETWORK_DELETE ? !identifier_valid(network) : network != NULL) ||
      !body || body_size == 0u || body_size > adapter->config.max_network_request_bytes ||
      !output || output_capacity == 0u || !out_size) {
    if (adapter && adapter->initialized)
      atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh, kind);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  json = json_parse(body, body_size);
  if (!json || json_type(json) != JSON_OBJECT) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  schema_version = json_object_get(json, "schema_version");
  if (!json_number_is_one(schema_version) ||
      !network_json_shape_valid(json, kind, &drain_timeout_ms)) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(&request, 0, sizeof(request));
  request.kind = kind;
  request.actor_certificate_sha256 = peer_certificate_sha256;
  request.request_id = request_id;
  request.network = network;
  request.document = body;
  request.document_size = body_size;
  request.drain_timeout_ms = drain_timeout_ms;
  request.deadline_ms = monotonic_ms();
  if (request.deadline_ms > UINT64_MAX - adapter->config.network_timeout_ms) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  request.deadline_ms += adapter->config.network_timeout_ms;
  result = adapter->config.network(adapter->config.context, mesh, &request, output, output_capacity,
                                   &produced);
  json_free(json);
  return validate_json_callback_output(adapter, result, output, output_capacity, produced,
                                       adapter->config.max_response_bytes, out_size);
}

static int resource_kind_is_document(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_ARTIFACT_VALIDATE ||
         kind == MESH_PRODUCT_QUERY_ARTIFACT_APPLY || kind == MESH_PRODUCT_QUERY_DEPLOYMENT_PLAN ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_APPLY || kind == MESH_PRODUCT_QUERY_FUNCTION_PLAN ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_APPLY;
}

static int resource_kind_is_action(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_ARTIFACT_DELETE ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE || kind == MESH_PRODUCT_QUERY_FUNCTION_STOP ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_DELETE;
}

static int resource_kind_is_read_only(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_ARTIFACT_VALIDATE ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_PLAN || kind == MESH_PRODUCT_QUERY_FUNCTION_PLAN;
}

static int resource_json_shape_valid(const json_value_t *root, mesh_product_query_kind_v1_t kind) {
  size_t index;
  size_t schema_count = 0u;
  if (!root || json_type(root) != JSON_OBJECT)
    return 0;
  for (index = 0u; index < json_object_size(root); ++index) {
    const char *key = json_object_key(root, index);
    if (!key)
      return 0;
    if (strcmp(key, "schema_version") == 0)
      ++schema_count;
  }
  if (schema_count != 1u || !json_number_is_one(json_object_get(root, "schema_version")))
    return 0;
  if (resource_kind_is_action(kind))
    return json_object_size(root) == 1u;
  return resource_kind_is_document(kind) && json_object_size(root) > 1u;
}

mesh_control_result_t mesh_product_controller_iris_resource_json_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    const char *mesh, mesh_product_query_kind_v1_t kind, const char *request_id,
    const char *resource_id, const char *body, size_t body_size, char *output,
    size_t output_capacity, size_t *out_size) {
  json_value_t *json = NULL;
  mesh_product_resource_request_v1_t request;
  mesh_control_result_t result;
  size_t produced = 0u;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !adapter->config.resource ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) ||
      !request_id_valid(request_id) ||
      (!resource_kind_is_document(kind) && !resource_kind_is_action(kind)) ||
      (resource_kind_is_action(kind) ? !identifier_valid(resource_id) : resource_id != NULL) ||
      !body || body_size == 0u || body_size > adapter->config.max_resource_request_bytes ||
      !output || output_capacity == 0u || !out_size) {
    if (adapter && adapter->initialized)
      atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh, kind);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  json = json_parse(body, body_size);
  if (!json || !resource_json_shape_valid(json, kind)) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(&request, 0, sizeof(request));
  request.kind = kind;
  request.actor_certificate_sha256 = peer_certificate_sha256;
  request.request_id = request_id;
  request.resource_id = resource_id;
  request.document = body;
  request.document_size = body_size;
  request.deadline_ms = monotonic_ms();
  if (request.deadline_ms > UINT64_MAX - adapter->config.resource_timeout_ms) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  request.deadline_ms += adapter->config.resource_timeout_ms;
  result = adapter->config.resource(adapter->config.context, mesh, &request, output,
                                    output_capacity, &produced);
  json_free(json);
  return validate_json_callback_output(adapter, result, output, output_capacity, produced,
                                       adapter->config.max_response_bytes, out_size);
}

mesh_control_result_t mesh_product_controller_iris_operation_json_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    const char *mesh, mesh_product_query_kind_v1_t kind, const char *request_id,
    const char *operation_id, const char *body, size_t body_size, char *output,
    size_t output_capacity, size_t *out_size) {
  json_value_t *json = NULL;
  mesh_product_operation_request_v1_t request;
  mesh_control_result_t result;
  size_t produced = 0u;
  if (out_size)
    *out_size = 0u;
  if (!adapter || !adapter->initialized || !adapter->config.operation ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) ||
      !request_id_valid(request_id) || kind != MESH_PRODUCT_QUERY_OPERATION_CANCEL ||
      !identifier_valid(operation_id) || !body || body_size == 0u ||
      body_size > adapter->config.max_operation_request_bytes || !output || output_capacity == 0u ||
      !out_size) {
    if (adapter && adapter->initialized)
      atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    return MESH_CONTROL_INVALID_ARG;
  }
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh, kind);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  json = json_parse(body, body_size);
  if (!json || json_type(json) != JSON_OBJECT || json_object_size(json) != 1u ||
      !json_number_is_one(json_object_get(json, "schema_version"))) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  memset(&request, 0, sizeof(request));
  request.kind = kind;
  request.actor_certificate_sha256 = peer_certificate_sha256;
  request.request_id = request_id;
  request.operation_id = operation_id;
  request.document = body;
  request.document_size = body_size;
  request.deadline_ms = monotonic_ms();
  if (request.deadline_ms > UINT64_MAX - adapter->config.operation_timeout_ms) {
    json_free(json);
    return MESH_CONTROL_INVALID_ARG;
  }
  request.deadline_ms += adapter->config.operation_timeout_ms;
  result = adapter->config.operation(adapter->config.context, mesh, &request, output,
                                     output_capacity, &produced);
  json_free(json);
  return validate_json_callback_output(adapter, result, output, output_capacity, produced,
                                       adapter->config.max_response_bytes, out_size);
}

mesh_control_result_t mesh_product_controller_iris_watch_event_v1(
    mesh_product_controller_iris_v1_t *adapter, const char *peer_certificate_sha256,
    const char *mesh, const char *operation_id, uint64_t after_cursor, uint64_t deadline_ms,
    char *output, size_t output_capacity, size_t *out_size, uint64_t *out_cursor,
    uint8_t *out_terminal) {
  json_value_t *json = NULL;
  mesh_control_result_t result;
  uint64_t now_ms;
  size_t produced = 0u;
  uint64_t cursor = after_cursor;
  uint8_t terminal = 0u;
  if (out_size)
    *out_size = 0u;
  if (out_cursor)
    *out_cursor = after_cursor;
  if (out_terminal)
    *out_terminal = 0u;
  now_ms = monotonic_ms();
  if (!adapter || !adapter->initialized || !adapter->config.watch ||
      !certificate_digest_valid(peer_certificate_sha256) || !identifier_valid(mesh) ||
      !identifier_valid(operation_id) || !output || output_capacity == 0u || !out_size ||
      !out_cursor || !out_terminal || deadline_ms == 0u ||
      (deadline_ms > now_ms && deadline_ms - now_ms > adapter->config.watch_timeout_ms))
    return MESH_CONTROL_INVALID_ARG;
  if (!atomic_load_explicit(&adapter->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  atomic_fetch_add_explicit(&adapter->received, 1u, memory_order_relaxed);
  result = adapter->config.authorize(adapter->config.context, peer_certificate_sha256, mesh,
                                     MESH_PRODUCT_QUERY_OPERATION_WATCH);
  if (result != MESH_CONTROL_OK) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    return result;
  }
  atomic_fetch_add_explicit(&adapter->authorized, 1u, memory_order_relaxed);
  if (deadline_ms <= monotonic_ms())
    return MESH_CONTROL_TIMEOUT;
  result =
      adapter->config.watch(adapter->config.context, mesh, operation_id, after_cursor, deadline_ms,
                            output, output_capacity, &produced, &cursor, &terminal);
  if (result == MESH_CONTROL_TIMEOUT || result == MESH_CONTROL_EMPTY) {
    memset(output, 0, output_capacity);
    return result;
  }
  if (result != MESH_CONTROL_OK) {
    memset(output, 0, output_capacity);
    *out_size = produced;
    return result;
  }
  if (produced == 0u || produced > output_capacity ||
      produced > adapter->config.max_watch_event_bytes || cursor <= after_cursor || terminal > 1u ||
      memchr(output, '\r', produced) != NULL || memchr(output, '\n', produced) != NULL) {
    atomic_fetch_add_explicit(&adapter->rejected_source, 1u, memory_order_relaxed);
    memset(output, 0, output_capacity);
    *out_size = produced;
    return MESH_CONTROL_INVALID_STATE;
  }
  json = json_parse(output, produced);
  if (!json) {
    atomic_fetch_add_explicit(&adapter->rejected_source, 1u, memory_order_relaxed);
    memset(output, 0, output_capacity);
    *out_size = produced;
    return MESH_CONTROL_INVALID_STATE;
  }
  json_free(json);
  *out_size = produced;
  *out_cursor = cursor;
  *out_terminal = terminal;
  atomic_fetch_add_explicit(&adapter->succeeded, 1u, memory_order_relaxed);
  return MESH_CONTROL_OK;
}

typedef struct {
  mesh_product_controller_iris_v1_t *adapter;
  chttp_web_sse_stream stream;
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  char mesh[MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1];
  char id_text[32];
  char end_data[64];
  char *event_buf;
  size_t event_capacity;
  size_t first_size;
  char *scratch;
  size_t scratch_capacity;
  uint64_t cursor;
  uint64_t first_cursor;
  uint64_t deadline_ms;
  uint32_t event_count;
  uint8_t has_first;
  uint8_t first_terminal;
  uint8_t pending_end;
  uint8_t end_sent;
  const char *end_reason;
} watch_sse_ctx_t;

static int watch_sse_next(void *user, chttp_web_sse_event *out_event) {
  watch_sse_ctx_t *ctx = (watch_sse_ctx_t *)user;
  size_t output_size = 0u;
  uint64_t next_cursor;
  uint8_t terminal = 0u;
  mesh_control_result_t result;
  if (!ctx || !out_event)
    return SALTS_EINVAL;
  if (ctx->end_sent)
    return SALTS_ENOENT;
  if (ctx->pending_end) {
    int written = snprintf(ctx->end_data, sizeof(ctx->end_data), "{\"reason\":\"%s\"}",
                           ctx->end_reason ? ctx->end_reason : "idle");
    if (written < 0 || (size_t)written >= sizeof(ctx->end_data))
      return SALTS_EIO;
    *out_event = (chttp_web_sse_event)CHTTP_WEB_SSE_EVENT_INIT;
    out_event->event.data = "end";
    out_event->event.size = 3u;
    out_event->has_event = true;
    out_event->data.data = ctx->end_data;
    out_event->data.size = (size_t)written;
    out_event->has_data = true;
    ctx->end_sent = 1u;
    return SALTS_OK;
  }
  if (ctx->has_first) {
    int id_len = snprintf(ctx->id_text, sizeof(ctx->id_text), "%llu",
                          (unsigned long long)ctx->first_cursor);
    if (id_len < 0 || (size_t)id_len >= sizeof(ctx->id_text))
      return SALTS_EIO;
    *out_event = (chttp_web_sse_event)CHTTP_WEB_SSE_EVENT_INIT;
    out_event->id.data = ctx->id_text;
    out_event->id.size = (size_t)id_len;
    out_event->has_id = true;
    out_event->event.data = "operation";
    out_event->event.size = 9u;
    out_event->has_event = true;
    out_event->data.data = ctx->event_buf;
    out_event->data.size = ctx->first_size;
    out_event->has_data = true;
    ctx->cursor = ctx->first_cursor;
    ctx->event_count++;
    ctx->has_first = 0u;
    if (ctx->first_terminal) {
      ctx->pending_end = 1u;
      ctx->end_reason = "terminal";
    } else if (monotonic_ms() >= ctx->deadline_ms) {
      ctx->pending_end = 1u;
      ctx->end_reason = "timeout";
    } else if (ctx->event_count >= ctx->adapter->config.max_watch_events) {
      ctx->pending_end = 1u;
      ctx->end_reason = "limit";
    }
    return SALTS_OK;
  }
  if (ctx->event_count >= ctx->adapter->config.max_watch_events) {
    ctx->pending_end = 1u;
    ctx->end_reason = "limit";
    return watch_sse_next(user, out_event);
  }
  next_cursor = ctx->cursor;
  result = mesh_product_controller_iris_watch_event_v1(
      ctx->adapter, ctx->certificate, ctx->mesh, ctx->operation_id, ctx->cursor, ctx->deadline_ms,
      ctx->event_buf, ctx->event_capacity, &output_size, &next_cursor, &terminal);
  if (result == MESH_CONTROL_TIMEOUT) {
    ctx->pending_end = 1u;
    ctx->end_reason = "idle";
    return watch_sse_next(user, out_event);
  }
  if (result != MESH_CONTROL_OK)
    return SALTS_EIO;
  {
    int id_len = snprintf(ctx->id_text, sizeof(ctx->id_text), "%llu",
                          (unsigned long long)next_cursor);
    if (id_len < 0 || (size_t)id_len >= sizeof(ctx->id_text))
      return SALTS_EIO;
    *out_event = (chttp_web_sse_event)CHTTP_WEB_SSE_EVENT_INIT;
    out_event->id.data = ctx->id_text;
    out_event->id.size = (size_t)id_len;
    out_event->has_id = true;
    out_event->event.data = "operation";
    out_event->event.size = 9u;
    out_event->has_event = true;
    out_event->data.data = ctx->event_buf;
    out_event->data.size = output_size;
    out_event->has_data = true;
  }
  ctx->cursor = next_cursor;
  ctx->event_count++;
  if (terminal) {
    ctx->pending_end = 1u;
    ctx->end_reason = "terminal";
  } else if (monotonic_ms() >= ctx->deadline_ms) {
    ctx->pending_end = 1u;
    ctx->end_reason = "timeout";
  } else if (ctx->event_count >= ctx->adapter->config.max_watch_events) {
    ctx->pending_end = 1u;
    ctx->end_reason = "limit";
  }
  return SALTS_OK;
}

static void watch_sse_close(void *user, int status) {
  watch_sse_ctx_t *ctx = (watch_sse_ctx_t *)user;
  (void)status;
  if (!ctx)
    return;
  if (ctx->adapter)
    finish_callback(ctx->adapter);
  free(ctx->scratch);
  free(ctx->event_buf);
  free(ctx);
}

static int handle_operation_watch_impl(mesh_product_controller_iris_v1_t *adapter,
                                       const chttp_invocation *invocation,
                                       const char *operation_id) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  char cursor_buf[32];
  const char *mesh;
  uint64_t cursor = 0u;
  uint64_t deadline_ms;
  watch_sse_ctx_t *ctx = NULL;
  chttp_web_error web_error = CHTTP_WEB_ERROR_INIT;
  mesh_control_result_t result;
  size_t first_size = 0u;
  uint64_t first_cursor = 0u;
  uint8_t first_terminal = 0u;
  int reply_status;
  if (!req || !adapter || !adapter->initialized || !adapter->config.watch ||
      !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup_fail;
  }
  if (!extract_query_param(req->target, "from_cursor", cursor_buf, sizeof(cursor_buf)) ||
      !parse_event_cursor(cursor_buf, &cursor)) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_CURSOR");
    goto cleanup_fail;
  }
  mesh = chttp_server_request_param(req, "mesh");
  if (!identifier_valid(mesh) || !identifier_valid(operation_id)) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_WATCH_REQUEST");
    goto cleanup_fail;
  }
  deadline_ms = monotonic_ms();
  if (deadline_ms > UINT64_MAX - adapter->config.watch_timeout_ms) {
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
    goto cleanup_fail;
  }
  deadline_ms += adapter->config.watch_timeout_ms;
  ctx = (watch_sse_ctx_t *)calloc(1u, sizeof(*ctx));
  if (!ctx) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup_fail;
  }
  ctx->event_capacity = adapter->config.max_watch_event_bytes;
  ctx->scratch_capacity =
      adapter->config.max_watch_event_bytes + MESH_PRODUCT_CONTROLLER_WATCH_FRAME_OVERHEAD_V1;
  ctx->event_buf = (char *)malloc(ctx->event_capacity);
  ctx->scratch = (char *)malloc(ctx->scratch_capacity);
  if (!ctx->event_buf || !ctx->scratch) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup_fail;
  }
  result = mesh_product_controller_iris_watch_event_v1(
      adapter, certificate, mesh, operation_id, cursor, deadline_ms, ctx->event_buf,
      ctx->event_capacity, &first_size, &first_cursor, &first_terminal);
  if (result == MESH_CONTROL_TIMEOUT) {
    ctx->pending_end = 1u;
    ctx->end_reason = "idle";
  } else if (result == MESH_CONTROL_OK) {
    ctx->has_first = 1u;
    ctx->first_size = first_size;
    ctx->first_cursor = first_cursor;
    ctx->first_terminal = first_terminal;
  } else {
    if (result == MESH_CONTROL_EMPTY)
      reply_status = send_error(invocation, 404u, "NOT_FOUND");
    else if (result == MESH_CONTROL_UNAUTHORIZED || result == MESH_CONTROL_CONFLICT)
      reply_status = send_error(invocation, 403u, "FORBIDDEN");
    else if (result == MESH_CONTROL_INVALID_ARG)
      reply_status = send_error(invocation, 400u, "INVALID_WATCH_REQUEST");
    else
      reply_status = send_error(invocation, 503u, "UNAVAILABLE");
    goto cleanup_fail;
  }
  ctx->adapter = adapter;
  memcpy(ctx->certificate, certificate, sizeof(ctx->certificate));
  (void)snprintf(ctx->mesh, sizeof(ctx->mesh), "%s", mesh);
  (void)snprintf(ctx->operation_id, sizeof(ctx->operation_id), "%s", operation_id);
  ctx->cursor = cursor;
  ctx->deadline_ms = deadline_ms;
  ctx->stream = (chttp_web_sse_stream)CHTTP_WEB_SSE_STREAM_INIT;
  if (chttp_web_sse_stream_init(&ctx->stream, watch_sse_next, watch_sse_close, ctx, ctx->scratch,
                                ctx->scratch_capacity, &web_error) != CHTTP_WEB_OK ||
      chttp_web_sse_response(invocation, &ctx->stream, &web_error) != CHTTP_WEB_OK) {
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
    goto cleanup_fail;
  }
  return SALTS_OK;

cleanup_fail:
  if (ctx) {
    free(ctx->scratch);
    free(ctx->event_buf);
    free(ctx);
  }
  finish_callback(adapter);
  return reply_status;
}

static int handle_operation_cancel_impl(mesh_product_controller_iris_v1_t *adapter,
                                        const chttp_invocation *invocation,
                                        const char *operation_id) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  const char *content_type;
  const char *request_id;
  char *output = NULL;
  size_t output_size = 0u;
  mesh_control_result_t result;
  int reply_status;
  if (!req || !adapter || !adapter->initialized || !adapter->config.operation ||
      !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup;
  }
  content_type = chttp_server_request_header(req, "Content-Type");
  request_id = chttp_server_request_header(req, "Idempotency-Key");
  if (!content_type || !request_id_valid(request_id) ||
      strcmp(content_type, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1) != 0 || !req->body ||
      req->body_size == 0u || req->body_size > adapter->config.max_operation_request_bytes) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_OPERATION_REQUEST");
    goto cleanup;
  }
  output = (char *)malloc(adapter->config.max_response_bytes);
  if (!output) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup;
  }
  result = mesh_product_controller_iris_operation_json_v1(
      adapter, certificate, chttp_server_request_param(req, "mesh"),
      MESH_PRODUCT_QUERY_OPERATION_CANCEL, request_id,
      operation_id, (const char *)req->body, req->body_size, output,
      adapter->config.max_response_bytes, &output_size);
  if (result == MESH_CONTROL_OK)
    reply_status = chttp_invocation_respond(invocation, 202u, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1,
                                            output, output_size);
  else if (result == MESH_CONTROL_EMPTY)
    reply_status = send_error(invocation, 404u, "NOT_FOUND");
  else if (result == MESH_CONTROL_CONFLICT || result == MESH_CONTROL_STALE_EPOCH)
    reply_status = send_error(invocation, 409u, "CONFLICT");
  else if (result == MESH_CONTROL_UNAUTHORIZED)
    reply_status = send_error(invocation, 403u, "FORBIDDEN");
  else if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
    reply_status = send_error(invocation, 429u, "RESOURCE_EXHAUSTED");
  else if (result == MESH_CONTROL_INVALID_ARG)
    reply_status = send_error(invocation, 400u, "INVALID_OPERATION_REQUEST");
  else if (result == MESH_CONTROL_UNKNOWN_COMMIT)
    reply_status = send_error(invocation, 503u, "UNKNOWN_COMMIT");
  else
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
cleanup:
  free(output);
  finish_callback(adapter);
  return reply_status;
}

static int resource_request_action(mesh_product_controller_iris_v1_t *adapter,
                                   const chttp_invocation *invocation,
                                   mesh_product_query_kind_v1_t kind,
                                   const char *explicit_resource_id) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  const char *content_type;
  const char *request_id;
  const char *resource_id = explicit_resource_id;
  char *output = NULL;
  size_t output_size = 0u;
  mesh_control_result_t result;
  int reply_status;
  if (!req || !adapter || !adapter->initialized || !adapter->config.resource ||
      !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup;
  }
  content_type = chttp_server_request_header(req, "Content-Type");
  request_id = chttp_server_request_header(req, "Idempotency-Key");
  if (!content_type || !request_id_valid(request_id) ||
      strcmp(content_type, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1) != 0 || !req->body ||
      req->body_size == 0u || req->body_size > adapter->config.max_resource_request_bytes) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_RESOURCE_REQUEST");
    goto cleanup;
  }
  if (!resource_id) {
    if (kind == MESH_PRODUCT_QUERY_ARTIFACT_DELETE)
      resource_id = chttp_server_request_param(req, "artifact");
    else if (kind == MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE)
      resource_id = chttp_server_request_param(req, "deployment");
    else if (kind == MESH_PRODUCT_QUERY_FUNCTION_STOP || kind == MESH_PRODUCT_QUERY_FUNCTION_DELETE)
      resource_id = chttp_server_request_param(req, "function");
  }
  output = (char *)malloc(adapter->config.max_response_bytes);
  if (!output) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup;
  }
  result = mesh_product_controller_iris_resource_json_v1(
      adapter, certificate, chttp_server_request_param(req, "mesh"), kind, request_id, resource_id,
      (const char *)req->body, req->body_size, output, adapter->config.max_response_bytes,
      &output_size);
  if (result == MESH_CONTROL_OK)
    reply_status = chttp_invocation_respond(
        invocation, resource_kind_is_read_only(kind) ? 200u : 202u,
        MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1, output, output_size);
  else if (result == MESH_CONTROL_EMPTY)
    reply_status = send_error(invocation, 404u, "NOT_FOUND");
  else if (result == MESH_CONTROL_CONFLICT || result == MESH_CONTROL_STALE_EPOCH)
    reply_status = send_error(invocation, 409u, "CONFLICT");
  else if (result == MESH_CONTROL_UNAUTHORIZED)
    reply_status = send_error(invocation, 403u, "FORBIDDEN");
  else if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
    reply_status = send_error(invocation, 429u, "RESOURCE_EXHAUSTED");
  else if (result == MESH_CONTROL_UNSUPPORTED)
    reply_status = send_error(invocation, 422u, "UNSUPPORTED");
  else if (result == MESH_CONTROL_INVALID_ARG)
    reply_status = send_error(invocation, 400u, "INVALID_RESOURCE_REQUEST");
  else if (result == MESH_CONTROL_CLOSED)
    reply_status = send_error(invocation, 503u, "CLOSED");
  else if (result == MESH_CONTROL_UNKNOWN_COMMIT)
    reply_status = send_error(invocation, 503u, "UNKNOWN_COMMIT");
  else
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
cleanup:
  free(output);
  finish_callback(adapter);
  return reply_status;
}

static int network_request_action(mesh_product_controller_iris_v1_t *adapter,
                                  const chttp_invocation *invocation,
                                  mesh_product_query_kind_v1_t kind,
                                  const char *explicit_network) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  const char *content_type;
  const char *request_id;
  const char *network = explicit_network;
  char *output = NULL;
  size_t output_size = 0u;
  mesh_control_result_t result;
  int reply_status;
  if (!req || !adapter || !adapter->initialized || !adapter->config.network ||
      !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup;
  }
  content_type = chttp_server_request_header(req, "Content-Type");
  request_id = chttp_server_request_header(req, "Idempotency-Key");
  if (!content_type || !request_id_valid(request_id) ||
      strcmp(content_type, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1) != 0 || !req->body ||
      req->body_size == 0u || req->body_size > adapter->config.max_network_request_bytes) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_NETWORK_REQUEST");
    goto cleanup;
  }
  if (!network && kind == MESH_PRODUCT_QUERY_NETWORK_DELETE)
    network = chttp_server_request_param(req, "network");
  output = (char *)malloc(adapter->config.max_response_bytes);
  if (!output) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup;
  }
  result = mesh_product_controller_iris_network_json_v1(
      adapter, certificate, chttp_server_request_param(req, "mesh"), kind, request_id, network,
      (const char *)req->body, req->body_size, output, adapter->config.max_response_bytes,
      &output_size);
  if (result == MESH_CONTROL_OK)
    reply_status = chttp_invocation_respond(
        invocation, kind == MESH_PRODUCT_QUERY_NETWORK_PLAN ? 200u : 202u,
        MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1, output, output_size);
  else if (result == MESH_CONTROL_EMPTY)
    reply_status = send_error(invocation, 404u, "NOT_FOUND");
  else if (result == MESH_CONTROL_CONFLICT || result == MESH_CONTROL_STALE_EPOCH)
    reply_status = send_error(invocation, 409u, "CONFLICT");
  else if (result == MESH_CONTROL_UNAUTHORIZED)
    reply_status = send_error(invocation, 403u, "FORBIDDEN");
  else if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
    reply_status = send_error(invocation, 429u, "RESOURCE_EXHAUSTED");
  else if (result == MESH_CONTROL_UNSUPPORTED)
    reply_status = send_error(invocation, 422u, "UNSUPPORTED");
  else if (result == MESH_CONTROL_INVALID_ARG)
    reply_status = send_error(invocation, 400u, "INVALID_NETWORK_REQUEST");
  else if (result == MESH_CONTROL_CLOSED)
    reply_status = send_error(invocation, 503u, "CLOSED");
  else if (result == MESH_CONTROL_UNKNOWN_COMMIT)
    reply_status = send_error(invocation, 503u, "UNKNOWN_COMMIT");
  else
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
cleanup:
  free(output);
  finish_callback(adapter);
  return reply_status;
}

static int handle_placement_plan_impl(mesh_product_controller_iris_v1_t *adapter,
                                      const chttp_invocation *invocation) {
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  const char *content_type;
  char certificate[MESH_PRODUCT_PEER_CERT_SHA256_CAPACITY_V1];
  char *output = NULL;
  size_t output_size = 0u;
  mesh_control_result_t result;
  int reply_status;
  if (!req || !adapter || !adapter->initialized || !adapter->config.plan ||
      !begin_callback(adapter))
    return send_error(invocation, 503u, "UNAVAILABLE");
  memset(certificate, 0, sizeof(certificate));
  if (extract_peer_certificate_sha256(req, certificate) != 0) {
    atomic_fetch_add_explicit(&adapter->rejected_auth, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 403u, "MTLS_REQUIRED");
    goto cleanup;
  }
  content_type = chttp_server_request_header(req, "Content-Type");
  if (!content_type || strcmp(content_type, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1) != 0 ||
      !req->body || req->body_size == 0u ||
      req->body_size > adapter->config.max_plan_request_bytes) {
    atomic_fetch_add_explicit(&adapter->rejected_input, 1u, memory_order_relaxed);
    reply_status = send_error(invocation, 400u, "INVALID_PLAN_REQUEST");
    goto cleanup;
  }
  output = (char *)malloc(adapter->config.max_response_bytes);
  if (!output) {
    reply_status = send_error(invocation, 503u, "RESOURCE_EXHAUSTED");
    goto cleanup;
  }
  result = mesh_product_controller_iris_plan_json_v1(
      adapter, certificate, chttp_server_request_param(req, "mesh"), (const char *)req->body,
      req->body_size, output, adapter->config.max_response_bytes, &output_size);
  if (result == MESH_CONTROL_OK)
    reply_status = chttp_invocation_respond(invocation, 200u, MESH_PRODUCT_CONTROLLER_MEDIA_TYPE_V1,
                                            output, output_size);
  else if (result == MESH_CONTROL_EMPTY)
    reply_status = send_error(invocation, 404u, "NOT_FOUND");
  else if (result == MESH_CONTROL_CONFLICT || result == MESH_CONTROL_UNAUTHORIZED)
    reply_status = send_error(invocation, 403u, "FORBIDDEN");
  else if (result == MESH_CONTROL_INVALID_ARG)
    reply_status = send_error(invocation, 400u, "INVALID_SELECTOR");
  else if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
    reply_status = send_error(invocation, 429u, "SELECTOR_RESOURCE_LIMIT");
  else
    reply_status = send_error(invocation, 503u, "UNAVAILABLE");
cleanup:
  free(output);
  finish_callback(adapter);
  return reply_status;
}

CHTTP_ACTION(mesh_product_collection_post_action);
int mesh_product_collection_post_action(void *self, const chttp_invocation *invocation) {
  mesh_product_controller_iris_v1_t *adapter = (mesh_product_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  const char *collection = req ? chttp_server_request_param(req, "collection") : NULL;
  if (!adapter || !collection)
    return send_error(invocation, 404u, "NOT_FOUND");
  if (strcmp(collection, "placements:plan") == 0) {
    if (!adapter->config.plan)
      return send_error(invocation, 404u, "NOT_FOUND");
    return handle_placement_plan_impl(adapter, invocation);
  }
  if (strcmp(collection, "networks:plan") == 0) {
    if (!adapter->config.network)
      return send_error(invocation, 404u, "NOT_FOUND");
    return network_request_action(adapter, invocation, MESH_PRODUCT_QUERY_NETWORK_PLAN, NULL);
  }
  if (strcmp(collection, "networks:apply") == 0) {
    if (!adapter->config.network)
      return send_error(invocation, 404u, "NOT_FOUND");
    return network_request_action(adapter, invocation, MESH_PRODUCT_QUERY_NETWORK_APPLY, NULL);
  }
  if (strcmp(collection, "artifacts:validate") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_ARTIFACT_VALIDATE, NULL);
  }
  if (strcmp(collection, "artifacts:apply") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_ARTIFACT_APPLY, NULL);
  }
  if (strcmp(collection, "deployments:plan") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_DEPLOYMENT_PLAN, NULL);
  }
  if (strcmp(collection, "deployments:apply") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_DEPLOYMENT_APPLY, NULL);
  }
  if (strcmp(collection, "functions:plan") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_PLAN, NULL);
  }
  if (strcmp(collection, "functions:apply") == 0) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_APPLY, NULL);
  }
  return send_error(invocation, 404u, "NOT_FOUND");
}

CHTTP_ACTION(mesh_product_item_post_action);
int mesh_product_item_post_action(void *self, const chttp_invocation *invocation) {
  mesh_product_controller_iris_v1_t *adapter = (mesh_product_controller_iris_v1_t *)self;
  const chttp_server_request_view *req = chttp_invocation_request(invocation);
  const char *collection = req ? chttp_server_request_param(req, "collection") : NULL;
  const char *item = req ? chttp_server_request_param(req, "item") : NULL;
  char id[MESH_PRODUCT_CONTROLLER_ID_CAPACITY_V1];
  if (!adapter || !collection || !item)
    return send_error(invocation, 404u, "NOT_FOUND");
  if (strcmp(collection, "operations") == 0 && strip_action_suffix(item, ":cancel", id, sizeof(id))) {
    if (!adapter->config.operation)
      return send_error(invocation, 404u, "NOT_FOUND");
    return handle_operation_cancel_impl(adapter, invocation, id);
  }
  if (strcmp(collection, "networks") == 0 && strip_action_suffix(item, ":delete", id, sizeof(id))) {
    if (!adapter->config.network)
      return send_error(invocation, 404u, "NOT_FOUND");
    return network_request_action(adapter, invocation, MESH_PRODUCT_QUERY_NETWORK_DELETE, id);
  }
  if (strcmp(collection, "artifacts") == 0 && strip_action_suffix(item, ":delete", id, sizeof(id))) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_ARTIFACT_DELETE, id);
  }
  if (strcmp(collection, "deployments") == 0 &&
      strip_action_suffix(item, ":delete", id, sizeof(id))) {
    if (!adapter->config.resource)
      return send_error(invocation, 404u, "NOT_FOUND");
    return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE, id);
  }
  if (strcmp(collection, "functions") == 0) {
    if (strip_action_suffix(item, ":stop", id, sizeof(id))) {
      if (!adapter->config.resource)
        return send_error(invocation, 404u, "NOT_FOUND");
      return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_STOP, id);
    }
    if (strip_action_suffix(item, ":delete", id, sizeof(id))) {
      if (!adapter->config.resource)
        return send_error(invocation, 404u, "NOT_FOUND");
      return resource_request_action(adapter, invocation, MESH_PRODUCT_QUERY_FUNCTION_DELETE, id);
    }
  }
  return send_error(invocation, 404u, "NOT_FOUND");
}

cmeta_reflect_data(mesh_product_controller_iris_v1_t,
                   "turbop2p.mesh.product_controller_iris.v1",
                   cmeta_data_field(uint8_t, initialized, &cmeta_data_uint8,
                                    &cmeta_type_uint8));

const cmeta_data_desc *mesh_product_controller_iris_data_desc_v1(void) {
  return cmeta_reflected_data(mesh_product_controller_iris_v1_t);
}

static int append_action(mesh_product_controller_iris_v1_t *adapter, chttp_action action) {
  if (adapter->action_count >= MESH_PRODUCT_CONTROLLER_MAX_ACTIONS_V1)
    return 0;
  adapter->actions[adapter->action_count++] = action;
  return 1;
}

mesh_control_result_t
mesh_product_controller_iris_init_v1(mesh_product_controller_iris_v1_t *adapter,
                                     const mesh_product_controller_iris_config_v1_t *config) {
  if (!adapter || !config || !config->authorize || !config->query ||
      config->max_response_bytes == 0u ||
      config->max_response_bytes > MESH_PRODUCT_CONTROLLER_MAX_RESPONSE_BYTES_V1 ||
      config->max_page_items == 0u ||
      config->max_page_items > MESH_PRODUCT_CONTROLLER_MAX_PAGE_ITEMS_V1 ||
      (config->plan &&
       (config->max_plan_request_bytes == 0u ||
        config->max_plan_request_bytes > MESH_PRODUCT_CONTROLLER_MAX_PLAN_REQUEST_BYTES_V1 ||
        config->plan_timeout_ms == 0u ||
        config->plan_timeout_ms > MESH_PRODUCT_CONTROLLER_MAX_PLAN_TIMEOUT_MS_V1)) ||
      (!config->plan && (config->max_plan_request_bytes != 0u || config->plan_timeout_ms != 0u)) ||
      (config->network &&
       (config->max_network_request_bytes == 0u ||
        config->max_network_request_bytes > MESH_PRODUCT_CONTROLLER_MAX_PLAN_REQUEST_BYTES_V1 ||
        config->network_timeout_ms == 0u ||
        config->network_timeout_ms > MESH_PRODUCT_CONTROLLER_MAX_PLAN_TIMEOUT_MS_V1)) ||
      (!config->network &&
       (config->max_network_request_bytes != 0u || config->network_timeout_ms != 0u)) ||
      (config->resource &&
       (config->max_resource_request_bytes == 0u ||
        config->max_resource_request_bytes > MESH_PRODUCT_CONTROLLER_MAX_PLAN_REQUEST_BYTES_V1 ||
        config->resource_timeout_ms == 0u ||
        config->resource_timeout_ms > MESH_PRODUCT_CONTROLLER_MAX_PLAN_TIMEOUT_MS_V1)) ||
      (!config->resource &&
       (config->max_resource_request_bytes != 0u || config->resource_timeout_ms != 0u)) ||
      (config->operation &&
       (config->max_operation_request_bytes == 0u ||
        config->max_operation_request_bytes > MESH_PRODUCT_CONTROLLER_MAX_PLAN_REQUEST_BYTES_V1 ||
        config->operation_timeout_ms == 0u ||
        config->operation_timeout_ms > MESH_PRODUCT_CONTROLLER_MAX_PLAN_TIMEOUT_MS_V1)) ||
      (!config->operation &&
       (config->max_operation_request_bytes != 0u || config->operation_timeout_ms != 0u)) ||
      (config->watch &&
       (config->max_watch_event_bytes == 0u ||
        config->max_watch_event_bytes > MESH_PRODUCT_CONTROLLER_MAX_WATCH_EVENT_BYTES_V1 ||
        config->max_watch_events == 0u ||
        config->max_watch_events > MESH_PRODUCT_CONTROLLER_MAX_WATCH_EVENTS_V1 ||
        config->watch_timeout_ms == 0u ||
        config->watch_timeout_ms > MESH_PRODUCT_CONTROLLER_MAX_WATCH_TIMEOUT_MS_V1)) ||
      (!config->watch && (config->max_watch_event_bytes != 0u || config->max_watch_events != 0u ||
                          config->watch_timeout_ms != 0u)))
    return MESH_CONTROL_INVALID_ARG;
  memset(adapter, 0, sizeof(*adapter));
  adapter->config = *config;
  atomic_init(&adapter->accepting, true);
  atomic_init(&adapter->active_callbacks, 0u);
  atomic_init(&adapter->received, 0u);
  atomic_init(&adapter->authorized, 0u);
  atomic_init(&adapter->succeeded, 0u);
  atomic_init(&adapter->rejected_auth, 0u);
  atomic_init(&adapter->rejected_input, 0u);
  atomic_init(&adapter->rejected_source, 0u);
  if (!append_action(adapter, (chttp_action)CHTTP_GET("/v1/meshes/:mesh/:collection",
                                                      mesh_product_collection_get_action)) ||
      !append_action(adapter, (chttp_action)CHTTP_GET("/v1/meshes/:mesh/:collection/:item",
                                                      mesh_product_item_get_action))) {
    memset(adapter, 0, sizeof(*adapter));
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if ((config->plan || config->network || config->resource) &&
      !append_action(adapter, (chttp_action)CHTTP_POST("/v1/meshes/:mesh/:collection",
                                                       mesh_product_collection_post_action))) {
    memset(adapter, 0, sizeof(*adapter));
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if ((config->network || config->resource || config->operation) &&
      !append_action(adapter, (chttp_action)CHTTP_POST("/v1/meshes/:mesh/:collection/:item",
                                                       mesh_product_item_post_action))) {
    memset(adapter, 0, sizeof(*adapter));
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  adapter->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_controller_iris_controller_v1(const mesh_product_controller_iris_v1_t *adapter,
                                           const char *component_id,
                                           chttp_controller *out_controller) {
  if (!adapter || !adapter->initialized || !component_id || component_id[0] == '\0' ||
      !out_controller)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_controller, 0, sizeof(*out_controller));
  out_controller->component_id = component_id;
  out_controller->receiver = mesh_product_controller_iris_data_desc_v1();
  out_controller->actions = adapter->actions;
  out_controller->action_count = adapter->action_count;
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_controller_iris_close_v1(mesh_product_controller_iris_v1_t *adapter) {
  if (!adapter || !adapter->initialized)
    return MESH_CONTROL_INVALID_ARG;
  atomic_store_explicit(&adapter->accepting, false, memory_order_release);
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_controller_iris_get_stats_v1(const mesh_product_controller_iris_v1_t *adapter,
                                          mesh_product_controller_iris_stats_v1_t *out_stats) {
  if (!adapter || !adapter->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  memset(out_stats, 0, sizeof(*out_stats));
  out_stats->accepting = atomic_load_explicit(&adapter->accepting, memory_order_acquire);
  out_stats->active_callbacks =
      atomic_load_explicit(&adapter->active_callbacks, memory_order_acquire);
  out_stats->received = atomic_load_explicit(&adapter->received, memory_order_relaxed);
  out_stats->authorized = atomic_load_explicit(&adapter->authorized, memory_order_relaxed);
  out_stats->succeeded = atomic_load_explicit(&adapter->succeeded, memory_order_relaxed);
  out_stats->rejected_auth = atomic_load_explicit(&adapter->rejected_auth, memory_order_relaxed);
  out_stats->rejected_input = atomic_load_explicit(&adapter->rejected_input, memory_order_relaxed);
  out_stats->rejected_source =
      atomic_load_explicit(&adapter->rejected_source, memory_order_relaxed);
  return MESH_CONTROL_OK;
}

void mesh_product_controller_iris_destroy_v1(mesh_product_controller_iris_v1_t *adapter) {
  if (!adapter)
    return;
  if (adapter->initialized) {
    (void)mesh_product_controller_iris_close_v1(adapter);
    if (atomic_load_explicit(&adapter->active_callbacks, memory_order_acquire) != 0u)
      return;
  }
  memset(adapter, 0, sizeof(*adapter));
}
