#include "mesh_product_controller_backend.h"

#include "mesh_control_document.h"
#include "mesh_product_intent_job.h"
#include "mesh_product_resource_compiler.h"

#include <core/clock.h>
#include <core/uuid.h>
#include <threads/threads.h>

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  MESH_PRODUCT_BACKEND_MAX_LIST_ITEMS_V1 = 1000,
  MESH_PRODUCT_BACKEND_MAX_WATCH_POLL_MS_V1 = 1000
};

static mesh_control_result_t store_result(
    mesh_product_store_result_v1_t result) {
  switch (result) {
  case MESH_PRODUCT_STORE_OK:
    return MESH_CONTROL_OK;
  case MESH_PRODUCT_STORE_INVALID_ARG:
    return MESH_CONTROL_INVALID_ARG;
  case MESH_PRODUCT_STORE_CONFLICT:
  case MESH_PRODUCT_STORE_FENCED:
    return MESH_CONTROL_CONFLICT;
  case MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  case MESH_PRODUCT_STORE_NOT_FOUND:
    return MESH_CONTROL_EMPTY;
  case MESH_PRODUCT_STORE_UNKNOWN_COMMIT:
    return MESH_CONTROL_UNKNOWN_COMMIT;
  case MESH_PRODUCT_STORE_INVALID_STATE:
  case MESH_PRODUCT_STORE_IO:
  case MESH_PRODUCT_STORE_CORRUPT:
  case MESH_PRODUCT_STORE_NO_EVENT:
  default:
    return MESH_CONTROL_INVALID_STATE;
  }
}

static mesh_product_store_result_v1_t control_result(
    mesh_control_result_t result) {
  switch (result) {
  case MESH_CONTROL_OK:
    return MESH_PRODUCT_STORE_OK;
  case MESH_CONTROL_INVALID_ARG:
  case MESH_CONTROL_UNSUPPORTED:
    return MESH_PRODUCT_STORE_INVALID_ARG;
  case MESH_CONTROL_CONFLICT:
  case MESH_CONTROL_STALE_EPOCH:
    return MESH_PRODUCT_STORE_CONFLICT;
  case MESH_CONTROL_RESOURCE_EXHAUSTED:
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  case MESH_CONTROL_UNKNOWN_COMMIT:
    return MESH_PRODUCT_STORE_UNKNOWN_COMMIT;
  case MESH_CONTROL_INVALID_STATE:
  case MESH_CONTROL_CLOSED:
  case MESH_CONTROL_EMPTY:
  case MESH_CONTROL_UNAUTHORIZED:
  case MESH_CONTROL_TIMEOUT:
  case MESH_CONTROL_PROVIDER_UNAVAILABLE:
  default:
    return MESH_PRODUCT_STORE_INVALID_STATE;
  }
}

typedef struct {
  mesh_product_intent_job_v1_t job;
} mesh_product_backend_job_builder_v1_t;

static mesh_product_store_result_v1_t build_intent_job(
    void *context, uint64_t sequence, uint64_t previous_generation,
    uint8_t *output, size_t output_capacity, size_t *out_size) {
  mesh_product_backend_job_builder_v1_t *builder =
      (mesh_product_backend_job_builder_v1_t *)context;
  mesh_control_result_t result;
  if (!builder) return MESH_PRODUCT_STORE_INVALID_ARG;
  builder->job.sequence = sequence;
  builder->job.precondition_generation = previous_generation;
  result = mesh_product_intent_job_encode_v1(
      &builder->job, output, output_capacity, out_size);
  return control_result(result);
}

static mesh_control_resource_kind_v1_t resource_kind_for_query(
    mesh_product_query_kind_v1_t kind) {
  switch (kind) {
  case MESH_PRODUCT_QUERY_NETWORK_PLAN:
  case MESH_PRODUCT_QUERY_NETWORK_APPLY:
    return MESH_CONTROL_RESOURCE_NETWORK;
  case MESH_PRODUCT_QUERY_ARTIFACT_VALIDATE:
  case MESH_PRODUCT_QUERY_ARTIFACT_APPLY:
  case MESH_PRODUCT_QUERY_ARTIFACT_DELETE:
    return MESH_CONTROL_RESOURCE_ARTIFACT;
  case MESH_PRODUCT_QUERY_DEPLOYMENT_PLAN:
  case MESH_PRODUCT_QUERY_DEPLOYMENT_APPLY:
  case MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE:
    return MESH_CONTROL_RESOURCE_DEPLOYMENT;
  case MESH_PRODUCT_QUERY_FUNCTION_PLAN:
  case MESH_PRODUCT_QUERY_FUNCTION_APPLY:
  case MESH_PRODUCT_QUERY_FUNCTION_STOP:
  case MESH_PRODUCT_QUERY_FUNCTION_DELETE:
    return MESH_CONTROL_RESOURCE_FUNCTION;
  default:
    return MESH_CONTROL_RESOURCE_NONE;
  }
}

static int resource_query_is_delete(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_ARTIFACT_DELETE ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_DELETE ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_DELETE;
}

static int resource_query_is_read_only(mesh_product_query_kind_v1_t kind) {
  return kind == MESH_PRODUCT_QUERY_NETWORK_PLAN ||
         kind == MESH_PRODUCT_QUERY_ARTIFACT_VALIDATE ||
         kind == MESH_PRODUCT_QUERY_DEPLOYMENT_PLAN ||
         kind == MESH_PRODUCT_QUERY_FUNCTION_PLAN;
}

static const char *state_name(mesh_control_operation_state_v1_t state) {
  switch (state) {
  case MESH_CONTROL_OPERATION_SUBMITTED:
    return "submitted";
  case MESH_CONTROL_OPERATION_ACCEPTED:
    return "accepted";
  case MESH_CONTROL_OPERATION_RUNNING:
    return "running";
  case MESH_CONTROL_OPERATION_SUCCEEDED:
    return "succeeded";
  case MESH_CONTROL_OPERATION_FAILED:
    return "failed";
  case MESH_CONTROL_OPERATION_REJECTED:
    return "rejected";
  case MESH_CONTROL_OPERATION_EXPIRED:
    return "expired";
  case MESH_CONTROL_OPERATION_INTERRUPTED:
    return "interrupted";
  default:
    return NULL;
  }
}

static const char *kind_name(mesh_control_resource_kind_v1_t kind) {
  switch (kind) {
  case MESH_CONTROL_RESOURCE_NODE:
    return "node";
  case MESH_CONTROL_RESOURCE_NETWORK:
    return "network";
  case MESH_CONTROL_RESOURCE_FUNCTION:
    return "function";
  case MESH_CONTROL_RESOURCE_SERVICE:
    return "service";
  case MESH_CONTROL_RESOURCE_ROUTE:
    return "route";
  case MESH_CONTROL_RESOURCE_RELEASE:
    return "release";
  case MESH_CONTROL_RESOURCE_ARTIFACT:
    return "artifact";
  case MESH_CONTROL_RESOURCE_DEPLOYMENT:
    return "deployment";
  default:
    return NULL;
  }
}

static const char *action_name(mesh_control_desired_action_v1_t action) {
  return action == MESH_CONTROL_DESIRED_APPLY
             ? "apply"
             : action == MESH_CONTROL_DESIRED_DELETE ? "delete" : NULL;
}

static void encode_hex(const uint8_t *input, size_t input_size,
                       char *output) {
  static const char HEX[] = "0123456789abcdef";
  size_t index;
  for (index = 0u; index < input_size; ++index) {
    output[index * 2u] = HEX[input[index] >> 4u];
    output[index * 2u + 1u] = HEX[input[index] & 0x0fu];
  }
  output[input_size * 2u] = '\0';
}

static mesh_control_resource_kind_v1_t query_resource_kind(
    mesh_product_query_kind_v1_t query_kind, int *out_list) {
  if (out_list) *out_list = 0;
  switch (query_kind) {
  case MESH_PRODUCT_QUERY_NETWORKS_LIST:
    if (out_list) *out_list = 1;
    return MESH_CONTROL_RESOURCE_NETWORK;
  case MESH_PRODUCT_QUERY_NETWORK_GET:
    return MESH_CONTROL_RESOURCE_NETWORK;
  case MESH_PRODUCT_QUERY_ARTIFACTS_LIST:
    if (out_list) *out_list = 1;
    return MESH_CONTROL_RESOURCE_ARTIFACT;
  case MESH_PRODUCT_QUERY_ARTIFACT_GET:
    return MESH_CONTROL_RESOURCE_ARTIFACT;
  case MESH_PRODUCT_QUERY_DEPLOYMENTS_LIST:
    if (out_list) *out_list = 1;
    return MESH_CONTROL_RESOURCE_DEPLOYMENT;
  case MESH_PRODUCT_QUERY_DEPLOYMENT_GET:
    return MESH_CONTROL_RESOURCE_DEPLOYMENT;
  case MESH_PRODUCT_QUERY_FUNCTION_GET:
    return MESH_CONTROL_RESOURCE_FUNCTION;
  default:
    return MESH_CONTROL_RESOURCE_NONE;
  }
}

static int render_resource_metadata(
    const mesh_product_resource_view_v1_t *resource, char *output,
    size_t output_capacity, size_t *out_size) {
  char digest[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char target[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  const char *kind = kind_name(resource->resource_kind);
  int written;
  if (!resource || !out_size || !kind) return 0;
  encode_hex(resource->resource_digest, sizeof(resource->resource_digest),
             digest);
  encode_hex(resource->target_node_id, sizeof(resource->target_node_id),
             target);
  written = snprintf(
      output, output_capacity,
      "{\"deleted\":%s,\"document_size\":%zu,\"generation\":%llu,"
      "\"resource_digest\":\"%s\",\"resource_id\":\"%s\","
      "\"resource_kind\":\"%s\",\"target_node_id\":\"%s\","
      "\"updated_at_ms\":%llu}",
      resource->deleted ? "true" : "false", resource->document_size,
      (unsigned long long)resource->generation, digest, resource->resource_id,
      kind, target, (unsigned long long)resource->updated_at_ms);
  if (written < 0) return 0;
  *out_size = (size_t)written;
  return (!output && output_capacity == 0u) ||
         (size_t)written < output_capacity;
}

static mesh_control_result_t render_resource_document(
    const mesh_product_resource_view_v1_t *resource,
    const uint8_t *document, char *output, size_t output_capacity,
    size_t *out_size) {
  char digest[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char target[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char *document_hex = NULL;
  const char *kind = kind_name(resource->resource_kind);
  size_t hex_size;
  int written;
  if (!resource || !output || output_capacity == 0u || !out_size || !kind ||
      (resource->document_size != 0u && !document) ||
      resource->document_size > (SIZE_MAX - 1u) / 2u)
    return MESH_CONTROL_INVALID_ARG;
  hex_size = resource->document_size * 2u;
  document_hex = (char *)malloc(hex_size + 1u);
  if (!document_hex) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  encode_hex(document, resource->document_size, document_hex);
  encode_hex(resource->resource_digest, sizeof(resource->resource_digest),
             digest);
  encode_hex(resource->target_node_id, sizeof(resource->target_node_id),
             target);
  written = snprintf(
      output, output_capacity,
      "{\"deleted\":%s,\"document_hex\":\"%s\","
      "\"generation\":%llu,\"resource_digest\":\"%s\","
      "\"resource_id\":\"%s\",\"resource_kind\":\"%s\","
      "\"target_node_id\":\"%s\",\"updated_at_ms\":%llu}",
      resource->deleted ? "true" : "false", document_hex,
      (unsigned long long)resource->generation, digest, resource->resource_id,
      kind, target, (unsigned long long)resource->updated_at_ms);
  free(document_hex);
  if (written < 0) return MESH_CONTROL_INVALID_STATE;
  *out_size = (size_t)written;
  if ((size_t)written >= output_capacity) {
    memset(output, 0, output_capacity);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  return MESH_CONTROL_OK;
}

static int append_json(char *output, size_t capacity, size_t *used,
                       const char *format, ...) {
  va_list args;
  int written;
  if (!output || !used || *used > capacity) return 0;
  va_start(args, format);
  written = vsnprintf(output + *used, capacity - *used, format, args);
  va_end(args);
  if (written < 0 || (size_t)written >= capacity - *used) return 0;
  *used += (size_t)written;
  return 1;
}

static int render_operation(const mesh_product_operation_view_v1_t *operation,
                            char *output, size_t output_capacity,
                            size_t *out_size) {
  const char *state = state_name(operation->state);
  const char *kind = kind_name(operation->resource_kind);
  const char *action = action_name(operation->action);
  int written;
  if (!state || !kind || !action) return 0;
  written = snprintf(
      output, output_capacity,
      "{\"action\":\"%s\",\"cancel_requested\":%s,\"cursor\":%llu,"
      "\"generation\":%llu,\"operation_id\":\"%s\",\"replayed\":%s,"
      "\"request_id\":\"%s\",\"resource_id\":\"%s\","
      "\"resource_kind\":\"%s\",\"sequence\":%llu,\"state\":\"%s\","
      "\"terminal\":%s}",
      action, operation->cancel_requested ? "true" : "false",
      (unsigned long long)operation->cursor,
      (unsigned long long)operation->generation, operation->operation_id,
      operation->replayed ? "true" : "false", operation->request_id,
      operation->resource_id, kind,
      (unsigned long long)operation->sequence, state,
      operation->terminal ? "true" : "false");
  if (written < 0) {
    *out_size = 0u;
    return 0;
  }
  *out_size = (size_t)written;
  if (!output && output_capacity == 0u) return 1;
  if ((size_t)written >= output_capacity) {
    return 0;
  }
  return 1;
}

static const char *runtime_name(uint16_t runtime) {
  return runtime == MESH_CONTROL_FUNCTION_NATIVE
             ? "native"
             : runtime == MESH_CONTROL_FUNCTION_WASM ? "wasm" : NULL;
}

static mesh_control_result_t render_provider_catalog(
    mesh_product_controller_backend_v1_t *backend, const char *mesh,
    uint32_t page_limit, char *output, size_t output_capacity,
    size_t *out_size) {
  mesh_product_provider_observation_view_v3_t *providers;
  mesh_product_store_result_v1_t store_status;
  size_t count = 0u;
  size_t used = 0u;
  size_t index;
  providers = (mesh_product_provider_observation_view_v3_t *)calloc(
      page_limit, sizeof(*providers));
  if (!providers) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  store_status = mesh_product_controller_store_list_providers_v3(
      backend->config.store, mesh, page_limit, providers, page_limit, &count);
  if (store_status != MESH_PRODUCT_STORE_OK) {
    free(providers);
    return store_result(store_status);
  }
  if (!append_json(output, output_capacity, &used,
                   "{\"count\":%zu,\"providers\":[", count))
    goto exhausted;
  for (index = 0u; index < count; ++index) {
    char node_id[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
    char provider_id[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
    const char *runtime = runtime_name(providers[index].runtime);
    if (!runtime) {
      free(providers);
      return MESH_CONTROL_INVALID_STATE;
    }
    encode_hex(providers[index].node_id, sizeof(providers[index].node_id),
               node_id);
    encode_hex(providers[index].provider_id,
               sizeof(providers[index].provider_id), provider_id);
    if (!append_json(
            output, output_capacity, &used,
            "%s{\"availability\":\"%s\",\"capabilities\":%u,"
            "\"generation\":%llu,\"node_id\":\"%s\","
            "\"observed_at_ms\":%llu,\"provider_id\":\"%s\","
            "\"runtime\":\"%s\"}",
            index == 0u ? "" : ",",
            providers[index].availability == MESH_CONTROL_PROVIDER_AVAILABLE_V1
                ? "available"
                : "unavailable",
            providers[index].capabilities,
            (unsigned long long)providers[index].generation, node_id,
            (unsigned long long)providers[index].observed_at_ms, provider_id,
            runtime))
      goto exhausted;
  }
  if (!append_json(output, output_capacity, &used, "]}"))
    goto exhausted;
  free(providers);
  *out_size = used;
  return MESH_CONTROL_OK;

exhausted:
  free(providers);
  if (output_capacity != 0u) memset(output, 0, output_capacity);
  return MESH_CONTROL_RESOURCE_EXHAUSTED;
}

static mesh_control_result_t render_function_status(
    mesh_product_controller_backend_v1_t *backend, const char *mesh,
    const char *resource_id, char *output, size_t output_capacity,
    size_t *out_size) {
  mesh_product_terminal_observation_view_v3_t status;
  char message_id[MESH_CONTROL_ID_SIZE * 2u + 1u];
  char node_id[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  const char *state;
  int written;
  mesh_product_store_result_v1_t result =
      mesh_product_controller_store_get_function_status_v3(
          backend->config.store, mesh, resource_id, &status);
  if (result != MESH_PRODUCT_STORE_OK) return store_result(result);
  state = state_name(status.state);
  if (!state) return MESH_CONTROL_INVALID_STATE;
  encode_hex(status.message_id, sizeof(status.message_id), message_id);
  encode_hex(status.node_id, sizeof(status.node_id), node_id);
  written = snprintf(
      output, output_capacity,
      "{\"generation\":%llu,\"message_id\":\"%s\","
      "\"node_id\":\"%s\",\"observed_at_ms\":%llu,"
      "\"observation_generation\":%llu,\"operation_id\":\"%s\","
      "\"request_id\":\"%s\",\"resource_id\":\"%s\","
      "\"state\":\"%s\",\"terminal\":true}",
      (unsigned long long)status.generation, message_id, node_id,
      (unsigned long long)status.observed_at_ms,
      (unsigned long long)status.observation_generation,
      status.operation_id, status.request_id, status.resource_id, state);
  if (written < 0) return MESH_CONTROL_INVALID_STATE;
  *out_size = (size_t)written;
  if ((size_t)written >= output_capacity) {
    if (output_capacity != 0u) memset(output, 0, output_capacity);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_backend_init_v1(
    mesh_product_controller_backend_v1_t *backend,
    const mesh_product_controller_backend_config_v1_t *config) {
  if (!backend || backend->initialized || !config || !config->store ||
      !config->store->initialized ||
      !config->authorize || !config->realtime_ms ||
      config->max_list_items == 0u ||
      config->max_list_items > MESH_PRODUCT_BACKEND_MAX_LIST_ITEMS_V1 ||
      config->watch_poll_ms == 0u ||
      config->watch_poll_ms > MESH_PRODUCT_BACKEND_MAX_WATCH_POLL_MS_V1)
    return MESH_CONTROL_INVALID_ARG;
  memset(backend, 0, sizeof(*backend));
  backend->config = *config;
  backend->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_backend_authorize_v1(
    void *context, const char *peer_certificate_sha256, const char *mesh,
    mesh_product_query_kind_v1_t query_kind) {
  mesh_product_controller_backend_v1_t *backend =
      (mesh_product_controller_backend_v1_t *)context;
  if (!backend || !backend->initialized)
    return MESH_CONTROL_INVALID_STATE;
  return backend->config.authorize(backend->config.authorize_context,
                                   peer_certificate_sha256, mesh, query_kind);
}

mesh_control_result_t mesh_product_controller_backend_query_v1(
    void *context, mesh_product_query_kind_v1_t query_kind,
    const char *mesh, const char *resource_id, uint32_t page_limit,
    char *output, size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_v1_t *backend =
      (mesh_product_controller_backend_v1_t *)context;
  mesh_product_operation_view_v1_t operation;
  mesh_product_operation_view_v1_t *operations = NULL;
  mesh_product_resource_view_v1_t resource;
  mesh_product_resource_view_v1_t *resources = NULL;
  mesh_control_resource_kind_v1_t resource_kind;
  uint8_t *document = NULL;
  int resource_list = 0;
  mesh_product_store_result_v1_t result;
  size_t count = 0u;
  size_t index;
  size_t used = 0u;
  size_t required = 0u;
  if (out_size) *out_size = 0u;
  if (!backend || !backend->initialized || !mesh || !output ||
      output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  if (query_kind == MESH_PRODUCT_QUERY_OPERATION_GET) {
    result = mesh_product_controller_store_get_operation_v1(
        backend->config.store, mesh, resource_id, &operation);
    if (result != MESH_PRODUCT_STORE_OK) return store_result(result);
    if (!render_operation(&operation, output, output_capacity, out_size))
      return MESH_CONTROL_RESOURCE_EXHAUSTED;
    return MESH_CONTROL_OK;
  }
  if (query_kind == MESH_PRODUCT_QUERY_FUNCTION_CATALOG) {
    if (page_limit == 0u || page_limit > backend->config.max_list_items)
      return MESH_CONTROL_INVALID_ARG;
    return render_provider_catalog(backend, mesh, page_limit, output,
                                   output_capacity, out_size);
  }
  if (query_kind == MESH_PRODUCT_QUERY_FUNCTION_STATUS) {
    return render_function_status(backend, mesh, resource_id, output,
                                  output_capacity, out_size);
  }
  resource_kind = query_resource_kind(query_kind, &resource_list);
  if (resource_kind != MESH_CONTROL_RESOURCE_NONE && !resource_list) {
    document = (uint8_t *)malloc(
        backend->config.store->config.max_document_bytes);
    if (!document) return MESH_CONTROL_RESOURCE_EXHAUSTED;
    result = mesh_product_controller_store_get_resource_v1(
        backend->config.store, mesh, resource_kind, resource_id, document,
        backend->config.store->config.max_document_bytes, &resource);
    if (result != MESH_PRODUCT_STORE_OK) {
      free(document);
      return store_result(result);
    }
    {
      mesh_control_result_t render = render_resource_document(
          &resource, document, output, output_capacity, out_size);
      memset(document, 0,
             backend->config.store->config.max_document_bytes);
      free(document);
      return render;
    }
  }
  if (resource_kind != MESH_CONTROL_RESOURCE_NONE && resource_list) {
    if (page_limit == 0u || page_limit > backend->config.max_list_items)
      return MESH_CONTROL_INVALID_ARG;
    resources = (mesh_product_resource_view_v1_t *)calloc(
        page_limit, sizeof(*resources));
    if (!resources) return MESH_CONTROL_RESOURCE_EXHAUSTED;
    result = mesh_product_controller_store_list_resources_v1(
        backend->config.store, mesh, resource_kind, page_limit, resources,
        page_limit, &count);
    if (result != MESH_PRODUCT_STORE_OK) {
      free(resources);
      return store_result(result);
    }
    {
      int prefix = snprintf(NULL, 0, "{\"count\":%zu,\"resources\":[",
                            count);
      if (prefix < 0) goto resource_invalid;
      required = (size_t)prefix + 2u;
    }
    for (index = 0u; index < count; ++index) {
      size_t rendered = 0u;
      if (!render_resource_metadata(&resources[index], NULL, 0u, &rendered) ||
          rendered > SIZE_MAX - required - (index != 0u ? 1u : 0u))
        goto resource_invalid;
      required += rendered + (index != 0u ? 1u : 0u);
    }
    if (required >= output_capacity) goto resource_exhausted;
    if (!append_json(output, output_capacity, &used,
                     "{\"count\":%zu,\"resources\":[", count))
      goto resource_exhausted;
    for (index = 0u; index < count; ++index) {
      size_t rendered = 0u;
      if ((index != 0u &&
           !append_json(output, output_capacity, &used, ",")) ||
          !render_resource_metadata(&resources[index], output + used,
                                    output_capacity - used, &rendered))
        goto resource_exhausted;
      used += rendered;
    }
    if (!append_json(output, output_capacity, &used, "]}"))
      goto resource_exhausted;
    free(resources);
    *out_size = used;
    return MESH_CONTROL_OK;
  }
  if (query_kind != MESH_PRODUCT_QUERY_OPERATIONS_LIST) {
    if (!backend->config.domain_query) return MESH_CONTROL_UNSUPPORTED;
    return backend->config.domain_query(
        backend->config.domain_query_context, query_kind, mesh, resource_id,
        page_limit, output, output_capacity, out_size);
  }
  if (page_limit == 0u || page_limit > backend->config.max_list_items)
    return MESH_CONTROL_INVALID_ARG;
  operations = (mesh_product_operation_view_v1_t *)calloc(
      page_limit, sizeof(*operations));
  if (!operations) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  result = mesh_product_controller_store_list_operations_v1(
      backend->config.store, mesh, page_limit, operations, page_limit, &count);
  if (result != MESH_PRODUCT_STORE_OK) {
    free(operations);
    return store_result(result);
  }
  {
    int prefix = snprintf(NULL, 0, "{\"count\":%zu,\"operations\":[", count);
    if (prefix < 0) goto invalid_state;
    required = (size_t)prefix + 2u;
  }
  for (index = 0u; index < count; ++index) {
    size_t rendered = 0u;
    if (!render_operation(&operations[index], NULL, 0u, &rendered) ||
        rendered > SIZE_MAX - required - (index != 0u ? 1u : 0u))
      goto invalid_state;
    required += rendered + (index != 0u ? 1u : 0u);
  }
  if (required >= output_capacity) {
    free(operations);
    *out_size = required;
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if (!append_json(output, output_capacity, &used,
                   "{\"count\":%zu,\"operations\":[", count))
    goto exhausted;
  for (index = 0u; index < count; ++index) {
    size_t rendered = 0u;
    if (index != 0u &&
        !append_json(output, output_capacity, &used, ","))
      goto exhausted;
    if (!render_operation(&operations[index], output + used,
                          output_capacity - used, &rendered))
      goto exhausted;
    used += rendered;
  }
  if (!append_json(output, output_capacity, &used, "]}")) goto exhausted;
  free(operations);
  *out_size = used;
  return MESH_CONTROL_OK;
exhausted:
  free(operations);
  memset(output, 0, output_capacity);
  *out_size = required;
  return MESH_CONTROL_RESOURCE_EXHAUSTED;
invalid_state:
  free(operations);
  memset(output, 0, output_capacity);
  return MESH_CONTROL_INVALID_STATE;

resource_exhausted:
  free(resources);
  memset(output, 0, output_capacity);
  *out_size = required;
  return MESH_CONTROL_RESOURCE_EXHAUSTED;
resource_invalid:
  free(resources);
  memset(output, 0, output_capacity);
  return MESH_CONTROL_INVALID_STATE;
}

mesh_control_result_t mesh_product_controller_backend_operation_v1(
    void *context, const char *mesh,
    const mesh_product_operation_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_v1_t *backend =
      (mesh_product_controller_backend_v1_t *)context;
  mesh_product_store_cancel_v1_t cancel;
  mesh_product_operation_view_v1_t operation;
  mesh_product_store_result_v1_t result;
  uint64_t now_ms;
  if (out_size) *out_size = 0u;
  if (!backend || !backend->initialized || !mesh || !request ||
      request->kind != MESH_PRODUCT_QUERY_OPERATION_CANCEL ||
      !request->actor_certificate_sha256 || !request->request_id ||
      !request->operation_id || !output || output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  now_ms = backend->config.realtime_ms(backend->config.realtime_context);
  if (now_ms == 0u) return MESH_CONTROL_INVALID_STATE;
  memset(&cancel, 0, sizeof(cancel));
  cancel.mesh = mesh;
  cancel.request_id = request->request_id;
  cancel.operation_id = request->operation_id;
  cancel.actor_certificate_sha256 = request->actor_certificate_sha256;
  cancel.created_at_ms = now_ms;
  result = mesh_product_controller_store_cancel_v1(
      backend->config.store, &cancel, &operation);
  if (result != MESH_PRODUCT_STORE_OK) return store_result(result);
  if (!render_operation(&operation, output, output_capacity, out_size))
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_controller_backend_resource_v1(
    void *context, const char *mesh,
    const mesh_product_resource_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size) {
  mesh_product_controller_backend_v1_t *backend =
      (mesh_product_controller_backend_v1_t *)context;
  mesh_product_compiled_resource_v1_t compiled;
  mesh_product_store_mutation_v1_t mutation;
  mesh_product_resource_view_v1_t stored_resource;
  mesh_product_operation_view_v1_t operation;
  mesh_product_backend_job_builder_v1_t builder;
  mesh_control_resource_kind_v1_t resource_kind;
  mesh_product_store_result_v1_t result;
  uuid_t request_uuid;
  uuid_t operation_uuid;
  char operation_id[SALTS_UUID_STRING_SIZE];
  uint8_t *document = NULL;
  uint64_t now_ms;
  mesh_control_result_t control;
  mesh_control_desired_action_v1_t desired_action =
      MESH_CONTROL_DESIRED_APPLY;
  if (out_size) *out_size = 0u;
  if (!backend || !backend->initialized || !mesh || !request ||
      !request->actor_certificate_sha256 || !request->request_id ||
      !request->document || request->document_size == 0u || !output ||
      output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  resource_kind = resource_kind_for_query(request->kind);
  if (resource_kind == MESH_CONTROL_RESOURCE_NONE)
    return MESH_CONTROL_UNSUPPORTED;
  if (!backend->config.resolve_mesh) return MESH_CONTROL_UNSUPPORTED;
  if (monotonic_ms() >= request->deadline_ms)
    return MESH_CONTROL_TIMEOUT;
  document = (uint8_t *)malloc(backend->config.store->config.max_document_bytes);
  if (!document) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memset(&compiled, 0, sizeof(compiled));
  if (resource_query_is_delete(request->kind) ||
      request->kind == MESH_PRODUCT_QUERY_FUNCTION_STOP) {
    mesh_product_store_result_v1_t load_result;
    mesh_product_operation_view_v1_t existing_op;
    mesh_control_desired_action_v1_t expected_action =
        resource_query_is_delete(request->kind) ? MESH_CONTROL_DESIRED_DELETE
                                                : MESH_CONTROL_DESIRED_APPLY;
    if (!request->resource_id) {
      control = MESH_CONTROL_INVALID_ARG;
      goto cleanup;
    }
    load_result = mesh_product_controller_store_get_request_v1(
        backend->config.store, mesh, request->request_id, &existing_op);
    if (load_result == MESH_PRODUCT_STORE_OK) {
      if (existing_op.resource_kind != resource_kind ||
          existing_op.action != expected_action ||
          strcmp(existing_op.resource_id, request->resource_id) != 0) {
        control = MESH_CONTROL_CONFLICT;
        goto cleanup;
      }
      if (request->kind == MESH_PRODUCT_QUERY_FUNCTION_STOP) {
        mesh_product_store_result_v1_t res_status =
            mesh_product_controller_store_get_resource_v1(
                backend->config.store, mesh, resource_kind,
                request->resource_id, document,
                backend->config.store->config.max_document_bytes,
                &stored_resource);
        if (res_status == MESH_PRODUCT_STORE_OK &&
            stored_resource.generation == existing_op.generation) {
          mesh_control_function_spec_v1_t fn_check;
          if (mesh_control_function_document_decode_v1(
                  document, stored_resource.document_size, &fn_check) !=
                  MESH_CONTROL_OK ||
              fn_check.desired_state != MESH_CONTROL_FUNCTION_STOPPED) {
            control = MESH_CONTROL_CONFLICT;
            goto cleanup;
          }
        }
      }
      existing_op.replayed = 1u;
      control = render_operation(&existing_op, output, output_capacity,
                                 out_size)
                    ? MESH_CONTROL_OK
                    : MESH_CONTROL_RESOURCE_EXHAUSTED;
      goto cleanup;
    }
    if (load_result != MESH_PRODUCT_STORE_NOT_FOUND) {
      control = store_result(load_result);
      goto cleanup;
    }
    load_result = mesh_product_controller_store_get_resource_v1(
        backend->config.store, mesh, resource_kind, request->resource_id,
        document, backend->config.store->config.max_document_bytes,
        &stored_resource);
    control = store_result(load_result);
    if (control != MESH_CONTROL_OK) goto cleanup;
    if (stored_resource.deleted ||
        stored_resource.generation >= (uint64_t)INT64_MAX) {
      control = MESH_CONTROL_CONFLICT;
      goto cleanup;
    }
    memcpy(compiled.resource_id, stored_resource.resource_id,
           strlen(stored_resource.resource_id) + 1u);
    memcpy(compiled.resource_digest, stored_resource.resource_digest,
           sizeof(compiled.resource_digest));
    memcpy(compiled.target_node_id, stored_resource.target_node_id,
           sizeof(compiled.target_node_id));
    compiled.generation = stored_resource.generation + 1u;
    if (request->kind == MESH_PRODUCT_QUERY_FUNCTION_STOP) {
      mesh_control_function_spec_v1_t function;
      size_t encoded_size = 0u;
      if (mesh_control_function_document_decode_v1(
              document, stored_resource.document_size, &function) !=
              MESH_CONTROL_OK) {
        control = MESH_CONTROL_INVALID_STATE;
        goto cleanup;
      }
      function.desired_state = MESH_CONTROL_FUNCTION_STOPPED;
      function.generation = compiled.generation;
      if (mesh_control_function_document_encode_v1(
              &function, document,
              backend->config.store->config.max_document_bytes,
              &encoded_size) != MESH_CONTROL_OK) {
        control = MESH_CONTROL_INVALID_STATE;
        goto cleanup;
      }
      compiled.document_size = encoded_size;
    } else {
      desired_action = MESH_CONTROL_DESIRED_DELETE;
      memset(document, 0, stored_resource.document_size);
      compiled.document_size = 0u;
    }
  } else {
    control = mesh_product_resource_compile_apply_json_v1(
        resource_kind, request->document, request->document_size, document,
        backend->config.store->config.max_document_bytes, &compiled);
    if (control != MESH_CONTROL_OK) goto cleanup;
  }
  memset(&builder, 0, sizeof(builder));
  control = backend->config.resolve_mesh(backend->config.resolve_mesh_context,
                                         mesh, builder.job.mesh_id);
  if (control != MESH_CONTROL_OK) goto cleanup;
  if (resource_kind == MESH_CONTROL_RESOURCE_NETWORK) {
    mesh_control_network_document_v1_t network;
    if (mesh_control_network_document_decode_v1(
            document, compiled.document_size, &network) != MESH_CONTROL_OK ||
        memcmp(network.mesh_id, builder.job.mesh_id,
               sizeof(network.mesh_id)) != 0) {
      control = MESH_CONTROL_CONFLICT;
      goto cleanup;
    }
  }
  if (resource_query_is_read_only(request->kind)) {
    const char *kind = kind_name(resource_kind);
    int written;
    if (!kind) {
      control = MESH_CONTROL_INVALID_STATE;
      goto cleanup;
    }
    written = snprintf(
        output, output_capacity,
        "{\"generation\":%llu,\"resource_id\":\"%s\","
        "\"resource_kind\":\"%s\",\"valid\":true}",
        (unsigned long long)compiled.generation, compiled.resource_id, kind);
    if (written < 0 || (size_t)written >= output_capacity) {
      if (written >= 0) *out_size = (size_t)written;
      control = MESH_CONTROL_RESOURCE_EXHAUSTED;
      goto cleanup;
    }
    *out_size = (size_t)written;
    control = MESH_CONTROL_OK;
    goto cleanup;
  }
  if (uuid_parse_text(request->request_id, request_uuid) != 0 ||
      uuid_v7_generate(operation_uuid) != 0 ||
      uuid_format(operation_uuid, operation_id,
                  sizeof(operation_id)) != 0) {
    control = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  builder.job.action = desired_action;
  builder.job.resource_kind = (uint16_t)resource_kind;
  memcpy(builder.job.request_id, request_uuid,
         sizeof(builder.job.request_id));
  memcpy(builder.job.target_node_id, compiled.target_node_id,
         sizeof(builder.job.target_node_id));
  memcpy(builder.job.resource_id, compiled.resource_digest,
         sizeof(builder.job.resource_id));
  builder.job.generation = compiled.generation;
  builder.job.document = compiled.document_size == 0u ? NULL : document;
  builder.job.document_size = compiled.document_size;
  now_ms = backend->config.realtime_ms(backend->config.realtime_context);
  if (now_ms == 0u) {
    control = MESH_CONTROL_INVALID_STATE;
    goto cleanup;
  }
  memset(&mutation, 0, sizeof(mutation));
  mutation.mesh = mesh;
  mutation.request_id = request->request_id;
  mutation.operation_id = operation_id;
  mutation.actor_certificate_sha256 = request->actor_certificate_sha256;
  mutation.resource_kind = resource_kind;
  mutation.action = desired_action;
  mutation.resource_id = compiled.resource_id;
  memcpy(mutation.resource_digest, compiled.resource_digest,
         sizeof(mutation.resource_digest));
  mutation.generation = compiled.generation;
  mutation.document = compiled.document_size == 0u ? NULL : document;
  mutation.document_size = compiled.document_size;
  memcpy(mutation.target_node_id, compiled.target_node_id,
         sizeof(mutation.target_node_id));
  mutation.created_at_ms = now_ms;
  mutation.build_job = build_intent_job;
  mutation.build_job_context = &builder;
  result = mesh_product_controller_store_commit_v1(
      backend->config.store, &mutation, &operation);
  control = store_result(result);
  if (control != MESH_CONTROL_OK) goto cleanup;
  if (!render_operation(&operation, output, output_capacity, out_size))
    control = MESH_CONTROL_RESOURCE_EXHAUSTED;

cleanup:
  if (document) {
    memset(document, 0, backend->config.store->config.max_document_bytes);
    free(document);
  }
  return control;
}

mesh_control_result_t mesh_product_controller_backend_network_v1(
    void *context, const char *mesh,
    const mesh_product_network_request_v1_t *request, char *output,
    size_t output_capacity, size_t *out_size) {
  mesh_product_resource_request_v1_t resource;
  if (out_size) *out_size = 0u;
  if (!request) return MESH_CONTROL_INVALID_ARG;
  if (request->kind == MESH_PRODUCT_QUERY_NETWORK_DELETE)
    return MESH_CONTROL_UNSUPPORTED;
  if (request->kind != MESH_PRODUCT_QUERY_NETWORK_PLAN &&
      request->kind != MESH_PRODUCT_QUERY_NETWORK_APPLY)
    return MESH_CONTROL_INVALID_ARG;
  memset(&resource, 0, sizeof(resource));
  resource.kind = request->kind;
  resource.actor_certificate_sha256 = request->actor_certificate_sha256;
  resource.request_id = request->request_id;
  resource.document = request->document;
  resource.document_size = request->document_size;
  resource.deadline_ms = request->deadline_ms;
  return mesh_product_controller_backend_resource_v1(
      context, mesh, &resource, output, output_capacity, out_size);
}

mesh_control_result_t mesh_product_controller_backend_watch_v1(
    void *context, const char *mesh, const char *operation_id,
    uint64_t after_cursor, uint64_t deadline_ms, char *output,
    size_t output_capacity, size_t *out_size, uint64_t *out_cursor,
    uint8_t *out_terminal) {
  mesh_product_controller_backend_v1_t *backend =
      (mesh_product_controller_backend_v1_t *)context;
  mesh_product_store_result_v1_t result;
  if (!backend || !backend->initialized)
    return MESH_CONTROL_INVALID_STATE;
  for (;;) {
    uint64_t now_ms;
    uint64_t wait_ms;
    result = mesh_product_controller_store_watch_event_v1(
        backend->config.store, mesh, operation_id, after_cursor, output,
        output_capacity, out_size, out_cursor, out_terminal);
    if (result == MESH_PRODUCT_STORE_OK) return MESH_CONTROL_OK;
    if (result == MESH_PRODUCT_STORE_NOT_FOUND) return MESH_CONTROL_EMPTY;
    if (result != MESH_PRODUCT_STORE_NO_EVENT) return store_result(result);
    now_ms = monotonic_ms();
    if (now_ms >= deadline_ms) return MESH_CONTROL_TIMEOUT;
    wait_ms = deadline_ms - now_ms;
    if (wait_ms > backend->config.watch_poll_ms)
      wait_ms = backend->config.watch_poll_ms;
    if (backend->config.wait_ms)
      backend->config.wait_ms(backend->config.wait_context, (uint32_t)wait_ms);
    else
      sleep_ms((uint32_t)wait_ms);
  }
}

void mesh_product_controller_backend_destroy_v1(
    mesh_product_controller_backend_v1_t *backend) {
  if (!backend) return;
  memset(backend, 0, sizeof(*backend));
}
