#include "meshctl_product.h"
#include "meshctl_sse.h"
#include "mesh_secure_file.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <core/uuid.h>
#include <file/fs.h>
#include <http_client/http.h>
#include <json_parser.h>
#include <selector.h>
#include <uri_parser.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#define MESHCTL_PRODUCT_MEDIA_TYPE \
  "application/vnd.turbop2p.control+json;version=1"

static const char *const MESHCTL_SELECTOR_FIELDS_V1[] = {
    "region", "role", "node.id", "node.name", "platform", "arch"};

typedef enum {
  MESHCTL_ARG_NONE = 0,
  MESHCTL_ARG_IDENTIFIER,
  MESHCTL_ARG_SUBJECT
} meshctl_positional_kind_t;

typedef enum {
  MESHCTL_EXTRA_NONE = 0,
  MESHCTL_EXTRA_FROM_CURSOR,
  MESHCTL_EXTRA_SELECTOR,
  MESHCTL_EXTRA_FILE,
  MESHCTL_EXTRA_DRAIN_TIMEOUT
} meshctl_extra_option_t;

typedef struct {
  const char *group;
  const char *verb;
  const char *summary;
  meshctl_product_command_kind_t kind;
  meshctl_positional_kind_t positional_kind;
  const char *positional_name;
  const char *positional_desc;
  meshctl_extra_option_t extra_option;
} meshctl_cmd_spec_t;

static const meshctl_cmd_spec_t MESHCTL_PRODUCT_SPECS[] = {
    {"nodes", "list", "List nodes", MESHCTL_PRODUCT_COMMAND_NODES_LIST,
     MESHCTL_ARG_NONE, NULL, NULL, MESHCTL_EXTRA_NONE},
    {"nodes", "get", "Get one node", MESHCTL_PRODUCT_COMMAND_NODES_GET,
     MESHCTL_ARG_IDENTIFIER, "node-id", "Node identifier", MESHCTL_EXTRA_NONE},
    {"operations", "get", "Get one operation",
     MESHCTL_PRODUCT_COMMAND_OPERATIONS_GET, MESHCTL_ARG_IDENTIFIER,
     "operation-id", "Operation identifier", MESHCTL_EXTRA_NONE},
    {"operations", "list", "List durable operations",
     MESHCTL_PRODUCT_COMMAND_OPERATIONS_LIST, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_NONE},
    {"operations", "cancel", "Request cancellation of one operation",
     MESHCTL_PRODUCT_COMMAND_OPERATIONS_CANCEL, MESHCTL_ARG_IDENTIFIER,
     "operation-id", "Operation identifier", MESHCTL_EXTRA_NONE},
    {"operations", "watch", "Watch resumable operation events",
     MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH, MESHCTL_ARG_IDENTIFIER,
     "operation-id", "Operation identifier", MESHCTL_EXTRA_FROM_CURSOR},
    {"placements", "plan", "Plan release placement",
     MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN, MESHCTL_ARG_SUBJECT, "subject",
     "Placement subject (release:<id>)", MESHCTL_EXTRA_SELECTOR},
    {"networks", "list", "List Networks", MESHCTL_PRODUCT_COMMAND_NETWORKS_LIST,
     MESHCTL_ARG_NONE, NULL, NULL, MESHCTL_EXTRA_NONE},
    {"networks", "get", "Get one Network", MESHCTL_PRODUCT_COMMAND_NETWORKS_GET,
     MESHCTL_ARG_IDENTIFIER, "network", "Network ID or name",
     MESHCTL_EXTRA_NONE},
    {"networks", "plan", "Plan a Network snapshot",
     MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"networks", "apply", "Apply a planned Network snapshot",
     MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"networks", "delete", "Drain and delete a Network",
     MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE, MESHCTL_ARG_IDENTIFIER, "network",
     "Network ID or name", MESHCTL_EXTRA_DRAIN_TIMEOUT},
    {"artifacts", "list", "List verified artifacts",
     MESHCTL_PRODUCT_COMMAND_ARTIFACTS_LIST, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_NONE},
    {"artifacts", "get", "Get one artifact",
     MESHCTL_PRODUCT_COMMAND_ARTIFACTS_GET, MESHCTL_ARG_IDENTIFIER, "artifact",
     "Artifact identifier", MESHCTL_EXTRA_NONE},
    {"artifacts", "validate",
     "Validate an artifact document without mutation",
     MESHCTL_PRODUCT_COMMAND_ARTIFACTS_VALIDATE, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"artifacts", "apply", "Publish a verified artifact document",
     MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"artifacts", "delete", "Withdraw an artifact reference",
     MESHCTL_PRODUCT_COMMAND_ARTIFACTS_DELETE, MESHCTL_ARG_IDENTIFIER,
     "artifact", "Artifact identifier", MESHCTL_EXTRA_NONE},
    {"deployments", "list", "List deployments",
     MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_LIST, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_NONE},
    {"deployments", "get", "Get one deployment",
     MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_GET, MESHCTL_ARG_IDENTIFIER,
     "deployment", "Deployment identifier", MESHCTL_EXTRA_NONE},
    {"deployments", "plan", "Plan a deployment without mutation",
     MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_PLAN, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"deployments", "apply", "Apply a deployment",
     MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_APPLY, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"deployments", "delete", "Delete a deployment assignment",
     MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_DELETE, MESHCTL_ARG_IDENTIFIER,
     "deployment", "Deployment identifier", MESHCTL_EXTRA_NONE},
    {"functions", "catalog", "List locally approved function providers",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_CATALOG, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_NONE},
    {"functions", "get", "Get one function assignment",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_GET, MESHCTL_ARG_IDENTIFIER, "function",
     "Function identifier", MESHCTL_EXTRA_NONE},
    {"functions", "plan", "Plan a function assignment without mutation",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_PLAN, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"functions", "apply", "Apply a function assignment",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_APPLY, MESHCTL_ARG_NONE, NULL, NULL,
     MESHCTL_EXTRA_FILE},
    {"functions", "status", "Get function runtime status",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STATUS, MESHCTL_ARG_IDENTIFIER,
     "function", "Function identifier", MESHCTL_EXTRA_NONE},
    {"functions", "stop", "Stop a function assignment",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STOP, MESHCTL_ARG_IDENTIFIER, "function",
     "Function identifier", MESHCTL_EXTRA_NONE},
    {"functions", "delete", "Delete a function assignment",
     MESHCTL_PRODUCT_COMMAND_FUNCTIONS_DELETE, MESHCTL_ARG_IDENTIFIER,
     "function", "Function identifier", MESHCTL_EXTRA_NONE},
};

typedef struct {
  const char *endpoint;
  const char *mesh;
  const char *ca_file;
  const char *cert_file;
  const char *key_file;
  const char *request_id;
  int64_t timeout_ms;
  int64_t page_size;
  int64_t from_cursor;
  int64_t drain_timeout_ms;
  const char *positional;
  const char *selector;
  const char *file;
  int seen_endpoint;
  int seen_mesh;
  int seen_ca_file;
  int seen_cert_file;
  int seen_key_file;
  int seen_request_id;
  int seen_timeout_ms;
  int seen_page_size;
  int seen_from_cursor;
  int seen_drain_timeout_ms;
  int seen_selector;
  int seen_file;
} meshctl_product_parse_storage_t;

static void meshctl_diagnostic_set(
    meshctl_product_parse_diagnostic_t *diagnostic,
    meshctl_product_parse_status_t status, const char *code,
    const char *message) {
  if (!diagnostic) return;
  memset(diagnostic, 0, sizeof(*diagnostic));
  diagnostic->status = status;
  if (code)
    (void)snprintf(diagnostic->error_code, sizeof(diagnostic->error_code), "%s",
                   code);
  if (message)
    (void)snprintf(diagnostic->message, sizeof(diagnostic->message), "%s",
                   message);
}

static int meshctl_copy_string(char *destination, size_t capacity,
                               const char *source) {
  size_t size;
  if (!destination || capacity == 0u || !source) return -1;
  size = strlen(source);
  if (size == 0u || size >= capacity) return -1;
  memcpy(destination, source, size + 1u);
  return 0;
}

static int meshctl_identifier_valid(const char *value) {
  size_t index;
  size_t size;
  if (!value) return 0;
  size = strlen(value);
  if (size == 0u || size >= MESHCTL_PRODUCT_ID_CAPACITY) return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.') return 0;
  }
  return 1;
}

static int meshctl_placement_subject_valid(const char *value) {
  static const char prefix[] = "release:";
  const char *identifier;
  if (!value || strlen(value) >= MESHCTL_PRODUCT_SUBJECT_CAPACITY ||
      strncmp(value, prefix, sizeof(prefix) - 1u) != 0)
    return 0;
  identifier = value + sizeof(prefix) - 1u;
  return meshctl_identifier_valid(identifier);
}

static int meshctl_selector_canonicalize(
    const char *source, char *output, size_t output_capacity,
    meshctl_product_parse_diagnostic_t *diagnostic) {
  selector_schema_v1_t schema;
  selector_diagnostic_v1_t selector_diagnostic;
  selector_program_t *program = NULL;
  size_t required = 0u;
  int result;
  if (!source || !output || output_capacity == 0u || !diagnostic) return -1;
  memset(&schema, 0, sizeof(schema));
  schema.size = SALTS_SELECTOR_SCHEMA_V1_SIZE;
  schema.allowed_fields = MESHCTL_SELECTOR_FIELDS_V1;
  schema.allowed_field_count =
      sizeof(MESHCTL_SELECTOR_FIELDS_V1) / sizeof(MESHCTL_SELECTOR_FIELDS_V1[0]);
  schema.allow_tag_fields = 1;
  memset(&selector_diagnostic, 0, sizeof(selector_diagnostic));
  selector_diagnostic.size = SALTS_SELECTOR_DIAGNOSTIC_V1_SIZE;
  result = selector_compile_v1(source, strlen(source), &schema, &program,
                               &selector_diagnostic);
  if (result == SALTS_SELECTOR_OK)
    result = selector_program_canonical_v1(program, output, output_capacity,
                                           &required, &selector_diagnostic);
  selector_program_destroy(program);
  if (result != SALTS_SELECTOR_OK) {
    char message[MESHCTL_PRODUCT_DIAGNOSTIC_CAPACITY];
    (void)snprintf(message, sizeof(message),
                   "selector at byte %zu (line %u, column %u): %s",
                   selector_diagnostic.byte_offset, selector_diagnostic.line,
                   selector_diagnostic.column,
                   selector_diagnostic.message[0]
                       ? selector_diagnostic.message
                       : "selector validation failed");
    meshctl_diagnostic_set(diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           result == SALTS_SELECTOR_RESOURCE_LIMIT
                               ? "selector-resource-limit"
                               : "invalid-selector",
                           message);
    return result == SALTS_SELECTOR_NO_MEMORY ? -1 : 0;
  }
  return 1;
}

static int meshctl_endpoint_parse(const char *endpoint, uri_t *out_uri) {
  uri_t parsed;
  if (!endpoint || strlen(endpoint) >= MESHCTL_PRODUCT_ENDPOINT_CAPACITY)
    return 0;
  memset(&parsed, 0, sizeof(parsed));
  if (uri_parse(endpoint, &parsed) != 1 || !parsed.valid ||
      parsed.overflow_flags != 0u || strcmp(parsed.scheme, "https") != 0 ||
      parsed.host[0] == '\0' ||
      (parsed.component_flags &
       (URI_COMPONENT_USERINFO | URI_COMPONENT_QUERY |
        URI_COMPONENT_FRAGMENT)) != 0u ||
      (parsed.path[0] != '\0' && strcmp(parsed.path, "/") != 0))
    return 0;
  if ((parsed.component_flags & URI_COMPONENT_PORT) != 0u &&
      (parsed.port < 1 || parsed.port > 65535))
    return 0;
  if (out_uri) *out_uri = parsed;
  return 1;
}

static int meshctl_endpoint_valid(const char *endpoint) {
  return meshctl_endpoint_parse(endpoint, NULL);
}

static int meshctl_endpoint_to_chttp(const char *endpoint, char *connection_uri,
                                     size_t connection_uri_capacity,
                                     char *authority, size_t authority_capacity,
                                     char *server_name,
                                     size_t server_name_capacity) {
  uri_t parsed;
  int port;
  int written;
  int has_port;
  const char *raw_host;
  size_t raw_host_len;
  int is_ipv6;
  if (!meshctl_endpoint_parse(endpoint, &parsed) || !connection_uri ||
      !authority || !server_name)
    return -1;
  has_port = (parsed.component_flags & URI_COMPONENT_PORT) != 0u;
  port = has_port ? parsed.port : 443;
  raw_host = parsed.host;
  raw_host_len = strlen(raw_host);
  is_ipv6 = (parsed.host_type == URI_HOST_IPV6ADDR);
  if (is_ipv6 && raw_host_len >= 2u && raw_host[0] == '[' &&
      raw_host[raw_host_len - 1u] == ']') {
    raw_host += 1u;
    raw_host_len -= 2u;
  }
  if (raw_host_len == 0u || raw_host_len >= server_name_capacity) return -1;
  memcpy(server_name, raw_host, raw_host_len);
  server_name[raw_host_len] = '\0';

  if (is_ipv6) {
    written = snprintf(connection_uri, connection_uri_capacity, "tls://[%s]:%d",
                       server_name, port);
    if (written < 0 || (size_t)written >= connection_uri_capacity) return -1;
    if (has_port)
      written = snprintf(authority, authority_capacity, "[%s]:%d", server_name,
                         port);
    else
      written = snprintf(authority, authority_capacity, "[%s]", server_name);
    if (written < 0 || (size_t)written >= authority_capacity) return -1;
  } else {
    written = snprintf(connection_uri, connection_uri_capacity, "tls://%s:%d",
                       server_name, port);
    if (written < 0 || (size_t)written >= connection_uri_capacity) return -1;
    if (has_port)
      written =
          snprintf(authority, authority_capacity, "%s:%d", server_name, port);
    else
      written = snprintf(authority, authority_capacity, "%s", server_name);
    if (written < 0 || (size_t)written >= authority_capacity) return -1;
  }
  return 0;
}

static int meshctl_route_valid(const char *route) {
  static const char prefix[] = "/v1/meshes/";
  size_t size;
  if (!route) return 0;
  size = strlen(route);
  return size > sizeof(prefix) - 1u &&
         size < MESHCTL_PRODUCT_ROUTE_CAPACITY &&
         strncmp(route, prefix, sizeof(prefix) - 1u) == 0 &&
         !strchr(route, '\r') && !strchr(route, '\n') && !strchr(route, '#');
}

static int meshctl_credential_file_valid(const char *path, int private_key) {
  if (!path || path[0] == '\0' || strlen(path) >= MESHCTL_PRODUCT_PATH_CAPACITY ||
      strchr(path, '\r') || strchr(path, '\n'))
    return 0;
  if (private_key)
    return mesh_secure_file_validate_private_v1(path) == MESH_SECURE_FILE_OK_V1;
#ifdef _WIN32
  {
    DWORD attributes = GetFileAttributesA(path);
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0u ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u)
      return 0;
  }
#else
  {
    struct stat info;
    if (lstat(path, &info) != 0 || !S_ISREG(info.st_mode) ||
        (info.st_uid != geteuid() && info.st_uid != 0) ||
        (info.st_mode & (S_IWGRP | S_IWOTH)) != 0)
      return 0;
  }
#endif
  return 1;
}

static int meshctl_parse_int64(const char *text, int64_t *out_value) {
  char *end = NULL;
  long long parsed;
  if (!text || text[0] == '\0' || !out_value) return -1;
  if (isspace((unsigned char)text[0])) return -1;
  errno = 0;
  parsed = strtoll(text, &end, 10);
  if (errno != 0 || !end || *end != '\0') return -1;
  *out_value = (int64_t)parsed;
  return 0;
}

static const meshctl_cmd_spec_t *meshctl_find_spec(const char *group,
                                                   const char *verb) {
  size_t index;
  if (!group || !verb) return NULL;
  for (index = 0u;
       index < sizeof(MESHCTL_PRODUCT_SPECS) / sizeof(MESHCTL_PRODUCT_SPECS[0]);
       ++index) {
    if (strcmp(MESHCTL_PRODUCT_SPECS[index].group, group) == 0 &&
        strcmp(MESHCTL_PRODUCT_SPECS[index].verb, verb) == 0)
      return &MESHCTL_PRODUCT_SPECS[index];
  }
  return NULL;
}

static int meshctl_render_help(const char *group,
                               const meshctl_cmd_spec_t *spec, char *buffer,
                               size_t capacity) {
  int written;
  if (!buffer || capacity == 0u) return -1;
  if (spec) {
    const char *extra = "";
    if (spec->extra_option == MESHCTL_EXTRA_FROM_CURSOR)
      extra = " [--from-cursor <n>]";
    else if (spec->extra_option == MESHCTL_EXTRA_SELECTOR)
      extra = " --selector <expr>";
    else if (spec->extra_option == MESHCTL_EXTRA_FILE)
      extra = " -f/--file <path>";
    else if (spec->extra_option == MESHCTL_EXTRA_DRAIN_TIMEOUT)
      extra = " [--drain-timeout-ms <ms>]";
    if (spec->positional_name) {
      written = snprintf(
          buffer, capacity,
          "Usage: meshctl %s %s <%s>%s --endpoint <https-origin> --mesh <id> "
          "--ca-file <path> --cert-file <path> --key-file <path>\n"
          "%s\n"
          "Argument:\n"
          "  <%s>  %s\n",
          spec->group, spec->verb, spec->positional_name, extra, spec->summary,
          spec->positional_name,
          spec->positional_desc ? spec->positional_desc : "");
    } else {
      written = snprintf(
          buffer, capacity,
          "Usage: meshctl %s %s%s --endpoint <https-origin> --mesh <id> "
          "--ca-file <path> --cert-file <path> --key-file <path>\n"
          "%s\n",
          spec->group, spec->verb, extra, spec->summary);
    }
    return written >= 0 && (size_t)written < capacity ? 0 : -1;
  }
  if (group) {
    size_t offset = 0u;
    size_t index;
    written = snprintf(buffer, capacity,
                       "Usage: meshctl %s <subcommand> [options]\nSubcommands:\n",
                       group);
    if (written < 0 || (size_t)written >= capacity) return -1;
    offset = (size_t)written;
    for (index = 0u; index < sizeof(MESHCTL_PRODUCT_SPECS) /
                                 sizeof(MESHCTL_PRODUCT_SPECS[0]);
         ++index) {
      if (strcmp(MESHCTL_PRODUCT_SPECS[index].group, group) != 0) continue;
      written = snprintf(buffer + offset, capacity - offset, "  %-10s %s\n",
                         MESHCTL_PRODUCT_SPECS[index].verb,
                         MESHCTL_PRODUCT_SPECS[index].summary);
      if (written < 0 || (size_t)written >= capacity - offset) return -1;
      offset += (size_t)written;
    }
    return 0;
  }
  written = snprintf(
      buffer, capacity,
      "Usage: meshctl <resource> <verb> [options]\n"
      "Resources: nodes, operations, placements, networks, artifacts, "
      "deployments, functions\n");
  return written >= 0 && (size_t)written < capacity ? 0 : -1;
}

static int meshctl_is_known_option_taking_value(const char *arg,
                                                const char **out_name,
                                                size_t *out_name_len,
                                                const char **out_inline_value) {
  const char *eq;
  *out_name = NULL;
  *out_name_len = 0u;
  *out_inline_value = NULL;
  if (!arg || arg[0] != '-') return 0;
  if (strcmp(arg, "-f") == 0) {
    *out_name = "file";
    *out_name_len = 4u;
    return 1;
  }
  if (strncmp(arg, "-f=", 3u) == 0) {
    *out_name = "file";
    *out_name_len = 4u;
    *out_inline_value = arg + 3u;
    return 1;
  }
  if (arg[1] != '-') return 0;
  *out_name = arg + 2u;
  eq = strchr(*out_name, '=');
  if (eq) {
    *out_name_len = (size_t)(eq - *out_name);
    *out_inline_value = eq + 1u;
  } else {
    *out_name_len = strlen(*out_name);
  }
  return 1;
}

static int meshctl_opt_name_eq(const char *name, size_t name_len,
                               const char *expected) {
  return strlen(expected) == name_len && strncmp(name, expected, name_len) == 0;
}

int meshctl_product_parse(int argc, char **argv,
                          meshctl_product_command_t *out_command,
                          meshctl_product_parse_diagnostic_t *out_diagnostic) {
  meshctl_product_parse_storage_t storage;
  const char *group = NULL;
  const char *verb = NULL;
  const meshctl_cmd_spec_t *spec = NULL;
  unsigned char request_uuid[SALTS_UUID_SIZE];
  int index;
  int after_double_dash = 0;

  if (!out_command || !out_diagnostic) return -1;
  memset(out_command, 0, sizeof(*out_command));
  memset(&storage, 0, sizeof(storage));
  storage.timeout_ms = MESHCTL_PRODUCT_DEFAULT_TIMEOUT_MS;
  storage.page_size = MESHCTL_PRODUCT_DEFAULT_PAGE_SIZE;
  storage.drain_timeout_ms = 30000;
  meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                         "invalid-argument", "invalid command arguments");
  if (argc <= 0 || !argv) return 0;

  /* First scan for help/version and resolve group/verb so --help works
     regardless of flag position and without requiring credentials. */
  for (index = 1; index < argc; ++index) {
    const char *arg = argv[index];
    if (!arg) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-argument", "null argument");
      return 0;
    }
    if (!after_double_dash && strcmp(arg, "--") == 0) {
      after_double_dash = 1;
      continue;
    }
    if (!after_double_dash &&
        (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0)) {
      char help[MESHCTL_PRODUCT_DIAGNOSTIC_CAPACITY];
      if (meshctl_render_help(group, spec, help, sizeof(help)) != 0) {
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_NO_MEMORY,
                               "help-too-large",
                               "generated help exceeds its hard limit");
        return -1;
      }
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_HELP, NULL,
                             help);
      return 0;
    }
    if (!after_double_dash &&
        (strcmp(arg, "--version") == 0 || strcmp(arg, "-V") == 0)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_VERSION,
                             NULL, "meshctl 1.0");
      return 0;
    }
    if (!after_double_dash && arg[0] == '-') {
      const char *opt_name = NULL;
      size_t opt_name_len = 0u;
      const char *inline_val = NULL;
      if (meshctl_is_known_option_taking_value(arg, &opt_name, &opt_name_len,
                                               &inline_val) &&
          !inline_val && index + 1 < argc) {
        ++index;
      }
      continue;
    }
    if (!group) {
      if (meshctl_product_is_command(arg)) group = arg;
    } else if (!verb) {
      verb = arg;
      spec = meshctl_find_spec(group, verb);
    }
  }

  /* Full strict parse pass. */
  group = NULL;
  verb = NULL;
  spec = NULL;
  after_double_dash = 0;

  for (index = 1; index < argc; ++index) {
    const char *arg = argv[index];
    if (!after_double_dash && strcmp(arg, "--") == 0) {
      after_double_dash = 1;
      continue;
    }
    if (!after_double_dash && arg[0] == '-') {
      const char *opt_name = NULL;
      size_t opt_name_len = 0u;
      const char *val = NULL;
      if (!meshctl_is_known_option_taking_value(arg, &opt_name, &opt_name_len,
                                                &val)) {
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                               "unknown-option", "unknown option");
        return 0;
      }
      if (!val) {
        if (index + 1 >= argc || !argv[index + 1]) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "missing-option-value",
                                 "option requires a value");
          return 0;
        }
        val = argv[++index];
      }

      if (meshctl_opt_name_eq(opt_name, opt_name_len, "endpoint")) {
        if (storage.seen_endpoint) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --endpoint");
          return 0;
        }
        storage.endpoint = val;
        storage.seen_endpoint = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "mesh")) {
        if (storage.seen_mesh) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --mesh");
          return 0;
        }
        storage.mesh = val;
        storage.seen_mesh = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "ca-file")) {
        if (storage.seen_ca_file) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --ca-file");
          return 0;
        }
        storage.ca_file = val;
        storage.seen_ca_file = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "cert-file")) {
        if (storage.seen_cert_file) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --cert-file");
          return 0;
        }
        storage.cert_file = val;
        storage.seen_cert_file = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "key-file")) {
        if (storage.seen_key_file) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --key-file");
          return 0;
        }
        storage.key_file = val;
        storage.seen_key_file = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "request-id")) {
        if (storage.seen_request_id) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --request-id");
          return 0;
        }
        storage.request_id = val;
        storage.seen_request_id = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "timeout-ms")) {
        if (storage.seen_timeout_ms ||
            meshctl_parse_int64(val, &storage.timeout_ms) != 0) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "invalid-integer", "invalid --timeout-ms");
          return 0;
        }
        storage.seen_timeout_ms = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "page-size")) {
        if (storage.seen_page_size ||
            meshctl_parse_int64(val, &storage.page_size) != 0) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "invalid-integer", "invalid --page-size");
          return 0;
        }
        storage.seen_page_size = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "from-cursor")) {
        if (storage.seen_from_cursor ||
            meshctl_parse_int64(val, &storage.from_cursor) != 0) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "invalid-integer", "invalid --from-cursor");
          return 0;
        }
        storage.seen_from_cursor = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "selector")) {
        if (storage.seen_selector) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --selector");
          return 0;
        }
        storage.selector = val;
        storage.seen_selector = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len, "file")) {
        if (storage.seen_file) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "duplicate-option", "duplicate --file");
          return 0;
        }
        storage.file = val;
        storage.seen_file = 1;
      } else if (meshctl_opt_name_eq(opt_name, opt_name_len,
                                     "drain-timeout-ms")) {
        if (storage.seen_drain_timeout_ms ||
            meshctl_parse_int64(val, &storage.drain_timeout_ms) != 0) {
          meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                                 "invalid-integer",
                                 "invalid --drain-timeout-ms");
          return 0;
        }
        storage.seen_drain_timeout_ms = 1;
      } else {
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                               "unknown-option", "unknown option");
        return 0;
      }
      continue;
    }

    if (!group) {
      if (!meshctl_product_is_command(arg)) {
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                               "unknown-command", "unknown command group");
        return 0;
      }
      group = arg;
    } else if (!verb) {
      verb = arg;
      spec = meshctl_find_spec(group, verb);
      if (!spec) {
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                               "unknown-command", "unknown subcommand");
        return 0;
      }
    } else if (!storage.positional) {
      storage.positional = arg;
    } else {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "unexpected-argument",
                             "unexpected positional argument");
      return 0;
    }
  }

  if (!spec) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "missing-command", "command and subcommand required");
    return 0;
  }

  /* Verify option/positional compatibility with selected subcommand. */
  if (spec->positional_kind == MESHCTL_ARG_NONE && storage.positional) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "unexpected-argument",
                           "subcommand takes no positional argument");
    return 0;
  }
  if (spec->positional_kind != MESHCTL_ARG_NONE && !storage.positional) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "missing-argument",
                           "required positional argument is missing");
    return 0;
  }
  if (storage.seen_from_cursor &&
      spec->extra_option != MESHCTL_EXTRA_FROM_CURSOR) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "unknown-option",
                           "--from-cursor is only valid for operations watch");
    return 0;
  }
  if (storage.seen_selector && spec->extra_option != MESHCTL_EXTRA_SELECTOR) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "unknown-option",
                           "--selector is only valid for placements plan");
    return 0;
  }
  if (spec->extra_option == MESHCTL_EXTRA_SELECTOR && !storage.selector) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "missing-option", "--selector is required");
    return 0;
  }
  if (storage.seen_file && spec->extra_option != MESHCTL_EXTRA_FILE) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "unknown-option",
                           "--file is not valid for this subcommand");
    return 0;
  }
  if (spec->extra_option == MESHCTL_EXTRA_FILE && !storage.file) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "missing-option", "-f/--file is required");
    return 0;
  }
  if (storage.seen_drain_timeout_ms &&
      spec->extra_option != MESHCTL_EXTRA_DRAIN_TIMEOUT) {
    meshctl_diagnostic_set(
        out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID, "unknown-option",
        "--drain-timeout-ms is only valid for networks delete");
    return 0;
  }

  if (!storage.endpoint || !storage.mesh || !storage.ca_file ||
      !storage.cert_file || !storage.key_file) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "missing-option",
                           "required connection or credential option missing");
    return 0;
  }

  if (!meshctl_endpoint_valid(storage.endpoint) ||
      !meshctl_identifier_valid(storage.mesh) ||
      !meshctl_credential_file_valid(storage.ca_file, 0) ||
      !meshctl_credential_file_valid(storage.cert_file, 0) ||
      !meshctl_credential_file_valid(storage.key_file, 1) ||
      storage.timeout_ms < 1 ||
      storage.timeout_ms > MESHCTL_PRODUCT_MAX_TIMEOUT_MS ||
      storage.page_size < 1 ||
      storage.page_size > MESHCTL_PRODUCT_MAX_PAGE_SIZE) {
    meshctl_diagnostic_set(
        out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID, "invalid-context",
        "endpoint, mesh, credential files or numeric limits are invalid");
    return 0;
  }

  if ((storage.request_id &&
       uuid_parse_text(storage.request_id, request_uuid) != SALTS_OK) ||
      (!storage.request_id && uuid_v7_generate(request_uuid) != SALTS_OK) ||
      uuid_format(request_uuid, out_command->common.request_id,
                  sizeof(out_command->common.request_id)) != SALTS_OK) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "invalid-request-id",
                           "request ID must be a canonical UUID");
    return 0;
  }

  if (meshctl_copy_string(out_command->common.endpoint,
                          sizeof(out_command->common.endpoint),
                          storage.endpoint) != 0 ||
      meshctl_copy_string(out_command->common.mesh,
                          sizeof(out_command->common.mesh),
                          storage.mesh) != 0 ||
      meshctl_copy_string(out_command->common.ca_file,
                          sizeof(out_command->common.ca_file),
                          storage.ca_file) != 0 ||
      meshctl_copy_string(out_command->common.cert_file,
                          sizeof(out_command->common.cert_file),
                          storage.cert_file) != 0 ||
      meshctl_copy_string(out_command->common.key_file,
                          sizeof(out_command->common.key_file),
                          storage.key_file) != 0) {
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "value-too-large", "command value exceeds limit");
    return 0;
  }

  out_command->common.timeout_ms = (uint32_t)storage.timeout_ms;
  out_command->common.page_size = (uint32_t)storage.page_size;
  out_command->kind = spec->kind;

  switch (spec->kind) {
  case MESHCTL_PRODUCT_COMMAND_NODES_LIST:
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_LIST:
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_LIST:
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_LIST:
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_LIST:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_CATALOG:
    break;
  case MESHCTL_PRODUCT_COMMAND_NODES_GET:
    if (!meshctl_identifier_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "resource identifier is invalid");
      return 0;
    }
    (void)meshctl_copy_string(out_command->args.nodes_get.node_id,
                              sizeof(out_command->args.nodes_get.node_id),
                              storage.positional);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_GET:
    if (!meshctl_identifier_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "resource identifier is invalid");
      return 0;
    }
    (void)meshctl_copy_string(
        out_command->args.operations_get.operation_id,
        sizeof(out_command->args.operations_get.operation_id),
        storage.positional);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_CANCEL:
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_DELETE:
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_DELETE:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STOP:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_DELETE:
    if (!meshctl_identifier_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "resource identifier is invalid");
      return 0;
    }
    (void)meshctl_copy_string(
        out_command->args.resource_action.resource_id,
        sizeof(out_command->args.resource_action.resource_id),
        storage.positional);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH:
    if (!meshctl_identifier_valid(storage.positional) ||
        storage.from_cursor < 0) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "operation identifier or cursor is invalid");
      return 0;
    }
    (void)meshctl_copy_string(
        out_command->args.operations_watch.operation_id,
        sizeof(out_command->args.operations_watch.operation_id),
        storage.positional);
    out_command->args.operations_watch.from_cursor =
        (uint64_t)storage.from_cursor;
    break;
  case MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN: {
    int selector_result;
    if (!meshctl_placement_subject_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "placement subject is invalid");
      return 0;
    }
    if (meshctl_copy_string(out_command->args.placements_plan.subject,
                            sizeof(out_command->args.placements_plan.subject),
                            storage.positional) != 0) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "value-too-large",
                             "placement subject exceeds limit");
      return 0;
    }
    selector_result = meshctl_selector_canonicalize(
        storage.selector, out_command->args.placements_plan.selector,
        sizeof(out_command->args.placements_plan.selector), out_diagnostic);
    if (selector_result <= 0) {
      if (selector_result < 0)
        meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_NO_MEMORY,
                               "selector-failure",
                               "cannot validate placement selector");
      return 0;
    }
    out_command->args.placements_plan.selector_language_version =
        SALTS_SELECTOR_LANGUAGE_VERSION_V1;
    break;
  }
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_GET:
    if (!meshctl_identifier_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "resource identifier is invalid");
      return 0;
    }
    (void)meshctl_copy_string(out_command->args.networks_get.network,
                              sizeof(out_command->args.networks_get.network),
                              storage.positional);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN:
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY:
    if (!storage.file || storage.file[0] == '\0' ||
        strlen(storage.file) >= MESHCTL_PRODUCT_PATH_CAPACITY) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id", "document path is invalid");
      return 0;
    }
    (void)meshctl_copy_string(out_command->args.networks_mutation.file,
                              sizeof(out_command->args.networks_mutation.file),
                              storage.file);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE:
    if (!meshctl_identifier_valid(storage.positional) ||
        storage.drain_timeout_ms < 1 || storage.drain_timeout_ms > 300000) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "network identifier or drain timeout is invalid");
      return 0;
    }
    (void)meshctl_copy_string(out_command->args.networks_delete.network,
                              sizeof(out_command->args.networks_delete.network),
                              storage.positional);
    out_command->args.networks_delete.drain_timeout_ms =
        (uint32_t)storage.drain_timeout_ms;
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_GET:
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_GET:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_GET:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STATUS:
    if (!meshctl_identifier_valid(storage.positional)) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id",
                             "resource identifier is invalid");
      return 0;
    }
    (void)meshctl_copy_string(
        out_command->args.resource_get.resource_id,
        sizeof(out_command->args.resource_get.resource_id), storage.positional);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_VALIDATE:
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY:
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_PLAN:
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_APPLY:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_PLAN:
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_APPLY:
    if (!storage.file || storage.file[0] == '\0' ||
        strlen(storage.file) >= MESHCTL_PRODUCT_PATH_CAPACITY) {
      meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                             "invalid-resource-id", "document path is invalid");
      return 0;
    }
    (void)meshctl_copy_string(out_command->args.resource_document.file,
                              sizeof(out_command->args.resource_document.file),
                              storage.file);
    break;
  default:
    meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_INVALID,
                           "invalid-command", "unsupported command");
    return 0;
  }

  meshctl_diagnostic_set(out_diagnostic, MESHCTL_PRODUCT_PARSE_OK, NULL, NULL);
  return 0;
}

int meshctl_product_is_command(const char *name) {
  return name && (strcmp(name, "nodes") == 0 ||
                  strcmp(name, "operations") == 0 ||
                  strcmp(name, "placements") == 0 ||
                  strcmp(name, "networks") == 0 ||
                  strcmp(name, "artifacts") == 0 ||
                  strcmp(name, "deployments") == 0 ||
                  strcmp(name, "functions") == 0);
}

int meshctl_deadline_init_at(meshctl_deadline_t *deadline, uint64_t now_ms,
                             uint32_t timeout_ms) {
  if (!deadline || timeout_ms == 0u ||
      timeout_ms > MESHCTL_PRODUCT_MAX_TIMEOUT_MS ||
      now_ms > UINT64_MAX - timeout_ms)
    return -1;
  deadline->started_ms = now_ms;
  deadline->deadline_ms = now_ms + timeout_ms;
  return 0;
}

uint32_t meshctl_deadline_remaining_at(const meshctl_deadline_t *deadline,
                                       uint64_t now_ms) {
  uint64_t remaining;
  if (!deadline || now_ms >= deadline->deadline_ms) return 0u;
  remaining = deadline->deadline_ms - now_ms;
  return remaining > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining;
}

void meshctl_controller_response_destroy(
    meshctl_controller_response_t *response) {
  if (!response) return;
  free(response->body);
  memset(response, 0, sizeof(*response));
}

static native_io_backend_kind meshctl_default_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int meshctl_init_chttp_client_and_tls(
    const meshctl_product_common_options_t *options, uint32_t remaining_ms,
    const char *server_name, chttp_client *out_client,
    chttp_tls_profile *out_tls) {
  static const char *const k_alpn_h2[] = {"h2"};
  chttp_client_config client_cfg;
  cnet_tls_client_config tls_cfg;
  int rc;

  memset(&client_cfg, 0, sizeof(client_cfg));
  client_cfg.network.backend = meshctl_default_io_backend();
  client_cfg.network.connection_capacity = 2u;
  client_cfg.network.command_capacity = 16u;
  client_cfg.network.request_capacity = 16u;
  client_cfg.network.completion_batch_capacity = 16u;
  client_cfg.network.event_capacity = 32u;
  client_cfg.network.max_send_bytes =
      MESHCTL_PRODUCT_MAX_REQUEST_SIZE + MESHCTL_PRODUCT_MAX_RESPONSE_HEADER_SIZE;
  client_cfg.network.receive_buffer_bytes = 65536u;
  client_cfg.network.connect_timeout_ms = remaining_ms;
  client_cfg.network.read_timeout_ms = remaining_ms;
  client_cfg.network.write_timeout_ms = remaining_ms;
  client_cfg.network.tls_io_buffer_bytes = 65536u;
  client_cfg.network.tls_handshake_timeout_ms = remaining_ms;

  client_cfg.request_capacity = 4u;
  client_cfg.max_start_line_bytes = 4096u;
  client_cfg.max_header_count = 128u;
  client_cfg.max_header_bytes = MESHCTL_PRODUCT_MAX_RESPONSE_HEADER_SIZE;
  client_cfg.max_request_body_bytes = MESHCTL_PRODUCT_MAX_REQUEST_SIZE;
  client_cfg.max_response_body_bytes = MESHCTL_PRODUCT_MAX_RESPONSE_SIZE;
  client_cfg.max_informational_responses = 4u;

  memset(&tls_cfg, 0, sizeof(tls_cfg));
  tls_cfg.size = sizeof(tls_cfg);
  tls_cfg.ca_file = options->ca_file;
  tls_cfg.cert_file = options->cert_file;
  tls_cfg.key_file = options->key_file;
  tls_cfg.server_name = server_name;
  tls_cfg.alpn_protocols = k_alpn_h2;
  tls_cfg.alpn_protocol_count = 1u;
  tls_cfg.security_profile = CNET_TLS_SECURITY_PROFILE_STANDARD;

  rc = chttp_tls_profile_init(out_tls, &tls_cfg);
  if (rc != SALTS_OK) return rc;
  rc = chttp_client_init(out_client, &client_cfg);
  if (rc != SALTS_OK) {
    (void)chttp_tls_profile_destroy(out_tls);
    return rc;
  }
  return SALTS_OK;
}

static meshctl_controller_result_t meshctl_map_chttp_error(int rc,
                                                           int error_status,
                                                           int decoder_failed) {
  int code = (error_status != SALTS_OK) ? error_status : rc;
  if (code == SALTS_ETIMEDOUT) return MESHCTL_CONTROLLER_TIMEOUT;
  if (code == SALTS_ENOMEM) return MESHCTL_CONTROLLER_NO_MEMORY;
  if (code == SALTS_EINVAL) return MESHCTL_CONTROLLER_INVALID_ARGUMENT;
  if (decoder_failed) return MESHCTL_CONTROLLER_PROTOCOL_ERROR;
  return MESHCTL_CONTROLLER_TRANSPORT_ERROR;
}

meshctl_controller_result_t meshctl_controller_request_http2(
    void *context, const meshctl_product_common_options_t *options,
    const meshctl_controller_request_t *request, uint32_t remaining_ms,
    meshctl_controller_response_t *out_response) {
  chttp_client client;
  chttp_tls_profile tls_profile;
  chttp_options req_options;
  chttp_response response;
  chttp_error error;
  chttp_header headers[3];
  size_t header_count = 0u;
  unsigned char request_uuid[SALTS_UUID_SIZE];
  json_value_t *json = NULL;
  char connection_uri[MESHCTL_PRODUCT_ENDPOINT_CAPACITY];
  char authority[512];
  char server_name[256];
  int rc;
  meshctl_controller_result_t result = MESHCTL_CONTROLLER_TRANSPORT_ERROR;
  (void)context;

  memset(&client, 0, sizeof(client));
  memset(&tls_profile, 0, sizeof(tls_profile));
  memset(&response, 0, sizeof(response));
  memset(&error, 0, sizeof(error));

  if (!options || !meshctl_endpoint_valid(options->endpoint) ||
      !meshctl_credential_file_valid(options->ca_file, 0) ||
      !meshctl_credential_file_valid(options->cert_file, 0) ||
      !meshctl_credential_file_valid(options->key_file, 1) || !request ||
      !meshctl_route_valid(request->route) || !out_response ||
      remaining_ms == 0u || remaining_ms > MESHCTL_PRODUCT_MAX_TIMEOUT_MS)
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;

  if (request->method == MESHCTL_CONTROLLER_METHOD_GET) {
    if (request->body || request->body_size != 0u || request->content_type ||
        request->request_id)
      return MESHCTL_CONTROLLER_INVALID_ARGUMENT;
    headers[0].name = "Accept";
    headers[0].value = MESHCTL_PRODUCT_MEDIA_TYPE;
    header_count = 1u;
  } else if (request->method == MESHCTL_CONTROLLER_METHOD_POST) {
    if (!request->body || request->body_size == 0u ||
        request->body_size > MESHCTL_PRODUCT_MAX_REQUEST_SIZE ||
        !request->content_type ||
        strcmp(request->content_type, MESHCTL_PRODUCT_MEDIA_TYPE) != 0 ||
        !request->request_id ||
        uuid_parse_text(request->request_id, request_uuid) != SALTS_OK)
      return MESHCTL_CONTROLLER_INVALID_ARGUMENT;
    headers[0].name = "Accept";
    headers[0].value = MESHCTL_PRODUCT_MEDIA_TYPE;
    headers[1].name = "Content-Type";
    headers[1].value = MESHCTL_PRODUCT_MEDIA_TYPE;
    headers[2].name = "Idempotency-Key";
    headers[2].value = request->request_id;
    header_count = 3u;
  } else {
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;
  }

  memset(out_response, 0, sizeof(*out_response));
  if (meshctl_endpoint_to_chttp(options->endpoint, connection_uri,
                                sizeof(connection_uri), authority,
                                sizeof(authority), server_name,
                                sizeof(server_name)) != 0)
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;

  rc = meshctl_init_chttp_client_and_tls(options, remaining_ms, server_name,
                                         &client, &tls_profile);
  if (rc != SALTS_OK) {
    result = meshctl_map_chttp_error(rc, SALTS_OK, 0);
    goto cleanup;
  }

  memset(&req_options, 0, sizeof(req_options));
  req_options.connection_uri = connection_uri;
  req_options.authority = authority;
  req_options.target = request->route;
  req_options.headers = headers;
  req_options.header_count = header_count;
  req_options.body = request->body;
  req_options.body_size = request->body_size;
  req_options.timeout_ms = remaining_ms;
  req_options.tls = &tls_profile;
  req_options.protocol = CHTTP_HTTP_2;

  if (request->method == MESHCTL_CONTROLLER_METHOD_GET)
    rc = chttp_get(&client, &req_options, &response, &error);
  else
    rc = chttp_post(&client, &req_options, &response, &error);

  if (rc != SALTS_OK || error.status != SALTS_OK) {
    result = meshctl_map_chttp_error(rc, error.status, 0);
    goto cleanup;
  }

  if (!response.body || response.body_size == 0u ||
      response.body_size > MESHCTL_PRODUCT_MAX_RESPONSE_SIZE) {
    result = MESHCTL_CONTROLLER_PROTOCOL_ERROR;
    goto cleanup;
  }
  json = json_parse((const char *)response.body, response.body_size);
  if (!json) {
    result = MESHCTL_CONTROLLER_PROTOCOL_ERROR;
    goto cleanup;
  }
  out_response->body = (char *)malloc(response.body_size + 1u);
  if (!out_response->body) {
    result = MESHCTL_CONTROLLER_NO_MEMORY;
    goto cleanup;
  }
  memcpy(out_response->body, response.body, response.body_size);
  out_response->body[response.body_size] = '\0';
  out_response->body_size = response.body_size;
  out_response->status_code = (int)response.status_code;
  result = MESHCTL_CONTROLLER_OK;

cleanup:
  if (json) json_free(json);
  chttp_response_destroy(&response);
  if (client.impl) (void)chttp_client_destroy(&client, 1000u);
  if (tls_profile.impl) (void)chttp_tls_profile_destroy(&tls_profile);
  if (result != MESHCTL_CONTROLLER_OK)
    meshctl_controller_response_destroy(out_response);
  return result;
}

meshctl_controller_result_t meshctl_controller_query_http2(
    void *context, const meshctl_product_common_options_t *options,
    const char *route, uint32_t remaining_ms,
    meshctl_controller_response_t *out_response) {
  meshctl_controller_request_t request;
  memset(&request, 0, sizeof(request));
  request.method = MESHCTL_CONTROLLER_METHOD_GET;
  request.route = route;
  return meshctl_controller_request_http2(context, options, &request,
                                          remaining_ms, out_response);
}

typedef struct {
  meshctl_sse_decoder_v1_t decoder;
} meshctl_chttp_watch_sink_t;

static int meshctl_chttp_watch_write(void *user, const void *data,
                                     size_t size) {
  meshctl_chttp_watch_sink_t *sink = (meshctl_chttp_watch_sink_t *)user;
  if (!sink) return SALTS_EINVAL;
  if (size == 0u) return SALTS_OK;
  return meshctl_sse_decoder_feed_v1(&sink->decoder, (const uint8_t *)data,
                                     size) == 0
             ? SALTS_OK
             : SALTS_ECANCELED;
}

meshctl_controller_result_t meshctl_controller_watch_http2(
    void *context, const meshctl_product_common_options_t *options,
    const char *route, uint64_t after_cursor, uint32_t remaining_ms,
    meshctl_controller_watch_event_fn event, void *event_context,
    int *out_status_code, uint64_t *out_last_cursor) {
  chttp_client client;
  chttp_tls_profile tls_profile;
  chttp_options req_options;
  chttp_response response;
  chttp_error error;
  chttp_header header;
  chttp_body_sink body_sink;
  meshctl_chttp_watch_sink_t *watch = NULL;
  char connection_uri[MESHCTL_PRODUCT_ENDPOINT_CAPACITY];
  char authority[512];
  char server_name[256];
  int rc;
  meshctl_controller_result_t result = MESHCTL_CONTROLLER_TRANSPORT_ERROR;
  (void)context;

  memset(&client, 0, sizeof(client));
  memset(&tls_profile, 0, sizeof(tls_profile));
  memset(&response, 0, sizeof(response));
  memset(&error, 0, sizeof(error));

  if (out_status_code) *out_status_code = 0;
  if (out_last_cursor) *out_last_cursor = after_cursor;
  if (!options || !meshctl_endpoint_valid(options->endpoint) ||
      !meshctl_credential_file_valid(options->ca_file, 0) ||
      !meshctl_credential_file_valid(options->cert_file, 0) ||
      !meshctl_credential_file_valid(options->key_file, 1) ||
      !meshctl_route_valid(route) || !event || !out_status_code ||
      !out_last_cursor || remaining_ms == 0u ||
      remaining_ms > MESHCTL_PRODUCT_MAX_TIMEOUT_MS)
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;

  if (meshctl_endpoint_to_chttp(options->endpoint, connection_uri,
                                sizeof(connection_uri), authority,
                                sizeof(authority), server_name,
                                sizeof(server_name)) != 0)
    return MESHCTL_CONTROLLER_INVALID_ARGUMENT;

  watch = (meshctl_chttp_watch_sink_t *)calloc(1u, sizeof(*watch));
  if (!watch) return MESHCTL_CONTROLLER_NO_MEMORY;
  if (meshctl_sse_decoder_init_v1(&watch->decoder, after_cursor, event,
                                  event_context) != 0) {
    result = MESHCTL_CONTROLLER_INVALID_ARGUMENT;
    goto cleanup;
  }

  rc = meshctl_init_chttp_client_and_tls(options, remaining_ms, server_name,
                                         &client, &tls_profile);
  if (rc != SALTS_OK) {
    result = meshctl_map_chttp_error(rc, SALTS_OK, 0);
    goto cleanup;
  }

  header.name = "Accept";
  header.value = "text/event-stream";
  body_sink.write = meshctl_chttp_watch_write;
  body_sink.user = watch;

  memset(&req_options, 0, sizeof(req_options));
  req_options.connection_uri = connection_uri;
  req_options.authority = authority;
  req_options.target = route;
  req_options.headers = &header;
  req_options.header_count = 1u;
  req_options.body_sink = &body_sink;
  req_options.timeout_ms = remaining_ms;
  req_options.tls = &tls_profile;
  req_options.protocol = CHTTP_HTTP_2;

  rc = chttp_get(&client, &req_options, &response, &error);
  *out_last_cursor = watch->decoder.last_cursor;

  if (rc != SALTS_OK || error.status != SALTS_OK) {
    result = meshctl_map_chttp_error(rc, error.status, watch->decoder.failed);
    goto cleanup;
  }

  *out_status_code = (int)response.status_code;
  if (response.status_code < 200u || response.status_code >= 300u) {
    result = response.status_code > 0u ? MESHCTL_CONTROLLER_OK
                                       : MESHCTL_CONTROLLER_TRANSPORT_ERROR;
    goto cleanup;
  }
  if (meshctl_sse_decoder_finish_v1(&watch->decoder, out_last_cursor) != 0) {
    result = MESHCTL_CONTROLLER_PROTOCOL_ERROR;
    goto cleanup;
  }
  result = MESHCTL_CONTROLLER_OK;

cleanup:
  chttp_response_destroy(&response);
  if (client.impl) (void)chttp_client_destroy(&client, 1000u);
  if (tls_profile.impl) (void)chttp_tls_profile_destroy(&tls_profile);
  free(watch);
  return result;
}

static int meshctl_product_build_route(const meshctl_product_command_t *command,
                                       char *route, size_t route_capacity) {
  int written;
  switch (command->kind) {
  case MESHCTL_PRODUCT_COMMAND_NODES_LIST:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/nodes?limit=%u",
                       command->common.mesh, command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_NODES_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/nodes/%s",
                       command->common.mesh, command->args.nodes_get.node_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/operations/%s",
                       command->common.mesh,
                       command->args.operations_get.operation_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_LIST:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/operations?limit=%u",
                       command->common.mesh, command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_CANCEL:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/operations/%s:cancel",
                       command->common.mesh,
                       command->args.resource_action.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH:
    written = snprintf(
        route, route_capacity,
        "/v1/meshes/%s/operations/%s:watch?from_cursor=%llu",
        command->common.mesh, command->args.operations_watch.operation_id,
        (unsigned long long)command->args.operations_watch.from_cursor);
    break;
  case MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/placements:plan",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_LIST:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/networks?limit=%u",
                       command->common.mesh, command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/networks/%s",
                       command->common.mesh,
                       command->args.networks_get.network);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/networks:plan",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/networks:apply",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/networks/%s:delete", command->common.mesh,
                       command->args.networks_delete.network);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_LIST:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/artifacts?limit=%u", command->common.mesh,
                       command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/artifacts/%s",
                       command->common.mesh,
                       command->args.resource_get.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_VALIDATE:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/artifacts:validate",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/artifacts:apply",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_ARTIFACTS_DELETE:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/artifacts/%s:delete",
                       command->common.mesh,
                       command->args.resource_action.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_LIST:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/deployments?limit=%u",
                       command->common.mesh, command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/deployments/%s",
                       command->common.mesh,
                       command->args.resource_get.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_PLAN:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/deployments:plan", command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_APPLY:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/deployments:apply", command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_DELETE:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/deployments/%s:delete",
                       command->common.mesh,
                       command->args.resource_action.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_CATALOG:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/functions:catalog?limit=%u",
                       command->common.mesh, command->common.page_size);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_GET:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/functions/%s",
                       command->common.mesh,
                       command->args.resource_get.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_PLAN:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/functions:plan",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_APPLY:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/functions:apply",
                       command->common.mesh);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STATUS:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/functions/%s:status",
                       command->common.mesh,
                       command->args.resource_get.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STOP:
    written = snprintf(route, route_capacity, "/v1/meshes/%s/functions/%s:stop",
                       command->common.mesh,
                       command->args.resource_action.resource_id);
    break;
  case MESHCTL_PRODUCT_COMMAND_FUNCTIONS_DELETE:
    written = snprintf(route, route_capacity,
                       "/v1/meshes/%s/functions/%s:delete",
                       command->common.mesh,
                       command->args.resource_action.resource_id);
    break;
  default:
    return -1;
  }
  return written >= 0 && (size_t)written < route_capacity ? 0 : -1;
}

static int meshctl_json_add(json_value_t *object, const char *key,
                            json_value_t *value) {
  if (!value || !json_object_add_checked(object, key, value)) {
    if (value) json_free(value);
    return -1;
  }
  return 0;
}

static int meshctl_product_build_plan_body(
    const meshctl_product_command_t *command, char **out_body,
    size_t *out_body_size) {
  json_value_t *root = NULL;
  meshctl_product_parse_diagnostic_t diagnostic;
  char canonical[MESHCTL_PRODUCT_SELECTOR_CAPACITY];
  char *body = NULL;
  size_t body_size = 0u;
  if (out_body) *out_body = NULL;
  if (out_body_size) *out_body_size = 0u;
  if (!command || command->kind != MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN ||
      !out_body || !out_body_size ||
      !meshctl_placement_subject_valid(
          command->args.placements_plan.subject) ||
      command->args.placements_plan.selector_language_version !=
          SALTS_SELECTOR_LANGUAGE_VERSION_V1 ||
      command->args.placements_plan.selector[0] == '\0')
    return -1;
  memset(&diagnostic, 0, sizeof(diagnostic));
  if (meshctl_selector_canonicalize(command->args.placements_plan.selector,
                                    canonical, sizeof(canonical),
                                    &diagnostic) != 1 ||
      strcmp(canonical, command->args.placements_plan.selector) != 0)
    return -1;
  root = json_create_object();
  if (!root ||
      meshctl_json_add(root, "schema_version", json_create_uint64(1u)) != 0 ||
      meshctl_json_add(
          root, "subject",
          json_create_string(command->args.placements_plan.subject)) != 0 ||
      meshctl_json_add(
          root, "selector_language_version",
          json_create_uint64(
              command->args.placements_plan.selector_language_version)) != 0 ||
      meshctl_json_add(
          root, "selector",
          json_create_string(command->args.placements_plan.selector)) != 0)
    goto cleanup;
  body = json_serialize(root, &body_size);
  if (!body || body_size == 0u || body_size > MESHCTL_PRODUCT_MAX_REQUEST_SIZE)
    goto cleanup;
  {
    char *copy = (char *)malloc(body_size + 1u);
    if (!copy) goto cleanup;
    memcpy(copy, body, body_size);
    copy[body_size] = '\0';
    *out_body = copy;
    *out_body_size = body_size;
  }
  json_serialize_free(body);
  json_free(root);
  return 0;

cleanup:
  if (body) json_serialize_free(body);
  if (root) json_free(root);
  return -1;
}

static int meshctl_read_bounded_json_file(const char *path, char **out_body,
                                          size_t *out_body_size) {
  fs_stat_t stat;
  file_t file = SALTS_INVALID_FILE;
  json_value_t *json = NULL;
  char *body = NULL;
  size_t total = 0u;
  int result = -1;
  if (!path || !out_body || !out_body_size) return -1;
  *out_body = NULL;
  *out_body_size = 0u;
  if (fs_lstat(path, &stat) != 0 || !stat.is_file || stat.is_symlink ||
      stat.size == 0u || stat.size > MESHCTL_PRODUCT_MAX_REQUEST_SIZE)
    return -1;
  body = (char *)malloc(MESHCTL_PRODUCT_MAX_REQUEST_SIZE + 2u);
  if (!body) return -1;
  file = fs_open(path, SALTS_FS_O_RDONLY, 0);
  if (file == SALTS_INVALID_FILE) goto cleanup;
  for (;;) {
    size_t want = (MESHCTL_PRODUCT_MAX_REQUEST_SIZE + 1u) - total;
    int got = fs_read(file, body + total, want);
    if (got < 0) goto cleanup;
    if (got == 0) break;
    total += (size_t)got;
    if (total > MESHCTL_PRODUCT_MAX_REQUEST_SIZE) goto cleanup;
  }
  if (fs_close(file) != 0) {
    file = SALTS_INVALID_FILE;
    goto cleanup;
  }
  file = SALTS_INVALID_FILE;
  if (total == 0u) goto cleanup;
  json = json_parse(body, total);
  if (!json) goto cleanup;
  body[total] = '\0';
  *out_body = body;
  *out_body_size = total;
  body = NULL;
  result = 0;

cleanup:
  if (file != SALTS_INVALID_FILE) (void)fs_close(file);
  if (json) json_free(json);
  free(body);
  return result;
}

static int meshctl_product_build_network_body(
    const meshctl_product_command_t *command, char **out_body,
    size_t *out_body_size) {
  char *body = NULL;
  if (!command || !out_body || !out_body_size) return -1;
  *out_body = NULL;
  *out_body_size = 0u;
  if (command->kind == MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE) {
    int written;
    body = (char *)malloc(96u);
    if (!body) return -1;
    written = snprintf(body, 96u,
                       "{\"schema_version\":1,\"drain_timeout_ms\":%u}",
                       command->args.networks_delete.drain_timeout_ms);
    if (written <= 0 || written >= 96) {
      free(body);
      return -1;
    }
    *out_body = body;
    *out_body_size = (size_t)written;
    return 0;
  }
  if (command->kind != MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN &&
      command->kind != MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY)
    return -1;
  return meshctl_read_bounded_json_file(command->args.networks_mutation.file,
                                        out_body, out_body_size);
}

static int meshctl_product_is_resource_document_command(
    meshctl_product_command_kind_t kind) {
  return kind == MESHCTL_PRODUCT_COMMAND_ARTIFACTS_VALIDATE ||
         kind == MESHCTL_PRODUCT_COMMAND_ARTIFACTS_APPLY ||
         kind == MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_PLAN ||
         kind == MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_APPLY ||
         kind == MESHCTL_PRODUCT_COMMAND_FUNCTIONS_PLAN ||
         kind == MESHCTL_PRODUCT_COMMAND_FUNCTIONS_APPLY;
}

static int meshctl_product_is_resource_action_command(
    meshctl_product_command_kind_t kind) {
  return kind == MESHCTL_PRODUCT_COMMAND_ARTIFACTS_DELETE ||
         kind == MESHCTL_PRODUCT_COMMAND_DEPLOYMENTS_DELETE ||
         kind == MESHCTL_PRODUCT_COMMAND_FUNCTIONS_STOP ||
         kind == MESHCTL_PRODUCT_COMMAND_FUNCTIONS_DELETE ||
         kind == MESHCTL_PRODUCT_COMMAND_OPERATIONS_CANCEL;
}

static int meshctl_product_build_resource_body(
    const meshctl_product_command_t *command, char **out_body,
    size_t *out_body_size) {
  static const char action_body[] = "{\"schema_version\":1}";
  char *body = NULL;
  if (!command || !out_body || !out_body_size) return -1;
  *out_body = NULL;
  *out_body_size = 0u;
  if (meshctl_product_is_resource_action_command(command->kind)) {
    body = (char *)malloc(sizeof(action_body));
    if (!body) return -1;
    memcpy(body, action_body, sizeof(action_body));
    *out_body = body;
    *out_body_size = sizeof(action_body) - 1u;
    return 0;
  }
  if (!meshctl_product_is_resource_document_command(command->kind)) return -1;
  return meshctl_read_bounded_json_file(command->args.resource_document.file,
                                        out_body, out_body_size);
}

static int meshctl_product_http_exit(int status_code) {
  if (status_code >= 200 && status_code < 300) return 0;
  if (status_code == 400 || status_code == 422) return 2;
  if (status_code == 401 || status_code == 403) return 3;
  if (status_code == 404) return 4;
  if (status_code == 409 || status_code == 412) return 5;
  if (status_code == 429) return 8;
  if (status_code >= 500) return 7;
  return 9;
}

typedef struct {
  FILE *output;
} meshctl_watch_output_t;

static int meshctl_write_watch_event(void *context, uint64_t cursor,
                                     const char *json, size_t json_size) {
  meshctl_watch_output_t *sink = (meshctl_watch_output_t *)context;
  if (!sink || !sink->output || !json || json_size == 0u ||
      fprintf(sink->output, "{\"cursor\":%llu,\"data\":",
              (unsigned long long)cursor) < 0 ||
      fwrite(json, 1u, json_size, sink->output) != json_size ||
      fputs("}\n", sink->output) == EOF)
    return -1;
  return 0;
}

int meshctl_product_execute(const meshctl_product_command_t *command,
                            const meshctl_controller_client_t *client,
                            FILE *out, FILE *err) {
  meshctl_deadline_t deadline;
  meshctl_controller_response_t response;
  meshctl_controller_request_t request;
  meshctl_controller_result_t result;
  char route[MESHCTL_PRODUCT_ROUTE_CAPACITY];
  char *request_body = NULL;
  size_t request_body_size = 0u;
  uint32_t remaining_ms;
  int exit_code;
  if (!command || !client || !out || !err ||
      (command->kind == MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH
           ? !client->watch
           : !client->request && !client->query) ||
      meshctl_product_build_route(command, route, sizeof(route)) != 0 ||
      meshctl_deadline_init_at(&deadline, monotonic_ms(),
                               command->common.timeout_ms) != 0) {
    fprintf(err, "meshctl: invalid product command\n");
    return 2;
  }
  if (command->kind == MESHCTL_PRODUCT_COMMAND_OPERATIONS_WATCH) {
    meshctl_watch_output_t sink;
    uint64_t last_cursor = command->args.operations_watch.from_cursor;
    int status_code = 0;
    sink.output = out;
    remaining_ms = meshctl_deadline_remaining_at(&deadline, monotonic_ms());
    if (remaining_ms == 0u) {
      fprintf(err, "meshctl: deadline expired before watch\n");
      return 7;
    }
    result = client->watch(
        client->context, &command->common, route,
        command->args.operations_watch.from_cursor, remaining_ms,
        meshctl_write_watch_event, &sink, &status_code, &last_cursor);
    if (result != MESHCTL_CONTROLLER_OK) {
      fprintf(
          err,
          "meshctl: Controller watch failed (%d), resume from cursor %llu\n",
          (int)result, (unsigned long long)last_cursor);
      return result == MESHCTL_CONTROLLER_INVALID_ARGUMENT ? 2
             : (result == MESHCTL_CONTROLLER_NO_MEMORY ||
                result == MESHCTL_CONTROLLER_PROTOCOL_ERROR)
                 ? 9
                 : 7;
    }
    exit_code = meshctl_product_http_exit(status_code);
    if (exit_code != 0)
      fprintf(err,
              "meshctl: Controller watch rejected with HTTP %d, resume from "
              "cursor %llu\n",
              status_code, (unsigned long long)last_cursor);
    return exit_code;
  }
  memset(&request, 0, sizeof(request));
  request.route = route;
  if (command->kind == MESHCTL_PRODUCT_COMMAND_PLACEMENTS_PLAN) {
    if (!client->request ||
        meshctl_product_build_plan_body(command, &request_body,
                                        &request_body_size) != 0) {
      fprintf(err, "meshctl: cannot build bounded placement plan request\n");
      return client->request ? 9 : 2;
    }
    request.method = MESHCTL_CONTROLLER_METHOD_POST;
    request.content_type = MESHCTL_PRODUCT_MEDIA_TYPE;
    request.request_id = command->common.request_id;
    request.body = request_body;
    request.body_size = request_body_size;
  } else if (command->kind == MESHCTL_PRODUCT_COMMAND_NETWORKS_PLAN ||
             command->kind == MESHCTL_PRODUCT_COMMAND_NETWORKS_APPLY ||
             command->kind == MESHCTL_PRODUCT_COMMAND_NETWORKS_DELETE) {
    if (!client->request ||
        meshctl_product_build_network_body(command, &request_body,
                                           &request_body_size) != 0) {
      fprintf(err, "meshctl: cannot build bounded Network request\n");
      return 2;
    }
    request.method = MESHCTL_CONTROLLER_METHOD_POST;
    request.content_type = MESHCTL_PRODUCT_MEDIA_TYPE;
    request.request_id = command->common.request_id;
    request.body = request_body;
    request.body_size = request_body_size;
  } else if (meshctl_product_is_resource_document_command(command->kind) ||
             meshctl_product_is_resource_action_command(command->kind)) {
    if (!client->request ||
        meshctl_product_build_resource_body(command, &request_body,
                                            &request_body_size) != 0) {
      fprintf(err, "meshctl: cannot build bounded resource request\n");
      return 2;
    }
    request.method = MESHCTL_CONTROLLER_METHOD_POST;
    request.content_type = MESHCTL_PRODUCT_MEDIA_TYPE;
    request.request_id = command->common.request_id;
    request.body = request_body;
    request.body_size = request_body_size;
  } else {
    request.method = MESHCTL_CONTROLLER_METHOD_GET;
  }
  if (request.method == MESHCTL_CONTROLLER_METHOD_POST) {
    unsigned char request_uuid[SALTS_UUID_SIZE];
    if (!request.request_id ||
        uuid_parse_text(request.request_id, request_uuid) != SALTS_OK) {
      free(request_body);
      fprintf(err, "meshctl: invalid mutation request ID\n");
      return 2;
    }
  }
  remaining_ms = meshctl_deadline_remaining_at(&deadline, monotonic_ms());
  if (remaining_ms == 0u) {
    free(request_body);
    fprintf(err, "meshctl: deadline expired before send\n");
    return 7;
  }
  memset(&response, 0, sizeof(response));
  if (client->request)
    result = client->request(client->context, &command->common, &request,
                             remaining_ms, &response);
  else
    result = client->query(client->context, &command->common, route,
                           remaining_ms, &response);
  free(request_body);
  if (result != MESHCTL_CONTROLLER_OK) {
    meshctl_controller_response_destroy(&response);
    fprintf(err, "meshctl: Controller query failed (%d)\n", (int)result);
    return result == MESHCTL_CONTROLLER_INVALID_ARGUMENT ? 2
           : (result == MESHCTL_CONTROLLER_NO_MEMORY ||
              result == MESHCTL_CONTROLLER_PROTOCOL_ERROR)
               ? 9
               : 7;
  }
  exit_code = meshctl_product_http_exit(response.status_code);
  {
    FILE *target_stream = exit_code == 0 ? out : err;
    if (response.body_size > 0u &&
        fwrite(response.body, 1u, response.body_size, target_stream) !=
            response.body_size) {
      meshctl_controller_response_destroy(&response);
      fprintf(err, "meshctl: cannot write complete response\n");
      return 9;
    }
    fputc('\n', target_stream);
  }
  meshctl_controller_response_destroy(&response);
  return exit_code;
}

int meshctl_product_run(int argc, char **argv) {
  meshctl_product_command_t command;
  meshctl_product_parse_diagnostic_t diagnostic;
  meshctl_controller_client_t client;
  if (meshctl_product_parse(argc, argv, &command, &diagnostic) != 0) {
    fprintf(stderr, "meshctl: command parser failure\n");
    return 9;
  }
  if (diagnostic.status == MESHCTL_PRODUCT_PARSE_HELP ||
      diagnostic.status == MESHCTL_PRODUCT_PARSE_VERSION) {
    fputs(diagnostic.message, stdout);
    if (diagnostic.message[0] != '\0' &&
        diagnostic.message[strlen(diagnostic.message) - 1u] != '\n')
      fputc('\n', stdout);
    return 0;
  }
  if (diagnostic.status != MESHCTL_PRODUCT_PARSE_OK) {
    fprintf(stderr, "meshctl: %s%s%s\n", diagnostic.error_code,
            diagnostic.message[0] ? ": " : "", diagnostic.message);
    return diagnostic.status == MESHCTL_PRODUCT_PARSE_NO_MEMORY ? 9 : 2;
  }
  memset(&client, 0, sizeof(client));
  client.request = meshctl_controller_request_http2;
  client.watch = meshctl_controller_watch_http2;
  client.context = NULL;
  return meshctl_product_execute(&command, &client, stdout, stderr);
}
