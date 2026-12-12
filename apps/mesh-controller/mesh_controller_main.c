#include "mesh_control_controller_runtime.h"
#include "meshd_key_file.h"

#include <core/clock.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

static int resolve_numeric_host(const char *host, char *out, size_t out_cap) {
  struct in_addr v4;
  struct in6_addr v6;
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  int ok = 0;

  if (!host || !host[0] || !out || out_cap == 0u)
    return 0;
  if (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1) {
    int n = snprintf(out, out_cap, "%s", host);
    return n > 0 && (size_t)n < out_cap;
  }
#ifdef _WIN32
  WSADATA wsa;
  int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
    for (struct addrinfo *it = res; it; it = it->ai_next) {
      if (it->ai_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)it->ai_addr;
        if (inet_ntop(AF_INET, &s4->sin_addr, out, (socklen_t)out_cap)) {
          ok = 1;
          break;
        }
      } else if (it->ai_family == AF_INET6 && !ok) {
        const struct sockaddr_in6 *s6 =
            (const struct sockaddr_in6 *)it->ai_addr;
        if (inet_ntop(AF_INET6, &s6->sin6_addr, out, (socklen_t)out_cap))
          ok = 1;
      }
    }
    freeaddrinfo(res);
  }
#ifdef _WIN32
  if (wsa_ok)
    WSACleanup();
#endif
  return ok;
}

enum {
  MESH_CONTROLLER_DEFAULT_PORT = 9443,
  MESH_CONTROLLER_MAX_IDENTITIES = 256,
  MESH_CONTROLLER_IDENTITY_SPEC_MAX = 4096,
  MESH_CONTROLLER_OUTBOX_ENTRIES = 4096,
  MESH_CONTROLLER_OUTBOX_SESSIONS = 1024,
  MESH_CONTROLLER_OUTBOX_BYTES = 64 * 1024 * 1024,
  MESH_CONTROLLER_PERSISTENCE_TIMEOUT_MS = 5000,
  MESH_CONTROLLER_SHUTDOWN_TIMEOUT_MS = 30000,
  MESH_CONTROLLER_CLAIM_LEASE_MS = 30000,
  MESH_CONTROLLER_MAX_CLAIM_LEASE_MS = 60000,
  MESH_CONTROLLER_ACK_RETENTION_MS = 24 * 60 * 60 * 1000,
  MESH_CONTROLLER_MAX_CLOCK_SKEW_MS = 30000,
  MESH_CONTROLLER_MAX_COMMAND_LIFETIME_MS = 5 * 60 * 1000
};

typedef struct {
  const char *host;
  int64_t port;
  const char *ca_file;
  const char *server_cert;
  const char *server_key;
  const char *outbox_file;
  const char *outbox_key_file;
  const char *mesh_id;
  const char *controller_node_id;
  const char *controller_public_key;
  const char *submitter_certificate_sha256;
  int64_t controller_certificate_serial;
  int64_t principal_epoch;
  int64_t incarnation;
  int64_t server_certificate_policy_generation;
  const char *identity_specs[MESH_CONTROLLER_MAX_IDENTITIES];
  uint32_t identity_count;
} mesh_controller_options_v1_t;

typedef struct {
  mesh_control_controller_runtime_v1_t *runtime;
  uint8_t started;
} mesh_controller_app_v1_t;

typedef struct {
  mesh_control_controller_runtime_identity_config_v1_t identities[
      MESH_CONTROLLER_MAX_IDENTITIES];
  char current_certificates[MESH_CONTROLLER_MAX_IDENTITIES][SALTS_FS_MAX_PATH];
  char next_certificates[MESH_CONTROLLER_MAX_IDENTITIES][SALTS_FS_MAX_PATH];
} mesh_controller_identity_storage_v1_t;

static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_reload_requested = 0;

static uint64_t wall_now(void *context) {
  (void)context;
  return realtime_ms();
}

static int hex_value(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

static int decode_hex_exact(const char *text, uint8_t *output,
                            size_t output_size) {
  size_t index;
  if (!text || !output || output_size > SIZE_MAX / 2u ||
      strlen(text) != output_size * 2u)
    return 0;
  for (index = 0u; index < output_size; ++index) {
    int high = hex_value(text[index * 2u]);
    int low = hex_value(text[index * 2u + 1u]);
    if (high < 0 || low < 0) {
      memset(output, 0, output_size);
      return 0;
    }
    output[index] = (uint8_t)((high << 4) | low);
  }
  return 1;
}

static int parse_u64(const char *text, uint64_t *out_value) {
  uint64_t value = 0u;
  const unsigned char *cursor = (const unsigned char *)text;
  if (!text || !text[0] || !out_value) return 0;
  while (*cursor) {
    uint64_t digit;
    if (*cursor < '0' || *cursor > '9') return 0;
    digit = (uint64_t)(*cursor - '0');
    if (value > (UINT64_MAX - digit) / 10u) return 0;
    value = value * 10u + digit;
    ++cursor;
  }
  if (value == 0u) return 0;
  *out_value = value;
  return 1;
}

static int certificate_digest_valid(const char *value) {
  size_t index;
  static const char prefix[] = "sha256:";
  if (!value || strlen(value) != sizeof(prefix) - 1u + 64u ||
      strncmp(value, prefix, sizeof(prefix) - 1u) != 0)
    return 0;
  for (index = sizeof(prefix) - 1u; value[index]; ++index)
    if (hex_value(value[index]) < 0) return 0;
  return 1;
}

typedef enum {
  CONTROLLER_CLI_OK = 0,
  CONTROLLER_CLI_HELP = 1,
  CONTROLLER_CLI_VERSION = 2,
  CONTROLLER_CLI_ERROR = -1
} controller_cli_status_t;

static void print_usage(FILE *stream) {
  fprintf(stream,
          "Usage: mesh-controller [options]\n"
          "  --host <addr>                        H2 mTLS listener host (default 127.0.0.1)\n"
          "  -p, --port <port>                    H2 mTLS listener port (default 9443)\n"
          "  --client-ca <pem>                    CA bundle for agent and submitter leaves\n"
          "  --server-cert <pem>                  Controller server certificate PEM\n"
          "  --server-key <pem>                   ACL-protected Controller server private key PEM\n"
          "  --outbox-file <path>                 Durable outbox path\n"
          "  --outbox-key-file <path>             ACL-protected outbox HMAC key file\n"
          "  --mesh-id <hex>                      32-byte mesh ID as hex\n"
          "  --controller-node-id <hex>           32-byte Controller node ID as hex\n"
          "  --controller-public-key <hex>        Controller Ed25519 public key as hex\n"
          "  --submitter-cert-sha256 <sha256:hex> Pinned northbound submitter leaf digest\n"
          "  --controller-cert-serial <int>       Serial bound into signed MMP commands\n"
          "  --principal-epoch <int>              Controller signing-principal epoch\n"
          "  --incarnation <int>                  Persistent Controller incarnation\n"
          "  --certificate-policy-generation <n>  Server certificate policy generation\n"
          "  --agent <spec>                       Repeatable agent spec\n"
          "  -h, --help                           Show this help\n"
          "  -V, --version                        Show version\n");
}

static int parse_i64(const char *text, int64_t *out_value) {
  char *end = NULL;
  long long parsed;
  if (!text || !text[0] || !out_value) return 0;
  errno = 0;
  parsed = strtoll(text, &end, 10);
  if (errno != 0 || !end || *end != '\0') return 0;
  *out_value = (int64_t)parsed;
  return 1;
}

static controller_cli_status_t parse_cli_args(
    int argc, char **argv, mesh_controller_options_v1_t *options,
    const char **out_error) {
  int i;
  int have_serial = 0, have_epoch = 0, have_incarnation = 0, have_policy_gen = 0;

  options->host = "127.0.0.1";
  options->port = MESH_CONTROLLER_DEFAULT_PORT;

  for (i = 1; i < argc; ++i) {
    const char *arg = argv[i];
    const char *val = NULL;
    if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
      return CONTROLLER_CLI_HELP;
    }
    if (strcmp(arg, "--version") == 0 || strcmp(arg, "-V") == 0) {
      return CONTROLLER_CLI_VERSION;
    }
    if (strncmp(arg, "--", 2) == 0) {
      const char *eq = strchr(arg + 2, '=');
      if (eq) {
        val = eq + 1;
      }
    }
#define NEXT_VALUE(target_val)                                             \
  do {                                                                     \
    if (val) {                                                             \
      (target_val) = val;                                                  \
    } else if (i + 1 < argc) {                                             \
      (target_val) = argv[++i];                                            \
    } else {                                                               \
      *out_error = "missing option value";                                 \
      return CONTROLLER_CLI_ERROR;                                         \
    }                                                                      \
  } while (0)
#define MATCH_OPT(long_name)                                               \
  (strcmp(arg, long_name) == 0 ||                                          \
   (strncmp(arg, long_name "=", sizeof(long_name)) == 0))

    if (MATCH_OPT("--host")) {
      NEXT_VALUE(options->host);
    } else if (MATCH_OPT("--port") || strcmp(arg, "-p") == 0) {
      const char *raw = NULL;
      NEXT_VALUE(raw);
      if (!parse_i64(raw, &options->port)) {
        *out_error = "invalid --port integer";
        return CONTROLLER_CLI_ERROR;
      }
    } else if (MATCH_OPT("--client-ca")) {
      NEXT_VALUE(options->ca_file);
    } else if (MATCH_OPT("--server-cert")) {
      NEXT_VALUE(options->server_cert);
    } else if (MATCH_OPT("--server-key")) {
      NEXT_VALUE(options->server_key);
    } else if (MATCH_OPT("--outbox-file")) {
      NEXT_VALUE(options->outbox_file);
    } else if (MATCH_OPT("--outbox-key-file")) {
      NEXT_VALUE(options->outbox_key_file);
    } else if (MATCH_OPT("--mesh-id")) {
      NEXT_VALUE(options->mesh_id);
    } else if (MATCH_OPT("--controller-node-id")) {
      NEXT_VALUE(options->controller_node_id);
    } else if (MATCH_OPT("--controller-public-key")) {
      NEXT_VALUE(options->controller_public_key);
    } else if (MATCH_OPT("--submitter-cert-sha256")) {
      NEXT_VALUE(options->submitter_certificate_sha256);
    } else if (MATCH_OPT("--controller-cert-serial")) {
      const char *raw = NULL;
      NEXT_VALUE(raw);
      if (!parse_i64(raw, &options->controller_certificate_serial)) {
        *out_error = "invalid --controller-cert-serial integer";
        return CONTROLLER_CLI_ERROR;
      }
      have_serial = 1;
    } else if (MATCH_OPT("--principal-epoch")) {
      const char *raw = NULL;
      NEXT_VALUE(raw);
      if (!parse_i64(raw, &options->principal_epoch)) {
        *out_error = "invalid --principal-epoch integer";
        return CONTROLLER_CLI_ERROR;
      }
      have_epoch = 1;
    } else if (MATCH_OPT("--incarnation")) {
      const char *raw = NULL;
      NEXT_VALUE(raw);
      if (!parse_i64(raw, &options->incarnation)) {
        *out_error = "invalid --incarnation integer";
        return CONTROLLER_CLI_ERROR;
      }
      have_incarnation = 1;
    } else if (MATCH_OPT("--certificate-policy-generation")) {
      const char *raw = NULL;
      NEXT_VALUE(raw);
      if (!parse_i64(raw, &options->server_certificate_policy_generation)) {
        *out_error = "invalid --certificate-policy-generation integer";
        return CONTROLLER_CLI_ERROR;
      }
      have_policy_gen = 1;
    } else if (MATCH_OPT("--agent")) {
      const char *spec = NULL;
      NEXT_VALUE(spec);
      if (options->identity_count >= MESH_CONTROLLER_MAX_IDENTITIES) {
        *out_error = "too many --agent entries";
        return CONTROLLER_CLI_ERROR;
      }
      options->identity_specs[options->identity_count++] = spec;
    } else {
      *out_error = "unknown option";
      return CONTROLLER_CLI_ERROR;
    }
#undef MATCH_OPT
#undef NEXT_VALUE
  }

  if (!options->ca_file || !options->server_cert || !options->server_key ||
      !options->outbox_file || !options->outbox_key_file || !options->mesh_id ||
      !options->controller_node_id || !options->controller_public_key ||
      !options->submitter_certificate_sha256 || !have_serial || !have_epoch ||
      !have_incarnation || !have_policy_gen) {
    *out_error = "missing required option";
    return CONTROLLER_CLI_ERROR;
  }

  return CONTROLLER_CLI_OK;
}

static int parse_identity_spec(
    const char *spec, uint64_t now_ms,
    mesh_control_controller_runtime_identity_config_v1_t *identity,
    char current_certificate[SALTS_FS_MAX_PATH],
    char next_certificate[SALTS_FS_MAX_PATH]) {
  char buffer[MESH_CONTROLLER_IDENTITY_SPEC_MAX];
  char *fields[5];
  char *cursor;
  size_t index;
  uint64_t generation;
  if (!spec || strlen(spec) >= sizeof(buffer)) return 0;
  memcpy(buffer, spec, strlen(spec) + 1u);
  cursor = buffer;
  for (index = 0u; index < 4u; ++index) {
    char *comma = strchr(cursor, ',');
    if (!comma) return 0;
    *comma = '\0';
    fields[index] = cursor;
    cursor = comma + 1;
  }
  fields[4] = cursor;
  if (strchr(fields[4], ',') || !parse_u64(fields[4], &generation) ||
      !decode_hex_exact(fields[0], identity->node_id,
                        sizeof(identity->node_id)) ||
      !decode_hex_exact(fields[1], identity->management_public_key,
                        sizeof(identity->management_public_key)) ||
      !fields[2][0] || strlen(fields[2]) >= SALTS_FS_MAX_PATH ||
      (strcmp(fields[3], "-") != 0 &&
       (!fields[3][0] || strlen(fields[3]) >= SALTS_FS_MAX_PATH)))
    return 0;
  memcpy(current_certificate, fields[2], strlen(fields[2]) + 1u);
  if (strcmp(fields[3], "-") != 0)
    memcpy(next_certificate, fields[3], strlen(fields[3]) + 1u);
  memset(&identity->certificate, 0, sizeof(identity->certificate));
  identity->certificate.role = MESH_CERTIFICATE_ROLE_CLIENT_V1;
  identity->certificate.current.certificate_file = current_certificate;
  if (next_certificate[0])
    identity->certificate.next.certificate_file = next_certificate;
  identity->certificate.policy_generation = generation;
  identity->certificate.now_ms = now_ms;
  identity->certificate.certificate_only = 1u;
  identity->identity_policy_generation = generation;
  return 1;
}

static int configure_and_start(mesh_controller_app_v1_t *app,
                               const mesh_controller_options_v1_t *options) {
  mesh_control_controller_runtime_config_v1_t config;
  mesh_controller_identity_storage_v1_t *storage = NULL;
  uint8_t outbox_key[MESHD_PRIVATE_KEY_SIZE];
  uint64_t now_ms = realtime_ms();
  size_t recovered_claims = 0u;
  size_t index;
  int ok = 0;
  memset(&config, 0, sizeof(config));
  memset(outbox_key, 0, sizeof(outbox_key));
  if (now_ms == 0u || options->port <= 0 || options->port > UINT16_MAX ||
      options->identity_count == 0u ||
      options->controller_certificate_serial <= 0 ||
      options->principal_epoch <= 0 || options->incarnation <= 0 ||
      options->server_certificate_policy_generation <= 0 ||
      !certificate_digest_valid(options->submitter_certificate_sha256) ||
      meshd_private_key_file_read(options->outbox_key_file, outbox_key) !=
          MESHD_KEY_FILE_OK)
    goto cleanup;
  storage = (mesh_controller_identity_storage_v1_t *)calloc(
      1u, sizeof(*storage));
  if (!storage) goto cleanup;
  for (index = 0u; index < options->identity_count; ++index) {
    mesh_control_controller_runtime_identity_config_v1_t *identity =
        &storage->identities[index];
    if (!parse_identity_spec(options->identity_specs[index], now_ms, identity,
                             storage->current_certificates[index],
                             storage->next_certificates[index]))
      goto cleanup;
    identity->certificate.ca_file = options->ca_file;
  }
  char resolved_host[64] = {0};

  if (!resolve_numeric_host(options->host, resolved_host,
                            sizeof(resolved_host))) {
    fprintf(stderr, "mesh-controller: failed to resolve --host %s\n",
            options->host ? options->host : "");
    goto cleanup;
  }
  config.host = resolved_host;
  config.port = (uint16_t)options->port;
  config.server_certificate.ca_file = options->ca_file;
  config.server_certificate.role = MESH_CERTIFICATE_ROLE_SERVER_V1;
  config.server_certificate.current.certificate_file = options->server_cert;
  config.server_certificate.current.private_key_file = options->server_key;
  config.server_certificate.policy_generation =
      (uint64_t)options->server_certificate_policy_generation;
  config.server_certificate.now_ms = now_ms;
  config.server_certificate.require_private_key_file_security = 1u;
  config.agent_client_ca_file = options->ca_file;
  config.identities = storage->identities;
  config.identity_count = options->identity_count;
  config.identity_capacity = options->identity_count;
  config.now_ms = wall_now;
  config.session.outbox.path = options->outbox_file;
  config.session.outbox.entry_capacity = MESH_CONTROLLER_OUTBOX_ENTRIES;
  config.session.outbox.session_capacity = MESH_CONTROLLER_OUTBOX_SESSIONS;
  config.session.outbox.byte_capacity = MESH_CONTROLLER_OUTBOX_BYTES;
  config.session.outbox.max_payload_size =
      MESH_CONTROL_AGENT_SYNC_MAX_PAYLOAD_V1;
  config.session.outbox.max_claim_lease_ms =
      MESH_CONTROLLER_MAX_CLAIM_LEASE_MS;
  config.session.outbox.ack_retention_ms =
      MESH_CONTROLLER_ACK_RETENTION_MS;
  memcpy(config.session.outbox.authentication_key, outbox_key,
         sizeof(outbox_key));
  config.session.session_capacity = options->identity_count;
  config.session.claim_lease_ms = MESH_CONTROLLER_CLAIM_LEASE_MS;
  config.session.maximum_clock_skew_ms = MESH_CONTROLLER_MAX_CLOCK_SKEW_MS;
  config.session.maximum_hello_lifetime_ms =
      MESH_CONTROLLER_MAX_COMMAND_LIFETIME_MS;
  config.submit_policy.submitter_tls_certificate_sha256 =
      options->submitter_certificate_sha256;
  if (!decode_hex_exact(options->mesh_id, config.submit_policy.mesh_id,
                        sizeof(config.submit_policy.mesh_id)) ||
      !decode_hex_exact(options->controller_node_id,
                        config.submit_policy.controller_node_id,
                        sizeof(config.submit_policy.controller_node_id)) ||
      !decode_hex_exact(
          options->controller_public_key,
          config.submit_policy.controller_management_public_key,
          sizeof(config.submit_policy.controller_management_public_key)))
    goto cleanup;
  config.submit_policy.principal_epoch =
      (uint64_t)options->principal_epoch;
  config.submit_policy.incarnation = (uint64_t)options->incarnation;
  config.submit_policy.certificate_serial =
      (uint64_t)options->controller_certificate_serial;
  config.submit_policy.maximum_clock_skew_ms =
      MESH_CONTROLLER_MAX_CLOCK_SKEW_MS;
  config.submit_policy.maximum_command_lifetime_ms =
      MESH_CONTROLLER_MAX_COMMAND_LIFETIME_MS;
  config.persistence_timeout_ms = MESH_CONTROLLER_PERSISTENCE_TIMEOUT_MS;
  config.shutdown_drain_timeout_ms = MESH_CONTROLLER_SHUTDOWN_TIMEOUT_MS;
  app->runtime = (mesh_control_controller_runtime_v1_t *)calloc(
      1u, sizeof(*app->runtime));
  if (!app->runtime ||
      mesh_control_controller_runtime_init_v1(
          app->runtime, &config, &recovered_claims) != MESH_CONTROL_OK)
    goto cleanup;
  app->started = 1u;
  fprintf(stdout, "mesh-controller: recovered %zu active claims\n",
          recovered_claims);
  ok = 1;

cleanup:
  mesh_mgmt_crypto_wipe(outbox_key, sizeof(outbox_key));
  free(storage);
  if (!ok) {
    free(app->runtime);
    app->runtime = NULL;
  }
  return ok;
}

static int stop_app(mesh_controller_app_v1_t *app) {
  int ok = 1;
  if (app->runtime) {
    if (app->started && !app->runtime->stopped &&
        mesh_control_controller_runtime_stop_v1(app->runtime) !=
            MESH_CONTROL_OK)
      ok = 0;
    if (app->runtime->stopped)
      mesh_control_controller_runtime_destroy_v1(app->runtime);
    free(app->runtime);
    app->runtime = NULL;
  }
  app->started = 0u;
  return ok;
}

#ifdef _WIN32
static BOOL WINAPI console_handler(DWORD signal) {
  if (signal == CTRL_BREAK_EVENT) {
    g_reload_requested = 1;
    return TRUE;
  }
  if (signal == CTRL_C_EVENT || signal == CTRL_CLOSE_EVENT ||
      signal == CTRL_SHUTDOWN_EVENT) {
    g_stop_requested = 1;
    return TRUE;
  }
  return FALSE;
}
#else
static void signal_handler(int signal_number) {
  if (signal_number == SIGHUP)
    g_reload_requested = 1;
  else
    g_stop_requested = 1;
}
#endif

static void install_signals(void) {
#ifdef _WIN32
  (void)SetConsoleCtrlHandler(console_handler, TRUE);
#else
  (void)signal(SIGINT, signal_handler);
  (void)signal(SIGTERM, signal_handler);
  (void)signal(SIGHUP, signal_handler);
#endif
}

int main(int argc, char **argv) {
  mesh_controller_options_v1_t options;
  const char *parse_error = NULL;
  controller_cli_status_t status;
  int exit_code = 1;
  memset(&options, 0, sizeof(options));
  status = parse_cli_args(argc, argv, &options, &parse_error);
  if (status == CONTROLLER_CLI_HELP) {
    print_usage(stdout);
    return 0;
  }
  if (status == CONTROLLER_CLI_VERSION) {
    fprintf(stdout, "mesh-controller 1.0\n");
    return 0;
  }
  if (status != CONTROLLER_CLI_OK) {
    fprintf(stderr, "mesh-controller: %s\n",
            parse_error ? parse_error : "invalid-argument");
    return 1;
  }
  install_signals();
  while (!g_stop_requested) {
    mesh_controller_app_v1_t app;
    memset(&app, 0, sizeof(app));
    g_reload_requested = 0;
    if (!configure_and_start(&app, &options)) {
      fprintf(stderr,
              "mesh-controller: fail-closed startup validation failed\n");
      (void)stop_app(&app);
      goto cleanup;
    }
    fprintf(stdout, "mesh-controller: started on %s:%lld\n", options.host,
            (long long)options.port);
    fflush(stdout);
    while (!g_stop_requested && !g_reload_requested) {
      size_t progress = 0u;
      mesh_control_result_t result =
          mesh_control_controller_runtime_poll_v1(app.runtime, &progress);
      if (result != MESH_CONTROL_OK) {
        fprintf(stderr, "mesh-controller: runtime fault (%d)\n", (int)result);
        g_stop_requested = 1;
        break;
      }
      if (progress == 0u) sleep_ms(1u);
    }
    if (!stop_app(&app)) {
      fprintf(stderr, "mesh-controller: shutdown drain failed\n");
      goto cleanup;
    }
    if (g_reload_requested && !g_stop_requested) {
      fprintf(stdout, "mesh-controller: reloading certificates and policy\n");
      fflush(stdout);
    }
  }
  exit_code = 0;

cleanup:
  return exit_code;
}
