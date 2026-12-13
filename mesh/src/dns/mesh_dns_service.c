#include "mesh_dns_service.h"

#include <chttp_app/app.h>
#include <cmeta/component.h>
#include <cmeta/configurator.h>
#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <http_client/http.h>
#include <native_io.h>
#include <threads/threads.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MESH_DNS_DEFAULT_SYNC_INTERVAL_MS 5000u
#define MESH_DNS_DEFAULT_HTTP_TIMEOUT_MS 3000u
#define MESH_DNS_TOKEN_MAX 128u
#define MESH_DNS_STATUS_JSON_MAX 8192u
#define MESH_DNS_ERROR_TEXT_MAX 128u
#define MESH_DNS_TOKEN_HEADER "X-Meshd-Token"
#define MESH_DNS_SERIAL_HEADER "X-Mesh-DNS-Serial"
#define MESH_DNS_MAX_RECORD_BODY 64u

struct mesh_dns_service {
  uint8_t initialized; /* reflected receiver field */
  sync_mutex_t lock;
  sync_cond_t wake;
  int role;
  char zone_file[260];
  uint32_t network;
  uint32_t mask;
  char token[MESH_DNS_TOKEN_MAX + 1u];
  size_t token_len;
  char primaries[MESH_NODE_MAX_MAGIC_DNS_PRIMARIES][128];
  size_t primary_count;
  uint32_t sync_interval_ms;
  uint32_t http_timeout_ms;
  mesh_dns_service_resolve_fn resolve_host;
  void *resolve_context;
  mesh_dns_zone_config_t hints; /* immutable after create */
  char self_name[64];
  char self_virtual_ip[16];
  int auto_register;

  /* Guarded by lock: the single source of truth. */
  mesh_dns_zone_config_t zone;
  uint64_t generation;
  int auto_registered;
  uint64_t sync_attempts;
  uint64_t sync_successes;
  uint64_t sync_failures;
  uint64_t last_attempt_ms;
  uint64_t last_success_ms;
  char last_error[MESH_DNS_ERROR_TEXT_MAX];
  char last_primary[128];
  int stop;
  int sync_requested;

  sync_thread_t sync_thread;
  int sync_thread_started;

  char listen_host[64];
  chttp_application app;
  int app_started;
  uint16_t port;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_controller controller;
};

cmeta_reflect_data(mesh_dns_service_t, "turbop2p.mesh.dns.service.v1",
                   cmeta_data_field(uint8_t, initialized, &cmeta_data_uint8,
                                    &cmeta_type_uint8));

static const cmeta_data_desc *mesh_dns_service_data_desc(void) {
  return cmeta_reflected_data(mesh_dns_service_t);
}

cmeta_component_empty(mesh_dns_service_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
mesh_dns_service_bean_create(void *provider_context,
                             const cmeta_data_desc *config_data,
                             const void *config_value,
                             const salts_configurator_dependency *dependencies,
                             size_t dependency_count,
                             cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance) return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             mesh_dns_service_data_desc(), NULL);
}

/* ---- helpers ------------------------------------------------------------ */

static int parse_ipv4_u32(const char *text, uint32_t *out) {
  unsigned a, b, c, d;
  char extra;
  if (!text || sscanf(text, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4 ||
      a > 255u || b > 255u || c > 255u || d > 255u)
    return -1;
  *out = (a << 24) | (b << 16) | (c << 8) | d;
  return 0;
}

static int ip_in_network(const mesh_dns_service_t *svc, const char *ip) {
  uint32_t value = 0u;
  return parse_ipv4_u32(ip, &value) == 0 &&
         (value & svc->mask) == (svc->network & svc->mask);
}

static int zone_in_network(const mesh_dns_service_t *svc,
                           const mesh_dns_zone_config_t *zone) {
  for (int i = 0; i < zone->record_count; i++)
    if (!ip_in_network(svc, zone->ip_storage[i])) return 0;
  return 1;
}

static void set_error_locked(mesh_dns_service_t *svc, const char *text) {
  snprintf(svc->last_error, sizeof(svc->last_error), "%s", text ? text : "");
}

/* Persist then publish. The caller holds the lock. */
static int commit_locked(mesh_dns_service_t *svc,
                         const mesh_dns_zone_config_t *next) {
  if (svc->zone_file[0] != '\0' &&
      mesh_dns_zone_config_save(next, svc->zone_file) != 0)
    return MESH_DNS_SERVICE_IO;
  mesh_dns_zone_config_copy(&svc->zone, next);
  svc->generation++;
  return MESH_DNS_SERVICE_OK;
}

static int token_equal(const mesh_dns_service_t *svc, const char *presented) {
  size_t len;
  unsigned char diff = 0u;
  if (svc->token_len == 0u || !presented) return 0;
  len = strlen(presented);
  diff = (unsigned char)(len != svc->token_len);
  for (size_t i = 0u; i < svc->token_len; i++) {
    unsigned char p = i < len ? (unsigned char)presented[i] : 0u;
    diff |= (unsigned char)(p ^ (unsigned char)svc->token[i]);
  }
  return diff == 0u;
}

/* ---- zone API ----------------------------------------------------------- */

int mesh_dns_service_snapshot(mesh_dns_service_t *svc, mesh_dns_zone_config_t *out,
                              uint64_t *out_generation) {
  if (!svc) return MESH_DNS_SERVICE_INVALID_ARG;
  sync_mutex_lock(&svc->lock);
  if (out) mesh_dns_zone_config_copy(out, &svc->zone);
  if (out_generation) *out_generation = svc->generation;
  sync_mutex_unlock(&svc->lock);
  return MESH_DNS_SERVICE_OK;
}

int mesh_dns_service_snapshot_if_newer(mesh_dns_service_t *svc, uint64_t *seen,
                                       mesh_dns_zone_config_t *out) {
  int changed = 0;
  if (!svc || !seen || !out) return MESH_DNS_SERVICE_INVALID_ARG;
  sync_mutex_lock(&svc->lock);
  if (svc->generation != *seen) {
    mesh_dns_zone_config_copy(out, &svc->zone);
    *seen = svc->generation;
    changed = 1;
  }
  sync_mutex_unlock(&svc->lock);
  return changed;
}

int mesh_dns_service_set_record(mesh_dns_service_t *svc, const char *name,
                                const char *virtual_ip, uint64_t *out_serial) {
  mesh_dns_zone_config_t next;
  int rc;
  if (!svc || !name || !virtual_ip) return MESH_DNS_SERVICE_INVALID_ARG;
  if (svc->role == MESH_NODE_DNS_ROLE_SECONDARY) return MESH_DNS_SERVICE_READ_ONLY;
  if (!ip_in_network(svc, virtual_ip)) return MESH_DNS_SERVICE_OUT_OF_NETWORK;
  sync_mutex_lock(&svc->lock);
  mesh_dns_zone_config_copy(&next, &svc->zone);
  if (mesh_dns_zone_config_set_record(&next, name, virtual_ip) != 0) {
    sync_mutex_unlock(&svc->lock);
    return MESH_DNS_SERVICE_INVALID_ARG;
  }
  if (mesh_dns_zone_config_same_content(&next, &svc->zone)) {
    rc = MESH_DNS_SERVICE_OK; /* idempotent: no serial bump */
  } else {
    next.serial = svc->zone.serial + 1u;
    rc = commit_locked(svc, &next);
  }
  if (out_serial) *out_serial = svc->zone.serial;
  sync_mutex_unlock(&svc->lock);
  return rc;
}

int mesh_dns_service_remove_record(mesh_dns_service_t *svc, const char *name,
                                   uint64_t *out_serial) {
  mesh_dns_zone_config_t next;
  int rc;
  if (!svc || !name) return MESH_DNS_SERVICE_INVALID_ARG;
  if (svc->role == MESH_NODE_DNS_ROLE_SECONDARY) return MESH_DNS_SERVICE_READ_ONLY;
  sync_mutex_lock(&svc->lock);
  mesh_dns_zone_config_copy(&next, &svc->zone);
  if (mesh_dns_zone_config_remove_record(&next, name) != 0) {
    sync_mutex_unlock(&svc->lock);
    return MESH_DNS_SERVICE_NOT_FOUND;
  }
  next.serial = svc->zone.serial + 1u;
  rc = commit_locked(svc, &next);
  if (out_serial) *out_serial = svc->zone.serial;
  sync_mutex_unlock(&svc->lock);
  return rc;
}

int mesh_dns_service_apply_remote(mesh_dns_service_t *svc, const char *text,
                                  size_t len) {
  mesh_dns_zone_config_t remote;
  int rc;
  if (!svc || !text) return MESH_DNS_SERVICE_INVALID_ARG;
  if (mesh_dns_zone_config_parse(&remote, text, len) != 0)
    return MESH_DNS_SERVICE_INVALID_ARG;
  if (!zone_in_network(svc, &remote)) return MESH_DNS_SERVICE_OUT_OF_NETWORK;
  sync_mutex_lock(&svc->lock);
  if (remote.serial <= svc->zone.serial) {
    sync_mutex_unlock(&svc->lock);
    return MESH_DNS_SERVICE_STALE;
  }
  rc = commit_locked(svc, &remote);
  sync_mutex_unlock(&svc->lock);
  return rc;
}

int mesh_dns_service_reload(mesh_dns_service_t *svc, char *err, size_t err_cap) {
  mesh_dns_zone_config_t file_zone;
  int rc = MESH_DNS_SERVICE_OK;
  if (err && err_cap) err[0] = '\0';
  if (!svc) return MESH_DNS_SERVICE_INVALID_ARG;
  if (svc->role == MESH_NODE_DNS_ROLE_SECONDARY) {
    sync_mutex_lock(&svc->lock);
    svc->sync_requested = 1;
    sync_cond_broadcast(&svc->wake);
    sync_mutex_unlock(&svc->lock);
    return MESH_DNS_SERVICE_OK;
  }
  if (svc->zone_file[0] == '\0') {
    if (err && err_cap) snprintf(err, err_cap, "no zone file configured");
    return MESH_DNS_SERVICE_UNAVAILABLE;
  }
  if (mesh_dns_zone_config_load(&file_zone, svc->zone_file) != 0) {
    if (err && err_cap) snprintf(err, err_cap, "failed to load zone file");
    return MESH_DNS_SERVICE_IO;
  }
  if (!zone_in_network(svc, &file_zone)) {
    if (err && err_cap) snprintf(err, err_cap, "zone record outside mesh virtual network");
    return MESH_DNS_SERVICE_OUT_OF_NETWORK;
  }
  sync_mutex_lock(&svc->lock);
  if (mesh_dns_zone_config_same_content(&file_zone, &svc->zone)) {
    if (file_zone.serial > svc->zone.serial) {
      svc->zone.serial = file_zone.serial;
      svc->generation++;
    }
  } else {
    uint64_t next = svc->zone.serial + 1u;
    file_zone.serial = file_zone.serial > next ? file_zone.serial : next;
    rc = commit_locked(svc, &file_zone);
    if (rc != MESH_DNS_SERVICE_OK && err && err_cap)
      snprintf(err, err_cap, "failed to persist reloaded zone");
  }
  sync_mutex_unlock(&svc->lock);
  return rc;
}

int mesh_dns_service_zone_text(mesh_dns_service_t *svc, char *out, size_t cap,
                               size_t *out_len, uint64_t *out_serial) {
  int rc;
  if (!svc || !out || cap == 0u) return MESH_DNS_SERVICE_INVALID_ARG;
  sync_mutex_lock(&svc->lock);
  rc = mesh_dns_zone_config_format(&svc->zone, out, cap, out_len) == 0
           ? MESH_DNS_SERVICE_OK
           : MESH_DNS_SERVICE_RESOURCE;
  if (out_serial) *out_serial = svc->zone.serial;
  sync_mutex_unlock(&svc->lock);
  return rc;
}

static int json_append(char *out, size_t cap, size_t *pos, const char *fmt, ...) {
  va_list args;
  int n;
  if (*pos >= cap) return -1;
  va_start(args, fmt);
  n = vsnprintf(out + *pos, cap - *pos, fmt, args);
  va_end(args);
  if (n < 0 || (size_t)n >= cap - *pos) return -1;
  *pos += (size_t)n;
  return 0;
}

/* Names/IPs are validated LDH/dotted values; primaries are validated
 * endpoints and last_error is internal text, so only quote characters need
 * neutralizing. */
static void json_safe(char *dst, size_t cap, const char *src) {
  size_t j = 0u;
  for (size_t i = 0u; src && src[i] && j + 1u < cap; i++) {
    unsigned char c = (unsigned char)src[i];
    dst[j++] = (c == '"' || c == '\\' || c < 0x20u || c > 0x7eu) ? '_' : (char)c;
  }
  dst[j] = '\0';
}

int mesh_dns_service_status_json(mesh_dns_service_t *svc, char *out, size_t cap) {
  size_t pos = 0u;
  uint64_t now = monotonic_ms();
  int ok = 1;
  char safe[160];

  if (!svc || !out || cap == 0u) return MESH_DNS_SERVICE_INVALID_ARG;
  sync_mutex_lock(&svc->lock);
  ok &= json_append(out, cap, &pos,
                    "{\"role\":\"%s\",\"serial\":%llu,\"generation\":%llu,"
                    "\"domain\":\"%s\",\"record_count\":%d,\"records\":[",
                    svc->role == MESH_NODE_DNS_ROLE_SECONDARY ? "secondary" : "primary",
                    (unsigned long long)svc->zone.serial,
                    (unsigned long long)svc->generation, svc->zone.domain,
                    svc->zone.record_count) == 0;
  for (int i = 0; ok && i < svc->zone.record_count; i++) {
    const char *name = svc->zone.name_storage[i];
    int short_name = svc->zone.domain[0] != '\0' && !strchr(name, '.');
    ok &= json_append(out, cap, &pos,
                      "%s{\"name\":\"%s\",\"fqdn\":\"%s%s%s\",\"virtual_ip\":\"%s\"}",
                      i ? "," : "", name, name, short_name ? "." : "",
                      short_name ? svc->zone.domain : "",
                      svc->zone.ip_storage[i]) == 0;
  }
  ok &= json_append(out, cap, &pos, "],\"sync\":{\"interval_ms\":%u,\"primaries\":[",
                    (unsigned)svc->sync_interval_ms) == 0;
  for (size_t i = 0u; ok && i < svc->primary_count; i++) {
    json_safe(safe, sizeof(safe), svc->primaries[i]);
    ok &= json_append(out, cap, &pos, "%s\"%s\"", i ? "," : "", safe) == 0;
  }
  json_safe(safe, sizeof(safe), svc->last_error);
  ok &= json_append(out, cap, &pos,
                    "],\"attempts\":%llu,\"successes\":%llu,\"failures\":%llu,"
                    "\"last_attempt_age_ms\":%lld,\"last_success_age_ms\":%lld,"
                    "\"last_error\":\"%s\",",
                    (unsigned long long)svc->sync_attempts,
                    (unsigned long long)svc->sync_successes,
                    (unsigned long long)svc->sync_failures,
                    svc->last_attempt_ms ? (long long)(now - svc->last_attempt_ms) : -1LL,
                    svc->last_success_ms ? (long long)(now - svc->last_success_ms) : -1LL,
                    safe) == 0;
  json_safe(safe, sizeof(safe), svc->last_primary);
  ok &= json_append(out, cap, &pos, "\"last_primary\":\"%s\",\"auto_registered\":%s}}",
                    safe, svc->auto_registered ? "true" : "false") == 0;
  sync_mutex_unlock(&svc->lock);
  return ok ? MESH_DNS_SERVICE_OK : MESH_DNS_SERVICE_RESOURCE;
}

/* ---- secondary sync ----------------------------------------------------- */

static native_io_backend_kind mesh_dns_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static int sync_client_init(mesh_dns_service_t *svc, chttp_client *client) {
  chttp_client_config cfg;
  memset(client, 0, sizeof(*client));
  memset(&cfg, 0, sizeof(cfg));
  cfg.network.backend = mesh_dns_io_backend();
  cfg.network.connection_capacity = 4u;
  cfg.network.command_capacity = 16u;
  cfg.network.request_capacity = 16u;
  cfg.network.completion_batch_capacity = 16u;
  cfg.network.event_capacity = 32u;
  cfg.network.receive_buffer_bytes = 32u * 1024u;
  cfg.network.max_send_bytes = 16u * 1024u;
  cfg.network.connect_timeout_ms = svc->http_timeout_ms;
  cfg.network.read_timeout_ms = svc->http_timeout_ms;
  cfg.network.write_timeout_ms = svc->http_timeout_ms;
  cfg.request_capacity = 4u;
  cfg.max_start_line_bytes = 1024u;
  cfg.max_header_count = 32u;
  cfg.max_header_bytes = 8192u;
  cfg.max_request_body_bytes = 1024u;
  cfg.max_response_body_bytes = MESH_DNS_ZONE_TEXT_MAX * 2u;
  cfg.max_informational_responses = 2u;
  return chttp_client_init(client, &cfg) == SALTS_OK ? 0 : -1;
}

static void record_attempt(mesh_dns_service_t *svc, const char *primary, int ok,
                           const char *error) {
  sync_mutex_lock(&svc->lock);
  svc->sync_attempts++;
  svc->last_attempt_ms = monotonic_ms();
  snprintf(svc->last_primary, sizeof(svc->last_primary), "%s", primary);
  if (ok) {
    svc->sync_successes++;
    svc->last_success_ms = svc->last_attempt_ms;
    svc->last_error[0] = '\0';
  } else {
    svc->sync_failures++;
    set_error_locked(svc, error);
  }
  sync_mutex_unlock(&svc->lock);
}

/* Returns 1 when one primary answered with a valid (applied or current) zone. */
static int sync_round(mesh_dns_service_t *svc, chttp_client *client, int *client_ok) {
  for (size_t i = 0u; i < svc->primary_count; i++) {
    const char *endpoint = svc->primaries[i];
    const char *colon = strrchr(endpoint, ':');
    char host[96];
    char numeric[64];
    char uri[192];
    char err_text[MESH_DNS_ERROR_TEXT_MAX];
    chttp_header headers[1];
    chttp_options opts;
    chttp_response resp;
    chttp_error err;
    size_t host_len;
    int rc;

    if (!colon || colon == endpoint) continue;
    host_len = (size_t)(colon - endpoint);
    if (host_len >= sizeof(host)) continue;
    memcpy(host, endpoint, host_len);
    host[host_len] = '\0';
    if (!svc->resolve_host ||
        svc->resolve_host(svc->resolve_context, host, numeric, sizeof(numeric)) != 0) {
      uint32_t probe = 0u;
      int found = parse_ipv4_u32(host, &probe) == 0;
      if (found) {
        snprintf(numeric, sizeof(numeric), "%s", host);
      } else {
        sync_mutex_lock(&svc->lock);
        found = mesh_dns_zone_config_resolve(&svc->zone, host, numeric, sizeof(numeric)) == 0;
        sync_mutex_unlock(&svc->lock);
        if (!found)
          found = mesh_dns_zone_config_resolve(&svc->hints, host, numeric, sizeof(numeric)) == 0;
        if (!found) snprintf(numeric, sizeof(numeric), "%s", host);
      }
    }
    snprintf(uri, sizeof(uri), "tcp://%s%s", numeric, colon);

    if (!*client_ok) {
      if (sync_client_init(svc, client) != 0) {
        record_attempt(svc, endpoint, 0, "sync client init failed");
        return 0;
      }
      *client_ok = 1;
    }
    headers[0].name = MESH_DNS_TOKEN_HEADER;
    headers[0].value = svc->token;

    /* Auto-register self_name -> self_virtual_ip on the primary when the
     * synced zone does not yet reflect this node's virtual IP. */
    if (svc->auto_register && svc->self_name[0] && svc->self_virtual_ip[0]) {
      char current_ip[32] = {0};
      int have_self = 0;
      sync_mutex_lock(&svc->lock);
      have_self = mesh_dns_zone_config_resolve(&svc->zone, svc->self_name,
                                               current_ip, sizeof(current_ip)) == 0 &&
                  strcmp(current_ip, svc->self_virtual_ip) == 0;
      if (have_self) svc->auto_registered = 1;
      sync_mutex_unlock(&svc->lock);
      if (!have_self) {
        char reg_target[96];
        chttp_options put_opts;
        chttp_response put_resp;
        chttp_error put_err;
        int put_rc;
        unsigned put_status;

        snprintf(reg_target, sizeof(reg_target), "/v1/dns/records/%s", svc->self_name);
        memset(&put_opts, 0, sizeof(put_opts));
        memset(&put_resp, 0, sizeof(put_resp));
        memset(&put_err, 0, sizeof(put_err));
        put_opts.connection_uri = uri;
        put_opts.authority = endpoint;
        put_opts.target = reg_target;
        put_opts.headers = headers;
        put_opts.header_count = 1u;
        put_opts.body = svc->self_virtual_ip;
        put_opts.body_size = strlen(svc->self_virtual_ip);
        put_opts.timeout_ms = svc->http_timeout_ms;
        put_opts.protocol = CHTTP_HTTP_1_1;
        put_rc = chttp_put(client, &put_opts, &put_resp, &put_err);
        put_status = put_resp.status_code;
        chttp_response_destroy(&put_resp);
        if (put_rc == SALTS_OK && put_status == 200u) {
          sync_mutex_lock(&svc->lock);
          svc->auto_registered = 1;
          sync_mutex_unlock(&svc->lock);
        } else if (put_status == 0u) {
          snprintf(err_text, sizeof(err_text), "PUT %s%s failed rc=%d",
                   endpoint, reg_target, put_rc);
          record_attempt(svc, endpoint, 0, err_text);
          (void)chttp_client_destroy(client, 1000u);
          *client_ok = 0;
          continue;
        }
      }
    }

    memset(&opts, 0, sizeof(opts));
    memset(&resp, 0, sizeof(resp));
    memset(&err, 0, sizeof(err));
    opts.connection_uri = uri;
    opts.authority = endpoint;
    opts.target = "/v1/dns/zone";
    opts.headers = headers;
    opts.header_count = 1u;
    opts.timeout_ms = svc->http_timeout_ms;
    opts.protocol = CHTTP_HTTP_1_1;
    rc = chttp_get(client, &opts, &resp, &err);
    if (rc == SALTS_OK && resp.status_code == 200u && resp.body) {
      int applied = mesh_dns_service_apply_remote(svc, (const char *)resp.body,
                                                  resp.body_size);
      chttp_response_destroy(&resp);
      if (applied == MESH_DNS_SERVICE_OK || applied == MESH_DNS_SERVICE_STALE) {
        record_attempt(svc, endpoint, 1, NULL);
        return 1;
      }
      snprintf(err_text, sizeof(err_text), "rejected zone from %s (rc=%d)", endpoint,
               applied);
      record_attempt(svc, endpoint, 0, err_text);
      continue;
    }
    {
      unsigned http_status = resp.status_code;
      snprintf(err_text, sizeof(err_text), "GET %s/v1/dns/zone failed rc=%d http=%u",
               endpoint, rc, http_status);
      chttp_response_destroy(&resp);
      record_attempt(svc, endpoint, 0, err_text);
      if (http_status == 0u) {
        /* Transport failure: drop pooled connections before the next primary. */
        (void)chttp_client_destroy(client, 1000u);
        *client_ok = 0;
      }
    }
  }
  return 0;
}

static void sync_thread_main(void *arg) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)arg;
  chttp_client client;
  int client_ok = 0;

  memset(&client, 0, sizeof(client));
  sync_mutex_lock(&svc->lock);
  while (!svc->stop) {
    if (!svc->sync_requested)
      (void)sync_cond_timedwait(&svc->wake, &svc->lock,
                                (uint64_t)svc->sync_interval_ms * 1000000ull);
    if (svc->stop) break;
    svc->sync_requested = 0;
    sync_mutex_unlock(&svc->lock);
    (void)sync_round(svc, &client, &client_ok);
    sync_mutex_lock(&svc->lock);
  }
  sync_mutex_unlock(&svc->lock);
  if (client_ok) (void)chttp_client_destroy(&client, 1000u);
}

/* ---- HTTP API ----------------------------------------------------------- */

static const char *request_header(const chttp_server_request_view *request,
                                  const char *name) {
  for (size_t i = 0u; request && i < request->header_count; i++) {
    const char *a = request->headers[i].name;
    const char *b = name;
    if (!a) continue;
    while (*a && *b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
      a++;
      b++;
    }
    if (*a == '\0' && *b == '\0') return request->headers[i].value;
  }
  return NULL;
}

static const char *request_param(const chttp_server_request_view *request,
                                 const char *name) {
  for (size_t i = 0u; request && i < request->param_count; i++)
    if (request->params[i].name && strcmp(request->params[i].name, name) == 0)
      return request->params[i].value;
  return NULL;
}

static int respond_json(const chttp_invocation *invocation, unsigned status,
                        const char *body) {
  return chttp_invocation_respond(invocation, status, "application/json", body,
                                  strlen(body));
}

static int respond_error(const chttp_invocation *invocation, unsigned status,
                         const char *code, const char *message) {
  char body[256];
  snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\",\"message\":\"%s\"}",
           code, message);
  return respond_json(invocation, status, body);
}

static int require_token(mesh_dns_service_t *svc, const chttp_invocation *invocation,
                         const chttp_server_request_view *request, int *out_status) {
  if (svc->token_len == 0u) {
    *out_status = respond_error(invocation, 403u, "auth.disabled",
                                "no DNS API token configured");
    return -1;
  }
  if (!token_equal(svc, request_header(request, MESH_DNS_TOKEN_HEADER))) {
    *out_status = respond_error(invocation, 401u, "auth.unauthorized",
                                "missing/invalid X-Meshd-Token");
    return -1;
  }
  return 0;
}

static int respond_mutation(mesh_dns_service_t *svc, const chttp_invocation *invocation,
                            int rc, const char *name, uint64_t serial) {
  char body[256];
  switch (rc) {
    case MESH_DNS_SERVICE_OK:
      snprintf(body, sizeof(body), "{\"ok\":true,\"name\":\"%s\",\"serial\":%llu}", name,
               (unsigned long long)serial);
      return respond_json(invocation, 200u, body);
    case MESH_DNS_SERVICE_READ_ONLY: {
      char primary[160] = "";
      if (svc->primary_count) json_safe(primary, sizeof(primary), svc->primaries[0]);
      snprintf(body, sizeof(body),
               "{\"ok\":false,\"error\":\"dns.read_only_secondary\",\"primary\":\"%s\"}",
               primary);
      return respond_json(invocation, 409u, body);
    }
    case MESH_DNS_SERVICE_NOT_FOUND:
      return respond_error(invocation, 404u, "dns.not_found", "record not found");
    case MESH_DNS_SERVICE_OUT_OF_NETWORK:
      return respond_error(invocation, 422u, "dns.out_of_network",
                           "virtual IP outside the mesh virtual network");
    case MESH_DNS_SERVICE_IO:
      return respond_error(invocation, 500u, "dns.persist_failed",
                           "failed to persist zone; change not applied");
    default:
      return respond_error(invocation, 400u, "dns.invalid", "invalid name or virtual IP");
  }
}

CHTTP_ACTION(mesh_dns_action_status);
int mesh_dns_action_status(void *self, const chttp_invocation *invocation) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)self;
  char *body = (char *)malloc(MESH_DNS_STATUS_JSON_MAX);
  int rc;
  if (!svc || !body) {
    free(body);
    return respond_error(invocation, 500u, "dns.unavailable", "status unavailable");
  }
  if (mesh_dns_service_status_json(svc, body, MESH_DNS_STATUS_JSON_MAX) != 0) {
    free(body);
    return respond_error(invocation, 500u, "dns.status_overflow", "status too large");
  }
  rc = respond_json(invocation, 200u, body);
  free(body);
  return rc;
}

CHTTP_ACTION(mesh_dns_action_zone);
int mesh_dns_action_zone(void *self, const chttp_invocation *invocation) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  char text[MESH_DNS_ZONE_TEXT_MAX];
  char serial_text[32];
  size_t len = 0u;
  uint64_t serial = 0u;
  int status = SALTS_OK;
  if (!svc || !request) return respond_error(invocation, 500u, "dns.unavailable", "");
  if (require_token(svc, invocation, request, &status) != 0) return status;
  if (mesh_dns_service_zone_text(svc, text, sizeof(text), &len, &serial) != 0)
    return respond_error(invocation, 500u, "dns.zone_overflow", "zone too large");
  snprintf(serial_text, sizeof(serial_text), "%llu", (unsigned long long)serial);
  (void)chttp_invocation_set_header(invocation, MESH_DNS_SERIAL_HEADER, serial_text);
  return chttp_invocation_respond(invocation, 200u, "text/yaml", text, len);
}

CHTTP_ACTION(mesh_dns_action_put_record);
int mesh_dns_action_put_record(void *self, const chttp_invocation *invocation) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  const char *name;
  char ip[MESH_DNS_MAX_RECORD_BODY];
  size_t len;
  size_t start = 0u;
  uint64_t serial = 0u;
  int status = SALTS_OK;
  if (!svc || !request) return respond_error(invocation, 500u, "dns.unavailable", "");
  if (require_token(svc, invocation, request, &status) != 0) return status;
  name = request_param(request, "name");
  len = request->body ? request->body_size : 0u;
  if (!name || len == 0u || len >= sizeof(ip))
    return respond_error(invocation, 400u, "dns.invalid", "body must be a virtual IPv4");
  memcpy(ip, request->body, len);
  ip[len] = '\0';
  while (len > 0u && isspace((unsigned char)ip[len - 1u])) ip[--len] = '\0';
  while (ip[start] && isspace((unsigned char)ip[start])) start++;
  return respond_mutation(svc, invocation,
                          mesh_dns_service_set_record(svc, name, ip + start, &serial),
                          name, serial);
}

CHTTP_ACTION(mesh_dns_action_delete_record);
int mesh_dns_action_delete_record(void *self, const chttp_invocation *invocation) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  const char *name;
  uint64_t serial = 0u;
  int status = SALTS_OK;
  if (!svc || !request) return respond_error(invocation, 500u, "dns.unavailable", "");
  if (require_token(svc, invocation, request, &status) != 0) return status;
  name = request_param(request, "name");
  if (!name) return respond_error(invocation, 400u, "dns.invalid", "missing name");
  return respond_mutation(svc, invocation,
                          mesh_dns_service_remove_record(svc, name, &serial), name,
                          serial);
}

CHTTP_ACTION(mesh_dns_action_reload);
int mesh_dns_action_reload(void *self, const chttp_invocation *invocation) {
  mesh_dns_service_t *svc = (mesh_dns_service_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  char err[128];
  char body[256];
  uint64_t serial = 0u;
  int status = SALTS_OK;
  int rc;
  if (!svc || !request) return respond_error(invocation, 500u, "dns.unavailable", "");
  if (require_token(svc, invocation, request, &status) != 0) return status;
  rc = mesh_dns_service_reload(svc, err, sizeof(err));
  if (rc != MESH_DNS_SERVICE_OK)
    return respond_error(invocation, rc == MESH_DNS_SERVICE_OUT_OF_NETWORK ? 422u : 500u,
                         "dns.reload_failed", err[0] ? err : "reload failed");
  sync_mutex_lock(&svc->lock);
  serial = svc->zone.serial;
  sync_mutex_unlock(&svc->lock);
  if (svc->role == MESH_NODE_DNS_ROLE_SECONDARY) {
    snprintf(body, sizeof(body), "{\"ok\":true,\"sync\":\"requested\",\"serial\":%llu}",
             (unsigned long long)serial);
    return respond_json(invocation, 202u, body);
  }
  snprintf(body, sizeof(body), "{\"ok\":true,\"reloaded\":true,\"serial\":%llu}",
           (unsigned long long)serial);
  return respond_json(invocation, 200u, body);
}

static const chttp_action MESH_DNS_ACTIONS[] = {
    CHTTP_GET("/v1/dns", mesh_dns_action_status),
    CHTTP_GET("/v1/dns/zone", mesh_dns_action_zone),
    CHTTP_MAPPING(CHTTP_METHOD_PUT, "/v1/dns/records/:name", mesh_dns_action_put_record),
    CHTTP_MAPPING(CHTTP_METHOD_DELETE, "/v1/dns/records/:name",
                  mesh_dns_action_delete_record),
    CHTTP_POST("/v1/dns/reload", mesh_dns_action_reload),
};

static int start_api(mesh_dns_service_t *svc, uint16_t port) {
  chttp_application_config app_cfg;
  memset(&svc->provider, 0, sizeof(svc->provider));
  svc->provider.struct_size = sizeof(svc->provider);
  svc->provider.abi_version = SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  svc->provider.component = cmeta_component_meta(mesh_dns_service_component);
  svc->provider.provider_context = svc;
  svc->provider.create = mesh_dns_service_bean_create;
  memset(&svc->deployment, 0, sizeof(svc->deployment));
  svc->deployment.provider = &svc->provider;
  memset(&svc->controller, 0, sizeof(svc->controller));
  svc->controller.component_id = "mesh_dns_service_component";
  svc->controller.receiver = mesh_dns_service_data_desc();
  svc->controller.actions = MESH_DNS_ACTIONS;
  svc->controller.action_count = sizeof(MESH_DNS_ACTIONS) / sizeof(MESH_DNS_ACTIONS[0]);

  app_cfg = chttp_application_config_default();
  app_cfg.http.host = svc->listen_host;
  app_cfg.http.port = port;
  if (app_cfg.http.route_capacity < 16u) app_cfg.http.route_capacity = 16u;
  app_cfg.http.max_request_body_bytes = 1024u;
  if (app_cfg.http.max_response_body_bytes < MESH_DNS_STATUS_JSON_MAX)
    app_cfg.http.max_response_body_bytes = MESH_DNS_STATUS_JSON_MAX;
  app_cfg.components = &svc->deployment;
  app_cfg.component_count = 1u;
  app_cfg.controllers = &svc->controller;
  app_cfg.controller_count = 1u;
  if (chttp_application_init(&svc->app, &app_cfg) != SALTS_OK) return -1;
  if (chttp_application_start(&svc->app) != SALTS_OK ||
      chttp_application_port(&svc->app, &svc->port) != SALTS_OK) {
    (void)chttp_application_close(&svc->app, 2000u);
    return -1;
  }
  svc->app_started = 1;
  return 0;
}

/* ---- lifecycle ---------------------------------------------------------- */

int mesh_dns_service_create(const mesh_dns_service_config_v1_t *config,
                            mesh_dns_service_t **out_service) {
  mesh_dns_service_t *svc;
  mesh_dns_zone_config_t file_zone;
  int have_file = 0;
  uint32_t ip = 0u;

  if (!out_service) return MESH_DNS_SERVICE_INVALID_ARG;
  *out_service = NULL;
  if (!config || !config->network_ip || config->network_prefix > 32u ||
      parse_ipv4_u32(config->network_ip, &ip) != 0 ||
      (config->role != MESH_NODE_DNS_ROLE_PRIMARY &&
       config->role != MESH_NODE_DNS_ROLE_SECONDARY) ||
      (config->token && strlen(config->token) > MESH_DNS_TOKEN_MAX) ||
      config->primary_count > MESH_NODE_MAX_MAGIC_DNS_PRIMARIES ||
      (config->primary_count && !config->primaries) ||
      (config->zone_file && strlen(config->zone_file) >= 260u) ||
      (config->listen_host && strlen(config->listen_host) >= 64u))
    return MESH_DNS_SERVICE_INVALID_ARG;
  if (config->role == MESH_NODE_DNS_ROLE_SECONDARY &&
      (config->primary_count == 0u || !config->zone_file || !config->zone_file[0] ||
       !config->token || !config->token[0]))
    return MESH_DNS_SERVICE_INVALID_ARG; /* secondaries need a source, a cache and auth */

  svc = (mesh_dns_service_t *)calloc(1u, sizeof(*svc));
  if (!svc) return MESH_DNS_SERVICE_RESOURCE;
  sync_mutex_init(&svc->lock);
  sync_cond_init(&svc->wake);
  svc->role = config->role;
  svc->mask = config->network_prefix == 0u ? 0u : 0xffffffffu << (32u - config->network_prefix);
  svc->network = ip & svc->mask;
  if (config->zone_file) snprintf(svc->zone_file, sizeof(svc->zone_file), "%s", config->zone_file);
  if (config->token) {
    snprintf(svc->token, sizeof(svc->token), "%s", config->token);
    svc->token_len = strlen(svc->token);
  }
  for (size_t i = 0u; i < config->primary_count; i++) {
    if (!config->primaries[i] || strlen(config->primaries[i]) >= sizeof(svc->primaries[0])) {
      mesh_dns_service_destroy(svc);
      return MESH_DNS_SERVICE_INVALID_ARG;
    }
    snprintf(svc->primaries[i], sizeof(svc->primaries[i]), "%s", config->primaries[i]);
  }
  svc->primary_count = config->primary_count;
  svc->sync_interval_ms =
      config->sync_interval_ms ? config->sync_interval_ms : MESH_DNS_DEFAULT_SYNC_INTERVAL_MS;
  svc->http_timeout_ms =
      config->http_timeout_ms ? config->http_timeout_ms : MESH_DNS_DEFAULT_HTTP_TIMEOUT_MS;
  svc->resolve_host = config->resolve_host;
  svc->resolve_context = config->resolve_context;
  if (config->listen_host)
    snprintf(svc->listen_host, sizeof(svc->listen_host), "%s", config->listen_host);
  mesh_dns_zone_config_init(&svc->zone);
  mesh_dns_zone_config_init(&svc->hints);
  if (config->bootstrap_hints) mesh_dns_zone_config_copy(&svc->hints, config->bootstrap_hints);
  if (config->auto_register) {
    if (!config->self_name || !config->self_name[0] || strlen(config->self_name) >= sizeof(svc->self_name) ||
        !config->self_virtual_ip || !ip_in_network(svc, config->self_virtual_ip)) {
      mesh_dns_service_destroy(svc);
      return MESH_DNS_SERVICE_INVALID_ARG;
    }
    snprintf(svc->self_name, sizeof(svc->self_name), "%s", config->self_name);
    snprintf(svc->self_virtual_ip, sizeof(svc->self_virtual_ip), "%s", config->self_virtual_ip);
    svc->auto_register = 1;
  }

  if (svc->zone_file[0]) {
    FILE *probe = fopen(svc->zone_file, "rb");
    if (probe) {
      fclose(probe);
      if (mesh_dns_zone_config_load(&file_zone, svc->zone_file) != 0 ||
          !zone_in_network(svc, &file_zone)) {
        mesh_dns_service_destroy(svc);
        return MESH_DNS_SERVICE_INVALID_ARG; /* never serve a corrupt/foreign zone */
      }
      have_file = 1;
    }
  }

  if (svc->role == MESH_NODE_DNS_ROLE_PRIMARY) {
    mesh_dns_zone_config_t seed;
    const mesh_dns_zone_config_t *content =
        config->initial ? config->initial : (have_file ? &file_zone : NULL);
    if (content) {
      mesh_dns_zone_config_copy(&seed, content);
    } else {
      mesh_dns_zone_config_init(&seed);
    }
    if (svc->auto_register) {
      if (mesh_dns_zone_config_set_record(&seed, svc->self_name, svc->self_virtual_ip) != 0) {
        mesh_dns_service_destroy(svc);
        return MESH_DNS_SERVICE_INVALID_ARG;
      }
      svc->auto_registered = 1;
    }
    if (mesh_dns_zone_config_validate(&seed) != 0 || !zone_in_network(svc, &seed)) {
      mesh_dns_service_destroy(svc);
      return MESH_DNS_SERVICE_OUT_OF_NETWORK;
    }
    seed.serial = have_file ? file_zone.serial : 0u;
    if (!have_file || seed.serial == 0u ||
        !mesh_dns_zone_config_same_content(&seed, &file_zone)) {
      seed.serial++;
      if (commit_locked(svc, &seed) != MESH_DNS_SERVICE_OK) {
        mesh_dns_service_destroy(svc);
        return MESH_DNS_SERVICE_IO;
      }
    } else {
      mesh_dns_zone_config_copy(&svc->zone, &seed);
      svc->generation++;
    }
  } else if (have_file) {
    mesh_dns_zone_config_copy(&svc->zone, &file_zone);
    svc->generation++;
  }

  if (svc->listen_host[0] && start_api(svc, config->listen_port) != 0) {
    mesh_dns_service_destroy(svc);
    return MESH_DNS_SERVICE_UNAVAILABLE;
  }
  if (svc->role == MESH_NODE_DNS_ROLE_SECONDARY) {
    svc->sync_requested = 1; /* first pull immediately */
    if (sync_thread_create(&svc->sync_thread, sync_thread_main, svc) != 0) {
      mesh_dns_service_destroy(svc);
      return MESH_DNS_SERVICE_RESOURCE;
    }
    svc->sync_thread_started = 1;
  }
  svc->initialized = 1u;
  *out_service = svc;
  return MESH_DNS_SERVICE_OK;
}

void mesh_dns_service_destroy(mesh_dns_service_t *svc) {
  if (!svc) return;
  /* 1. Stop ingress first: no worker may touch the service afterwards. */
  if (svc->app_started) {
    (void)chttp_application_close(&svc->app, 5000u);
    svc->app_started = 0;
  }
  /* 2. Stop and join the sync thread (bounded by http_timeout_ms). */
  if (svc->sync_thread_started) {
    sync_mutex_lock(&svc->lock);
    svc->stop = 1;
    sync_cond_broadcast(&svc->wake);
    sync_mutex_unlock(&svc->lock);
    (void)sync_thread_join(&svc->sync_thread);
    sync_thread_destroy(&svc->sync_thread);
    svc->sync_thread_started = 0;
  }
  sync_cond_destroy(&svc->wake);
  sync_mutex_destroy(&svc->lock);
  memset(svc->token, 0, sizeof(svc->token));
  free(svc);
}

int mesh_dns_service_port(const mesh_dns_service_t *svc, uint16_t *out_port) {
  if (!svc || !out_port || !svc->app_started) return MESH_DNS_SERVICE_UNAVAILABLE;
  *out_port = svc->port;
  return MESH_DNS_SERVICE_OK;
}

int mesh_dns_service_role(const mesh_dns_service_t *svc) {
  return svc ? svc->role : 0;
}

static int dns_client_call(const char *api_endpoint, const char *token,
                           const char *method, const char *name,
                           const char *virtual_ip, uint32_t timeout_ms) {
  chttp_client_config cfg;
  chttp_client client;
  chttp_options opts;
  chttp_response resp;
  chttp_error err;
  chttp_header headers[1];
  char host[128] = {0};
  int port = 0;
  char uri[192];
  char target[160];
  int rc;
  unsigned status;
  uint32_t tmo = timeout_ms ? timeout_ms : MESH_DNS_DEFAULT_HTTP_TIMEOUT_MS;

  if (!api_endpoint || !token || !token[0] || !name || !name[0] ||
      strlen(name) > 120u ||
      strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") !=
          strlen(name) ||
      !mesh_node_parse_bootstrap_endpoint(api_endpoint, host, sizeof(host), &port)) {
    return MESH_DNS_SERVICE_INVALID_ARG;
  }
  if (strcmp(method, "PUT") == 0 && (!virtual_ip || !virtual_ip[0])) {
    return MESH_DNS_SERVICE_INVALID_ARG;
  }
  memset(&client, 0, sizeof(client));
  memset(&cfg, 0, sizeof(cfg));
  cfg.network.backend = mesh_dns_io_backend();
  cfg.network.connection_capacity = 2u;
  cfg.network.command_capacity = 16u;
  cfg.network.request_capacity = 16u;
  cfg.network.completion_batch_capacity = 16u;
  cfg.network.event_capacity = 32u;
  cfg.network.receive_buffer_bytes = 16384u;
  cfg.network.max_send_bytes = 16384u;
  cfg.network.connect_timeout_ms = tmo;
  cfg.network.read_timeout_ms = tmo;
  cfg.network.write_timeout_ms = tmo;
  cfg.request_capacity = 2u;
  cfg.max_start_line_bytes = 1024u;
  cfg.max_header_count = 32u;
  cfg.max_header_bytes = 8192u;
  cfg.max_request_body_bytes = 1024u;
  cfg.max_response_body_bytes = 16384u;
  cfg.max_informational_responses = 2u;
  if (chttp_client_init(&client, &cfg) != SALTS_OK) {
    return MESH_DNS_SERVICE_UNAVAILABLE;
  }
  snprintf(uri, sizeof(uri), "tcp://%s:%d", host, port);
  snprintf(target, sizeof(target), "/v1/dns/records/%s", name);
  headers[0].name = MESH_DNS_TOKEN_HEADER;
  headers[0].value = token;
  memset(&opts, 0, sizeof(opts));
  memset(&resp, 0, sizeof(resp));
  memset(&err, 0, sizeof(err));
  opts.connection_uri = uri;
  opts.authority = api_endpoint;
  opts.target = target;
  opts.headers = headers;
  opts.header_count = 1u;
  opts.timeout_ms = tmo;
  opts.protocol = CHTTP_HTTP_1_1;
  if (strcmp(method, "PUT") == 0) {
    opts.body = virtual_ip;
    opts.body_size = strlen(virtual_ip);
    rc = chttp_put(&client, &opts, &resp, &err);
  } else {
    rc = chttp_delete(&client, &opts, &resp, &err);
  }
  status = resp.status_code;
  chttp_response_destroy(&resp);
  (void)chttp_client_destroy(&client, 1000u);
  if (rc != SALTS_OK) return MESH_DNS_SERVICE_UNAVAILABLE;
  if (status >= 200u && status < 300u) return MESH_DNS_SERVICE_OK;
  if (status == 404u) return MESH_DNS_SERVICE_NOT_FOUND;
  if (status == 409u) return MESH_DNS_SERVICE_READ_ONLY;
  if (status == 422u) return MESH_DNS_SERVICE_OUT_OF_NETWORK;
  return MESH_DNS_SERVICE_UNAVAILABLE;
}

int mesh_dns_client_set_record(const char *api_endpoint, const char *token,
                               const char *name, const char *virtual_ip,
                               uint32_t timeout_ms) {
  return dns_client_call(api_endpoint, token, "PUT", name, virtual_ip, timeout_ms);
}

int mesh_dns_client_delete_record(const char *api_endpoint, const char *token,
                                  const char *name, uint32_t timeout_ms) {
  return dns_client_call(api_endpoint, token, "DELETE", name, NULL, timeout_ms);
}
