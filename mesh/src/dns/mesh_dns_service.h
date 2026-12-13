#ifndef TURBO_P2P_MESH_DNS_SERVICE_H
#define TURBO_P2P_MESH_DNS_SERVICE_H

/*
 * Managed MagicDNS zone service.
 *
 * Owns one authoritative MagicDNS zone (domain + records + serial) and is the
 * single source of truth for a node's names. Two roles:
 *
 *  - primary:   accepts writes (record set/remove, file reload). Every committed
 *               change increments `serial` and is persisted atomically to
 *               `zone_file` before it becomes visible.
 *  - secondary: read-only. A background sync thread pulls `GET /v1/dns/zone`
 *               from the configured primaries every `sync_interval_ms` (or on
 *               demand) and adopts a zone only when its serial is strictly
 *               greater than the local one (DNS SOA/AXFR-style pull). The
 *               adopted zone is persisted to `zone_file` as a cache so a
 *               restart keeps serving the last good zone while primaries are
 *               unreachable.
 *
 * Every incoming zone (write, reload, sync) is validated against the mesh
 * virtual network before commit; failures keep the previous zone (fail closed).
 *
 * Management API (optional, served by an owned CHttp::App on listen_host):
 *   GET    /v1/dns                 status + records (read, no token)
 *   GET    /v1/dns/zone            zone text with serial (token)
 *   PUT    /v1/dns/records/:name   body = virtual IPv4 (primary, token)
 *   DELETE /v1/dns/records/:name   (primary, token)
 *   POST   /v1/dns/reload          primary: reload zone_file; secondary: sync now (token)
 * Tokens are sent in `X-Meshd-Token`. With no token configured every
 * authenticated route is rejected (403): nothing is writable or exportable.
 *
 * Threading: all public functions are thread-safe. CHttp worker threads and
 * the sync thread mutate state under one internal mutex. Consumers that own a
 * single-threaded runtime (e.g. the mesh event loop) poll
 * mesh_dns_service_snapshot_if_newer() from their own thread and apply the
 * copied zone there; the service never calls into the consumer.
 */

#include "mesh_config.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  MESH_DNS_SERVICE_OK = 0,
  MESH_DNS_SERVICE_STALE = 1,          /* remote serial <= local serial; nothing applied */
  MESH_DNS_SERVICE_INVALID_ARG = -1,
  MESH_DNS_SERVICE_IO = -2,
  MESH_DNS_SERVICE_READ_ONLY = -3,     /* write attempted on a secondary */
  MESH_DNS_SERVICE_NOT_FOUND = -4,
  MESH_DNS_SERVICE_RESOURCE = -5,
  MESH_DNS_SERVICE_UNAVAILABLE = -6,
  MESH_DNS_SERVICE_OUT_OF_NETWORK = -7 /* record outside the mesh virtual prefix */
} mesh_dns_service_result_t;

/* Optional host mapper for primary endpoints: write a numeric IP for `host`
 * into out and return 0, or return -1 to let CNet resolve `host` itself. */
typedef int (*mesh_dns_service_resolve_fn)(void *context, const char *host,
                                           char *out, size_t cap);

typedef struct {
  int role;                              /* MESH_NODE_DNS_ROLE_PRIMARY / _SECONDARY */
  const char *zone_file;                 /* primary: authoritative file; secondary: cache */
  const mesh_dns_zone_config_t *initial; /* primary seed content (may be NULL) */
  const char *network_ip;                /* mesh virtual IP, e.g. "10.42.0.1" */
  unsigned int network_prefix;           /* mesh virtual prefix length */
  const char *token;                     /* NULL/empty => authenticated routes disabled */
  const char *const *primaries;          /* secondary: "host:port" list */
  size_t primary_count;
  uint32_t sync_interval_ms;             /* secondary poll period; 0 => default */
  uint32_t http_timeout_ms;              /* per sync request; 0 => default */
  const char *listen_host;               /* numeric bind host; NULL => no HTTP API */
  uint16_t listen_port;                  /* 0 => ephemeral */
  mesh_dns_service_resolve_fn resolve_host;
  void *resolve_context;
  /* Secondary only: names used solely to locate primaries before the first
   * sync (e.g. inline magic_dns_names). Never served as zone content.
   * Primary host lookup order: live zone, these hints, resolve_host, CNet. */
  const mesh_dns_zone_config_t *bootstrap_hints;
  /* Optional node self-registration (Tailscale-like zero-touch DNS): when
   * auto_register is non-zero, primary ensures self_name -> self_virtual_ip is
   * present on boot, and secondary registers itself via PUT /v1/dns/records/
   * against the reachable primary whenever its synced zone lacks the mapping. */
  const char *self_name;
  const char *self_virtual_ip;
  int auto_register;
} mesh_dns_service_config_v1_t;

typedef struct mesh_dns_service mesh_dns_service_t;

int mesh_dns_service_create(const mesh_dns_service_config_v1_t *config,
                            mesh_dns_service_t **out_service);
/* Stops the HTTP API and sync thread, then frees. NULL is a no-op. */
void mesh_dns_service_destroy(mesh_dns_service_t *service);

int mesh_dns_service_port(const mesh_dns_service_t *service, uint16_t *out_port);
int mesh_dns_service_role(const mesh_dns_service_t *service);

/* Copies the current zone. out may be NULL to only read the generation. */
int mesh_dns_service_snapshot(mesh_dns_service_t *service,
                              mesh_dns_zone_config_t *out,
                              uint64_t *out_generation);
/* Returns 1 and copies the zone when the generation moved past *seen, 0 when
 * unchanged, <0 on error. Updates *seen on 1. */
int mesh_dns_service_snapshot_if_newer(mesh_dns_service_t *service,
                                       uint64_t *seen_generation,
                                       mesh_dns_zone_config_t *out);

int mesh_dns_service_set_record(mesh_dns_service_t *service, const char *name,
                                const char *virtual_ip, uint64_t *out_serial);
int mesh_dns_service_remove_record(mesh_dns_service_t *service, const char *name,
                                   uint64_t *out_serial);
/* primary: reload zone_file; secondary: wake the sync thread. */
int mesh_dns_service_reload(mesh_dns_service_t *service, char *err, size_t err_cap);
/* Adopt a remote zone text (secondary sync path; exposed for tests). */
int mesh_dns_service_apply_remote(mesh_dns_service_t *service, const char *text,
                                  size_t len);

int mesh_dns_service_status_json(mesh_dns_service_t *service, char *out, size_t cap);
int mesh_dns_service_zone_text(mesh_dns_service_t *service, char *out, size_t cap,
                               size_t *out_len, uint64_t *out_serial);

/* Remote primary DNS registration helpers (used by apps such as mesh-share and
 * mesh-serve). api_endpoint is "host:port" (IPv4 or MagicDNS hostname). */
int mesh_dns_client_set_record(const char *api_endpoint, const char *token,
                               const char *name, const char *virtual_ip,
                               uint32_t timeout_ms);
int mesh_dns_client_delete_record(const char *api_endpoint, const char *token,
                                  const char *name, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
