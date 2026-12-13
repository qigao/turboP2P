#include <tinytest.h>

#include "mesh_dns_service.h"

#include <core/clock.h>
#include <core/error_codes.h>
#include <http_client/http.h>
#include <native_io.h>
#include <threads/threads.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

/* Managed MagicDNS zone service: primary write path with serial + atomic
 * persistence, secondary pull sync over the CHttp::App management API,
 * fail-closed validation and cache-backed restart. */

static void dns_test_sleep_ms(unsigned ms) {
#ifdef _WIN32
  Sleep(ms);
#else
  usleep(ms * 1000u);
#endif
}

static void dns_test_path(char *out, size_t cap, const char *name) {
#ifdef _WIN32
  const char *tmp = getenv("TEMP");
  snprintf(out, cap, "%s\\mesh-dns-svc-%lu-%s", tmp && tmp[0] ? tmp : ".",
           (unsigned long)GetCurrentProcessId(), name);
#else
  snprintf(out, cap, "/tmp/mesh-dns-svc-%ld-%s", (long)getpid(), name);
#endif
  remove(out);
}

static void dns_test_seed(mesh_dns_zone_config_t *zone) {
  mesh_dns_zone_config_init(zone);
  snprintf(zone->domain, sizeof(zone->domain), "my-photo.xyz");
  (void)mesh_dns_zone_config_set_record(zone, "eu", "10.42.0.1");
  (void)mesh_dns_zone_config_set_record(zone, "bj", "10.42.0.2");
}

static void dns_test_base(mesh_dns_service_config_v1_t *cfg, int role, const char *file) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->role = role;
  cfg->zone_file = file;
  cfg->network_ip = "10.42.0.1";
  cfg->network_prefix = 16u;
  cfg->token = "dns-test-token";
}

static int dns_test_http(const char *method, uint16_t port, const char *target,
                         const char *token, const char *body, chttp_response *out) {
  chttp_client client;
  chttp_client_config cfg;
  chttp_options opts;
  chttp_error err;
  chttp_header headers[1];
  char uri[64];
  char authority[64];
  int rc;

  memset(&client, 0, sizeof(client));
  memset(&cfg, 0, sizeof(cfg));
#if defined(_WIN32)
  cfg.network.backend = NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  cfg.network.backend = NATIVE_IO_BACKEND_KQUEUE;
#else
  cfg.network.backend = NATIVE_IO_BACKEND_EPOLL;
#endif
  cfg.network.connection_capacity = 2u;
  cfg.network.command_capacity = 8u;
  cfg.network.request_capacity = 8u;
  cfg.network.completion_batch_capacity = 8u;
  cfg.network.event_capacity = 16u;
  cfg.network.receive_buffer_bytes = 16384u;
  cfg.network.max_send_bytes = 16384u;
  cfg.network.connect_timeout_ms = 3000u;
  cfg.network.read_timeout_ms = 3000u;
  cfg.network.write_timeout_ms = 3000u;
  cfg.request_capacity = 2u;
  cfg.max_start_line_bytes = 1024u;
  cfg.max_header_count = 32u;
  cfg.max_header_bytes = 8192u;
  cfg.max_request_body_bytes = 1024u;
  cfg.max_response_body_bytes = 65536u;
  cfg.max_informational_responses = 2u;
  if (chttp_client_init(&client, &cfg) != SALTS_OK) return -1;
  snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%u", (unsigned)port);
  snprintf(authority, sizeof(authority), "127.0.0.1:%u", (unsigned)port);
  headers[0].name = "X-Meshd-Token";
  headers[0].value = token;
  memset(&opts, 0, sizeof(opts));
  memset(&err, 0, sizeof(err));
  memset(out, 0, sizeof(*out));
  opts.connection_uri = uri;
  opts.authority = authority;
  opts.target = target;
  opts.headers = token ? headers : NULL;
  opts.header_count = token ? 1u : 0u;
  opts.body = body;
  opts.body_size = body ? strlen(body) : 0u;
  opts.timeout_ms = 3000u;
  opts.protocol = CHTTP_HTTP_1_1;
  if (strcmp(method, "PUT") == 0) {
    rc = chttp_put(&client, &opts, out, &err);
  } else if (strcmp(method, "DELETE") == 0) {
    rc = chttp_delete(&client, &opts, out, &err);
  } else if (strcmp(method, "POST") == 0) {
    rc = chttp_post(&client, &opts, out, &err);
  } else {
    rc = chttp_get(&client, &opts, out, &err);
  }
  (void)chttp_client_destroy(&client, 1000u);
  return rc == SALTS_OK ? 0 : -1;
}

static uint64_t dns_test_serial(mesh_dns_service_t *svc) {
  mesh_dns_zone_config_t zone;
  (void)mesh_dns_service_snapshot(svc, &zone, NULL);
  return zone.serial;
}

static int dns_test_wait_serial(mesh_dns_service_t *svc, uint64_t serial) {
  uint64_t deadline = monotonic_ms() + 8000u;
  while (monotonic_ms() < deadline) {
    if (dns_test_serial(svc) >= serial) return 1;
    dns_test_sleep_ms(50u);
  }
  return 0;
}

static void test_primary_write_path_persists_serial(void) {
  char file[260];
  mesh_dns_service_config_v1_t cfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t loaded;
  mesh_dns_service_t *svc = NULL;
  uint64_t serial = 0u;
  uint64_t seen = 0u;
  char resolved[32];
  FILE *fp;

  dns_test_path(file, sizeof(file), "primary.yaml");
  dns_test_seed(&seed);
  dns_test_base(&cfg, MESH_NODE_DNS_ROLE_PRIMARY, file);
  cfg.initial = &seed;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&cfg, &svc));
  check_equal(1u, dns_test_serial(svc));
  check_equal(0, mesh_dns_zone_config_load(&loaded, file));
  check_equal(1u, loaded.serial);

  check_equal(1, mesh_dns_service_snapshot_if_newer(svc, &seen, &loaded));
  check_equal(0, mesh_dns_service_snapshot_if_newer(svc, &seen, &loaded));

  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_set_record(svc, "api", "10.42.0.9", &serial));
  check_equal(2u, serial);
  /* idempotent set does not bump the serial */
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_set_record(svc, "api", "10.42.0.9", &serial));
  check_equal(2u, serial);
  check_equal(MESH_DNS_SERVICE_OUT_OF_NETWORK,
              mesh_dns_service_set_record(svc, "bad", "192.0.2.1", &serial));
  check_equal(MESH_DNS_SERVICE_NOT_FOUND, mesh_dns_service_remove_record(svc, "nope", &serial));
  check_equal(1, mesh_dns_service_snapshot_if_newer(svc, &seen, &loaded));
  check_equal(0, mesh_dns_zone_config_resolve(&loaded, "api.my-photo.xyz", resolved, sizeof(resolved)));
  check_equal("10.42.0.9", resolved);

  /* External edit + reload: serial moves past both the file and live value. */
  fp = fopen(file, "wb");
  check_not_null(fp);
  fputs("domain: my-photo.xyz\nserial: 1\nrecords:\n  - eu=10.42.0.1\n  - db=10.42.0.20\n", fp);
  fclose(fp);
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_reload(svc, NULL, 0u));
  check_equal(3u, dns_test_serial(svc));
  check_equal(0, mesh_dns_zone_config_load(&loaded, file));
  check_equal(3u, loaded.serial);
  check_equal(2, loaded.record_count);

  /* Out-of-network reload is rejected and the live zone is kept. */
  fp = fopen(file, "wb");
  check_not_null(fp);
  fputs("domain: my-photo.xyz\nserial: 9\nrecords:\n  - evil=192.0.2.66\n", fp);
  fclose(fp);
  check_equal(MESH_DNS_SERVICE_OUT_OF_NETWORK, mesh_dns_service_reload(svc, NULL, 0u));
  check_equal(3u, dns_test_serial(svc));

  mesh_dns_service_destroy(svc);
  svc = NULL;

  /* Booting a primary from an unversioned (serial 0) zone file upgrades it to
   * serial 1 so fresh secondaries immediately adopt the initial zone. */
  fp = fopen(file, "wb");
  check_not_null(fp);
  fputs("domain: my-photo.xyz\nrecords:\n  - eu=10.42.0.1\n  - bj=10.42.0.2\n", fp);
  fclose(fp);
  dns_test_base(&cfg, MESH_NODE_DNS_ROLE_PRIMARY, file);
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&cfg, &svc));
  check_equal(1u, dns_test_serial(svc));
  check_equal(0, mesh_dns_zone_config_load(&loaded, file));
  check_equal(1u, loaded.serial);
  mesh_dns_service_destroy(svc);
  remove(file);
}

static void test_secondary_adopts_only_newer_serial(void) {
  char file[260];
  mesh_dns_service_config_v1_t cfg;
  mesh_dns_service_t *svc = NULL;
  const char *primaries[] = {"127.0.0.1:1"};
  mesh_dns_zone_config_t zone;
  uint64_t serial = 0u;

  dns_test_path(file, sizeof(file), "secondary-unit.yaml");
  dns_test_base(&cfg, MESH_NODE_DNS_ROLE_SECONDARY, file);
  cfg.primaries = primaries;
  cfg.primary_count = 1u;
  cfg.sync_interval_ms = 600000u;
  cfg.http_timeout_ms = 200u;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&cfg, &svc));
  check_equal(0u, dns_test_serial(svc));
  check_equal(MESH_DNS_SERVICE_READ_ONLY,
              mesh_dns_service_set_record(svc, "x", "10.42.0.5", &serial));

  const char *v5 = "domain: my-photo.xyz\nserial: 5\nrecords:\n  - eu=10.42.0.1\n";
  const char *v4 = "domain: my-photo.xyz\nserial: 4\nrecords:\n  - old=10.42.0.4\n";
  const char *v6_bad = "domain: my-photo.xyz\nserial: 6\nrecords:\n  - evil=192.0.2.1\n";
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_apply_remote(svc, v5, strlen(v5)));
  check_equal(MESH_DNS_SERVICE_STALE, mesh_dns_service_apply_remote(svc, v4, strlen(v4)));
  check_equal(MESH_DNS_SERVICE_STALE, mesh_dns_service_apply_remote(svc, v5, strlen(v5)));
  check_equal(MESH_DNS_SERVICE_OUT_OF_NETWORK,
              mesh_dns_service_apply_remote(svc, v6_bad, strlen(v6_bad)));
  check_equal(MESH_DNS_SERVICE_INVALID_ARG, mesh_dns_service_apply_remote(svc, "garbage", 7u));
  check_equal(5u, dns_test_serial(svc));
  check_equal(0, mesh_dns_zone_config_load(&zone, file));
  check_equal(5u, zone.serial);
  mesh_dns_service_destroy(svc);
  remove(file);
}

static void test_http_api_and_primary_secondary_sync(void) {
  char pfile[260];
  char sfile[260];
  char primary_ep[32];
  const char *primaries[1];
  mesh_dns_service_config_v1_t pcfg;
  mesh_dns_service_config_v1_t scfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t zone;
  mesh_dns_service_t *primary = NULL;
  mesh_dns_service_t *secondary = NULL;
  uint16_t pport = 0u;
  uint16_t sport = 0u;
  chttp_response resp;
  char resolved[32];
  char status[4096];

  dns_test_path(pfile, sizeof(pfile), "http-primary.yaml");
  dns_test_path(sfile, sizeof(sfile), "http-secondary.yaml");
  dns_test_seed(&seed);
  dns_test_base(&pcfg, MESH_NODE_DNS_ROLE_PRIMARY, pfile);
  pcfg.initial = &seed;
  pcfg.listen_host = "127.0.0.1";
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&pcfg, &primary));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(primary, &pport));
  check_true(pport != 0u);

  snprintf(primary_ep, sizeof(primary_ep), "127.0.0.1:%u", (unsigned)pport);
  primaries[0] = primary_ep;
  dns_test_base(&scfg, MESH_NODE_DNS_ROLE_SECONDARY, sfile);
  scfg.primaries = primaries;
  scfg.primary_count = 1u;
  scfg.sync_interval_ms = 150u;
  scfg.http_timeout_ms = 1000u;
  scfg.listen_host = "127.0.0.1";
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&scfg, &secondary));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(secondary, &sport));

  /* Initial pull converges to the primary serial. */
  check_true(dns_test_wait_serial(secondary, 1u));

  /* Auth: unauthenticated write and zone export are refused. */
  check_equal(0, dns_test_http("PUT", pport, "/v1/dns/records/web", NULL, "10.42.0.7", &resp));
  check_equal(401u, resp.status_code);
  chttp_response_destroy(&resp);
  check_equal(0, dns_test_http("GET", pport, "/v1/dns/zone", "wrong", NULL, &resp));
  check_equal(401u, resp.status_code);
  chttp_response_destroy(&resp);

  /* Authenticated write on the primary bumps the serial. */
  check_equal(0, dns_test_http("PUT", pport, "/v1/dns/records/web", "dns-test-token",
                               "10.42.0.7\n", &resp));
  check_equal(200u, resp.status_code);
  chttp_response_destroy(&resp);
  check_equal(0, dns_test_http("PUT", pport, "/v1/dns/records/evil", "dns-test-token",
                               "192.0.2.1", &resp));
  check_equal(422u, resp.status_code);
  chttp_response_destroy(&resp);
  check_equal(2u, dns_test_serial(primary));

  /* Writes on a secondary are refused with a pointer to the primary. */
  check_equal(0, dns_test_http("PUT", sport, "/v1/dns/records/web", "dns-test-token",
                               "10.42.0.8", &resp));
  check_equal(409u, resp.status_code);
  chttp_response_destroy(&resp);

  /* Secondary converges via pull sync. */
  check_true(dns_test_wait_serial(secondary, 2u));
  (void)mesh_dns_service_snapshot(secondary, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "web.my-photo.xyz", resolved, sizeof(resolved)));
  check_equal("10.42.0.7", resolved);

  /* Delete + forced sync via POST /v1/dns/reload on the secondary. */
  check_equal(0, dns_test_http("DELETE", pport, "/v1/dns/records/bj", "dns-test-token", NULL, &resp));
  check_equal(200u, resp.status_code);
  chttp_response_destroy(&resp);
  check_equal(0, dns_test_http("POST", sport, "/v1/dns/reload", "dns-test-token", "", &resp));
  check_equal(202u, resp.status_code);
  chttp_response_destroy(&resp);
  check_true(dns_test_wait_serial(secondary, 3u));

  /* Status JSON (read-only, no token). */
  check_equal(0, dns_test_http("GET", sport, "/v1/dns", NULL, NULL, &resp));
  check_equal(200u, resp.status_code);
  check_true(resp.body_size > 0u && resp.body_size < sizeof(status));
  memcpy(status, resp.body, resp.body_size);
  status[resp.body_size] = '\0';
  chttp_response_destroy(&resp);
  check_true(strstr(status, "\"role\":\"secondary\"") != NULL);
  check_true(strstr(status, "\"serial\":3") != NULL);
  check_true(strstr(status, "web.my-photo.xyz") != NULL);

  /* Primary goes away: the secondary keeps serving the last good zone. */
  mesh_dns_service_destroy(primary);
  primary = NULL;
  dns_test_sleep_ms(600u);
  check_equal(3u, dns_test_serial(secondary));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_status_json(secondary, status, sizeof(status)));
  check_true(strstr(status, "\"last_error\":\"GET") != NULL);
  mesh_dns_service_destroy(secondary);

  /* Restart from the cache only (primary still down). */
  secondary = NULL;
  scfg.listen_host = NULL;
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&scfg, &secondary));
  check_equal(3u, dns_test_serial(secondary));
  (void)mesh_dns_service_snapshot(secondary, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "web", resolved, sizeof(resolved)));
  check_equal("10.42.0.7", resolved);
  mesh_dns_service_destroy(secondary);
  remove(pfile);
  remove(sfile);
}

static void test_auto_register_zero_touch_dns(void) {
  char pfile[260];
  char sfile[260];
  char primary_ep[32];
  const char *primaries[1];
  mesh_dns_service_config_v1_t pcfg;
  mesh_dns_service_config_v1_t scfg;
  mesh_dns_zone_config_t seed;
  mesh_dns_zone_config_t zone;
  mesh_dns_service_t *primary = NULL;
  mesh_dns_service_t *secondary = NULL;
  uint16_t pport = 0u;
  char resolved[32];
  char status[4096];

  dns_test_path(pfile, sizeof(pfile), "autoreg-primary.yaml");
  dns_test_path(sfile, sizeof(sfile), "autoreg-secondary.yaml");
  mesh_dns_zone_config_init(&seed);
  snprintf(seed.domain, sizeof(seed.domain), "my-photo.xyz");

  dns_test_base(&pcfg, MESH_NODE_DNS_ROLE_PRIMARY, pfile);
  pcfg.initial = &seed;
  pcfg.listen_host = "127.0.0.1";
  pcfg.listen_port = 0u;
  pcfg.auto_register = 1;
  pcfg.self_name = "eu";
  pcfg.self_virtual_ip = "10.42.0.1";
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&pcfg, &primary));
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_port(primary, &pport));
  check_equal(1u, dns_test_serial(primary));
  (void)mesh_dns_service_snapshot(primary, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "eu.my-photo.xyz", resolved, sizeof(resolved)));
  check_equal("10.42.0.1", resolved);

  snprintf(primary_ep, sizeof(primary_ep), "127.0.0.1:%u", (unsigned)pport);
  primaries[0] = primary_ep;
  dns_test_base(&scfg, MESH_NODE_DNS_ROLE_SECONDARY, sfile);
  scfg.primaries = primaries;
  scfg.primary_count = 1u;
  scfg.sync_interval_ms = 200u;
  scfg.auto_register = 1;
  scfg.self_name = "sh";
  scfg.self_virtual_ip = "10.42.0.3";
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_create(&scfg, &secondary));
  check_true(dns_test_wait_serial(secondary, 2u));

  (void)mesh_dns_service_snapshot(secondary, &zone, NULL);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "eu.my-photo.xyz", resolved, sizeof(resolved)));
  check_equal("10.42.0.1", resolved);
  check_equal(0, mesh_dns_zone_config_resolve(&zone, "sh.my-photo.xyz", resolved, sizeof(resolved)));
  check_equal("10.42.0.3", resolved);
  check_equal(MESH_DNS_SERVICE_OK, mesh_dns_service_status_json(secondary, status, sizeof(status)));
  check_true(strstr(status, "\"auto_registered\":true") != NULL);

  mesh_dns_service_destroy(secondary);
  mesh_dns_service_destroy(primary);
  remove(pfile);
  remove(sfile);
}

static void test_config_validation_fails_closed(void) {
  mesh_dns_service_config_v1_t cfg;
  mesh_dns_service_t *svc = NULL;
  mesh_dns_zone_config_t seed;

  dns_test_base(&cfg, MESH_NODE_DNS_ROLE_SECONDARY, NULL);
  check_equal(MESH_DNS_SERVICE_INVALID_ARG, mesh_dns_service_create(&cfg, &svc));
  check_null(svc);

  mesh_dns_zone_config_init(&seed);
  (void)mesh_dns_zone_config_set_record(&seed, "evil", "192.0.2.1");
  dns_test_base(&cfg, MESH_NODE_DNS_ROLE_PRIMARY, NULL);
  cfg.initial = &seed;
  check_equal(MESH_DNS_SERVICE_OUT_OF_NETWORK, mesh_dns_service_create(&cfg, &svc));
  check_null(svc);
}

spec("mesh dns service") {
  describe("primary") {
    it("persists every write with a monotonically increasing serial") {
      test_primary_write_path_persists_serial();
    }
  }
  describe("secondary") {
    it("adopts only strictly newer, in-network zones") {
      test_secondary_adopts_only_newer_serial();
    }
  }
  describe("chttp management API") {
    it("serves authenticated writes and syncs secondaries by serial") {
      test_http_api_and_primary_secondary_sync();
    }
    it("auto-registers primary and secondary nodes into the shared zone") {
      test_auto_register_zero_touch_dns();
    }
  }
  describe("configuration") {
    it("rejects incomplete secondaries and out-of-network seeds") {
      test_config_validation_fails_closed();
    }
  }
}
