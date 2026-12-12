/* m3_gateway_main.c - M3 S3 gateway entry point over CHttp::App.
 *
 * Usage: m3_gateway_main <store-root> [port]
 *
 * Demo credential: access key "AKIDEXAMPLE", secret from M3_SECRET_HEX
 * (32-byte hex; defaults to the same test secret used by
 * test_m3_gateway_sigv4). region=us-east-1, service=s3.
 */

#include "m3_gateway.h"

#ifdef TURBO_P2P_M3_RAFT_ENABLED
  #include "m3_gateway_raft.h"
  #include "m3_raft_node.h"
#endif

#include <chttp_app/app.h>
#include <cmeta/component.h>
#include <cmeta/configurator.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <crypto/symmetric.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

cmeta_component_empty(m3_gateway_main_http_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
m3_gateway_main_bean_create(void *provider_context,
                            const cmeta_data_desc *config_data,
                            const void *config_value,
                            const salts_configurator_dependency *dependencies,
                            size_t dependency_count,
                            cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance)
    return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             m3_gateway_data_desc_v1(), NULL);
}

static volatile sig_atomic_t g_stop_requested = 0;

static void on_stop_signal(int sig) {
  (void)sig;
  g_stop_requested = 1;
}

static int hex_value(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static int parse_hex(const char *hex, uint8_t *out, size_t out_cap) {
  size_t len = strlen(hex);
  size_t i;

  if (len != out_cap * 2u)
    return -1;
  for (i = 0u; i < out_cap; i++) {
    int hi = hex_value(hex[i * 2u]);
    int lo = hex_value(hex[i * 2u + 1u]);
    if (hi < 0 || lo < 0)
      return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 0;
}

static int ensure_directory(const char *path) {
  fs_stat_t stat;

  if (fs_access(path, SALTS_FS_ACCESS_EXISTS) == 0) {
    if (fs_stat(path, &stat) == 0 && stat.is_directory)
      return 0;
    return -1;
  }
  return fs_mkdir(path, 0755);
}

int main(int argc, char **argv) {
  const char *root;
  const char *secret_hex;
  int port = 8080;
  uint64_t max_chunk_bytes = UINT64_C(1024) * 1024;
  m3_sigv4_credential_v1_t credential = {0};
  m3_gateway_t gateway;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_controller controller;
  chttp_application app = {NULL};
  chttp_application_config app_cfg;
  uint16_t bound_port = 0u;

  if (argc < 2) {
    fprintf(stderr,
            "usage: %s <store-root> [port] [--max-chunk <bytes>]\n",
            argv[0]);
    return 2;
  }
  root = argv[1];
  if (argc > 2)
    port = atoi(argv[2]);
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--max-chunk") == 0 && i + 1 < argc) {
      max_chunk_bytes = (uint64_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--raft") == 0 ||
               strcmp(argv[i], "--raft-node") == 0) {
      fprintf(stderr, "TurboRaft metadata mode requires TURBO_P2P_M3_RAFT_ENABLED\n");
      return 2;
    } else if (strcmp(argv[i], "--mesh-listen") == 0) {
      fprintf(stderr, "P2P mesh data plane requires M3_GATEWAY_WITH_P2P_MESH\n");
      return 2;
    }
  }
  if (port < 0 || port > 65535) {
    fprintf(stderr, "invalid port: %d\n", port);
    return 2;
  }

  secret_hex = getenv("M3_SECRET_HEX");
  if (!secret_hex) {
    secret_hex = "606162636465666768696a6b6c6d6e6f"
                 "707172737475767778797a3031323334";
  }

  strcpy(credential.access_key, "AKIDEXAMPLE");
  credential.region = "us-east-1";
  credential.service = "s3";
  credential.clock_skew_seconds = 900;
  if (parse_hex(secret_hex, credential.secret_key,
                sizeof(credential.secret_key)) != 0) {
    fprintf(stderr, "M3_SECRET_HEX must be 64 hex chars\n");
    return 2;
  }

  if (ensure_directory(root) != 0) {
    salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));
    fprintf(stderr, "cannot prepare store root %s\n", root);
    return 1;
  }
  memset(&gateway, 0, sizeof(gateway));
  if (m3_gateway_init_v1(&gateway, root, max_chunk_bytes, &credential, 1024u) !=
      0) {
    salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));
    fprintf(stderr, "m3_gateway_init_v1 failed\n");
    return 1;
  }
  salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));

  memset(&provider, 0, sizeof(provider));
  provider.struct_size = sizeof(provider);
  provider.abi_version = SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  provider.component = cmeta_component_meta(m3_gateway_main_http_component);
  provider.provider_context = &gateway;
  provider.create = m3_gateway_main_bean_create;

  memset(&deployment, 0, sizeof(deployment));
  deployment.provider = &provider;

  if (m3_gateway_export_controller_v1(&gateway, "m3_gateway_main_http_component",
                                      &controller) != 0) {
    fprintf(stderr, "m3_gateway_export_controller_v1 failed\n");
    m3_gateway_destroy_v1(&gateway);
    return 1;
  }

  app_cfg = chttp_application_config_default();
  app_cfg.http.host = "0.0.0.0";
  app_cfg.http.port = (uint16_t)port;
  app_cfg.http.route_capacity = 32u;
  app_cfg.http.max_route_param_count = 8u;
  app_cfg.http.max_route_param_bytes = 4096u;
  app_cfg.http.max_request_body_bytes = 16u * 1024u * 1024u;
  app_cfg.http.max_response_body_bytes = 16u * 1024u * 1024u;
  app_cfg.http.network.max_send_bytes = 17u * 1024u * 1024u;
  app_cfg.workers.reply_bytes = 17u * 1024u * 1024u;
  app_cfg.workers.retained_bytes = app_cfg.workers.reply_bytes * 2u;
  app_cfg.components = &deployment;
  app_cfg.component_count = 1u;
  app_cfg.controllers = &controller;
  app_cfg.controller_count = 1u;

  if (chttp_application_init(&app, &app_cfg) != SALTS_OK ||
      chttp_application_start(&app) != SALTS_OK ||
      chttp_application_port(&app, &bound_port) != SALTS_OK) {
    fprintf(stderr, "chttp_application start failed\n");
    (void)chttp_application_close(&app, 5000u);
    m3_gateway_destroy_v1(&gateway);
    return 1;
  }

  signal(SIGINT, on_stop_signal);
  signal(SIGTERM, on_stop_signal);
  printf("M3 gateway listening on :%u (store=%s, access-key=%s, metadata=local)\n",
         (unsigned)bound_port, root, gateway.credential.access_key);
  fflush(stdout);
  while (!g_stop_requested) {
    sleep_ms(50u);
  }

  (void)chttp_application_close(&app, 5000u);
  m3_gateway_destroy_v1(&gateway);
  return 0;
}
