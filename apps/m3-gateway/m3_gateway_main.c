/* m3_gateway_main.c - M3 S3 gateway entry point over CHttp::App.
 *
 * Usage:
 *   m3_gateway_main <store-root> [port] [--host <ip>] [--max-chunk <bytes>]
 *     [--raft-node --node-id <id> [--raft-listen-host <host>]
 *      --raft-listen-port <port> [--tick-ms <ms>] --sqlite <path>
 *      --cert <file> --key <file> --ca <file>
 *      --voter <id>... --peer <id>@<host>:<port>:<sha256:fp>...]
 *     [--mesh-listen <port> [--mesh-host <host>] --mesh-key <hex64>
 *      --store-peer <node_id_hex64>:<pubkey_hex64>[:<transport_hex64>]@<host>:<port>...
 *      [--replicas <n>] [--min-replicas <m>]]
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

#ifdef M3_GATEWAY_WITH_P2P_MESH
  #include "mesh_mgmt_crypto.h"
  #include <p2p.h>
#endif

#include <chttp_app/app.h>
#include <cmeta/component.h>
#include <cmeta/configurator.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <crypto/sha256.h>
#include <crypto/symmetric.h>
#include <file/fs.h>
#include <threads/threads.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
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
    return -1;
  if (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1) {
    int n = snprintf(out, out_cap, "%s", host);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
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
  return ok ? 0 : -1;
}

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

#ifdef TURBO_P2P_M3_RAFT_ENABLED
static int parse_raft_peer(const char *spec, m3_raft_node_peer_config_t *peer) {
  const char *at;
  char host[M3_RAFT_NODE_ENDPOINT_HOST_CAPACITY];
  char port_s[16];
  char fingerprint[96];
  long node_id;
  int port;
  int n;

  if (!spec || !peer)
    return -1;
  memset(peer, 0, sizeof(*peer));
  at = strchr(spec, '@');
  if (!at)
    return -1;
  {
    char id_s[32];
    size_t id_len = (size_t)(at - spec);
    if (id_len == 0u || id_len >= sizeof(id_s))
      return -1;
    memcpy(id_s, spec, id_len);
    id_s[id_len] = '\0';
    node_id = strtol(id_s, NULL, 10);
  }
  n = sscanf(at + 1, "%255[^:]:%15[0-9]:%95s", host, port_s, fingerprint);
  if (n != 3)
    return -1;
  port = atoi(port_s);
  if (node_id <= 0 || port <= 0 || port > 65535 ||
      fingerprint[0] == '\0' ||
      strncmp(fingerprint, "sha256:", 7u) != 0) {
    return -1;
  }
  peer->node_id = (tr_raft_node_id_t)node_id;
  snprintf(peer->connect_host, sizeof(peer->connect_host), "%s", host);
  snprintf(peer->request_host, sizeof(peer->request_host), "localhost");
  peer->port = port;
  snprintf(peer->certificate_sha256, sizeof(peer->certificate_sha256), "%s",
           fingerprint);
  return 0;
}
#endif

#ifdef M3_GATEWAY_WITH_P2P_MESH
typedef struct {
  uint8_t node_id[M3_CHUNK_CAPABILITY_NODE_ID_SIZE];
  uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  uint8_t transport_public_key[P2P_KEY_SIZE];
  int has_transport_public_key;
  char host[256];
  int port;
} mesh_store_peer_spec_t;

static const uint8_t M3_GATEWAY_MESH_NETWORK_ID[P2P_SECURITY_ID_SIZE] = {
    0x4d, 0x33, 0x2d, 0x63, 0x68, 0x75, 0x6e, 0x6b,
    0x2d, 0x6d, 0x65, 0x73, 0x68, 0x2d, 0x73, 0x65,
    0x63, 0x75, 0x72, 0x65, 0x2d, 0x77, 0x69, 0x72,
    0x65, 0x2d, 0x76, 0x32, 0x00, 0x00, 0x00, 0x01,
};

/* Parse <node_id_hex64>:<pubkey_hex64>[:<transport_hex64>]@<host>:<port>. */
static int parse_store_peer(const char *spec, mesh_store_peer_spec_t *out) {
  const char *at;
  const char *colon1;
  const char *colon2;
  const char *port_colon;
  char id_hex[65];
  char pub_hex[65];
  char transport_hex[65];
  size_t host_len;
  int port;

  if (!spec || !out)
    return -1;
  memset(out, 0, sizeof(*out));
  at = strchr(spec, '@');
  if (!at)
    return -1;
  colon1 = memchr(spec, ':', (size_t)(at - spec));
  if (!colon1 || (size_t)(colon1 - spec) != 64u)
    return -1;
  memcpy(id_hex, spec, 64u);
  id_hex[64] = '\0';

  colon2 = memchr(colon1 + 1, ':', (size_t)(at - (colon1 + 1)));
  if (colon2) {
    if ((size_t)(colon2 - (colon1 + 1)) != 64u ||
        (size_t)(at - (colon2 + 1)) != 64u) {
      return -1;
    }
    memcpy(pub_hex, colon1 + 1, 64u);
    pub_hex[64] = '\0';
    memcpy(transport_hex, colon2 + 1, 64u);
    transport_hex[64] = '\0';
    if (parse_hex(transport_hex, out->transport_public_key,
                  sizeof(out->transport_public_key)) != 0) {
      return -1;
    }
    out->has_transport_public_key = 1;
  } else {
    if ((size_t)(at - (colon1 + 1)) != 64u)
      return -1;
    memcpy(pub_hex, colon1 + 1, 64u);
    pub_hex[64] = '\0';
  }

  if (parse_hex(id_hex, out->node_id, sizeof(out->node_id)) != 0 ||
      parse_hex(pub_hex, out->public_key, sizeof(out->public_key)) != 0) {
    return -1;
  }

  port_colon = strrchr(at + 1, ':');
  if (!port_colon || port_colon == at + 1)
    return -1;
  host_len = (size_t)(port_colon - (at + 1));
  if (host_len == 0u || host_len >= sizeof(out->host))
    return -1;
  memcpy(out->host, at + 1, host_len);
  out->host[host_len] = '\0';
  port = atoi(port_colon + 1);
  if (port <= 0 || port > 65535)
    return -1;
  out->port = port;
  return 0;
}

static int mesh_bytes_are_nonzero(const uint8_t *bytes, size_t size) {
  uint8_t acc = 0u;
  for (size_t i = 0u; i < size; i++)
    acc |= bytes[i];
  return acc != 0u;
}

static int gateway_mesh_derive_identity(
    const uint8_t static_key[P2P_KEY_SIZE],
    p2p_authenticated_identity_v2_t *identity) {
  static const uint8_t principal_domain[] = "turbo-p2p-static-principal-v2";
  static const uint8_t routing_domain[] = "turbo-p2p-routing-id-v2";
  salts_crypto_sha256_ctx_t hash;

  memset(identity, 0, sizeof(*identity));
  if (salts_crypto_sha256_init(&hash) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&hash, principal_domain,
                                 sizeof(principal_domain) - 1u) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&hash, static_key, P2P_KEY_SIZE) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_final(&hash, identity->principal_id) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_init(&hash) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&hash, routing_domain,
                                 sizeof(routing_domain) - 1u) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&hash, M3_GATEWAY_MESH_NETWORK_ID,
                                 P2P_SECURITY_ID_SIZE) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&hash, identity->principal_id,
                                 P2P_SECURITY_ID_SIZE) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_final(&hash, identity->routing_id) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256((const uint8_t *)"", 0u,
                          identity->credential_digest) != SALTS_CRYPTO_OK) {
    memset(identity, 0, sizeof(*identity));
    return P2P_ERR_CRYPTO;
  }
  identity->trust_epoch = 1u;
  identity->flags = 1u;
  return P2P_OK;
}

/* Matches the built-in pinned credential wire format (empty credential +
 * identical principal/routing/digest derivation) so m3_store_node_main's
 * pinned gateway allowlist verifies the gateway, while allowing the gateway to
 * authenticate stores by network ID + Ed25519 receipt key when transport_key
 * is omitted from --store-peer. */
static int gateway_mesh_build_local_credential(
    void *context, const uint8_t local_noise_static[P2P_KEY_SIZE],
    uint8_t *output, size_t output_capacity, size_t *out_len,
    p2p_authenticated_identity_v2_t *out_identity) {
  (void)context;
  if (!local_noise_static || !output || output_capacity == 0u ||
      !out_len || !out_identity ||
      !mesh_bytes_are_nonzero(local_noise_static, P2P_KEY_SIZE)) {
    return P2P_ERR_INVALID_ARG;
  }
  *out_len = 0u;
  return gateway_mesh_derive_identity(local_noise_static, out_identity);
}

static int gateway_mesh_verify_remote_credential(
    void *context, const uint8_t remote_noise_static[P2P_KEY_SIZE],
    const uint8_t channel_binding[P2P_SECURITY_ID_SIZE],
    const uint8_t *credential, size_t credential_len, uint64_t now_ms,
    p2p_authenticated_identity_v2_t *out_identity) {
  (void)context;
  (void)channel_binding;
  (void)now_ms;
  if (!remote_noise_static || !credential || credential_len != 0u ||
      !out_identity ||
      !mesh_bytes_are_nonzero(remote_noise_static, P2P_KEY_SIZE)) {
    return P2P_ERR_UNTRUSTED_IDENTITY;
  }
  return gateway_mesh_derive_identity(remote_noise_static, out_identity);
}
#endif

static void print_usage(const char *program) {
  fprintf(stderr,
          "usage: %s <store-root> [port] [--host <ip>] [--max-chunk <bytes>]\n"
          "  Raft cluster mode:\n"
          "    --raft-node --node-id <id> [--raft-listen-host <host>]\n"
          "    --raft-listen-port <port> [--tick-ms <ms>] --sqlite <path>\n"
          "    --cert <file> --key <file> --ca <file>\n"
          "    --voter <id>... --peer <id>@<host>:<port>:<sha256:fp>...\n"
          "  Mesh data-plane mode:\n"
          "    --mesh-listen <port> [--mesh-host <host>] --mesh-key <hex64>\n"
          "    --store-peer <node_id_hex64>:<pubkey_hex64>[:<transport_hex64>]@<host>:<port>...\n"
          "    [--replicas <n>] [--min-replicas <m>]\n",
          program);
}

int main(int argc, char **argv) {
  const char *root;
  const char *http_host = "0.0.0.0";
  char resolved_http_host[64] = {0};
  char resolved_raft_host[64] = {0};
  char resolved_mesh_host[64] = {0};
  const char *secret_hex;
  int port = 8080;
  int arg_start = 2;
  uint64_t max_chunk_bytes = UINT64_C(1024) * 1024;
  m3_sigv4_credential_v1_t credential = {0};
  m3_gateway_t gateway;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_controller controller;
  chttp_application app = {NULL};
  chttp_application_config app_cfg;
  uint16_t bound_port = 0u;
  int raft_node_mode = 0;
#ifdef TURBO_P2P_M3_RAFT_ENABLED
  tr_raft_node_id_t node_id = 0u;
  const char *raft_listen_host = "127.0.0.1";
  int raft_listen_port = 0;
  uint32_t tick_ms = 0u;
  const char *sqlite_path = NULL;
  const char *cert_file = NULL;
  const char *key_file = NULL;
  const char *ca_file = NULL;
  tr_raft_node_id_t voters[TR_RAFT_MAX_VOTERS];
  size_t voter_count = 0u;
  m3_raft_node_peer_config_t peers[M3_RAFT_NODE_MAX_PEERS];
  size_t peer_count = 0u;
#endif
  int mesh_mode = 0;
#ifdef M3_GATEWAY_WITH_P2P_MESH
  const char *mesh_host = "127.0.0.1";
  int mesh_listen_port = 0;
  const char *mesh_key_hex = NULL;
  uint8_t mesh_private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE];
  mesh_store_peer_spec_t store_peers[M3_GATEWAY_DATAPANE_MAX_STORES];
  size_t store_peer_count = 0u;
  size_t target_replicas = 0u;
  size_t min_replicas = 0u;
  p2p_node_t *mesh_node = NULL;
#endif

  if (argc < 2) {
    print_usage(argv[0]);
    return 2;
  }
  root = argv[1];
  if (argc > 2 && argv[2][0] != '-') {
    port = atoi(argv[2]);
    arg_start = 3;
  }

  for (int i = arg_start; i < argc; i++) {
    if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
      http_host = argv[++i];
    } else if (strcmp(argv[i], "--max-chunk") == 0 && i + 1 < argc) {
      max_chunk_bytes = (uint64_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--raft-node") == 0) {
#ifdef TURBO_P2P_M3_RAFT_ENABLED
      raft_node_mode = 1;
#else
      fprintf(stderr, "TurboRaft metadata mode requires TURBO_P2P_M3_RAFT_ENABLED\n");
      return 2;
#endif
    } else if (strcmp(argv[i], "--raft") == 0) {
      fprintf(stderr, "Use --raft-node for TurboRaft metadata mode\n");
      return 2;
#ifdef TURBO_P2P_M3_RAFT_ENABLED
    } else if (strcmp(argv[i], "--node-id") == 0 && i + 1 < argc) {
      node_id = (tr_raft_node_id_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--raft-listen-host") == 0 && i + 1 < argc) {
      raft_listen_host = argv[++i];
    } else if (strcmp(argv[i], "--raft-listen-port") == 0 && i + 1 < argc) {
      raft_listen_port = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--tick-ms") == 0 && i + 1 < argc) {
      tick_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--sqlite") == 0 && i + 1 < argc) {
      sqlite_path = argv[++i];
    } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
      cert_file = argv[++i];
    } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
      key_file = argv[++i];
    } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
      ca_file = argv[++i];
    } else if (strcmp(argv[i], "--voter") == 0 && i + 1 < argc) {
      if (voter_count >= TR_RAFT_MAX_VOTERS) {
        fprintf(stderr, "too many --voter entries\n");
        return 2;
      }
      voters[voter_count++] = (tr_raft_node_id_t)strtoul(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
      if (peer_count >= M3_RAFT_NODE_MAX_PEERS ||
          parse_raft_peer(argv[++i], &peers[peer_count]) != 0) {
        fprintf(stderr, "invalid --peer specification\n");
        return 2;
      }
      peer_count++;
#endif
    } else if (strcmp(argv[i], "--mesh-listen") == 0 && i + 1 < argc) {
#ifdef M3_GATEWAY_WITH_P2P_MESH
      mesh_mode = 1;
      mesh_listen_port = atoi(argv[++i]);
#else
      fprintf(stderr, "P2P mesh data plane requires M3_GATEWAY_WITH_P2P_MESH\n");
      return 2;
#endif
#ifdef M3_GATEWAY_WITH_P2P_MESH
    } else if (strcmp(argv[i], "--mesh-host") == 0 && i + 1 < argc) {
      mesh_host = argv[++i];
    } else if (strcmp(argv[i], "--mesh-key") == 0 && i + 1 < argc) {
      mesh_mode = 1;
      mesh_key_hex = argv[++i];
    } else if (strcmp(argv[i], "--store-peer") == 0 && i + 1 < argc) {
      mesh_mode = 1;
      if (store_peer_count >= M3_GATEWAY_DATAPANE_MAX_STORES ||
          parse_store_peer(argv[++i], &store_peers[store_peer_count]) != 0) {
        fprintf(stderr, "invalid --store-peer specification\n");
        return 2;
      }
      store_peer_count++;
    } else if (strcmp(argv[i], "--replicas") == 0 && i + 1 < argc) {
      target_replicas = (size_t)strtoull(argv[++i], NULL, 10);
    } else if (strcmp(argv[i], "--min-replicas") == 0 && i + 1 < argc) {
      min_replicas = (size_t)strtoull(argv[++i], NULL, 10);
#endif
    } else {
      fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
      print_usage(argv[0]);
      return 2;
    }
  }

  if (port < 0 || port > 65535) {
    fprintf(stderr, "invalid port: %d\n", port);
    return 2;
  }

#ifdef TURBO_P2P_M3_RAFT_ENABLED
  if (raft_node_mode) {
    if (node_id == 0u || raft_listen_port <= 0 || raft_listen_port > 65535 ||
        !sqlite_path || !cert_file || !key_file || !ca_file ||
        voter_count == 0u) {
      fprintf(stderr,
              "--raft-node requires --node-id, --raft-listen-port, --sqlite, "
              "--cert, --key, --ca, and at least one --voter\n");
      return 2;
    }
  }
#endif

#ifdef M3_GATEWAY_WITH_P2P_MESH
  memset(mesh_private_key, 0, sizeof(mesh_private_key));
  if (mesh_mode) {
    if (mesh_listen_port <= 0 || mesh_listen_port > 65535 || !mesh_key_hex ||
        store_peer_count == 0u ||
        parse_hex(mesh_key_hex, mesh_private_key, sizeof(mesh_private_key)) != 0) {
      fprintf(stderr,
              "--mesh-listen requires valid port, --mesh-key <hex64>, and at "
              "least one --store-peer\n");
      return 2;
    }
    if (target_replicas == 0u) {
      target_replicas = store_peer_count;
    }
    if (min_replicas == 0u) {
      min_replicas = target_replicas;
    }
    if (min_replicas > target_replicas ||
        target_replicas > M3_GATEWAY_DATAPANE_MAX_STORES) {
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
      fprintf(stderr, "invalid --replicas/--min-replicas\n");
      return 2;
    }
  }
#endif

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
#ifdef M3_GATEWAY_WITH_P2P_MESH
    salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
#endif
    fprintf(stderr, "M3_SECRET_HEX must be 64 hex chars\n");
    return 2;
  }

  if (ensure_directory(root) != 0) {
    salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));
#ifdef M3_GATEWAY_WITH_P2P_MESH
    salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
#endif
    fprintf(stderr, "cannot prepare store root %s\n", root);
    return 1;
  }

  memset(&gateway, 0, sizeof(gateway));
#ifdef TURBO_P2P_M3_RAFT_ENABLED
  if (raft_node_mode) {
    m3_raft_node_config_t raft_cfg;

    memset(&raft_cfg, 0, sizeof(raft_cfg));
    raft_cfg.node_id = node_id;
    if (resolve_numeric_host(raft_listen_host, resolved_raft_host,
                             sizeof(resolved_raft_host)) != 0) {
      fprintf(stderr, "failed to resolve --raft-listen-host: %s\n",
              raft_listen_host);
      return 1;
    }
    raft_cfg.listen_host = resolved_raft_host;
    raft_cfg.listen_port = raft_listen_port;
    raft_cfg.sqlite_path = sqlite_path;
    raft_cfg.cert_file = cert_file;
    raft_cfg.key_file = key_file;
    raft_cfg.ca_file = ca_file;
    raft_cfg.voters = voters;
    raft_cfg.voter_count = voter_count;
    raft_cfg.peers = peers;
    raft_cfg.peer_count = peer_count;
    raft_cfg.max_snapshot_bytes = 4u * 1024u * 1024u;
    raft_cfg.max_pending_reads = 64u;
    raft_cfg.raft_poll_interval_ms = tick_ms;
    if (m3_gateway_init_node_v1(&gateway, root, max_chunk_bytes, &credential,
                                1024u, &raft_cfg) != 0) {
      salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));
#ifdef M3_GATEWAY_WITH_P2P_MESH
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
#endif
      fprintf(stderr, "m3_gateway_init_node_v1 failed\n");
      return 1;
    }
  } else
#endif
  {
    if (m3_gateway_init_v1(&gateway, root, max_chunk_bytes, &credential,
                           1024u) != 0) {
      salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));
#ifdef M3_GATEWAY_WITH_P2P_MESH
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
#endif
      fprintf(stderr, "m3_gateway_init_v1 failed\n");
      return 1;
    }
  }
  salts_crypto_clear(credential.secret_key, sizeof(credential.secret_key));

#ifdef M3_GATEWAY_WITH_P2P_MESH
  if (mesh_mode) {
    m3_chunk_capability_policy_v1_t policy = {0};
    int all_transport_pinned = 1;

    if (resolve_numeric_host(mesh_host, resolved_mesh_host,
                             sizeof(resolved_mesh_host)) != 0) {
      fprintf(stderr, "failed to resolve --mesh-host: %s\n", mesh_host);
      return 1;
    }
    mesh_node = p2p_create(resolved_mesh_host, mesh_listen_port);
    if (!mesh_node) {
      fprintf(stderr, "p2p_create(%s:%d) failed\n", mesh_host, mesh_listen_port);
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
      m3_gateway_destroy_v1(&gateway);
      return 1;
    }
    if (p2p_node_set_private_key(mesh_node, mesh_private_key) != P2P_OK) {
      fprintf(stderr, "p2p_node_set_private_key failed\n");
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
      p2p_destroy(mesh_node);
      m3_gateway_destroy_v1(&gateway);
      return 1;
    }
    for (size_t i = 0u; i < store_peer_count; i++) {
      if (!store_peers[i].has_transport_public_key) {
        all_transport_pinned = 0;
        break;
      }
    }
    if (all_transport_pinned) {
      uint8_t trusted_keys[M3_GATEWAY_DATAPANE_MAX_STORES][P2P_KEY_SIZE];
      for (size_t i = 0u; i < store_peer_count; i++) {
        memcpy(trusted_keys[i], store_peers[i].transport_public_key,
               P2P_KEY_SIZE);
      }
      if (p2p_node_configure_pinned_security_v2(
              mesh_node, M3_GATEWAY_MESH_NETWORK_ID, trusted_keys[0],
              store_peer_count) != P2P_OK) {
        fprintf(stderr, "p2p_node_configure_pinned_security_v2 failed\n");
        salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
        p2p_destroy(mesh_node);
        m3_gateway_destroy_v1(&gateway);
        return 1;
      }
    } else {
      p2p_security_config_v2_t sec_cfg;

      memset(&sec_cfg, 0, sizeof(sec_cfg));
      sec_cfg.struct_size = sizeof(sec_cfg);
      memcpy(sec_cfg.network_id_hash, M3_GATEWAY_MESH_NETWORK_ID,
             sizeof(sec_cfg.network_id_hash));
      sec_cfg.identity_provider.build_local_credential =
          gateway_mesh_build_local_credential;
      sec_cfg.identity_provider.verify_remote_credential =
          gateway_mesh_verify_remote_credential;
      if (p2p_node_configure_security_v2(mesh_node, &sec_cfg) != P2P_OK) {
        fprintf(stderr, "p2p_node_configure_security_v2 failed\n");
        salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
        p2p_destroy(mesh_node);
        m3_gateway_destroy_v1(&gateway);
        return 1;
      }
    }

    policy.max_ttl_ms = 3600u * 1000u;
    policy.max_read_bytes = 64u * 1024u * 1024u;
    policy.max_put_bytes = 64u * 1024u * 1024u;
    if (m3_gateway_attach_datapane_v1(&gateway, target_replicas, min_replicas,
                                      &policy) != 0 ||
        m3_gateway_attach_mesh_v1(&gateway, mesh_node, mesh_private_key) != 0) {
      fprintf(stderr, "m3_gateway_attach_mesh_v1 failed\n");
      salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));
      p2p_destroy(mesh_node);
      m3_gateway_destroy_v1(&gateway);
      return 1;
    }
    salts_crypto_clear(mesh_private_key, sizeof(mesh_private_key));

    for (size_t i = 0u; i < store_peer_count; i++) {
      if (m3_gateway_register_mesh_store_v1(
              &gateway, store_peers[i].node_id, store_peers[i].public_key,
              store_peers[i].host, store_peers[i].port) != 0) {
        fprintf(stderr, "m3_gateway_register_mesh_store_v1(%s:%d) failed\n",
                store_peers[i].host, store_peers[i].port);
        m3_gateway_destroy_v1(&gateway);
        p2p_destroy(mesh_node);
        return 1;
      }
    }
    if (p2p_start_nonblocking(mesh_node) != P2P_OK) {
      fprintf(stderr, "p2p_start_nonblocking failed\n");
      m3_gateway_destroy_v1(&gateway);
      p2p_destroy(mesh_node);
      return 1;
    }

    /* Wait briefly for mesh store connections to establish before opening HTTP. */
    {
      uint64_t deadline = monotonic_ms() + 5000u;
      size_t connected = 0u;
      while (monotonic_ms() < deadline) {
        connected = 0u;
        (void)p2p_poll(mesh_node, 5u);
        for (size_t i = 0u; i < gateway.datapane.store_count; i++) {
          if (gateway.datapane.stores[i].mesh.peer != NULL)
            connected++;
        }
        if (connected >= store_peer_count)
          break;
        sleep_ms(5u);
      }
      if (connected < store_peer_count) {
        fprintf(stderr, "warning: only %zu/%zu mesh stores connected at startup\n",
                connected, store_peer_count);
      }
    }
  }
#endif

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
#ifdef M3_GATEWAY_WITH_P2P_MESH
    if (mesh_node)
      p2p_destroy(mesh_node);
#endif
    return 1;
  }

  if (resolve_numeric_host(http_host, resolved_http_host,
                           sizeof(resolved_http_host)) != 0) {
    fprintf(stderr, "failed to resolve --host: %s\n", http_host);
    m3_gateway_destroy_v1(&gateway);
#ifdef M3_GATEWAY_WITH_P2P_MESH
    if (mesh_node)
      p2p_destroy(mesh_node);
#endif
    return 1;
  }

  app_cfg = chttp_application_config_default();
  app_cfg.http.host = resolved_http_host;
  app_cfg.http.port = (uint16_t)port;
  app_cfg.http.route_capacity = 32u;
  app_cfg.http.max_route_param_count = 8u;
  app_cfg.http.max_route_param_bytes = 4096u;
  app_cfg.http.max_request_body_bytes = 16u * 1024u * 1024u;
  app_cfg.http.max_response_body_bytes = 16u * 1024u * 1024u;
  app_cfg.http.network.max_send_bytes = 17u * 1024u * 1024u;
  app_cfg.workers.reply_bytes = 17u * 1024u * 1024u;
  app_cfg.workers.retained_bytes = app_cfg.workers.reply_bytes * 4u;
  if (raft_node_mode || mesh_mode) {
    /* Serialize single-owner datapane / raft mutation state across HTTP calls. */
    app_cfg.workers.workers = 1u;
  }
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
#ifdef M3_GATEWAY_WITH_P2P_MESH
    if (mesh_node)
      p2p_destroy(mesh_node);
#endif
    return 1;
  }

  signal(SIGINT, on_stop_signal);
  signal(SIGTERM, on_stop_signal);
  printf("M3 gateway listening on %s:%u (store=%s, access-key=%s, metadata=%s, datapane=%s)\n",
         http_host, (unsigned)bound_port, root, gateway.credential.access_key,
         raft_node_mode ? "raft-node" : "local",
         mesh_mode ? "mesh" : "local");
  fflush(stdout);
  {
    uint64_t last_status_ms = 0u;
    uint64_t last_mesh_reconnect_ms = monotonic_ms();
    while (!g_stop_requested) {
      int active = 0;
#ifdef M3_GATEWAY_WITH_P2P_MESH
      if (mesh_node) {
        uint64_t now_ms = monotonic_ms();
        active += p2p_poll(mesh_node, raft_node_mode ? 0u : 5u);
        if (now_ms >= last_mesh_reconnect_ms &&
            now_ms - last_mesh_reconnect_ms >= 5000u) {
          last_mesh_reconnect_ms = now_ms;
          for (size_t i = 0u; i < gateway.datapane.store_count; i++) {
            m3_chunk_mesh_client_v1_t *mc = &gateway.datapane.stores[i].mesh;
            if (gateway.datapane.stores[i].transport == 1u &&
                mc->peer == NULL && mc->host[0] != '\0' && mc->port > 0) {
              (void)p2p_connect(mesh_node, mc->host, mc->port);
            }
          }
        }
      }
#endif
      (void)last_mesh_reconnect_ms;
#ifdef TURBO_P2P_M3_RAFT_ENABLED
      if (raft_node_mode) {
        /* Pump m3_raft_node on main() — the same owner thread that created it
         * so CNet thread-affinity checks always pass. */
        m3_gateway_poll_v1(&gateway);
        if (monotonic_ms() - last_status_ms >= 2000u) {
          tr_raft_node_id_t leader_id = 0u;
          uint64_t applied = 0u;
          int is_leader = 0;

          last_status_ms = monotonic_ms();
          if (m3_gateway_leader_v1(&gateway, &leader_id) == 0 &&
              leader_id == node_id) {
            is_leader = 1;
          }
          if (gateway.node_lock_initialized) {
            sync_mutex_lock(&gateway.node_lock);
            applied = gateway.node
                          ? m3_raft_node_applied_index(gateway.node)
                          : 0u;
            sync_mutex_unlock(&gateway.node_lock);
          }
          printf("gateway node %llu leader=%d leader_id=%llu applied=%llu\n",
                 (unsigned long long)node_id, is_leader,
                 (unsigned long long)leader_id, (unsigned long long)applied);
          fflush(stdout);
        }
        sleep_ms(active > 0 ? 1u : 5u);
        continue;
      }
#endif
      (void)last_status_ms;
      sleep_ms(mesh_mode ? (active > 0 ? 1u : 5u) : 50u);
    }
  }

  (void)chttp_application_close(&app, 5000u);
  m3_gateway_destroy_v1(&gateway);
#ifdef M3_GATEWAY_WITH_P2P_MESH
  if (mesh_node)
    p2p_destroy(mesh_node);
#endif
  return 0;
}
