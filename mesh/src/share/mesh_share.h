#ifndef TURBO_P2P_MESH_SHARE_H
#define TURBO_P2P_MESH_SHARE_H

/*
 * P2P file & directory distribution built on CHttp::App, M3 object manifests,
 * canonical multi-file releases (mesh_release), and the resumable/delta sync
 * engine (mesh_sync_engine).
 *
 * Server (CHttp::App):
 *   GET /v1/share/status          JSON summary (name, version, digest, counts)
 *   GET /v1/share/release         canonical mesh_release_v1_t binary
 *   GET /v1/share/manifests/:idx  canonical m3_object_manifest_v2_t binary
 *   GET /v1/share/chunks/:cid     raw chunk bytes (re-verified by SHA-256 on read)
 *
 * Client:
 *   - Multi-source parallel P2P chunk fetch across 1..N peers with bounded
 *     concurrency (up to 16 concurrent chunk workers), round-robin balancing,
 *     and automatic failover on transport error or digest mismatch.
 *   - Streaming large-file support up to 4 GiB / 16384 chunks / 4 MiB chunks.
 *   - Resumable downloads & delta chunk reuse across versions via
 *     mesh_sync_engine_v1_t (LAST_WRITER_WINS or KEEP_BOTH conflict policy).
 *   - Bidirectional 3-way real-time directory sync (`mesh_share_bidir_step` /
 *     `mesh-share watch`) with baseline tracking, conflict preservation, and
 *     immediate swarm re-seeding.
 *   - Optional zero-touch MagicDNS registration via mesh_dns_client_* on start
 *     and cleanup on stop.
 */

#include "m3_object_manifest.h"
#include "mesh_release.h"
#include "mesh_sync_engine.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_SHARE_DEFAULT_CHUNK_BYTES (64u * 1024u)
#define MESH_SHARE_MAX_CHUNK_BYTES (4u * 1024u * 1024u)
#define MESH_SHARE_MAX_PEERS 16u
#define MESH_SHARE_MAX_CONCURRENCY 16u
#define MESH_SHARE_MAX_OBJECT_BYTES (4ull * 1024ull * 1024ull * 1024ull)
#define MESH_SHARE_MAX_CHUNKS 16384u

typedef enum {
  MESH_SHARE_OK = 0,
  MESH_SHARE_INVALID_ARG = -1,
  MESH_SHARE_IO = -2,
  MESH_SHARE_INTEGRITY = -3,
  MESH_SHARE_RESOURCE = -4,
  MESH_SHARE_UNAVAILABLE = -5,
  MESH_SHARE_AUTH = -6
} mesh_share_result_t;

typedef struct {
  const char *root_path;       /* directory or single regular file to share */
  const char *release_name;    /* optional; default "share" */
  uint64_t version;            /* optional; 0 => 1 */
  size_t chunk_bytes;          /* optional; 0 => 64 KiB, max 4 MiB */
  const char *listen_host;     /* IPv4 or hostname (resolved via getaddrinfo) */
  uint16_t listen_port;        /* 0 => ephemeral */
  const char *token;           /* optional X-Meshd-Token for all routes */
  /* Optional Primary Managed DNS auto-registration */
  const char *dns_api;         /* "host:port" */
  const char *dns_token;
  const char *dns_name;        /* short name or fqdn */
  const char *dns_ip;          /* mesh virtual IPv4 */
  int keep_dns;                /* non-zero => skip DELETE on destroy */
} mesh_share_server_config_v1_t;

typedef struct mesh_share_server mesh_share_server_t;

int mesh_share_server_create(const mesh_share_server_config_v1_t *config,
                             mesh_share_server_t **out_server);
void mesh_share_server_destroy(mesh_share_server_t *server);

int mesh_share_server_port(const mesh_share_server_t *server, uint16_t *out_port);
/* Rescans root_path and atomically publishes a newer release version if any
 * file changed. Sets *out_changed to 1 when the release digest moved. */
int mesh_share_server_rescan(mesh_share_server_t *server, int *out_changed);
int mesh_share_server_snapshot_release(mesh_share_server_t *server,
                                       mesh_release_v1_t *out_release);

typedef struct {
  const char *const *peers;    /* "host:port" list (MagicDNS or IPv4) */
  size_t peer_count;
  const char *output_dir;
  const char *state_dir;       /* optional; default "<output_dir>/.mesh-share-state" */
  const char *token;           /* optional X-Meshd-Token */
  mesh_sync_conflict_policy_v1_t conflict_policy; /* 0 => LAST_WRITER_WINS */
  uint32_t http_timeout_ms;    /* 0 => 5000ms */
  uint32_t concurrency;        /* 0/1 => sequential; 2..16 => parallel multi-peer workers */
} mesh_share_sync_config_v1_t;

typedef struct {
  uint64_t version;
  char release_name[MESH_RELEASE_NAME_MAX];
  char release_digest_hex[65];
  size_t files_total;
  size_t files_synced;
  size_t chunks_total;
  size_t chunks_fetched;
  size_t chunks_reused;
  size_t peer_failovers;
  size_t conflicts;
  uint64_t bytes_fetched;
  uint64_t elapsed_ms;
  size_t peer_hits[MESH_SHARE_MAX_PEERS];
} mesh_share_sync_stats_v1_t;

/* Fetches and decodes the canonical release manifest from the first reachable peer. */
int mesh_share_fetch_release(const char *const *peers, size_t peer_count,
                             const char *token, uint32_t timeout_ms,
                             mesh_release_v1_t *out_release,
                             size_t *out_peer_index);

/* Synchronizes all files in the remote release into config->output_dir using
 * multi-source (optionally parallel) P2P chunk fetching + mesh_sync_engine_v1_t. */
int mesh_share_sync(const mesh_share_sync_config_v1_t *config,
                    mesh_share_sync_stats_v1_t *out_stats);

/* Bidirectional real-time directory reconciliation (Syncthing-style 3-way merge
 * using a persisted per-file SHA-256 baseline). */
typedef struct {
  const char *root_dir;        /* local synchronized directory */
  const char *state_dir;       /* optional; default "<root_dir>/.mesh-share-state" */
  const char *const *peers;    /* peer mesh-share endpoints ("host:port") */
  size_t peer_count;
  const char *token;
  mesh_sync_conflict_policy_v1_t conflict_policy; /* 0 => LAST_WRITER_WINS */
  uint32_t http_timeout_ms;    /* 0 => 5000ms */
  uint32_t concurrency;        /* 0/1 => sequential; 2..16 => parallel fetch */
  int propagate_deletes;       /* non-zero => delete unchanged local files removed on peer */
  mesh_share_server_t *local_server; /* optional local server to rescan before/after */
} mesh_share_bidir_config_v1_t;

typedef struct {
  size_t peers_polled;
  size_t files_pulled;
  size_t files_deleted;
  size_t conflicts;
  size_t chunks_fetched;
  size_t chunks_reused;
  uint64_t bytes_fetched;
  int local_changed;
  size_t peer_hits[MESH_SHARE_MAX_PEERS];
} mesh_share_bidir_stats_v1_t;

int mesh_share_bidir_step(const mesh_share_bidir_config_v1_t *config,
                          mesh_share_bidir_stats_v1_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif
