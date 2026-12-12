#ifndef MESH_CONTROL_ARTIFACT_REGISTRY_H
#define MESH_CONTROL_ARTIFACT_REGISTRY_H

#include "mesh_control_artifact.h"
#include "mesh_control_primitives.h"

#include <file/fs.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_CONTROL_ARTIFACT_REGISTRY_MAX_PUBLISHERS_V1 64u
#define MESH_CONTROL_ARTIFACT_REGISTRY_MAX_ARTIFACTS_V1 1024u
#define MESH_CONTROL_ARTIFACT_REGISTRY_MAX_DEPLOYMENTS_V1 1024u

typedef enum {
  MESH_CONTROL_ARTIFACT_REGISTRY_OK = 0,
  MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG = -1,
  MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_STATE = -2,
  MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND = -3,
  MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT = -4,
  MESH_CONTROL_ARTIFACT_REGISTRY_STALE = -5,
  MESH_CONTROL_ARTIFACT_REGISTRY_BUSY = -6,
  MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED = -7,
  MESH_CONTROL_ARTIFACT_REGISTRY_UNAUTHORIZED = -8,
  MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY = -9,
  MESH_CONTROL_ARTIFACT_REGISTRY_IO = -10
} mesh_control_artifact_registry_result_t;

typedef struct {
  uint8_t key_id[MESH_CONTROL_DIGEST_SIZE];
  uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
} mesh_control_artifact_publisher_v1_t;

typedef struct {
  const char *path;
  const char *activation_root;
  size_t artifact_capacity;
  size_t deployment_capacity;
  uint64_t max_artifact_bytes;
  const mesh_control_artifact_publisher_v1_t *trusted_publishers;
  size_t trusted_publisher_count;
} mesh_control_artifact_registry_config_v1_t;

typedef struct {
  mesh_control_deployment_document_v1_t document;
  char module_path[SALTS_FS_MAX_PATH];
} mesh_control_active_deployment_v1_t;

typedef struct {
  size_t artifact_count;
  size_t deployment_count;
  size_t artifact_capacity;
  size_t deployment_capacity;
  uint64_t generation;
} mesh_control_artifact_registry_stats_v1_t;

struct mesh_control_artifact_registry_impl_v1;

/**
 * Durable registry with one mutation owner and concurrent copy-out readers.
 * Mutations persist a complete integrity-checked snapshot before atomically
 * publishing it in memory. No API returns an internal pointer.
 */
typedef struct {
  struct mesh_control_artifact_registry_impl_v1 *impl;
} mesh_control_artifact_registry_v1_t;

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_open_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_registry_config_v1_t *config);

/** Requires all readers and the single mutation owner to be quiesced. */
void mesh_control_artifact_registry_close_v1(
    mesh_control_artifact_registry_v1_t *registry);

/** Performs canonical validation and verifies the configured publisher trust. */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_validate_artifact_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_document_v1_t *artifact);

/** Verifies the publisher signature against the configured trust set. */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_put_artifact_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_artifact_document_v1_t *artifact);

/** Refuses removal while an active deployment references the artifact. */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_remove_artifact_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE]);

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_artifact_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const uint8_t artifact_id[MESH_CONTROL_DIGEST_SIZE],
    mesh_control_artifact_document_v1_t *out_artifact);

/**
 * Returns the only managed path accepted by activation. The path is derived
 * from activation_root, runtime and module digest; remote input never chooses
 * a host path.
 */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activation_path_v1(
    const mesh_control_artifact_registry_v1_t *registry, uint16_t runtime,
    const uint8_t module_digest[MESH_CONTROL_DIGEST_SIZE], char *output,
    size_t output_capacity);

/**
 * Verifies artifact binding, exact managed path and SHA-256 bytes, then
 * persists and publishes one active generation. A failed persistence leaves
 * the previous registry active; the downloaded file is an inert orphan.
 */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activate_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_deployment_document_v1_t *deployment,
    const char *module_path);

/**
 * Verifies a staged temporary download file's SHA-256 and size, sets POSIX
 * execution/read-only mode, atomically publishes it to the derived managed
 * activation path without overwriting an existing live file, and activates the
 * Deployment generation. Unlinks only the staged path on integrity mismatch.
 */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_activate_staged_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_deployment_document_v1_t *deployment,
    const char *staged_path);

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_deactivate_v1(
    mesh_control_artifact_registry_v1_t *registry,
    const uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE],
    uint64_t generation);

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_deployment_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const uint8_t deployment_resource_id[MESH_CONTROL_DIGEST_SIZE],
    mesh_control_active_deployment_v1_t *out_deployment);

/** Resolves the exact artifact/config/network/provider tuple used by Function. */
mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_resolve_function_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    const mesh_control_function_spec_v1_t *spec,
    mesh_control_active_deployment_v1_t *out_deployment);

mesh_control_artifact_registry_result_t
mesh_control_artifact_registry_get_stats_v1(
    const mesh_control_artifact_registry_v1_t *registry,
    mesh_control_artifact_registry_stats_v1_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif
