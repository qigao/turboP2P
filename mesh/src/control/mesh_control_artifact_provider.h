#ifndef MESH_CONTROL_ARTIFACT_PROVIDER_H
#define MESH_CONTROL_ARTIFACT_PROVIDER_H

#include "m3_object_resolver.h"
#include "mesh_control_artifact_registry.h"
#include "mesh_control_state.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  mesh_control_operation_v1_t operation;
  uint64_t precondition_epoch;
  const uint8_t *document;
  size_t document_size;
} mesh_control_artifact_provider_request_v1_t;

typedef enum {
  MESH_CONTROL_ARTIFACT_FETCH_OK = 0,
  MESH_CONTROL_ARTIFACT_FETCH_INVALID_ARG = -1,
  MESH_CONTROL_ARTIFACT_FETCH_BUSY = -2,
  MESH_CONTROL_ARTIFACT_FETCH_NOT_FOUND = -3,
  MESH_CONTROL_ARTIFACT_FETCH_DENIED = -4,
  MESH_CONTROL_ARTIFACT_FETCH_UNAVAILABLE = -5,
  MESH_CONTROL_ARTIFACT_FETCH_INTEGRITY = -6,
  MESH_CONTROL_ARTIFACT_FETCH_RESOURCE_EXHAUSTED = -7
} mesh_control_artifact_fetch_result_v1_t;

typedef void (*mesh_control_artifact_fetch_complete_fn)(
    mesh_control_artifact_fetch_result_v1_t result,
    const uint8_t object_digest[MESH_CONTROL_DIGEST_SIZE],
    uint64_t object_size, const char *output_path, void *user_data);

/**
 * start borrows every input only for the call. OK promises exactly one inline
 * or future completion; failure promises no completion. Implementations must
 * atomically publish output_path and must never overwrite an existing file.
 */
typedef struct {
  void *context;
  mesh_control_artifact_fetch_result_v1_t (*start)(
      void *context,
      const uint8_t tenant_id[MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1],
      const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
      size_t object_key_size, const char *output_path,
      mesh_control_artifact_fetch_complete_fn complete, void *user_data);
} mesh_control_artifact_fetch_v1_t;

typedef enum {
  MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED = 1,
  MESH_CONTROL_ARTIFACT_PROVIDER_FAILED = 2
} mesh_control_artifact_provider_completion_state_v1_t;

typedef struct {
  uint8_t operation_id[MESH_CONTROL_ID_SIZE];
  uint16_t state;
} mesh_control_artifact_provider_completion_v1_t;

typedef struct {
  mesh_control_result_t (*validate)(
      void *context,
      const mesh_control_artifact_provider_request_v1_t *request);
  mesh_control_result_t (*try_start)(
      void *context,
      const mesh_control_artifact_provider_request_v1_t *request);
  mesh_control_result_t (*try_peek_completion)(
      void *context,
      mesh_control_artifact_provider_completion_v1_t *completion);
  mesh_control_result_t (*ack_completion)(
      void *context, const uint8_t operation_id[MESH_CONTROL_ID_SIZE]);
  void (*close)(void *context);
  int (*is_drained)(void *context);
} mesh_control_artifact_provider_ops_v1_t;

typedef struct {
  mesh_control_artifact_provider_ops_v1_t ops;
  void *context;
} mesh_control_artifact_provider_descriptor_v1_t;

typedef struct {
  mesh_control_artifact_registry_v1_t *registry;
  mesh_control_artifact_fetch_v1_t fetch;
} mesh_control_artifact_provider_config_v1_t;

struct mesh_control_artifact_provider_impl_v1;

/** One-inflight, bounded staging provider. Registry and fetch outlive it. */
typedef struct {
  struct mesh_control_artifact_provider_impl_v1 *impl;
} mesh_control_artifact_provider_v1_t;

mesh_control_result_t mesh_control_artifact_provider_init_v1(
    mesh_control_artifact_provider_v1_t *provider,
    const mesh_control_artifact_provider_config_v1_t *config,
    mesh_control_artifact_provider_descriptor_v1_t *out_descriptor);

/** Requires close and a fully ACKed/drained provider. */
void mesh_control_artifact_provider_destroy_v1(
    mesh_control_artifact_provider_v1_t *provider);

/** Builds the production M3 adapter without transferring resolver ownership. */
mesh_control_result_t mesh_control_artifact_m3_fetch_adapter_v1(
    m3_object_resolver_v1_t *resolver,
    mesh_control_artifact_fetch_v1_t *out_fetch);

#ifdef __cplusplus
}
#endif

#endif
