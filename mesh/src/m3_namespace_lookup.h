#ifndef M3_NAMESPACE_LOOKUP_H
#define M3_NAMESPACE_LOOKUP_H

#include "m3_tenant_id.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  M3_NAMESPACE_LOOKUP_OK = 0,
  M3_NAMESPACE_LOOKUP_NOT_FOUND = -1,
  M3_NAMESPACE_LOOKUP_DENIED = -2,
  M3_NAMESPACE_LOOKUP_STALE = -3,
  M3_NAMESPACE_LOOKUP_UNAVAILABLE = -4,
  M3_NAMESPACE_LOOKUP_CORRUPT = -5,
  M3_NAMESPACE_LOOKUP_INVALID_ARG = -6,
  M3_NAMESPACE_LOOKUP_RESOURCE_EXHAUSTED = -7,
  M3_NAMESPACE_LOOKUP_TIMEOUT = -8,
} m3_namespace_lookup_result_t;

typedef struct {
  uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
  const uint8_t *bucket;
  size_t bucket_size;
  const uint8_t *object_key;
  size_t object_key_size;
  uint8_t require_linearizable;
  uint64_t deadline_ms; /**< Absolute monotonic deadline. Zero omits a caller deadline. */
} m3_namespace_lookup_request_v1_t;

/** Bytes are borrowed and valid only during the completion callback. */
typedef struct {
  const uint8_t *manifest_bytes;
  size_t manifest_size;
  uint64_t applied_index;
  uint8_t linearizable;
} m3_namespace_lookup_response_v1_t;

typedef void (*m3_namespace_lookup_complete_cb)(
    m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response, void *user_data);

/**
 * Request bytes are borrowed only for start(). Async implementations copy
 * them. OK retains user_data until exactly one future or inline completion.
 * Failure leaves user_data with the caller and requires no completion.
 */
typedef m3_namespace_lookup_result_t (*m3_namespace_lookup_start_fn)(
    void *context, const m3_namespace_lookup_request_v1_t *request,
    m3_namespace_lookup_complete_cb complete_cb, void *user_data);

typedef struct {
  void *context;
  m3_namespace_lookup_start_fn start;
} m3_namespace_lookup_adapter_v1_t;

#ifdef __cplusplus
}
#endif

#endif
