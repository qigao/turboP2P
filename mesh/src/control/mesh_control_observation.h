#ifndef MESH_CONTROL_OBSERVATION_H
#define MESH_CONTROL_OBSERVATION_H

#include "mesh_control_document.h"
#include "mesh_control_state.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_CONTROL_OBSERVATION_VERSION_V1 1u
#define MESH_CONTROL_PROVIDER_OBSERVATION_SIZE_V1 64u
#define MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1 152u

typedef enum {
  MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT = 1,
  MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL = 2
} mesh_control_observation_kind_v1_t;

typedef enum {
  MESH_CONTROL_PROVIDER_UNAVAILABLE_V1 = 1,
  MESH_CONTROL_PROVIDER_AVAILABLE_V1 = 2
} mesh_control_provider_availability_v1_t;

typedef struct {
  uint64_t generation;
  uint64_t observed_at_ms;
  uint8_t provider_id[MESH_CONTROL_DIGEST_SIZE];
  uint16_t runtime;
  uint16_t availability;
  uint32_t capabilities;
} mesh_control_provider_observation_v1_t;

typedef struct {
  uint64_t generation;
  uint64_t observed_at_ms;
  mesh_control_operation_v1_t operation;
} mesh_control_terminal_observation_v1_t;

typedef struct {
  mesh_control_observation_kind_v1_t kind;
  union {
    mesh_control_provider_observation_v1_t provider;
    mesh_control_terminal_observation_v1_t terminal;
  } value;
} mesh_control_observation_v1_t;

/** Canonical fixed-width wire payload; no pointer is retained. */
mesh_control_result_t mesh_control_observation_encode_v1(
    const mesh_control_observation_v1_t *observation, uint8_t *output,
    size_t output_capacity, size_t *out_size);

mesh_control_result_t mesh_control_observation_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_observation_v1_t *out_observation);

#ifdef __cplusplus
}
#endif

#endif
