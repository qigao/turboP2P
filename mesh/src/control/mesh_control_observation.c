#include "mesh_control_observation.h"

#include "mesh_mgmt_wire.h"

#include <limits.h>
#include <string.h>

static const uint8_t OBSERVATION_MAGIC_V1[4] = {'T', 'O', 'B', 'S'};

enum {
  OBS_OFFSET_MAGIC = 0,
  OBS_OFFSET_VERSION = 4,
  OBS_OFFSET_KIND = 6,
  OBS_OFFSET_GENERATION = 8,
  OBS_OFFSET_OBSERVED_AT = 16,
  OBS_OFFSET_BODY = 24,
  PROVIDER_OFFSET_ID = OBS_OFFSET_BODY,
  PROVIDER_OFFSET_RUNTIME = 56,
  PROVIDER_OFFSET_AVAILABILITY = 58,
  PROVIDER_OFFSET_CAPABILITIES = 60,
  TERMINAL_OFFSET_OPERATION_ID = OBS_OFFSET_BODY,
  TERMINAL_OFFSET_REQUEST_ID = 40,
  TERMINAL_OFFSET_MESSAGE_ID = 56,
  TERMINAL_OFFSET_RESOURCE_ID = 72,
  TERMINAL_OFFSET_DESIRED_DIGEST = 104,
  TERMINAL_OFFSET_RESOURCE_KIND = 136,
  TERMINAL_OFFSET_ACTION = 138,
  TERMINAL_OFFSET_STATE = 140,
  TERMINAL_OFFSET_RESERVED = 142,
  TERMINAL_OFFSET_DESIRED_EPOCH = 144
};

static int bytes_nonzero(const uint8_t *bytes, size_t size) {
  uint8_t aggregate = 0u;
  size_t index;
  if (!bytes) return 0;
  for (index = 0u; index < size; ++index) aggregate |= bytes[index];
  return aggregate != 0u;
}

static int terminal_state(uint16_t state) {
  return state == MESH_CONTROL_OPERATION_SUCCEEDED ||
         state == MESH_CONTROL_OPERATION_FAILED ||
         state == MESH_CONTROL_OPERATION_REJECTED ||
         state == MESH_CONTROL_OPERATION_EXPIRED ||
         state == MESH_CONTROL_OPERATION_INTERRUPTED;
}

static int provider_valid(const mesh_control_provider_observation_v1_t *provider) {
  return provider && provider->generation != 0u &&
         provider->generation <= (uint64_t)INT64_MAX &&
         provider->observed_at_ms != 0u &&
         provider->observed_at_ms <= (uint64_t)INT64_MAX &&
         bytes_nonzero(provider->provider_id, sizeof(provider->provider_id)) &&
         (provider->runtime == MESH_CONTROL_FUNCTION_NATIVE ||
          provider->runtime == MESH_CONTROL_FUNCTION_WASM) &&
         (provider->availability == MESH_CONTROL_PROVIDER_UNAVAILABLE_V1 ||
          provider->availability == MESH_CONTROL_PROVIDER_AVAILABLE_V1);
}

static int terminal_valid(const mesh_control_terminal_observation_v1_t *terminal) {
  const mesh_control_operation_v1_t *operation;
  if (!terminal || terminal->generation == 0u ||
      terminal->generation > (uint64_t)INT64_MAX ||
      terminal->observed_at_ms == 0u ||
      terminal->observed_at_ms > (uint64_t)INT64_MAX)
    return 0;
  operation = &terminal->operation;
  return bytes_nonzero(operation->operation_id, sizeof(operation->operation_id)) &&
         bytes_nonzero(operation->request_id, sizeof(operation->request_id)) &&
         bytes_nonzero(operation->message_id, sizeof(operation->message_id)) &&
         bytes_nonzero(operation->resource_id, sizeof(operation->resource_id)) &&
         operation->resource_kind >= MESH_CONTROL_RESOURCE_NODE &&
         operation->resource_kind <= MESH_CONTROL_RESOURCE_DEPLOYMENT &&
         (operation->action == MESH_CONTROL_DESIRED_APPLY ||
          operation->action == MESH_CONTROL_DESIRED_DELETE) &&
         operation->desired_epoch != 0u &&
         operation->desired_epoch <= (uint64_t)INT64_MAX &&
         terminal_state(operation->state);
}

mesh_control_result_t mesh_control_observation_encode_v1(
    const mesh_control_observation_v1_t *observation, uint8_t *output,
    size_t output_capacity, size_t *out_size) {
  const mesh_control_operation_v1_t *operation;
  size_t required;
  uint64_t generation;
  uint64_t observed_at_ms;
  if (!out_size) return MESH_CONTROL_INVALID_ARG;
  *out_size = 0u;
  if (!observation) return MESH_CONTROL_INVALID_ARG;
  if (observation->kind == MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT) {
    if (!provider_valid(&observation->value.provider))
      return MESH_CONTROL_INVALID_ARG;
    required = MESH_CONTROL_PROVIDER_OBSERVATION_SIZE_V1;
    generation = observation->value.provider.generation;
    observed_at_ms = observation->value.provider.observed_at_ms;
  } else if (observation->kind == MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL) {
    if (!terminal_valid(&observation->value.terminal))
      return MESH_CONTROL_INVALID_ARG;
    required = MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1;
    generation = observation->value.terminal.generation;
    observed_at_ms = observation->value.terminal.observed_at_ms;
  } else {
    return MESH_CONTROL_INVALID_ARG;
  }
  *out_size = required;
  if (!output || output_capacity < required)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memset(output, 0, required);
  memcpy(output + OBS_OFFSET_MAGIC, OBSERVATION_MAGIC_V1, sizeof(OBSERVATION_MAGIC_V1));
  mesh_mgmt_wire_write_u16(output + OBS_OFFSET_VERSION, MESH_CONTROL_OBSERVATION_VERSION_V1);
  mesh_mgmt_wire_write_u16(output + OBS_OFFSET_KIND, (uint16_t)observation->kind);
  mesh_mgmt_wire_write_u64(output + OBS_OFFSET_GENERATION, generation);
  mesh_mgmt_wire_write_u64(output + OBS_OFFSET_OBSERVED_AT, observed_at_ms);
  if (observation->kind == MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT) {
    const mesh_control_provider_observation_v1_t *provider = &observation->value.provider;
    memcpy(output + PROVIDER_OFFSET_ID, provider->provider_id, sizeof(provider->provider_id));
    mesh_mgmt_wire_write_u16(output + PROVIDER_OFFSET_RUNTIME, provider->runtime);
    mesh_mgmt_wire_write_u16(output + PROVIDER_OFFSET_AVAILABILITY, provider->availability);
    mesh_mgmt_wire_write_u32(output + PROVIDER_OFFSET_CAPABILITIES, provider->capabilities);
    return MESH_CONTROL_OK;
  }
  operation = &observation->value.terminal.operation;
  memcpy(output + TERMINAL_OFFSET_OPERATION_ID, operation->operation_id,
         sizeof(operation->operation_id));
  memcpy(output + TERMINAL_OFFSET_REQUEST_ID, operation->request_id,
         sizeof(operation->request_id));
  memcpy(output + TERMINAL_OFFSET_MESSAGE_ID, operation->message_id,
         sizeof(operation->message_id));
  memcpy(output + TERMINAL_OFFSET_RESOURCE_ID, operation->resource_id,
         sizeof(operation->resource_id));
  memcpy(output + TERMINAL_OFFSET_DESIRED_DIGEST, operation->desired_digest,
         sizeof(operation->desired_digest));
  mesh_mgmt_wire_write_u16(output + TERMINAL_OFFSET_RESOURCE_KIND, operation->resource_kind);
  mesh_mgmt_wire_write_u16(output + TERMINAL_OFFSET_ACTION, operation->action);
  mesh_mgmt_wire_write_u16(output + TERMINAL_OFFSET_STATE, operation->state);
  mesh_mgmt_wire_write_u16(output + TERMINAL_OFFSET_RESERVED, 0u);
  mesh_mgmt_wire_write_u64(output + TERMINAL_OFFSET_DESIRED_EPOCH, operation->desired_epoch);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_control_observation_decode_v1(
    const uint8_t *input, size_t input_size,
    mesh_control_observation_v1_t *out_observation) {
  mesh_control_observation_v1_t decoded;
  uint16_t kind;
  if (!input || !out_observation ||
      (input_size != MESH_CONTROL_PROVIDER_OBSERVATION_SIZE_V1 &&
       input_size != MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1))
    return MESH_CONTROL_INVALID_ARG;
  memset(out_observation, 0, sizeof(*out_observation));
  if (memcmp(input + OBS_OFFSET_MAGIC, OBSERVATION_MAGIC_V1,
             sizeof(OBSERVATION_MAGIC_V1)) != 0 ||
      mesh_mgmt_wire_read_u16(input + OBS_OFFSET_VERSION) !=
          MESH_CONTROL_OBSERVATION_VERSION_V1)
    return MESH_CONTROL_INVALID_ARG;
  memset(&decoded, 0, sizeof(decoded));
  kind = mesh_mgmt_wire_read_u16(input + OBS_OFFSET_KIND);
  decoded.kind = (mesh_control_observation_kind_v1_t)kind;
  if (kind == MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT &&
      input_size == MESH_CONTROL_PROVIDER_OBSERVATION_SIZE_V1) {
    mesh_control_provider_observation_v1_t *provider = &decoded.value.provider;
    provider->generation = mesh_mgmt_wire_read_u64(input + OBS_OFFSET_GENERATION);
    provider->observed_at_ms = mesh_mgmt_wire_read_u64(input + OBS_OFFSET_OBSERVED_AT);
    memcpy(provider->provider_id, input + PROVIDER_OFFSET_ID, sizeof(provider->provider_id));
    provider->runtime = mesh_mgmt_wire_read_u16(input + PROVIDER_OFFSET_RUNTIME);
    provider->availability = mesh_mgmt_wire_read_u16(input + PROVIDER_OFFSET_AVAILABILITY);
    provider->capabilities = mesh_mgmt_wire_read_u32(input + PROVIDER_OFFSET_CAPABILITIES);
    if (!provider_valid(provider)) return MESH_CONTROL_INVALID_ARG;
  } else if (kind == MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL &&
             input_size == MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1) {
    mesh_control_terminal_observation_v1_t *terminal = &decoded.value.terminal;
    mesh_control_operation_v1_t *operation = &terminal->operation;
    terminal->generation = mesh_mgmt_wire_read_u64(input + OBS_OFFSET_GENERATION);
    terminal->observed_at_ms = mesh_mgmt_wire_read_u64(input + OBS_OFFSET_OBSERVED_AT);
    memcpy(operation->operation_id, input + TERMINAL_OFFSET_OPERATION_ID,
           sizeof(operation->operation_id));
    memcpy(operation->request_id, input + TERMINAL_OFFSET_REQUEST_ID,
           sizeof(operation->request_id));
    memcpy(operation->message_id, input + TERMINAL_OFFSET_MESSAGE_ID,
           sizeof(operation->message_id));
    memcpy(operation->resource_id, input + TERMINAL_OFFSET_RESOURCE_ID,
           sizeof(operation->resource_id));
    memcpy(operation->desired_digest, input + TERMINAL_OFFSET_DESIRED_DIGEST,
           sizeof(operation->desired_digest));
    operation->resource_kind = mesh_mgmt_wire_read_u16(input + TERMINAL_OFFSET_RESOURCE_KIND);
    operation->action = mesh_mgmt_wire_read_u16(input + TERMINAL_OFFSET_ACTION);
    operation->state = mesh_mgmt_wire_read_u16(input + TERMINAL_OFFSET_STATE);
    operation->desired_epoch = mesh_mgmt_wire_read_u64(input + TERMINAL_OFFSET_DESIRED_EPOCH);
    operation->updated_at_ms = terminal->observed_at_ms;
    if (mesh_mgmt_wire_read_u16(input + TERMINAL_OFFSET_RESERVED) != 0u ||
        !terminal_valid(terminal))
      return MESH_CONTROL_INVALID_ARG;
  } else {
    return MESH_CONTROL_INVALID_ARG;
  }
  *out_observation = decoded;
  return MESH_CONTROL_OK;
}
