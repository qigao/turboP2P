#ifndef MESH_MGMT_EXECUTION_ARTIFACT_H
#define MESH_MGMT_EXECUTION_ARTIFACT_H
#include "mesh_mgmt_execution_ack.h"
#include "mesh_mgmt_execution_wire.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Private targeted MMP reads. One canonical output range per request
 * (zero-length object: index 0, empty response). No ambient CID/path lookup. */
#define MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1 4096u
#define MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1 (12u+MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1)
#define MESH_MGMT_EXECUTION_ARTIFACT_RESPONSE_MAX_V1 (82u+MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1)

typedef enum {
  MESH_MGMT_EXECUTION_ARTIFACT_OK=0,
  MESH_MGMT_EXECUTION_ARTIFACT_DENIED=1,
  MESH_MGMT_EXECUTION_ARTIFACT_UNAVAILABLE=2
} mesh_mgmt_execution_artifact_status_v1_t;

typedef struct {
  mesh_mgmt_execution_result_v1_t result;
  uint32_t index;
  uint8_t request_hash[32];
} mesh_mgmt_execution_artifact_request_v1_t;

typedef struct {
  uint8_t request_hash[32];
  uint8_t recipient_principal[32];
  mesh_mgmt_execution_artifact_status_v1_t status;
  size_t size;
  uint8_t bytes[MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1];
} mesh_mgmt_execution_artifact_response_v1_t;

int mesh_mgmt_execution_artifact_range_v1(
    const mesh_mgmt_execution_result_v1_t *result,uint32_t index,
    size_t *offset,size_t *length);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_request_encode_v1(
    const mesh_mgmt_execution_result_v1_t *result,uint32_t index,
    uint8_t *output,size_t capacity,size_t *out_size);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_request_decode_v1(
    const uint8_t *payload,size_t size,mesh_mgmt_execution_artifact_request_v1_t *out);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_response_encode_v1(
    const mesh_mgmt_execution_artifact_response_v1_t *response,
    uint8_t *output,size_t capacity,size_t *out_size);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_response_decode_v1(
    const uint8_t *payload,size_t size,mesh_mgmt_execution_artifact_response_v1_t *out);

/* Call only on an authenticated current-session envelope. Match exact durable
 * Inbox RESULT, trusted executor key and original local requester identity.
 * Success copies only the requested range into caller-owned scratch.
 * Import the complete object through the verified CAS import API before use. */
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_accept_v1(
    const mesh_mgmt_verified_envelope_v1_t *envelope,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,const uint8_t expected_executor_key[32],
    uint32_t index,uint8_t *buffer,size_t capacity,
    mesh_mgmt_execution_artifact_status_v1_t *out_status);

#ifdef __cplusplus
}
#endif
#endif
