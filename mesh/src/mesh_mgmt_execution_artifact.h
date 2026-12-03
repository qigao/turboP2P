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

/* Owner-local sequential download. The durable Inbox supplies the exact
 * signed RESULT, requester identity and trusted executor key. Scratch is
 * caller-owned, exclusive, and remains live until completion or abandonment.
 * Accept only verified envelopes from the current authenticated session.
 * A complete wire download is NOT a verified object: use the existing CAS
 * import API to verify the full SHA-256 and manifest before publishing.
 *
 * The transport owner drains each actual native send terminal separately.
 * Encoding never advances the cursor. After the previous attempt settles,
 * a new authenticated session can request the same outstanding range.
 * A denied/unavailable response leaves the cursor unchanged; caller decides
 * whether to stop or explicitly retry. No automatic retries or socket owner. */
typedef struct {
  mesh_mgmt_execution_requester_v1_t requester;
  mesh_mgmt_execution_result_v1_t result;
  uint8_t *scratch;
  uint32_t next_index;
  uint32_t range_count;
} mesh_mgmt_execution_artifact_download_v1_t;

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_init_v1(
    mesh_mgmt_execution_artifact_download_v1_t *download,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],uint8_t *scratch,size_t capacity);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_request_v1(
    const mesh_mgmt_execution_artifact_download_v1_t *download,
    uint8_t *output,size_t capacity,size_t *out_size);
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_accept_v1(
    mesh_mgmt_execution_artifact_download_v1_t *download,
    const mesh_mgmt_verified_envelope_v1_t *envelope,
    mesh_mgmt_execution_artifact_status_v1_t *out_status);
int mesh_mgmt_execution_artifact_download_complete_v1(
    const mesh_mgmt_execution_artifact_download_v1_t *download);

#ifdef __cplusplus
}
#endif
#endif
