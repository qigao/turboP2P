#ifndef MESH_MGMT_EXECUTION_ACK_H
#define MESH_MGMT_EXECUTION_ACK_H
#include "mesh_mgmt_execution_result.h"
#include "mesh_mgmt_envelope.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MGMT_EXECUTION_ACK_SIZE_V1 308u
/* A single canonical TLV (field 1, length 308) wraps the immutable receipt. */
#define MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1 (4u + MESH_MGMT_EXECUTION_ACK_SIZE_V1)
#define MESH_MGMT_EXECUTION_ACK_SIGNED_SIZE_V1 244u
#define MESH_MGMT_EXECUTION_ACK_MESH_OFFSET_V1 20u
#define MESH_MGMT_EXECUTION_ACK_REQUESTER_OFFSET_V1 52u
#define MESH_MGMT_EXECUTION_ACK_PRINCIPAL_OFFSET_V1 84u
#define MESH_MGMT_EXECUTION_ACK_EXECUTOR_OFFSET_V1 116u
#define MESH_MGMT_EXECUTION_ACK_COMMAND_OFFSET_V1 148u
#define MESH_MGMT_EXECUTION_ACK_REQUEST_DIGEST_OFFSET_V1 180u

/* Authenticated MMP requester identity captured when admitting a command.
 * The Grant binds the principal; the original authenticated session binds
 * the requester node. Neither may be substituted by a later receipt. */
typedef struct {
  uint8_t mesh_id[32];
  uint8_t node_id[32];
  uint8_t principal_key[32];
} mesh_mgmt_execution_requester_v1_t;

int mesh_mgmt_execution_requester_valid_v1(
    const mesh_mgmt_execution_requester_v1_t *requester);

/* Canonical receipt, all fields immutable:
 * 0 domain[16], 16 version u16 BE, 18 reserved u16=0,
 * 20 mesh[32], 52 requester node[32], 84 requester principal[32],
 * 116 executor node[32], 148 command[16], 164 correlation[16],
 * 180 request digest[32], 212 BLAKE2b-256(canonical signed RESULT wire)[32],
 * 244 requester Ed25519 signature[64].
 *
 * The caller MUST durably accept the independently authenticated RESULT
 * before building a receipt. This codec alone does not perform persistence.
 * No time/session/transport ticket is part of the receipt identity.
 * A repeat of the same receipt is idempotent across reconnect/restart.
 */
mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_build_v1(
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],
    const uint8_t requester_private_key[32],
    uint8_t output[MESH_MGMT_EXECUTION_ACK_SIZE_V1]);

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_verify_v1(
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],
    const uint8_t *receipt, size_t receipt_size);

/* Network representation is distinct from the durable 308-byte receipt.
 * Encode/decode only the canonical TLV wrapper; identity and signature
 * verification are performed by validate_envelope and the durable Store.
 * Decode borrows the receipt from payload; no allocation or compatibility
 * with the invalid raw non-TLV payload. */
mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_encode_payload_v1(
    const uint8_t receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1],
    uint8_t output[MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1]);
mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_decode_payload_v1(
    const uint8_t *payload, size_t payload_size, const uint8_t **out_receipt);

/* Verify canonical raw receipt structure and its embedded requester signature.
 * This alone proves neither trusted requester identity nor durable RESULT.
 * Used for reopening previously authenticated, locally trusted tombstones. */
mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_validate_receipt_v1(
    const uint8_t *receipt, size_t size);

/* Validates receipt schema and inner signature against the independently
 * authenticated outer envelope identities. Caller first verifies the envelope
 * and session. This is not verification against the durable RESULT. */
mesh_mgmt_execution_result_codec_result_t
mesh_mgmt_execution_ack_validate_envelope_v1(
    const mesh_mgmt_verified_envelope_v1_t *verified);

#ifdef __cplusplus
}
#endif
#endif
