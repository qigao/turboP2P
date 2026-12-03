#include "mesh_mgmt_execution_ack.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_execution_wire.h"
#include "mesh_mgmt_wire.h"
#include <string.h>

static const uint8_t ack_domain[16] = {
    'M','M','P','-','R','E','S','U','L','T','-','A','C','K','1',0
};

static int nonzero_bytes(const uint8_t *bytes, size_t size) {
  uint8_t combined=0u;
  for (size_t i=0;i<size;++i) combined|=bytes[i];
  return combined!=0u;
}
static int nonzero(const uint8_t bytes[32]) {
  return nonzero_bytes(bytes,32u);
}

int mesh_mgmt_execution_requester_valid_v1(
    const mesh_mgmt_execution_requester_v1_t *r) {
  return r && nonzero(r->mesh_id) && nonzero(r->node_id) &&
         nonzero(r->principal_key);
}

static mesh_mgmt_execution_result_codec_result_t build_prefix(
    const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],uint8_t prefix[244]) {
  uint8_t wire[MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1];
  size_t size=0u;
  if (!mesh_mgmt_execution_requester_valid_v1(r) || !result ||
      !expected_executor_key || !prefix)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_ARG;
  if (mesh_mgmt_execution_result_verify_v1(result,expected_executor_key)!=
      MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED;
  if (mesh_mgmt_execution_command_result_encode_v1(result,wire,sizeof(wire),&size)!=
      MESH_MGMT_EXECUTION_WIRE_OK || size!=sizeof(wire))
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  memset(prefix,0,244u);
  memcpy(prefix,ack_domain,sizeof(ack_domain));
  prefix[17]=1u;
  memcpy(prefix+20u,r->mesh_id,32u);
  memcpy(prefix+52u,r->node_id,32u);
  memcpy(prefix+84u,r->principal_key,32u);
  memcpy(prefix+116u,result->target_node_id,32u);
  memcpy(prefix+148u,result->command_id,16u);
  memcpy(prefix+164u,result->correlation_id,16u);
  memcpy(prefix+180u,result->request_digest,32u);
  return mesh_mgmt_blake2b_256(wire,size,prefix+212u)==MESH_MGMT_CRYPTO_OK
      ? MESH_MGMT_EXECUTION_RESULT_OK : MESH_MGMT_EXECUTION_RESULT_CRYPTO_FAILED;
}

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_build_v1(
    const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],
    const uint8_t requester_private_key[32], uint8_t output[308]) {
  uint8_t public_key[32], wire[308];
  if (!r || !requester_private_key || !output)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_ARG;
  if (mesh_mgmt_ed25519_public_from_private(requester_private_key,public_key)!=
      MESH_MGMT_CRYPTO_OK || !mesh_mgmt_crypto_equal_32(public_key,r->principal_key))
    return MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED;
  mesh_mgmt_execution_result_codec_result_t status=
      build_prefix(r,result,expected_executor_key,wire);
  if (status!=MESH_MGMT_EXECUTION_RESULT_OK) return status;
  if (mesh_mgmt_ed25519_sign(requester_private_key,wire,244u,wire+244u)!=
      MESH_MGMT_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RESULT_CRYPTO_FAILED;
  memcpy(output,wire,sizeof(wire));
  return MESH_MGMT_EXECUTION_RESULT_OK;
}

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_verify_v1(
    const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],const uint8_t *receipt,size_t size) {
  uint8_t prefix[244];
  if (!receipt || size!=MESH_MGMT_EXECUTION_ACK_SIZE_V1)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  mesh_mgmt_execution_result_codec_result_t status=
      build_prefix(r,result,expected_executor_key,prefix);
  if (status!=MESH_MGMT_EXECUTION_RESULT_OK) return status;
  if (memcmp(prefix,receipt,sizeof(prefix))!=0 ||
      mesh_mgmt_ed25519_verify(r->principal_key,receipt,244u,receipt+244u)!=
          MESH_MGMT_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED;
  return MESH_MGMT_EXECUTION_RESULT_OK;
}

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_encode_payload_v1(
    const uint8_t receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1],
    uint8_t output[MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1]) {
  if (!receipt || !output)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_ARG;
  mesh_mgmt_wire_write_tlv(output,1u,receipt,MESH_MGMT_EXECUTION_ACK_SIZE_V1);
  return MESH_MGMT_EXECUTION_RESULT_OK;
}

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_decode_payload_v1(
    const uint8_t *payload,size_t size,const uint8_t **out_receipt) {
  mesh_mgmt_tlv_reader_t reader;
  mesh_mgmt_tlv_view_t field, trailing;
  if (!out_receipt)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_ARG;
  *out_receipt=NULL;
  if (!payload || size!=MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  mesh_mgmt_tlv_reader_init(&reader,payload,size);
  if (!mesh_mgmt_wire_read_field(&reader,1u,MESH_MGMT_EXECUTION_ACK_SIZE_V1,&field) ||
      mesh_mgmt_tlv_reader_next(&reader,&trailing)!=0)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  *out_receipt=field.value;
  return MESH_MGMT_EXECUTION_RESULT_OK;
}

mesh_mgmt_execution_result_codec_result_t mesh_mgmt_execution_ack_validate_receipt_v1(
    const uint8_t *p,size_t size) {
  if (!p || size!=MESH_MGMT_EXECUTION_ACK_SIZE_V1 ||
      memcmp(p,ack_domain,sizeof(ack_domain))!=0 ||
      p[16]!=0u || p[17]!=1u || p[18]!=0u || p[19]!=0u ||
      !nonzero(p+20u) || !nonzero(p+52u) || !nonzero(p+84u) ||
      !nonzero(p+116u) || !nonzero_bytes(p+148u,16u) ||
      !nonzero_bytes(p+164u,16u) || !nonzero(p+180u) || !nonzero(p+212u))
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  return mesh_mgmt_ed25519_verify(p+84u,p,
      MESH_MGMT_EXECUTION_ACK_SIGNED_SIZE_V1,
      p+MESH_MGMT_EXECUTION_ACK_SIGNED_SIZE_V1)==MESH_MGMT_CRYPTO_OK
      ? MESH_MGMT_EXECUTION_RESULT_OK : MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED;
}

mesh_mgmt_execution_result_codec_result_t
mesh_mgmt_execution_ack_validate_envelope_v1(
    const mesh_mgmt_verified_envelope_v1_t *v) {
  const uint8_t *p=NULL;
  if (!v || v->frame.kind!=MESH_MGMT_KIND_COMMAND_RESULT_ACK ||
      v->header.forward_budget!=0u ||
      mesh_mgmt_execution_ack_decode_payload_v1(v->frame.payload,
          v->frame.payload_len,&p)!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_RESULT_INVALID_SCHEMA;
  mesh_mgmt_execution_result_codec_result_t rc=
      mesh_mgmt_execution_ack_validate_receipt_v1(p,MESH_MGMT_EXECUTION_ACK_SIZE_V1);
  if (rc!=MESH_MGMT_EXECUTION_RESULT_OK) return rc;
  if (!mesh_mgmt_crypto_equal_32(p+20u,v->header.mesh_id_hash) ||
      !mesh_mgmt_crypto_equal_32(p+52u,v->header.origin_node_id) ||
      !mesh_mgmt_crypto_equal_32(p+84u,v->header.origin_principal_key) ||
      !mesh_mgmt_crypto_equal_32(p+116u,v->header.target_node_id))
    return MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED;
  return MESH_MGMT_EXECUTION_RESULT_OK;
}
