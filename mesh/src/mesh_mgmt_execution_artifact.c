#include "mesh_mgmt_execution_artifact.h"
#include "mesh_mgmt_wire.h"
#include "mesh_mgmt_crypto.h"
#include <string.h>

static int nonzero(const uint8_t *bytes,size_t size) {
  uint8_t combined=0u;
  for (size_t i=0;i<size;++i) combined|=bytes[i];
  return combined!=0u;
}

int mesh_mgmt_execution_artifact_range_v1(
    const mesh_mgmt_execution_result_v1_t *r,uint32_t index,
    size_t *offset,size_t *length) {
  if (!r || !offset || !length || !r->has_output_artifact ||
      r->state!=MESH_MGMT_EXECUTION_STATE_SUCCEEDED ||
      r->runtime_code || r->guest_exit_code ||
      r->stdout_bytes>MESH_MGMT_EXECUTION_ARTIFACT_MAX_BYTES_V1)
    return 0;
  const size_t total=(size_t)r->stdout_bytes;
  if ((!total && index!=0u) ||
      (total && index>(total-1u)/MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1))
    return 0;
  *offset=(size_t)index*MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1;
  *length=total-*offset;
  if (*length>MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1)
    *length=MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1;
  return 1;
}

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_request_encode_v1(
    const mesh_mgmt_execution_result_v1_t *r,uint32_t index,
    uint8_t *output,size_t capacity,size_t *out_size) {
  size_t offset=0u,length=0u,encoded_size=0u;
  uint8_t encoded[MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1],number[4];
  if (!out_size || !r) return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  *out_size=0u;
  if (!mesh_mgmt_execution_artifact_range_v1(r,index,&offset,&length))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  mesh_mgmt_execution_wire_result_t rc=mesh_mgmt_execution_command_result_encode_v1(
      r,encoded,sizeof(encoded),&encoded_size);
  if (rc!=MESH_MGMT_EXECUTION_WIRE_OK) return rc;
  *out_size=MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1;
  if (!output || capacity<*out_size)
    return MESH_MGMT_EXECUTION_WIRE_RESOURCE_EXHAUSTED;
  mesh_mgmt_wire_write_u32(number,index);
  size_t used=mesh_mgmt_wire_write_tlv(output,1u,encoded,encoded_size);
  (void)mesh_mgmt_wire_write_tlv(output+used,2u,number,sizeof(number));
  return MESH_MGMT_EXECUTION_WIRE_OK;
}

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_request_decode_v1(
    const uint8_t *payload,size_t size,mesh_mgmt_execution_artifact_request_v1_t *out) {
  if (!payload || !out) return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  mesh_mgmt_execution_artifact_request_v1_t request={0};
  mesh_mgmt_tlv_reader_t reader;
  mesh_mgmt_tlv_view_t field;
  size_t offset=0u,length=0u;
  if (size!=MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1)
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  mesh_mgmt_tlv_reader_init(&reader,payload,size);
  if (!mesh_mgmt_wire_read_field(&reader,1u,MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1,&field) ||
      mesh_mgmt_execution_command_result_decode_v1(field.value,field.value_len,
          &request.result)!=MESH_MGMT_EXECUTION_WIRE_OK ||
      !mesh_mgmt_wire_read_field(&reader,2u,4u,&field))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  request.index=mesh_mgmt_wire_read_u32(field.value);
  if (mesh_mgmt_tlv_reader_next(&reader,&field)!=0 ||
      !mesh_mgmt_execution_artifact_range_v1(&request.result,request.index,&offset,&length))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  if (mesh_mgmt_execution_result_verify_v1(&request.result,request.result.signer_public_key)!=
      MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_WIRE_AUTH_FAILED;
  if (mesh_mgmt_blake2b_256(payload,size,request.request_hash)!=MESH_MGMT_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_WIRE_CRYPTO_FAILED;
  *out=request;
  return MESH_MGMT_EXECUTION_WIRE_OK;
}

static int valid_response(const mesh_mgmt_execution_artifact_response_v1_t *r) {
  return nonzero(r->request_hash,32u) && nonzero(r->recipient_principal,32u) &&
      (r->status==MESH_MGMT_EXECUTION_ARTIFACT_OK ||
       r->status==MESH_MGMT_EXECUTION_ARTIFACT_DENIED ||
       r->status==MESH_MGMT_EXECUTION_ARTIFACT_UNAVAILABLE) &&
      r->size<=sizeof(r->bytes) &&
      (r->status==MESH_MGMT_EXECUTION_ARTIFACT_OK || !r->size);
}
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_response_encode_v1(
    const mesh_mgmt_execution_artifact_response_v1_t *r,uint8_t *output,
    size_t capacity,size_t *out_size) {
  if (!r || !out_size) return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  *out_size=0u;
  if (!valid_response(r)) return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  *out_size=82u+r->size;
  if (!output || capacity<*out_size)
    return MESH_MGMT_EXECUTION_WIRE_RESOURCE_EXHAUSTED;
  uint8_t status[2];
  mesh_mgmt_wire_write_u16(status,(uint16_t)r->status);
  size_t used=mesh_mgmt_wire_write_tlv(output,1u,r->request_hash,32u);
  used+=mesh_mgmt_wire_write_tlv(output+used,2u,r->recipient_principal,32u);
  used+=mesh_mgmt_wire_write_tlv(output+used,3u,status,sizeof(status));
  (void)mesh_mgmt_wire_write_tlv(output+used,4u,r->bytes,r->size);
  return MESH_MGMT_EXECUTION_WIRE_OK;
}
mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_response_decode_v1(
    const uint8_t *payload,size_t size,mesh_mgmt_execution_artifact_response_v1_t *out) {
  if (!payload || !out) return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  if (size<82u || size>MESH_MGMT_EXECUTION_ARTIFACT_RESPONSE_MAX_V1)
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  mesh_mgmt_execution_artifact_response_v1_t r={0};
  mesh_mgmt_tlv_reader_t reader;
  mesh_mgmt_tlv_view_t field;
  mesh_mgmt_tlv_reader_init(&reader,payload,size);
  if (!mesh_mgmt_wire_read_field(&reader,1u,32u,&field))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  memcpy(r.request_hash,field.value,32u);
  if (!mesh_mgmt_wire_read_field(&reader,2u,32u,&field))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  memcpy(r.recipient_principal,field.value,32u);
  if (!mesh_mgmt_wire_read_field(&reader,3u,2u,&field))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  r.status=(mesh_mgmt_execution_artifact_status_v1_t)mesh_mgmt_wire_read_u16(field.value);
  if (mesh_mgmt_tlv_reader_next(&reader,&field)!=1 || field.field_id!=4u ||
      field.value_len>sizeof(r.bytes))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  r.size=field.value_len;
  if (r.size) memcpy(r.bytes,field.value,r.size);
  if (mesh_mgmt_tlv_reader_next(&reader,&field)!=0 || !valid_response(&r))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  *out=r;
  return MESH_MGMT_EXECUTION_WIRE_OK;
}

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_init_v1(
    mesh_mgmt_execution_artifact_download_v1_t *d,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],uint8_t *scratch,size_t capacity) {
  if (!d || !requester || !result || !expected_executor_key)
    return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  size_t offset=0u,length=0u;
  if (!mesh_mgmt_execution_artifact_range_v1(result,0u,&offset,&length))
    return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
  if (!mesh_mgmt_execution_requester_valid_v1(requester) ||
      mesh_mgmt_execution_result_verify_v1(result,expected_executor_key)!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_EXECUTION_WIRE_AUTH_FAILED;
  const size_t total=(size_t)result->stdout_bytes;
  if (total && (!scratch || capacity<total))
    return MESH_MGMT_EXECUTION_WIRE_RESOURCE_EXHAUSTED;
  *d=(mesh_mgmt_execution_artifact_download_v1_t){
      .requester=*requester,.result=*result,.scratch=scratch,.next_index=0u,
      .range_count=total?(uint32_t)((total-1u)/MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1+1u):1u};
  return MESH_MGMT_EXECUTION_WIRE_OK;
}

int mesh_mgmt_execution_artifact_download_complete_v1(
    const mesh_mgmt_execution_artifact_download_v1_t *d) {
  return d && d->range_count && d->next_index==d->range_count;
}

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_request_v1(
    const mesh_mgmt_execution_artifact_download_v1_t *d,
    uint8_t *output,size_t capacity,size_t *out_size) {
  if (!d || d->next_index>=d->range_count)
    return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  return mesh_mgmt_execution_artifact_request_encode_v1(&d->result,d->next_index,
      output,capacity,out_size);
}

mesh_mgmt_execution_wire_result_t mesh_mgmt_execution_artifact_download_accept_v1(
    mesh_mgmt_execution_artifact_download_v1_t *d,
    const mesh_mgmt_verified_envelope_v1_t *env,
    mesh_mgmt_execution_artifact_status_v1_t *out_status) {
  if (!d || !env || !out_status || d->next_index>=d->range_count)
    return MESH_MGMT_EXECUTION_WIRE_INVALID_ARG;
  const mesh_mgmt_execution_requester_v1_t *requester=&d->requester;
  const mesh_mgmt_execution_result_v1_t *result=&d->result;
  const uint32_t index=d->next_index;
  if (env->frame.kind!=MESH_MGMT_KIND_ARTIFACT_RESPONSE ||
      env->header.forward_budget ||
      !mesh_mgmt_crypto_equal_32(env->header.mesh_id_hash,requester->mesh_id) ||
      !mesh_mgmt_crypto_equal_32(env->header.target_node_id,requester->node_id) ||
      !mesh_mgmt_crypto_equal_32(env->header.origin_node_id,result->target_node_id))
    return MESH_MGMT_EXECUTION_WIRE_AUTH_FAILED;
  mesh_mgmt_execution_artifact_response_v1_t response;
  mesh_mgmt_execution_wire_result_t rc=mesh_mgmt_execution_artifact_response_decode_v1(
      env->frame.payload,env->frame.payload_len,&response);
  if (rc!=MESH_MGMT_EXECUTION_WIRE_OK) return rc;
  uint8_t request[MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1],hash[32];
  size_t request_size=0u,offset=0u,length=0u;
  rc=mesh_mgmt_execution_artifact_request_encode_v1(result,index,request,
      sizeof(request),&request_size);
  if (rc!=MESH_MGMT_EXECUTION_WIRE_OK) return rc;
  if (mesh_mgmt_blake2b_256(request,request_size,hash)!=MESH_MGMT_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_WIRE_CRYPTO_FAILED;
  if (!mesh_mgmt_crypto_equal_32(response.request_hash,hash) ||
      !mesh_mgmt_crypto_equal_32(response.recipient_principal,requester->principal_key))
    return MESH_MGMT_EXECUTION_WIRE_AUTH_FAILED;
  if (response.status==MESH_MGMT_EXECUTION_ARTIFACT_OK) {
    if (!mesh_mgmt_execution_artifact_range_v1(result,index,&offset,&length) ||
        response.size!=length)
      return MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA;
    if (length) memcpy(d->scratch+offset,response.bytes,length);
    ++d->next_index;
  }
  *out_status=response.status;
  return MESH_MGMT_EXECUTION_WIRE_OK;
}
