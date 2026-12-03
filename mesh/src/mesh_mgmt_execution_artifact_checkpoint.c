#include "mesh_mgmt_execution_artifact_checkpoint.h"
#include "mesh_mgmt_crypto.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

#define RANGE_RECORD_PREFIX 32u
#define RANGE_RECORD_MAX (RANGE_RECORD_PREFIX+MESH_MGMT_EXECUTION_ARTIFACT_RANGE_BYTES_V1)

static const uint8_t domain[16]={'M','M','P','-','A','R','T','-','C','K','P','T','-','1',0,0};

static int range_hash(const mesh_mgmt_execution_artifact_download_v1_t *d,
    uint32_t index,uint8_t hash[32]) {
  uint8_t request[MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1];
  size_t size=0u;
  return mesh_mgmt_execution_artifact_request_encode_v1(&d->result,index,
      request,sizeof(request),&size)==MESH_MGMT_EXECUTION_WIRE_OK &&
      mesh_mgmt_blake2b_256(request,size,hash)==MESH_MGMT_CRYPTO_OK;
}

static int checkpoint_key(const mesh_mgmt_execution_artifact_download_v1_t *d,
    const uint8_t key[32],uint8_t derived[32]) {
  uint8_t context[16u+96u+MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1];
  size_t size=0u;
  unsigned int n=0u;
  uint8_t combined=0u;
  for (size_t i=0u;i<32u;++i) combined|=key[i];
  if (!combined) return 0;
  memcpy(context,domain,16u);
  memcpy(context+16u,d->requester.mesh_id,32u);
  memcpy(context+48u,d->requester.node_id,32u);
  memcpy(context+80u,d->requester.principal_key,32u);
  if (mesh_mgmt_execution_artifact_request_encode_v1(&d->result,0u,
      context+112u,sizeof(context)-112u,&size)!=MESH_MGMT_EXECUTION_WIRE_OK)
    return 0;
  return HMAC(EVP_sha256(),key,32,context,112u+size,derived,&n)!=NULL && n==32u;
}

void mesh_mgmt_execution_artifact_checkpoint_close_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *cp) {
  if (!cp || !cp->download) return;
  mesh_control_durable_outbox_close_v1(&cp->ledger);
  memset(cp,0,sizeof(*cp));
}

mesh_control_durable_outbox_result_t mesh_mgmt_execution_artifact_checkpoint_open_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *cp,const char *path,
    const uint8_t key[32],mesh_mgmt_execution_artifact_download_v1_t *d) {
  if (!cp || cp->download || !path || !key || !d || !d->range_count || d->next_index)
    return MESH_CONTROL_DURABLE_OUTBOX_INVALID_ARG;
  mesh_control_durable_outbox_config_v1_t cfg={0};
  cfg.path=path;
  cfg.entry_capacity=d->range_count;
  cfg.session_capacity=1u;
  cfg.byte_capacity=(size_t)d->range_count*RANGE_RECORD_MAX;
  cfg.max_payload_size=RANGE_RECORD_MAX;
  cfg.max_claim_lease_ms=1u;
  cfg.ack_retention_ms=1u;
  if (!checkpoint_key(d,key,cfg.authentication_key))
    return MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED;
  mesh_control_durable_outbox_result_t rc=mesh_control_durable_outbox_open_v1(
      &cp->ledger,&cfg,NULL);
  mesh_mgmt_crypto_wipe(cfg.authentication_key,sizeof(cfg.authentication_key));
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  cp->download=d;
  const size_t count=cp->ledger.count;
  for (uint32_t index=0u;index<count;++index) {
    uint8_t hash[32];
    size_t offset=0u,length=0u;
    mesh_control_durable_outbox_view_v1_t view;
    if (!range_hash(d,index,hash) ||
        !mesh_mgmt_execution_artifact_range_v1(&d->result,index,&offset,&length)) {
      rc=MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
      goto failed;
    }
    rc=mesh_control_durable_outbox_get_v1(&cp->ledger,hash,&view);
    if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) {
      if (rc==MESH_CONTROL_DURABLE_OUTBOX_NOT_FOUND)
        rc=MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
      goto failed;
    }
    if (view.state!=MESH_CONTROL_DURABLE_OUTBOX_PENDING ||
        view.sequence!=(uint64_t)index+1u ||
        view.created_at_ms!=d->result.finished_at_ms ||
        !mesh_mgmt_crypto_equal_32(view.target_node_id,d->result.target_node_id) ||
        !mesh_mgmt_crypto_equal_16(view.request_id,d->result.correlation_id) ||
        view.payload_size!=RANGE_RECORD_PREFIX+length ||
        !mesh_mgmt_crypto_equal_32(view.payload,hash)) {
      rc=MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
      goto failed;
    }
    if (length) memcpy(d->scratch+offset,view.payload+RANGE_RECORD_PREFIX,length);
  }
  cp->durable_index=(uint32_t)count;
  d->next_index=cp->durable_index;
  return MESH_CONTROL_DURABLE_OUTBOX_OK;
failed:
  mesh_mgmt_execution_artifact_checkpoint_close_v1(cp);
  return rc;
}

mesh_control_durable_outbox_result_t mesh_mgmt_execution_artifact_checkpoint_commit_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *cp) {
  if (!cp || !cp->download) return MESH_CONTROL_DURABLE_OUTBOX_INVALID_ARG;
  if (cp->ledger.faulted) return MESH_CONTROL_DURABLE_OUTBOX_FENCED;
  const mesh_mgmt_execution_artifact_download_v1_t *d=cp->download;
  const uint32_t index=cp->durable_index;
  if (index>=d->range_count || d->next_index!=index+1u)
    return MESH_CONTROL_DURABLE_OUTBOX_INVALID_STATE;
  uint8_t payload[RANGE_RECORD_MAX];
  size_t offset=0u,length=0u;
  if (!range_hash(d,index,payload) ||
      !mesh_mgmt_execution_artifact_range_v1(&d->result,index,&offset,&length))
    return MESH_CONTROL_DURABLE_OUTBOX_INVALID_STATE;
  if (length) memcpy(payload+RANGE_RECORD_PREFIX,d->scratch+offset,length);
  mesh_control_durable_outbox_message_v1_t msg={0};
  memcpy(msg.message_id,payload,16u);
  memcpy(msg.target_node_id,d->result.target_node_id,32u);
  memcpy(msg.request_id,d->result.correlation_id,16u);
  msg.sequence=(uint64_t)index+1u;
  msg.created_at_ms=d->result.finished_at_ms;
  msg.payload=payload;
  msg.payload_size=RANGE_RECORD_PREFIX+length;
  mesh_control_durable_outbox_result_t rc=mesh_control_durable_outbox_submit_v1(
      &cp->ledger,&msg,NULL);
  if (rc==MESH_CONTROL_DURABLE_OUTBOX_OK) ++cp->durable_index;
  return rc;
}
