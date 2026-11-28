#include "mesh_mgmt_execution_ack_delivery.h"
#include "mesh_mgmt_crypto.h"
#include <threads/threads.h>
#include <string.h>

mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_prepare_v1(
    mesh_mgmt_ack_delivery_v1_t *d,
    const mesh_mgmt_execution_inbox_completion_v1_t *c,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const uint8_t trusted_executor_key[32]) {
  if (!d || !c || !requester || !trusted_executor_key)
    return MESH_MGMT_ACK_DELIVERY_INVALID_ARG;
  if (d->state!=MESH_MGMT_ACK_DELIVERY_IDLE)
    return MESH_MGMT_ACK_DELIVERY_BUSY;
  if (c->token==0u || c->store_result!=MESH_CONTROL_DURABLE_OUTBOX_OK ||
      c->ack_ready!=1u ||
      (c->operation!=MESH_MGMT_EXECUTION_INBOX_ACCEPT &&
       c->operation!=MESH_MGMT_EXECUTION_INBOX_RECOVER) ||
      mesh_mgmt_execution_ack_verify_v1(requester,&c->result,
          trusted_executor_key,c->ack,sizeof(c->ack))!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_ACK_DELIVERY_AUTH_FAILED;
  if (mesh_mgmt_execution_ack_encode_payload_v1(c->ack,d->payload)!=
          MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_MGMT_ACK_DELIVERY_INVALID_ARG;
  d->owner=sync_thread_current_token();
  d->requester=*requester;
  memset(&d->completion,0,sizeof(d->completion));
  d->completion.inbox_token=c->token;
  memcpy(d->completion.command_id,c->result.command_id,16u);
  memcpy(d->completion.request_digest,c->result.request_digest,32u);
  memcpy(d->completion.executor_node_id,c->result.target_node_id,32u);
  d->state=MESH_MGMT_ACK_DELIVERY_READY;
  return MESH_MGMT_ACK_DELIVERY_OK;
}

static void ack_terminal(void *context,uint64_t ticket,int status) {
  mesh_mgmt_ack_delivery_v1_t *d=context;
  if (d->state!=MESH_MGMT_ACK_DELIVERY_IN_FLIGHT)
    return;
  /* Runtime callback is bound to the original native owner and ticket. */
  if (d->owner!=sync_thread_current_token() ||
      ticket==0u || (d->completion.ticket && d->completion.ticket!=ticket))
    status=P2P_ERR_INVALID_STATE;
  d->completion.ticket=ticket;
  d->completion.native_status=status;
  d->state=MESH_MGMT_ACK_DELIVERY_TERMINAL;
}

mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_try_send_v1(
    mesh_mgmt_ack_delivery_v1_t *d,mesh_mgmt_agent_runtime_v1_t *runtime) {
  if (!d || !runtime || d->owner!=sync_thread_current_token())
    return MESH_MGMT_ACK_DELIVERY_INVALID_ARG;
  if (d->state!=MESH_MGMT_ACK_DELIVERY_READY)
    return MESH_MGMT_ACK_DELIVERY_BUSY;
  const mesh_mgmt_peer_signer_config_v1_t *signer=runtime->router.signer_template;
  if (!signer ||
      !mesh_mgmt_crypto_equal_32(signer->expected_mesh_id_hash,d->requester.mesh_id) ||
      !mesh_mgmt_crypto_equal_32(signer->hello.managed_node_id,d->requester.node_id) ||
      !mesh_mgmt_crypto_equal_32(signer->hello.management_key,d->requester.principal_key))
    return MESH_MGMT_ACK_DELIVERY_AUTH_FAILED;
  d->state=MESH_MGMT_ACK_DELIVERY_IN_FLIGHT;
  uint64_t ticket=0u;
  mesh_mgmt_agent_runtime_result_t rc=
      mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(runtime,
          MESH_MGMT_KIND_COMMAND_RESULT_ACK,d->completion.executor_node_id,
          d->payload,sizeof(d->payload),ack_terminal,d,&ticket);
  d->completion.admission=rc;
  if (rc!=MESH_MGMT_AGENT_RUNTIME_OK) {
    d->state=MESH_MGMT_ACK_DELIVERY_REJECTED;
    return MESH_MGMT_ACK_DELIVERY_ADMISSION_FAILED;
  }
  d->completion.admitted=1u;
  if (d->completion.ticket && d->completion.ticket!=ticket)
    d->completion.native_status=P2P_ERR_INVALID_STATE;
  d->completion.ticket=ticket;
  return MESH_MGMT_ACK_DELIVERY_OK;
}

mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_try_take_v1(
    mesh_mgmt_ack_delivery_v1_t *d,mesh_mgmt_ack_delivery_completion_v1_t *out) {
  if (!d || !out)
    return MESH_MGMT_ACK_DELIVERY_INVALID_ARG;
  if (d->state==MESH_MGMT_ACK_DELIVERY_IDLE)
    return MESH_MGMT_ACK_DELIVERY_EMPTY;
  if (d->owner!=sync_thread_current_token())
    return MESH_MGMT_ACK_DELIVERY_INVALID_ARG;
  if (d->state!=MESH_MGMT_ACK_DELIVERY_TERMINAL &&
      d->state!=MESH_MGMT_ACK_DELIVERY_REJECTED)
    return MESH_MGMT_ACK_DELIVERY_BUSY;
  *out=d->completion;
  memset(d,0,sizeof(*d));
  return MESH_MGMT_ACK_DELIVERY_OK;
}
