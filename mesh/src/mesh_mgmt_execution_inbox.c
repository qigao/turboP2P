#include "mesh_mgmt_execution_inbox.h"

#include "mesh_mgmt_crypto.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include <string.h>

#define BINDING_SIZE 248u
#define RESULT_SIZE (BINDING_SIZE + MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1)
#define BINDING_RECORD 1u
#define RESULT_RECORD 2u

static const uint8_t domain[16] = {
    'M','M','P','-','R','E','S','U','L','T','-','I','N','B','1',0
};
enum { SLOT_IDLE, SLOT_RUNNING, SLOT_READY };

struct mesh_mgmt_execution_inbox_impl_v1 {
  mesh_control_durable_outbox_v1_t ledger;
  threadpool_t *pool;
  mesh_mgmt_execution_requester_v1_t requester;
  uint8_t private_key[32];
  atomic_uint slot;
  uint8_t accepting;
  uint64_t token;
  mesh_mgmt_execution_inbox_operation_t operation;
  mesh_mgmt_execution_rpc_binding_v1_t binding;
  mesh_mgmt_execution_response_v1_t response;
  uint8_t command_id[16];
  mesh_mgmt_execution_inbox_completion_v1_t completion;
};
typedef struct mesh_mgmt_execution_inbox_impl_v1 inbox_impl;

static int nonzero(const uint8_t *bytes, size_t size) {
  uint8_t combined = 0u;
  for (size_t i = 0; i < size; ++i) combined |= bytes[i];
  return combined != 0u;
}

static int binding_valid(const mesh_mgmt_execution_rpc_binding_v1_t *b) {
  return b && nonzero(b->command_id,16u) && nonzero(b->correlation_id,16u) &&
      nonzero(b->request_digest,32u) && nonzero(b->target_node_id,32u) &&
      nonzero(b->result_signer_public_key,32u) && b->deadline_ms != 0u;
}

static void write_u64(uint8_t *p,uint64_t value) {
  for (size_t i=0;i<8u;++i) p[i]=(uint8_t)(value>>(56u-8u*i));
}
static uint64_t read_u64(const uint8_t *p) {
  uint64_t value=0u;
  for (size_t i=0;i<8u;++i) value=(value<<8u)|p[i];
  return value;
}

static void encode_binding(const inbox_impl *w,
    const mesh_mgmt_execution_rpc_binding_v1_t *b,uint8_t out[BINDING_SIZE]) {
  memcpy(out,domain,16u);
  memcpy(out+16u,w->requester.mesh_id,32u);
  memcpy(out+48u,w->requester.node_id,32u);
  memcpy(out+80u,w->requester.principal_key,32u);
  memcpy(out+112u,b->command_id,16u);
  memcpy(out+128u,b->correlation_id,16u);
  memcpy(out+144u,b->request_digest,32u);
  memcpy(out+176u,b->target_node_id,32u);
  memcpy(out+208u,b->result_signer_public_key,32u);
  write_u64(out+240u,b->deadline_ms);
}

static int decode_binding(const inbox_impl *w,const uint8_t *p,
    mesh_mgmt_execution_rpc_binding_v1_t *b) {
  if (memcmp(p,domain,16u)!=0 ||
      !mesh_mgmt_crypto_equal_32(p+16u,w->requester.mesh_id) ||
      !mesh_mgmt_crypto_equal_32(p+48u,w->requester.node_id) ||
      !mesh_mgmt_crypto_equal_32(p+80u,w->requester.principal_key))
    return 0;
  memset(b,0,sizeof(*b));
  memcpy(b->command_id,p+112u,16u);
  memcpy(b->correlation_id,p+128u,16u);
  memcpy(b->request_digest,p+144u,32u);
  memcpy(b->target_node_id,p+176u,32u);
  memcpy(b->result_signer_public_key,p+208u,32u);
  b->deadline_ms=read_u64(p+240u);
  return binding_valid(b);
}

/* Separate typed records under a dedicated authenticated ledger. Hash
 * collisions fail closed because the full binding is checked at every read. */
static int record_id(uint8_t kind,const uint8_t command[16],uint8_t out[16]) {
  uint8_t input[33],digest[32];
  memcpy(input,domain,16u);
  input[16]=kind;
  memcpy(input+17u,command,16u);
  if (mesh_mgmt_blake2b_256(input,sizeof(input),digest)!=MESH_MGMT_CRYPTO_OK)
    return 0;
  memcpy(out,digest,16u);
  return nonzero(out,16u);
}

static mesh_control_durable_outbox_result_t submit_record(inbox_impl *w,
    uint8_t kind,const mesh_mgmt_execution_rpc_binding_v1_t *b,
    const uint8_t *payload,size_t size,uint64_t time_ms) {
  mesh_control_durable_outbox_message_v1_t m={0};
  if (w->ledger.faulted) return MESH_CONTROL_DURABLE_OUTBOX_FENCED;
  if (!record_id(kind,b->command_id,m.message_id))
    return MESH_CONTROL_DURABLE_OUTBOX_INVALID_STATE;
  memcpy(m.target_node_id,b->target_node_id,32u);
  memcpy(m.request_id,b->correlation_id,16u);
  m.sequence=kind;
  m.created_at_ms=time_ms;
  m.payload=payload;
  m.payload_size=size;
  return mesh_control_durable_outbox_submit_v1(&w->ledger,&m,NULL);
}

static mesh_control_durable_outbox_result_t read_record(inbox_impl *w,
    uint8_t kind,const uint8_t command_id[16],size_t size,
    mesh_control_durable_outbox_view_v1_t *view,
    mesh_mgmt_execution_rpc_binding_v1_t *b) {
  uint8_t id[16];
  if (w->ledger.faulted) return MESH_CONTROL_DURABLE_OUTBOX_FENCED;
  if (!record_id(kind,command_id,id)) return MESH_CONTROL_DURABLE_OUTBOX_INVALID_STATE;
  mesh_control_durable_outbox_result_t rc=
      mesh_control_durable_outbox_get_v1(&w->ledger,id,view);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  if (view->state!=MESH_CONTROL_DURABLE_OUTBOX_PENDING ||
      view->sequence!=kind || view->payload_size!=size || !view->payload ||
      !decode_binding(w,view->payload,b) ||
      !mesh_mgmt_crypto_equal_16(command_id,b->command_id) ||
      !mesh_mgmt_crypto_equal_16(view->request_id,b->correlation_id) ||
      !mesh_mgmt_crypto_equal_32(view->target_node_id,b->target_node_id) ||
      (kind==BINDING_RECORD && view->created_at_ms!=b->deadline_ms))
    return MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
  return MESH_CONTROL_DURABLE_OUTBOX_OK;
}

static int result_matches(const mesh_mgmt_execution_rpc_binding_v1_t *b,
    const mesh_mgmt_execution_result_v1_t *r) {
  return mesh_mgmt_crypto_equal_16(b->command_id,r->command_id) &&
      mesh_mgmt_crypto_equal_16(b->correlation_id,r->correlation_id) &&
      mesh_mgmt_crypto_equal_32(b->request_digest,r->request_digest) &&
      mesh_mgmt_crypto_equal_32(b->target_node_id,r->target_node_id) &&
      mesh_mgmt_execution_result_verify_v1(r,b->result_signer_public_key)==
          MESH_MGMT_EXECUTION_RESULT_OK;
}

static mesh_control_durable_outbox_result_t recover(inbox_impl *w,
    const uint8_t command_id[16],mesh_mgmt_execution_inbox_completion_v1_t *c) {
  mesh_control_durable_outbox_view_v1_t request_view,result_view;
  mesh_mgmt_execution_rpc_binding_v1_t b,received;
  mesh_control_durable_outbox_result_t rc=read_record(
      w,BINDING_RECORD,command_id,BINDING_SIZE,&request_view,&b);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  rc=read_record(w,RESULT_RECORD,command_id,RESULT_SIZE,&result_view,&received);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  if (memcmp(request_view.payload,result_view.payload,BINDING_SIZE)!=0 ||
      mesh_mgmt_execution_command_result_decode_v1(result_view.payload+BINDING_SIZE,
          MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1,&c->result)!=MESH_MGMT_EXECUTION_WIRE_OK ||
      !result_matches(&b,&c->result) || result_view.created_at_ms!=c->result.finished_at_ms)
    return MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
  if (mesh_mgmt_execution_ack_build_v1(&w->requester,&c->result,
          b.result_signer_public_key,w->private_key,c->ack)!=MESH_MGMT_EXECUTION_RESULT_OK)
    return MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED;
  c->ack_ready=1u;
  return MESH_CONTROL_DURABLE_OUTBOX_OK;
}

static mesh_control_durable_outbox_result_t accept(inbox_impl *w,
    const mesh_mgmt_execution_response_v1_t *response,
    mesh_mgmt_execution_inbox_completion_v1_t *c) {
  mesh_control_durable_outbox_view_v1_t view;
  mesh_mgmt_execution_rpc_binding_v1_t b;
  uint8_t bytes[RESULT_SIZE];
  size_t size=0u;
  if (response->kind!=MESH_MGMT_KIND_COMMAND_RESULT ||
      !mesh_mgmt_crypto_equal_32(response->target_node_id,w->requester.node_id))
    return MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED;
  mesh_control_durable_outbox_result_t rc=read_record(w,BINDING_RECORD,
      response->result.command_id,BINDING_SIZE,&view,&b);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  if (!mesh_mgmt_crypto_equal_32(response->origin_node_id,b.target_node_id) ||
      !result_matches(&b,&response->result))
    return MESH_CONTROL_DURABLE_OUTBOX_AUTH_FAILED;
  memcpy(bytes,view.payload,BINDING_SIZE);
  if (mesh_mgmt_execution_command_result_encode_v1(&response->result,
          bytes+BINDING_SIZE,MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1,&size)
          !=MESH_MGMT_EXECUTION_WIRE_OK ||
      size!=MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1)
    return MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
  rc=submit_record(w,RESULT_RECORD,&b,bytes,sizeof(bytes),response->result.finished_at_ms);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) return rc;
  /* ACK bytes are constructed from the committed view, not the input. */
  return recover(w,b.command_id,c);
}

/* The ledger contains only two fixed record sizes. Count registrations
 * exactly and reserve the second record for every admitted command.
 * Registering many pending commands must never exhaust RESULT capacity. */
static int registered_count(const inbox_impl *w,size_t *out_count) {
  const size_t count=w->ledger.count;
  const size_t bytes=w->ledger.retained_payload_bytes;
  if (count>w->ledger.config.entry_capacity || bytes<count*BINDING_SIZE)
    return 0;
  const size_t extra=bytes-count*BINDING_SIZE;
  const size_t delta=RESULT_SIZE-BINDING_SIZE;
  if (extra%delta!=0u || extra/delta>count/2u)
    return 0;
  *out_count=count-extra/delta;
  return *out_count<=w->ledger.config.entry_capacity/2u;
}
static mesh_control_durable_outbox_result_t register_binding(inbox_impl *w) {
  uint8_t bytes[BINDING_SIZE];
  size_t count=0u;
  mesh_control_durable_outbox_view_v1_t view;
  mesh_mgmt_execution_rpc_binding_v1_t existing;
  encode_binding(w,&w->binding,bytes);
  mesh_control_durable_outbox_result_t rc=read_record(w,BINDING_RECORD,
      w->binding.command_id,BINDING_SIZE,&view,&existing);
  if (rc==MESH_CONTROL_DURABLE_OUTBOX_OK)
    return memcmp(view.payload,bytes,sizeof(bytes))==0
        ? MESH_CONTROL_DURABLE_OUTBOX_OK : MESH_CONTROL_DURABLE_OUTBOX_CONFLICT;
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_NOT_FOUND) return rc;
  if (!registered_count(w,&count)) return MESH_CONTROL_DURABLE_OUTBOX_CORRUPT;
  if (count>=w->ledger.config.entry_capacity/2u)
    return MESH_CONTROL_DURABLE_OUTBOX_RESOURCE_EXHAUSTED;
  return submit_record(w,BINDING_RECORD,&w->binding,bytes,sizeof(bytes),
                       w->binding.deadline_ms);
}

static void run_job(void *arg) {
  inbox_impl *w=arg;
  mesh_mgmt_execution_inbox_completion_v1_t c={0};
  c.token=w->token;
  c.operation=w->operation;
  if (w->operation==MESH_MGMT_EXECUTION_INBOX_REGISTER) {
    c.store_result=register_binding(w);
  } else if (w->operation==MESH_MGMT_EXECUTION_INBOX_ACCEPT) {
    c.store_result=accept(w,&w->response,&c);
  } else {
    c.store_result=recover(w,w->command_id,&c);
  }
  if (c.store_result!=MESH_CONTROL_DURABLE_OUTBOX_OK) {
    c.ack_ready=0u;
    memset(c.ack,0,sizeof(c.ack));
    memset(&c.result,0,sizeof(c.result));
  }
  w->completion=c;
  atomic_store_explicit(&w->slot,SLOT_READY,memory_order_release);
}

mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_open_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,const mesh_mgmt_execution_inbox_config_v1_t *config) {
  uint8_t public_key[32],key_context[112];
  unsigned int key_size=0u;
  if (!inbox || inbox->impl || !config || !config->path || !config->command_capacity ||
      config->command_capacity>MESH_MGMT_EXECUTION_INBOX_MAX_COMMANDS ||
      !mesh_mgmt_execution_requester_valid_v1(&config->requester) ||
      !nonzero(config->authentication_key,32u) ||
      mesh_mgmt_crypto_equal_32(config->authentication_key,config->requester_private_key) ||
      mesh_mgmt_ed25519_public_from_private(config->requester_private_key,public_key)!=
          MESH_MGMT_CRYPTO_OK ||
      !mesh_mgmt_crypto_equal_32(public_key,config->requester.principal_key))
    return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  inbox_impl *w=calloc(1,sizeof(*w));
  if (!w) return MESH_MGMT_EXECUTION_INBOX_RESOURCE_EXHAUSTED;
  w->ledger.lock_file=SALTS_INVALID_FILE;
  mesh_control_durable_outbox_config_v1_t lc={0};
  lc.path=config->path;
  lc.entry_capacity=2u*config->command_capacity;
  lc.session_capacity=1u; /* no session or claim operations are exposed */
  lc.byte_capacity=config->command_capacity*(BINDING_SIZE+RESULT_SIZE);
  lc.max_payload_size=RESULT_SIZE;
  lc.max_claim_lease_ms=1u;
  lc.ack_retention_ms=1u;
  memcpy(key_context,domain,16u);
  memcpy(key_context+16u,config->requester.mesh_id,32u);
  memcpy(key_context+48u,config->requester.node_id,32u);
  memcpy(key_context+80u,config->requester.principal_key,32u);
  if (!HMAC(EVP_sha256(),config->authentication_key,32,key_context,sizeof(key_context),
            lc.authentication_key,&key_size) || key_size!=32u) {
    mesh_mgmt_crypto_wipe(lc.authentication_key,32u);
    free(w);
    return MESH_MGMT_EXECUTION_INBOX_STORE_FAILED;
  }
  mesh_control_durable_outbox_result_t rc=mesh_control_durable_outbox_open_v1(&w->ledger,&lc,NULL);
  mesh_mgmt_crypto_wipe(lc.authentication_key,32u);
  if (rc!=MESH_CONTROL_DURABLE_OUTBOX_OK) {
    free(w);
    return MESH_MGMT_EXECUTION_INBOX_STORE_FAILED;
  }
  size_t registrations;
  if (!registered_count(w,&registrations)) {
    mesh_control_durable_outbox_close_v1(&w->ledger);
    free(w);
    return MESH_MGMT_EXECUTION_INBOX_STORE_FAILED;
  }
  threadpool_config_t pc={0};
  pc.num_threads=1;
  pc.queue_capacity=1;
  w->pool=threadpool_create_with_config(&pc);
  if (!w->pool) {
    mesh_control_durable_outbox_close_v1(&w->ledger);
    free(w);
    return MESH_MGMT_EXECUTION_INBOX_RESOURCE_EXHAUSTED;
  }
  w->requester=config->requester;
  memcpy(w->private_key,config->requester_private_key,32u);
  atomic_init(&w->slot,SLOT_IDLE);
  w->accepting=1u;
  inbox->impl=w;
  return MESH_MGMT_EXECUTION_INBOX_OK;
}

static mesh_mgmt_execution_inbox_result_t ready(mesh_mgmt_execution_inbox_v1_t *inbox,
    uint64_t token) {
  if (!inbox || !inbox->impl || !token) return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  if (!inbox->impl->accepting) return MESH_MGMT_EXECUTION_INBOX_CLOSED;
  if (atomic_load_explicit(&inbox->impl->slot,memory_order_acquire)!=SLOT_IDLE)
    return MESH_MGMT_EXECUTION_INBOX_BUSY;
  return MESH_MGMT_EXECUTION_INBOX_OK;
}

static mesh_mgmt_execution_inbox_result_t enqueue(inbox_impl *w,
    uint64_t token,mesh_mgmt_execution_inbox_operation_t operation) {
  w->token=token;
  w->operation=operation;
  atomic_store_explicit(&w->slot,SLOT_RUNNING,memory_order_release);
  int rc=threadpool_try_submit(w->pool,run_job,w);
  if (rc==SALTS_OK) return MESH_MGMT_EXECUTION_INBOX_OK;
  atomic_store_explicit(&w->slot,SLOT_IDLE,memory_order_release);
  if (rc==SALTS_ENOBUFS) return MESH_MGMT_EXECUTION_INBOX_BUSY;
  if (rc==SALTS_ESHUTDOWN) return MESH_MGMT_EXECUTION_INBOX_CLOSED;
  return MESH_MGMT_EXECUTION_INBOX_RESOURCE_EXHAUSTED;
}

mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_register_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,
    const mesh_mgmt_execution_rpc_binding_v1_t *b,uint64_t now_ms) {
  if (!binding_valid(b) || !now_ms || b->deadline_ms<=now_ms)
    return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  mesh_mgmt_execution_inbox_result_t rc=ready(inbox,token);
  if (rc!=MESH_MGMT_EXECUTION_INBOX_OK) return rc;
  inbox->impl->binding=*b;
  return enqueue(inbox->impl,token,MESH_MGMT_EXECUTION_INBOX_REGISTER);
}
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_accept_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,
    const mesh_mgmt_execution_response_v1_t *response) {
  if (!response || response->kind!=MESH_MGMT_KIND_COMMAND_RESULT)
    return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  mesh_mgmt_execution_inbox_result_t rc=ready(inbox,token);
  if (rc!=MESH_MGMT_EXECUTION_INBOX_OK) return rc;
  inbox->impl->response=*response;
  return enqueue(inbox->impl,token,MESH_MGMT_EXECUTION_INBOX_ACCEPT);
}
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_recover_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,const uint8_t command_id[16]) {
  if (!command_id || !nonzero(command_id,16u)) return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  mesh_mgmt_execution_inbox_result_t rc=ready(inbox,token);
  if (rc!=MESH_MGMT_EXECUTION_INBOX_OK) return rc;
  memcpy(inbox->impl->command_id,command_id,16u);
  return enqueue(inbox->impl,token,MESH_MGMT_EXECUTION_INBOX_RECOVER);
}
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_take_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,mesh_mgmt_execution_inbox_completion_v1_t *c) {
  if (!inbox || !inbox->impl || !c) return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  inbox_impl *w=inbox->impl;
  if (atomic_load_explicit(&w->slot,memory_order_acquire)!=SLOT_READY)
    return MESH_MGMT_EXECUTION_INBOX_EMPTY;
  *c=w->completion;
  memset(&w->completion,0,sizeof(w->completion));
  atomic_store_explicit(&w->slot,SLOT_IDLE,memory_order_release);
  return MESH_MGMT_EXECUTION_INBOX_OK;
}
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_close_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox) {
  if (!inbox) return MESH_MGMT_EXECUTION_INBOX_INVALID_ARG;
  if (!inbox->impl) return MESH_MGMT_EXECUTION_INBOX_OK;
  inbox_impl *w=inbox->impl;
  w->accepting=0u;
  if (threadpool_shutdown_with_policy(w->pool,SALTS_THREADPOOL_SHUTDOWN_DRAIN)!=SALTS_OK ||
      threadpool_wait_status(w->pool)!=SALTS_OK)
    return MESH_MGMT_EXECUTION_INBOX_STORE_FAILED;
  if (atomic_load_explicit(&w->slot,memory_order_acquire)!=SLOT_IDLE)
    return MESH_MGMT_EXECUTION_INBOX_BUSY;
  threadpool_destroy(w->pool);
  mesh_control_durable_outbox_close_v1(&w->ledger);
  mesh_mgmt_crypto_wipe(w,sizeof(*w));
  free(w);
  inbox->impl=NULL;
  return MESH_MGMT_EXECUTION_INBOX_OK;
}
