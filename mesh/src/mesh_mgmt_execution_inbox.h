#ifndef MESH_MGMT_EXECUTION_INBOX_H
#define MESH_MGMT_EXECUTION_INBOX_H

#include "mesh_mgmt_execution_ack.h"
#include "mesh_mgmt_execution_rpc_registry.h"
#include "mesh_control_durable_outbox.h"
#include <threads/thread_pool.h>
#include <stdatomic.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MGMT_EXECUTION_INBOX_MAX_COMMANDS 2048u

typedef enum {
  MESH_MGMT_EXECUTION_INBOX_OK = 0,
  MESH_MGMT_EXECUTION_INBOX_INVALID_ARG = -1,
  MESH_MGMT_EXECUTION_INBOX_BUSY = -2,
  MESH_MGMT_EXECUTION_INBOX_EMPTY = -3,
  MESH_MGMT_EXECUTION_INBOX_CLOSED = -4,
  MESH_MGMT_EXECUTION_INBOX_STORE_FAILED = -5,
  MESH_MGMT_EXECUTION_INBOX_RESOURCE_EXHAUSTED = -6
} mesh_mgmt_execution_inbox_result_t;

typedef enum {
  MESH_MGMT_EXECUTION_INBOX_REGISTER = 1,
  MESH_MGMT_EXECUTION_INBOX_ACCEPT = 2,
  MESH_MGMT_EXECUTION_INBOX_RECOVER = 3
} mesh_mgmt_execution_inbox_operation_t;

typedef struct {
  const char *path;
  size_t command_capacity;
  mesh_mgmt_execution_requester_v1_t requester;
  uint8_t requester_private_key[32];
  /* Independent local secret, not the management signing seed. */
  uint8_t authentication_key[32];
} mesh_mgmt_execution_inbox_config_v1_t;

typedef struct {
  uint64_t token;
  mesh_mgmt_execution_inbox_operation_t operation;
  mesh_control_durable_outbox_result_t store_result;
  uint8_t ack_ready;
  mesh_mgmt_execution_result_v1_t result;
  uint8_t ack[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
} mesh_mgmt_execution_inbox_completion_v1_t;

struct mesh_mgmt_execution_inbox_impl_v1;
typedef struct {
  struct mesh_mgmt_execution_inbox_impl_v1 *impl;
} mesh_mgmt_execution_inbox_v1_t;

/* Management/setup thread only; open validates the identity-bound authenticated
 * ledger and acquires its exclusive writer lease. Caller initializes to zero. */
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_open_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,
    const mesh_mgmt_execution_inbox_config_v1_t *config);

/* One owner, one copied operation, one retained completion. REGISTER must
 * complete successfully BEFORE a request is sent. Binding is resolved from
 * the trusted local request and signer configuration, not from a RESULT. */
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_register_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,
    const mesh_mgmt_execution_rpc_binding_v1_t *binding,uint64_t now_ms);

/* Only accept an owned response from the authenticated MMP event consumer.
 * RESULT must match the previously durable binding and independently trusted
 * signer. The worker publishes ACK bytes ONLY after durable RESULT commit. */
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_accept_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,
    const mesh_mgmt_execution_response_v1_t *response);

/* Recover an already committed RESULT and its deterministic signed ACK;
 * this never sends a request or runs a guest, including after deadline. */
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_recover_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,uint64_t token,const uint8_t command_id[16]);

mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_try_take_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox,
    mesh_mgmt_execution_inbox_completion_v1_t *completion);

/* Stops admission and joins worker (management thread only). A retained
 * completion must be taken before close can release the owner. */
mesh_mgmt_execution_inbox_result_t mesh_mgmt_execution_inbox_close_v1(
    mesh_mgmt_execution_inbox_v1_t *inbox);

#ifdef __cplusplus
}
#endif
#endif
