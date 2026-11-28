#ifndef MESH_MGMT_EXECUTION_ACK_DELIVERY_H
#define MESH_MGMT_EXECUTION_ACK_DELIVERY_H

#include "mesh_mgmt_agent_runtime.h"
#include "mesh_mgmt_execution_inbox.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  MESH_MGMT_ACK_DELIVERY_OK = 0,
  MESH_MGMT_ACK_DELIVERY_INVALID_ARG = -1,
  MESH_MGMT_ACK_DELIVERY_BUSY = -2,
  MESH_MGMT_ACK_DELIVERY_EMPTY = -3,
  MESH_MGMT_ACK_DELIVERY_AUTH_FAILED = -4,
  MESH_MGMT_ACK_DELIVERY_ADMISSION_FAILED = -5
} mesh_mgmt_ack_delivery_result_t;

typedef enum {
  MESH_MGMT_ACK_DELIVERY_IDLE = 0,
  MESH_MGMT_ACK_DELIVERY_READY,
  MESH_MGMT_ACK_DELIVERY_IN_FLIGHT,
  MESH_MGMT_ACK_DELIVERY_TERMINAL,
  MESH_MGMT_ACK_DELIVERY_REJECTED
} mesh_mgmt_ack_delivery_state_t;

typedef struct {
  uint64_t inbox_token;
  uint8_t command_id[16];
  uint8_t request_digest[32];
  uint8_t executor_node_id[32];
  uint64_t ticket;
  mesh_mgmt_agent_runtime_result_t admission;
  int native_status; /* meaningful ONLY for admitted native terminal */
  uint8_t admitted;
} mesh_mgmt_ack_delivery_completion_v1_t;

/* One address-stable, caller-owned attempt. Initialize to zero. All methods
 * and the terminal callback belong to the same network owner. No scheduler,
 * automatic retransmit, disk access, or remote ACK-of-ACK is implied. A
 * new attempt requires another explicit prepare from a durable Inbox result.
 * Never copy or destroy this object before taking its terminal. */
typedef struct {
  const void *owner;
  mesh_mgmt_execution_requester_v1_t requester;
  uint8_t payload[MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1];
  mesh_mgmt_ack_delivery_completion_v1_t completion;
  mesh_mgmt_ack_delivery_state_t state;
} mesh_mgmt_ack_delivery_v1_t;

mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_prepare_v1(
    mesh_mgmt_ack_delivery_v1_t *delivery,
    const mesh_mgmt_execution_inbox_completion_v1_t *completed,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const uint8_t trusted_executor_key[32]);

/* Fresh envelope via the unique current authenticated session. Return OK
 * means admitted, not delivered. Rejected admission retains a completion
 * which must be taken before explicitly recovering/retrying the receipt. */
mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_try_send_v1(
    mesh_mgmt_ack_delivery_v1_t *delivery,mesh_mgmt_agent_runtime_v1_t *runtime);

/* Take exactly one local terminal or rejected admission. Success releases
 * only volatile attempt storage; the durable Inbox is unchanged, including
 * when the native write reports P2P_OK. Neither is remote durable evidence. */
mesh_mgmt_ack_delivery_result_t mesh_mgmt_ack_delivery_try_take_v1(
    mesh_mgmt_ack_delivery_v1_t *delivery,
    mesh_mgmt_ack_delivery_completion_v1_t *completion);

#ifdef __cplusplus
}
#endif
#endif
