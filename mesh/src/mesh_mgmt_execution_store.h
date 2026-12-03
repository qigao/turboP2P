#ifndef TURBO_P2P_MESH_MGMT_EXECUTION_STORE_H
#define TURBO_P2P_MESH_MGMT_EXECUTION_STORE_H

#include "mesh_mgmt_execution.h"
#include "mesh_mgmt_execution_ack.h"
#include <file/fs.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MGMT_EXECUTION_STORE_VERSION 4u
#define MESH_MGMT_EXECUTION_STORE_PATH_MAX 4096u
#define MESH_MGMT_EXECUTION_TOMBSTONE_MAX 16384u

typedef enum {
  MESH_MGMT_EXECUTION_STORE_OK = 0,
  MESH_MGMT_EXECUTION_STORE_INVALID_ARG = -1,
  MESH_MGMT_EXECUTION_STORE_IO = -2,
  MESH_MGMT_EXECUTION_STORE_LOCKED = -3,
  MESH_MGMT_EXECUTION_STORE_CORRUPT = -4,
  MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED = -5,
  MESH_MGMT_EXECUTION_STORE_CONFLICT = -6,
  MESH_MGMT_EXECUTION_STORE_NOT_FOUND = -7,
  MESH_MGMT_EXECUTION_STORE_INVALID_STATE = -8,
  MESH_MGMT_EXECUTION_STORE_COMMIT_UNKNOWN = -9,
  MESH_MGMT_EXECUTION_STORE_RETIRED = -10,
} mesh_mgmt_execution_store_result_t;

typedef struct {
  mesh_mgmt_execution_result_v1_t result;
  mesh_mgmt_execution_requester_v1_t requester;
  uint8_t receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  uint8_t occupied, requester_bound, acknowledged;
} mesh_mgmt_execution_stored_result_v1_t;

typedef struct {
  mesh_mgmt_execution_journal_entry_v1_t entry;
  uint8_t receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  uint8_t executor_key[32];
} mesh_mgmt_execution_tombstone_v1_t;

/**
 * Single-writer durable command journal. Calls are synchronous and must not be
 * made from the Mesh/MMP event loop. One owner must serialize all access.
 * An ambiguous publication fences all reads and writes until close/reopen.
 */
typedef struct {
  mesh_mgmt_execution_journal_v1_t journal;
  mesh_mgmt_execution_journal_entry_v1_t *rollback_entries;
  mesh_mgmt_execution_stored_result_v1_t *results;
  mesh_mgmt_execution_stored_result_v1_t *rollback_results;
  /* Dense, command-ID-sorted permanent replay index. Independent budget. */
  mesh_mgmt_execution_tombstone_v1_t *tombstones;
  size_t tombstone_count, tombstone_capacity;
  char path[MESH_MGMT_EXECUTION_STORE_PATH_MAX];
  char temp_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 5u];
  char lock_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 6u];
  file_t lock_file;
  uint8_t open;
  uint8_t faulted;
} mesh_mgmt_execution_store_v1_t;

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_open_v1(
    mesh_mgmt_execution_store_v1_t *store, const char *path,
    size_t active_capacity, size_t tombstone_capacity, size_t *out_recovered);

void mesh_mgmt_execution_store_close_v1(
    mesh_mgmt_execution_store_v1_t *store);

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_submit_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    const uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE],
    mesh_mgmt_execution_journal_entry_v1_t *out_entry);

/* Network commands atomically bind the original requester before execution.
 * A different identity or an unbound local command cannot reuse this ID. */
mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_submit_bound_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[16], const uint8_t request_digest[32],
    const mesh_mgmt_execution_requester_v1_t *requester,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry);

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_commit_ack_v1(
    mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    const uint8_t expected_executor_key[32], const uint8_t *receipt, size_t size);
mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_ack_v1(
    const mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    uint8_t output[MESH_MGMT_EXECUTION_ACK_SIZE_V1]);

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_journal_entry_v1_t *out_entry);

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_transition_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_state_t next_state, int32_t result_code,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry);

/**
 * Atomically persist a terminal journal transition and its self-verifying
 * signed rich result. Repeating the exact same result is idempotent.
 */
mesh_mgmt_execution_store_result_t
mesh_mgmt_execution_store_commit_result_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const mesh_mgmt_execution_result_v1_t *result,
    mesh_mgmt_execution_journal_entry_v1_t *out_entry);

mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_get_result_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    mesh_mgmt_execution_result_v1_t *out_result);

/* Read-only artifact export authorization on the serialized Store owner.
 * requester MUST come from the authenticated current session, not a payload.
 * result is the exact signed RESULT supplied by that requester. The executor
 * key is trusted local configuration. Match the original durable identity
 * and exact result (live record or its permanent ACK tombstone). No journal
 * mutation, new grant, or execution. Network callers must not expose
 * record existence to unauthorized peers. */
mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_authorize_artifact_v1(
    const mesh_mgmt_execution_store_v1_t *store,
    const mesh_mgmt_execution_requester_v1_t *requester,
    const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32]);

/**
 * Explicit single-owner/offline maintenance. A terminal network command may
 * shed its full RESULT only after the exact signed ACK is durably committed.
 * Keep command/digest/requester and the original signed receipt forever
 * (until a future independently qualified namespace retention policy).
 * Repeating retirement or the identical ACK is idempotent. Frees one active
 * slot, consumes one tombstone slot, and never evicts historical identity.
 * The store directory is trusted; checksum is not rollback/tamper protection.
 */
mesh_mgmt_execution_store_result_t mesh_mgmt_execution_store_compact_acked_v1(
    mesh_mgmt_execution_store_v1_t *store, const uint8_t command_id[16],
    const uint8_t expected_executor_key[32]);

/**
 * Removes one terminal command after its outcome has been committed to the
 * owning control-plane WAL. Non-terminal and network-bound commands are
 * never removable here: even ACKed network commands need a dedupe retention
 * policy/tombstone before safe retirement.
 */
mesh_mgmt_execution_store_result_t
mesh_mgmt_execution_store_forget_terminal_v1(
    mesh_mgmt_execution_store_v1_t *store,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
