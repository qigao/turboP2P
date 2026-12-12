#ifndef MESH_PRODUCT_CONTROLLER_STORE_H
#define MESH_PRODUCT_CONTROLLER_STORE_H

#include "mesh_control_primitives.h"
#include "mesh_control_observation.h"
#include "mesh_control_status.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  MESH_PRODUCT_STORE_ID_CAPACITY_V1 = 129,
  MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1 = 37,
  MESH_PRODUCT_STORE_CERTIFICATE_CAPACITY_V1 = 72
};

typedef enum {
  MESH_PRODUCT_STORE_OK = 0,
  MESH_PRODUCT_STORE_INVALID_ARG = -1,
  MESH_PRODUCT_STORE_INVALID_STATE = -2,
  MESH_PRODUCT_STORE_CONFLICT = -3,
  MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED = -4,
  MESH_PRODUCT_STORE_IO = -5,
  MESH_PRODUCT_STORE_CORRUPT = -6,
  MESH_PRODUCT_STORE_NOT_FOUND = -7,
  MESH_PRODUCT_STORE_FENCED = -8,
  MESH_PRODUCT_STORE_UNKNOWN_COMMIT = -9,
  MESH_PRODUCT_STORE_NO_EVENT = -10
} mesh_product_store_result_v1_t;

typedef struct {
  const char *path;
  size_t max_document_bytes;
  size_t max_job_bytes;
  size_t max_event_bytes;
  size_t max_resources;
  size_t max_operations;
  size_t max_events;
  size_t max_audit_entries;
  size_t max_jobs;
  size_t max_deliveries;
  size_t max_prepared_delivery_bytes;
  size_t max_database_bytes;
  uint32_t busy_timeout_ms;
  uint64_t max_job_lease_ms;
} mesh_product_controller_store_config_v1_t;

typedef struct {
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  mesh_control_resource_kind_v1_t resource_kind;
  mesh_control_desired_action_v1_t action;
  mesh_control_operation_state_v1_t state;
  uint64_t generation;
  uint64_t sequence;
  uint64_t cursor;
  uint64_t created_at_ms;
  uint64_t updated_at_ms;
  uint8_t cancel_requested;
  uint8_t terminal;
  uint8_t replayed;
} mesh_product_operation_view_v1_t;

typedef struct {
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  mesh_control_resource_kind_v1_t resource_kind;
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint64_t generation;
  uint64_t updated_at_ms;
  size_t document_size;
  uint8_t deleted;
} mesh_product_resource_view_v1_t;

/**
 * Called synchronously inside the SQLite write transaction after the final
 * per-target sequence is reserved. output is caller-owned bounded storage.
 * The callback must not call back into this store or retain output.
 */
typedef mesh_product_store_result_v1_t (*mesh_product_store_build_job_fn)(
    void *context, uint64_t sequence, uint64_t previous_generation, uint8_t *output,
    size_t output_capacity, size_t *out_size);

typedef struct {
  const char *mesh;
  const char *request_id;
  const char *operation_id;
  const char *actor_certificate_sha256;
  mesh_control_resource_kind_v1_t resource_kind;
  mesh_control_desired_action_v1_t action;
  const char *resource_id;
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t generation;
  const uint8_t *document;
  size_t document_size;
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint64_t created_at_ms;
  mesh_product_store_build_job_fn build_job;
  void *build_job_context;
} mesh_product_store_mutation_v1_t;

typedef struct {
  const char *mesh;
  const char *request_id;
  const char *operation_id;
  const char *actor_certificate_sha256;
  uint64_t created_at_ms;
} mesh_product_store_cancel_v1_t;

typedef struct {
  uint64_t job_id;
  uint64_t sequence;
  uint64_t lease_generation;
  uint64_t lease_expires_at_ms;
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  size_t payload_size;
} mesh_product_job_view_v1_t;

typedef enum {
  MESH_PRODUCT_DELIVERY_PREPARED_V2 = 1,
  MESH_PRODUCT_DELIVERY_OUTBOX_DURABLE_V2 = 2,
  MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2 = 3,
  MESH_PRODUCT_DELIVERY_EXPIRED_V2 = 4,
  MESH_PRODUCT_DELIVERY_FAILED_V2 = 5
} mesh_product_delivery_state_v2_t;

typedef struct {
  uint64_t job_id;
  uint64_t lease_generation;
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  const uint8_t *signed_frame;
  size_t signed_frame_size;
  uint64_t issued_at_ms;
  uint64_t expires_at_ms;
  uint64_t created_at_ms;
} mesh_product_store_prepare_delivery_v2_t;

typedef struct {
  uint64_t delivery_id;
  uint64_t job_id;
  uint64_t attempt;
  uint64_t sequence;
  uint64_t issued_at_ms;
  uint64_t expires_at_ms;
  uint64_t created_at_ms;
  uint64_t updated_at_ms;
  uint64_t receipt_durable_through_index;
  uint64_t receipt_state_generation;
  uint64_t receipt_checkpoint_base_index;
  uint64_t receipt_at_ms;
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t signed_frame_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t receipt_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t signed_frame_size;
  mesh_product_delivery_state_v2_t state;
} mesh_product_delivery_view_v2_t;

typedef struct {
  uint8_t authenticated_node_id[MESH_CONTROL_NODE_ID_SIZE];
  mesh_control_receipt_v1_t receipt;
  uint64_t received_at_ms;
} mesh_product_store_apply_receipt_v2_t;

typedef struct {
  uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t provider_id[MESH_CONTROL_DIGEST_SIZE];
  uint16_t runtime;
  uint16_t availability;
  uint32_t capabilities;
  uint64_t generation;
  uint64_t observed_at_ms;
} mesh_product_provider_observation_view_v3_t;

typedef struct {
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t resource_digest[MESH_CONTROL_DIGEST_SIZE];
  mesh_control_resource_kind_v1_t resource_kind;
  mesh_control_desired_action_v1_t action;
  mesh_control_operation_state_v1_t state;
  uint64_t generation;
  uint64_t observation_generation;
  uint64_t observed_at_ms;
} mesh_product_terminal_observation_view_v3_t;

typedef struct {
  uint8_t authenticated_node_id[MESH_CONTROL_NODE_ID_SIZE];
  mesh_control_observation_v1_t observation;
  uint64_t received_at_ms;
} mesh_product_store_apply_observation_v3_t;

/** Synchronous single-owner store; calls may block and must run off Iris I/O. */
typedef struct {
  mesh_product_controller_store_config_v1_t config;
  void *database;
  uint8_t initialized;
} mesh_product_controller_store_v1_t;

mesh_product_store_result_v1_t
mesh_product_controller_store_open_v1(mesh_product_controller_store_v1_t *store,
                                      const mesh_product_controller_store_config_v1_t *config);

void mesh_product_controller_store_close_v1(mesh_product_controller_store_v1_t *store);

/**
 * Atomically commits desired state, operation/event/audit, sequence and job.
 * Reusing request_id with the same canonical mutation returns the original
 * operation with replayed=1; conflicting reuse is rejected.
 */
mesh_product_store_result_v1_t
mesh_product_controller_store_commit_v1(mesh_product_controller_store_v1_t *store,
                                        const mesh_product_store_mutation_v1_t *mutation,
                                        mesh_product_operation_view_v1_t *out_operation);

/**
 * Atomically cancels an ACCEPTED operation before its job is claimed. V1
 * fails with CONFLICT once execution started; it never pretends a running
 * remote side effect was interrupted without an agent acknowledgement.
 */
mesh_product_store_result_v1_t
mesh_product_controller_store_cancel_v1(mesh_product_controller_store_v1_t *store,
                                        const mesh_product_store_cancel_v1_t *cancel,
                                        mesh_product_operation_view_v1_t *out_operation);

mesh_product_store_result_v1_t
mesh_product_controller_store_get_operation_v1(mesh_product_controller_store_v1_t *store,
                                               const char *mesh, const char *operation_id,
                                               mesh_product_operation_view_v1_t *out_operation);

mesh_product_store_result_v1_t
mesh_product_controller_store_get_request_v1(mesh_product_controller_store_v1_t *store,
                                             const char *mesh, const char *request_id,
                                             mesh_product_operation_view_v1_t *out_operation);

/** Returns at most limit newest operations into caller-owned bounded storage. */
mesh_product_store_result_v1_t mesh_product_controller_store_list_operations_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, uint32_t limit,
    mesh_product_operation_view_v1_t *operations, size_t operation_capacity, size_t *out_count);

/** Copies the current canonical desired document into caller-owned storage. */
mesh_product_store_result_v1_t mesh_product_controller_store_get_resource_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    mesh_control_resource_kind_v1_t resource_kind, const char *resource_id, uint8_t *document,
    size_t document_capacity, mesh_product_resource_view_v1_t *out_resource);

/** Returns at most limit resource metadata rows in stable identity order. */
mesh_product_store_result_v1_t mesh_product_controller_store_list_resources_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    mesh_control_resource_kind_v1_t resource_kind, uint32_t limit,
    mesh_product_resource_view_v1_t *resources, size_t resource_capacity, size_t *out_count);

mesh_product_store_result_v1_t mesh_product_controller_store_append_event_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, const char *operation_id,
    mesh_control_operation_state_v1_t state, const char *event_json, size_t event_json_size,
    uint64_t created_at_ms, mesh_product_operation_view_v1_t *out_operation);

mesh_product_store_result_v1_t mesh_product_controller_store_watch_event_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, const char *operation_id,
    uint64_t after_cursor, char *output, size_t output_capacity, size_t *out_size,
    uint64_t *out_cursor, uint8_t *out_terminal);

/** Claims the oldest pending or expired job and copies its payload. */
mesh_product_store_result_v1_t mesh_product_controller_store_claim_job_v1(
    mesh_product_controller_store_v1_t *store, uint64_t now_ms, uint64_t lease_ms, uint8_t *payload,
    size_t payload_capacity, mesh_product_job_view_v1_t *out_job);

mesh_product_store_result_v1_t
mesh_product_controller_store_complete_job_v1(mesh_product_controller_store_v1_t *store,
                                              uint64_t job_id, uint64_t lease_generation,
                                              uint64_t completed_at_ms);

/** Extends only the caller's still-live claim; stale owners are fenced. */
mesh_product_store_result_v1_t mesh_product_controller_store_renew_job_v1(
    mesh_product_controller_store_v1_t *store, uint64_t job_id, uint64_t lease_generation,
    uint64_t now_ms, uint64_t lease_ms, uint64_t *out_lease_expires_at_ms);

mesh_product_store_result_v1_t
mesh_product_controller_store_release_job_v1(mesh_product_controller_store_v1_t *store,
                                             uint64_t job_id, uint64_t lease_generation);

/** Releases a claimed job back to PENDING, deferred until not_before_ms. */
mesh_product_store_result_v1_t
mesh_product_controller_store_release_job_after_v1(mesh_product_controller_store_v1_t *store,
                                                   uint64_t job_id, uint64_t lease_generation,
                                                   uint64_t not_before_ms);

/**
 * V2 delivery barrier. The exact verified signed frame is committed before
 * durable-outbox submission. Repeating the identical message is idempotent;
 * any changed binding or bytes conflict.
 */
mesh_product_store_result_v1_t mesh_product_controller_store_prepare_delivery_v2(
    mesh_product_controller_store_v1_t *store,
    const mesh_product_store_prepare_delivery_v2_t *prepare,
    mesh_product_delivery_view_v2_t *out_delivery);

/** Copies a PREPARED frame for exact crash recovery replay. */
mesh_product_store_result_v1_t mesh_product_controller_store_get_delivery_frame_v2(
    mesh_product_controller_store_v1_t *store, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    uint8_t *output, size_t output_capacity, size_t *out_size,
    mesh_product_delivery_view_v2_t *out_delivery);

/** Finds the one PREPARED delivery for a reclaimed job and returns exact bytes. */
mesh_product_store_result_v1_t mesh_product_controller_store_get_job_delivery_frame_v2(
    mesh_product_controller_store_v1_t *store, uint64_t job_id, uint8_t *output,
    size_t output_capacity, size_t *out_size,
    mesh_product_delivery_view_v2_t *out_delivery);

/**
 * Atomically retires an expired PREPARED frame and releases the fenced job.
 * The transition is allowed only at or after the signed frame expiry. Repeating
 * the same message/digest after an unknown commit is idempotent.
 */
mesh_product_store_result_v1_t mesh_product_controller_store_expire_delivery_v2(
    mesh_product_controller_store_v1_t *store,
    const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    const uint8_t signed_frame_digest[MESH_CONTROL_DIGEST_SIZE],
    uint64_t job_lease_generation, uint64_t expired_at_ms,
    mesh_product_delivery_view_v2_t *out_delivery);

/** Atomically marks outbox durability, completes the claimed job and clears frame bytes. */
mesh_product_store_result_v1_t mesh_product_controller_store_mark_delivery_outbox_durable_v2(
    mesh_product_controller_store_v1_t *store, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    const uint8_t signed_frame_digest[MESH_CONTROL_DIGEST_SIZE], uint64_t job_lease_generation,
    uint64_t completed_at_ms, mesh_product_delivery_view_v2_t *out_delivery);

/** Strictly binds one authenticated canonical agent receipt to its delivery. */
mesh_product_store_result_v1_t mesh_product_controller_store_apply_receipt_v2(
    mesh_product_controller_store_v1_t *store, const mesh_product_store_apply_receipt_v2_t *apply,
    mesh_product_delivery_view_v2_t *out_delivery, mesh_product_operation_view_v1_t *out_operation);

/**
 * V3 observation transaction. Provider generations may only advance for the
 * authenticated node. A terminal result must bind to one RECEIPT_DURABLE V2
 * delivery and atomically advances the Product operation and SSE cursor.
 */
mesh_product_store_result_v1_t mesh_product_controller_store_apply_observation_v3(
    mesh_product_controller_store_v1_t *store,
    const mesh_product_store_apply_observation_v3_t *apply,
    mesh_product_terminal_observation_view_v3_t *out_terminal,
    mesh_product_operation_view_v1_t *out_operation);

/** Returns the authoritative providers observed on managed nodes in mesh. */
mesh_product_store_result_v1_t mesh_product_controller_store_list_providers_v3(
    mesh_product_controller_store_v1_t *store, const char *mesh, uint32_t limit,
    mesh_product_provider_observation_view_v3_t *providers,
    size_t provider_capacity, size_t *out_count);

/** Latest terminal observation for the named Function desired resource. */
mesh_product_store_result_v1_t mesh_product_controller_store_get_function_status_v3(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    const char *resource_id,
    mesh_product_terminal_observation_view_v3_t *out_terminal);

#ifdef __cplusplus
}
#endif

#endif
