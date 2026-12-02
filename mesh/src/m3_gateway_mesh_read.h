#ifndef M3_GATEWAY_MESH_READ_H
#define M3_GATEWAY_MESH_READ_H

#include "m3_object_transfer.h"
#include <threads/threads.h>

#ifdef __cplusplus
extern "C" {
#endif

#define M3_GATEWAY_READ_NAME_MAX 1023u

typedef struct {
    m3_object_transfer_result_t result;
    m3_namespace_lookup_result_t lookup_result;
    m3_chunk_store_result_t storage_result;
    m3_object_snapshot_result_t snapshot_result;
    m3_object_snapshot_v1_t snapshot;
} m3_gateway_read_result_v1_t;

typedef struct {
    m3_chunk_cid_v1_t expected;
    uint8_t *bytes;
} m3_gateway_put_body_v1_t;

typedef enum {
    M3_GATEWAY_MESH_READ_EMPTY = 0,
    M3_GATEWAY_MESH_READ_QUEUED,
    M3_GATEWAY_MESH_READ_CLAIMED,
    M3_GATEWAY_MESH_READ_ABANDONED,
    M3_GATEWAY_MESH_READ_REPLIED
} m3_gateway_mesh_read_state_t;

/* One slot shared by one CHttp worker and the original Mesh owner. Only the
 * Mesh owner calls the lifecycle, claim, cancellation and completion APIs.
 * State, names and reply are protected by the mutex. Keep the address stable. */
typedef struct {
    sync_thread_affine_state owner;
    sync_mutex_t mutex;
    sync_cond_t changed;
    uint64_t owner_generation, generation, deadline_ms;
    size_t max_bytes;
    m3_namespace_lookup_request_v1_t name;
    uint8_t names[M3_GATEWAY_READ_NAME_MAX];
    m3_gateway_read_result_v1_t reply;
    m3_gateway_put_body_v1_t put;
    unsigned put_status;
    bool is_put;
    m3_gateway_mesh_read_state_t state;
    bool sealed;
} m3_gateway_mesh_read_v1_t;

typedef struct {
    const m3_gateway_mesh_read_v1_t *handoff;
    uint64_t owner_generation, generation;
} m3_gateway_mesh_read_ticket_v1_t;

typedef struct {
    m3_gateway_mesh_read_ticket_v1_t ticket;
    m3_namespace_lookup_request_v1_t name;
    uint64_t deadline_ms;
    size_t max_bytes;
} m3_gateway_mesh_read_work_v1_t;

/* Start and seal on the Mesh owner. Use a fresh nonzero owner generation
 * when reinitializing this address. Destroy requires seal, a drained slot,
 * and a joined/stopped HTTP worker. */
int m3_gateway_mesh_read_init_v1(m3_gateway_mesh_read_v1_t *handoff,uint64_t owner_generation);
int m3_gateway_mesh_read_seal_v1(m3_gateway_mesh_read_v1_t *handoff);
int m3_gateway_mesh_read_destroy_v1(m3_gateway_mesh_read_v1_t *handoff);

/* Worker-only. Copies the validated name and waits within the original
 * monotonic deadline. Success moves the reply to out. Timeout or seal can
 * detach the waiter while the original claimed work still owns the slot. */
int m3_gateway_mesh_read_wait_v1(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    m3_gateway_read_result_v1_t *out);

/* SALTS_ENOENT means no queued read. On success the claimed name is borrowed
 * through completion. Use name, max_bytes and deadline_ms to start the
 * original-owner named read. Check cancellation before admitting more work. */
int m3_gateway_mesh_read_claim_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out);
int m3_gateway_mesh_read_cancel_requested_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,bool *out);

/* Complete once after the original read and child have drained and released
 * their borrows. Success moves the reply. SALTS_ECANCELED retires a detached
 * claim and leaves the reply with the Mesh owner. A stale ticket has no effect. */
int m3_gateway_mesh_read_complete_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,m3_gateway_read_result_v1_t *reply);

/* PUT shares the GET slot and generation fence. The worker copies a bounded
 * body into the slot. A successful PUT claim moves it to the original owner,
 * which frees body->bytes after preparing the object. Completion supplies the
 * HTTP status. A timed-out proposal may still commit in Raft. */
int m3_gateway_mesh_put_wait_v1(m3_gateway_mesh_read_v1_t *handoff,
    const m3_namespace_lookup_request_v1_t *name,size_t max_bytes,uint64_t deadline_ms,
    const m3_chunk_cid_v1_t *expected,const uint8_t *bytes,unsigned *out_status);
int m3_gateway_mesh_put_claim_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_work_v1_t *out,m3_gateway_put_body_v1_t *body);
int m3_gateway_mesh_put_complete_v1(m3_gateway_mesh_read_v1_t *handoff,
    m3_gateway_mesh_read_ticket_v1_t ticket,unsigned http_status);

#ifdef __cplusplus
}
#endif
#endif
