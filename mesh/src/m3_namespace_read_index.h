#ifndef M3_NAMESPACE_READ_INDEX_H
#define M3_NAMESPACE_READ_INDEX_H

#include "m3_namespace_local_store.h"

#ifdef __cplusplus
extern "C" {
#endif

#define M3_NAMESPACE_READ_INDEX_MAX_PENDING 1024u

/* A trusted ReadIndex provider receives only this scalar. Submission runs
 * on the namespace owner and must not reenter the adapter. */
typedef m3_namespace_lookup_result_t (*m3_namespace_read_index_submit_fn)(
    void *context, uint64_t request_id);

typedef struct m3_namespace_read_index_slot_s m3_namespace_read_index_slot_t;

/* One serialized namespace owner, also used for submission and completion.
 * Zero-initialize before init. Keep its address and store stable until close.
 * A provider that can still deliver a retired ID requires a fresh generation
 * on each new owner. Request IDs never roll over within a generation. */
typedef struct {
  m3_namespace_local_store_v1_t *store;
  m3_namespace_read_index_slot_t *slots;
  size_t capacity;
  m3_namespace_read_index_submit_fn submit;
  void *submit_context;
  uint32_t generation, sequence;
  uint8_t busy, closing;
} m3_namespace_read_index_v1_t;

int m3_namespace_read_index_init_v1(m3_namespace_read_index_v1_t *owner,
    m3_namespace_local_store_v1_t *store, size_t capacity, uint32_t generation,
    m3_namespace_read_index_submit_fn submit, void *submit_context);

/* The returned lookup adapter borrows this open owner through close. */
m3_namespace_lookup_adapter_v1_t
m3_namespace_read_index_adapter_v1(m3_namespace_read_index_v1_t *owner);

/* Complete an exact request using a trusted provider result. A successful
 * provider result is still subject to the deadline and applied-index fence.
 * ENOENT means the ID is absent or retired. No callback is invoked for it. */
int m3_namespace_read_index_complete_v1(m3_namespace_read_index_v1_t *owner,
    uint64_t request_id, uint64_t read_index);

/* Retire expired requests on the owner tick. Completion callbacks may enqueue
 * further requests while admission is open. Progress and close return EBUSY
 * inside a completion callback. */
int m3_namespace_read_index_expire_v1(m3_namespace_read_index_v1_t *owner,
    size_t *out_completed);

/* Settle retained IDs through last_id as UNAVAILABLE once the provider has
 * delivered or can no longer deliver their confirmations. Supply an ID issued
 * by this owner, or zero to expire deadlines only. An elapsed deadline still
 * yields TIMEOUT. */
int m3_namespace_read_index_retire_through_v1(m3_namespace_read_index_v1_t *owner,
    uint64_t last_id, size_t *out_completed);

/* Close admission, complete retained callbacks with UNAVAILABLE and release
 * the slots. The provider's copied scalar IDs require no application storage. */
int m3_namespace_read_index_close_v1(m3_namespace_read_index_v1_t *owner);

#ifdef __cplusplus
}
#endif

#endif
