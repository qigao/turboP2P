#ifndef M3_GATEWAY_CHTTP_PULL_H
#define M3_GATEWAY_CHTTP_PULL_H

#include "m3_gateway_chttp.h"
#include "m3_object_named_read.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    mesh_service_claim_v1_t data_claim;
    m3_chunk_pull_request_v1_t request;
    mesh_stream_mgmt_ticket_request_v1_t ticket;
    mesh_stream_transport_config_v1_t stream;
    uint64_t deadline_ms;
} m3_gateway_pull_plan_v1_t;

/* On the Mesh owner, select an authorized acquisition for this tenant, name
 * and exact missing CID. MESH_OK supplies the complete plan. MESH_ERR_BUSY
 * defers selection to a later poll. Any other result ends this GET. Borrow
 * work and cid only for the call. Do not reenter the reader. Supply an
 * absolute monotonic deadline in milliseconds. The registry validates grants
 * and tickets and caps the child deadline at the GET deadline. */
typedef int (*m3_gateway_select_pull_v1_fn)(void *context,
    const m3_gateway_mesh_read_work_v1_t *work,const m3_chunk_cid_v1_t *cid,
    m3_gateway_pull_plan_v1_t *out);

typedef struct {
    m3_namespace_lookup_adapter_v1_t lookup;
    m3_chunk_store_v1_t *destination;
    m3_object_pull_client_registry_v1_t *clients;
    m3_gateway_select_pull_v1_fn select;
    void *context;
    m3_gateway_mesh_read_work_v1_t work;
    m3_object_named_read_v1_t read;
} m3_gateway_chttp_pull_reader_v1_t;

/* Zero-initialize, configure the first five fields and keep the reader and
 * providers at stable addresses through checked close. Poll on the gateway's
 * original Mesh owner. Drive the namespace, Access and registries separately.
 * The owner may inspect read.pull to arm its response or collect its receipt.
 * Only this poll retires the handle. ENOENT means idle, EBUSY means the claim
 * still needs progress, OK means a reply was posted and ECANCELED means the
 * handoff was sealed or the waiter detached. Continue polling a busy close. */
int m3_gateway_chttp_poll_pull_read_v1(m3_gateway_chttp_v1_t *gateway,
    m3_gateway_chttp_pull_reader_v1_t *reader);

#ifdef __cplusplus
}
#endif
#endif
