#ifndef M3_OBJECT_NAMED_READ_H
#define M3_OBJECT_NAMED_READ_H

#include "m3_object_pull_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One authorized named read on the existing Mesh owner. Zero-initialize
 * before start and retain its stable address, CAS, and registry through
 * checked destruction. Drive the namespace, Fabric, Access, and registry on
 * their original owner. Observe transfer and use pull to query, arm, or
 * receipt the exact child. This read owns cancellation and slot release. */
typedef struct {
    m3_object_transfer_v1_t transfer;
    m3_object_pull_client_handle_v1_t pull;
    m3_object_pull_client_registry_v1_t *clients;
    m3_chunk_store_v1_t *destination;
} m3_object_named_read_v1_t;

/* A rejected lookup leaves the read empty. The adapter owns any accepted
 * callback until its original terminal, including after expiry or cancel. */
m3_namespace_lookup_result_t m3_object_named_read_start_v1(m3_object_named_read_v1_t *read,
    m3_object_pull_client_registry_v1_t *clients,m3_chunk_store_v1_t *destination,
    const m3_namespace_lookup_adapter_v1_t *adapter,const m3_namespace_lookup_request_v1_t *name,
    size_t max_bytes,uint64_t deadline_ms);

/* Admit only the scheduler's next exact CID with the supplied policy.
 * Keeps the sole handle after success. The registry caps the child deadline
 * by the read's original deadline and supplies the child's real terminal. */
int m3_object_named_read_start_pull_v1(m3_object_named_read_v1_t *read,
    const mesh_service_claim_v1_t *data_claim,const m3_chunk_pull_request_v1_t *request,
    const mesh_stream_mgmt_ticket_request_v1_t *ticket,const mesh_stream_transport_config_v1_t *stream,
    uint64_t deadline_ms);

/* After original-owner progress, release a settled Pull before scanning for
 * the next CID or preparing a snapshot. MESH_OK provides the exact Object
 * result in out, including BUSY. A registry error leaves the handle in place
 * and does not write out. Read the optional child receipt before this call. */
int m3_object_named_read_progress_v1(m3_object_named_read_v1_t *read,
    m3_object_transfer_result_t *out);

/* Seal the read and cancel its original child. BUSY requires continued
 * original-owner progress. CONFLICT indicates the Object already reached a
 * terminal or snapshot-ready state. The exact Object result stays available
 * from progress and in transfer. */
int m3_object_named_read_cancel_v1(m3_object_named_read_v1_t *read);

m3_object_transfer_result_t m3_object_named_read_take_v1(m3_object_named_read_v1_t *read,
    m3_object_snapshot_v1_t *out);

/* BUSY retains any accepted lookup or still-held Pull slot. Advance or
 * cancel the read and drive the original owners before retrying destroy. */
m3_object_transfer_result_t m3_object_named_read_destroy_v1(m3_object_named_read_v1_t *read);

#ifdef __cplusplus
}
#endif
#endif
