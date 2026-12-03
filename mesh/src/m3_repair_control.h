#ifndef M3_REPAIR_CONTROL_H
#define M3_REPAIR_CONTROL_H

#include "m3_repair_remote.h"

#ifdef __cplusplus
extern "C" {
#endif

#define M3_REPAIR_ASSIGN_CAPABILITY UINT64_C(8)
#define M3_REPAIR_EVIDENCE_CAPABILITY UINT64_C(16)
#define M3_REPAIR_ASSIGN_SIZE (76u + M3_CHUNK_PULL_WIRE_SIZE)

/* Derive a claim for a distinct controller and the target of the original
 * repair. ASSIGN goes controller -> target, EVIDENCE goes target -> controller.
 * Both bind the complete assignment. Neither function installs a grant. */
int m3_repair_control_claim_v1(const m3_repair_remote_v1_t *repair,
    const uint8_t controller_id[32], const uint8_t controller_key[32], uint64_t capability,
    mesh_service_claim_v1_t *out);

/* Encode an exact claim's record. Supply a target-signed receipt for evidence
 * and NULL for an assignment. out must hold M3_REPAIR_ASSIGN_SIZE bytes. */
int m3_repair_control_encode_v1(const mesh_service_claim_v1_t *claim, const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt, uint8_t out[M3_REPAIR_ASSIGN_SIZE], size_t *size);

/* Copies one fixed-size record on the original owner. The grant must still
 * authorize this sender at admission and throughout discovery and transmission.
 * Advance and release using ordinary chunk sender progress/cancel/destroy. */
int m3_repair_control_start_v1(m3_chunk_stream_sender_v1_t *sender, mesh_service_access_t *access,
    mesh_transport_endpoint_registry_t *endpoints, mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim, uint64_t grant, const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt, const mesh_stream_mgmt_ticket_request_v1_t *ticket,
    const mesh_stream_transport_config_v1_t *stream);

typedef enum {
    M3_REPAIR_CONTROL_IDLE, M3_REPAIR_CONTROL_LISTENING, M3_REPAIR_CONTROL_OPENING,
    M3_REPAIR_CONTROL_RECEIVING, M3_REPAIR_CONTROL_END, M3_REPAIR_CONTROL_READY,
    M3_REPAIR_CONTROL_FAILED, M3_REPAIR_CONTROL_TAKEN
} m3_repair_control_state_t;

typedef struct {
    mesh_service_authority_v1_t *authority;
    mesh_service_claim_v1_t claim;
    mesh_stream_transport_config_v1_t config;
    uint64_t grant, admission_generation, deadline_ms, max_age_ms;
    size_t received, length;
    uint8_t bytes[M3_REPAIR_ASSIGN_SIZE];
    m3_repair_remote_v1_t repair;
    m3_chunk_receipt_v1_t receipt;
    m3_repair_control_state_t state;
    int result;
} m3_repair_control_receiver_v1_t;

/* Arm one inbound acquisition, with a locally authorized exact claim, fixed
 * Stream key and absolute monotonic deadline. Assignment listeners need no
 * manifest or source CAS. Evidence listeners copy their own pinned plan and
 * require a positive receipt age limit. Keep the receiver and authority alive
 * until the admitted endpoint has drained. Zero-init a fresh receiver. */
int m3_repair_control_listen_v1(m3_repair_control_receiver_v1_t *receiver, mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim, uint64_t grant, const mesh_stream_transport_config_v1_t *stream,
    uint64_t admission_generation, uint64_t deadline_ms, const m3_repair_remote_v1_t *expected,
    uint64_t max_age_ms);
int m3_repair_control_select_v1(void *context, const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config, mesh_stream_transport_event_fn *event, void **event_context);
/* One successful take consumes a gracefully closed, verified record. A target
 * separately supplies its own data and Pull grants to m3_repair_remote_start_v1.
 * The controller submits the placement against its original namespace version. */
int m3_repair_control_take_assignment_v1(m3_repair_control_receiver_v1_t *receiver, m3_repair_remote_v1_t *out);
int m3_repair_control_take_placement_v1(m3_repair_control_receiver_v1_t *receiver,
    m3_object_manifest_placement_v1_t *out);

#ifdef __cplusplus
}
#endif
#endif
