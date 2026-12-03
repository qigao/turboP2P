#include "m3_repair_control.h"
#include "mesh_mgmt_wire.h"

#include <core/clock.h>
#include <string.h>

_Static_assert(M3_REPAIR_ASSIGN_SIZE >= M3_CHUNK_RECEIPT_ENCODED_SIZE, "repair control buffer");
enum {
    ASSIGN_INDEX_OFFSET = 8u, ASSIGN_SOURCE_OFFSET = 12u,
    ASSIGN_SOURCE_KEY_OFFSET = 44u, ASSIGN_PULL_OFFSET = 76u
};
_Static_assert(ASSIGN_PULL_OFFSET + M3_CHUNK_PULL_WIRE_SIZE == M3_REPAIR_ASSIGN_SIZE, "assignment size");
static const uint8_t assignment_magic[8] = {'M','3','R','A','S','N','1',0};

static int data_request_id(const m3_repair_remote_v1_t *repair, uuid_t id) {
    const mesh_service_claim_v1_t *data = &repair->data_claim;
    const mesh_stream_mgmt_ticket_request_v1_t *ticket = &repair->request.delivery;
    if (!mesh_service_scope_equal_v1(&data->service, &ticket->service)) return MESH_ERR_UNAUTHORIZED;
    mesh_stream_bind_claims_v1_t bind = {.service = data->service,
        .stream_epoch = ticket->stream_epoch, .admission_generation = ticket->admission_generation};
    memcpy(bind.mesh_id_hash, data->mesh_id_hash, sizeof(bind.mesh_id_hash));
    memcpy(bind.initiator_node_id, data->initiator_node_id, sizeof(bind.initiator_node_id));
    memcpy(bind.initiator_principal_key, data->initiator_principal_key, sizeof(bind.initiator_principal_key));
    memcpy(bind.responder_node_id, data->responder_node_id, sizeof(bind.responder_node_id));
    memcpy(bind.responder_principal_key, data->responder_principal_key, sizeof(bind.responder_principal_key));
    memcpy(bind.stream_id, ticket->stream_id, sizeof(bind.stream_id));
    return m3_chunk_stream_receipt_request_id_v1(&bind, id);
}

static int encode_assignment(const m3_repair_remote_v1_t *repair, uint8_t wire[M3_REPAIR_ASSIGN_SIZE]) {
    memcpy(wire, assignment_magic, sizeof(assignment_magic));
    mesh_mgmt_wire_write_u32(wire + ASSIGN_INDEX_OFFSET, repair->chunk_index);
    memcpy(wire + ASSIGN_SOURCE_OFFSET, repair->data_claim.initiator_node_id, 32u);
    memcpy(wire + ASSIGN_SOURCE_KEY_OFFSET, repair->data_claim.initiator_principal_key, 32u);
    return m3_chunk_pull_encode_v1(&repair->request, wire + ASSIGN_PULL_OFFSET);
}

int m3_repair_control_claim_v1(const m3_repair_remote_v1_t *repair,
    const uint8_t controller_id[32], const uint8_t controller_key[32], uint64_t capability,
    mesh_service_claim_v1_t *out) {
    static const uint8_t zero[32] = {0};
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (mesh_service_claim_v1_t){0};
    if (!repair || !controller_id || !controller_key || !memcmp(controller_id, zero, 32u) ||
        !memcmp(controller_key, zero, 32u) || (capability != M3_REPAIR_ASSIGN_CAPABILITY &&
        capability != M3_REPAIR_EVIDENCE_CAPABILITY)) return MESH_ERR_INVALID_ARG;
    const mesh_service_claim_v1_t *data = &repair->data_claim;
    if (!memcmp(controller_id, data->initiator_node_id, 32u) || !memcmp(controller_id, data->responder_node_id, 32u) ||
        !memcmp(data->initiator_node_id, data->responder_node_id, 32u)) return MESH_ERR_UNAUTHORIZED;
    uuid_t id;
    int rc = data_request_id(repair, id);
    if (rc != MESH_OK) return rc;
    if (memcmp(repair->request_id, id, sizeof(id))) return MESH_ERR_UNAUTHORIZED;
    uint8_t wire[M3_REPAIR_ASSIGN_SIZE];
    rc = encode_assignment(repair, wire);
    if (rc != MESH_OK) return rc;
    m3_chunk_cid_v1_t digest;
    if (m3_chunk_cid_calculate_v1(wire, sizeof(wire), &digest) != M3_CHUNK_STORE_OK) return MESH_ERR_NETWORK;
    mesh_service_claim_v1_t claim = {.service = data->service};
    claim.service.capabilities = capability;
    memcpy(claim.service.resource_digest, digest.digest, sizeof(digest.digest));
    memcpy(claim.mesh_id_hash, data->mesh_id_hash, sizeof(claim.mesh_id_hash));
    const int assignment = capability == M3_REPAIR_ASSIGN_CAPABILITY;
    memcpy(claim.initiator_node_id, assignment ? controller_id : data->responder_node_id, 32u);
    memcpy(claim.initiator_principal_key, assignment ? controller_key : data->responder_principal_key, 32u);
    memcpy(claim.responder_node_id, assignment ? data->responder_node_id : controller_id, 32u);
    memcpy(claim.responder_principal_key, assignment ? data->responder_principal_key : controller_key, 32u);
    *out = claim;
    return MESH_OK;
}

static int matches_plan(const mesh_service_claim_v1_t *claim, const m3_repair_remote_v1_t *repair) {
    int assignment = claim->service.capabilities == M3_REPAIR_ASSIGN_CAPABILITY;
    mesh_service_claim_v1_t expected;
    int rc = m3_repair_control_claim_v1(repair,
        assignment ? claim->initiator_node_id : claim->responder_node_id,
        assignment ? claim->initiator_principal_key : claim->responder_principal_key,
        claim->service.capabilities, &expected);
    if (rc != MESH_OK) return rc;
    return mesh_service_claim_equal_v1(claim, &expected) ? MESH_OK : MESH_ERR_UNAUTHORIZED;
}

int m3_repair_control_encode_v1(const mesh_service_claim_v1_t *claim, const m3_repair_remote_v1_t *repair,
    const m3_chunk_receipt_v1_t *receipt, uint8_t out[M3_REPAIR_ASSIGN_SIZE], size_t *size) {
    if (!size) return MESH_ERR_INVALID_ARG;
    *size = 0u;
    if (!claim || !repair || !out) return MESH_ERR_INVALID_ARG;
    int rc = matches_plan(claim, repair);
    if (rc != MESH_OK) return rc;
    if (claim->service.capabilities == M3_REPAIR_ASSIGN_CAPABILITY) {
        if (receipt) return MESH_ERR_INVALID_ARG;
        rc = encode_assignment(repair, out);
        if (rc == MESH_OK) *size = M3_REPAIR_ASSIGN_SIZE;
        return rc;
    }
    if (!receipt) return MESH_ERR_INVALID_ARG;
    m3_object_manifest_placement_v1_t verified;
    if (m3_repair_remote_placement_v1(repair, receipt, UINT64_MAX, &verified) != M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_UNAUTHORIZED;
    return m3_chunk_receipt_encode_v1(receipt, out, size) == M3_CHUNK_RECEIPT_OK ? MESH_OK : MESH_ERR_INVALID_ARG;
}

static int decode_assignment(m3_repair_control_receiver_v1_t *r) {
    const uint8_t *bytes = r->bytes;
    if (memcmp(bytes, assignment_magic, sizeof(assignment_magic))) return MESH_ERR_INVALID_ARG;
    m3_repair_remote_v1_t repair = {0};
    repair.chunk_index = mesh_mgmt_wire_read_u32(bytes + ASSIGN_INDEX_OFFSET);
    int rc = m3_chunk_pull_decode_v1(bytes + ASSIGN_PULL_OFFSET, &repair.request);
    if (rc != MESH_OK) return rc;
    repair.data_claim.service = repair.request.delivery.service;
    memcpy(repair.data_claim.mesh_id_hash, r->claim.mesh_id_hash, 32u);
    memcpy(repair.data_claim.initiator_node_id, bytes + ASSIGN_SOURCE_OFFSET, 32u);
    memcpy(repair.data_claim.initiator_principal_key, bytes + ASSIGN_SOURCE_KEY_OFFSET, 32u);
    memcpy(repair.data_claim.responder_node_id, r->claim.responder_node_id, 32u);
    memcpy(repair.data_claim.responder_principal_key, r->claim.responder_principal_key, 32u);
    rc = data_request_id(&repair, repair.request_id);
    if (rc == MESH_OK) rc = matches_plan(&r->claim, &repair);
    if (rc == MESH_OK) r->repair = repair;
    return rc;
}

static int current(const m3_repair_control_receiver_v1_t *r) {
    uint64_t now = monotonic_ms();
    if (!now) return MESH_ERR_NETWORK;
    if (now >= r->deadline_ms) return MESH_ERR_TIMEOUT;
    return mesh_service_authority_authorize_v1(r->authority, &r->claim) == r->grant ? MESH_OK : MESH_ERR_UNAUTHORIZED;
}

int m3_repair_control_listen_v1(m3_repair_control_receiver_v1_t *r, mesh_service_authority_v1_t *authority,
    const mesh_service_claim_v1_t *claim, uint64_t grant, const mesh_stream_transport_config_v1_t *stream,
    uint64_t admission_generation, uint64_t deadline_ms, const m3_repair_remote_v1_t *expected,
    uint64_t max_age_ms) {
    if (!r || r->state != M3_REPAIR_CONTROL_IDLE || !authority || !claim || !grant || !stream ||
        !admission_generation || !deadline_ms) return MESH_ERR_INVALID_ARG;
    const uint64_t cap = claim->service.capabilities;
    size_t length = M3_REPAIR_ASSIGN_SIZE;
    if (cap == M3_REPAIR_ASSIGN_CAPABILITY) {
        if (expected) return MESH_ERR_INVALID_ARG;
    } else if (cap == M3_REPAIR_EVIDENCE_CAPABILITY) {
        if (!expected || !max_age_ms) return MESH_ERR_INVALID_ARG;
        int rc = matches_plan(claim, expected);
        if (rc != MESH_OK) return rc;
        length = M3_CHUNK_RECEIPT_ENCODED_SIZE;
    } else return MESH_ERR_INVALID_ARG;
    if (stream->receiver.max_total_size != length || stream->receiver.allow_unknown_total_size ||
        stream->receiver.allowed_class_mask != MESH_STREAM_CLASS_BLOB_MASK) return MESH_ERR_INVALID_ARG;
    m3_repair_control_receiver_v1_t next = {.authority=authority, .grant=grant, .claim=*claim, .config=*stream,
        .admission_generation=admission_generation, .deadline_ms=deadline_ms, .max_age_ms=max_age_ms,
        .length=length, .state=M3_REPAIR_CONTROL_LISTENING};
    int rc = current(&next);
    if (rc != MESH_OK) return rc;
    if (expected) next.repair = *expected;
    *r = next;
    return MESH_OK;
}

static int close_record(m3_repair_control_receiver_v1_t *r) {
    if (r->claim.service.capabilities == M3_REPAIR_ASSIGN_CAPABILITY) return decode_assignment(r);
    m3_chunk_receipt_v1_t receipt;
    if (m3_chunk_receipt_decode_v1(r->bytes, r->received, &receipt) != M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_INVALID_ARG;
    m3_object_manifest_placement_v1_t placement;
    if (m3_repair_remote_placement_v1(&r->repair, &receipt, r->max_age_ms, &placement) != M3_CHUNK_RECEIPT_OK)
        return MESH_ERR_UNAUTHORIZED;
    r->receipt = receipt;
    return MESH_OK;
}

static int fail(m3_repair_control_receiver_v1_t *r, int rc) {
    r->state = M3_REPAIR_CONTROL_FAILED;
    r->result = rc;
    return rc;
}

static int receive(void *context, const mesh_stream_receive_event_v1_t *event) {
    m3_repair_control_receiver_v1_t *r = context;
    if (!r || !event) return MESH_ERR_INVALID_ARG;
    if (r->state == M3_REPAIR_CONTROL_FAILED) return r->result;
    int rc = current(r);
    if (rc != MESH_OK) return fail(r, rc);
    switch (event->frame.type) {
    case MESH_STREAM_FRAME_OPEN:
        if (r->state != M3_REPAIR_CONTROL_OPENING || event->open.stream_class != MESH_STREAM_CLASS_BLOB ||
            !event->open.total_size_known || event->open.total_size != r->length ||
            event->open.content_type_len != sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u ||
            memcmp(event->open.content_type, M3_CHUNK_STREAM_CONTENT_TYPE, sizeof(M3_CHUNK_STREAM_CONTENT_TYPE)-1u))
            return fail(r, MESH_ERR_INVALID_ARG);
        r->state = M3_REPAIR_CONTROL_RECEIVING;
        return MESH_OK;
    case MESH_STREAM_FRAME_DATA:
        if (r->state != M3_REPAIR_CONTROL_RECEIVING || event->frame.payload_len > r->length-r->received)
            return fail(r, MESH_ERR_INVALID_ARG);
        if (event->frame.payload_len) memcpy(r->bytes+r->received, event->frame.payload, event->frame.payload_len);
        r->received += event->frame.payload_len;
        if (event->frame.flags & MESH_STREAM_FLAG_END_STREAM) {
            if (r->received != r->length) return fail(r, MESH_ERR_INVALID_ARG);
            r->state = M3_REPAIR_CONTROL_END;
        }
        return MESH_OK;
    case MESH_STREAM_FRAME_CLOSE:
        if (r->state != M3_REPAIR_CONTROL_END || event->reason_code) return fail(r, MESH_ERR_INVALID_ARG);
        rc = close_record(r);
        if (rc != MESH_OK) return fail(r, rc);
        r->state = M3_REPAIR_CONTROL_READY;
        return MESH_OK;
    case MESH_STREAM_FRAME_CANCEL:
        fail(r, MESH_ERR_CLOSED);
        return MESH_OK;
    default: return fail(r, MESH_ERR_INVALID_ARG);
    }
}

int m3_repair_control_select_v1(void *context, const mesh_stream_bind_claims_v1_t *claims,
    mesh_stream_transport_config_v1_t *config, mesh_stream_transport_event_fn *event, void **event_context) {
    m3_repair_control_receiver_v1_t *r = context;
    mesh_service_claim_v1_t actual;
    if (!r || !event || !event_context || !config || !mesh_stream_bind_service_claim_v1(claims, &actual))
        return MESH_ERR_INVALID_ARG;
    if (!mesh_service_claim_equal_v1(&r->claim, &actual) || r->admission_generation != claims->admission_generation ||
        r->config.receiver.stream_epoch != claims->stream_epoch ||
        memcmp(r->config.receiver.stream_id, claims->stream_id, sizeof(claims->stream_id))) return MESH_ERR_UNAUTHORIZED;
    if (r->state != M3_REPAIR_CONTROL_LISTENING) return MESH_ERR_ALREADY_EXISTS;
    int rc = current(r);
    if (rc != MESH_OK) return fail(r, rc);
    r->state = M3_REPAIR_CONTROL_OPENING;
    *config = r->config;
    *event = receive;
    *event_context = r;
    return MESH_OK;
}

static int ready(m3_repair_control_receiver_v1_t *r, uint64_t cap) {
    if (!r || r->claim.service.capabilities != cap) return MESH_ERR_INVALID_ARG;
    if (r->state == M3_REPAIR_CONTROL_FAILED) return r->result;
    if (r->state == M3_REPAIR_CONTROL_TAKEN) return MESH_ERR_ALREADY_EXISTS;
    int rc = current(r);
    if (rc != MESH_OK) return fail(r, rc);
    return r->state == M3_REPAIR_CONTROL_READY ? MESH_OK : MESH_ERR_BUSY;
}

int m3_repair_control_take_assignment_v1(m3_repair_control_receiver_v1_t *r, m3_repair_remote_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_repair_remote_v1_t){0};
    int rc = ready(r, M3_REPAIR_ASSIGN_CAPABILITY);
    if (rc != MESH_OK) return rc;
    *out = r->repair;
    r->state = M3_REPAIR_CONTROL_TAKEN;
    return MESH_OK;
}

int m3_repair_control_take_placement_v1(m3_repair_control_receiver_v1_t *r, m3_object_manifest_placement_v1_t *out) {
    if (!out) return MESH_ERR_INVALID_ARG;
    *out = (m3_object_manifest_placement_v1_t){0};
    int rc = ready(r, M3_REPAIR_EVIDENCE_CAPABILITY);
    if (rc != MESH_OK) return rc;
    if (m3_repair_remote_placement_v1(&r->repair, &r->receipt, r->max_age_ms, out) != M3_CHUNK_RECEIPT_OK)
        return fail(r, MESH_ERR_UNAUTHORIZED);
    r->state = M3_REPAIR_CONTROL_TAKEN;
    return MESH_OK;
}
