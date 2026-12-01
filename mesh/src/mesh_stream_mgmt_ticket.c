#include "mesh_stream_mgmt_ticket.h"

#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_wire.h"

#include <string.h>

enum {
  REQUEST_FIELD_STREAM_ID = 1,
  REQUEST_FIELD_STREAM_EPOCH = 2,
  REQUEST_FIELD_ADMISSION_GENERATION = 3,
  REQUEST_FIELD_TTL_MS = 4,
  REQUEST_FIELD_SERVICE_SCOPE = 5,
};

enum {
  TICKET_FIELD_REQUEST_MESSAGE_ID = 1,
  TICKET_FIELD_TICKET_ID = 2,
  TICKET_FIELD_MESH_ID_HASH = 3,
  TICKET_FIELD_INITIATOR_NODE_ID = 4,
  TICKET_FIELD_INITIATOR_PRINCIPAL_KEY = 5,
  TICKET_FIELD_RESPONDER_NODE_ID = 6,
  TICKET_FIELD_RESPONDER_PRINCIPAL_KEY = 7,
  TICKET_FIELD_STREAM_ID = 8,
  TICKET_FIELD_STREAM_EPOCH = 9,
  TICKET_FIELD_ADMISSION_GENERATION = 10,
  TICKET_FIELD_ISSUED_AT_MS = 11,
  TICKET_FIELD_EXPIRES_AT_MS = 12,
  TICKET_FIELD_SERVICE_SCOPE = 13,
};

static int bytes_are_nonzero(const uint8_t *bytes, size_t length) {
  uint8_t aggregate = 0;
  size_t index = 0;

  if (!bytes)
    return 0;
  for (index = 0; index < length; index++)
    aggregate |= bytes[index];
  return aggregate != 0;
}

static int lifecycle_code_valid(uint8_t kind,mesh_stream_ticket_terminal_code_t code) {
  return (kind==MESH_MGMT_KIND_STREAM_TICKET_CANCEL && code==MESH_STREAM_TICKET_TERMINAL_NONE) ||
         (kind==MESH_MGMT_KIND_STREAM_TICKET_TERMINAL &&
          code>=MESH_STREAM_TICKET_TERMINAL_CANCELLED && code<=MESH_STREAM_TICKET_TERMINAL_FAILED);
}
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_lifecycle_encode_v1(
    uint8_t kind,const uint8_t correlation[16],mesh_stream_ticket_terminal_code_t code,
    uint8_t output[MESH_STREAM_MGMT_TICKET_LIFECYCLE_SIZE]) {
  if(!output || !correlation) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  if(!bytes_are_nonzero(correlation,16u) || !lifecycle_code_valid(kind,code))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  uint8_t value=(uint8_t)code;
  size_t offset=mesh_mgmt_wire_write_tlv(output,1u,correlation,16u);
  (void)mesh_mgmt_wire_write_tlv(output+offset,2u,&value,1u);
  return MESH_STREAM_MGMT_TICKET_OK;
}
mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_lifecycle_decode_v1(
    uint8_t kind,const uint8_t *payload,size_t length,uint8_t correlation[16],
    mesh_stream_ticket_terminal_code_t *code) {
  if(!correlation || !code) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(correlation,0,16u); *code=MESH_STREAM_TICKET_TERMINAL_NONE;
  if(!payload || length!=MESH_STREAM_MGMT_TICKET_LIFECYCLE_SIZE)
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  mesh_mgmt_tlv_reader_t reader; mesh_mgmt_tlv_view_t field;
  mesh_mgmt_tlv_reader_init(&reader,payload,length);
  if(!mesh_mgmt_wire_read_field(&reader,1u,16u,&field) || !bytes_are_nonzero(field.value,16u))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  uint8_t id[16]; memcpy(id,field.value,16u);
  if(!mesh_mgmt_wire_read_field(&reader,2u,1u,&field) || !lifecycle_code_valid(kind,(mesh_stream_ticket_terminal_code_t)field.value[0]))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  *code=(mesh_stream_ticket_terminal_code_t)field.value[0];
  memcpy(correlation,id,16u); return MESH_STREAM_MGMT_TICKET_OK;
}
static int request_is_valid(const mesh_stream_mgmt_ticket_request_v1_t *request) {
  return request && bytes_are_nonzero(request->stream_id, sizeof(request->stream_id)) &&
         request->stream_epoch != 0u && request->admission_generation != 0u &&
         request->ttl_ms != 0u && request->ttl_ms <= MESH_STREAM_BIND_MAX_TTL_MS &&
         mesh_service_scope_valid_v1(&request->service);
}

static int read_exact_field(mesh_mgmt_tlv_reader_t *reader, uint16_t field_id, size_t length,
                            mesh_mgmt_tlv_view_t *field) {
  return mesh_mgmt_wire_read_field(reader, field_id, length, field);
}

static size_t write_u64_field(uint8_t *output, uint16_t field_id, uint64_t value) {
  uint8_t bytes[sizeof(value)];

  mesh_mgmt_wire_write_u64(bytes, value);
  return mesh_mgmt_wire_write_tlv(output, field_id, bytes, sizeof(bytes));
}

static int event_matches_session(const mesh_mgmt_dispatcher_v1_t *dispatcher,
                                 const mesh_mgmt_dispatch_event_v1_t *event, uint8_t expected_kind,
                                 mesh_mgmt_dispatch_event_type_t expected_type) {
  const mesh_mgmt_session_v1_t *session;

  if (!dispatcher || !event || event->kind != expected_kind || event->type != expected_type)
    return 0;
  session = &dispatcher->session;
  return session->state == MESH_MGMT_SESSION_ESTABLISHED &&
         (session->negotiated.features & MESH_MGMT_FEATURE_STREAM_TICKET) != 0u &&
         session->remote_certificate.principal_type == MESH_MGMT_PRINCIPAL_NODE &&
         event->envelope.header.forward_budget == 0u &&
         event->envelope.frame.kind == expected_kind &&
         mesh_mgmt_crypto_equal_32(event->envelope.header.mesh_id_hash,
                                   session->config.expected_mesh_id_hash) &&
         mesh_mgmt_crypto_equal_32(event->envelope.header.origin_node_id,
                                   session->remote_certificate.managed_node_id) &&
         mesh_mgmt_crypto_equal_32(event->envelope.header.origin_principal_key,
                                   session->remote_certificate.management_key) &&
         event->envelope.header.certificate_serial == session->remote_certificate.serial &&
         event->envelope.header.principal_epoch == session->remote_certificate.principal_epoch &&
         event->envelope.header.incarnation == session->remote_incarnation &&
         mesh_mgmt_crypto_equal_16(event->envelope.header.session_id, session->remote_session_id);
}

static mesh_stream_mgmt_ticket_result_t map_bind_result(mesh_stream_bind_result_t result) {
  switch (result) {
  case MESH_STREAM_BIND_OK:
    return MESH_STREAM_MGMT_TICKET_OK;
  case MESH_STREAM_BIND_RESOURCE_EXHAUSTED:
    return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
  case MESH_STREAM_BIND_RANDOM_FAILURE:
    return MESH_STREAM_MGMT_TICKET_RANDOM_FAILURE;
  case MESH_STREAM_BIND_EXPIRED:
    return MESH_STREAM_MGMT_TICKET_EXPIRED;
  case MESH_STREAM_BIND_INVALID_STATE:
  case MESH_STREAM_BIND_REPLAY:
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  case MESH_STREAM_BIND_AUTH_FAILED:
  case MESH_STREAM_BIND_CHANNEL_MISMATCH:
    return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  case MESH_STREAM_BIND_INVALID_ARG:
  case MESH_STREAM_BIND_NOT_FOUND:
  case MESH_STREAM_BIND_CRYPTO_FAILURE:
  case MESH_STREAM_BIND_INVALID_FRAME:
  case MESH_STREAM_BIND_TLS_REQUIRED:
  case MESH_STREAM_BIND_CHANNEL_EXPORT_FAILED:
  case MESH_STREAM_BIND_IO_FAILED:
  default:
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  }
}

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_request_encode_v1(const mesh_stream_mgmt_ticket_request_v1_t *request,
                                          uint8_t *output, size_t output_capacity,
                                          size_t *out_len) {
  size_t offset = 0;

  if (!request || !out_len)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  *out_len = MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE;
  if (!request_is_valid(request))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  if (!output || output_capacity < MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE)
    return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
  offset += mesh_mgmt_wire_write_tlv(output + offset, REQUEST_FIELD_STREAM_ID, request->stream_id,
                                     sizeof(request->stream_id));
  offset += write_u64_field(output + offset, REQUEST_FIELD_STREAM_EPOCH, request->stream_epoch);
  offset += write_u64_field(output + offset, REQUEST_FIELD_ADMISSION_GENERATION,
                            request->admission_generation);
  offset += write_u64_field(output + offset, REQUEST_FIELD_TTL_MS, request->ttl_ms);
  uint8_t scope[MESH_SERVICE_SCOPE_WIRE_SIZE];
  if (!mesh_service_scope_encode_v1(&request->service,scope))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  offset += mesh_mgmt_wire_write_tlv(output+offset,REQUEST_FIELD_SERVICE_SCOPE,scope,sizeof(scope));
  return offset == MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE ? MESH_STREAM_MGMT_TICKET_OK
                                                           : MESH_STREAM_MGMT_TICKET_INVALID_STATE;
}

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_request_decode_v1(const uint8_t *payload, size_t payload_len,
                                          mesh_stream_mgmt_ticket_request_v1_t *out_request) {
  mesh_mgmt_tlv_reader_t reader;
  mesh_mgmt_tlv_view_t field;

  if (!out_request)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(out_request, 0, sizeof(*out_request));
  if (!payload || payload_len != MESH_STREAM_MGMT_TICKET_REQUEST_V2_SIZE)
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  mesh_mgmt_tlv_reader_init(&reader, payload, payload_len);
  if (!read_exact_field(&reader, REQUEST_FIELD_STREAM_ID, sizeof(out_request->stream_id), &field))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  memcpy(out_request->stream_id, field.value, sizeof(out_request->stream_id));
  if (!read_exact_field(&reader, REQUEST_FIELD_STREAM_EPOCH, sizeof(uint64_t), &field))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  out_request->stream_epoch = mesh_mgmt_wire_read_u64(field.value);
  if (!read_exact_field(&reader, REQUEST_FIELD_ADMISSION_GENERATION, sizeof(uint64_t), &field))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  out_request->admission_generation = mesh_mgmt_wire_read_u64(field.value);
  if (!read_exact_field(&reader, REQUEST_FIELD_TTL_MS, sizeof(uint64_t), &field))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  out_request->ttl_ms = mesh_mgmt_wire_read_u64(field.value);
  if (!read_exact_field(&reader,REQUEST_FIELD_SERVICE_SCOPE,MESH_SERVICE_SCOPE_WIRE_SIZE,&field) ||
      !mesh_service_scope_decode_v1(field.value,field.value_len,&out_request->service)) {
    memset(out_request,0,sizeof(*out_request));
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  }
  if (mesh_mgmt_tlv_reader_next(&reader, &field) != 0 || !request_is_valid(out_request)) {
    memset(out_request, 0, sizeof(*out_request));
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  }
  return MESH_STREAM_MGMT_TICKET_OK;
}

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_issued_encode_v1(const uint8_t request_message_id[16],
                                         const mesh_stream_bind_ticket_v1_t *ticket,
                                         uint8_t *output, size_t output_capacity, size_t *out_len) {
  size_t offset = 0;

  if (!request_message_id || !ticket || !out_len)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  *out_len = MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE;
  if (!bytes_are_nonzero(request_message_id, 16) ||
      !bytes_are_nonzero(ticket->ticket_id, sizeof(ticket->ticket_id)) ||
      !bytes_are_nonzero(ticket->claims.mesh_id_hash, sizeof(ticket->claims.mesh_id_hash)) ||
      !bytes_are_nonzero(ticket->claims.initiator_node_id,
                         sizeof(ticket->claims.initiator_node_id)) ||
      !bytes_are_nonzero(ticket->claims.initiator_principal_key,
                         sizeof(ticket->claims.initiator_principal_key)) ||
      !bytes_are_nonzero(ticket->claims.responder_node_id,
                         sizeof(ticket->claims.responder_node_id)) ||
      !bytes_are_nonzero(ticket->claims.responder_principal_key,
                         sizeof(ticket->claims.responder_principal_key)) ||
      !bytes_are_nonzero(ticket->claims.stream_id, sizeof(ticket->claims.stream_id)) ||
      ticket->claims.stream_epoch == 0u || ticket->claims.admission_generation == 0u ||
      ticket->issued_at_ms >= ticket->expires_at_ms ||
      ticket->expires_at_ms-ticket->issued_at_ms > MESH_STREAM_BIND_MAX_TTL_MS ||
      !mesh_service_scope_valid_v1(&ticket->claims.service) ||
      mesh_mgmt_crypto_equal_32(ticket->claims.initiator_node_id,
                                ticket->claims.responder_node_id) ||
      mesh_mgmt_crypto_equal_32(ticket->claims.initiator_principal_key,
                                ticket->claims.responder_principal_key)) {
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  }
  if (!output || output_capacity < MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE)
    return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
  offset += mesh_mgmt_wire_write_tlv(output + offset, TICKET_FIELD_REQUEST_MESSAGE_ID,
                                     request_message_id, 16);
#define WRITE_BYTES(field_id, value)                                                               \
  offset += mesh_mgmt_wire_write_tlv(output + offset, (field_id), (value), sizeof(value))
  WRITE_BYTES(TICKET_FIELD_TICKET_ID, ticket->ticket_id);
  WRITE_BYTES(TICKET_FIELD_MESH_ID_HASH, ticket->claims.mesh_id_hash);
  WRITE_BYTES(TICKET_FIELD_INITIATOR_NODE_ID, ticket->claims.initiator_node_id);
  WRITE_BYTES(TICKET_FIELD_INITIATOR_PRINCIPAL_KEY, ticket->claims.initiator_principal_key);
  WRITE_BYTES(TICKET_FIELD_RESPONDER_NODE_ID, ticket->claims.responder_node_id);
  WRITE_BYTES(TICKET_FIELD_RESPONDER_PRINCIPAL_KEY, ticket->claims.responder_principal_key);
  WRITE_BYTES(TICKET_FIELD_STREAM_ID, ticket->claims.stream_id);
#undef WRITE_BYTES
  offset +=
      write_u64_field(output + offset, TICKET_FIELD_STREAM_EPOCH, ticket->claims.stream_epoch);
  offset += write_u64_field(output + offset, TICKET_FIELD_ADMISSION_GENERATION,
                            ticket->claims.admission_generation);
  offset += write_u64_field(output + offset, TICKET_FIELD_ISSUED_AT_MS, ticket->issued_at_ms);
  offset += write_u64_field(output + offset, TICKET_FIELD_EXPIRES_AT_MS, ticket->expires_at_ms);
  uint8_t scope[MESH_SERVICE_SCOPE_WIRE_SIZE];
  if (!mesh_service_scope_encode_v1(&ticket->claims.service,scope))
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  offset += mesh_mgmt_wire_write_tlv(output+offset,TICKET_FIELD_SERVICE_SCOPE,scope,sizeof(scope));
  return offset == MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE ? MESH_STREAM_MGMT_TICKET_OK
                                                          : MESH_STREAM_MGMT_TICKET_INVALID_STATE;
}

mesh_stream_mgmt_ticket_result_t
mesh_stream_mgmt_ticket_issued_decode_v1(const uint8_t *payload, size_t payload_len,
                                         uint8_t out_request_message_id[16],
                                         mesh_stream_bind_ticket_v1_t *out_ticket) {
  mesh_mgmt_tlv_reader_t reader;
  mesh_mgmt_tlv_view_t field;

  if (!out_request_message_id || !out_ticket)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(out_request_message_id, 0, 16);
  memset(out_ticket, 0, sizeof(*out_ticket));
  if (!payload || payload_len != MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE)
    return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
  mesh_mgmt_tlv_reader_init(&reader, payload, payload_len);
  if (!read_exact_field(&reader, TICKET_FIELD_REQUEST_MESSAGE_ID, 16, &field))
    goto invalid_schema;
  memcpy(out_request_message_id, field.value, 16);
#define READ_BYTES(field_id, destination)                                                          \
  do {                                                                                             \
    if (!read_exact_field(&reader, (field_id), sizeof(destination), &field))                       \
      goto invalid_schema;                                                                         \
    memcpy((destination), field.value, sizeof(destination));                                       \
  } while (0)
  READ_BYTES(TICKET_FIELD_TICKET_ID, out_ticket->ticket_id);
  READ_BYTES(TICKET_FIELD_MESH_ID_HASH, out_ticket->claims.mesh_id_hash);
  READ_BYTES(TICKET_FIELD_INITIATOR_NODE_ID, out_ticket->claims.initiator_node_id);
  READ_BYTES(TICKET_FIELD_INITIATOR_PRINCIPAL_KEY, out_ticket->claims.initiator_principal_key);
  READ_BYTES(TICKET_FIELD_RESPONDER_NODE_ID, out_ticket->claims.responder_node_id);
  READ_BYTES(TICKET_FIELD_RESPONDER_PRINCIPAL_KEY, out_ticket->claims.responder_principal_key);
  READ_BYTES(TICKET_FIELD_STREAM_ID, out_ticket->claims.stream_id);
#undef READ_BYTES
#define READ_U64(field_id, destination)                                                            \
  do {                                                                                             \
    if (!read_exact_field(&reader, (field_id), sizeof(uint64_t), &field))                          \
      goto invalid_schema;                                                                         \
    (destination) = mesh_mgmt_wire_read_u64(field.value);                                          \
  } while (0)
  READ_U64(TICKET_FIELD_STREAM_EPOCH, out_ticket->claims.stream_epoch);
  READ_U64(TICKET_FIELD_ADMISSION_GENERATION, out_ticket->claims.admission_generation);
  READ_U64(TICKET_FIELD_ISSUED_AT_MS, out_ticket->issued_at_ms);
  READ_U64(TICKET_FIELD_EXPIRES_AT_MS, out_ticket->expires_at_ms);
#undef READ_U64
  if (!read_exact_field(&reader,TICKET_FIELD_SERVICE_SCOPE,MESH_SERVICE_SCOPE_WIRE_SIZE,&field) ||
      !mesh_service_scope_decode_v1(field.value,field.value_len,&out_ticket->claims.service))
    goto invalid_schema;
  if (mesh_mgmt_tlv_reader_next(&reader, &field) != 0 ||
      !bytes_are_nonzero(out_request_message_id, 16) ||
      !bytes_are_nonzero(out_ticket->ticket_id, sizeof(out_ticket->ticket_id)) ||
      !bytes_are_nonzero(out_ticket->claims.mesh_id_hash,
                         sizeof(out_ticket->claims.mesh_id_hash)) ||
      !bytes_are_nonzero(out_ticket->claims.initiator_node_id,
                         sizeof(out_ticket->claims.initiator_node_id)) ||
      !bytes_are_nonzero(out_ticket->claims.initiator_principal_key,
                         sizeof(out_ticket->claims.initiator_principal_key)) ||
      !bytes_are_nonzero(out_ticket->claims.responder_node_id,
                         sizeof(out_ticket->claims.responder_node_id)) ||
      !bytes_are_nonzero(out_ticket->claims.responder_principal_key,
                         sizeof(out_ticket->claims.responder_principal_key)) ||
      !bytes_are_nonzero(out_ticket->claims.stream_id, sizeof(out_ticket->claims.stream_id)) ||
      out_ticket->claims.stream_epoch == 0u || out_ticket->claims.admission_generation == 0u ||
      out_ticket->issued_at_ms >= out_ticket->expires_at_ms ||
      out_ticket->expires_at_ms-out_ticket->issued_at_ms > MESH_STREAM_BIND_MAX_TTL_MS ||
      mesh_mgmt_crypto_equal_32(out_ticket->claims.initiator_node_id,
                                out_ticket->claims.responder_node_id) ||
      mesh_mgmt_crypto_equal_32(out_ticket->claims.initiator_principal_key,
                                out_ticket->claims.responder_principal_key)) {
    goto invalid_schema;
  }
  return MESH_STREAM_MGMT_TICKET_OK;

invalid_schema:
  memset(out_request_message_id, 0, 16);
  memset(out_ticket, 0, sizeof(*out_ticket));
  return MESH_STREAM_MGMT_TICKET_INVALID_SCHEMA;
}

mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_issue_from_event_v1(
    mesh_stream_bind_store_v1_t *store, const mesh_mgmt_dispatcher_v1_t *dispatcher,
    const mesh_mgmt_dispatch_event_v1_t *event,
    const uint8_t responder_node_id[MESH_STREAM_BIND_NODE_ID_SIZE],
    const uint8_t responder_principal_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE],
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    uint8_t *output, size_t output_capacity, size_t *out_len,
    mesh_stream_bind_ticket_v1_t *out_ticket) {
  mesh_stream_mgmt_ticket_request_v1_t request;
  mesh_stream_bind_claims_v1_t claims;
  mesh_stream_bind_result_t bind_result;
  mesh_stream_mgmt_ticket_result_t result;

  if (out_ticket)
    memset(out_ticket, 0, sizeof(*out_ticket));
  if (!store || !dispatcher || !event || !responder_node_id || !responder_principal_key ||
      !out_len || !out_ticket)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  *out_len = MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE;
  if (!output || output_capacity < MESH_STREAM_MGMT_TICKET_ISSUED_V2_SIZE)
    return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
  if (dispatcher->session.state != MESH_MGMT_SESSION_ESTABLISHED)
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  if ((dispatcher->session.negotiated.features & MESH_MGMT_FEATURE_STREAM_TICKET) == 0u)
    return MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE;
  if (!event_matches_session(dispatcher, event, MESH_MGMT_KIND_STREAM_TICKET_REQUEST,
                             MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_REQUEST) ||
      !mesh_mgmt_crypto_equal_32(event->envelope.header.target_node_id,responder_node_id))
    return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  if (event->envelope.header.issued_at_ms > now_realtime_ms ||
      now_realtime_ms >= event->envelope.header.expires_at_ms)
    return MESH_STREAM_MGMT_TICKET_EXPIRED;
  result = mesh_stream_mgmt_ticket_request_decode_v1(event->envelope.frame.payload,
                                                     event->envelope.frame.payload_len, &request);
  if (result != MESH_STREAM_MGMT_TICKET_OK)
    return result;
  memset(&claims, 0, sizeof(claims));
  memcpy(claims.mesh_id_hash, dispatcher->session.config.expected_mesh_id_hash, 32);
  memcpy(claims.initiator_node_id, dispatcher->session.remote_certificate.managed_node_id, 32);
  memcpy(claims.initiator_principal_key, dispatcher->session.remote_certificate.management_key, 32);
  memcpy(claims.responder_node_id, responder_node_id, 32);
  memcpy(claims.responder_principal_key, responder_principal_key, 32);
  memcpy(claims.stream_id, request.stream_id, sizeof(claims.stream_id));
  claims.stream_epoch = request.stream_epoch;
  claims.admission_generation = request.admission_generation;
  claims.service=request.service;
  bind_result =
      mesh_stream_bind_ticket_issue_v1(store, &claims, now_monotonic_ms, request.ttl_ms, out_ticket);
  if (bind_result != MESH_STREAM_BIND_OK)
    return map_bind_result(bind_result);
  result = mesh_stream_mgmt_ticket_issued_encode_v1(event->envelope.header.message_id, out_ticket,
                                                    output, output_capacity, out_len);
  if (result != MESH_STREAM_MGMT_TICKET_OK) {
    (void)mesh_stream_bind_ticket_invalidate_v1(store, out_ticket->ticket_id, now_monotonic_ms);
    memset(out_ticket, 0, sizeof(*out_ticket));
  }
  return result;
}

mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_prepare_pending_v1(
    const mesh_mgmt_dispatcher_v1_t *dispatcher,const uint8_t *frame,size_t frame_len,
    const uint8_t local_node_id[32],const uint8_t local_principal_key[32],
    const mesh_service_authorizer_v1_t *authority,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    mesh_stream_mgmt_ticket_pending_v1_t *pending) {
  mesh_mgmt_verified_envelope_v1_t envelope;
  mesh_stream_mgmt_ticket_request_v1_t request;
  mesh_stream_mgmt_ticket_pending_v1_t candidate={0};
  if(!pending) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(pending,0,sizeof(*pending));
  if(!dispatcher || !frame || !local_node_id || !local_principal_key ||
      !authority || !authority->authorize || !now_monotonic_ms)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  const mesh_mgmt_session_v1_t *session=&dispatcher->session;
  if(session->state!=MESH_MGMT_SESSION_ESTABLISHED)
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  if(!(session->negotiated.features & MESH_MGMT_FEATURE_STREAM_TICKET))
    return MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE;
  if(frame_len>session->negotiated.max_frame)
    return MESH_STREAM_MGMT_TICKET_RESOURCE_EXHAUSTED;
  if(mesh_mgmt_envelope_verify_v1(frame,frame_len,&envelope)!=MESH_MGMT_ENVELOPE_OK ||
      envelope.frame.kind!=MESH_MGMT_KIND_STREAM_TICKET_REQUEST || envelope.header.forward_budget ||
      session->remote_certificate.principal_type!=MESH_MGMT_PRINCIPAL_NODE ||
      !mesh_mgmt_crypto_equal_32(envelope.header.mesh_id_hash,session->config.expected_mesh_id_hash) ||
      !mesh_mgmt_crypto_equal_32(envelope.header.origin_node_id,local_node_id) ||
      !mesh_mgmt_crypto_equal_32(envelope.header.origin_principal_key,local_principal_key) ||
      !mesh_mgmt_crypto_equal_32(envelope.header.target_node_id,session->remote_certificate.managed_node_id))
    return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  if(envelope.header.issued_at_ms>now_realtime_ms || now_realtime_ms>=envelope.header.expires_at_ms)
    return MESH_STREAM_MGMT_TICKET_EXPIRED;
  mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_request_decode_v1(
      envelope.frame.payload,envelope.frame.payload_len,&request);
  if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
  memcpy(candidate.claims.mesh_id_hash,envelope.header.mesh_id_hash,32);
  memcpy(candidate.claims.initiator_node_id,local_node_id,32);
  memcpy(candidate.claims.initiator_principal_key,local_principal_key,32);
  memcpy(candidate.claims.responder_node_id,session->remote_certificate.managed_node_id,32);
  memcpy(candidate.claims.responder_principal_key,session->remote_certificate.management_key,32);
  memcpy(candidate.claims.stream_id,request.stream_id,sizeof(request.stream_id));
  candidate.claims.stream_epoch=request.stream_epoch;
  candidate.claims.admission_generation=request.admission_generation;
  candidate.claims.service=request.service;
  candidate.authorization_generation=mesh_stream_bind_authorization_v1(authority,&candidate.claims);
  if(!candidate.authorization_generation) return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  memcpy(candidate.request_message_id,envelope.header.message_id,16);
  memcpy(candidate.remote_session_id,session->remote_session_id,16);
  memcpy(candidate.local_connection_id,session->config.connection_id,16);
  candidate.remote_incarnation=session->remote_incarnation;
  candidate.remote_principal_epoch=session->remote_certificate.principal_epoch;
  candidate.remote_certificate_serial=session->remote_certificate.serial;
  candidate.request_started_ms=now_monotonic_ms;
  candidate.ttl_ms=request.ttl_ms;
  *pending=candidate;
  return MESH_STREAM_MGMT_TICKET_OK;
}

mesh_stream_mgmt_ticket_result_t mesh_stream_mgmt_ticket_accept_from_event_v1(
    const mesh_mgmt_dispatcher_v1_t *dispatcher,const mesh_mgmt_dispatch_event_v1_t *event,
    mesh_stream_mgmt_ticket_pending_v1_t *pending,
    const mesh_service_authorizer_v1_t *authority,
    uint64_t now_realtime_ms,uint64_t now_monotonic_ms,
    mesh_stream_bind_requester_ticket_v1_t *out_delivery) {
  uint8_t correlation_id[16];
  mesh_stream_bind_ticket_v1_t ticket;
  if(!out_delivery) return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  memset(out_delivery,0,sizeof(*out_delivery));
  if(!dispatcher || !event || !pending || !authority || !authority->authorize)
    return MESH_STREAM_MGMT_TICKET_INVALID_ARG;
  if(!pending->authorization_generation) return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  const mesh_mgmt_session_v1_t *session=&dispatcher->session;
  if(session->state!=MESH_MGMT_SESSION_ESTABLISHED)
    return MESH_STREAM_MGMT_TICKET_INVALID_STATE;
  if(!(session->negotiated.features & MESH_MGMT_FEATURE_STREAM_TICKET))
    return MESH_STREAM_MGMT_TICKET_UNSUPPORTED_FEATURE;
  if(!event_matches_session(dispatcher,event,MESH_MGMT_KIND_STREAM_TICKET_ISSUED,
      MESH_MGMT_DISPATCH_EVENT_STREAM_TICKET_ISSUED) ||
      !mesh_mgmt_crypto_equal_32(event->envelope.header.target_node_id,pending->claims.initiator_node_id) ||
      !mesh_mgmt_crypto_equal_16(pending->remote_session_id,session->remote_session_id) ||
      !mesh_mgmt_crypto_equal_16(pending->local_connection_id,session->config.connection_id) ||
      pending->remote_incarnation!=session->remote_incarnation ||
      pending->remote_principal_epoch!=session->remote_certificate.principal_epoch ||
      pending->remote_certificate_serial!=session->remote_certificate.serial)
    return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  if(event->envelope.header.issued_at_ms>now_realtime_ms ||
      now_realtime_ms>=event->envelope.header.expires_at_ms)
    return MESH_STREAM_MGMT_TICKET_EXPIRED;
  mesh_stream_mgmt_ticket_result_t rc=mesh_stream_mgmt_ticket_issued_decode_v1(
      event->envelope.frame.payload,event->envelope.frame.payload_len,correlation_id,&ticket);
  if(rc!=MESH_STREAM_MGMT_TICKET_OK) return rc;
  const mesh_stream_bind_claims_v1_t *expected=&pending->claims;
  const mesh_stream_bind_claims_v1_t *received=&ticket.claims;
  if(!mesh_mgmt_crypto_equal_16(correlation_id,pending->request_message_id) ||
      !mesh_mgmt_crypto_equal_32(received->mesh_id_hash,expected->mesh_id_hash) ||
      !mesh_mgmt_crypto_equal_32(received->initiator_node_id,expected->initiator_node_id) ||
      !mesh_mgmt_crypto_equal_32(received->initiator_principal_key,expected->initiator_principal_key) ||
      !mesh_mgmt_crypto_equal_32(received->responder_node_id,expected->responder_node_id) ||
      !mesh_mgmt_crypto_equal_32(received->responder_principal_key,expected->responder_principal_key) ||
      !mesh_mgmt_crypto_equal_32(received->responder_node_id,session->remote_certificate.managed_node_id) ||
      !mesh_mgmt_crypto_equal_32(received->responder_principal_key,session->remote_certificate.management_key) ||
      !mesh_mgmt_crypto_equal_16(received->stream_id,expected->stream_id) ||
      received->stream_epoch!=expected->stream_epoch ||
      received->admission_generation!=expected->admission_generation ||
      !mesh_service_scope_equal_v1(&received->service,&expected->service) ||
      ticket.expires_at_ms-ticket.issued_at_ms>pending->ttl_ms)
    return MESH_STREAM_MGMT_TICKET_AUTH_FAILED;
  rc=map_bind_result(mesh_stream_bind_requester_ticket_accept_v1(&ticket,authority,
      pending->authorization_generation,pending->request_started_ms,now_monotonic_ms,out_delivery));
  if(rc==MESH_STREAM_MGMT_TICKET_OK) memset(pending,0,sizeof(*pending));
  return rc;
}
