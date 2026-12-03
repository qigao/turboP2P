#include "mesh_mgmt_codec.h"
#include "mesh_mgmt_wire.h"

#include <string.h>

/* Shared canonical TLV reader; identity verification does not need the MMP frame codec. */
void mesh_mgmt_tlv_reader_init(mesh_mgmt_tlv_reader_t *reader,
                               const uint8_t *bytes,
                               size_t length) {
    if (!reader) {
        return;
    }
    memset(reader, 0, sizeof(*reader));
    reader->bytes = bytes;
    reader->length = length;
}

int mesh_mgmt_tlv_reader_next(mesh_mgmt_tlv_reader_t *reader,
                              mesh_mgmt_tlv_view_t *out_field) {
    size_t remaining = 0;
    uint16_t field_id = 0;
    uint16_t field_length = 0;

    if (!reader || !out_field || (!reader->bytes && reader->length != 0u) ||
        reader->offset > reader->length) {
        return -1;
    }
    memset(out_field, 0, sizeof(*out_field));
    if (reader->offset == reader->length) {
        return 0;
    }

    remaining = reader->length - reader->offset;
    if (remaining < MESH_MGMT_TLV_PREFIX_SIZE) {
        return -1;
    }
    field_id = mesh_mgmt_wire_read_u16(reader->bytes + reader->offset);
    field_length = mesh_mgmt_wire_read_u16(
        reader->bytes + reader->offset + sizeof(uint16_t));
    if (reader->has_previous && field_id <= reader->previous_field_id) {
        return -1;
    }
    if ((size_t)field_length > remaining - MESH_MGMT_TLV_PREFIX_SIZE) {
        return -1;
    }

    out_field->field_id = field_id;
    out_field->value = reader->bytes + reader->offset +
                       MESH_MGMT_TLV_PREFIX_SIZE;
    out_field->value_len = field_length;
    reader->offset += MESH_MGMT_TLV_PREFIX_SIZE + (size_t)field_length;
    reader->previous_field_id = field_id;
    reader->has_previous = 1;
    return 1;
}

