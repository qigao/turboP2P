#ifndef MESH_NETWORK_RESOURCE_ID_H
#define MESH_NETWORK_RESOURCE_ID_H

#include "mesh_control_primitives.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Derive the canonical resource identifier from mesh_id and Network UID. */
mesh_control_result_t mesh_network_resource_id_v1(
    const uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE],
    const uint8_t network_uid[MESH_CONTROL_ID_SIZE],
    uint8_t out_resource_id[MESH_CONTROL_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
