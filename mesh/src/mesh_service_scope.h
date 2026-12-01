#ifndef TURBO_P2P_MESH_SERVICE_SCOPE_H
#define TURBO_P2P_MESH_SERVICE_SCOPE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical application authorization scope within one logical Mesh Network.
 * Protocol ID/version select the service's wire contract, not permissions.
 * capabilities is interpreted by that service only, never as MMP roles or
 * network feature flags. resource_digest identifies the exact authorized
 * resource (including an explicit service-wide resource when appropriate).
 * Generations refer to the authority's current Network/policy snapshot.
 * A valid scope is structural evidence, NOT proof of permission: the trusted
 * issuer must authorize it against live membership and service policy before
 * issuing a ticket. The owner must revoke channels when that fact changes.
 */
#define MESH_SERVICE_SCOPE_WIRE_SIZE 112u
/* Reserved for independently authorized MMP associations, not Stream tickets. */
#define MESH_MANAGEMENT_ASSOCIATION_PROTOCOL_ID 4u
typedef struct {
    uint8_t network_uid[16];
    uint8_t service_id[32];
    uint32_t protocol_id;
    uint16_t protocol_major;
    uint16_t protocol_minor;
    uint64_t network_generation;
    uint64_t policy_epoch;
    uint64_t capabilities;
    uint8_t resource_digest[32];
} mesh_service_scope_v1_t;

int mesh_service_scope_valid_v1(const mesh_service_scope_v1_t *scope);
/* Fixed big-endian encoding, no native structure padding. */
int mesh_service_scope_encode_v1(const mesh_service_scope_v1_t *scope,
                                  uint8_t output[MESH_SERVICE_SCOPE_WIRE_SIZE]);
int mesh_service_scope_decode_v1(const uint8_t *input,size_t length,
                                  mesh_service_scope_v1_t *scope);
int mesh_service_scope_equal_v1(const mesh_service_scope_v1_t *a,
                                 const mesh_service_scope_v1_t *b);

#ifdef __cplusplus
}
#endif
#endif
