#include "mesh_network_resource_id.h"

#include <crypto/sha256.h>

#include <string.h>

mesh_control_result_t mesh_network_resource_id_v1(
    const uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE],
    const uint8_t network_uid[MESH_CONTROL_ID_SIZE],
    uint8_t out_resource_id[MESH_CONTROL_DIGEST_SIZE]) {
  static const uint8_t domain[] = "mesh-network/v1";
  uint8_t input[(sizeof(domain) - 1u) + MESH_CONTROL_DIGEST_SIZE +
                MESH_CONTROL_ID_SIZE];
  if (!mesh_id || !network_uid || !out_resource_id)
    return MESH_CONTROL_INVALID_ARG;
  memcpy(input, domain, sizeof(domain) - 1u);
  memcpy(input + sizeof(domain) - 1u, mesh_id, MESH_CONTROL_DIGEST_SIZE);
  memcpy(input + sizeof(domain) - 1u + MESH_CONTROL_DIGEST_SIZE,
         network_uid, MESH_CONTROL_ID_SIZE);
  if (salts_crypto_sha256(input, sizeof(input), out_resource_id) !=
      SALTS_CRYPTO_OK) {
    memset(input, 0, sizeof(input));
    return MESH_CONTROL_INVALID_STATE;
  }
  memset(input, 0, sizeof(input));
  return MESH_CONTROL_OK;
}
