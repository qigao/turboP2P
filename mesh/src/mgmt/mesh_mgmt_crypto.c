#include "mesh_mgmt_crypto.h"

#include <crypto/ed25519.h>
#include <monocypher.h>

#include <string.h>

/* RFC 8032 pure Ed25519 (SHA-512) comes from Salts::salts_crypto, preserving
 * wire compatibility with every signed envelope and peer record.  BLAKE2b-256,
 * constant-time compare and secure wipe use vendored Monocypher. */

mesh_mgmt_crypto_result_t
mesh_mgmt_ed25519_public_from_private(const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
                                      uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE]) {
  if (!public_key) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  memset(public_key, 0, MESH_MGMT_ED25519_PUBLIC_KEY_SIZE);
  if (!private_key) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  if (salts_crypto_ed25519_public_key(private_key, public_key) != SALTS_CRYPTO_OK) {
    memset(public_key, 0, MESH_MGMT_ED25519_PUBLIC_KEY_SIZE);
    return MESH_MGMT_CRYPTO_FAILURE;
  }
  return MESH_MGMT_CRYPTO_OK;
}

mesh_mgmt_crypto_result_t
mesh_mgmt_ed25519_sign(const uint8_t private_key[MESH_MGMT_ED25519_PRIVATE_KEY_SIZE],
                       const uint8_t *message, size_t message_len,
                       uint8_t signature[MESH_MGMT_ED25519_SIGNATURE_SIZE]) {
  if (!signature) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  memset(signature, 0, MESH_MGMT_ED25519_SIGNATURE_SIZE);
  if (!private_key || (!message && message_len != 0u)) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  if (salts_crypto_ed25519_sign(private_key, message, message_len, signature) !=
      SALTS_CRYPTO_OK) {
    memset(signature, 0, MESH_MGMT_ED25519_SIGNATURE_SIZE);
    return MESH_MGMT_CRYPTO_FAILURE;
  }
  return MESH_MGMT_CRYPTO_OK;
}

mesh_mgmt_crypto_result_t
mesh_mgmt_ed25519_verify(const uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE],
                         const uint8_t *message, size_t message_len,
                         const uint8_t signature[MESH_MGMT_ED25519_SIGNATURE_SIZE]) {
  int rc;
  if (!public_key || (!message && message_len != 0u) || !signature) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  rc = salts_crypto_ed25519_verify(public_key, message, message_len, signature);
  if (rc == SALTS_CRYPTO_OK) {
    return MESH_MGMT_CRYPTO_OK;
  }
  if (rc == SALTS_CRYPTO_EVERIFY) {
    return MESH_MGMT_CRYPTO_AUTH_FAILED;
  }
  return MESH_MGMT_CRYPTO_FAILURE;
}

mesh_mgmt_crypto_result_t mesh_mgmt_blake2b_256(const uint8_t *message, size_t message_len,
                                                uint8_t digest[MESH_MGMT_BLAKE2B_256_SIZE]) {
  static const uint8_t empty_input = 0u;
  if (!digest) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  memset(digest, 0, MESH_MGMT_BLAKE2B_256_SIZE);
  if (!message && message_len != 0u) {
    return MESH_MGMT_CRYPTO_INVALID_ARG;
  }
  crypto_blake2b(digest, MESH_MGMT_BLAKE2B_256_SIZE,
                 message_len != 0u ? message : &empty_input, message_len);
  return MESH_MGMT_CRYPTO_OK;
}

int mesh_mgmt_crypto_equal_32(const uint8_t lhs[MESH_MGMT_BLAKE2B_256_SIZE],
                              const uint8_t rhs[MESH_MGMT_BLAKE2B_256_SIZE]) {
  if (!lhs || !rhs) {
    return 0;
  }
  return crypto_verify32(lhs, rhs) == 0 ? 1 : 0;
}

int mesh_mgmt_crypto_equal_16(const uint8_t lhs[16], const uint8_t rhs[16]) {
  if (!lhs || !rhs) {
    return 0;
  }
  return crypto_verify16(lhs, rhs) == 0 ? 1 : 0;
}

void mesh_mgmt_crypto_wipe(void *data, size_t length) {
  if (data && length != 0u) {
    crypto_wipe(data, length);
  }
}
