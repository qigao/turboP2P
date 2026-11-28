#ifndef MESH_TEST_EXECUTION_OUTPUT_FIXTURE_H
#define MESH_TEST_EXECUTION_OUTPUT_FIXTURE_H
#include <openssl/evp.h>
#include <stdint.h>
static void expected_output_digest(uint8_t digest[32],int empty) {
  const uint8_t bytes[]={0x56,0x78,0x12,0x34};
  unsigned int size=0;
  check_equal(EVP_Digest(bytes,empty?0u:sizeof(bytes),digest,&size,EVP_sha256(),NULL),1);
  check_equal(size,32u);
}
#endif
