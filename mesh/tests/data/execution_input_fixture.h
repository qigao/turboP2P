#ifndef MESH_TEST_EXECUTION_INPUT_FIXTURE_H
#define MESH_TEST_EXECUTION_INPUT_FIXTURE_H
#include "mesh_mgmt_execution.h"
#include <openssl/evp.h>
#include <string.h>

/* The signed request contains the actual four bytes and their SHA-256. */
static void fill_inline_input(mesh_mgmt_execution_request_v1_t *request) {
  static const uint8_t input[]={0x12,0x34,0x56,0x78};
  unsigned int size=0u;
  request->input_kind=MESH_MGMT_EXECUTION_INPUT_INLINE;
  request->input_length=sizeof(input);
  request->inline_input_size=sizeof(input);
  memcpy(request->inline_input,input,sizeof(input));
  check_equal(EVP_Digest(input,sizeof(input),request->input_digest,&size,
                         EVP_sha256(),NULL),1);
  check_equal(size,32u);
}
#endif
