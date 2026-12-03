#ifndef MESH_TEST_EXECUTION_OBJECT_FIXTURE_H
#define MESH_TEST_EXECUTION_OBJECT_FIXTURE_H
#include "m3_chunk_store.h"
#include "mesh_mgmt_execution.h"
#include <string.h>
#define TEST_OBJECT_BYTES 131072u
#define TEST_OBJECT_CHUNK 65536u
static void fill_test_object(uint8_t bytes[TEST_OBJECT_BYTES]) {
  memset(bytes,0,TEST_OBJECT_BYTES);
  bytes[TEST_OBJECT_CHUNK-2u]=0x12u;
  bytes[TEST_OBJECT_CHUNK-1u]=0x34u;
  bytes[TEST_OBJECT_CHUNK]=0x56u;
  bytes[TEST_OBJECT_CHUNK+1u]=0x78u;
}
static void fill_object_request(mesh_mgmt_execution_request_v1_t *request,
    const m3_chunk_cid_v1_t *cid) {
  request->input_kind=MESH_MGMT_EXECUTION_INPUT_M3_OBJECT;
  request->input_length=cid->size;
  request->inline_input_size=0u;
  memcpy(request->input_digest,cid->digest,32u);
}
#endif
