#ifndef MESH_TEST_SERVICE_AUTHORITY_H
#define MESH_TEST_SERVICE_AUTHORITY_H
#include "mesh_service_authority.h"
static uint64_t test_authorize_service(void *context,const mesh_service_claim_v1_t *claim) {
  (void)claim;
  return *(const uint64_t *)context;
}
#endif
