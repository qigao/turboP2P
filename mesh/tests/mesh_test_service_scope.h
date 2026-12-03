#ifndef MESH_TEST_SERVICE_SCOPE_H
#define MESH_TEST_SERVICE_SCOPE_H
#include "mesh_service_scope.h"
static mesh_service_scope_v1_t test_service_scope(void) {
    mesh_service_scope_v1_t scope={0};
    scope.network_uid[0]=0x11u;
    scope.service_id[0]=0x22u;
    scope.protocol_id=0x12345678u;
    scope.protocol_major=1u;
    scope.protocol_minor=2u;
    scope.network_generation=3u;
    scope.policy_epoch=4u;
    scope.capabilities=UINT64_C(0x100);
    scope.resource_digest[0]=0x33u;
    return scope;
}
#endif
