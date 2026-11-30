#ifndef MESH_TEST_SERVICE_CERTIFICATE_H
#define MESH_TEST_SERVICE_CERTIFICATE_H
#include "mesh_service_authority.h"
#include <core/clock.h>
#include <tinytest.h>
#include <string.h>

/* Existing certificate issuer and verifier are used by the native fixtures.
 * No test-only identity proof type or bypass of the authority enrollment. */
static void service_test_certificate(const mesh_service_claim_v1_t *claim,
    int responder,const uint8_t member[32],const uint8_t seed[32],
    uint64_t epoch,uint64_t serial,uint64_t start,uint64_t end,
    uint8_t wire[MESH_MGMT_CERTIFICATE_V1_SIZE]) {
    mesh_mgmt_certificate_claims_v1_t cert={0};
    cert.principal_type=MESH_MGMT_PRINCIPAL_NODE;
    memcpy(cert.mesh_id_hash,claim->mesh_id_hash,32u);
    memcpy(cert.managed_node_id,responder?claim->responder_node_id:claim->initiator_node_id,32u);
    memcpy(cert.management_key,responder?claim->responder_principal_key:claim->initiator_principal_key,32u);
    memcpy(cert.transport_peer_id,member,32u);
    cert.roles=MESH_MGMT_ROLE_OBSERVER;
    cert.principal_epoch=epoch; cert.serial=serial;
    cert.not_before_ms=start; cert.expires_at_ms=end;
    size_t size=0;
    check_equal(MESH_MGMT_IDENTITY_OK,mesh_mgmt_certificate_issue_v1(&cert,seed,wire,
        MESH_MGMT_CERTIFICATE_V1_SIZE,&size));
    check_equal(MESH_MGMT_CERTIFICATE_V1_SIZE,size);
}
#endif
