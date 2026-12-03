#ifndef MESH_TEST_CERTIFIED_FABRIC_H
#define MESH_TEST_CERTIFIED_FABRIC_H
#include "mesh_test_security.h"
#include "mesh_test_service_certificate.h"
#include "mesh_test_service_scope.h"
#include <crypto/sha256.h>
#include <stdio.h>
#include <time.h>

typedef struct {
  mesh_fabric_t *fabric[2];
  mesh_network_t *network[2];
  mesh_service_authority_v1_t authority[2];
  uint8_t certificate[2][MESH_MGMT_CERTIFICATE_V1_SIZE],renewed[MESH_MGMT_CERTIFICATE_V1_SIZE];
  mesh_service_claim_v1_t claim;
  uint64_t grant[2];
} live_service_t;

static void live_service_fabric_setup(live_service_t *live,const uint8_t initiator_key[32],
    const uint8_t responder_key[32],int base_port,uint16_t mtu) {
  memset(live,0,sizeof(*live));
  const uint8_t seed[32]={0x71},cert_seed[32]={0x78};
  uint8_t cert_issuer[32];
  check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(cert_seed,cert_issuer));
  uint8_t private_keys[2][32],ids[2][32];
  char address[64];
  (void)snprintf(address,sizeof(address),"127.0.0.1:%d",base_port+1);
  const char *bootstrap[]={address};
  mesh_network_issuer_v1_t issuer={0};
  memset(issuer.key_id,0x72,32u);
  check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(seed,issuer.public_key));
  check_true(mesh_test_security_initialize());
  for(size_t i=0;i<2u;++i) {
    memset(private_keys[i],(int)((i+1u)*0x11u),32u);
    check_equal(P2P_OK,p2p_public_key_from_private_key(private_keys[i],ids[i]));
  }
  const char *trusted[]={mesh_test_security_trusted_ids[0],mesh_test_security_trusted_ids[1]};
  mesh_service_claim_v1_t *claim=&live->claim;
  check_equal(SALTS_CRYPTO_OK,salts_crypto_sha256("service-stream",14u,claim->mesh_id_hash));
  claim->service=test_service_scope();
  memset(claim->initiator_node_id,0x21,32u); memset(claim->responder_node_id,0x32,32u);
  check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(initiator_key,claim->initiator_principal_key));
  check_equal(MESH_MGMT_CRYPTO_OK,mesh_mgmt_ed25519_public_from_private(responder_key,claim->responder_principal_key));
  const uint64_t now=(uint64_t)time(NULL),cert_now=realtime_ms();
  service_test_certificate(claim,0,ids[0],cert_seed,1u,1u,cert_now-1000u,cert_now+3600000u,live->certificate[0]);
  service_test_certificate(claim,1,ids[1],cert_seed,1u,2u,cert_now-1000u,cert_now+3600000u,live->certificate[1]);
  service_test_certificate(claim,1,ids[1],cert_seed,2u,3u,cert_now-1000u,cert_now+3600000u,live->renewed);
  for(size_t i=0;i<2u;++i) {
    mesh_fabric_config_v2_t cfg;
    mesh_fabric_config_init_v2(&cfg);
    cfg.underlay.listen_port=base_port+(int)i; cfg.underlay.network_id="service-stream";
    cfg.underlay.identity_private_key=private_keys[i]; cfg.underlay.identity_private_key_size=32u;
    cfg.underlay.peer_allow_node_ids=trusted; cfg.underlay.peer_allow_node_id_count=2;
    if(!i) { cfg.underlay.bootstrap_peers=bootstrap; cfg.underlay.bootstrap_count=1; }
    cfg.trusted_issuers=&issuer; cfg.trusted_issuer_count=1u;
    check_equal(MESH_OK,mesh_fabric_create_v2(&cfg,&live->fabric[i]));
    mesh_network_spec_v2_t spec={0};
    spec.struct_size=sizeof(spec); spec.name="stream-service";
    memcpy(spec.network_uid.bytes,claim->service.network_uid,16u);
    spec.generation=claim->service.network_generation; spec.policy_epoch=claim->service.policy_epoch;
    spec.mtu=mtu; spec.lifecycle=MESH_NETWORK_ACTIVE; spec.attach_mode=MESH_NETWORK_ATTACH_USERSPACE;
    spec.authorized_peer_count=1u; spec.authorized_peer_node_ids=ids[1u-i];
    mesh_network_membership_ticket_v1_t *member=&spec.local_membership;
    memcpy(member->mesh_id,claim->mesh_id_hash,32u); member->network_uid=spec.network_uid;
    memcpy(member->membership_id,ids[i],16u); memcpy(member->managed_node_id,ids[i],32u);
    check_equal(MESH_OK,mesh_network_public_key_digest_v1(ids[i],member->node_public_key_digest));
    member->network_generation=spec.generation; member->policy_epoch=spec.policy_epoch;
    member->membership_generation=1u; member->node_key_epoch=1u;
    member->issued_at_unix_s=now-1u; member->not_before_unix_s=now-1u; member->not_after_unix_s=now+3600u;
    memcpy(member->issuer_key_id,issuer.key_id,32u);
    check_equal(MESH_OK,mesh_network_membership_ticket_sign_v1(member,seed));
    check_equal(MESH_OK,mesh_fabric_attach_network_v2(live->fabric[i],&spec,&live->network[i]));
    check_equal(MESH_OK,mesh_service_authority_init_v1(&live->authority[i],live->fabric[i],
        claim->mesh_id_hash,cert_issuer,4u,2u));
  }
  check_equal(MESH_OK,mesh_fabric_start_v2(live->fabric[1]));
  check_equal(MESH_OK,mesh_fabric_start_v2(live->fabric[0]));
  const uint64_t deadline=monotonic_ms()+5000u;
  int ready=0;
  while(monotonic_ms()<deadline) {
    for(size_t i=0;i<2u;++i) check_equal(MESH_OK,mesh_fabric_poll_v2(live->fabric[i],1));
    mesh_fabric_member_link_v1_t left={0},right={0};
    if(mesh_network_get_member_link_v1(live->network[0],ids[1],&left)==MESH_OK &&
       mesh_network_get_member_link_v1(live->network[1],ids[0],&right)==MESH_OK &&
       left.state==MESH_FABRIC_MEMBER_READY && right.state==MESH_FABRIC_MEMBER_READY) { ready=1; break; }
  }
  check_true(ready);
}
static void live_service_destroy(live_service_t *live) {
  for(size_t i=0;i<2u;++i) {
    mesh_service_authority_destroy_v1(&live->authority[i]);
    check_equal(MESH_OK,mesh_fabric_destroy_v2(live->fabric[i]));
  }
}
#endif
