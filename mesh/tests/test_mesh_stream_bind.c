#include <tinytest.h>

#include "mesh_stream_bind.h"
#include "mesh_test_service_scope.h"
#include "mesh_test_service_authority.h"

#include <string.h>

#define TEST_NOW_MS 1000u
#define TEST_TTL_MS 5000u
#define TEST_CONFIRM_CHANNEL_OFFSET 72u

static const uint8_t INITIATOR_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

static const uint8_t RESPONDER_PRIVATE_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

typedef struct {
  mesh_stream_bind_store_v1_t store;
  mesh_stream_bind_ticket_v1_t ticket;
  uint8_t channel_binding[32];
  uint64_t authorization_generation;
} bind_fixture_t;

static void fill_bytes(uint8_t *bytes, size_t length, uint8_t first) {
  size_t index = 0;
  for (index = 0; index < length; index++)
    bytes[index] = (uint8_t)(first + index);
}

static mesh_stream_bind_claims_v1_t test_claims(void) {
  mesh_stream_bind_claims_v1_t claims;

  memset(&claims, 0, sizeof(claims));
  fill_bytes(claims.mesh_id_hash, sizeof(claims.mesh_id_hash), 0x10);
  fill_bytes(claims.initiator_node_id, sizeof(claims.initiator_node_id), 0x40);
  fill_bytes(claims.responder_node_id, sizeof(claims.responder_node_id), 0x80);
  fill_bytes(claims.stream_id, sizeof(claims.stream_id), 0xc0);
  claims.stream_epoch = 17u;
  claims.admission_generation = 23u;
  claims.service = test_service_scope();
  check_equal(
      mesh_mgmt_ed25519_public_from_private(INITIATOR_PRIVATE_KEY, claims.initiator_principal_key),
      MESH_MGMT_CRYPTO_OK);
  check_equal(
      mesh_mgmt_ed25519_public_from_private(RESPONDER_PRIVATE_KEY, claims.responder_principal_key),
      MESH_MGMT_CRYPTO_OK);
  return claims;
}

static void fixture_init(bind_fixture_t *fixture, size_t capacity) {
  mesh_stream_bind_store_config_v1_t config;
  mesh_stream_bind_claims_v1_t claims = test_claims();

  memset(fixture, 0, sizeof(*fixture));
  config.capacity = capacity;
  config.max_ttl_ms = TEST_TTL_MS;
  fixture->authorization_generation=1u;
  config.authority=(mesh_service_authorizer_v1_t){test_authorize_service,&fixture->authorization_generation};
  fill_bytes(fixture->channel_binding, sizeof(fixture->channel_binding), 0xe0);
  check_equal(mesh_stream_bind_store_init_v1(&fixture->store, &config), MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_ticket_issue_v1(&fixture->store, &claims, TEST_NOW_MS, TEST_TTL_MS,
                                                &fixture->ticket),
               MESH_STREAM_BIND_OK);
}

static void run_to_confirm(bind_fixture_t *fixture, mesh_stream_bind_initiator_v1_t *initiator,
                           uint8_t init[MESH_STREAM_BIND_INIT_SIZE],
                           uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE],
                           uint8_t confirm[MESH_STREAM_BIND_CONFIRM_SIZE]) {
  memset(initiator, 0, sizeof(*initiator));
  check_equal(mesh_stream_bind_initiator_start_v1(initiator, &fixture->ticket,
                                                   INITIATOR_PRIVATE_KEY, fixture->channel_binding,
                                                   init),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_accept_v1(
                   &fixture->store, init, MESH_STREAM_BIND_INIT_SIZE, RESPONDER_PRIVATE_KEY,
                   fixture->channel_binding, TEST_NOW_MS, accept),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_initiator_confirm_v1(
                   initiator, accept, MESH_STREAM_BIND_ACCEPT_SIZE, INITIATOR_PRIVATE_KEY,
                   fixture->channel_binding, confirm),
               MESH_STREAM_BIND_OK);
}

static void test_round_trip_consumes_ticket_and_rejects_replay(void) {
  bind_fixture_t fixture;
  mesh_stream_bind_initiator_v1_t initiator;
  mesh_stream_bind_ticket_v1_t admitted;
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t confirm[MESH_STREAM_BIND_CONFIRM_SIZE];

  fixture_init(&fixture, 2u);
  run_to_confirm(&fixture, &initiator, init, accept, confirm);
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_OK);
  check_equal(&admitted, &fixture.ticket, sizeof(admitted));
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_REPLAY);
  check_equal(&admitted, &(mesh_stream_bind_ticket_v1_t){0}, sizeof(admitted));
  mesh_stream_bind_store_destroy_v1(&fixture.store);
}

static void test_channel_binding_mismatch_does_not_burn_ticket(void) {
  bind_fixture_t fixture;
  mesh_stream_bind_initiator_v1_t initiator;
  mesh_stream_bind_ticket_v1_t admitted;
  uint8_t wrong_binding[32];
  uint8_t zero_binding[32] = {0};
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t confirm[MESH_STREAM_BIND_CONFIRM_SIZE];

  fixture_init(&fixture, 1u);
  memset(&initiator, 0, sizeof(initiator));
  memcpy(wrong_binding, fixture.channel_binding, sizeof(wrong_binding));
  wrong_binding[0] ^= 0x80u;
  check_equal(mesh_stream_bind_initiator_start_v1(&initiator, &fixture.ticket,
                                                   INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                   init),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, zero_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_INVALID_ARG);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, wrong_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_CHANNEL_MISMATCH);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_initiator_confirm_v1(&initiator, accept, sizeof(accept),
                                                     INITIATOR_PRIVATE_KEY, wrong_binding, confirm),
               MESH_STREAM_BIND_CHANNEL_MISMATCH);
  check_equal(mesh_stream_bind_initiator_confirm_v1(
                   &initiator, accept, sizeof(accept), INITIATOR_PRIVATE_KEY,
                   fixture.channel_binding, confirm),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    wrong_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_CHANNEL_MISMATCH);
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_OK);
  mesh_stream_bind_store_destroy_v1(&fixture.store);
}

static void test_tampering_fails_without_advancing_state(void) {
  bind_fixture_t fixture;
  mesh_stream_bind_initiator_v1_t initiator;
  mesh_stream_bind_ticket_v1_t admitted;
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t valid_accept[MESH_STREAM_BIND_ACCEPT_SIZE];
  uint8_t confirm[MESH_STREAM_BIND_CONFIRM_SIZE];

  fixture_init(&fixture, 1u);
  memset(&initiator, 0, sizeof(initiator));
  check_equal(mesh_stream_bind_initiator_start_v1(&initiator, &fixture.ticket,
                                                   INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                   init),
               MESH_STREAM_BIND_OK);
  init[60] ^= 0x01u;
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_AUTH_FAILED);
  init[60] ^= 0x01u;
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS, valid_accept),
               MESH_STREAM_BIND_OK);

  memcpy(accept, valid_accept, sizeof(accept));
  accept[sizeof(accept) - 1u] ^= 0x01u;
  check_equal(mesh_stream_bind_initiator_confirm_v1(&initiator, accept, sizeof(accept),
                                                     INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                     confirm),
               MESH_STREAM_BIND_AUTH_FAILED);
  check_equal(mesh_stream_bind_initiator_confirm_v1(&initiator, valid_accept, sizeof(valid_accept),
                                                     INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                     confirm),
               MESH_STREAM_BIND_OK);
  confirm[TEST_CONFIRM_CHANNEL_OFFSET] ^= 0x01u;
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_CHANNEL_MISMATCH);
  confirm[TEST_CONFIRM_CHANNEL_OFFSET] ^= 0x01u;
  confirm[sizeof(confirm) - 1u] ^= 0x01u;
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_AUTH_FAILED);
  confirm[sizeof(confirm) - 1u] ^= 0x01u;
  check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store, confirm, sizeof(confirm),
                                                    fixture.channel_binding, TEST_NOW_MS, &admitted),
               MESH_STREAM_BIND_OK);
  mesh_stream_bind_store_destroy_v1(&fixture.store);
}

static void test_expiry_and_capacity_are_bounded(void) {
  bind_fixture_t fixture;
  mesh_stream_bind_claims_v1_t claims = test_claims();
  mesh_stream_bind_ticket_v1_t ticket;
  mesh_stream_bind_initiator_v1_t initiator;
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE];

  fixture_init(&fixture, 1u);
  memset(&initiator, 0, sizeof(initiator));
  check_equal(mesh_stream_bind_initiator_start_v1(&initiator, &fixture.ticket,
                                                   INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                   init),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS + TEST_TTL_MS, accept),
               MESH_STREAM_BIND_EXPIRED);
  check_equal(
      mesh_stream_bind_ticket_issue_v1(&fixture.store, &claims, TEST_NOW_MS, TEST_TTL_MS, &ticket),
      MESH_STREAM_BIND_RESOURCE_EXHAUSTED);
  check_equal(mesh_stream_bind_ticket_sweep_v1(&fixture.store, TEST_NOW_MS + TEST_TTL_MS - 1u),
                0u);
  check_equal(mesh_stream_bind_ticket_sweep_v1(&fixture.store, TEST_NOW_MS + TEST_TTL_MS), 1u);
  check_equal(mesh_stream_bind_ticket_issue_v1(&fixture.store, &claims, TEST_NOW_MS + TEST_TTL_MS,
                                                TEST_TTL_MS, &ticket),
               MESH_STREAM_BIND_OK);
  mesh_stream_bind_store_destroy_v1(&fixture.store);
}

static void test_role_reflection_and_wrong_private_key_are_rejected(void) {
  mesh_stream_bind_store_v1_t store;
  uint64_t authorization_generation=1u;
  mesh_stream_bind_store_config_v1_t config = {1u, TEST_TTL_MS,{test_authorize_service,&authorization_generation}};
  mesh_stream_bind_claims_v1_t claims = test_claims();
  mesh_stream_bind_ticket_v1_t ticket;
  mesh_stream_bind_initiator_v1_t initiator;
  uint8_t channel_binding[32];
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];

  memset(&store, 0, sizeof(store));
  memset(&initiator, 0, sizeof(initiator));
  fill_bytes(channel_binding, sizeof(channel_binding), 0xe0);
  check_equal(mesh_stream_bind_store_init_v1(&store, &config), MESH_STREAM_BIND_OK);
  memcpy(claims.responder_principal_key, claims.initiator_principal_key, 32);
  check_equal(mesh_stream_bind_ticket_issue_v1(&store, &claims, TEST_NOW_MS, TEST_TTL_MS, &ticket),
               MESH_STREAM_BIND_INVALID_ARG);
  claims = test_claims();
  check_equal(mesh_stream_bind_ticket_issue_v1(&store, &claims, TEST_NOW_MS, TEST_TTL_MS, &ticket),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_initiator_start_v1(&initiator, &ticket, RESPONDER_PRIVATE_KEY,
                                                   channel_binding, init),
               MESH_STREAM_BIND_AUTH_FAILED);
  mesh_stream_bind_store_destroy_v1(&store);
}

static void test_invalid_frames_and_explicit_invalidation_fail_closed(void) {
  bind_fixture_t fixture;
  mesh_stream_bind_initiator_v1_t initiator;
  uint8_t init[MESH_STREAM_BIND_INIT_SIZE];
  uint8_t accept[MESH_STREAM_BIND_ACCEPT_SIZE];

  fixture_init(&fixture, 1u);
  memset(&initiator, 0, sizeof(initiator));
  check_equal(mesh_stream_bind_initiator_start_v1(&initiator, &fixture.ticket,
                                                   INITIATOR_PRIVATE_KEY, fixture.channel_binding,
                                                   init),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init) - 1u,
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_INVALID_FRAME);
  check_equal(mesh_stream_bind_responder_abort_init_v1(&fixture.store, init, sizeof(init) - 1u,
                                                        TEST_NOW_MS),
               MESH_STREAM_BIND_INVALID_FRAME);
  check_equal(mesh_stream_bind_responder_abort_init_v1(&fixture.store, init, sizeof(init),
                                                        TEST_NOW_MS),
               MESH_STREAM_BIND_OK);
  check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store, init, sizeof(init),
                                                    RESPONDER_PRIVATE_KEY, fixture.channel_binding,
                                                    TEST_NOW_MS, accept),
               MESH_STREAM_BIND_REPLAY);
  mesh_stream_bind_store_destroy_v1(&fixture.store);
}

spec("mesh stream secure bind") {
  describe("one-time identity and TLS channel binding") {
    it("completes mutual transcript authentication and rejects replay") {
      test_round_trip_consumes_ticket_and_rejects_replay();
    }
    it("rejects another TLS channel without burning the ticket") {
      test_channel_binding_mismatch_does_not_burn_ticket();
    }
    it("rejects tampering at every handshake stage without hidden progress") {
      test_tampering_fails_without_advancing_state();
    }
    it("binds exact canonical Network, service, protocol and resource claims without v1 fallback") {
      bind_fixture_t fixture;
      fixture_init(&fixture,1u);
      mesh_stream_bind_claims_v1_t claims=fixture.ticket.claims;
      mesh_stream_bind_ticket_v1_t invalid;
      memset(&claims.service,0,sizeof(claims.service));
      check_equal(mesh_stream_bind_ticket_issue_v1(&fixture.store,&claims,
          TEST_NOW_MS,TEST_TTL_MS,&invalid),MESH_STREAM_BIND_INVALID_ARG);
      uint8_t encoded[MESH_SERVICE_SCOPE_WIRE_SIZE];
      mesh_service_scope_v1_t decoded={0};
      check_true(mesh_service_scope_encode_v1(&fixture.ticket.claims.service,encoded));
      check_equal(encoded[48],0x12u);
      check_equal(encoded[51],0x78u);
      check_true(mesh_service_scope_decode_v1(encoded,sizeof(encoded),&decoded));
      check_true(mesh_service_scope_equal_v1(&decoded,&fixture.ticket.claims.service));
      check_false(mesh_service_scope_decode_v1(encoded,sizeof(encoded)-1u,&decoded));
      const size_t service_offsets[]={0u,16u,48u,52u,54u,56u,64u,72u,80u};
      for (size_t i=0u;i<sizeof(service_offsets)/sizeof(service_offsets[0]);++i) {
        mesh_stream_bind_ticket_v1_t altered=fixture.ticket;
        uint8_t wrong[MESH_SERVICE_SCOPE_WIRE_SIZE];
        memcpy(wrong,encoded,sizeof(wrong));
        wrong[service_offsets[i]]^=0x80u;
        check_true(mesh_service_scope_decode_v1(wrong,sizeof(wrong),&altered.claims.service));
        mesh_stream_bind_initiator_v1_t initiator={0};
        uint8_t init[MESH_STREAM_BIND_INIT_SIZE],accept[MESH_STREAM_BIND_ACCEPT_SIZE];
        /* This is correctly signed by the expected initiator, but it is
         * not the exact scope in the responder-owned authorization ticket. */
        check_equal(mesh_stream_bind_initiator_start_v1(&initiator,&altered,
            INITIATOR_PRIVATE_KEY,fixture.channel_binding,init),MESH_STREAM_BIND_OK);
        check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store,init,sizeof(init),
            RESPONDER_PRIVATE_KEY,fixture.channel_binding,TEST_NOW_MS,accept),
            MESH_STREAM_BIND_AUTH_FAILED);
        check_equal(fixture.store.entries[0].state,MESH_STREAM_BIND_TICKET_ISSUED);
      }
      mesh_stream_bind_initiator_v1_t initiator={0};
      uint8_t init[MESH_STREAM_BIND_INIT_SIZE],accept[MESH_STREAM_BIND_ACCEPT_SIZE],
              confirm[MESH_STREAM_BIND_CONFIRM_SIZE];
      check_equal(mesh_stream_bind_initiator_start_v1(&initiator,&fixture.ticket,
          INITIATOR_PRIVATE_KEY,fixture.channel_binding,init),MESH_STREAM_BIND_OK);
      check_equal(init[5],2u);
      init[5]=1u;
      check_equal(mesh_stream_bind_responder_accept_v1(&fixture.store,init,sizeof(init),
          RESPONDER_PRIVATE_KEY,fixture.channel_binding,TEST_NOW_MS,accept),
          MESH_STREAM_BIND_INVALID_FRAME);
      run_to_confirm(&fixture,&initiator,init,accept,confirm);
      mesh_stream_bind_ticket_v1_t admitted={0};
      check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store,confirm,sizeof(confirm),
          fixture.channel_binding,TEST_NOW_MS,&admitted),MESH_STREAM_BIND_OK);
      check_true(mesh_service_scope_equal_v1(&admitted.claims.service,&fixture.ticket.claims.service));
      mesh_stream_bind_store_destroy_v1(&fixture.store);
    }
    it("denies issuance without a live grant and fences old tickets after regrant") {
      bind_fixture_t fixture;
      fixture_init(&fixture,2u);
      mesh_stream_bind_ticket_v1_t other={0},admitted={0};
      mesh_stream_bind_initiator_v1_t initiator={0};
      uint8_t init[MESH_STREAM_BIND_INIT_SIZE],accept[MESH_STREAM_BIND_ACCEPT_SIZE],
              confirm[MESH_STREAM_BIND_CONFIRM_SIZE];
      run_to_confirm(&fixture,&initiator,init,accept,confirm);
      fixture.authorization_generation=0u;
      check_equal(mesh_stream_bind_ticket_issue_v1(&fixture.store,&fixture.ticket.claims,
          TEST_NOW_MS,TEST_TTL_MS,&other),MESH_STREAM_BIND_AUTH_FAILED);
      check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store,confirm,sizeof(confirm),
          fixture.channel_binding,TEST_NOW_MS,&admitted),MESH_STREAM_BIND_AUTH_FAILED);
      fixture.authorization_generation=2u;
      check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store,confirm,sizeof(confirm),
          fixture.channel_binding,TEST_NOW_MS,&admitted),MESH_STREAM_BIND_AUTH_FAILED);
      check_equal(mesh_stream_bind_ticket_issue_v1(&fixture.store,&fixture.ticket.claims,
          TEST_NOW_MS,TEST_TTL_MS,&other),MESH_STREAM_BIND_OK);
      fixture.ticket=other;
      run_to_confirm(&fixture,&initiator,init,accept,confirm);
      check_equal(mesh_stream_bind_responder_finish_v1(&fixture.store,confirm,sizeof(confirm),
          fixture.channel_binding,TEST_NOW_MS,&admitted),MESH_STREAM_BIND_OK);
      mesh_stream_bind_store_destroy_v1(&fixture.store);
    }
    it("converts issuer monotonic lifetime once using original requester start and grant") {
      bind_fixture_t fixture;
      fixture_init(&fixture,1u);
      mesh_service_authorizer_v1_t authority={test_authorize_service,&fixture.authorization_generation};
      mesh_stream_bind_requester_ticket_v1_t delivery={0};
      const uint64_t started=9000000u,now=9000123u;
      check_true(now>fixture.ticket.expires_at_ms);
      check_equal(mesh_stream_bind_requester_ticket_accept_v1(&fixture.ticket,&authority,
          fixture.authorization_generation,started,now,&delivery),MESH_STREAM_BIND_OK);
      check_equal(started+TEST_TTL_MS,delivery.deadline_ms);
      check_equal(fixture.ticket.expires_at_ms,delivery.ticket.expires_at_ms);
      check_equal(mesh_stream_bind_requester_ticket_accept_v1(&fixture.ticket,&authority,
          fixture.authorization_generation,started,started+TEST_TTL_MS,&delivery),MESH_STREAM_BIND_EXPIRED);
      check_equal(0u,delivery.deadline_ms);
      fixture.authorization_generation++;
      check_equal(mesh_stream_bind_requester_ticket_accept_v1(&fixture.ticket,&authority,1u,
          started,now,&delivery),MESH_STREAM_BIND_AUTH_FAILED);
      check_equal(0u,delivery.authorization_generation);
      mesh_stream_bind_store_destroy_v1(&fixture.store);
    }
    it("bounds capacity and reclaims only expired tickets") {
      test_expiry_and_capacity_are_bounded();
    }
    it("binds initiator and responder roles to distinct management keys") {
      test_role_reflection_and_wrong_private_key_are_rejected();
    }
    it("rejects truncated input and preserves invalidation tombstones") {
      test_invalid_frames_and_explicit_invalidation_fail_closed();
    }
  }
}
