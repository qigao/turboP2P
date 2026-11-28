#include "mesh_control_controller_session.h"
#include "mesh_control_controller_chttp.h"
#include "mesh_control_agent_http_client.h"
#include "mesh_control_agent_runtime.h"
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "mesh_control_mmp.h"
#include "mesh_control_status.h"
#include <core/clock.h>
#include <threads/threads.h>
#include "tinytest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t TEST_PRIVATE_KEY[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

typedef struct {
  uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE];
  uint8_t public_key[MESH_MGMT_ED25519_PUBLIC_KEY_SIZE];
  uint8_t tls_digest[MESH_CONTROL_DIGEST_SIZE];
  uint64_t policy_generation;
} test_identity_t;

static void fill_bytes(uint8_t *output, size_t size, uint8_t seed) {
  size_t index;
  for (index = 0u; index < size; ++index)
    output[index] = (uint8_t)(seed + index);
}

static mesh_control_result_t authorize_identity(
    void *context, const uint8_t claimed_node_id[MESH_CONTROL_NODE_ID_SIZE],
    const uint8_t actual_tls_digest[MESH_CONTROL_DIGEST_SIZE],
    mesh_control_agent_sync_hello_policy_v1_t *out_policy) {
  test_identity_t *identity = (test_identity_t *)context;
  if (!identity || !out_policy ||
      !mesh_mgmt_crypto_equal_32(identity->node_id, claimed_node_id) ||
      !mesh_mgmt_crypto_equal_32(identity->tls_digest, actual_tls_digest))
    return MESH_CONTROL_UNAUTHORIZED;
  memset(out_policy, 0, sizeof(*out_policy));
  memcpy(out_policy->expected_node_id, identity->node_id,
         sizeof(out_policy->expected_node_id));
  memcpy(out_policy->expected_management_public_key, identity->public_key,
         sizeof(out_policy->expected_management_public_key));
  out_policy->minimum_certificate_serial = 10u;
  out_policy->maximum_certificate_serial = 11u;
  out_policy->identity_policy_generation = identity->policy_generation;
  return MESH_CONTROL_OK;
}

static char *make_path(char **out_directory) {
  char *directory = tt_make_temp_dir("mesh-controller-session");
  char *path;
  size_t size;
  if (!directory) return NULL;
  size = strlen(directory) + strlen("/outbox.bin") + 1u;
  path = (char *)malloc(size);
  if (!path) {
    (void)tt_remove_tree(directory);
    free(directory);
    return NULL;
  }
  (void)snprintf(path, size, "%s/outbox.bin", directory);
  *out_directory = directory;
  return path;
}

static void configure(mesh_control_controller_session_config_v1_t *config,
                      const char *path, test_identity_t *identity) {
  memset(config, 0, sizeof(*config));
  config->outbox.path = path;
  config->outbox.entry_capacity = 8u;
  config->outbox.session_capacity = 4u;
  config->outbox.byte_capacity = 256u * 1024u;
  config->outbox.max_payload_size =
      MESH_CONTROL_AGENT_SYNC_MAX_PAYLOAD_V1;
  config->outbox.max_claim_lease_ms = 1000u;
  config->outbox.ack_retention_ms = 1000u;
  fill_bytes(config->outbox.authentication_key,
             sizeof(config->outbox.authentication_key), 0xa0u);
  config->session_capacity = 4u;
  config->claim_lease_ms = 500u;
  config->maximum_clock_skew_ms = 100u;
  config->maximum_hello_lifetime_ms = 2000u;
  config->authorize_identity = authorize_identity;
  config->identity_context = identity;
}

static void make_identity(test_identity_t *identity) {
  memset(identity, 0, sizeof(*identity));
  fill_bytes(identity->node_id, sizeof(identity->node_id), 0x20u);
  fill_bytes(identity->tls_digest, sizeof(identity->tls_digest), 0x60u);
  identity->policy_generation = 1u;
  check_equal(mesh_mgmt_ed25519_public_from_private(
                   TEST_PRIVATE_KEY, identity->public_key),
               MESH_MGMT_CRYPTO_OK);
}

static size_t make_hello_frame(
    const test_identity_t *identity,
    const uint8_t session_id[MESH_CONTROL_ID_SIZE], uint64_t request_token,
    uint64_t sent_at_ms, uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  mesh_control_agent_sync_message_v1_t message;
  mesh_control_agent_sync_hello_v1_t hello;
  uint8_t payload[MESH_CONTROL_AGENT_SYNC_HELLO_PAYLOAD_SIZE_V1];
  size_t payload_size = 0u;
  size_t output_size = 0u;
  memset(&message, 0, sizeof(message));
  memset(&hello, 0, sizeof(hello));
  message.kind = MESH_CONTROL_AGENT_SYNC_HELLO;
  memcpy(message.node_id, identity->node_id, sizeof(message.node_id));
  memcpy(message.session_id, session_id, sizeof(message.session_id));
  message.request_token = request_token;
  message.sent_at_ms = sent_at_ms;
  message.payload = payload;
  message.payload_size = sizeof(payload);
  hello.certificate_serial = 10u;
  hello.not_before_ms = sent_at_ms - 10u;
  hello.expires_at_ms = sent_at_ms + 1000u;
  fill_bytes(hello.nonce, sizeof(hello.nonce), 0x90u);
  memcpy(hello.tls_certificate_sha256, identity->tls_digest,
         sizeof(hello.tls_certificate_sha256));
  memcpy(hello.management_public_key, identity->public_key,
         sizeof(hello.management_public_key));
  check_equal(mesh_control_agent_sync_hello_sign_v1(
                   &message, TEST_PRIVATE_KEY, &hello),
               MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(mesh_control_agent_sync_hello_encode_v1(
                   &hello, payload, sizeof(payload), &payload_size),
               MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(mesh_control_agent_sync_encode_v1(
                   &message, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                   &output_size),
               MESH_CONTROL_AGENT_SYNC_OK);
  return output_size;
}

static size_t make_sync_frame(
    mesh_control_agent_sync_kind_v1_t kind, const test_identity_t *identity,
    const uint8_t session_id[MESH_CONTROL_ID_SIZE], uint64_t session_generation,
    uint64_t request_token, uint64_t lease_generation,
    const uint8_t message_id[MESH_CONTROL_ID_SIZE], const uint8_t *payload,
    size_t payload_size, uint64_t sent_at_ms,
    uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  mesh_control_agent_sync_message_v1_t message;
  size_t output_size = 0u;
  memset(&message, 0, sizeof(message));
  message.kind = kind;
  memcpy(message.node_id, identity->node_id, sizeof(message.node_id));
  memcpy(message.session_id, session_id, sizeof(message.session_id));
  message.session_generation = session_generation;
  message.request_token = request_token;
  message.lease_generation = lease_generation;
  message.sent_at_ms = sent_at_ms;
  if (message_id) memcpy(message.message_id, message_id, sizeof(message.message_id));
  message.payload = payload;
  message.payload_size = payload_size;
  check_equal(mesh_control_agent_sync_encode_v1(
                   &message, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                   &output_size),
               MESH_CONTROL_AGENT_SYNC_OK);
  return output_size;
}

static mesh_control_result_t await_response(
    mesh_control_controller_session_v1_t *controller, uint8_t *output,
    size_t *out_size) {
  size_t iteration;
  for (iteration = 0u; iteration < 2000u; ++iteration) {
    size_t progress = 0u;
    mesh_control_result_t result =
        mesh_control_controller_session_poll_v1(controller, &progress);
    if (result != MESH_CONTROL_OK) return result;
    result = mesh_control_controller_session_try_take_response_v1(
        controller, output, MESH_CONTROL_MAX_FRAME_SIZE_V1, out_size);
    if (result != MESH_CONTROL_EMPTY) return result;
    sleep_ms(1u);
  }
  return MESH_CONTROL_TIMEOUT;
}

static mesh_control_result_t await_submit(
    mesh_control_controller_session_v1_t *controller,
    mesh_control_controller_submit_completion_v1_t *out_completion) {
  size_t iteration;
  for (iteration = 0u; iteration < 2000u; ++iteration) {
    size_t progress = 0u;
    mesh_control_result_t result =
        mesh_control_controller_session_poll_v1(controller, &progress);
    if (result != MESH_CONTROL_OK) return result;
    result = mesh_control_controller_session_try_take_submit_v1(
        controller, out_completion);
    if (result != MESH_CONTROL_EMPTY) return result;
    sleep_ms(1u);
  }
  return MESH_CONTROL_TIMEOUT;
}

static size_t make_signed_command(
    const test_identity_t *identity,
    const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    const uint8_t request_id[MESH_CONTROL_ID_SIZE],
    uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  static const uint8_t body[] = {0x81u, 0x01u, 0x02u};
  mesh_control_envelope_v1_t envelope;
  mesh_mgmt_sign_input_v1_t sign_input;
  uint8_t payload[256];
  size_t payload_size = 0u;
  size_t output_size = 0u;
  memset(&envelope, 0, sizeof(envelope));
  envelope.schema_version = MESH_CONTROL_SCHEMA_V1;
  envelope.kind = MESH_CONTROL_MESSAGE_INTENT;
  envelope.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  envelope.epoch = 3u;
  envelope.sequence = 1u;
  envelope.issued_at_ms = 900u;
  envelope.expires_at_ms = 3000u;
  envelope.payload_size = sizeof(body);
  memcpy(envelope.message_id, message_id, sizeof(envelope.message_id));
  memcpy(envelope.request_id, request_id, sizeof(envelope.request_id));
  memcpy(envelope.target_node_id, identity->node_id,
         sizeof(envelope.target_node_id));
  fill_bytes(envelope.mesh_id, sizeof(envelope.mesh_id), 0xb0u);
  fill_bytes(envelope.origin_principal, sizeof(envelope.origin_principal),
             0xc0u);
  fill_bytes(envelope.resource_id, sizeof(envelope.resource_id), 0xd0u);
  check_equal(mesh_control_mmp_body_digest_v1(
                   body, sizeof(body), envelope.payload_digest),
               MESH_CONTROL_MMP_OK);
  check_equal(mesh_control_mmp_payload_encode_v1(
                   &envelope, body, sizeof(body), payload, sizeof(payload),
                   &payload_size),
               MESH_CONTROL_MMP_OK);
  memset(&sign_input, 0, sizeof(sign_input));
  sign_input.minor = MESH_MGMT_MINOR_V1;
  sign_input.kind = MESH_MGMT_KIND_CONTROL_FRAME;
  sign_input.private_key = TEST_PRIVATE_KEY;
  sign_input.payload = payload;
  sign_input.payload_len = payload_size;
  memcpy(sign_input.header.mesh_id_hash, envelope.mesh_id,
         sizeof(sign_input.header.mesh_id_hash));
  fill_bytes(sign_input.header.origin_node_id,
             sizeof(sign_input.header.origin_node_id), 0xe0u);
  memcpy(sign_input.header.target_node_id, identity->node_id,
         sizeof(sign_input.header.target_node_id));
  sign_input.header.principal_epoch = 1u;
  sign_input.header.incarnation = 1u;
  fill_bytes(sign_input.header.session_id,
             sizeof(sign_input.header.session_id), 0xf0u);
  sign_input.header.origin_sequence = 1u;
  memcpy(sign_input.header.message_id, message_id,
         sizeof(sign_input.header.message_id));
  sign_input.header.issued_at_ms = envelope.issued_at_ms;
  sign_input.header.expires_at_ms = envelope.expires_at_ms;
  sign_input.header.certificate_serial = 1u;
  check_equal(mesh_mgmt_envelope_sign_v1(
                   &sign_input, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                   &output_size),
               MESH_MGMT_ENVELOPE_OK);
  return output_size;
}

static void activate(mesh_control_controller_session_v1_t *controller,
                     const test_identity_t *identity,
                     const uint8_t session_id[MESH_CONTROL_ID_SIZE],
                     uint64_t now_ms, uint64_t *out_generation) {
  mesh_control_agent_sync_message_v1_t response;
  uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t frame_size = make_hello_frame(identity, session_id, 51u, now_ms, frame);
  size_t response_size = 0u;
  check_equal(mesh_control_controller_session_receive_v1(
                   controller, identity->tls_digest, frame, frame_size, now_ms),
               MESH_CONTROL_OK);
  check_equal(await_response(controller, frame, &response_size),
               MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                   frame, response_size, &response),
               MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(response.kind, MESH_CONTROL_AGENT_SYNC_HELLO_ACK);
  check_equal(response.request_token, 51u);
  check_not_equal(response.session_generation, 0u);
  *out_generation = response.session_generation;
}

static void test_activation_and_live_reconnect_fence_old_session(void) {
  mesh_control_controller_session_v1_t controller = {0};
  mesh_control_controller_session_config_v1_t config;
  test_identity_t identity;
  uint8_t old_session[MESH_CONTROL_ID_SIZE];
  uint8_t new_session[MESH_CONTROL_ID_SIZE];
  uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  char *directory = NULL;
  char *path = make_path(&directory);
  size_t recovered = 0u;
  size_t frame_size;
  uint64_t old_generation = 0u;
  uint64_t new_generation = 0u;

  check_not_null(path);
  make_identity(&identity);
  configure(&config, path, &identity);
  fill_bytes(old_session, sizeof(old_session), 0x30u);
  fill_bytes(new_session, sizeof(new_session), 0x40u);
  check_equal(mesh_control_controller_session_init_v1(
                   &controller, &config, &recovered),
               MESH_CONTROL_OK);
  activate(&controller, &identity, old_session, 1000u, &old_generation);
  {
    size_t rejected_size = make_sync_frame(
        MESH_CONTROL_AGENT_SYNC_CLAIM_REQUEST, &identity, old_session,
        old_generation, 50u, 0u, NULL, NULL, 0u, 1005u, frame);
    identity.policy_generation++;
    check_equal(mesh_control_controller_session_receive_v1(
                     &controller, identity.tls_digest, frame, rejected_size,
                     1005u),
                 MESH_CONTROL_STALE_EPOCH);
  }
  activate(&controller, &identity, new_session, 1010u, &new_generation);
  check_equal(new_generation, old_generation + 1u);
  frame_size = make_sync_frame(
      MESH_CONTROL_AGENT_SYNC_CLAIM_REQUEST, &identity, old_session,
      old_generation, 52u, 0u, NULL, NULL, 0u, 1020u, frame);
  check_equal(mesh_control_controller_session_receive_v1(
                   &controller, identity.tls_digest, frame, frame_size, 1020u),
               MESH_CONTROL_STALE_EPOCH);
  check_equal(mesh_control_controller_session_shutdown_v1(&controller),
               MESH_CONTROL_OK);
  mesh_control_controller_session_destroy_v1(&controller);
  free(path);
  (void)tt_remove_tree(directory);
  free(directory);
}

static void test_command_is_acked_only_after_durable_agent_receipt(void) {
  mesh_control_controller_session_v1_t controller = {0};
  mesh_control_controller_session_config_v1_t config;
  mesh_control_controller_session_stats_v1_t stats;
  mesh_control_agent_sync_message_v1_t response;
  mesh_control_receipt_v1_t receipt;
  test_identity_t identity;
  uint8_t session[MESH_CONTROL_ID_SIZE];
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t request_id[MESH_CONTROL_ID_SIZE];
  uint8_t command[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  uint8_t frame[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  uint8_t receipt_bytes[MESH_CONTROL_RECEIPT_SIZE_V1];
  char *directory = NULL;
  char *path = make_path(&directory);
  size_t command_size;
  size_t frame_size;
  size_t response_size = 0u;
  size_t receipt_size = 0u;
  size_t recovered = 0u;
  uint64_t generation = 0u;
  uint64_t lease_generation;
  uint64_t submit_token = 0u;
  mesh_control_durable_outbox_message_v1_t outbox_message;
  mesh_control_controller_submit_completion_v1_t submit_completion;

  check_not_null(path);
  make_identity(&identity);
  configure(&config, path, &identity);
  fill_bytes(session, sizeof(session), 0x35u);
  fill_bytes(message_id, sizeof(message_id), 0x45u);
  fill_bytes(request_id, sizeof(request_id), 0x55u);
  command_size = make_signed_command(&identity, message_id, request_id, command);
  check_equal(mesh_control_controller_session_init_v1(
                   &controller, &config, &recovered),
               MESH_CONTROL_OK);
  memset(&outbox_message, 0, sizeof(outbox_message));
  memcpy(outbox_message.target_node_id, identity.node_id,
         sizeof(outbox_message.target_node_id));
  memcpy(outbox_message.message_id, message_id,
         sizeof(outbox_message.message_id));
  memcpy(outbox_message.request_id, request_id,
         sizeof(outbox_message.request_id));
  outbox_message.sequence = 1u;
  outbox_message.payload = command;
  outbox_message.payload_size = command_size;
  outbox_message.created_at_ms = 900u;
  check_equal(mesh_control_controller_session_try_submit_v1(
                   &controller, &outbox_message, &submit_token),
               MESH_CONTROL_OK);
  check_not_equal(submit_token, 0u);
  check_equal(mesh_control_controller_session_abandon_submit_v1(
                   &controller, submit_token),
               MESH_CONTROL_OK);
  {
    size_t iteration;
    for (iteration = 0u;
         iteration < 2000u && controller.pending_operation; ++iteration) {
      size_t progress = 0u;
      check_equal(mesh_control_controller_session_poll_v1(
                       &controller, &progress),
                   MESH_CONTROL_OK);
      if (progress == 0u) sleep_ms(1u);
    }
    check_false(controller.pending_operation);
  }
  check_equal(mesh_control_controller_session_try_take_submit_v1(
                   &controller, &submit_completion),
               MESH_CONTROL_EMPTY);
  submit_token = 0u;
  check_equal(mesh_control_controller_session_try_submit_v1(
                   &controller, &outbox_message, &submit_token),
               MESH_CONTROL_OK);
  check_equal(await_submit(&controller, &submit_completion),
               MESH_CONTROL_OK);
  check_equal(submit_completion.request_token, submit_token);
  check_equal(submit_completion.store_result,
               MESH_CONTROL_DURABLE_OUTBOX_OK);
  check_equal(submit_completion.view.message_id, message_id,
               sizeof(message_id));
  activate(&controller, &identity, session, 1000u, &generation);

  frame_size = make_sync_frame(
      MESH_CONTROL_AGENT_SYNC_CLAIM_REQUEST, &identity, session, generation,
      61u, 0u, NULL, NULL, 0u, 1010u, frame);
  check_equal(mesh_control_controller_session_receive_v1(
                   &controller, identity.tls_digest, frame, frame_size, 1010u),
               MESH_CONTROL_OK);
  check_equal(await_response(&controller, frame, &response_size),
               MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                   frame, response_size, &response),
               MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(response.kind, MESH_CONTROL_AGENT_SYNC_COMMAND);
  check_equal(response.message_id, message_id, sizeof(message_id));
  check_equal(response.payload, command, command_size);
  lease_generation = response.lease_generation;
  check_not_equal(lease_generation, 0u);

  memset(&receipt, 0, sizeof(receipt));
  receipt.flags = MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  receipt.operation.state = MESH_CONTROL_OPERATION_ACCEPTED;
  receipt.operation.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  receipt.operation.action = MESH_CONTROL_DESIRED_APPLY;
  memcpy(receipt.operation.operation_id, message_id,
         sizeof(receipt.operation.operation_id));
  memcpy(receipt.operation.message_id, message_id,
         sizeof(receipt.operation.message_id));
  memcpy(receipt.operation.request_id, request_id,
         sizeof(receipt.operation.request_id));
  fill_bytes(receipt.operation.resource_id,
             sizeof(receipt.operation.resource_id), 0xd0u);
  receipt.operation.desired_epoch = 3u;
  receipt.durable_through_index = 1u;
  receipt.state_generation = 1u;
  check_equal(mesh_control_receipt_encode_v1(
                   &receipt, receipt_bytes, sizeof(receipt_bytes),
                   &receipt_size),
               MESH_CONTROL_OK);
  frame_size = make_sync_frame(
      MESH_CONTROL_AGENT_SYNC_RECEIPT, &identity, session, generation, 62u,
      lease_generation, message_id, receipt_bytes, receipt_size, 1020u, frame);
  check_equal(mesh_control_controller_session_receive_v1(
                   &controller, identity.tls_digest, frame, frame_size, 1020u),
               MESH_CONTROL_OK);
  check_equal(await_response(&controller, frame, &response_size),
               MESH_CONTROL_OK);
  check_equal(mesh_control_agent_sync_decode_v1(
                   frame, response_size, &response),
               MESH_CONTROL_AGENT_SYNC_OK);
  check_equal(response.kind, MESH_CONTROL_AGENT_SYNC_HEARTBEAT);
  check_equal(response.status, MESH_CONTROL_OK);
  check_equal(mesh_control_controller_session_get_stats_v1(
                   &controller, &stats),
               MESH_CONTROL_OK);
  check_equal(stats.commands, 1u);
  check_equal(stats.durable_receipts, 1u);
  check_equal(stats.outbox_submitted, 2u);
  check_equal(mesh_control_controller_session_shutdown_v1(&controller),
               MESH_CONTROL_OK);
  mesh_control_controller_session_destroy_v1(&controller);
  free(path);
  (void)tt_remove_tree(directory);
  free(directory);
}


static uint64_t test_chttp_now(void *context) {
  (void)context;
  return 1000u;
}
static mesh_control_result_t test_chttp_authorize_submit(
    void *context, const mesh_mgmt_verified_envelope_v1_t *verified,
    const mesh_control_envelope_v1_t *envelope, uint64_t now_ms) {
  test_identity_t *identity = context;
  return mesh_mgmt_crypto_equal_32(identity->public_key, verified->header.origin_principal_key) &&
         mesh_mgmt_crypto_equal_32(identity->node_id, envelope->target_node_id) &&
         envelope->issued_at_ms <= now_ms && now_ms < envelope->expires_at_ms
      ? MESH_CONTROL_OK : MESH_CONTROL_UNAUTHORIZED;
}

static void test_chttp_certificate_digest(const char *path, uint8_t digest[32]) {
  FILE *file = fopen(path, "rb");
  check_not_null(file);
  X509 *cert = PEM_read_X509(file, NULL, NULL, NULL);
  fclose(file);
  check_not_null(cert);
  unsigned size = 0;
  check_equal(1, X509_digest(cert, EVP_sha256(), digest, &size));
  check_equal(32u, size);
  X509_free(cert);
}

static void test_real_chttp_h2_control_delivery(void) {
  static const char ca[] = MESH_TEST_CERTIFICATE_DIR "/ca.pem";
  static const char server_cert[] = MESH_TEST_CERTIFICATE_DIR "/server-current-cert.pem";
  static const char server_key[] = MESH_TEST_CERTIFICATE_DIR "/server-current-key.pem";
  static const char agent_cert[] = MESH_TEST_CERTIFICATE_DIR "/client-current-cert.pem";
  static const char agent_key[] = MESH_TEST_CERTIFICATE_DIR "/client-current-key.pem";
  static const char next_cert[] = MESH_TEST_CERTIFICATE_DIR "/client-next-cert.pem";
  static const char next_key[] = MESH_TEST_CERTIFICATE_DIR "/client-next-key.pem";
  char *directory = NULL, *path = make_path(&directory);
  check_not_null(path);
  test_identity_t identity;
  make_identity(&identity);
  test_chttp_certificate_digest(agent_cert, identity.tls_digest);
  cnet_tls_server_config tls_server = {
    .size = sizeof(tls_server), .cert_file = server_cert, .key_file = server_key,
    .ca_file = ca, .client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED
  };
  mesh_control_controller_chttp_config_v1_t controller_config = {
    .host = "127.0.0.1", .port = 0, .tls = &tls_server,
    .now_ms = test_chttp_now, .persistence_timeout_ms = 2000u,
    .authorize_submit = test_chttp_authorize_submit, .submit_context = &identity
  };
  configure(&controller_config.session, path, &identity);
  memcpy(controller_config.submit_certificate_sha256, identity.tls_digest, 32u);
  mesh_control_controller_chttp_v1_t controller = {0};
  check_equal(SALTS_OK, mesh_control_controller_chttp_start_v1(&controller, &controller_config));
  uint16_t port=0;
  check_equal(SALTS_OK, mesh_control_controller_chttp_port_v1(&controller, &port));
  check_true(port>0u);
  char url[128];
  snprintf(url,sizeof(url),"https://127.0.0.1:%u" MESH_CONTROL_CONTROLLER_SYNC_PATH_V1, (unsigned)port);
  cnet_tls_client_config tls_client = {
    .size=sizeof(tls_client), .ca_file=ca, .cert_file=agent_cert,
    .key_file=agent_key, .server_name="localhost"
  };
  mesh_control_agent_http_client_config_v1_t agent_config = {
    .sync_url=url,.tls=&tls_client,.timeout_ms=5000u
  };
  mesh_control_agent_http_client_v1_t agent = {0}, wrong = {0};
  uint8_t session[MESH_CONTROL_ID_SIZE], message_id[MESH_CONTROL_ID_SIZE],
          request_id[MESH_CONTROL_ID_SIZE];
  uint8_t command[MESH_CONTROL_MAX_FRAME_SIZE_V1], frame[MESH_CONTROL_MAX_FRAME_SIZE_V1],
          response_bytes[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t response_size=0;
  fill_bytes(session,sizeof(session),0x35u);
  fill_bytes(message_id,sizeof(message_id),0x45u);
  fill_bytes(request_id,sizeof(request_id),0x55u);
  size_t frame_size=make_hello_frame(&identity,session,51u,1000u,frame);

  /* A valid but different CA-issued client certificate must not impersonate
   * the leaf bound into the signed HELLO. */
  tls_client.cert_file=next_cert; tls_client.key_file=next_key;
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_init_v1(&wrong,&agent_config));
  /* Prove the wrong leaf reached the H2 application and was denied there,
   * rather than treating an arbitrary transport failure as identity rejection. */
  const chttp_header sync_headers[] = {
    {"Content-Type", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1},
    {"Accept", MESH_CONTROL_CONTROLLER_SYNC_MEDIA_TYPE_V1}
  };
  const chttp_options rejected_hello = {
    .connection_uri=wrong.connection_uri,.authority=wrong.authority,
    .target=MESH_CONTROL_CONTROLLER_SYNC_PATH_V1,.headers=sync_headers,.header_count=2u,
    .body=frame,.body_size=frame_size,.timeout_ms=wrong.timeout_ms,
    .tls=&wrong.tls,.protocol=CHTTP_HTTP_2
  };
  chttp_response denied={0};
  chttp_error denied_error={0};
  check_equal(SALTS_OK,chttp_post(&wrong.http,&rejected_hello,&denied,&denied_error));
  check_equal(2u,denied.http_major);
  check_equal(403u,denied.status_code);
  chttp_response_destroy(&denied);
  check_equal(MESH_CONTROL_PROVIDER_UNAVAILABLE,
    mesh_control_agent_http_client_exchange_v1(&wrong,frame,frame_size,
      response_bytes,sizeof(response_bytes),&response_size));
  check_equal(0u,response_size);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_destroy_v1(&wrong));
  tls_client.cert_file=agent_cert; tls_client.key_file=agent_key;
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_init_v1(&agent,&agent_config));

  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_exchange_v1(
      &agent,frame,frame_size,response_bytes,sizeof(response_bytes),&response_size));
  mesh_control_agent_sync_message_v1_t response;
  check_equal(MESH_CONTROL_AGENT_SYNC_OK,
    mesh_control_agent_sync_decode_v1(response_bytes,response_size,&response));
  check_equal(MESH_CONTROL_AGENT_SYNC_HELLO_ACK,response.kind);
  check_equal(51u,response.request_token);
  uint64_t generation=response.session_generation;
  check_true(generation!=0u);

  /* Submit a signed MMP command through the production northbound route. */
  size_t command_size=make_signed_command(&identity,message_id,request_id,command);
  const chttp_header submit_headers[]={{"Content-Type",MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1}};
  chttp_options submit={
    .connection_uri=agent.connection_uri,.authority=agent.authority,
    .target=MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1,.headers=submit_headers,.header_count=1u,
    .body=command,.body_size=command_size,.timeout_ms=agent.timeout_ms,
    .tls=&agent.tls,.protocol=CHTTP_HTTP_2
  };
  chttp_response submitted={0}; chttp_error error={0};
  check_equal(SALTS_OK,chttp_post(&agent.http,&submit,&submitted,&error));
  check_equal(2u,submitted.http_major);
  check_equal(202u,submitted.status_code);
  chttp_response_destroy(&submitted);

  frame_size=make_sync_frame(MESH_CONTROL_AGENT_SYNC_CLAIM_REQUEST,&identity,
      session,generation,61u,0u,NULL,NULL,0u,1000u,frame);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_exchange_v1(&agent,frame,frame_size,
      response_bytes,sizeof(response_bytes),&response_size));
  check_equal(MESH_CONTROL_AGENT_SYNC_OK,
      mesh_control_agent_sync_decode_v1(response_bytes,response_size,&response));
  check_equal(MESH_CONTROL_AGENT_SYNC_COMMAND,response.kind);
  check_equal(message_id,response.message_id,sizeof(message_id));
  check_equal(command_size,response.payload_size);
  check_equal(command,response.payload,command_size);
  uint64_t lease=response.lease_generation;
  check_true(lease!=0u);

  /* Exercise the real receipt wire path; the test constructs the receipt,
   * it does not assert that a separate Agent WAL/provider has been ported. */
  mesh_control_receipt_v1_t receipt={0};
  receipt.flags=MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1;
  receipt.operation.state=MESH_CONTROL_OPERATION_ACCEPTED;
  receipt.operation.resource_kind=MESH_CONTROL_RESOURCE_FUNCTION;
  receipt.operation.action=MESH_CONTROL_DESIRED_APPLY;
  memcpy(receipt.operation.operation_id,message_id,sizeof(receipt.operation.operation_id));
  memcpy(receipt.operation.message_id,message_id,sizeof(receipt.operation.message_id));
  memcpy(receipt.operation.request_id,request_id,sizeof(receipt.operation.request_id));
  fill_bytes(receipt.operation.resource_id,sizeof(receipt.operation.resource_id),0xd0u);
  receipt.operation.desired_epoch=3u;
  receipt.durable_through_index=1u;
  receipt.state_generation=1u;
  uint8_t receipt_bytes[MESH_CONTROL_RECEIPT_SIZE_V1];
  size_t receipt_size=0;
  check_equal(MESH_CONTROL_OK,mesh_control_receipt_encode_v1(
      &receipt,receipt_bytes,sizeof(receipt_bytes),&receipt_size));
  frame_size=make_sync_frame(MESH_CONTROL_AGENT_SYNC_RECEIPT,&identity,session,generation,
      62u,lease,message_id,receipt_bytes,receipt_size,1000u,frame);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_exchange_v1(&agent,frame,frame_size,
      response_bytes,sizeof(response_bytes),&response_size));
  check_equal(MESH_CONTROL_AGENT_SYNC_OK,
      mesh_control_agent_sync_decode_v1(response_bytes,response_size,&response));
  check_equal(MESH_CONTROL_AGENT_SYNC_HEARTBEAT,response.kind);
  check_equal(MESH_CONTROL_OK,response.status);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_http_client_destroy_v1(&agent));
  check_equal(SALTS_OK,mesh_control_controller_chttp_close_v1(&controller,5000u));
  mesh_control_durable_outbox_v1_t outbox={0};
  mesh_control_durable_outbox_view_v1_t view;
  size_t recovered=0;
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,mesh_control_durable_outbox_open_v1(
      &outbox,&controller_config.session.outbox,&recovered));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,mesh_control_durable_outbox_get_v1(&outbox,message_id,&view));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_ACKED,view.state);
  mesh_control_durable_outbox_close_v1(&outbox);
  free(path);
  check_equal(0,tt_remove_tree(directory));
  free(directory);
}


static const uint8_t CONTROLLER_PRIVATE_KEY[32] = {
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
    0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
    0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb};


typedef struct {
  mesh_control_agent_v1_t *agent;
  uint8_t operation_id[MESH_CONTROL_ID_SIZE];
  uint64_t starts, ack_index;
  uint8_t completion_ready, closed;
} test_durable_provider_t;

static mesh_control_result_t provider_start(
    void *context, const mesh_control_provider_request_v1_t *request) {
  test_durable_provider_t *provider = (test_durable_provider_t *)context;
  if (!provider || !request || provider->closed || provider->completion_ready)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memcpy(provider->operation_id, request->operation.operation_id,
         sizeof(provider->operation_id));
  if (!provider->agent || provider->agent->owner.committed_log_index < 1u)
    return MESH_CONTROL_INVALID_STATE;
  provider->starts++;
  provider->completion_ready = 1u;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t provider_peek(
    void *context, mesh_control_provider_completion_v1_t *out_completion) {
  test_durable_provider_t *provider = (test_durable_provider_t *)context;
  if (!provider || !out_completion) return MESH_CONTROL_INVALID_ARG;
  if (!provider->completion_ready) return MESH_CONTROL_EMPTY;
  memset(out_completion, 0, sizeof(*out_completion));
  memcpy(out_completion->operation_id, provider->operation_id,
         sizeof(out_completion->operation_id));
  out_completion->state = MESH_CONTROL_PROVIDER_COMPLETED;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t provider_ack(
    void *context, const uint8_t operation_id[MESH_CONTROL_ID_SIZE]) {
  test_durable_provider_t *provider = (test_durable_provider_t *)context;
  if (!provider || !provider->completion_ready ||
      memcmp(provider->operation_id, operation_id,
             sizeof(provider->operation_id)) != 0)
    return MESH_CONTROL_CONFLICT;
  if (!provider->agent || provider->agent->owner.committed_log_index < 2u)
    return MESH_CONTROL_INVALID_STATE;
  provider->ack_index = provider->agent->owner.committed_log_index;
  memset(provider->operation_id, 0, sizeof(provider->operation_id));
  provider->completion_ready = 0u;
  return MESH_CONTROL_OK;
}

static void provider_close(void *context) {
  test_durable_provider_t *provider = (test_durable_provider_t *)context;
  if (provider) provider->closed = 1u;
}

static int provider_drained(void *context) {
  const test_durable_provider_t *provider =
      (const test_durable_provider_t *)context;
  return provider && provider->closed && !provider->completion_ready;
}


static void configure_durable_agent(
    mesh_control_agent_config_v1_t *agent,
    mesh_control_provider_v1_t *descriptor, test_durable_provider_t *provider,
    const char *wal_path, const uint8_t mesh_id[32], const uint8_t node_id[32],
    const uint8_t controller_node_id[32], const uint8_t controller_public_key[32]) {
  size_t index;
  memset(agent, 0, sizeof(*agent));
  memcpy(agent->controller_node_id, controller_node_id,
         sizeof(agent->controller_node_id));
  agent->controller_certificate_serial = 3001u;
  agent->controller_permissions =
      MESH_CONTROL_PERMISSION_OBSERVE | MESH_CONTROL_PERMISSION_MANAGE |
      MESH_CONTROL_PERMISSION_RUN_BUILTIN;
  mesh_control_node_policy_default_v1(&agent->node_policy);
  memset(descriptor, 0, sizeof(*descriptor));
  memset(descriptor->provider_id, 0x71, sizeof(descriptor->provider_id));
  descriptor->runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  descriptor->ops.try_start = provider_start;
  descriptor->ops.try_peek_completion = provider_peek;
  descriptor->ops.ack_completion = provider_ack;
  descriptor->ops.close = provider_close;
  descriptor->ops.is_drained = provider_drained;
  descriptor->context = provider;
  agent->function_reconciler.providers = descriptor;
  agent->function_reconciler.provider_count = 1u;
  agent->function_reconciler.inflight_capacity = 8u;
  agent->owner.state.resource_capacity = 8u;
  agent->owner.state.operation_capacity = 8u;
  agent->owner.state.event_capacity = 16u;
  agent->owner.state.terminal_retention_ms = 60000u;
  agent->owner.state.desired_document_max_bytes = 4096u;
  agent->owner.state.desired_document_retained_bytes = 32u * 1024u;
  agent->owner.replay.capacity = 16u;
  agent->owner.replay.ttl_ms = 60000u;
  memcpy(agent->owner.mesh_id, mesh_id, sizeof(agent->owner.mesh_id));
  memcpy(agent->owner.node_id, node_id, sizeof(agent->owner.node_id));
  memcpy(agent->owner.replay_binding.principal_key, controller_public_key,
         sizeof(agent->owner.replay_binding.principal_key));
  agent->owner.replay_binding.principal_epoch = 1u;
  agent->owner.replay_binding.incarnation = 1u;
  memset(agent->owner.replay_binding.session_id, 0x61,
         sizeof(agent->owner.replay_binding.session_id));
  agent->channel_capacity = 16u;
  agent->channel_retained_bytes = 256u * 1024u;
  agent->channel_max_payload = 64u * 1024u;
  agent->max_commands_per_poll = 8u;
  agent->max_provider_completions_per_poll = 8u;
  agent->max_provider_starts_per_poll = 8u;
  agent->status_page_resource_limit = 8u;
  agent->status_page_operation_limit = 8u;
  agent->status_event_limit = 16u;
  agent->shutdown_drain_timeout_ms = 3000u;
  agent->now_ms = test_chttp_now;
  agent->wal.path = wal_path;
  agent->wal.record_capacity = 32u;
  agent->wal.byte_capacity = 1024u * 1024u;
  memcpy(agent->wal.mesh_id, mesh_id, sizeof(agent->wal.mesh_id));
  memcpy(agent->wal.node_id, node_id, sizeof(agent->wal.node_id));
  memcpy(agent->wal.controller_principal, controller_public_key,
         sizeof(agent->wal.controller_principal));
  memcpy(agent->wal.controller_node_id, controller_node_id,
         sizeof(agent->wal.controller_node_id));
  agent->wal.principal_epoch = 1u;
  agent->wal.incarnation = 1u;
  agent->wal.certificate_serial = 3001u;
  memcpy(agent->wal.session_id, agent->owner.replay_binding.session_id,
         sizeof(agent->wal.session_id));
  for (index = 0u; index < sizeof(agent->wal.authentication_key); ++index)
    agent->wal.authentication_key[index] = (uint8_t)(0xb0u + index);


}

static size_t make_signed_function_command(
    const uint8_t mesh_id[MESH_CONTROL_DIGEST_SIZE],
    const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE],
    const uint8_t controller_node_id[MESH_CONTROL_NODE_ID_SIZE],
    const uint8_t controller_public_key[MESH_CONTROL_DIGEST_SIZE],
    const uint8_t provider_id[MESH_CONTROL_DIGEST_SIZE],
    uint8_t message_id[MESH_CONTROL_ID_SIZE],
    uint8_t request_id[MESH_CONTROL_ID_SIZE],
    uint8_t output[MESH_CONTROL_MAX_FRAME_SIZE_V1]) {
  mesh_control_function_spec_v1_t spec;
  mesh_control_envelope_v1_t envelope;
  mesh_mgmt_sign_input_v1_t sign_input;
  uint8_t document[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1];
  uint8_t intent[MESH_CONTROL_FUNCTION_DOCUMENT_SIZE_V1 +
                 MESH_CONTROL_INTENT_HEADER_SIZE_V1];
  uint8_t payload[1024];
  size_t document_size = 0u;
  size_t intent_size = 0u;
  size_t payload_size = 0u;
  size_t output_size = 0u;
  memset(&spec, 0, sizeof(spec));
  spec.schema_version = MESH_CONTROL_SCHEMA_V1;
  spec.runtime = MESH_CONTROL_FUNCTION_BUILTIN;
  spec.desired_state = MESH_CONTROL_FUNCTION_RUNNING;
  memset(spec.function_id, 0x81, sizeof(spec.function_id));
  memcpy(spec.provider_id, provider_id, sizeof(spec.provider_id));
  memset(spec.artifact_digest, 0x82, sizeof(spec.artifact_digest));
  memset(spec.config_digest, 0x83, sizeof(spec.config_digest));
  memset(spec.network_policy_digest, 0x84,
         sizeof(spec.network_policy_digest));
  spec.generation = 1u;
  spec.limits.memory_bytes = 1024u * 1024u;
  spec.limits.cpu_time_ms = 1000u;
  spec.limits.input_bytes = 4096u;
  spec.limits.output_bytes = 4096u;
  spec.limits.concurrency = 1u;
  spec.limits.host_calls = 1u;
  check_equal(mesh_control_function_document_encode_v1(
                   &spec, document, sizeof(document), &document_size),
               MESH_CONTROL_OK);
  check_equal(mesh_control_intent_encode_v1(
                   MESH_CONTROL_DESIRED_APPLY, document, document_size,
                   intent, sizeof(intent), &intent_size),
               MESH_CONTROL_OK);
  memset(&envelope, 0, sizeof(envelope));
  envelope.schema_version = MESH_CONTROL_SCHEMA_V1;
  envelope.kind = MESH_CONTROL_MESSAGE_INTENT;
  envelope.resource_kind = MESH_CONTROL_RESOURCE_FUNCTION;
  envelope.epoch = 1u;
  envelope.sequence = 1u;
  envelope.issued_at_ms = 1000u - 10u;
  envelope.expires_at_ms = 1000u + 30000u;
  envelope.principal_epoch = 1u;
  envelope.incarnation = 1u;
  envelope.certificate_serial = 3001u;
  envelope.payload_size = intent_size;
  memset(message_id, 0x91, MESH_CONTROL_ID_SIZE);
  memset(request_id, 0x92, MESH_CONTROL_ID_SIZE);
  memcpy(envelope.message_id, message_id, sizeof(envelope.message_id));
  memcpy(envelope.request_id, request_id, sizeof(envelope.request_id));
  memcpy(envelope.mesh_id, mesh_id, sizeof(envelope.mesh_id));
  memcpy(envelope.origin_principal, controller_public_key,
         sizeof(envelope.origin_principal));
  memcpy(envelope.origin_node_id, controller_node_id,
         sizeof(envelope.origin_node_id));
  memcpy(envelope.target_node_id, target_node_id,
         sizeof(envelope.target_node_id));
  memset(envelope.session_id, 0x61, sizeof(envelope.session_id));
  memcpy(envelope.resource_id, spec.function_id,
         sizeof(envelope.resource_id));
  check_equal(mesh_control_mmp_body_digest_v1(
                   intent, intent_size, envelope.payload_digest),
               MESH_CONTROL_MMP_OK);
  check_equal(mesh_control_mmp_payload_encode_v1(
                   &envelope, intent, intent_size, payload, sizeof(payload),
                   &payload_size),
               MESH_CONTROL_MMP_OK);
  memset(&sign_input, 0, sizeof(sign_input));
  sign_input.minor = MESH_MGMT_MINOR_V1;
  sign_input.kind = MESH_MGMT_KIND_CONTROL_FRAME;
  sign_input.private_key = CONTROLLER_PRIVATE_KEY;
  sign_input.payload = payload;
  sign_input.payload_len = payload_size;
  memcpy(sign_input.header.mesh_id_hash, mesh_id,
         sizeof(sign_input.header.mesh_id_hash));
  memcpy(sign_input.header.origin_node_id, controller_node_id,
         sizeof(sign_input.header.origin_node_id));
  memcpy(sign_input.header.target_node_id, target_node_id,
         sizeof(sign_input.header.target_node_id));
  sign_input.header.principal_epoch = 1u;
  sign_input.header.incarnation = 1u;
  memset(sign_input.header.session_id, 0x61,
         sizeof(sign_input.header.session_id));
  sign_input.header.origin_sequence = 1u;
  memcpy(sign_input.header.message_id, message_id,
         sizeof(sign_input.header.message_id));
  sign_input.header.issued_at_ms = envelope.issued_at_ms;
  sign_input.header.expires_at_ms = envelope.expires_at_ms;
  sign_input.header.certificate_serial = 3001u;
  check_equal(mesh_mgmt_envelope_sign_v1(
                   &sign_input, output, MESH_CONTROL_MAX_FRAME_SIZE_V1,
                   &output_size),
               MESH_MGMT_ENVELOPE_OK);
  return output_size;
}


typedef struct {
  uint8_t public_key[32];
  uint8_t node_id[32];
} test_submit_identity_t;
static mesh_control_result_t authorize_durable_submit(
    void *context, const mesh_mgmt_verified_envelope_v1_t *verified,
    const mesh_control_envelope_v1_t *envelope, uint64_t now_ms) {
  test_submit_identity_t *identity = context;
  return mesh_mgmt_crypto_equal_32(identity->public_key, verified->header.origin_principal_key) &&
         mesh_mgmt_crypto_equal_32(identity->node_id, envelope->target_node_id) &&
         envelope->issued_at_ms <= now_ms && now_ms < envelope->expires_at_ms
      ? MESH_CONTROL_OK : MESH_CONTROL_UNAUTHORIZED;
}

static int durable_random(void *context, uint8_t *output, size_t size) {
  uint8_t *seed = context;
  fill_bytes(output, size, ++*seed);
  return 0;
}

static void test_real_agent_wal_h2_delivery(void) {
  static const char ca[] = MESH_TEST_CERTIFICATE_DIR "/ca.pem";
  static const char server_cert[] = MESH_TEST_CERTIFICATE_DIR "/server-current-cert.pem";
  static const char server_key[] = MESH_TEST_CERTIFICATE_DIR "/server-current-key.pem";
  static const char agent_cert[] = MESH_TEST_CERTIFICATE_DIR "/client-current-cert.pem";
  static const char agent_key[] = MESH_TEST_CERTIFICATE_DIR "/client-current-key.pem";
  char *directory = NULL, *path = make_path(&directory);
  check_not_null(path);
  char wal_path[SALTS_FS_MAX_PATH];
  int written = snprintf(wal_path, sizeof(wal_path), "%s/agent.wal", directory);
  check_true(written > 0 && (size_t)written < sizeof(wal_path));

  test_identity_t identity;
  make_identity(&identity);
  test_chttp_certificate_digest(agent_cert, identity.tls_digest);
  test_submit_identity_t submit_identity;
  memcpy(submit_identity.node_id, identity.node_id, sizeof(submit_identity.node_id));
  check_equal(MESH_MGMT_CRYPTO_OK, mesh_mgmt_ed25519_public_from_private(
      CONTROLLER_PRIVATE_KEY, submit_identity.public_key));
  cnet_tls_server_config server_tls = {
    .size=sizeof(server_tls), .cert_file=server_cert, .key_file=server_key,
    .ca_file=ca, .client_auth=CNET_TLS_CLIENT_AUTH_REQUIRED
  };
  mesh_control_controller_chttp_config_v1_t controller_config = {
    .host="127.0.0.1", .tls=&server_tls, .now_ms=test_chttp_now,
    .persistence_timeout_ms=2000u, .authorize_submit=authorize_durable_submit,
    .submit_context=&submit_identity
  };
  configure(&controller_config.session, path, &identity);
  memcpy(controller_config.submit_certificate_sha256, identity.tls_digest, 32u);
  mesh_control_controller_chttp_v1_t controller={0};
  check_equal(SALTS_OK, mesh_control_controller_chttp_start_v1(&controller, &controller_config));
  uint16_t port=0;
  check_equal(SALTS_OK, mesh_control_controller_chttp_port_v1(&controller,&port));
  char url[128];
  snprintf(url,sizeof(url),"https://127.0.0.1:%u" MESH_CONTROL_CONTROLLER_SYNC_PATH_V1,(unsigned)port);
  cnet_tls_client_config tls = {
    .size=sizeof(tls), .ca_file=ca, .cert_file=agent_cert, .key_file=agent_key,
    .server_name="localhost"
  };
  mesh_control_agent_runtime_config_v1_t config={0};
  mesh_control_agent_runtime_v1_t runtime={0};
  test_durable_provider_t provider={.agent=&runtime.agent};
  mesh_control_provider_v1_t descriptor;
  uint8_t mesh_id[32], controller_node_id[32], message_id[16], request_id[16];
  fill_bytes(mesh_id,sizeof(mesh_id),0x31u);
  fill_bytes(controller_node_id,sizeof(controller_node_id),0x41u);
  configure_durable_agent(&config.local_agent,&descriptor,&provider,wal_path,
      mesh_id,identity.node_id,controller_node_id,submit_identity.public_key);
  config.http=(mesh_control_agent_http_client_config_v1_t){
    .sync_url=url,.tls=&tls,.timeout_ms=5000u
  };
  uint8_t random_seed=0x70u;
  memcpy(config.identity.node_id,identity.node_id,32u);
  memcpy(config.identity.management_public_key,identity.public_key,32u);
  memcpy(config.identity.tls_certificate_sha256,identity.tls_digest,32u);
  config.identity.management_private_key=TEST_PRIVATE_KEY;
  config.identity.certificate_serial=10u;
  config.identity.certificate_policy_generation=1u;
  config.identity.hello_lifetime_ms=1000u;
  config.identity.claim_interval_ms=1u;
  config.identity.now_ms=test_chttp_now;
  config.identity.random_bytes=durable_random;
  config.identity.random_context=&random_seed;
  check_equal(MESH_CONTROL_OK, mesh_control_agent_runtime_init_v1(&runtime,&config));

  uint8_t command[MESH_CONTROL_MAX_FRAME_SIZE_V1];
  size_t command_size=make_signed_function_command(mesh_id,identity.node_id,
      controller_node_id,submit_identity.public_key,descriptor.provider_id,
      message_id,request_id,command);
  const chttp_header submit_headers[]={{"Content-Type",MESH_CONTROL_CONTROLLER_SUBMIT_MEDIA_TYPE_V1}};
  chttp_options submit={
    .connection_uri=runtime.http_client.connection_uri,.authority=runtime.http_client.authority,
    .target=MESH_CONTROL_CONTROLLER_SUBMIT_PATH_V1,.headers=submit_headers,.header_count=1u,
    .body=command,.body_size=command_size,.timeout_ms=runtime.http_client.timeout_ms,
    .tls=&runtime.http_client.tls,.protocol=CHTTP_HTTP_2
  };
  chttp_response response={0};
  chttp_error error={0};
  check_equal(SALTS_OK,chttp_post(&runtime.http_client.http,&submit,&response,&error));
  check_equal(2u,response.http_major);
  check_equal(202u,response.status_code);
  chttp_response_destroy(&response);

  size_t progress=0u, receipt_size=0u;
  uint8_t receipt_bytes[MESH_CONTROL_RECEIPT_SIZE_V1];
  check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_poll_v1(&runtime,&progress)); /* HELLO */
  check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_poll_v1(&runtime,&progress)); /* CLAIM */
  check_equal(MESH_CONTROL_AGENT_SERVICE_WAITING_DURABLE_RECEIPT,runtime.service.state);
  check_equal(MESH_CONTROL_EMPTY,mesh_control_agent_receipt_v1(&runtime.agent,message_id,receipt_bytes,&receipt_size));
  check_equal(0u,provider.starts);
  check_equal(0u,runtime.service.counters.receipts);
  for (size_t i=0;i<2000u && (runtime.service.counters.receipts==0u || provider.ack_index==0u);++i) {
    check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_poll_v1(&runtime,&progress));
    if (progress==0u) sleep_ms(1u);
  }
  check_equal(1u,runtime.service.counters.receipts);
  check_equal(1u,provider.starts);
  check_equal(2u,provider.ack_index);
  mesh_control_operation_v1_t operation;
  check_equal(MESH_CONTROL_OK,mesh_control_state_get_operation_v1(&runtime.agent.owner.state,message_id,&operation));
  check_equal(MESH_CONTROL_OPERATION_SUCCEEDED,operation.state);
  mesh_control_receipt_v1_t receipt;
  check_equal(MESH_CONTROL_OK,mesh_control_agent_receipt_v1(&runtime.agent,message_id,receipt_bytes,&receipt_size));
  check_equal(MESH_CONTROL_OK,mesh_control_receipt_decode_v1(receipt_bytes,receipt_size,&receipt));
  check_true((receipt.flags&MESH_CONTROL_RECEIPT_FLAG_DURABLE_V1)!=0u);
  check_equal(2u,receipt.durable_through_index);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_stop_v1(&runtime));

  /* A fresh owner restores the exact terminal fact without re-execution. */
  memset(&provider,0,sizeof(provider));
  provider.agent=&runtime.agent;
  check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_init_v1(&runtime,&config));
  check_equal(MESH_CONTROL_OK,mesh_control_state_get_operation_v1(&runtime.agent.owner.state,message_id,&operation));
  check_equal(MESH_CONTROL_OPERATION_SUCCEEDED,operation.state);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_receipt_v1(&runtime.agent,message_id,receipt_bytes,&receipt_size));
  check_equal(0u,provider.starts);
  check_equal(MESH_CONTROL_OK,mesh_control_agent_runtime_stop_v1(&runtime));
  check_equal(SALTS_OK,mesh_control_controller_chttp_close_v1(&controller,5000u));
  mesh_control_durable_outbox_v1_t outbox={0};
  mesh_control_durable_outbox_view_v1_t view;
  size_t recovered=0;
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,mesh_control_durable_outbox_open_v1(&outbox,&controller_config.session.outbox,&recovered));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,mesh_control_durable_outbox_get_v1(&outbox,message_id,&view));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_ACKED,view.state);
  mesh_control_durable_outbox_close_v1(&outbox);
  free(path);
  check_equal(0,tt_remove_tree(directory));
  free(directory);
}

spec("Controller durable online sessions") {
  describe("authenticated activation and fencing") {
    it("durably activates a reconnect and fences the old live session") {
      test_activation_and_live_reconnect_fence_old_session();
    }
    it("acks a signed command only after the agent durable receipt") {
      test_command_is_acked_only_after_durable_agent_receipt();
    }
    it("delivers signed commands and persists receipts over real mTLS H2 CHttp App") {
      test_real_chttp_h2_control_delivery();
    }
    it("acks real Agent WAL acceptance and restores the provider terminal result") {
      test_real_agent_wal_h2_delivery();
    }
  }
}
