#include <tinytest.h>
#include "mesh_mgmt_agent_runtime.h"
#include "mesh_mgmt_test_identity.h"
#include "mesh_mgmt_execution_wire.h"
#include "mesh_mgmt_execution_rpc_registry.h"
#ifdef MESH_SG_REAL_EXECUTION
#include "mesh_mgmt_execution_node.h"
#include "mesh_mgmt_execution_inbox.h"
#include <stdlib.h>
#endif
#include "core/node_cnet.h"
#include "core/node_state.h"
#include "core/peer_cnet.h"
#include <cnet/sg_host.h>
#include <cnet/client_pool.h>
#include <native_io_sharded.h>
#include <core/clock.h>
#include <threads/threads.h>
#include <stdio.h>
#include <string.h>

/* Real SG final-owner concurrency: N=2 and N=4 distinct final CNet workers
 * PLUS one acceptor. Every final has a different P2P Node/Manager, signed
 * Router, ClientPool and exclusive application Lease. Exactly ONE SG Host
 * observe/routing pass occurs per shard, never a private per-Pool poll. */
enum { SG_MULTI_MAX_FINALS = 4, SG_MULTI_MAX_SHARDS = 5,
       SG_MULTI_TIMEOUT_MS = 16000 };
typedef struct sg_multi_case sg_multi_case;
typedef struct signed_final signed_final;

typedef struct {
  mesh_mgmt_agent_runtime_v1_t runtime;
  mesh_mgmt_agent_runtime_config_v1_t config;
  mesh_mgmt_p2p_peer_config_v1_t identity;
  runtime_callbacks_t random;
  p2p_runtime_config_v2_t network;
  p2p_peer_t *peer;
  uint8_t secret[32], public_key[32];
  unsigned established, closed, admitted, failures;
  signed_final *rpc_final; /* borrowed test context */
} signed_endpoint;

struct signed_final {
  sg_multi_case *scenario;
  size_t final_index;
  signed_endpoint server, client;
  mesh_mgmt_p2p_security_provider_v2_t security;
  p2p_node_t *node;
  p2p_node_cnet_t *owner;
  cnet_pool_lease lease;
  cnet_pool_snapshot pool;
  cnet_manager *manager; /* copied borrowed identity, never accessed off-owner */
  cnet_managed_connection managed;
  uint8_t signed_connection[16];
  cnet_pool_key immutable_key;
  cnet_pool_connection immutable_physical;
  /* Command continuation storage never leaves its original SG Final. */
  uint8_t command_payload[MESH_MGMT_EXECUTION_COMMAND_STATUS_SIZE_V1];
  size_t command_payload_len;
  uint64_t command_ticket;
  unsigned command_terminals;
  int command_terminal_status;
  uint8_t request_payload[MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1];
  size_t request_payload_len;
  uint8_t expected_command_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint8_t expected_correlation_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint8_t expected_request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  mesh_mgmt_execution_response_v1_t rpc_response;
  mesh_mgmt_execution_shadow_command_v1_t rpc_command;
  mesh_mgmt_execution_rpc_registry_v1_t rpc_registry;
  mesh_mgmt_execution_rpc_binding_v1_t rpc_binding;
  mesh_mgmt_execution_rpc_completion_v1_t rpc_completion;
  uint8_t result_signer_public[32];
#ifdef MESH_SG_REAL_EXECUTION
  mesh_mgmt_execution_node_v1_t execution_node;
  mesh_mgmt_execution_deployment_v1_t execution_deployment;
  char *execution_store_path;
  mesh_mgmt_execution_inbox_v1_t requester_inbox;
  char *requester_inbox_path;
  uint8_t result_ack[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
  uint64_t ack_ticket, ack_generation;
  unsigned ack_round, ack_events, ack_native_terminals, ack_commits;
  int ack_terminal_status;
#endif
  unsigned rpc_request_events, rpc_status_events, rpc_result_events;
  unsigned rpc_reply_sent, rpc_errors;
#ifdef MESH_SG_REAL_EXECUTION
  unsigned rpc_result_admissions, rpc_result_native_terminals;
  unsigned rpc_result_native_failures;
#endif
};

typedef struct {
  sg_multi_case *scenario;
  size_t shard;
  native_io_sharded_host_lease lease;
  native_io_backend *backend;
  p2p_cnet_owner_t *acceptor, *final_transport;
  cnet_stream_peer listener;
  const void *worker_token;
  size_t turns, stop_retries;
  int stopped, released, error;
  const char *failed_at;
} sg_multi_lane;

struct sg_multi_case {
  size_t finals, shards;
  /* Synthetic SAME signed endpoint identity on distinct real SG workers.
   * Strictly a migration/failover test fixture; never a production key
   * distribution recommendation. */
  uint8_t same_signed_identity;
  uint8_t exercise_command_terminal;
  uint8_t exercise_typed_rpc;
  uint8_t exercise_signed_result;
  uint8_t exercise_real_execution;
  uint8_t exercise_result_disconnect;
  uint8_t defer_result_sends;
  uint8_t result_disconnect_triggered;
  unsigned migration_b_status_events;
  uint8_t hold_retiring_final_progress;
  native_io_sharded *host;
  p2p_cnet_sg_t *handoff;
  sg_multi_lane lanes[SG_MULTI_MAX_SHARDS];
  signed_final finals_data[SG_MULTI_MAX_FINALS];
};

static native_io_backend_kind sg_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}
static signed_final *lane_final(sg_multi_lane *lane) {
  return &lane->scenario->finals_data[lane->shard - 1u];
}
static void fail_lane(sg_multi_lane *lane, int error, const char *source) {
  if (!lane->error) { lane->error = error; lane->failed_at = source; }
}
#define SG_CHECK(lane, expr) do {                                 \
  const int result_ = (expr);                                    \
  if (result_ != 0) { fail_lane((lane), result_, #expr); return; } \
} while (0)

static int admit(void *ctx, p2p_peer_t *peer, const uint8_t key[32],
                 const mesh_mgmt_dispatch_event_v1_t *event) {
  signed_endpoint *ep = (signed_endpoint *)ctx;
  (void)peer; (void)key; (void)event;
  ++ep->admitted;
  return 0;
}
static int on_event(void *ctx, p2p_peer_t *peer, const uint8_t key[32],
                    const mesh_mgmt_dispatch_event_v1_t *event) {
  signed_endpoint *ep = (signed_endpoint *)ctx;
  (void)key;
  if (event->type == MESH_MGMT_DISPATCH_EVENT_SESSION_ESTABLISHED) {
    ep->peer = peer;
    ++ep->established;
  } else if (event->type ==
                 MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_REQUEST_SHADOW &&
             ep->rpc_final) {
    signed_final *f = ep->rpc_final;
    mesh_mgmt_execution_shadow_command_v1_t command = {0};
    ++f->rpc_request_events;
    if (ep != &f->client || f->rpc_request_events != 1u ||
        mesh_mgmt_agent_runtime_execution_command_from_event_v1(
            &ep->runtime, peer, event, TEST_NOW_MS, &command) !=
            MESH_MGMT_EXECUTION_CONSUMER_OK) {
      ++f->rpc_errors;
      return -1;
    }
#ifdef MESH_SG_REAL_EXECUTION
    if (f->scenario->exercise_real_execution) {
      /* Only nonblocking copied work admission is done from the signed MMP
       * callback. Durable Store and guest CPU work stay on the CMeta Worker. */
      if (mesh_mgmt_execution_node_try_submit_v1(
              &f->execution_node, &command) != MESH_MGMT_EXECUTION_NODE_OK) {
        ++f->rpc_errors;
        return -1;
      }
    } else
#endif
    if (f->scenario->exercise_signed_result) {
      /* Owned typed command survives the borrowed dispatcher callback.
       * A separate client-runtime turn below emits the signed RESULT. */
      f->rpc_command = command;
    } else if (mesh_mgmt_agent_runtime_send_execution_status_from_command_v1(
            &ep->runtime, peer, &command,
            MESH_MGMT_EXECUTION_STATUS_DISABLED) !=
            MESH_MGMT_EXECUTION_DISABLED_RESPONDER_OK) {
      ++f->rpc_errors;
      return -1;
    }
#ifdef MESH_SG_REAL_EXECUTION
  } else if (event->type == MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_ACK &&
             ep->rpc_final) {
    signed_final *f=ep->rpc_final;
    if (ep!=&f->client || !f->scenario->exercise_real_execution ||
        f->scenario->exercise_result_disconnect ||
        f->ack_events+1u!=f->ack_round ||
        mesh_mgmt_execution_node_try_submit_ack_v1(
            &f->execution_node,event)!=MESH_MGMT_EXECUTION_NODE_OK) {
      ++f->rpc_errors;
      return -1;
    }
    ++f->ack_events;
#endif
  } else if ((event->type ==
                  MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_STATUS_SHADOW ||
              event->type ==
                  MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_RESULT_SHADOW) &&
             ep->rpc_final) {
    signed_final *f = ep->rpc_final;
#ifdef MESH_SG_REAL_EXECUTION
    if (f->scenario->exercise_result_disconnect &&
        ep == &f->client &&
        event->type == MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_STATUS_SHADOW) {
      /* Distinct, newly authenticated SG Final B. Its independent typed
       * STATUS does not acknowledge A's prior in-flight RESULT or complete
       * A's pending RPC Registry. No old callback/credit may be borrowed. */
      mesh_mgmt_execution_response_v1_t fresh = {0};
      if (mesh_mgmt_agent_runtime_execution_response_from_event_v1(
              &ep->runtime, peer, event, &fresh) !=
              MESH_MGMT_EXECUTION_RESPONSE_CONSUMER_OK ||
          fresh.kind != MESH_MGMT_KIND_COMMAND_STATUS ||
          fresh.status.code != MESH_MGMT_EXECUTION_STATUS_DISABLED) {
        ++f->rpc_errors;
        return -1;
      }
      ++f->scenario->migration_b_status_events;
      return 0;
    }
#endif
    mesh_mgmt_execution_response_v1_t response = {0};
    const int is_result =
        event->type == MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_RESULT_SHADOW;
    if (is_result) ++f->rpc_result_events;
    else ++f->rpc_status_events;
    if (ep != &f->server ||
        (is_result ? f->rpc_result_events : f->rpc_status_events) != 1u ||
        mesh_mgmt_agent_runtime_execution_response_from_event_v1(
            &ep->runtime, peer, event, &response) !=
            MESH_MGMT_EXECUTION_RESPONSE_CONSUMER_OK) {
      ++f->rpc_errors;
      return -1;
    }
    /* Verify the execution key authority separately; a valid signature
     * using an arbitrary self-declared key is not a trusted result. */
    if (is_result &&
        (memcmp(response.result.signer_public_key,
                f->result_signer_public, sizeof(f->result_signer_public)) != 0 ||
         mesh_mgmt_execution_result_verify_v1(
             &response.result, f->result_signer_public) !=
             MESH_MGMT_EXECUTION_RESULT_OK)) {
      ++f->rpc_errors;
      return -1;
    }
    /* The single-owner RPC registry, not CNet's send ticket, supplies the
     * application-side REQUEST → STATUS/RESULT state transition. */
    mesh_mgmt_execution_response_v1_t forged = response;
    if (is_result) forged.result.request_digest[0] ^= 1u;
    else forged.status.request_digest[0] ^= 1u;
    if (!f->rpc_registry.impl ||
        mesh_mgmt_execution_rpc_registry_complete_v1(
            &f->rpc_registry, &forged, TEST_NOW_MS + 1u) !=
            MESH_MGMT_EXECUTION_RPC_REGISTRY_AUTH_FAILED ||
        mesh_mgmt_execution_rpc_registry_complete_v1(
            &f->rpc_registry, &response, TEST_NOW_MS + 1u) !=
            MESH_MGMT_EXECUTION_RPC_REGISTRY_OK ||
        mesh_mgmt_execution_rpc_registry_complete_v1(
            &f->rpc_registry, &response, TEST_NOW_MS + 1u) !=
            MESH_MGMT_EXECUTION_RPC_REGISTRY_ALREADY_COMPLETE) {
      ++f->rpc_errors;
      return -1;
    }
    f->rpc_response = response;
  }
  return 0;
}
static void on_close(void *ctx, p2p_peer_t *peer, const uint8_t key[32],
                     mesh_mgmt_agent_router_close_reason_t reason) {
  signed_endpoint *ep = (signed_endpoint *)ctx;
  (void)key; (void)reason;
  ++ep->closed;
  if (ep->peer == peer) ep->peer = NULL;
}
static void on_failure(void *ctx, p2p_peer_t *peer,
                       mesh_mgmt_agent_router_result_t router,
                       mesh_mgmt_p2p_peer_result_t result) {
  signed_endpoint *ep = (signed_endpoint *)ctx;
  (void)peer; (void)router; (void)result;
  ++ep->failures;
}
static int random_bytes(void *ctx, uint8_t *out, size_t bytes) {
  signed_endpoint *ep = (signed_endpoint *)ctx;
  return runtime_random_bytes(&ep->random, out, bytes);
}
static void prepare(signed_endpoint *ep, uint8_t seed) {
  uint8_t management_key[32] = {0};
  ep->secret[0] = seed;
  management_key[0] = (uint8_t)(seed + 1u);
  ep->random.next_message_byte = seed;
  check_equal(P2P_OK, p2p_public_key_from_private_key(
      ep->secret, ep->public_key));
  check_equal(0, prepare_runtime_config(
      &ep->identity, NULL, NULL, ep->public_key, management_key,
      seed, seed, seed, seed, &ep->random));
  check_equal(P2P_OK, p2p_runtime_config_v2_init(&ep->network));
  ep->network.receive_buffer_bytes = 97u;
  ep->network.stop_timeout_ms = 100u;
  ep->config.listen_host = "127.0.0.1";
  ep->config.p2p_private_key = ep->secret;
  ep->config.max_peers = 2u;
  ep->config.signer_template = &ep->identity.signer;
  ep->config.dispatch_template = &ep->identity.dispatch;
  ep->config.endpoint_capacity = 2u;
  /* Existing EndpointPool remains the sole reconnect/quarantine clock.
   * Lengthen retry interval in the fixture to avoid moving a redial to a
   * DIFFERENT round-robin final while qualifying initial exact peer IDs. */
  ep->config.retry_base_ms = 5000u;
  ep->config.retry_max_ms = 5000u;
  ep->config.connect_timeout_ms = 5000u;
  ep->config.protocol_failure_limit = 2u;
  ep->config.first_endpoint_record_epoch = 1u;
  ep->config.first_service_record_epoch = 1u;
  ep->config.admit_peer = admit;
  ep->config.on_event = on_event;
  ep->config.on_peer_closed = on_close;
  ep->config.on_failure = on_failure;
  ep->config.callback_context = ep;
  ep->config.random_bytes = random_bytes;
  ep->config.random_context = ep;
}
/* The default management fixture negotiates MEMBERSHIP only. Execution
 * is an explicitly granted signed feature, with the issuer anchored to
 * the existing trusted certificate issuer; do not silently enable it. */
static void enable_command_status(signed_final *final) {
  const uint64_t features =
      MESH_MGMT_FEATURE_MEMBERSHIP | MESH_MGMT_FEATURE_TARGETED_RPC |
      MESH_MGMT_FEATURE_NODE_EXECUTION |
      (final->scenario && final->scenario->exercise_real_execution &&
       !final->scenario->exercise_result_disconnect
          ? MESH_MGMT_FEATURE_EXECUTION_ACK : 0u);
  signed_endpoint *pairs[2] = {&final->server, &final->client};
  mesh_mgmt_execution_status_v1_t status = {0};
  for (size_t i = 0u; i < 2u; ++i) {
    signed_endpoint *ep = pairs[i];
    ep->identity.signer.hello.features = features;
    ep->identity.dispatch.session.features = features;
    ep->identity.dispatch.enable_node_execution_shadow = 1u;
    memcpy(ep->identity.dispatch.node_execution_grant_issuer_key,
           ep->identity.dispatch.session.trusted_issuer_key,
           sizeof(ep->identity.dispatch.node_execution_grant_issuer_key));
    ep->identity.signer.hello.max_frame = MESH_MGMT_FRAME_MAX;
    ep->identity.dispatch.session.max_frame = MESH_MGMT_FRAME_MAX;
  }
  status.version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  status.code = MESH_MGMT_EXECUTION_STATUS_DISABLED;
  memset(status.command_id, 0x51, sizeof(status.command_id));
  memset(status.correlation_id, 0x52, sizeof(status.correlation_id));
  memset(status.request_digest, 0x53, sizeof(status.request_digest));
  memcpy(status.responder_node_id,
         final->server.identity.signer.hello.managed_node_id,
         sizeof(status.responder_node_id));
  check_equal(MESH_MGMT_EXECUTION_WIRE_OK,
      mesh_mgmt_execution_command_status_encode_v1(
          &status, final->command_payload,
          sizeof(final->command_payload), &final->command_payload_len));
}


/* Deterministic Ed25519 TEST grant issuer (same as the dedicated CNet
 * fixture), not a production or user credential. */
static const uint8_t SG_RPC_ISSUER_PRIVATE[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69,
    0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
};

#ifdef MESH_SG_REAL_EXECUTION
static uint64_t sg_execution_clock(void *context) {
  (void)context;
  return TEST_NOW_MS;
}
static void sg_execution_limits(mesh_mgmt_execution_limits_v1_t *limits) {
  memset(limits, 0, sizeof(*limits));
  limits->module_bytes = 1024u * 1024u;
  limits->stack_bytes = 64u * 1024u;
  limits->linear_memory_bytes = 256u * 1024u;
  limits->timeout_ms = 1000u;
  limits->control_flow_steps = 1000000u;
  limits->host_calls = 64u;
  limits->copied_guest_bytes = 64u * 1024u;
  limits->input_bytes = 64u * 1024u;
  limits->stdout_bytes = 64u * 1024u;
  limits->stderr_bytes = 64u * 1024u;
}
static void init_real_execution_node(signed_final *f) {
  mesh_mgmt_execution_node_config_v1_t config = {0};
  uint8_t signer_private[32] = {0};
  mesh_mgmt_execution_deployment_v1_t *deployment =
      &f->execution_deployment;

  check_true(f->scenario->exercise_real_execution);
  f->execution_store_path = tt_make_temp_file("sg-worker-wasm", ".journal");
  check_not_null(f->execution_store_path);
  if (!f->execution_store_path) return;
  (void)remove(f->execution_store_path);
  memset(deployment->deployment_id, 0x21, sizeof(deployment->deployment_id));
  deployment->generation = 1u;
  deployment->runtime = MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1;
  deployment->module_path = MESH_TEST_EXECUTION_SUCCESS_WASM;
  check_equal(MESH_MGMT_EXECUTION_RUNNER_OK,
      mesh_mgmt_execution_runner_module_digest_v1(
          deployment->module_path, 1024u * 1024u,
          deployment->module_digest, NULL));
  config.store_path = f->execution_store_path;
  config.store_capacity = 8u;
  config.tombstone_capacity = 16u;
  config.deployment_capacity = 1u;
  config.worker_queue_capacity = 4u;
  config.egress_capacity = 4u;
  config.deployments = deployment;
  config.deployment_count = 1u;
  memcpy(config.local_node_id,
         f->client.identity.signer.hello.managed_node_id, 32u);
  memset(signer_private, (int)(0x81u + f->final_index), 32u);
  memcpy(config.result_private_key, signer_private, 32u);
  check_equal(MESH_MGMT_CRYPTO_OK,
      mesh_mgmt_ed25519_public_from_private(
          SG_RPC_ISSUER_PRIVATE, config.grant_issuer_key));
  config.host_capabilities = MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  config.hard_capabilities = MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
  sg_execution_limits(&config.host_limits);
  config.hard_limits = config.host_limits;
  config.worker_generation = (uint64_t)(f->final_index + 1u);
  config.clock_now_ms = sg_execution_clock;
  config.process.worker_program=MESH_TEST_EXECUTION_WORKER;
  config.process.maximum_worker_bytes=64u*1024u*1024u;
  config.process.maximum_output_bytes=4096u;
  config.process.maximum_address_space_bytes=UINT64_C(536870912);
  check_equal(mesh_mgmt_execution_runner_module_digest_v1(config.process.worker_program,
      config.process.maximum_worker_bytes,config.process.worker_sha256,NULL),
      MESH_MGMT_EXECUTION_RUNNER_OK);
  /* Every real SG executor now owns a qualified restricted child. */
  check_equal(MESH_MGMT_EXECUTION_NODE_OK,
      mesh_mgmt_execution_node_init_v1(&f->execution_node, &config));
}
#endif

static void prepare_typed_request(signed_final *f) {
  mesh_mgmt_execution_grant_v1_t grant = {0};
  mesh_mgmt_execution_request_v1_t request = {0};
  uint8_t issuer_pub[32] = {0};
  const uint8_t ordinal = (uint8_t)(f->final_index + 1u);
  check_equal(MESH_MGMT_CRYPTO_OK,
      mesh_mgmt_ed25519_public_from_private(SG_RPC_ISSUER_PRIVATE, issuer_pub));
  check_equal(f->server.identity.dispatch.node_execution_grant_issuer_key,
              issuer_pub, sizeof(issuer_pub));
  check_equal(f->client.identity.dispatch.node_execution_grant_issuer_key,
              issuer_pub, sizeof(issuer_pub));
  grant.version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  memset(grant.grant_id, 0x11 + ordinal, sizeof(grant.grant_id));
  memcpy(grant.mesh_id, f->server.identity.signer.expected_mesh_id_hash,
         sizeof(grant.mesh_id));
  grant.policy_epoch = 1u;
  memcpy(grant.subject_principal,
         f->server.identity.signer.hello.management_key,
         sizeof(grant.subject_principal));
  memcpy(grant.target_node_id,
         f->client.identity.signer.hello.managed_node_id,
         sizeof(grant.target_node_id));
  memset(grant.deployment_id, 0x21, sizeof(grant.deployment_id));
  grant.deployment_generation = 1u;
  grant.operation = MESH_MGMT_EXECUTION_OPERATION_RUN_PRESTAGED_WASM;
#ifdef MESH_SG_REAL_EXECUTION
  if (f->scenario->exercise_real_execution) {
    /* Signed command binds the ACTUAL prestaged guest's SHA-256. */
    memcpy(grant.package_digest, f->execution_deployment.module_digest,
           sizeof(grant.package_digest));
    grant.capabilities = MESH_MGMT_EXECUTION_RAW_WASM_CAPABILITIES_V1;
    sg_execution_limits(&grant.max_limits);
  } else
#endif
  {
    memset(grant.package_digest, 0x31, sizeof(grant.package_digest));
    grant.capabilities = MESH_MGMT_EXECUTION_CAP_CORE;
    grant.max_limits.module_bytes = 1024u;
    grant.max_limits.stack_bytes = 1024u;
    grant.max_limits.linear_memory_bytes = 4096u;
    grant.max_limits.timeout_ms = 100u;
    grant.max_limits.control_flow_steps = 1000u;
    grant.max_limits.host_calls = 4u;
    grant.max_limits.copied_guest_bytes = 1024u;
    grant.max_limits.input_bytes = 64u;
    grant.max_limits.stdout_bytes = 64u;
    grant.max_limits.stderr_bytes = 64u;
  }
  grant.not_before_ms = TEST_NOW_MS - 1000u;
  grant.expires_at_ms = TEST_NOW_MS + 10000u;
  check_equal(MESH_MGMT_EXECUTION_WIRE_OK,
      mesh_mgmt_execution_grant_sign_v1(&grant, SG_RPC_ISSUER_PRIVATE));
  request.version = MESH_MGMT_EXECUTION_SCHEMA_V1;
  memset(request.command_id, 0x41 + ordinal, sizeof(request.command_id));
  memcpy(request.grant_id, grant.grant_id, sizeof(request.grant_id));
  memcpy(request.target_node_id, grant.target_node_id, sizeof(request.target_node_id));
  memcpy(request.deployment_id, grant.deployment_id, sizeof(request.deployment_id));
  request.deployment_generation = grant.deployment_generation;
  memcpy(request.package_digest, grant.package_digest, sizeof(request.package_digest));
#ifdef MESH_SG_REAL_EXECUTION
  if (f->scenario->exercise_real_execution) {
    /* The explicit no-import guest ABI does not accept INLINE payloads. */
    request.input_kind = MESH_MGMT_EXECUTION_INPUT_NONE;
  } else
#endif
  {
    request.input_kind = MESH_MGMT_EXECUTION_INPUT_INLINE;
    memset(request.input_digest, 0x51, sizeof(request.input_digest));
    memcpy(request.inline_input, "input", 5u);
    request.inline_input_size = 5u;
    request.input_length = 5u;
  }
  request.output_mode = MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
  request.deadline_ms = TEST_NOW_MS + 2000u;
  memset(request.request_nonce, 0x61 + ordinal, sizeof(request.request_nonce));
  memset(request.correlation_id, 0x71 + ordinal, sizeof(request.correlation_id));
  check_equal(MESH_MGMT_EXECUTION_OK,
      mesh_mgmt_execution_grant_validate_v1(&grant, TEST_NOW_MS));
  check_equal(MESH_MGMT_EXECUTION_OK,
      mesh_mgmt_execution_request_validate_v1(&request, TEST_NOW_MS));
  check_equal(MESH_MGMT_EXECUTION_OK,
      mesh_mgmt_execution_request_bind_v1(&grant, &request));
  check_equal(MESH_MGMT_EXECUTION_RESULT_OK,
      mesh_mgmt_execution_request_digest_v1(&request, f->expected_request_digest));
  memcpy(f->expected_command_id, request.command_id, sizeof(f->expected_command_id));
  memcpy(f->expected_correlation_id, request.correlation_id,
         sizeof(f->expected_correlation_id));
  check_equal(MESH_MGMT_EXECUTION_WIRE_OK,
      mesh_mgmt_execution_command_request_encode_v1(
          &grant, &request, f->request_payload,
          sizeof(f->request_payload), &f->request_payload_len));
}


/* This test-only responder constructs a **failed** signed result from the
 * authenticated typed command. It does NOT execute a Wasm guest or stand in
 * for mesh_mgmt_execution_node's durable worker. Its purpose is exclusively
 * to qualify the complete RESULT wire signature/identity/SG dispatch path. */
static void send_fixture_signed_result(signed_final *f) {
  const mesh_mgmt_execution_shadow_command_v1_t *command = &f->rpc_command;
  const mesh_mgmt_execution_request_v1_t *request = &command->request;
  const mesh_mgmt_execution_grant_v1_t *grant = &command->grant;
  mesh_mgmt_execution_result_v1_t result = {0};
  uint8_t payload[MESH_MGMT_EXECUTION_COMMAND_RESULT_SIZE_V1] = {0};
  uint8_t private_key[32] = {0};
  size_t payload_size = 0u;
  if (!f->scenario->exercise_signed_result ||
      f->rpc_request_events != 1u || f->rpc_reply_sent || f->rpc_errors)
    return;
  /* Never reissue on a failed send; an application operation must explicitly
   * decide a retry with a NEW signed generation. */
  ++f->rpc_reply_sent;
  memset(private_key, (int)(0x81u + f->final_index), sizeof(private_key));
  result.version = MESH_MGMT_EXECUTION_RESULT_VERSION_V1;
  memcpy(result.command_id, request->command_id, sizeof(result.command_id));
  memcpy(result.request_digest, command->request_digest,
         sizeof(result.request_digest));
  memcpy(result.target_node_id, request->target_node_id,
         sizeof(result.target_node_id));
  memcpy(result.deployment_id, grant->deployment_id,
         sizeof(result.deployment_id));
  result.deployment_generation = grant->deployment_generation;
  memcpy(result.package_digest, grant->package_digest,
         sizeof(result.package_digest));
  result.policy_epoch = grant->policy_epoch;
  memcpy(result.grant_id, grant->grant_id, sizeof(result.grant_id));
  result.state = MESH_MGMT_EXECUTION_STATE_FAILED;
  result.runtime_code = 7;
  result.runtime_stage = 7;
  result.guest_exit_code = 7;
  result.usage.invocations = 1u;
  memset(result.stdout_digest, 0x31, sizeof(result.stdout_digest));
  memset(result.stderr_digest, 0x32, sizeof(result.stderr_digest));
  result.started_at_ms = TEST_NOW_MS;
  result.finished_at_ms = TEST_NOW_MS + 1u;
  result.worker_generation = (uint64_t)(f->final_index + 1u);
  memcpy(result.correlation_id, request->correlation_id,
         sizeof(result.correlation_id));
  if (mesh_mgmt_execution_result_sign_v1(&result, private_key) !=
          MESH_MGMT_EXECUTION_RESULT_OK ||
      memcmp(result.signer_public_key, f->result_signer_public,
             sizeof(result.signer_public_key)) != 0 ||
      mesh_mgmt_execution_command_result_encode_v1(
          &result, payload, sizeof(payload), &payload_size) !=
          MESH_MGMT_EXECUTION_WIRE_OK ||
      payload_size != sizeof(payload) ||
      mesh_mgmt_agent_runtime_send_execution_response_v1(
          &f->client.runtime, MESH_MGMT_KIND_COMMAND_RESULT,
          command->reply_node_id, payload, payload_size) !=
          MESH_MGMT_AGENT_RUNTIME_OK)
    ++f->rpc_errors;
}

static p2p_cnet_config_t transport_settings(void) {
  p2p_cnet_config_t cfg = {0};
  cfg.client.backend = sg_backend();
  cfg.client.connection_capacity = 8u;
  cfg.client.command_capacity = 32u;
  cfg.client.request_capacity = 32u;
  cfg.client.completion_batch_capacity = 8u;
  cfg.client.event_capacity = 32u;
  cfg.client.max_send_bytes = 128u * 1024u;
  cfg.client.receive_buffer_bytes = 97u;
  cfg.client.connect_timeout_ms = 5000u;
  cfg.client.write_timeout_ms = 5000u;
  cfg.send_hwm_bytes = 128u * 1024u;
  cfg.pending_write_limit = 8u;
  cfg.accept_budget = 2u;
  cfg.stop_timeout_ms = 5000u;
  return cfg;
}
static bool quiescent(void *ctx) {
  const sg_multi_lane *lane = (const sg_multi_lane *)ctx;
  return lane->released && lane->acceptor == NULL &&
         lane->final_transport == NULL;
}
static int acceptor_reject(p2p_cnet_owner_t *owner, p2p_connection_t *conn,
                           const cnet_stream_peer *remote, void *ctx) {
  sg_multi_lane *lane = (sg_multi_lane *)ctx;
  (void)owner; (void)conn; (void)remote;
  fail_lane(lane, P2P_ERR_INVALID_STATE, "acceptor processed final peer");
  return P2P_ERR_INVALID_STATE;
}

static void host_init(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  const p2p_cnet_config_t cfg = transport_settings();
  if (native_io_sharded_context_shard(ctx) != lane->shard) {
    fail_lane(lane, SALTS_EPERM, "create on wrong shard"); return;
  }
  lane->worker_token = sync_thread_current_token();
  SG_CHECK(lane, native_io_sharded_context_acquire_host(
      ctx, quiescent, lane, &lane->lease, &lane->backend));
  if (!lane->shard) {
    SG_CHECK(lane, p2p_cnet_owner_create_external(
        &cfg, lane->backend, lane->lease, &lane->acceptor));
    SG_CHECK(lane, p2p_cnet_owner_listen(
        lane->acceptor, "127.0.0.1", 0u, 16u,
        acceptor_reject, lane, &lane->listener));
    return;
  }
  signed_final *f = lane_final(lane);
  mesh_mgmt_p2p_security_config_v2_t trust = {0};
  p2p_security_config_v2_t sec = {0};
  f->node = p2p_node_state_create("127.0.0.1", 0);
  if (!f->node) { fail_lane(lane, P2P_ERR_NO_MEM, "create final Node"); return; }
  SG_CHECK(lane, p2p_node_set_private_key(f->node, f->server.secret));
  trust.local_certificate = f->server.identity.signer.hello.certificate;
  trust.local_certificate_len =
      sizeof(f->server.identity.signer.hello.certificate);
  trust.trusted_issuer_key =
      f->server.identity.dispatch.session.trusted_issuer_key;
  trust.mesh_id_hash = f->server.identity.dispatch.session.expected_mesh_id_hash;
  trust.now_ms = f->server.identity.signer.now_ms;
  trust.now_context = f->server.identity.signer.callback_context;
  SG_CHECK(lane, mesh_mgmt_p2p_security_provider_init_v2(
      &f->security, &trust, &sec));
  sec.handshake_timeout_ms = 5000u;
  sec.ready_timeout_ms = 5000u;
  sec.send_hwm_bytes = cfg.send_hwm_bytes;
  sec.node_send_budget_bytes = cfg.send_hwm_bytes * 4u;
  sec.session_max_age_ms = 60000u;
  sec.session_max_bytes_per_direction = cfg.send_hwm_bytes;
  sec.cookie_gate_limit = 16u;
  sec.cookie_lifetime_ms = 5000u;
  sec.cookie_key_rotation_ms = 10000u;
  sec.source_admission_burst = 16u;
  sec.source_admission_refill_per_second = 1u;
  sec.source_admission_bucket_limit = 16u;
  SG_CHECK(lane, p2p_node_configure_security_v2(f->node, &sec));
  SG_CHECK(lane, p2p_node_cnet_create_external(
      f->node, &cfg, lane->backend, lane->lease, &f->owner));
  SG_CHECK(lane, p2p_node_cnet_bind_handoff_accept(f->owner));
  lane->final_transport = p2p_node_cnet_transport_owner(f->owner);
  if (!lane->final_transport)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "missing final CNet Owner");
}
static void host_install(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  native_io_sharded_host_lease stale = lane->lease;
  stale.generation++;
  if (mesh_mgmt_agent_runtime_init_sg_final_v3(
          &f->server.runtime, &f->server.config,
          f->node, f->owner, ctx, stale) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      f->server.runtime.node != NULL) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "foreign Host lease admitted"); return;
  }
  SG_CHECK(lane, mesh_mgmt_agent_runtime_init_sg_final_v3(
      &f->server.runtime, &f->server.config, f->node, f->owner,
      ctx, lane->lease));
  const uint64_t pool_owner_id =
      lane->scenario->same_signed_identity ? UINT64_C(70)
                                            : (uint64_t)(70u + lane->shard);
  /* One physical connection has exactly ONE exclusive ClientPool Lease.
   * The cross-Owner test retains the REAL wire-command Lease rather than
   * forging simultaneous operations on one physical generation. */
  SG_CHECK(lane, mesh_mgmt_agent_runtime_enable_signed_pool_v3(
      &f->server.runtime, pool_owner_id, 1u, 1u));
  SG_CHECK(lane, mesh_mgmt_agent_runtime_start_v1(&f->server.runtime));
  if (f->server.runtime.owns_node || !f->server.runtime.sg_final_mode ||
      f->server.runtime.signed_pool.impl != NULL ||
      mesh_mgmt_agent_runtime_poll_v1(&f->server.runtime) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "final Runtime owned backend");
}
static void host_progress(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  if (lane->error || lane->stopped) return;
  if (native_io_sharded_context_shard(ctx) != lane->shard ||
      sync_thread_current_token() != lane->worker_token) {
    fail_lane(lane, SALTS_EPERM, "wrong-progress worker"); return;
  }
  size_t observed = 0u, settled = 0u;
  if (!lane->shard) {
    SG_CHECK(lane, p2p_cnet_owner_poll_sg_host(
        lane->acceptor, ctx, lane->lease, &observed, &settled));
  } else {
    signed_final *f = lane_final(lane);
    if (lane->stop_retries) {
      SG_CHECK(lane, p2p_cnet_owner_poll_sg_host(
          lane->final_transport, ctx, lane->lease, &observed, &settled));
    } else {
      SG_CHECK(lane, p2p_node_cnet_poll_sg_host(
          f->owner, ctx, lane->lease, &observed, &settled));
      if (f->server.runtime.state == MESH_MGMT_AGENT_RUNTIME_RUNNING ||
          f->server.runtime.state == MESH_MGMT_AGENT_RUNTIME_STOPPING)
        SG_CHECK(lane, mesh_mgmt_agent_runtime_sg_final_advance_v3(
            &f->server.runtime, ctx, lane->lease));
    }
  }
  ++lane->turns;
}
static void host_snapshot(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
      &f->server.runtime, &f->pool));
  if (f->server.runtime.state == MESH_MGMT_AGENT_RUNTIME_RUNNING &&
      f->pool.ready == 1u) {
    const mesh_mgmt_runtime_pool_record_v3_t *record =
        &f->server.runtime.signed_pool_records[0];
    cnet_manager_entry entry = {0};
    if (!record->active || record->draining ||
        cnet_manager_lookup(f->server.runtime.signed_pool_manager,
                            record->managed, &entry) != SALTS_OK ||
        entry.state != CNET_MANAGER_BOUND ||
        entry.connection.slot == 0u ||
        record->managed.manager != (uintptr_t)f->server.runtime.signed_pool_manager) {
      /* Manager ID's pointer field is tested below through entry returned
       * by upstream; this assertion never constructs another Manager. */
      fail_lane(lane, P2P_ERR_INVALID_STATE, "final Manager BOUND"); return;
    }
    f->manager = f->server.runtime.signed_pool_manager;
    f->managed = record->managed;
    memcpy(f->signed_connection, record->connection_id,
           sizeof(f->signed_connection));
    f->immutable_key = record->key;
    f->immutable_physical = record->physical;
  }
}
static void host_acquire(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  cnet_pool_lease extra = {0};
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_acquire_v3(
      &f->server.runtime, f->server.peer, &f->lease));
  if (!f->lease.slot ||
      mesh_mgmt_agent_runtime_signed_pool_acquire_v3(
          &f->server.runtime, f->server.peer, &extra) !=
          MESH_MGMT_AGENT_RUNTIME_RESOURCE_EXHAUSTED ||
      extra.slot != 0u)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "extra Lease stolen");
}
/* On a FINAL worker, reject all operations against the NEXT final's Pool;
 * verify its real Manager also enforces thread affinity. No other final's
 * capacity/lease is allowed to change. */
static void host_foreign(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  if (!lane->shard || lane->error) return;
  sg_multi_case *sc = lane->scenario;
  const size_t next = (lane->shard % sc->finals);
  signed_final *local = lane_final(lane), *foreign = &sc->finals_data[next];
  cnet_pool_snapshot denied_snapshot = {0}, local_snapshot = {0};
  cnet_pool_lease denied_lease = {0};
  cnet_manager_entry denied_entry = {0};
  if (foreign == local || foreign->manager == local->manager ||
      mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
          &foreign->server.runtime, &denied_snapshot) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      mesh_mgmt_agent_runtime_signed_pool_acquire_v3(
          &foreign->server.runtime, foreign->server.peer, &denied_lease) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      denied_lease.slot != 0u ||
      mesh_mgmt_agent_runtime_signed_pool_release_v3(
          &foreign->server.runtime, foreign->lease) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      mesh_mgmt_agent_runtime_sg_final_advance_v3(
          &foreign->server.runtime, ctx, lane->lease) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      cnet_manager_lookup(foreign->manager, foreign->managed,
                          &denied_entry) != SALTS_EPERM ||
      cnet_pool_get_snapshot(&foreign->server.runtime.signed_pool,
                             &denied_snapshot) != SALTS_EPERM ||
      mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
          &local->server.runtime, &local_snapshot) !=
          MESH_MGMT_AGENT_RUNTIME_OK ||
      local_snapshot.ready != 1u || local_snapshot.active_leases != 1u)
    fail_lane(lane, SALTS_EPERM, "cross-final Pool/Manager isolation");
}
/* An application's single-slot Lease is NEVER a substitute for a signed
 * MMP authority/key. Underlying CNet Manager must also reject a premature
 * fabricated physical terminal while still BOUND. Exercise after each
 * Final has already acquired a real Lease and before checked shutdown. */
/* Only the ORIGINAL signed SG Final worker owns the callback and Pool. */
static void multi_command_terminal(void *context, uint64_t ticket, int status) {
  signed_final *f = context;
  sg_multi_lane *lane = &f->scenario->lanes[f->final_index + 1u];
  if (sync_thread_current_token() != lane->worker_token ||
      !f->command_ticket || ticket != f->command_ticket ||
      f->command_terminals != 0u) {
    fail_lane(lane, SALTS_EPERM, "MMP terminal callback wrong final/generation");
    return;
  }
  ++f->command_terminals;
  f->command_terminal_status = status;
  if (mesh_mgmt_agent_runtime_stop_v1(&f->server.runtime) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      mesh_mgmt_agent_runtime_destroy_v2(&f->server.runtime) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE)
    fail_lane(lane, SALTS_EPERM, "MMP terminal callback reentered Stop");
}


#ifdef MESH_SG_REAL_EXECUTION
static mesh_mgmt_execution_inbox_result_t await_requester_inbox(
    mesh_mgmt_execution_inbox_v1_t *inbox,
    mesh_mgmt_execution_inbox_completion_v1_t *completion) {
  const uint64_t deadline=monotonic_ms()+SG_MULTI_TIMEOUT_MS;
  for (;;) {
    mesh_mgmt_execution_inbox_result_t rc=
        mesh_mgmt_execution_inbox_try_take_v1(inbox,completion);
    if (rc!=MESH_MGMT_EXECUTION_INBOX_EMPTY || monotonic_ms()>=deadline)
      return rc;
    sleep_ms(1u);
  }
}

static void requester_inbox_config(signed_final *f,
    mesh_mgmt_execution_inbox_config_v1_t *config) {
  memset(config,0,sizeof(*config));
  config->path=f->requester_inbox_path;
  config->command_capacity=1u;
  memcpy(config->requester.mesh_id,f->server.identity.signer.expected_mesh_id_hash,32u);
  memcpy(config->requester.node_id,f->server.identity.signer.hello.managed_node_id,32u);
  memcpy(config->requester.principal_key,f->server.identity.signer.hello.management_key,32u);
  memcpy(config->requester_private_key,f->server.identity.signer.private_key,32u);
  memset(config->authentication_key,(int)(0xb1u+f->final_index),32u);
}

/* Setup/management owner only; the real SG Final has already resolved
 * the trusted binding, but no COMMAND_REQUEST has been admitted yet. */
static void prepare_requester_inbox(signed_final *f) {
  mesh_mgmt_execution_inbox_config_v1_t config={0};
  mesh_mgmt_execution_inbox_completion_v1_t c={0};
  f->requester_inbox_path=tt_make_temp_file("sg-requester-result",".journal");
  check_not_null(f->requester_inbox_path);
  if (!f->requester_inbox_path) return;
  (void)remove(f->requester_inbox_path);
  requester_inbox_config(f,&config);
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_open_v1(&f->requester_inbox,&config));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_try_register_v1(&f->requester_inbox,1u,&f->rpc_binding,TEST_NOW_MS));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      await_requester_inbox(&f->requester_inbox,&c));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,c.store_result);
  check_equal((uint8_t)0u,c.ack_ready);
  check_equal((uint64_t)1u,c.token);
}

/* The response was copied from the real authenticated event on the original
 * SG Final, and the barrier has handed it to this management owner. */
static void persist_requester_result(signed_final *f) {
  mesh_mgmt_execution_inbox_completion_v1_t c={0};
  mesh_mgmt_execution_inbox_config_v1_t config={0};
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_try_accept_v1(&f->requester_inbox,2u,&f->rpc_response));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      await_requester_inbox(&f->requester_inbox,&c));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,c.store_result);
  check_equal((uint8_t)1u,c.ack_ready);
  check_equal((uint64_t)2u,c.token);
  memcpy(f->result_ack,c.ack,sizeof(f->result_ack));
  check_equal(f->rpc_response.result.signature,c.result.signature,sizeof(c.result.signature));
  /* Recover the exact receipt from durable storage before network admission. */
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_close_v1(&f->requester_inbox));
  requester_inbox_config(f,&config);
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_open_v1(&f->requester_inbox,&config));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_try_recover_v1(&f->requester_inbox,3u,f->expected_command_id));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      await_requester_inbox(&f->requester_inbox,&c));
  check_equal(MESH_CONTROL_DURABLE_OUTBOX_OK,c.store_result);
  check_equal((uint8_t)1u,c.ack_ready);
  check_equal(f->result_ack,c.ack,sizeof(c.ack));
  check_equal(MESH_MGMT_EXECUTION_INBOX_OK,
      mesh_mgmt_execution_inbox_close_v1(&f->requester_inbox));
}

static void result_ack_terminal(void *context,uint64_t ticket,int status) {
  signed_final *f=context;
  sg_multi_lane *lane=&f->scenario->lanes[f->final_index+1u];
  if (sync_thread_current_token()!=lane->worker_token ||
      !f->ack_ticket || ticket!=f->ack_ticket ||
      f->ack_native_terminals+1u!=f->ack_round) {
    fail_lane(lane,SALTS_EPERM,"ACK terminal wrong Final/ticket");
    return;
  }
  ++f->ack_native_terminals;
  f->ack_terminal_status=status;
}
static void host_send_result_ack(native_io_sharded_context *ctx,void *arg) {
  sg_multi_lane *lane=arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f=lane_final(lane);
  uint8_t payload[MESH_MGMT_EXECUTION_ACK_PAYLOAD_SIZE_V1];
  SG_CHECK(lane,mesh_mgmt_execution_ack_encode_payload_v1(f->result_ack,payload));
  if (f->ack_round==1u) {
    /* Raw receipt is not a canonical MMP payload and must be rejected. */
    uint64_t rejected_ticket=0u;
    if (mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(
          &f->server.runtime,MESH_MGMT_KIND_COMMAND_RESULT_ACK,
          f->rpc_binding.target_node_id,f->result_ack,sizeof(f->result_ack),
          result_ack_terminal,f,&rejected_ticket)!=MESH_MGMT_AGENT_RUNTIME_SEND_FAILED ||
        rejected_ticket!=0u || f->ack_native_terminals!=0u) {
      fail_lane(lane,SALTS_EPROTO,"non-TLV receipt admitted");
      return;
    }
    /* Valid TLV framing and a fresh outer frame signature do not authorize
     * a modified inner receipt. Confirm the rejection reaches AUTH_FAILED,
     * not merely a structural encoder failure. */
    payload[sizeof(payload)-1u]^=1u;
    if (mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(
          &f->server.runtime,MESH_MGMT_KIND_COMMAND_RESULT_ACK,
          f->rpc_binding.target_node_id,payload,sizeof(payload),
          result_ack_terminal,f,&rejected_ticket)!=MESH_MGMT_AGENT_RUNTIME_SEND_FAILED ||
        rejected_ticket!=0u || f->ack_native_terminals!=0u ||
        f->server.runtime.router.last_dispatch_result!=MESH_MGMT_DISPATCH_AUTH_FAILED) {
      fail_lane(lane,SALTS_EPROTO,"tampered TLV receipt not rejected at auth");
      return;
    }
    payload[sizeof(payload)-1u]^=1u;
  }
  const mesh_mgmt_agent_runtime_result_t sent=
      mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(
          &f->server.runtime,MESH_MGMT_KIND_COMMAND_RESULT_ACK,
          f->rpc_binding.target_node_id,payload,sizeof(payload),
          result_ack_terminal,f,&f->ack_ticket);
  if (sent!=MESH_MGMT_AGENT_RUNTIME_OK) {
    fprintf(stderr,"ACK send: runtime=%d router=%d signer=%d dispatch=%d\\n",
        (int)sent,(int)f->server.runtime.last_router_result,
        (int)f->server.runtime.router.last_signer_result,
        (int)f->server.runtime.router.last_dispatch_result);
    fail_lane(lane,sent,"canonical ACK send");
  }
}
#endif

/* Registry API is single-owner by contract: only its original SG Final
 * worker registers, completes, snapshots and releases this command. */
static void host_register_rpc(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = arg;
  (void)ctx;
  if (!lane->shard || lane->error ||
      !lane->scenario->exercise_typed_rpc) return;
  signed_final *f = lane_final(lane);
  mesh_mgmt_execution_rpc_completion_v1_t pending = {0};
  mesh_mgmt_execution_rpc_binding_v1_t *binding = &f->rpc_binding;
  memcpy(binding->command_id, f->expected_command_id,
         sizeof(binding->command_id));
  memcpy(binding->correlation_id, f->expected_correlation_id,
         sizeof(binding->correlation_id));
  memcpy(binding->request_digest, f->expected_request_digest,
         sizeof(binding->request_digest));
  memcpy(binding->target_node_id,
         f->client.identity.signer.hello.managed_node_id,
         sizeof(binding->target_node_id));
  memcpy(binding->result_signer_public_key, f->result_signer_public,
         sizeof(binding->result_signer_public_key));
  binding->deadline_ms = TEST_NOW_MS + 2000u;
  SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_init_v1(
      &f->rpc_registry, 2u, 1000u));
  SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_register_v1(
      &f->rpc_registry, binding, TEST_NOW_MS));
  /* An attacker cannot replace the signer key on an already registered
   * request even if every command/correlation/session field is identical. */
  {
    mesh_mgmt_execution_rpc_binding_v1_t forged = *binding;
    forged.result_signer_public_key[0] ^= 1u;
    if (mesh_mgmt_execution_rpc_registry_register_v1(
            &f->rpc_registry, &forged, TEST_NOW_MS) !=
        MESH_MGMT_EXECUTION_RPC_REGISTRY_CONFLICT) {
      fail_lane(lane, SALTS_EPROTO, "cross-Final signer rebound");
      return;
    }
  }
  if (mesh_mgmt_execution_rpc_registry_release_v1(
          &f->rpc_registry, binding->correlation_id) !=
          MESH_MGMT_EXECUTION_RPC_REGISTRY_NOT_READY) {
    fail_lane(lane, SALTS_EPROTO, "RPC registry early release"); return;
  }
  SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_get_v1(
      &f->rpc_registry, binding->correlation_id,
      TEST_NOW_MS + 1u, &pending));
  if (pending.state != MESH_MGMT_EXECUTION_RPC_PENDING)
    fail_lane(lane, SALTS_EPROTO, "RPC registry already completed");
}
static void host_snapshot_rpc(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = arg;
  (void)ctx;
  if (!lane->shard || lane->error ||
      !lane->scenario->exercise_typed_rpc) return;
  signed_final *f = lane_final(lane);
  SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_get_v1(
      &f->rpc_registry, f->rpc_binding.correlation_id,
      TEST_NOW_MS + 2u, &f->rpc_completion));
}
static void host_release_rpc(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = arg;
  (void)ctx;
  if (!lane->shard || lane->error ||
      !lane->scenario->exercise_typed_rpc) return;
  signed_final *f = lane_final(lane);
  SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_release_v1(
      &f->rpc_registry, f->rpc_binding.correlation_id));
  if (mesh_mgmt_execution_rpc_registry_release_v1(
          &f->rpc_registry, f->rpc_binding.correlation_id) !=
          MESH_MGMT_EXECUTION_RPC_REGISTRY_NOT_FOUND) {
    fail_lane(lane, SALTS_EPROTO, "RPC registry double consume"); return;
  }
  mesh_mgmt_execution_rpc_registry_destroy_v1(&f->rpc_registry);
}

static void host_foreign_command(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = arg;
  sg_multi_case *sc = lane->scenario;
  if (!lane->shard || lane->error) return;
  signed_final *foreign = &sc->finals_data[lane->shard % sc->finals];
  uint64_t denied = 97u;
  if (mesh_mgmt_agent_runtime_send_execution_leased_v4(
          &foreign->server.runtime, MESH_MGMT_KIND_COMMAND_STATUS,
          foreign->client.identity.signer.hello.managed_node_id,
          foreign->command_payload, foreign->command_payload_len,
          multi_command_terminal, foreign, &denied) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      denied != 0u || foreign->command_terminals != 0u)
    fail_lane(lane, SALTS_EPERM, "foreign SG Final admitted MMP command");
}

static void host_send_command(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  signed_final *signed_client = lane->scenario->same_signed_identity
      ? &lane->scenario->finals_data[0] : f;
  uint64_t denied = 97u;
  cnet_pool_snapshot pool = {0};
  const int typed_request = lane->scenario->exercise_typed_rpc &&
      !(lane->scenario->exercise_result_disconnect && f->final_index > 0u);
  const uint8_t kind = typed_request
      ? MESH_MGMT_KIND_COMMAND_REQUEST : MESH_MGMT_KIND_COMMAND_STATUS;
  const uint8_t *payload = typed_request
      ? f->request_payload : f->command_payload;
  const size_t payload_len = typed_request
      ? f->request_payload_len : f->command_payload_len;
  SG_CHECK(lane, mesh_mgmt_agent_runtime_send_execution_leased_v4(
      &f->server.runtime, kind,
      signed_client->client.identity.signer.hello.managed_node_id,
      payload, payload_len,
      multi_command_terminal, f, &f->command_ticket));
  if (!f->command_ticket || f->command_terminals != 0u ||
      f->server.runtime.command_terminal_inflight != 1u ||
      mesh_mgmt_agent_runtime_send_execution_leased_v4(
          &f->server.runtime, kind,
          signed_client->client.identity.signer.hello.managed_node_id,
          payload, payload_len,
          multi_command_terminal, f, &denied) !=
          MESH_MGMT_AGENT_RUNTIME_RESOURCE_EXHAUSTED ||
      denied != 0u ||
      mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
          &f->server.runtime, &pool) != MESH_MGMT_AGENT_RUNTIME_OK ||
      pool.ready != 1u || pool.active_leases != 1u)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "SG MMP command credit/terminal admission");
}

static void host_reject_unsigned_key(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  mesh_mgmt_runtime_pool_record_v3_t *record =
      &f->server.runtime.signed_pool_records[0];
  cnet_pool_key wrong_key = {0};
  cnet_pool_lease denied = {0}, reacquired = {0};
  cnet_managed_connection denied_managed = {0};
  const cnet_pool_lease original = f->lease;
  if (!record->active || record->draining ||
      cnet_pool_terminal(&f->server.runtime.signed_pool,
                         record->physical) != SALTS_EBUSY) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "live Manager early-terminal");
    return;
  }
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_release_v3(
      &f->server.runtime, original));
  if (mesh_mgmt_agent_runtime_signed_pool_release_v3(
          &f->server.runtime, original) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "duplicate old Lease");
    return;
  }

  wrong_key = record->key;
  wrong_key.authority_id ^= UINT64_C(1);
  if (cnet_pool_try_acquire(&f->server.runtime.signed_pool, &wrong_key,
                            NULL, &denied, &denied_managed) != SALTS_ENOBUFS ||
      denied.slot != 0u || denied_managed.slot != 0u) {
    fail_lane(lane, SALTS_EPROTO, "wrong signed authority granted Lease");
    return;
  }
  wrong_key = record->key;
  wrong_key.session_id ^= UINT64_C(1);
  if (cnet_pool_try_acquire(&f->server.runtime.signed_pool, &wrong_key,
                            NULL, &denied, &denied_managed) != SALTS_ENOBUFS ||
      denied.slot != 0u || denied_managed.slot != 0u) {
    fail_lane(lane, SALTS_EPROTO, "stale signed session granted Lease");
    return;
  }
  wrong_key = record->key;
  wrong_key.owner_id ^= UINT64_C(1);
  if (cnet_pool_try_acquire(&f->server.runtime.signed_pool, &wrong_key,
                            NULL, &denied, &denied_managed) != SALTS_EINVAL ||
      denied.slot != 0u || denied_managed.slot != 0u) {
    fail_lane(lane, SALTS_EPROTO, "foreign Pool owner granted Lease");
    return;
  }

  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_acquire_v3(
      &f->server.runtime, f->server.peer, &reacquired));
  if (!reacquired.slot ||
      (reacquired.slot == original.slot &&
       reacquired.generation == original.generation)) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "Lease generation recycled");
    return;
  }
  f->lease = reacquired;
}

/* Called from Final B after a real reconnection of the SAME signed
 * client/server identity from Final A. A still has a TERMINAL old physical
 * generation and outstanding Lease, while B has its own new READY/Lease.
 * Both CNet Pools use the same application owner_id in this fixture:
 * denying A's old key here MUST rely on actual runtime/session generation. */
static void host_migration_probe(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (lane->shard != 2u || lane->error) return;
  signed_final *old = &lane->scenario->finals_data[0];
  signed_final *current = lane_final(lane);
  cnet_pool_lease denied = {0}, reacquired = {0};
  cnet_managed_connection managed = {0};
  mesh_mgmt_agent_router_ready_v1_t stale_proof = {0};
  cnet_pool_snapshot snapshot = {0};
  if (!old->manager || !current->manager ||
      old->manager == current->manager ||
      old->immutable_key.owner_id != current->immutable_key.owner_id ||
      (old->immutable_key.runtime_id == current->immutable_key.runtime_id &&
       old->immutable_key.session_id == current->immutable_key.session_id) ||
      memcmp(old->signed_connection, current->signed_connection,
             sizeof(old->signed_connection)) == 0) {
    fail_lane(lane, SALTS_EPROTO, "old/new authenticated SG identity aliased");
    return;
  }
  /* Return just B's Lease, so the upstream B Pool has FREE lease budget:
   * stale key denial cannot be explained by capacity exhaustion. */
  const cnet_pool_lease original = current->lease;
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_release_v3(
      &current->server.runtime, original));
  if (cnet_pool_try_acquire(&current->server.runtime.signed_pool,
                            &old->immutable_key, NULL, &denied, &managed) !=
          SALTS_ENOBUFS ||
      denied.slot || managed.slot ||
      mesh_mgmt_agent_router_ready_session_v1(
          &current->server.runtime.router, current->server.peer,
          old->client.public_key,
          old->client.identity.signer.hello.managed_node_id,
          old->signed_connection, &stale_proof) !=
          MESH_MGMT_AGENT_ROUTER_IDENTITY_MISMATCH ||
      stale_proof.size) {
    fail_lane(lane, SALTS_EPROTO, "stale Final A READY accepted by Final B");
    return;
  }
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_acquire_v3(
      &current->server.runtime, current->server.peer, &reacquired));
  if (!reacquired.slot ||
      (reacquired.slot == original.slot &&
       reacquired.generation == original.generation)) {
    fail_lane(lane, SALTS_EPROTO, "Final B Lease generation did not advance");
    return;
  }
  current->lease = reacquired;
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
      &current->server.runtime, &snapshot));
  if (snapshot.ready != 1u || snapshot.active_leases != 1u ||
      snapshot.sealed)
    fail_lane(lane, SALTS_EPROTO, "new Final B readiness changed");
}

/* A's real physical terminal must have been observed by its OWN Manager.
 * Releasing the old Lease and checked-destroying A's Pool must not alter
 * the live B's borrowed Pool/Manager/SG Host. */
static void host_migration_retire_old(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (lane->shard != 1u || lane->error) return;
  signed_final *old = lane_final(lane);
  cnet_pool_snapshot snapshot = {0};
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_snapshot_v3(
      &old->server.runtime, &snapshot));
  if (lane->scenario->exercise_command_terminal) {
    /* Real A CNet wire terminal has now released its sole application
     * credit, but may not free the original SG P2P Owner prematurely. */
    if (!old->command_terminals || old->server.runtime.command_terminal_inflight ||
        snapshot.active_leases != 0u || snapshot.ready != 0u ||
        snapshot.physical_in_use != 0u) {
      fail_lane(lane, SALTS_EBUSY, "retired A command still borrowed");
      return;
    }
  } else {
    if (snapshot.terminal_waiting_for_leases != 1u ||
        snapshot.ready != 0u || snapshot.active_leases != 1u) {
      fail_lane(lane, SALTS_EBUSY, "old Final A not terminal with borrowed Lease");
      return;
    }
    SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_release_v3(
        &old->server.runtime, old->lease));
    if (mesh_mgmt_agent_runtime_signed_pool_release_v3(
            &old->server.runtime, old->lease) !=
        MESH_MGMT_AGENT_RUNTIME_INVALID_STATE) {
      fail_lane(lane, SALTS_EPROTO, "duplicate old Final A Lease");
      return;
    }
  }
#ifdef MESH_SG_REAL_EXECUTION
  if (lane->scenario->exercise_result_disconnect) {
    /* This is the ORIGINAL A SG registry. Even if the remote Result's local
     * native write terminal reports P2P_OK, A's RPC is only RESULT after its
     * independently authenticated dispatcher callback. The new Final B
     * STATUS never settles or borrows this outstanding command. */
    mesh_mgmt_execution_rpc_completion_v1_t completion = {0};
    SG_CHECK(lane, mesh_mgmt_execution_rpc_registry_get_v1(
        &old->rpc_registry, old->rpc_binding.correlation_id,
        TEST_NOW_MS + 2u, &completion));
    const mesh_mgmt_execution_rpc_state_t state =
        old->rpc_result_events == 1u
            ? MESH_MGMT_EXECUTION_RPC_RESULT
            : MESH_MGMT_EXECUTION_RPC_PENDING;
    if (completion.state != state) {
      fail_lane(lane, SALTS_EPROTO, "old A execution RPC falsely completed by B");
      return;
    }
    /* This is test shutdown of the original RPC Registry; production would
     * carry PENDING records to control-plane persistence/reconciliation. */
    mesh_mgmt_execution_rpc_registry_destroy_v1(&old->rpc_registry);
  }
#endif
  SG_CHECK(lane, mesh_mgmt_agent_runtime_stop_v1(&old->server.runtime));
  SG_CHECK(lane, mesh_mgmt_agent_runtime_destroy_v2(&old->server.runtime));
  if (!old->node || !old->owner || old->server.runtime.node)
    fail_lane(lane, SALTS_EPROTO, "old Final A borrowed P2P Owner destroyed");
}

/* Unselected Final C/D have no signed Pool, but still borrow their SG
 * transport and MUST detach their Routers before native SG teardown. */
static void host_migration_stop_idle(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (lane->shard < 3u || lane->error) return;
  signed_final *f = lane_final(lane);
  if (f->server.runtime.signed_pool.impl || f->server.established) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "unexpected MMP connection on idle final");
    return;
  }
  SG_CHECK(lane, mesh_mgmt_agent_runtime_stop_v1(&f->server.runtime));
  SG_CHECK(lane, mesh_mgmt_agent_runtime_destroy_v2(&f->server.runtime));
  if (!f->node || !f->owner || f->server.runtime.node)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "idle final borrowed owner destroyed");
}

static void host_stop_retaining(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  if (mesh_mgmt_agent_runtime_stop_v1(&f->server.runtime) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      mesh_mgmt_agent_runtime_destroy_v2(&f->server.runtime) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE ||
      f->server.runtime.state != MESH_MGMT_AGENT_RUNTIME_STOPPING ||
      !f->server.runtime.node || !f->server.runtime.signed_pool.impl ||
      !f->server.runtime.signed_pool_manager)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "Stop stole outstanding Lease");
}
static void host_finish_runtime(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  (void)ctx;
  if (!lane->shard || lane->error) return;
  signed_final *f = lane_final(lane);
  SG_CHECK(lane, mesh_mgmt_agent_runtime_signed_pool_release_v3(
      &f->server.runtime, f->lease));
  if (mesh_mgmt_agent_runtime_signed_pool_release_v3(
          &f->server.runtime, f->lease) !=
          MESH_MGMT_AGENT_RUNTIME_INVALID_STATE) {
    fail_lane(lane, P2P_ERR_INVALID_STATE, "duplicate Lease return"); return;
  }
  SG_CHECK(lane, mesh_mgmt_agent_runtime_stop_v1(&f->server.runtime));
  SG_CHECK(lane, mesh_mgmt_agent_runtime_destroy_v2(&f->server.runtime));
  if (f->server.runtime.node || f->server.runtime.sg_final_mode ||
      !f->node || !f->owner || f->server.runtime.signed_pool.impl)
    fail_lane(lane, P2P_ERR_INVALID_STATE, "borrowed SG Node freed");
}
static void host_stop_owner(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  if (native_io_sharded_context_shard(ctx) != lane->shard ||
      lane->error || lane->stopped) return;
  int status = !lane->shard
      ? p2p_cnet_owner_stop(lane->acceptor)
      : p2p_node_cnet_stop(lane_final(lane)->owner);
  if (status == P2P_ERR_INVALID_STATE) {
    ++lane->stop_retries; return;
  }
  if (status != P2P_OK) {
    fail_lane(lane, status, "SG transport stop"); return;
  }
  lane->stopped = 1;
}
static void host_destroy(native_io_sharded_context *ctx, void *arg) {
  sg_multi_lane *lane = (sg_multi_lane *)arg;
  if (lane->error || native_io_sharded_context_shard(ctx) != lane->shard ||
      sync_thread_current_token() != lane->worker_token) {
    fail_lane(lane, SALTS_EPERM, "destroy worker"); return;
  }
  if (!lane->shard) {
    SG_CHECK(lane, p2p_cnet_owner_destroy(lane->acceptor));
    lane->acceptor = NULL;
  } else {
    signed_final *f = lane_final(lane);
    SG_CHECK(lane, p2p_node_cnet_destroy(f->owner));
    f->owner = NULL;
    lane->final_transport = NULL;
    SG_CHECK(lane, p2p_node_state_destroy(f->node));
    f->node = NULL;
    mesh_mgmt_p2p_security_provider_destroy_v2(&f->security);
  }
  lane->released = 1;
  SG_CHECK(lane, native_io_sharded_context_release_host(
      ctx, lane->lease));
  lane->backend = NULL;
}

static void submit(sg_multi_case *sc, size_t shard,
                   native_io_sharded_task_fn fn) {
  native_io_sharded_task task = {fn, NULL, NULL, &sc->lanes[shard]};
  check_equal(SALTS_OK, native_io_sharded_submit_to(sc->host, shard, &task));
}
static void barrier(sg_multi_case *sc) {
  check_equal(SALTS_OK, native_io_sharded_wait(sc->host));
  for (size_t i = 0u; i < sc->shards; ++i) {
    const sg_multi_lane *lane = &sc->lanes[i];
    if (lane->error)
      fprintf(stderr, "signed SG %zu finals: shard %zu error %d in %s\n",
              sc->finals, i, lane->error,
              lane->failed_at ? lane->failed_at : "?");
    check_equal(0, lane->error);
  }
}
static void pump(sg_multi_case *sc) {
  for (size_t i = 0u; i < sc->finals; ++i) {
    signed_final *f = &sc->finals_data[i];
    signed_endpoint *client = &f->client;
    if (client->runtime.state == MESH_MGMT_AGENT_RUNTIME_RUNNING) {
#ifdef MESH_SG_REAL_EXECUTION
      if (sc->exercise_real_execution) {
        if (f->rpc_request_events == 1u && !f->rpc_reply_sent &&
            !f->rpc_errors &&
            !(sc->exercise_result_disconnect && sc->defer_result_sends) &&
            !(sc->exercise_result_disconnect &&
              f->rpc_result_native_failures != 0u)) {
          const mesh_mgmt_execution_node_result_t sent =
              mesh_mgmt_execution_node_send_next_v1(
                  &f->execution_node, &client->runtime);
          if (sent == MESH_MGMT_EXECUTION_NODE_OK) {
            /* This is now full native CNet/Noise write completion, NOT
             * transport admission or remote execution/business ACK. */
            ++f->rpc_reply_sent;
            ++f->rpc_result_native_terminals;
            check_equal(MESH_MGMT_EXECUTION_SEND_IDLE,
                        f->execution_node.response_sender.state);
            check_equal((size_t)0u,
                        atomic_load(&f->execution_node.egress.pending));
            check_true(client->runtime.last_response_terminal_ticket > 0u);
            check_equal(P2P_OK,
                        client->runtime.last_response_terminal_status);
          } else if (sent == MESH_MGMT_EXECUTION_NODE_BUSY) {
            if (f->execution_node.response_sender.state ==
                    MESH_MGMT_EXECUTION_SEND_IN_FLIGHT &&
                f->rpc_result_admissions == 0u) {
              ++f->rpc_result_admissions;
              /* The real native write ticket exists, but its callback has
               * NOT run and the Egress head is still retained. A checked
               * Stop/Destroy cannot steal Runtime/Store/Worker ownership. */
              check_true(client->runtime.response_terminal_active);
              check_equal((size_t)1u,
                          atomic_load(&f->execution_node.egress.pending));
              check_equal(MESH_MGMT_AGENT_RUNTIME_INVALID_STATE,
                  mesh_mgmt_agent_runtime_stop_v1(&client->runtime));
              check_equal(MESH_MGMT_AGENT_RUNTIME_RUNNING,
                          client->runtime.state);
              check_equal(MESH_MGMT_EXECUTION_NODE_BUSY,
                  mesh_mgmt_execution_node_destroy_v2(&f->execution_node));
              mesh_mgmt_execution_egress_item_v1_t retained = {0};
              check_equal(MESH_MGMT_EXECUTION_EGRESS_OK,
                  mesh_mgmt_execution_egress_peek_v1(&f->execution_node.egress, &retained));
              check_equal(MESH_MGMT_EXECUTION_NODE_BUSY,
                  mesh_mgmt_execution_node_park_failed_result_v1(
                      &f->execution_node, retained.target_node_id, &retained.result));
              if (sc->exercise_result_disconnect &&
                  !sc->result_disconnect_triggered) {
                /* AFTER a production encrypted RESULT has truly entered
                 * native CNet, disconnect the original authenticated
                 * outbound MMP connection BEFORE its native owner polls.
                 * Keep the SG A observer paused until B is authenticated.
                 * No second native observer, synthetic callback or replay. */
                sc->result_disconnect_triggered = 1u;
                sc->hold_retiring_final_progress = 1u;
                check_not_null(client->peer);
                p2p_disconnect_peer(client->peer);
              }
            }
          } else if (sc->exercise_result_disconnect &&
                     sent == MESH_MGMT_EXECUTION_NODE_SEND_FAILED &&
                     (f->execution_node.response_sender.state ==
                          MESH_MGMT_EXECUTION_SEND_WIRE_FAILED ||
                      f->execution_node.response_sender.state ==
                          MESH_MGMT_EXECUTION_SEND_ADMISSION_FAILED)) {
            /* Indeterminate native failure is sticky. Do NOT re-admit
             * the previously encrypted RESULT on Final B. */
            if (!f->rpc_result_native_failures)
              ++f->rpc_result_native_failures;
          } else if (sent != MESH_MGMT_EXECUTION_NODE_EMPTY)
            ++f->rpc_errors;
        }
      } else
#endif
      if (sc->exercise_signed_result)
        send_fixture_signed_result(f); /* outside any MMP callback */
      check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
          mesh_mgmt_agent_runtime_poll_v1(&client->runtime));
    }
  }
  for (size_t i = 0u; i < sc->shards; ++i) {
    /* Intentionally suspend ONLY the retiring final's actual SG observer
     * while the one EndpointPool redials a new TCP/Noise/MMP session on B.
     * A's admitted command Lease cannot terminal before the original
     * worker resumes NativeIO progress. No second observer or replay. */
    if (i == 1u && sc->hold_retiring_final_progress) continue;
    submit(sc, i, host_progress);
  }
  barrier(sc);
  sleep_ms(1u);
}
static void refresh(sg_multi_case *sc, size_t first) {
  for (size_t i = first; i < sc->finals; ++i)
    if (sc->finals_data[i].server.runtime.state !=
        MESH_MGMT_AGENT_RUNTIME_STOPPED)
      submit(sc, i+1u, host_snapshot);
  barrier(sc);
}
static void until_terminals(sg_multi_case *sc, size_t first) {
  const uint64_t deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  for (;;) {
    pump(sc);
    refresh(sc, first);
    bool ready = true;
    for (size_t i = first; i < sc->finals; ++i)
      if (sc->finals_data[i].pool.terminal_waiting_for_leases != 1u)
        ready = false;
    if (ready || monotonic_ms() >= deadline) break;
  }
  for (size_t i = first; i < sc->finals; ++i) {
    const signed_final *f = &sc->finals_data[i];
    check_true(f->pool.sealed);
    check_equal((size_t)0u, f->pool.ready);
    check_equal((size_t)1u, f->pool.active_leases);
    check_equal((size_t)1u, f->pool.terminal_waiting_for_leases);
  }
}

static void test_multi_final(size_t final_count, int command_mode) {
  sg_multi_case fixture = {0};
  sg_multi_case *sc = &fixture;
  sc->finals = final_count;
  sc->shards = final_count + 1u;
  sc->exercise_command_terminal = (uint8_t)(command_mode != 0);
  sc->exercise_typed_rpc = (uint8_t)(command_mode >= 2);
  sc->exercise_signed_result = (uint8_t)(command_mode >= 3);
  sc->exercise_real_execution = (uint8_t)(command_mode == 4);
  check_true(final_count == 2u || final_count == 4u);
  const native_io_sharded_config cfg = {
      sc->shards, 8u, {sg_backend(), 64u, 128u, 16u}};
  p2p_cnet_sg_config_v1_t policy = {0};
  mesh_mgmt_agent_bootstrap_v1_t bootstrap = {0};

  for (size_t i = 0u; i < sc->finals; ++i) {
    signed_final *f = &sc->finals_data[i];
    prepare(&f->server, (uint8_t)(17u + 2u*i));
    prepare(&f->client, (uint8_t)(33u + 2u*i));
    f->scenario = sc;
    f->final_index = i;
    if (command_mode) enable_command_status(f);
    if (sc->exercise_typed_rpc) {
      f->server.rpc_final = f;
      f->client.rpc_final = f;
#ifdef MESH_SG_REAL_EXECUTION
      if (sc->exercise_real_execution) init_real_execution_node(f);
#endif
      prepare_typed_request(f);
      /* Bind the declared target to its trusted execution signer even
       * when this test only returns a negative STATUS; RESULT admission
       * later MUST match this immutable per-target authority. */
      {
        uint8_t signer_private[32] = {0};
        memset(signer_private, (int)(0x81u + i), sizeof(signer_private));
        check_equal(MESH_MGMT_CRYPTO_OK,
            mesh_mgmt_ed25519_public_from_private(
                signer_private, f->result_signer_public));
      }
    }
    f->server.config.listen_host = NULL;
    f->server.config.listen_port = 0u;
    f->server.config.p2p_private_key = NULL;
  }
  check_equal(SALTS_OK, native_io_sharded_create(&cfg, &sc->host));
  for (size_t i = 0u; i < sc->shards; ++i) {
    sc->lanes[i].scenario = sc;
    sc->lanes[i].shard = i;
    submit(sc, i, host_init);
  }
  barrier(sc);
  for (size_t i = 0u; i < sc->shards; ++i) {
    check_not_null(sc->lanes[i].worker_token);
    check_not_null(sc->lanes[i].backend);
    check_equal((uint32_t)i, sc->lanes[i].lease.owner_shard);
    for (size_t j = 0u; j < i; ++j) {
      check_true(sc->lanes[i].worker_token != sc->lanes[j].worker_token);
      check_true(sc->lanes[i].backend != sc->lanes[j].backend);
    }
  }
  check_true(sc->lanes[0].listener.port != 0u);
  policy.size = sizeof(policy);
  policy.version = P2P_CNET_SG_VERSION;
  policy.acceptor = sc->lanes[0].acceptor;
  policy.final_owner_count = sc->finals;
  policy.placement = CNET_OWNER_PLACE_ROUND_ROBIN;
  policy.queue_capacity = 2u;
  policy.connection_capacity = 4u;
  for (size_t i = 0u; i < sc->finals; ++i)
    policy.final_owners[i] = sc->lanes[i+1u].final_transport;
  check_equal(P2P_OK, p2p_cnet_sg_create_v1(&policy, &sc->handoff));
  for (size_t i = 1u; i < sc->shards; ++i)
    submit(sc, i, host_install);
  barrier(sc);

  /* Establish one signed Noise+MMP connection per selected final Owner.
   * Sequential initial connects fix the round-robin final placement; after
   * admission every final and independent client is progressed concurrently. */
  for (size_t i = 0u; i < sc->finals; ++i) {
    signed_final *f = &sc->finals_data[i];
    memcpy(bootstrap.transport_peer_id, f->server.public_key, 32u);
    bootstrap.host = "127.0.0.1";
    bootstrap.port = sc->lanes[0].listener.port;
    f->client.config.bootstraps = &bootstrap;
    f->client.config.bootstrap_count = 1u;
    check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
        mesh_mgmt_agent_runtime_init_v2(
            &f->client.runtime, &f->client.config, &f->client.network));
    f->client.config.bootstraps = NULL;
    f->client.config.bootstrap_count = 0u;
    check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
        mesh_mgmt_agent_runtime_start_v1(&f->client.runtime));
    const uint64_t deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while ((!f->server.established || !f->client.established) &&
           monotonic_ms() < deadline)
      pump(sc);
    check_equal(1u, f->server.established);
    check_equal(1u, f->client.established);
    check_not_null(f->server.peer);
    p2p_cnet_sg_snapshot_v1_t ticket = {0};
    check_equal(P2P_OK, p2p_cnet_sg_snapshot_v1(
        sc->handoff, i, &ticket));
    check_equal((size_t)1u, ticket.handoff.taken);
    check_equal((size_t)0u, ticket.handoff.queued);
  }
  refresh(sc, 0u);
  for (size_t i = 0u; i < sc->finals; ++i) {
    const signed_final *f = &sc->finals_data[i];
    check_not_null(f->manager);
    check_equal((size_t)1u, f->pool.ready);
    check_equal((size_t)1u, f->pool.physical_in_use);
    check_equal((size_t)0u, f->pool.active_leases);
    for (size_t j = 0u; j < i; ++j) {
      const signed_final *other = &sc->finals_data[j];
      check_true(f->manager != other->manager);
      check_true(f->server.runtime.signed_pool.impl !=
                 other->server.runtime.signed_pool.impl);
      check_true(memcmp(f->signed_connection, other->signed_connection,
                        sizeof(f->signed_connection)) != 0);
    }
  }

  if (sc->exercise_typed_rpc) {
    for (size_t i = 1u; i < sc->shards; ++i)
      submit(sc, i, host_register_rpc);
    barrier(sc);
#ifdef MESH_SG_REAL_EXECUTION
    if (sc->exercise_real_execution) {
      for (size_t i=0u;i<sc->finals;++i)
        prepare_requester_inbox(&sc->finals_data[i]);
    }
#endif
  }

  if (command_mode) {
    /* Multiple real authenticated Final owners each hold an independent
     * command Lease until their OWN NativeIO/CNet completion, with no inline
     * success and no cross-lane admission/Manager credit mutation. */
    for (size_t i = 1u; i < sc->shards; ++i)
      submit(sc, i, host_foreign_command);
    barrier(sc);
    for (size_t i = 1u; i < sc->shards; ++i)
      submit(sc, i, host_send_command);
    barrier(sc);
    refresh(sc, 0u);
    for (size_t i = 0u; i < sc->finals; ++i) {
      const signed_final *f = &sc->finals_data[i];
      check_true(f->command_ticket != 0u);
      check_equal(0u, f->command_terminals);
      check_equal((size_t)1u, f->pool.active_leases);
      check_equal((size_t)1u, f->server.runtime.command_terminal_inflight);
    }
    if (sc->exercise_typed_rpc) {
      /* Progress ONLY original SG CNet workers: encrypted write terminals
       * must not pretend remote dispatch, execution or business ACK. */
      const uint64_t local_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
      for (;;) {
        bool completed = true;
        for (size_t i = 0u; i < sc->finals; ++i)
          if (!sc->finals_data[i].command_terminals) completed = false;
        if (completed || monotonic_ms() >= local_deadline) break;
        for (size_t i = 0u; i < sc->shards; ++i)
          submit(sc, i, host_progress);
        barrier(sc);
        sleep_ms(1u);
      }
      for (size_t i = 0u; i < sc->finals; ++i) {
        const signed_final *f = &sc->finals_data[i];
        check_equal(1u, f->command_terminals);
        check_equal(P2P_OK, f->command_terminal_status);
        check_equal(0u, f->rpc_request_events);
        check_equal(0u, f->rpc_status_events);
        check_equal(0u, f->rpc_result_events);
        check_equal(0u, f->rpc_reply_sent);
      }
      /* Even after the actual encrypted full-write send terminal and return
       * of the original single-slot CNet Lease, the RPC registry MUST still
       * say PENDING. Only a validated remote response can complete it. */
      for (size_t i = 1u; i < sc->shards; ++i)
        submit(sc, i, host_snapshot_rpc);
      barrier(sc);
      for (size_t i = 0u; i < sc->finals; ++i) {
        const signed_final *f = &sc->finals_data[i];
        check_equal(MESH_MGMT_EXECUTION_RPC_PENDING, f->rpc_completion.state);
        check_equal(f->expected_command_id,
                    f->rpc_completion.binding.command_id,
                    sizeof(f->expected_command_id));
        check_equal(f->expected_correlation_id,
                    f->rpc_completion.binding.correlation_id,
                    sizeof(f->expected_correlation_id));
      }
    }
    const uint64_t wire_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    for (;;) {
      bool all_completed = true;
      for (size_t i = 0u; i < sc->finals; ++i)
        if (!sc->finals_data[i].command_terminals) all_completed = false;
      if (all_completed || monotonic_ms() >= wire_deadline) break;
      pump(sc);
    }
    refresh(sc, 0u);
    for (size_t i = 0u; i < sc->finals; ++i) {
      const signed_final *f = &sc->finals_data[i];
      check_equal(1u, f->command_terminals);
      check_equal(P2P_OK, f->command_terminal_status);
      check_equal((size_t)0u, f->server.runtime.command_terminal_inflight);
      check_equal((size_t)0u, f->pool.active_leases);
      check_equal((size_t)1u, f->pool.ready);
    }
    if (sc->exercise_typed_rpc) {
      /* Now progress real authenticated clients. The STATUS fixture replies
       * in-callback; the signed RESULT fixture first copies the command and
       * responds on the next client Runtime turn outside the callback. */
      const uint64_t remote_deadline =
          monotonic_ms() + SG_MULTI_TIMEOUT_MS;
      for (;;) {
        bool replied = true;
        for (size_t i = 0u; i < sc->finals; ++i)
          if ((sc->exercise_signed_result
                   ? sc->finals_data[i].rpc_result_events
                   : sc->finals_data[i].rpc_status_events) != 1u ||
              sc->finals_data[i].rpc_errors ||
              /* Remote RESULT delivery is not the same event as the local
               * native write terminal or Egress head commit. */
              (sc->exercise_real_execution &&
               sc->finals_data[i].rpc_reply_sent != 1u))
            replied = false;
        if (replied || monotonic_ms() >= remote_deadline) break;
        pump(sc);
      }
      for (size_t i = 0u; i < sc->finals; ++i) {
        const signed_final *f = &sc->finals_data[i];
        const mesh_mgmt_execution_response_v1_t *reply = &f->rpc_response;
        check_equal(0u, f->rpc_errors);
        check_equal(1u, f->rpc_request_events);
        if (sc->exercise_signed_result) {
          const mesh_mgmt_execution_result_v1_t *result = &reply->result;
          mesh_mgmt_execution_result_v1_t tampered = *result;
          check_equal(1u, f->rpc_reply_sent);
          check_equal(0u, f->rpc_status_events);
          check_equal(1u, f->rpc_result_events);
          check_equal(MESH_MGMT_KIND_COMMAND_RESULT, reply->kind);
          /* The existing RESULT test explicitly signs an invented FAILED
           * fixture; the execution-enabled test MUST report the actual
           * TurboWasm guest's durable SUCCEEDED result. Never conflate. */
          if (sc->exercise_real_execution) {
            check_equal(MESH_MGMT_EXECUTION_STATE_SUCCEEDED, result->state);
            check_equal(0, result->guest_exit_code);
            check_equal((uint64_t)(f->final_index + 1u),
                        result->worker_generation);
          } else {
            check_equal(MESH_MGMT_EXECUTION_STATE_FAILED, result->state);
            check_equal(7, result->guest_exit_code);
          }
          check_equal((uint64_t)1u, result->usage.invocations);
          check_equal(f->expected_command_id, result->command_id,
                      sizeof(f->expected_command_id));
          check_equal(f->expected_correlation_id, result->correlation_id,
                      sizeof(f->expected_correlation_id));
          check_equal(f->expected_request_digest, result->request_digest,
                      sizeof(f->expected_request_digest));
          check_equal(f->client.identity.signer.hello.managed_node_id,
                      result->target_node_id, 32u);
          check_equal(f->result_signer_public, result->signer_public_key,
                      sizeof(f->result_signer_public));
          check_equal(MESH_MGMT_EXECUTION_RESULT_OK,
              mesh_mgmt_execution_result_verify_v1(
                  result, f->result_signer_public));
          /* Tampering with command binding after sign must fail even when
           * the outer MMP connection itself was fully authenticated. */
          tampered.request_digest[0] ^= 1u;
          check_equal(MESH_MGMT_EXECUTION_RESULT_AUTH_FAILED,
              mesh_mgmt_execution_result_verify_v1(
                  &tampered, f->result_signer_public));
        } else {
          check_equal(0u, f->rpc_reply_sent);
          check_equal(0u, f->rpc_result_events);
          check_equal(1u, f->rpc_status_events);
          check_equal(MESH_MGMT_KIND_COMMAND_STATUS, reply->kind);
          check_equal(MESH_MGMT_EXECUTION_STATUS_DISABLED, reply->status.code);
          check_equal(f->expected_command_id, reply->status.command_id,
                      sizeof(f->expected_command_id));
          check_equal(f->expected_correlation_id, reply->status.correlation_id,
                      sizeof(f->expected_correlation_id));
          check_equal(f->expected_request_digest, reply->status.request_digest,
                      sizeof(f->expected_request_digest));
          check_equal(f->client.identity.signer.hello.managed_node_id,
                      reply->status.responder_node_id, 32u);
        }
        check_equal(f->client.identity.signer.hello.managed_node_id,
                    reply->origin_node_id, 32u);
        check_equal(f->server.identity.signer.hello.managed_node_id,
                    reply->target_node_id, 32u);
      }
    }
#ifdef MESH_SG_REAL_EXECUTION
    if (sc->exercise_real_execution) {
      for (size_t i=0u;i<sc->finals;++i)
        persist_requester_result(&sc->finals_data[i]);
      /* Two explicitly issued ACK envelopes, one immutable receipt. Each
       * network write and each durable executor commit are distinct facts. */
      for (unsigned round=1u;round<=2u;++round) {
        for (size_t i=0u;i<sc->finals;++i) {
          signed_final *f=&sc->finals_data[i];
          f->ack_round=round;
          f->ack_ticket=0u;
          submit(sc,i+1u,host_send_result_ack);
        }
        barrier(sc);
        for (size_t i=0u;i<sc->finals;++i) {
          const signed_final *f=&sc->finals_data[i];
          check_true(f->ack_ticket!=0u);
          check_equal(round-1u,f->ack_native_terminals);
          check_equal(round-1u,f->ack_events);
          check_equal(round-1u,f->ack_commits);
        }
        const uint64_t deadline=monotonic_ms()+SG_MULTI_TIMEOUT_MS;
        for (;;) {
          bool complete=true;
          pump(sc);
          for (size_t i=0u;i<sc->finals;++i) {
            signed_final *f=&sc->finals_data[i];
            mesh_mgmt_execution_node_ack_completion_v1_t c={0};
            mesh_mgmt_execution_node_result_t rc=
                mesh_mgmt_execution_node_try_take_ack_v1(&f->execution_node,&c);
            if (rc==MESH_MGMT_EXECUTION_NODE_OK) {
              check_equal(MESH_MGMT_EXECUTION_STORE_OK,c.store_result);
              check_equal(f->expected_command_id,c.command_id,16u);
              check_equal(f->expected_request_digest,c.request_digest,32u);
              ++f->ack_commits;
              /* The Worker completion acquire synchronizes the only Store
               * mutation; no other command is in flight in this fixture. */
              if (round==1u) f->ack_generation=f->execution_node.store.journal.generation;
              else check_equal(f->ack_generation,f->execution_node.store.journal.generation);
            } else check_equal(MESH_MGMT_EXECUTION_NODE_EMPTY,rc);
            if (f->ack_commits!=round || f->ack_events!=round ||
                f->ack_native_terminals!=round)
              complete=false;
          }
          if (complete || monotonic_ms()>=deadline) break;
        }
        for (size_t i=0u;i<sc->finals;++i) {
          const signed_final *f=&sc->finals_data[i];
          check_equal(round,f->ack_events);
          check_equal(round,f->ack_native_terminals);
          check_equal(round,f->ack_commits);
          check_equal(P2P_OK,f->ack_terminal_status);
          check_equal(0u,f->rpc_errors);
        }
      }
      refresh(sc,0u);
    }
#endif
    if (sc->exercise_typed_rpc) {
      for (size_t i = 1u; i < sc->shards; ++i)
        submit(sc, i, host_snapshot_rpc);
      barrier(sc);
      for (size_t i = 0u; i < sc->finals; ++i) {
        const signed_final *f = &sc->finals_data[i];
        check_equal(sc->exercise_signed_result
                        ? MESH_MGMT_EXECUTION_RPC_RESULT
                        : MESH_MGMT_EXECUTION_RPC_STATUS,
                    f->rpc_completion.state);
        check_equal(f->expected_request_digest,
                    f->rpc_completion.binding.request_digest,
                    sizeof(f->expected_request_digest));
        check_equal(f->rpc_response.kind, f->rpc_completion.response.kind);
        check_equal((size_t)0u, f->pool.active_leases);
        check_equal((size_t)0u, f->server.runtime.command_terminal_inflight);
      }
      /* Release the RPC completion only after the application has
       * explicitly consumed its result. This is independent of the
       * original native CNet send ticket and Pool's already-returned Lease. */
      for (size_t i = 1u; i < sc->shards; ++i)
        submit(sc, i, host_release_rpc);
      barrier(sc);
    }
    for (unsigned turn = 0u; turn < 4u; ++turn) pump(sc);
    for (size_t i = 0u; i < sc->finals; ++i) {
      check_equal(1u, sc->finals_data[i].command_terminals);
      if (sc->exercise_typed_rpc) {
        check_equal(1u, sc->finals_data[i].rpc_request_events);
        if (sc->exercise_signed_result) {
          check_equal(1u, sc->finals_data[i].rpc_result_events);
          check_equal(0u, sc->finals_data[i].rpc_status_events);
          check_equal(1u, sc->finals_data[i].rpc_reply_sent);
        } else {
          check_equal(1u, sc->finals_data[i].rpc_status_events);
          check_equal(0u, sc->finals_data[i].rpc_result_events);
        }
      }
    }
  }

  /* Every final obtains its own REAL exclusive Pool Lease on its SG worker.
   * Then cross-final operations explicitly reject, leaving every Pool's
   * native single-slot capacity and Manager BOUND identity unchanged. */
  for (size_t i = 1u; i < sc->shards; ++i)
    submit(sc, i, host_acquire);
  barrier(sc);
  for (size_t i = 1u; i < sc->shards; ++i)
    submit(sc, i, host_foreign);
  barrier(sc);
  /* Same-worker false signed authority/session/owner and early terminal
   * must reject with free lease budget; fresh genuine Lease must still work. */
  for (size_t i = 1u; i < sc->shards; ++i)
    submit(sc, i, host_reject_unsigned_key);
  barrier(sc);
  refresh(sc, 0u);
  for (size_t i = 0u; i < sc->finals; ++i)
    check_equal((size_t)1u, sc->finals_data[i].pool.active_leases);

  /* Retire final A while ALL other final Owners remain signed/READY and
   * leased. A's checked Stop and Destroy must retain its native Manager
   * until real physical terminal and application Lease return; B/C/D cannot
   * inherit A's credit or observe a false terminal. */
  submit(sc, 1u, host_stop_retaining);
  barrier(sc);
  /* Only first final was sealed: wait for its physical terminal while
   * verifying all OTHER final Pools stay signed READY and leased. */
  {
    const uint64_t deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    for (;;) {
      pump(sc);
      refresh(sc, 0u);
      bool others_intact = true;
      for (size_t i = 1u; i < sc->finals; ++i) {
        const signed_final *other = &sc->finals_data[i];
        if (other->pool.ready != 1u || other->pool.active_leases != 1u ||
            other->pool.sealed) others_intact = false;
      }
      check_true(others_intact);
      if (sc->finals_data[0].pool.terminal_waiting_for_leases == 1u ||
          monotonic_ms() >= deadline) break;
    }
    check_equal((size_t)1u,
                sc->finals_data[0].pool.terminal_waiting_for_leases);
    check_equal((size_t)1u, sc->finals_data[0].pool.active_leases);
  }
  submit(sc, 1u, host_finish_runtime);
  barrier(sc);
  refresh(sc, 1u);
  for (size_t i = 1u; i < sc->finals; ++i) {
    const signed_final *f = &sc->finals_data[i];
    check_equal(1u, f->server.established);
    check_equal((size_t)1u, f->pool.ready);
    check_equal((size_t)1u, f->pool.active_leases);
    check_true(!f->pool.sealed);
  }

  /* Stop the other independently hosted Runtimes concurrently. */
  for (size_t i = 2u; i < sc->shards; ++i)
    submit(sc, i, host_stop_retaining);
  barrier(sc);
  until_terminals(sc, 1u);
  for (size_t i = 2u; i < sc->shards; ++i)
    submit(sc, i, host_finish_runtime);
  barrier(sc);

  for (size_t i = 0u; i < sc->finals; ++i)
    check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
        mesh_mgmt_agent_runtime_destroy_v2(&sc->finals_data[i].client.runtime));

#ifdef MESH_SG_REAL_EXECUTION
  if (sc->exercise_real_execution) {
    for (size_t i = 0u; i < sc->finals; ++i) {
      signed_final *f = &sc->finals_data[i];
      mesh_mgmt_execution_result_v1_t durable = {0};
      mesh_mgmt_execution_worker_stats_v1_t stats = {0};
      char lock_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 6u];
      char tmp_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 5u];

      check_equal(1u, f->rpc_result_admissions);
      check_equal(1u, f->rpc_result_native_terminals);
      check_equal(1u, f->rpc_reply_sent);
      check_equal((uint64_t)1u, f->execution_node.response_sender.last_terminal_ticket);
      check_equal(P2P_OK, f->execution_node.response_sender.terminal_status);
      check_equal((size_t)0u, atomic_load(&f->execution_node.egress.pending));
      check_equal(MESH_MGMT_EXECUTION_NODE_OK,
          mesh_mgmt_execution_node_shutdown_v1(&f->execution_node));
      check_equal(MESH_MGMT_EXECUTION_WORKER_OK,
          mesh_mgmt_execution_worker_get_stats_v1(
              &f->execution_node.worker, &stats));
      check_equal((uint64_t)3u, stats.submitted); /* one guest, two ACKs */
      check_equal((uint64_t)3u, stats.completed);
      uint8_t persisted_ack[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
      check_equal(MESH_MGMT_EXECUTION_STORE_OK,
          mesh_mgmt_execution_store_get_ack_v1(
              &f->execution_node.store,f->expected_command_id,persisted_ack));
      check_equal(f->result_ack,persisted_ack,sizeof(persisted_ack));
      check_equal(f->ack_generation,f->execution_node.store.journal.generation);
      check_equal(MESH_MGMT_EXECUTION_STORE_OK,
          mesh_mgmt_execution_store_get_result_v1(
              &f->execution_node.store, f->expected_command_id, &durable));
      check_equal(f->rpc_response.result.signature, durable.signature,
                  sizeof(durable.signature));
      check_equal(f->result_signer_public, durable.signer_public_key, 32u);
      check_equal(MESH_MGMT_EXECUTION_STATE_SUCCEEDED, durable.state);
      check_equal((uint64_t)1u, durable.usage.invocations);
      check_equal((uint64_t)1u,f->execution_node.process.started);
      check_equal((uint64_t)1u,f->execution_node.process.succeeded);
      check_equal(MESH_MGMT_EXECUTION_NODE_OK,
          mesh_mgmt_execution_node_destroy_v2(&f->execution_node));
      check_true(f->execution_store_path != NULL);
      mesh_mgmt_execution_store_v1_t reopened={0};
      check_equal(MESH_MGMT_EXECUTION_STORE_OK,
          mesh_mgmt_execution_store_open_v1(&reopened,f->execution_store_path,8u,16u,NULL));
      check_equal(MESH_MGMT_EXECUTION_STORE_OK,
          mesh_mgmt_execution_store_get_ack_v1(&reopened,f->expected_command_id,persisted_ack));
      check_equal(f->result_ack,persisted_ack,sizeof(persisted_ack));
      check_equal(f->ack_generation,reopened.journal.generation);
      mesh_mgmt_execution_store_close_v1(&reopened);
      check_not_null(f->requester_inbox_path);
      (void)snprintf(lock_path,sizeof(lock_path),"%s.lock",f->requester_inbox_path);
      (void)snprintf(tmp_path,sizeof(tmp_path),"%s.tmp",f->requester_inbox_path);
      (void)remove(f->requester_inbox_path);
      (void)remove(lock_path);
      (void)remove(tmp_path);
      free(f->requester_inbox_path);
      f->requester_inbox_path=NULL;
      (void)snprintf(lock_path, sizeof(lock_path), "%s.lock",
                     f->execution_store_path);
      (void)snprintf(tmp_path, sizeof(tmp_path), "%s.tmp",
                     f->execution_store_path);
      (void)remove(f->execution_store_path);
      (void)remove(lock_path);
      (void)remove(tmp_path);
      free(f->execution_store_path);
      f->execution_store_path = NULL;
    }
  }
#endif

  check_equal(P2P_OK, p2p_cnet_sg_seal_v1(sc->handoff));
  for (size_t i = 0u; i < sc->shards; ++i)
    submit(sc, i, host_stop_owner);
  barrier(sc);
  const uint64_t stop_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  for (;;) {
    bool finished = true;
    for (size_t i = 0u; i < sc->shards; ++i) {
      if (sc->lanes[i].stopped) continue;
      finished = false;
      submit(sc, i, host_progress);
    }
    if (finished || monotonic_ms() >= stop_deadline) break;
    barrier(sc);
    for (size_t i = 0u; i < sc->shards; ++i)
      if (!sc->lanes[i].stopped)
        submit(sc, i, host_stop_owner);
    barrier(sc);
    sleep_ms(1u);
  }
  for (size_t i = 0u; i < sc->shards; ++i)
    check_true(sc->lanes[i].stopped);
  check_equal(P2P_OK, p2p_cnet_sg_destroy_v1(sc->handoff));
  sc->handoff = NULL;
  for (size_t i = 0u; i < sc->shards; ++i)
    submit(sc, i, host_destroy);
  barrier(sc);
  for (size_t i = 0u; i < sc->shards; ++i)
    check_true(sc->lanes[i].released);
  check_equal(SALTS_OK, native_io_sharded_shutdown(sc->host));
  check_equal(SALTS_OK, native_io_sharded_destroy(sc->host));
}


/* Real signed session migration/failover: Final A and Final B borrow distinct
 * physical SG Manager/Host workers but represent the same test transport
 * identity. The only endpoint dial clock is the CLIENT EndpointPool; no
 * SG-side forced reconnect, fake READY event or artificial TCP terminal.
 * Final A keeps its old application Lease after disconnect, while Round
 * Robin places the automatic next Noise/MMP connection on Final B. */
static void test_signed_reconnect_across_finals(size_t final_count, int command_mode) {
  sg_multi_case fixture = {0};
  sg_multi_case *sc = &fixture;
  sc->finals = final_count;
  sc->shards = final_count + 1u;
  sc->same_signed_identity = 1u;
  sc->exercise_command_terminal = (uint8_t)(command_mode != 0);
#ifdef MESH_SG_REAL_EXECUTION
  sc->exercise_typed_rpc = (uint8_t)(command_mode == 2);
  sc->exercise_signed_result = (uint8_t)(command_mode == 2);
  sc->exercise_real_execution = (uint8_t)(command_mode == 2);
  sc->exercise_result_disconnect = (uint8_t)(command_mode == 2);
  sc->defer_result_sends = (uint8_t)(command_mode == 2);
#endif
  check_true(final_count == 2u || final_count == 4u);
  const native_io_sharded_config cfg = {
      sc->shards, 8u, {sg_backend(), 64u, 128u, 16u}};
  p2p_cnet_sg_config_v1_t policy = {0};
  mesh_mgmt_agent_bootstrap_v1_t bootstrap = {0};
  signed_final *old = &sc->finals_data[0];
  signed_final *next = &sc->finals_data[1];
  for (size_t i = 0u; i < sc->finals; ++i) {
    signed_final *f = &sc->finals_data[i];
    /* Identical SYNTHETIC test identity across SG worker nodes simulates
     * failover of one authenticated endpoint; each Router gets its own
     * random connection namespace and each Final keeps its own Manager. */
    prepare(&f->server, 17u);
    f->server.random.next_message_byte = (uint8_t)(17u + 29u * i);
    prepare(&f->client, (uint8_t)(33u + 2u * i));
    f->scenario = sc;
    f->final_index = i;
    if (command_mode) enable_command_status(f);
#ifdef MESH_SG_REAL_EXECUTION
    if (command_mode == 2 && i == 0u) {
      f->server.rpc_final = f;
      f->client.rpc_final = f;
      init_real_execution_node(f);
      prepare_typed_request(f);
      uint8_t signer_private[32] = {0};
      memset(signer_private, 0x81, sizeof(signer_private));
      check_equal(MESH_MGMT_CRYPTO_OK,
          mesh_mgmt_ed25519_public_from_private(
              signer_private, f->result_signer_public));
    }
#endif
    f->server.config.listen_host = NULL;
    f->server.config.listen_port = 0u;
    f->server.config.p2p_private_key = NULL;
    check_equal(old->server.public_key, f->server.public_key, 32u);
  }
  old->client.config.retry_base_ms = 10u;
  old->client.config.retry_max_ms = 10u;
  check_equal(SALTS_OK, native_io_sharded_create(&cfg, &sc->host));
  for (size_t i = 0u; i < sc->shards; ++i) {
    sc->lanes[i].scenario = sc;
    sc->lanes[i].shard = i;
    submit(sc, i, host_init);
  }
  barrier(sc);
  policy.size = sizeof(policy);
  policy.version = P2P_CNET_SG_VERSION;
  policy.acceptor = sc->lanes[0].acceptor;
  policy.placement = CNET_OWNER_PLACE_ROUND_ROBIN;
  policy.final_owner_count = sc->finals;
  policy.queue_capacity = 2u;
  policy.connection_capacity = 4u;
  for (size_t i = 0u; i < sc->finals; ++i)
    policy.final_owners[i] = sc->lanes[i+1u].final_transport;
  check_equal(P2P_OK, p2p_cnet_sg_create_v1(&policy, &sc->handoff));
  for (size_t i = 1u; i < sc->shards; ++i)
    submit(sc, i, host_install);
  barrier(sc);

  memcpy(bootstrap.transport_peer_id, old->server.public_key, 32u);
  bootstrap.host = "127.0.0.1";
  bootstrap.port = sc->lanes[0].listener.port;
  old->client.config.bootstraps = &bootstrap;
  old->client.config.bootstrap_count = 1u;
  check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
      mesh_mgmt_agent_runtime_init_v2(
          &old->client.runtime, &old->client.config, &old->client.network));
  old->client.config.bootstraps = NULL;
  old->client.config.bootstrap_count = 0u;
  check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
      mesh_mgmt_agent_runtime_start_v1(&old->client.runtime));
  const uint64_t initial_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  while ((!old->server.established || !old->client.established) &&
         monotonic_ms() < initial_deadline)
    pump(sc);
  check_equal(1u, old->server.established);
  check_equal(1u, old->client.established);
  check_equal(0u, next->server.established);
  submit(sc, 1u, host_snapshot);
  barrier(sc);
  check_equal((size_t)1u, old->pool.ready);
#ifdef MESH_SG_REAL_EXECUTION
  if (command_mode == 2) {
    /* A sends a REAL signed COMMAND_REQUEST to its authenticated remote
     * TurboWasm Execution Node, and the actual Worker commits a signed
     * result to Store. Hold the response Egress before its first send;
     * A's REQUEST must complete normally before we test RESULT failure. */
    submit(sc, 1u, host_register_rpc);
    barrier(sc);
    submit(sc, 1u, host_send_command);
    barrier(sc);
    const uint64_t worker_deadline =
        monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while ((old->command_terminals != 1u ||
            old->rpc_request_events != 1u ||
            atomic_load(&old->execution_node.egress.pending) != 1u) &&
           monotonic_ms() < worker_deadline)
      pump(sc);
    check_equal(1u, old->command_terminals);
    check_equal(P2P_OK, old->command_terminal_status);
    check_equal(1u, old->rpc_request_events);
    check_equal((size_t)1u,
                atomic_load(&old->execution_node.egress.pending));
    check_equal((size_t)0u,
                old->server.runtime.command_terminal_inflight);
    submit(sc, 1u, host_snapshot);
    submit(sc, 1u, host_snapshot_rpc);
    barrier(sc);
    check_equal((size_t)0u, old->pool.active_leases);
    check_equal(MESH_MGMT_EXECUTION_RPC_PENDING,
                old->rpc_completion.state);
    /* Allow ONE real RESULT admission; the live client disconnect is
     * triggered by pump() BEFORE the client CNet Owner can progress it. */
    sc->defer_result_sends = 0u;
    const uint64_t admission_deadline =
        monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while ((!sc->result_disconnect_triggered ||
            old->client.closed == 0u) &&
           monotonic_ms() < admission_deadline)
      pump(sc);
    check_true(sc->result_disconnect_triggered);
    /* Logical P2P close is asynchronous: the original outbound Client
     * CNet owner must progress the actual closed callback. */
    check_true(old->client.closed != 0u);
    check_equal(1u, old->rpc_result_admissions);
    check_equal(0u, old->rpc_result_events);
  } else
#endif
  if (command_mode) {
    /* One REAL command fills A's one-slot Pool; until original SG Host A
     * resumes, no fake logical terminal or premature Lease reclaim. */
    submit(sc, 1u, host_send_command);
    barrier(sc);
    submit(sc, 1u, host_snapshot);
    barrier(sc);
    check_equal((size_t)1u, old->pool.active_leases);
    check_equal((size_t)1u, old->server.runtime.command_terminal_inflight);
    check_equal(0u, old->command_terminals);
    sc->hold_retiring_final_progress = 1u;
  } else {
    submit(sc, 1u, host_acquire);
    barrier(sc);
    check_true(old->lease.slot != 0u);
  }
  p2p_cnet_sg_snapshot_v1_t handoff_a = {0};
  check_equal(P2P_OK, p2p_cnet_sg_snapshot_v1(
      sc->handoff, 0u, &handoff_a));
  check_equal((size_t)1u, handoff_a.handoff.taken);

  /* Real disconnect, then only EndpointPool retries. The acceptor
   * Round-Robin selection moves the REAUTHENTICATED same transport key
   * to a different final CNet Owner without moving any existing socket. */
  if (sc->exercise_result_disconnect) {
    check_true(sc->result_disconnect_triggered);
    check_true(old->client.closed != 0u);
  } else {
    check_not_null(old->client.peer);
    p2p_disconnect_peer(old->client.peer);
  }
  const uint64_t reconnect_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  while ((!next->server.established || old->client.established < 2u ||
          (!command_mode && !old->server.closed)) &&
         monotonic_ms() < reconnect_deadline)
    pump(sc);
  check_equal(1u, old->server.established);
  check_equal(1u, next->server.established);
  check_equal(2u, old->client.established);
  check_true(old->client.closed > 0u);
  if (!command_mode) check_true(old->server.closed > 0u);
  check_not_null(next->server.peer);
  submit(sc, 2u, host_snapshot);
  barrier(sc);
  check_equal((size_t)1u, next->pool.ready);
  check_true(next->manager != old->manager);
  check_equal(old->immutable_key.owner_id, next->immutable_key.owner_id);
#ifdef MESH_SG_REAL_EXECUTION
  if (command_mode == 2) {
    /* B's independent authenticated typed STATUS is queued on its OWN SG
     * Final/Manager while the A SG Host remains paused. It must never
     * consume/retry A's earlier genuine signed RESULT or its Egress. */
    check_equal(1u, old->command_terminals);
    check_equal((size_t)0u, old->pool.active_leases);
    check_equal(0u, old->rpc_result_events);
    submit(sc, 2u, host_send_command);
    barrier(sc);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)1u, next->pool.active_leases);
    const uint64_t migration_result_deadline =
        monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while ((next->command_terminals != 1u ||
            sc->migration_b_status_events != 1u ||
            old->client.runtime.response_terminal_active ||
            old->rpc_result_native_terminals +
                old->rpc_result_native_failures != 1u) &&
           monotonic_ms() < migration_result_deadline)
      pump(sc);
    check_equal(1u, next->command_terminals);
    check_equal(P2P_OK, next->command_terminal_status);
    check_equal(1u, sc->migration_b_status_events);
    check_equal(1u, old->rpc_result_admissions);
    check_equal(1u, old->rpc_result_native_terminals +
                    old->rpc_result_native_failures);
    check_equal(0u, old->rpc_result_events);
    check_equal(0u, old->rpc_errors);
    check_equal(1u, old->command_terminals);
    check_true(!old->client.runtime.response_terminal_active);
    check_true(old->client.runtime.last_response_terminal_ticket != 0u);
    /* Native completion changed upstream CNet Pool accounting; the copied
     * test snapshot is stale until refreshed ON THE ORIGINAL B SG OWNER.
     * Never infer credits from a cross-thread cached snapshot. */
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)0u, next->pool.active_leases);
    submit(sc, 1u, host_snapshot_rpc);
    barrier(sc);
    check_equal(MESH_MGMT_EXECUTION_RPC_PENDING,
                old->rpc_completion.state); /* NO cross-generation ACK */
    {
      const mesh_mgmt_execution_sender_pending_v5_t *pending =
          &old->execution_node.response_sender;
      const size_t egress_pending =
          atomic_load(&old->execution_node.egress.pending);
      if (old->rpc_result_native_failures) {
        check_equal(MESH_MGMT_EXECUTION_SEND_WIRE_FAILED, pending->state);
        check_equal((size_t)1u, egress_pending);
        check_equal(0u, old->rpc_reply_sent);
      } else {
        check_equal(MESH_MGMT_EXECUTION_SEND_IDLE, pending->state);
        check_equal((size_t)0u, egress_pending);
        check_equal(1u, old->rpc_reply_sent);
      }
    }

    /* Now resume ONLY the original SG A observer. The actual old physical
     * completion cannot mutate B's READY Pool, new Lease generations or
     * independent native send ticket, even if A's RESULT reached the wire. */
    sc->hold_retiring_final_progress = 0u;
    const uint64_t retire_a_deadline =
        monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while (!old->server.closed &&
           monotonic_ms() < retire_a_deadline)
      pump(sc);
    check_true(old->server.closed != 0u);
    check_equal(1u, old->command_terminals);
    check_equal(1u, next->command_terminals);
    submit(sc, 1u, host_snapshot);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)0u, old->pool.active_leases);
    check_equal((size_t)0u, next->pool.active_leases);
    check_equal((size_t)1u, next->pool.ready);
    /* Keep B's real application Lease through A retirement. */
    submit(sc, 2u, host_acquire);
    barrier(sc);
    check_true(next->lease.slot != 0u);
  } else
#endif
  if (command_mode) {
    /* B's new authenticated command completes FIRST while A's original
     * CNet Owner is paused, so A retains its admitted send ticket/Lease. */
    submit(sc, 2u, host_send_command);
    barrier(sc);
    submit(sc, 1u, host_snapshot);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)1u, old->pool.active_leases);
    check_equal((size_t)1u, next->pool.active_leases);
    check_equal((size_t)1u, old->server.runtime.command_terminal_inflight);
    check_equal(0u, old->command_terminals);
    const uint64_t b_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while (!next->command_terminals && monotonic_ms() < b_deadline)
      pump(sc);
    check_equal(1u, next->command_terminals);
    check_equal(P2P_OK, next->command_terminal_status);
    check_equal((size_t)0u, next->server.runtime.command_terminal_inflight);
    check_equal(0u, old->command_terminals);
    check_equal((size_t)1u, old->server.runtime.command_terminal_inflight);

    /* Resume ONLY the native A Owner; its old physical close/write terminal
     * must settle on A, without mutating B's separate signed Pool/generation. */
    sc->hold_retiring_final_progress = 0u;
    const uint64_t a_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
    while ((!old->command_terminals || !old->server.closed) &&
           monotonic_ms() < a_deadline)
      pump(sc);
    check_equal(1u, old->command_terminals);
    check_true(old->server.closed > 0u);
    check_true(old->command_terminal_status == P2P_OK ||
               old->command_terminal_status == P2P_ERR_NETWORK);
    check_equal((size_t)0u, old->server.runtime.command_terminal_inflight);
    submit(sc, 1u, host_snapshot);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)0u, old->pool.active_leases);
    check_equal((size_t)0u, next->pool.active_leases);
    for (unsigned turn = 0u; turn < 4u; ++turn) pump(sc);
    check_equal(1u, old->command_terminals);
    check_equal(1u, next->command_terminals);

    /* Retain a legitimate B Lease during final retirement of A. */
    submit(sc, 2u, host_acquire);
    barrier(sc);
    check_true(next->lease.slot != 0u);
  } else {
    submit(sc, 2u, host_acquire);
    barrier(sc);
    check_true(next->lease.slot != 0u);
  }

  /* Wait for authoritative Manager retirement of A, while B continues
   * to expose a valid signed READY with an independently borrowed Lease. */
  const uint64_t drain_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  for (;;) {
    pump(sc);
    submit(sc, 1u, host_snapshot);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    check_equal((size_t)1u, next->pool.ready);
    check_equal((size_t)1u, next->pool.active_leases);
    if ((command_mode
             ? (old->pool.physical_in_use == 0u && old->pool.active_leases == 0u)
             : (old->pool.terminal_waiting_for_leases == 1u)) ||
        monotonic_ms() >= drain_deadline) break;
  }
  if (command_mode) {
    check_equal((size_t)0u, old->pool.active_leases);
    check_equal((size_t)0u, old->pool.physical_in_use);
  } else {
    check_equal((size_t)1u, old->pool.terminal_waiting_for_leases);
    check_equal((size_t)1u, old->pool.active_leases);
  }
  check_equal((size_t)0u, old->pool.ready);
  p2p_cnet_sg_snapshot_v1_t old_ticket = {0}, new_ticket = {0};
  check_equal(P2P_OK, p2p_cnet_sg_snapshot_v1(
      sc->handoff, 0u, &old_ticket));
  check_equal(P2P_OK, p2p_cnet_sg_snapshot_v1(
      sc->handoff, 1u, &new_ticket));
  check_equal((size_t)0u, old_ticket.handoff.taken);
  check_equal((size_t)1u, new_ticket.handoff.taken);
  submit(sc, 2u, host_migration_probe);
  barrier(sc);
  submit(sc, 1u, host_migration_retire_old);
  barrier(sc);
  submit(sc, 2u, host_snapshot);
  barrier(sc);
  check_equal((size_t)1u, next->pool.ready);
  check_equal((size_t)1u, next->pool.active_leases);
  check_true(!next->pool.sealed);

  /* Shut down the ONLY dialing client before stopping the new signed
   * Final B. This avoids another round-robin reauthentication while the
   * test qualifies B's checked Stop/Destroy with its Lease outstanding. */
#ifdef MESH_SG_REAL_EXECUTION
  if (sc->exercise_result_disconnect) {
    /* The original genuine Worker RESULT remains cryptographically signed
     * and COMMITTED TO DISK regardless of whether the native write lost the
     * close race. In particular a B-native STATUS cannot retire A's Store. */
    mesh_mgmt_execution_result_v1_t saved = {0};
    mesh_mgmt_execution_worker_stats_v1_t stats = {0};
    mesh_mgmt_execution_node_v1_t *node = &old->execution_node;
    const size_t waiting = atomic_load(&node->egress.pending);
    char lock_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 6u];
    char tmp_path[MESH_MGMT_EXECUTION_STORE_PATH_MAX + 5u];
    check_true(!old->client.runtime.response_terminal_active);
    check_equal(1u, old->rpc_result_admissions);
    check_equal(1u, old->rpc_result_native_terminals +
                    old->rpc_result_native_failures);
    check_equal(waiting != 0u,
                mesh_mgmt_execution_node_shutdown_v1(node) ==
                    MESH_MGMT_EXECUTION_NODE_BUSY);
    check_equal(MESH_MGMT_EXECUTION_WORKER_OK,
        mesh_mgmt_execution_worker_get_stats_v1(&node->worker, &stats));
    check_equal((uint64_t)1u, stats.submitted);
    check_equal((uint64_t)1u, stats.completed);
    check_equal(MESH_MGMT_EXECUTION_STORE_OK,
        mesh_mgmt_execution_store_get_result_v1(
            &node->store, old->expected_command_id, &saved));
    check_equal(MESH_MGMT_EXECUTION_RESULT_OK,
        mesh_mgmt_execution_result_verify_v1(
            &saved, old->result_signer_public));
    check_equal(MESH_MGMT_EXECUTION_STATE_SUCCEEDED, saved.state);
    check_equal(0, saved.guest_exit_code);
    check_equal((uint64_t)1u, saved.usage.invocations);
    check_equal((uint64_t)1u,node->process.started);
    check_equal((uint64_t)1u,node->process.succeeded);
    check_equal(old->expected_request_digest, saved.request_digest,
                sizeof(old->expected_request_digest));
    if (waiting) {
      check_equal((size_t)1u, waiting);
      check_equal((unsigned)1u, old->rpc_result_native_failures);
      check_equal(MESH_MGMT_EXECUTION_SEND_WIRE_FAILED,
                  node->response_sender.state);
      check_equal(MESH_MGMT_EXECUTION_NODE_BUSY,
          mesh_mgmt_execution_node_destroy_v2(node));
      mesh_mgmt_execution_egress_item_v1_t retained = {0};
      check_equal(MESH_MGMT_EXECUTION_EGRESS_OK,
          mesh_mgmt_execution_egress_peek_v1(&node->egress, &retained));
      mesh_mgmt_execution_result_v1_t wrong = saved;
      wrong.request_digest[0] ^= 1u;
      check_equal(MESH_MGMT_EXECUTION_NODE_CONFLICT,
          mesh_mgmt_execution_node_park_failed_result_v1(node, retained.target_node_id, &wrong));
      uint8_t wrong_requester[32];
      memcpy(wrong_requester, retained.target_node_id, sizeof(wrong_requester));
      wrong_requester[0] ^= 1u;
      check_equal(MESH_MGMT_EXECUTION_NODE_CONFLICT,
          mesh_mgmt_execution_node_park_failed_result_v1(node, wrong_requester, &saved));
      check_equal((size_t)1u, atomic_load(&node->egress.pending));
      check_equal(MESH_MGMT_EXECUTION_NODE_OK,
          mesh_mgmt_execution_node_park_failed_result_v1(node, retained.target_node_id, &saved));
      check_equal((uint64_t)1u, node->parked_results);
      check_equal((size_t)0u, atomic_load(&node->egress.pending));
      check_equal(MESH_MGMT_EXECUTION_SEND_IDLE, node->response_sender.state);
      check_equal(MESH_MGMT_EXECUTION_NODE_CONFLICT,
          mesh_mgmt_execution_node_park_failed_result_v1(node, retained.target_node_id, &saved));
    } else {
      check_equal((size_t)0u, waiting);
      check_equal((unsigned)1u, old->rpc_result_native_terminals);
      check_equal(MESH_MGMT_EXECUTION_SEND_IDLE,
                  node->response_sender.state);
    }
    const uint64_t persisted_generation = node->store.journal.generation;
    check_equal(MESH_MGMT_EXECUTION_NODE_OK,
        mesh_mgmt_execution_node_destroy_v2(node));
    check_not_null(old->execution_store_path);
    /* Reopen the real Store after teardown: releasing a delivery continuation
     * did not retire the command or its signed result. */
    mesh_mgmt_execution_store_v1_t reopened = {0};
    mesh_mgmt_execution_result_v1_t recovered = {0};
    check_equal(MESH_MGMT_EXECUTION_STORE_OK,
        mesh_mgmt_execution_store_open_v1(&reopened, old->execution_store_path, 8u, 16u, NULL));
    check_equal(MESH_MGMT_EXECUTION_STORE_OK,
        mesh_mgmt_execution_store_get_result_v1(&reopened, old->expected_command_id, &recovered));
    check_equal(saved.signature, recovered.signature, sizeof(saved.signature));
    check_equal(persisted_generation, reopened.journal.generation);
    mesh_mgmt_execution_store_close_v1(&reopened);
    (void)snprintf(lock_path, sizeof(lock_path), "%s.lock",
                   old->execution_store_path);
    (void)snprintf(tmp_path, sizeof(tmp_path), "%s.tmp",
                   old->execution_store_path);
    (void)remove(old->execution_store_path);
    (void)remove(lock_path);
    (void)remove(tmp_path);
    free(old->execution_store_path);
    old->execution_store_path = NULL;
  }
#endif
  check_equal(MESH_MGMT_AGENT_RUNTIME_OK,
      mesh_mgmt_agent_runtime_destroy_v2(&old->client.runtime));
  submit(sc, 2u, host_stop_retaining);
  barrier(sc);
  const uint64_t final_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  for (;;) {
    pump(sc);
    submit(sc, 2u, host_snapshot);
    barrier(sc);
    if (next->pool.terminal_waiting_for_leases == 1u ||
        monotonic_ms() >= final_deadline) break;
  }
  check_equal((size_t)1u, next->pool.terminal_waiting_for_leases);
  submit(sc, 2u, host_finish_runtime);
  for (size_t i = 3u; i < sc->shards; ++i)
    submit(sc, i, host_migration_stop_idle);
  barrier(sc);

  check_equal(P2P_OK, p2p_cnet_sg_seal_v1(sc->handoff));
  for (size_t i = 0u; i < sc->shards; ++i)
    submit(sc, i, host_stop_owner);
  barrier(sc);
  const uint64_t teardown_deadline = monotonic_ms() + SG_MULTI_TIMEOUT_MS;
  for (;;) {
    bool stopped = true;
    for (size_t i = 0u; i < sc->shards; ++i) {
      if (sc->lanes[i].stopped) continue;
      stopped = false;
      submit(sc, i, host_progress);
    }
    if (stopped || monotonic_ms() >= teardown_deadline) break;
    barrier(sc);
    for (size_t i = 0u; i < sc->shards; ++i)
      if (!sc->lanes[i].stopped) submit(sc, i, host_stop_owner);
    barrier(sc);
    sleep_ms(1u);
  }
  for (size_t i = 0u; i < sc->shards; ++i)
    check_true(sc->lanes[i].stopped);
  check_equal(P2P_OK, p2p_cnet_sg_destroy_v1(sc->handoff));
  sc->handoff = NULL;
  for (size_t i = 0u; i < sc->shards; ++i)
    submit(sc, i, host_destroy);
  barrier(sc);
  check_equal(SALTS_OK, native_io_sharded_shutdown(sc->host));
  check_equal(SALTS_OK, native_io_sharded_destroy(sc->host));
}

spec("Concurrent signed MMP ClientPools on real CNet SG final Owners") {
#ifdef MESH_SG_REAL_EXECUTION
  it("retains actual signed Worker RESULT through A disconnect and separates new B across 2 SG Finals") {
    test_signed_reconnect_across_finals(2u, 2);
  }
  it("retains actual signed Worker RESULT through A disconnect and separates new B across 4 SG Finals") {
    test_signed_reconnect_across_finals(4u, 2);
  }
  it("executes genuine signed remote Wasm and durable RESULT_ACK on 2 SG Final Worker Owners") {
    test_multi_final(2u, 4);
  }
  it("executes genuine signed remote Wasm and durable RESULT_ACK on 4 SG Final Worker Owners") {
    test_multi_final(4u, 4);
  }
#endif
  it("verifies authenticated signed COMMAND_RESULT across 2 SG Final Owners") {
    test_multi_final(2u, 3);
  }
  it("verifies authenticated signed COMMAND_RESULT across 4 SG Final Owners") {
    test_multi_final(4u, 3);
  }
  it("separates real COMMAND_REQUEST local terminal from remote STATUS on 2 SG Finals") {
    test_multi_final(2u, 2);
  }
  it("separates real COMMAND_REQUEST local terminal from remote STATUS on 4 SG Finals") {
    test_multi_final(4u, 2);
  }
  it("keeps old A and new B MMP send-terminal generations isolated across 2 final SG workers") {
    test_signed_reconnect_across_finals(2u, 1);
  }
  it("keeps old A and new B MMP send-terminal generations isolated across 4 final SG workers") {
    test_signed_reconnect_across_finals(4u, 1);
  }
  it("holds typed MMP command Leases on 2 real SG Final workers until each wire terminal") {
    test_multi_final(2u, 1);
  }
  it("holds typed MMP command Leases on 4 real SG Final workers until each wire terminal") {
    test_multi_final(4u, 1);
  }
  it("isolates 2 final Managers, signed READY and leases on 3 actual SG workers") {
    test_multi_final(2u, 0);
  }
  it("isolates 4 final Managers, signed READY and leases on 5 actual SG workers") {
    test_multi_final(4u, 0);
  }
  it("reconnects one signed identity from Final A to B with old Lease retained (3 SG workers)") {
    test_signed_reconnect_across_finals(2u, 0);
  }
  it("reconnects one signed identity from Final A to B with old Lease retained (5 SG workers)") {
    test_signed_reconnect_across_finals(4u, 0);
  }
}
