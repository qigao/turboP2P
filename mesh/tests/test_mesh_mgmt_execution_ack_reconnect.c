#include <tinytest.h>
#include "mesh_mgmt_execution_ack_delivery.h"
#include "mesh_mgmt_execution_artifact_checkpoint.h"
#include "mesh_mgmt_execution_node.h"
#include "mesh_mgmt_test_identity.h"
#include <core/clock.h>
#include <threads/threads.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "data/execution_object_fixture.h"
#define TEST_ARTIFACT_BYTES 8193u

enum { WAIT_MS=12000 };
static const uint8_t ISSUER_SEED[32]={
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,
    0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,
    0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60
};

typedef struct endpoint {
  mesh_mgmt_agent_runtime_v1_t runtime;
  mesh_mgmt_agent_runtime_config_v1_t config;
  mesh_mgmt_p2p_peer_config_v1_t identity;
  p2p_runtime_config_v2_t network;
  runtime_callbacks_t random;
  p2p_peer_t *peer;
  uint8_t secret[32],public_key[32];
  unsigned established,closed,failures,requests,results,acks,retired;
  mesh_mgmt_execution_status_v1_t retired_status;
  mesh_mgmt_execution_node_v1_t *executor;
  mesh_mgmt_execution_inbox_v1_t *inbox;
  mesh_mgmt_execution_artifact_download_v1_t artifact_download;
  uint8_t artifact_bytes[TEST_ARTIFACT_BYTES];
} endpoint;

static int on_event(void *context,p2p_peer_t *peer,const uint8_t remote[32],
                    const mesh_mgmt_dispatch_event_v1_t *event) {
  endpoint *ep=context;
  (void)remote;
  if (event->type==MESH_MGMT_DISPATCH_EVENT_SESSION_ESTABLISHED) {
    ep->peer=peer;
    ++ep->established;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_REQUEST_SHADOW) {
    mesh_mgmt_execution_shadow_command_v1_t command={0};
    if (!ep->executor || ep->requests>=2u ||
        mesh_mgmt_agent_runtime_execution_command_from_event_v1(
            &ep->runtime,peer,event,TEST_NOW_MS,&command)!=MESH_MGMT_EXECUTION_CONSUMER_OK ||
        mesh_mgmt_execution_node_try_submit_v1(ep->executor,&command)!=MESH_MGMT_EXECUTION_NODE_OK)
      return -1;
    ++ep->requests;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_RESULT_SHADOW) {
    mesh_mgmt_execution_response_v1_t response={0};
    if (!ep->inbox || ep->results ||
        mesh_mgmt_agent_runtime_execution_response_from_event_v1(
            &ep->runtime,peer,event,&response)!=MESH_MGMT_EXECUTION_RESPONSE_CONSUMER_OK ||
        mesh_mgmt_execution_inbox_try_accept_v1(ep->inbox,2u,&response)!=MESH_MGMT_EXECUTION_INBOX_OK)
      return -1;
    ++ep->results;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_STATUS_SHADOW) {
    mesh_mgmt_execution_response_v1_t response={0};
    if (!ep->inbox || ep->retired ||
        mesh_mgmt_agent_runtime_execution_response_from_event_v1(
            &ep->runtime,peer,event,&response)!=MESH_MGMT_EXECUTION_RESPONSE_CONSUMER_OK ||
        response.kind!=MESH_MGMT_KIND_COMMAND_STATUS ||
        response.status.code!=MESH_MGMT_EXECUTION_STATUS_RETIRED)
      return -1;
    ep->retired_status=response.status;
    ++ep->retired;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_NODE_EXECUTION_ACK) {
    if (!ep->executor ||
        mesh_mgmt_execution_node_try_submit_ack_v1(ep->executor,event)!=MESH_MGMT_EXECUTION_NODE_OK)
      return -1;
    ++ep->acks;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_ARTIFACT_REQUEST) {
    if (!ep->executor ||
        mesh_mgmt_execution_node_try_submit_artifact_v1(ep->executor,event)!=MESH_MGMT_EXECUTION_NODE_OK)
      return -1;
  } else if (event->type==MESH_MGMT_DISPATCH_EVENT_ARTIFACT_RESPONSE) {
    mesh_mgmt_execution_artifact_status_v1_t status;
    if (mesh_mgmt_execution_artifact_download_accept_v1(&ep->artifact_download,
            &event->envelope,&status)!=MESH_MGMT_EXECUTION_WIRE_OK ||
        status!=MESH_MGMT_EXECUTION_ARTIFACT_OK)
      return -1;

  }
  return 0;
}
static int admit(void *context,p2p_peer_t *peer,const uint8_t remote[32],
                 const mesh_mgmt_dispatch_event_v1_t *event) {
  (void)context;(void)peer;(void)remote;(void)event;
  return 0;
}
static void on_close(void *context,p2p_peer_t *peer,const uint8_t remote[32],
                     mesh_mgmt_agent_router_close_reason_t reason) {
  endpoint *ep=context;
  (void)remote;(void)reason;
  if (ep->peer==peer) ep->peer=NULL;
  ++ep->closed;
}
static void on_failure(void *context,p2p_peer_t *peer,
                       mesh_mgmt_agent_router_result_t router,
                       mesh_mgmt_p2p_peer_result_t result) {
  endpoint *ep=context;
  (void)peer;(void)router;(void)result;
  ++ep->failures;
}
static int random_bytes(void *context,uint8_t *out,size_t size) {
  return runtime_random_bytes(&((endpoint *)context)->random,out,size);
}
static void prepare(endpoint *ep,uint8_t seed) {
  uint8_t management_seed[32]={0};
  ep->secret[0]=seed;
  management_seed[0]=(uint8_t)(seed+1u);
  ep->random.next_message_byte=seed;
  check_equal(p2p_public_key_from_private_key(ep->secret,ep->public_key),P2P_OK);
  check_equal(prepare_runtime_config(&ep->identity,NULL,NULL,ep->public_key,
      management_seed,seed,seed,seed,seed,&ep->random),0);
  const uint64_t features=MESH_MGMT_FEATURE_MEMBERSHIP |
      MESH_MGMT_FEATURE_TARGETED_RPC | MESH_MGMT_FEATURE_NODE_EXECUTION |
      MESH_MGMT_FEATURE_EXECUTION_ACK | MESH_MGMT_FEATURE_EXECUTION_ARTIFACT;
  ep->identity.signer.hello.features=features;
  ep->identity.signer.hello.max_frame=MESH_MGMT_FRAME_MAX;
  ep->identity.dispatch.session.features=features;
  ep->identity.dispatch.session.max_frame=MESH_MGMT_FRAME_MAX;
  ep->identity.dispatch.enable_node_execution_shadow=1u;
  memcpy(ep->identity.dispatch.node_execution_grant_issuer_key,
      ep->identity.dispatch.session.trusted_issuer_key,32u);
  check_equal(p2p_runtime_config_v2_init(&ep->network),P2P_OK);
  ep->network.receive_buffer_bytes=97u;
  ep->network.stop_timeout_ms=100u;
  ep->config.listen_host="127.0.0.1";
  ep->config.p2p_private_key=ep->secret;
  ep->config.max_peers=2u;
  ep->config.signer_template=&ep->identity.signer;
  ep->config.dispatch_template=&ep->identity.dispatch;
  ep->config.endpoint_capacity=2u;
  ep->config.retry_base_ms=10u;
  ep->config.retry_max_ms=100u;
  ep->config.connect_timeout_ms=5000u;
  ep->config.protocol_failure_limit=2u;
  ep->config.first_endpoint_record_epoch=1u;
  ep->config.first_service_record_epoch=1u;
  ep->config.admit_peer=admit;
  ep->config.on_event=on_event;
  ep->config.on_peer_closed=on_close;
  ep->config.on_failure=on_failure;
  ep->config.callback_context=ep;
  ep->config.random_bytes=random_bytes;
  ep->config.random_context=ep;
}
static void start(endpoint *ep) {
  check_equal(mesh_mgmt_agent_runtime_init_v2(&ep->runtime,&ep->config,&ep->network),
      MESH_MGMT_AGENT_RUNTIME_OK);
  ep->config.bootstraps=NULL;
  ep->config.bootstrap_count=0u;
  check_equal(mesh_mgmt_agent_runtime_start_v1(&ep->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
}
static void poll_pair(endpoint *requester,endpoint *executor) {
  check_equal(mesh_mgmt_agent_runtime_poll_v1(&requester->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  check_equal(mesh_mgmt_agent_runtime_poll_v1(&executor->runtime),MESH_MGMT_AGENT_RUNTIME_OK);
  sleep_ms(1u);
}
typedef struct { unsigned completed; uint64_t ticket; int status; } artifact_terminal_t;
static void artifact_terminal(void *context,uint64_t ticket,int status) {
  artifact_terminal_t *terminal=context;
  ++terminal->completed;
  terminal->ticket=ticket;
  terminal->status=status;
}

static void wait_connected(endpoint *requester,endpoint *executor,unsigned count) {
  const uint64_t deadline=monotonic_ms()+WAIT_MS;
  while ((requester->established<count || executor->established<count) &&
         monotonic_ms()<deadline)
    poll_pair(requester,executor);
  check_equal(requester->established,count);
  check_equal(executor->established,count);
  check_not_null(requester->peer);
  check_not_null(executor->peer);
}
static void configure_limits(mesh_mgmt_execution_limits_v1_t *limits) {
  memset(limits,0,sizeof(*limits));
  limits->module_bytes=1024u*1024u;
  limits->stack_bytes=64u*1024u;
  limits->linear_memory_bytes=256u*1024u;
  limits->timeout_ms=1000u;
  limits->control_flow_steps=1000000u;
  limits->host_calls=64u;
  limits->copied_guest_bytes=64u*1024u;
  limits->input_bytes=64u*1024u;
  limits->stdout_bytes=64u*1024u;
  limits->stderr_bytes=64u*1024u;
}
static void await_inbox(mesh_mgmt_execution_inbox_v1_t *inbox,
                        mesh_mgmt_execution_inbox_completion_v1_t *c) {
  const uint64_t deadline=monotonic_ms()+WAIT_MS;
  mesh_mgmt_execution_inbox_result_t rc;
  do {
    rc=mesh_mgmt_execution_inbox_try_take_v1(inbox,c);
    if (rc!=MESH_MGMT_EXECUTION_INBOX_EMPTY) break;
    sleep_ms(1u);
  } while (monotonic_ms()<deadline);
  check_equal(rc,MESH_MGMT_EXECUTION_INBOX_OK);
  check_equal(c->store_result,MESH_CONTROL_DURABLE_OUTBOX_OK);
}
static void take_executor_ack(mesh_mgmt_execution_node_v1_t *node,
    const mesh_mgmt_execution_rpc_binding_v1_t *binding,unsigned *commits) {
  mesh_mgmt_execution_node_ack_completion_v1_t c={0};
  mesh_mgmt_execution_node_result_t rc=mesh_mgmt_execution_node_try_take_ack_v1(node,&c);
  if (rc==MESH_MGMT_EXECUTION_NODE_EMPTY) return;
  check_equal(rc,MESH_MGMT_EXECUTION_NODE_OK);
  check_equal(c.store_result,MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(c.command_id,binding->command_id,16u);
  check_equal(c.request_digest,binding->request_digest,32u);
  ++*commits;
}
static void cleanup_file(const char *path) {
  char side[MESH_MGMT_EXECUTION_STORE_PATH_MAX+6u];
  (void)remove(path);
  (void)snprintf(side,sizeof(side),"%s.lock",path);
  (void)remove(side);
  (void)snprintf(side,sizeof(side),"%s.tmp",path);
  (void)remove(side);
}

spec("Durable WASM result ACK delivery across real CNet reconnect") {
  it("settles original native attempt and explicitly redelivers recovered receipt on new session") {
    endpoint requester={0},executor={0};
    mesh_mgmt_execution_node_v1_t node={0};
    mesh_mgmt_execution_inbox_v1_t inbox={0};
    mesh_mgmt_execution_node_config_v1_t nc={0};
    mesh_mgmt_execution_object_resource_v1_t resource={0};
    m3_chunk_store_v1_t cas={0};
    m3_chunk_cid_v1_t chunks[2]={{0}};
    uint8_t object_bytes[TEST_OBJECT_BYTES];
    mesh_mgmt_execution_deployment_v1_t deployment={0};
    mesh_mgmt_execution_inbox_config_v1_t ic={0};
    mesh_mgmt_execution_inbox_completion_v1_t accepted={0},recovered={0};
    mesh_mgmt_execution_rpc_binding_v1_t binding={0};
    mesh_mgmt_execution_grant_v1_t grant={0};
    mesh_mgmt_execution_request_v1_t request={0};
    mesh_mgmt_ack_delivery_v1_t delivery={0};
    mesh_mgmt_ack_delivery_completion_v1_t first={0},second={0};
    mesh_mgmt_agent_router_ready_v1_t old_session={0},new_session={0};
    mesh_mgmt_agent_bootstrap_v1_t bootstrap={0};
    uint8_t payload[MESH_MGMT_EXECUTION_COMMAND_REQUEST_MAX_SIZE_V1];
    size_t size=0u;
    unsigned commits=0u;
    uint64_t deadline;
    int port=0;
    char ip[P2P_MAX_IP];
    char *store_path=tt_make_temp_file("ack-executor",".journal");
    char *inbox_path=tt_make_temp_file("ack-requester",".journal");
    char *cas_root=tt_make_temp_dir("ack-object-cas");
    check_not_null(cas_root);
    check_not_null(store_path);
    check_not_null(inbox_path);
    (void)remove(store_path);
    (void)remove(inbox_path);
    prepare(&requester,17u);
    prepare(&executor,33u);
    requester.inbox=&inbox;
    executor.executor=&node;
    fill_test_object(object_bytes);
    check_equal(m3_chunk_store_open_v1(&cas,cas_root,TEST_OBJECT_CHUNK),M3_CHUNK_STORE_OK);
    for (size_t i=0;i<2u;++i) {
      const uint8_t *bytes=object_bytes+i*TEST_OBJECT_CHUNK;
      check_equal(m3_chunk_cid_calculate_v1(bytes,TEST_OBJECT_CHUNK,&chunks[i]),M3_CHUNK_STORE_OK);
      uint8_t created=0u;
      check_equal(m3_chunk_store_put_bytes_v1(&cas,&chunks[i],bytes,TEST_OBJECT_CHUNK,&created),M3_CHUNK_STORE_OK);
      check_equal(created,1u);
    }
    m3_chunk_store_close_v1(&cas);
    resource.manifest.version=M3_OBJECT_MANIFEST_VERSION_2;
    resource.manifest.chunks=chunks;
    resource.manifest.chunk_count=2u;
    check_equal(m3_chunk_cid_calculate_v1(object_bytes,TEST_OBJECT_BYTES,&resource.manifest.object_cid),M3_CHUNK_STORE_OK);
    memcpy(resource.requester.mesh_id,requester.identity.signer.expected_mesh_id_hash,32u);
    memcpy(resource.requester.node_id,requester.identity.signer.hello.managed_node_id,32u);
    memcpy(resource.requester.principal_key,requester.identity.signer.hello.management_key,32u);

    memset(deployment.deployment_id,0x21,16u);
    deployment.generation=1u;
    deployment.runtime=MESH_MGMT_EXECUTION_DEPLOYMENT_WASM_V1;
    deployment.module_path=MESH_TEST_EXECUTION_OBJECT_WASM;
    check_equal(mesh_mgmt_execution_runner_module_digest_v1(deployment.module_path,
        1024u*1024u,deployment.module_digest,NULL),MESH_MGMT_EXECUTION_RUNNER_OK);
    nc.store_path=store_path;
    nc.store_capacity=4u;
    nc.tombstone_capacity=8u;
    nc.deployment_capacity=1u;
    nc.worker_queue_capacity=4u;
    nc.egress_capacity=2u;
    nc.deployments=&deployment;
    nc.deployment_count=1u;
    memcpy(nc.local_node_id,executor.identity.signer.hello.managed_node_id,32u);
    memset(nc.result_private_key,0x81,32u);
    memcpy(nc.grant_issuer_key,executor.identity.dispatch.session.trusted_issuer_key,32u);
    nc.host_capabilities=nc.hard_capabilities=MESH_MGMT_EXECUTION_OBJECT_WASM_CAPABILITIES_V1|
        MESH_MGMT_EXECUTION_CAP_OBJECT_WRITE;
    nc.object_broker.cas_root=cas_root;
    nc.object_broker.max_chunk_bytes=TEST_OBJECT_CHUNK;
    nc.object_broker.resources=&resource;
    nc.object_broker.resource_count=1u;
    configure_limits(&nc.host_limits);
    nc.host_limits.input_bytes=TEST_OBJECT_BYTES;
    nc.host_limits.stdout_bytes=TEST_ARTIFACT_BYTES;
    nc.hard_limits=nc.host_limits;
    nc.worker_generation=1u;
    nc.clock_now_ms=runtime_now_ms;
    nc.process.worker_program=MESH_TEST_EXECUTION_WORKER;
    nc.process.maximum_worker_bytes=64u*1024u*1024u;
    nc.process.maximum_output_bytes=16384u;
    nc.process.maximum_address_space_bytes=UINT64_C(536870912);
    check_equal(mesh_mgmt_execution_runner_module_digest_v1(nc.process.worker_program,
        nc.process.maximum_worker_bytes,nc.process.worker_sha256,NULL),
        MESH_MGMT_EXECUTION_RUNNER_OK);
    check_equal(mesh_mgmt_execution_node_init_v1(&node,&nc),MESH_MGMT_EXECUTION_NODE_OK);

    ic.path=inbox_path;
    ic.command_capacity=1u;
    memcpy(ic.requester.mesh_id,requester.identity.signer.expected_mesh_id_hash,32u);
    memcpy(ic.requester.node_id,requester.identity.signer.hello.managed_node_id,32u);
    memcpy(ic.requester.principal_key,requester.identity.signer.hello.management_key,32u);
    memcpy(ic.requester_private_key,requester.identity.signer.private_key,32u);
    memset(ic.authentication_key,0x91,32u);
    check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&ic),MESH_MGMT_EXECUTION_INBOX_OK);

    grant.version=MESH_MGMT_EXECUTION_SCHEMA_V1;
    memset(grant.grant_id,0x11,16u);
    memcpy(grant.mesh_id,ic.requester.mesh_id,32u);
    grant.policy_epoch=1u;
    memcpy(grant.subject_principal,ic.requester.principal_key,32u);
    memcpy(grant.target_node_id,nc.local_node_id,32u);
    memcpy(grant.deployment_id,deployment.deployment_id,16u);
    grant.deployment_generation=1u;
    memcpy(grant.package_digest,deployment.module_digest,32u);
    grant.operation=MESH_MGMT_EXECUTION_OPERATION_RUN_PRESTAGED_WASM;
    grant.capabilities=nc.host_capabilities;
    grant.mount_count=1u;
    check_equal(mesh_mgmt_execution_object_mount_id_v1(&resource.requester,&resource.manifest.object_cid,grant.mount_ids[0]),MESH_MGMT_EXECUTION_RUNNER_OK);
    grant.max_limits=nc.host_limits;
    grant.not_before_ms=TEST_NOW_MS-1000u;
    grant.expires_at_ms=TEST_NOW_MS+10000u;
    check_equal(mesh_mgmt_execution_grant_sign_v1(&grant,ISSUER_SEED),MESH_MGMT_EXECUTION_WIRE_OK);
    request.version=MESH_MGMT_EXECUTION_SCHEMA_V1;
    memset(request.command_id,0x44,16u);
    memcpy(request.grant_id,grant.grant_id,16u);
    memcpy(request.target_node_id,grant.target_node_id,32u);
    memcpy(request.deployment_id,grant.deployment_id,16u);
    request.deployment_generation=1u;
    memcpy(request.package_digest,grant.package_digest,32u);
    fill_object_request(&request,&resource.manifest.object_cid);
    request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_M3_OBJECT;
    request.deadline_ms=TEST_NOW_MS+2000u;
    memset(request.request_nonce,0x55,16u);
    memset(request.correlation_id,0x66,16u);
    /* Test verified but out-of-scope grants before journal allocation.
     * The real MMP test below still sends the original signed request. */
    mesh_mgmt_execution_authorization_input_v1_t auth=node.authorization_template;
    auth.requested_capabilities=grant.capabilities;
    auth.requested_limits=grant.max_limits;
    const uint64_t untouched=node.store.journal.generation;
    mesh_mgmt_execution_result_v1_t denied={0};
    mesh_mgmt_execution_grant_v1_t altered=grant;
    altered.mount_ids[0][0]^=1u;
    check_equal(mesh_mgmt_execution_grant_sign_v1(&altered,ISSUER_SEED),MESH_MGMT_EXECUTION_WIRE_OK);
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&altered,&request,
        resource.requester.node_id,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    uint8_t other_node[32];
    memcpy(other_node,resource.requester.node_id,32u);
    other_node[0]^=1u;
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&grant,&request,
        other_node,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    request.input_digest[0]^=1u;
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&grant,&request,
        resource.requester.node_id,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    request.input_digest[0]^=1u;
    --auth.requested_limits.input_bytes;
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&grant,&request,
        resource.requester.node_id,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    ++auth.requested_limits.input_bytes;
    altered=grant;
    altered.capabilities=MESH_MGMT_EXECUTION_OBJECT_IO_WASM_CAPABILITIES_V1;
    check_equal(mesh_mgmt_execution_grant_sign_v1(&altered,ISSUER_SEED),MESH_MGMT_EXECUTION_WIRE_OK);
    auth.requested_capabilities=altered.capabilities;
    auth.host_capabilities|=MESH_MGMT_EXECUTION_CAP_OUTPUT_WRITE;
    auth.hard_capabilities|=MESH_MGMT_EXECUTION_CAP_OUTPUT_WRITE;
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&altered,&request,
        resource.requester.node_id,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    auth=node.authorization_template;
    auth.requested_capabilities=grant.capabilities;
    auth.requested_limits=grant.max_limits;
    request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_DIGEST;
    check_equal(mesh_mgmt_execution_orchestrator_execute_v1(&node.orchestrator,&grant,&request,
        resource.requester.node_id,&auth,NULL,&denied),MESH_MGMT_EXECUTION_ORCHESTRATOR_AUTH_FAILED);
    request.output_mode=MESH_MGMT_EXECUTION_OUTPUT_M3_OBJECT;
    check_equal(node.store.journal.generation,untouched);
    check_equal(node.process.started,0u);
    check_equal(mesh_mgmt_execution_command_request_encode_v1(&grant,&request,
        payload,sizeof(payload),&size),MESH_MGMT_EXECUTION_WIRE_OK);
    memcpy(binding.command_id,request.command_id,16u);
    memcpy(binding.correlation_id,request.correlation_id,16u);
    memcpy(binding.target_node_id,request.target_node_id,32u);
    memcpy(binding.result_signer_public_key,node.orchestrator.result_public_key,32u);
    binding.deadline_ms=request.deadline_ms;
    check_equal(mesh_mgmt_execution_request_digest_v1(&request,binding.request_digest),
        MESH_MGMT_EXECUTION_RESULT_OK);
    check_equal(mesh_mgmt_execution_inbox_try_register_v1(&inbox,1u,&binding,TEST_NOW_MS),
        MESH_MGMT_EXECUTION_INBOX_OK);
    await_inbox(&inbox,&accepted);
    check_equal(accepted.ack_ready,0u);
    check_equal(mesh_mgmt_ack_delivery_prepare_v1(&delivery,&accepted,&ic.requester,
        binding.result_signer_public_key),MESH_MGMT_ACK_DELIVERY_AUTH_FAILED);

    start(&requester);
    check_equal(p2p_node_get_listen_address_v2(requester.runtime.node,ip,sizeof(ip),&port),P2P_OK);
    check_true(port>0);
    memcpy(bootstrap.transport_peer_id,requester.public_key,32u);
    bootstrap.host="127.0.0.1";
    bootstrap.port=(uint16_t)port;
    executor.config.bootstraps=&bootstrap;
    executor.config.bootstrap_count=1u;
    start(&executor);
    wait_connected(&requester,&executor,1u);
    check_equal(mesh_mgmt_agent_router_ready_peer_v1(&requester.runtime.router,
        requester.peer,&old_session),MESH_MGMT_AGENT_ROUTER_OK);
    check_equal(mesh_mgmt_agent_runtime_send_execution_request_v1(&requester.runtime,
        binding.target_node_id,payload,size),MESH_MGMT_AGENT_RUNTIME_OK);
    int result_wire_ok=0;
    deadline=monotonic_ms()+WAIT_MS;
    while ((!result_wire_ok || !requester.results) && monotonic_ms()<deadline) {
      poll_pair(&requester,&executor);
      if (executor.requests && !result_wire_ok) {
        mesh_mgmt_execution_node_result_t rc=mesh_mgmt_execution_node_send_next_v1(
            &node,&executor.runtime);
        if (rc==MESH_MGMT_EXECUTION_NODE_OK) result_wire_ok=1;
        else check_true(rc==MESH_MGMT_EXECUTION_NODE_BUSY || rc==MESH_MGMT_EXECUTION_NODE_EMPTY);
      }
    }
    check_equal(result_wire_ok,1);
    check_equal(executor.requests,1u);
    check_equal(requester.results,1u);
    await_inbox(&inbox,&accepted);
    check_equal(accepted.ack_ready,1u);
    check_equal(accepted.result.state,MESH_MGMT_EXECUTION_STATE_SUCCEEDED);
    check_equal(accepted.result.usage.invocations,1u);
    check_equal(accepted.result.usage.host_calls,5u);
    check_equal(accepted.result.usage.copied_guest_bytes,TEST_ARTIFACT_BYTES+4u);
    uint8_t expected_bytes[TEST_ARTIFACT_BYTES];
    const uint8_t pattern[]={0x56,0x78,0x12,0x34};
    for (size_t i=0;i<4096u;++i) {
      expected_bytes[i]=pattern[i%sizeof(pattern)];
      expected_bytes[4096u+i]=(uint8_t)(expected_bytes[i]^0xa5u);
    }
    expected_bytes[8192u]=0xe1u;
    m3_chunk_cid_v1_t expected_cid={0};
    check_equal(m3_chunk_cid_calculate_v1(expected_bytes,sizeof(expected_bytes),&expected_cid),M3_CHUNK_STORE_OK);
    check_equal(accepted.result.stdout_bytes,sizeof(expected_bytes));
    check_equal(accepted.result.stdout_digest,expected_cid.digest,32u);
    check_equal(accepted.result.has_output_artifact,1u);
    const uint64_t result_generation=node.store.journal.generation;
    check_equal(mesh_mgmt_ack_delivery_prepare_v1(&delivery,&accepted,&ic.requester,
        binding.result_signer_public_key),MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(mesh_mgmt_ack_delivery_try_send_v1(&delivery,&executor.runtime),
        MESH_MGMT_ACK_DELIVERY_AUTH_FAILED);
    check_equal(mesh_mgmt_ack_delivery_try_send_v1(&delivery,&requester.runtime),
        MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(mesh_mgmt_ack_delivery_try_take_v1(&delivery,&first),
        MESH_MGMT_ACK_DELIVERY_BUSY);
    check_equal(mesh_mgmt_ack_delivery_prepare_v1(&delivery,&accepted,&ic.requester,
        binding.result_signer_public_key),MESH_MGMT_ACK_DELIVERY_BUSY);
    check_equal(mesh_mgmt_ack_delivery_try_send_v1(&delivery,&requester.runtime),
        MESH_MGMT_ACK_DELIVERY_BUSY);
    check_equal(executor.acks,0u);
    /* Interrupt the actual connection after admission, before progressing
     * either owner. Native write may win the close race; do not assume it
     * proves receipt. Allow either zero or one durable old ACK. */
    p2p_disconnect_peer(executor.peer);
    deadline=monotonic_ms()+WAIT_MS;
    while ((requester.established<2u || executor.established<2u ||
            delivery.state==MESH_MGMT_ACK_DELIVERY_IN_FLIGHT || commits<executor.acks) &&
           monotonic_ms()<deadline) {
      poll_pair(&requester,&executor);
      take_executor_ack(&node,&binding,&commits);
    }
    check_equal(requester.established,2u);
    check_equal(executor.established,2u);
    check_true(requester.closed>0u && executor.closed>0u);
    check_equal(mesh_mgmt_ack_delivery_try_take_v1(&delivery,&first),MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(first.admitted,1u);
    check_true(first.ticket!=0u);
    check_equal(first.ticket,requester.runtime.last_response_terminal_ticket);
    check_equal(first.native_status,requester.runtime.last_response_terminal_status);
    check_true(executor.acks<=1u);
    check_equal(commits,executor.acks);
    check_equal(node.store.journal.generation,result_generation+(commits?1u:0u));
    check_equal(mesh_mgmt_agent_router_ready_peer_v1(&requester.runtime.router,
        requester.peer,&new_session),MESH_MGMT_AGENT_ROUTER_OK);
    check_true(memcmp(old_session.connection_id,new_session.connection_id,16u)!=0);

    /* Reopen the requester store after the old attempt has definitively
     * settled. The recovered receipt is independent of the connection. */
    check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
    check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&ic),MESH_MGMT_EXECUTION_INBOX_OK);
    check_equal(mesh_mgmt_execution_inbox_try_recover_v1(&inbox,3u,binding.command_id),
        MESH_MGMT_EXECUTION_INBOX_OK);
    await_inbox(&inbox,&recovered);
    check_equal(recovered.ack_ready,1u);
    check_equal(recovered.ack,accepted.ack,sizeof(accepted.ack));
    check_equal(mesh_mgmt_ack_delivery_prepare_v1(&delivery,&recovered,&ic.requester,
        binding.result_signer_public_key),MESH_MGMT_ACK_DELIVERY_OK);
    const unsigned expected=commits+1u;
    check_equal(mesh_mgmt_ack_delivery_try_send_v1(&delivery,&requester.runtime),
        MESH_MGMT_ACK_DELIVERY_OK);
    deadline=monotonic_ms()+WAIT_MS;
    while ((delivery.state==MESH_MGMT_ACK_DELIVERY_IN_FLIGHT || commits<expected) &&
           monotonic_ms()<deadline) {
      poll_pair(&requester,&executor);
      take_executor_ack(&node,&binding,&commits);
    }
    check_equal(mesh_mgmt_ack_delivery_try_take_v1(&delivery,&second),MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(second.admitted,1u);
    check_equal(second.native_status,P2P_OK);
    check_true(second.ticket!=first.ticket);
    check_equal(second.command_id,first.command_id,16u);
    check_equal(second.request_digest,first.request_digest,32u);
    check_equal(commits,expected);
    check_equal(executor.acks,expected);
    check_equal(executor.requests,1u);
    check_equal(requester.results,1u);
    check_equal(mesh_mgmt_execution_node_shutdown_v1(&node),MESH_MGMT_EXECUTION_NODE_OK);
    uint8_t persisted[MESH_MGMT_EXECUTION_ACK_SIZE_V1];
    check_equal(mesh_mgmt_execution_store_get_ack_v1(&node.store,binding.command_id,persisted),
        MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(persisted,recovered.ack,sizeof(persisted));
    /* The Store owner is stopped: bind artifact export to the original
     * authenticated requester, not to possession of a public signed RESULT. */
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&node.store,
        &ic.requester,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_OK);
    mesh_mgmt_execution_requester_v1_t unauthorized=ic.requester;
    unauthorized.node_id[0]^=1u;
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&node.store,
        &unauthorized,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    unauthorized=ic.requester;
    unauthorized.mesh_id[0]^=1u;
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&node.store,
        &unauthorized,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    unauthorized=ic.requester;
    unauthorized.principal_key[0]^=1u;
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&node.store,
        &unauthorized,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    mesh_mgmt_execution_result_v1_t substituted=recovered.result;
    ++substituted.finished_at_ms;
    check_equal(mesh_mgmt_execution_result_sign_v1(&substituted,nc.result_private_key),
        MESH_MGMT_EXECUTION_RESULT_OK);
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&node.store,
        &ic.requester,&substituted,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    check_equal(node.store.journal.generation,result_generation+1u);
    mesh_mgmt_execution_worker_stats_v1_t stats={0};
    check_equal(mesh_mgmt_execution_worker_get_stats_v1(&node.worker,&stats),
        MESH_MGMT_EXECUTION_WORKER_OK);
    check_equal(stats.submitted,(uint64_t)(1u+expected));
    check_equal(stats.completed,stats.submitted);

    /* Offline compaction preserves the exact ACK and a permanent dedupe
     * tombstone. Restart the execution owner and deliberately send another
     * fresh ACK and the original signed COMMAND_REQUEST over real MMP. */
    check_equal(mesh_mgmt_execution_node_compact_acked_v1(&node,binding.command_id),
        MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(node.store.journal.generation,result_generation+2u);
    check_equal(node.process.started,1u);
    check_equal(node.process.succeeded,1u);
    check_equal(node.process.crashed,0u);
    check_equal(mesh_mgmt_execution_node_destroy_v2(&node),MESH_MGMT_EXECUTION_NODE_OK);
    /* Remove the physical CAS bytes. The immutable catalog still authorizes
     * the old command, but the retired replay must never attempt to reload. */
    check_equal(m3_chunk_store_open_v1(&cas,cas_root,TEST_OBJECT_CHUNK),M3_CHUNK_STORE_OK);
    check_equal(m3_chunk_store_delete_v1(&cas,&chunks[0]),M3_CHUNK_STORE_OK);
    check_equal(m3_chunk_store_delete_v1(&cas,&chunks[1]),M3_CHUNK_STORE_OK);
    /* The retained signed result reconstructs the independently committed
     * output even after the input has disappeared and the journal retired. */
    m3_object_snapshot_v1_t artifact={0};

    check_equal(mesh_mgmt_execution_object_restore_output_v1(&cas,&recovered.result,
        binding.result_signer_public_key,sizeof(expected_bytes),&artifact),M3_CHUNK_STORE_OK);
    check_equal(artifact.size,sizeof(expected_bytes));
    check_equal(artifact.bytes,expected_bytes,sizeof(expected_bytes));
    m3_object_snapshot_destroy_v1(&artifact);
    m3_chunk_store_close_v1(&cas);
    check_equal(mesh_mgmt_execution_node_init_v1(&node,&nc),MESH_MGMT_EXECUTION_NODE_OK);
    check_equal(mesh_mgmt_ack_delivery_prepare_v1(&delivery,&recovered,&ic.requester,
        binding.result_signer_public_key),MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(mesh_mgmt_ack_delivery_try_send_v1(&delivery,&requester.runtime),
        MESH_MGMT_ACK_DELIVERY_OK);
    deadline=monotonic_ms()+WAIT_MS;
    while ((delivery.state==MESH_MGMT_ACK_DELIVERY_IN_FLIGHT || commits<expected+1u) &&
           monotonic_ms()<deadline) {
      poll_pair(&requester,&executor);
      take_executor_ack(&node,&binding,&commits);
    }
    check_equal(mesh_mgmt_ack_delivery_try_take_v1(&delivery,&second),MESH_MGMT_ACK_DELIVERY_OK);
    check_equal(second.native_status,P2P_OK);
    check_equal(commits,expected+1u);
    check_equal(node.store.journal.generation,result_generation+2u);
    check_equal(mesh_mgmt_agent_runtime_send_execution_request_v1(&requester.runtime,
        binding.target_node_id,payload,size),MESH_MGMT_AGENT_RUNTIME_OK);
    result_wire_ok=0;
    deadline=monotonic_ms()+WAIT_MS;
    while ((!result_wire_ok || !requester.retired) && monotonic_ms()<deadline) {
      poll_pair(&requester,&executor);
      if (executor.requests==2u && !result_wire_ok) {
        mesh_mgmt_execution_node_result_t rc=mesh_mgmt_execution_node_send_next_v1(
            &node,&executor.runtime);
        if (rc==MESH_MGMT_EXECUTION_NODE_OK) result_wire_ok=1;
        else check_true(rc==MESH_MGMT_EXECUTION_NODE_BUSY || rc==MESH_MGMT_EXECUTION_NODE_EMPTY);
      }
    }
    check_equal(result_wire_ok,1);
    check_equal(executor.requests,2u);
    check_equal(requester.results,1u);
    check_equal(requester.retired,1u);
    check_equal(requester.retired_status.command_id,binding.command_id,16u);
    check_equal(requester.retired_status.correlation_id,binding.correlation_id,16u);
    check_equal(requester.retired_status.request_digest,binding.request_digest,32u);
    check_true(!mesh_mgmt_execution_status_is_retryable_v1(requester.retired_status.code));

    /* Original requester retrieves output after executor restart and retirement.
     * Both native terminals are drained on their original owners. A separate
     * requester CAS receives only the exact signed-result-bound bytes. */
    check_equal(mesh_mgmt_execution_artifact_download_init_v1(&requester.artifact_download,
        &ic.requester,&recovered.result,binding.result_signer_public_key,requester.artifact_bytes,
        sizeof(requester.artifact_bytes)-1u),MESH_MGMT_EXECUTION_WIRE_RESOURCE_EXHAUSTED);
    check_equal(mesh_mgmt_execution_artifact_download_init_v1(&requester.artifact_download,
        &ic.requester,&recovered.result,binding.result_signer_public_key,requester.artifact_bytes,
        sizeof(requester.artifact_bytes)),MESH_MGMT_EXECUTION_WIRE_OK);
    check_equal(requester.artifact_download.range_count,3u);
    char *checkpoint_path=tt_make_temp_file("ack-artifact-checkpoint",".journal");
    check_not_null(checkpoint_path);
    (void)remove(checkpoint_path);
    mesh_mgmt_execution_artifact_checkpoint_v1_t checkpoint={0};
    check_equal(mesh_mgmt_execution_artifact_checkpoint_open_v1(&checkpoint,checkpoint_path,
        ic.authentication_key,&requester.artifact_download),MESH_CONTROL_DURABLE_OUTBOX_OK);
    check_equal(checkpoint.durable_index,0u);
    check_equal(mesh_mgmt_execution_artifact_checkpoint_commit_v1(&checkpoint),
        MESH_CONTROL_DURABLE_OUTBOX_INVALID_STATE);
    uint8_t artifact_request[MESH_MGMT_EXECUTION_ARTIFACT_REQUEST_BYTES_V1];
    size_t artifact_request_size=0u;
    check_equal(mesh_mgmt_execution_artifact_request_encode_v1(&recovered.result,3u,
        artifact_request,sizeof(artifact_request),&artifact_request_size),
        MESH_MGMT_EXECUTION_WIRE_INVALID_SCHEMA);
    for (uint32_t index=0u;index<3u;++index) {
      check_equal(requester.artifact_download.next_index,index);
      check_true(!mesh_mgmt_execution_artifact_download_complete_v1(&requester.artifact_download));
      check_equal(mesh_mgmt_execution_artifact_download_request_v1(&requester.artifact_download,
          artifact_request,sizeof(artifact_request),&artifact_request_size),MESH_MGMT_EXECUTION_WIRE_OK);
      artifact_terminal_t request_terminal={0},response_terminal={0};
      uint64_t request_ticket=0u,response_ticket=0u;
      check_equal(mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(&requester.runtime,
          MESH_MGMT_KIND_ARTIFACT_REQUEST,binding.target_node_id,
          artifact_request,artifact_request_size,artifact_terminal,&request_terminal,&request_ticket),
          MESH_MGMT_AGENT_RUNTIME_OK);
      mesh_mgmt_execution_requester_v1_t recipient={0};
      mesh_mgmt_execution_artifact_response_v1_t artifact_response={0};
      int taken=0;
      deadline=monotonic_ms()+WAIT_MS;
      while ((!taken || !request_terminal.completed) && monotonic_ms()<deadline) {
        poll_pair(&requester,&executor);
        if (!taken) {
          mesh_mgmt_execution_node_result_t rc=mesh_mgmt_execution_node_try_take_artifact_v1(
              &node,&recipient,&artifact_response);
          if (rc==MESH_MGMT_EXECUTION_NODE_OK) taken=1;
          else check_equal(rc,MESH_MGMT_EXECUTION_NODE_EMPTY);
        }
      }
      check_equal(taken,1);
      check_equal(request_terminal.completed,1u);
      check_equal(request_terminal.ticket,request_ticket);
      check_equal(request_terminal.status,P2P_OK);
      check_equal(recipient.principal_key,ic.requester.principal_key,32u);
      check_equal(artifact_response.status,MESH_MGMT_EXECUTION_ARTIFACT_OK);
      check_equal(artifact_response.size,index==2u?1u:4096u);
      uint8_t artifact_payload[MESH_MGMT_EXECUTION_ARTIFACT_RESPONSE_MAX_V1];
      size_t artifact_payload_size=0u;
      /* Wrong recipient principal must fail outbound preflight. */
      if (index==0u) {
        artifact_response.recipient_principal[0]^=1u;
        check_equal(mesh_mgmt_execution_artifact_response_encode_v1(&artifact_response,
            artifact_payload,sizeof(artifact_payload),&artifact_payload_size),MESH_MGMT_EXECUTION_WIRE_OK);
        check_equal(mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(&executor.runtime,
            MESH_MGMT_KIND_ARTIFACT_RESPONSE,recipient.node_id,artifact_payload,artifact_payload_size,
            artifact_terminal,&response_terminal,&response_ticket),MESH_MGMT_AGENT_RUNTIME_SEND_FAILED);
        check_equal(response_terminal.completed,0u);
        check_equal(response_ticket,0u);
        artifact_response.recipient_principal[0]^=1u;
      }
      check_equal(mesh_mgmt_execution_artifact_response_encode_v1(&artifact_response,
          artifact_payload,sizeof(artifact_payload),&artifact_payload_size),MESH_MGMT_EXECUTION_WIRE_OK);
      check_equal(mesh_mgmt_agent_runtime_send_execution_response_terminal_v5(&executor.runtime,
          MESH_MGMT_KIND_ARTIFACT_RESPONSE,recipient.node_id,artifact_payload,artifact_payload_size,
          artifact_terminal,&response_terminal,&response_ticket),MESH_MGMT_AGENT_RUNTIME_OK);
      deadline=monotonic_ms()+WAIT_MS;
      while ((requester.artifact_download.next_index==index || !response_terminal.completed) &&
             monotonic_ms()<deadline)
        poll_pair(&requester,&executor);
      check_equal(requester.artifact_download.next_index,index+1u);
      check_equal(response_terminal.completed,1u);
      check_equal(response_terminal.ticket,response_ticket);
      check_equal(response_terminal.status,P2P_OK);
      /* No persistence from the event callback. Commit the settled range on
       * the serialized owner before admitting the next request. */
      check_equal(mesh_mgmt_execution_artifact_checkpoint_commit_v1(&checkpoint),
          MESH_CONTROL_DURABLE_OUTBOX_OK);
      check_equal(checkpoint.durable_index,index+1u);
      if (index==0u) {
        /* Destroy the local download state, close both durable ledgers and
         * recover the signed result + staged prefix from disk. */
        mesh_mgmt_execution_artifact_checkpoint_close_v1(&checkpoint);
        check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
        memset(&requester.artifact_download,0,sizeof(requester.artifact_download));
        memset(requester.artifact_bytes,0,sizeof(requester.artifact_bytes));
        check_equal(mesh_mgmt_execution_inbox_open_v1(&inbox,&ic),MESH_MGMT_EXECUTION_INBOX_OK);
        check_equal(mesh_mgmt_execution_inbox_try_recover_v1(&inbox,4u,binding.command_id),
            MESH_MGMT_EXECUTION_INBOX_OK);
        await_inbox(&inbox,&recovered);
        check_equal(mesh_mgmt_execution_artifact_download_init_v1(&requester.artifact_download,
            &ic.requester,&recovered.result,binding.result_signer_public_key,requester.artifact_bytes,
            sizeof(requester.artifact_bytes)),MESH_MGMT_EXECUTION_WIRE_OK);
        uint8_t wrong_key[32];
        memcpy(wrong_key,ic.authentication_key,sizeof(wrong_key));
        wrong_key[0]^=1u;
        check_true(mesh_mgmt_execution_artifact_checkpoint_open_v1(&checkpoint,checkpoint_path,
            wrong_key,&requester.artifact_download)!=MESH_CONTROL_DURABLE_OUTBOX_OK);
        check_equal(requester.artifact_download.next_index,0u);
        check_equal(mesh_mgmt_execution_artifact_checkpoint_open_v1(&checkpoint,checkpoint_path,
            ic.authentication_key,&requester.artifact_download),MESH_CONTROL_DURABLE_OUTBOX_OK);
        check_equal(checkpoint.durable_index,1u);
        check_equal(requester.artifact_download.next_index,1u);
        check_equal(requester.artifact_bytes,expected_bytes,4096u);
        /* Resume on a fresh authenticated route, no guest execution. */
        p2p_disconnect_peer(executor.peer);
        wait_connected(&requester,&executor,3u);
      }
    }
    check_equal(checkpoint.durable_index,3u);
    mesh_mgmt_execution_artifact_checkpoint_close_v1(&checkpoint);
    check_true(mesh_mgmt_execution_artifact_download_complete_v1(&requester.artifact_download));
    check_equal(mesh_mgmt_execution_artifact_download_request_v1(&requester.artifact_download,
        artifact_request,sizeof(artifact_request),&artifact_request_size),MESH_MGMT_EXECUTION_WIRE_INVALID_ARG);
    check_equal(requester.artifact_bytes,expected_bytes,sizeof(expected_bytes));
    char *requester_cas_root=tt_make_temp_dir("ack-requester-artifact");
    check_not_null(requester_cas_root);
    if (requester_cas_root) {
      m3_chunk_store_v1_t requester_cas={0};
      check_equal(m3_chunk_store_open_v1(&requester_cas,requester_cas_root,4096u),M3_CHUNK_STORE_OK);
      check_equal(mesh_mgmt_execution_object_import_output_v1(&requester_cas,&recovered.result,
          binding.result_signer_public_key,requester.artifact_bytes,sizeof(requester.artifact_bytes),
          sizeof(requester.artifact_bytes)),M3_CHUNK_STORE_OK);
      check_equal(mesh_mgmt_execution_object_restore_output_v1(&requester_cas,&recovered.result,
          binding.result_signer_public_key,sizeof(expected_bytes),&artifact),M3_CHUNK_STORE_OK);
      check_equal(artifact.bytes,expected_bytes,sizeof(expected_bytes));
      m3_object_snapshot_destroy_v1(&artifact);
      m3_chunk_store_close_v1(&requester_cas);
      (void)tt_remove_tree(requester_cas_root);
      free(requester_cas_root);
    }
    check_equal(mesh_mgmt_execution_node_shutdown_v1(&node),MESH_MGMT_EXECUTION_NODE_OK);
    check_equal(node.store.journal.generation,result_generation+2u);
    /* The restarted Node's durable tombstone blocks any new child launch. */
    check_equal(node.process.started,0u);
    check_equal(node.process.succeeded,0u);
    check_equal(mesh_mgmt_execution_store_get_result_v1(&node.store,binding.command_id,&accepted.result),
        MESH_MGMT_EXECUTION_STORE_RETIRED);
    check_equal(mesh_mgmt_agent_runtime_destroy_v2(&executor.runtime),MESH_MGMT_AGENT_RUNTIME_OK);
    check_equal(mesh_mgmt_agent_runtime_destroy_v2(&requester.runtime),MESH_MGMT_AGENT_RUNTIME_OK);
    check_equal(mesh_mgmt_execution_inbox_close_v1(&inbox),MESH_MGMT_EXECUTION_INBOX_OK);
    check_equal(mesh_mgmt_execution_node_destroy_v2(&node),MESH_MGMT_EXECUTION_NODE_OK);
    mesh_mgmt_execution_store_v1_t reopened={0};
    check_equal(mesh_mgmt_execution_store_open_v1(&reopened,store_path,4u,8u,NULL),
        MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(mesh_mgmt_execution_store_get_ack_v1(&reopened,binding.command_id,persisted),
        MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(persisted,recovered.ack,sizeof(persisted));
    check_equal(reopened.journal.generation,result_generation+2u);
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&reopened,
        &ic.requester,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_OK);
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&reopened,
        &unauthorized,&recovered.result,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    check_equal(mesh_mgmt_execution_store_authorize_artifact_v1(&reopened,
        &ic.requester,&substituted,binding.result_signer_public_key),
        MESH_MGMT_EXECUTION_STORE_CONFLICT);
    check_equal(reopened.journal.generation,result_generation+2u);
    check_equal(mesh_mgmt_execution_store_get_result_v1(&reopened,binding.command_id,&accepted.result),
        MESH_MGMT_EXECUTION_STORE_RETIRED);
    mesh_mgmt_execution_store_close_v1(&reopened);
    cleanup_file(store_path);
    cleanup_file(inbox_path);
    cleanup_file(checkpoint_path);
    free(checkpoint_path);
    (void)tt_remove_tree(cas_root);
    free(cas_root);
    free(store_path);
    free(inbox_path);
  }
}
