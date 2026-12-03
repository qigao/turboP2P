#include "mesh_mgmt_execution_node.h"
#include <tinytest.h>
#include <string.h>

static uint64_t now_ms(void *ctx) { (void)ctx; return 1000u; }

spec("Unsupported OS execution capability") {
  it("rejects execution Node initialization without in-process fallback") {
    mesh_mgmt_execution_node_v1_t node={0};
    mesh_mgmt_execution_node_config_v1_t config={0};
    mesh_mgmt_execution_deployment_v1_t deployment={0};
    config.store_path="not-opened";
    config.store_capacity=1u;
    config.tombstone_capacity=1u;
    config.deployment_capacity=1u;
    config.worker_queue_capacity=1u;
    config.egress_capacity=1u;
    config.deployments=&deployment;
    config.deployment_count=1u;
    config.process.worker_program="not-launched";
    memset(config.local_node_id,1u,32u);
    memset(config.result_private_key,2u,32u);
    memset(config.grant_issuer_key,3u,32u);
    config.host_capabilities=config.hard_capabilities=MESH_MGMT_EXECUTION_NODE_RAW_CAPABILITIES;
    config.host_limits.module_bytes=1u;
    config.host_limits.stack_bytes=1u;
    config.host_limits.linear_memory_bytes=1u;
    config.host_limits.timeout_ms=1u;
    config.host_limits.control_flow_steps=1u;
    config.host_limits.host_calls=1u;
    config.host_limits.copied_guest_bytes=1u;
    config.host_limits.input_bytes=1u;
    config.host_limits.stdout_bytes=1u;
    config.host_limits.stderr_bytes=1u;
    config.hard_limits=config.host_limits;
    config.worker_generation=1u;
    config.clock_now_ms=now_ms;
    check_equal(mesh_mgmt_execution_node_init_v1(&node,&config),
                MESH_MGMT_EXECUTION_NODE_PLATFORM_UNSUPPORTED);
    check_true(!node.initialized && !node.accepting && !node.store.open);
    check_equal(mesh_mgmt_execution_node_destroy_v2(&node),MESH_MGMT_EXECUTION_NODE_OK);
  }
}
