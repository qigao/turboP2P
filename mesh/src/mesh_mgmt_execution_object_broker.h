#ifndef MESH_MGMT_EXECUTION_OBJECT_BROKER_H
#define MESH_MGMT_EXECUTION_OBJECT_BROKER_H
#include "m3_object_snapshot.h"
#include "mesh_mgmt_execution_ack.h"
#include "mesh_mgmt_execution_runner.h"
#ifdef __cplusplus
extern "C" {
#endif
#define MESH_MGMT_EXECUTION_OBJECT_RESOURCES_MAX 64u
/* Local administrative catalog, not ambient CID lookup. */
typedef struct {
  mesh_mgmt_execution_requester_v1_t requester;
  m3_object_manifest_v2_t manifest;
} mesh_mgmt_execution_object_resource_v1_t;
typedef struct {
  const char *cas_root;
  uint64_t max_chunk_bytes;
  const mesh_mgmt_execution_object_resource_v1_t *resources;
  size_t resource_count;
} mesh_mgmt_execution_object_broker_config_v1_t;
struct mesh_mgmt_execution_object_entry;
typedef struct {
  m3_chunk_store_v1_t store;
  struct mesh_mgmt_execution_object_entry *entries;
  size_t count;
  uint8_t initialized;
} mesh_mgmt_execution_object_broker_v1_t;
/* Domain-separated 128-bit mount ID over exact requester and full CID. */
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_mount_id_v1(
    const mesh_mgmt_execution_requester_v1_t *,const m3_chunk_cid_v1_t *,uint8_t[16]);
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_broker_init_v1(
    mesh_mgmt_execution_object_broker_v1_t *,const mesh_mgmt_execution_object_broker_config_v1_t *);
void mesh_mgmt_execution_object_broker_destroy_v1(mesh_mgmt_execution_object_broker_v1_t *);
/* Caller has verified signed grant, request and effective policy. */
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_authorize_v1(
    const mesh_mgmt_execution_object_broker_v1_t *,const mesh_mgmt_execution_grant_v1_t *,
    const mesh_mgmt_execution_requester_v1_t *,const mesh_mgmt_execution_request_v1_t *,
    const mesh_mgmt_execution_effective_policy_v1_t *);
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_load_v1(
    const mesh_mgmt_execution_object_broker_v1_t *,const mesh_mgmt_execution_grant_v1_t *,
    const mesh_mgmt_execution_requester_v1_t *,const mesh_mgmt_execution_request_v1_t *,
    const mesh_mgmt_execution_effective_policy_v1_t *,m3_object_snapshot_v1_t *);
#ifdef __cplusplus
}
#endif
#endif
