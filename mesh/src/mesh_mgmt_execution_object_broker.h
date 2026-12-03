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
/* Local output artifact format: fixed split independent of CAS configuration.
 * The signed result carries stdout length/digest and SHA-256 of the canonical
 * placement-free V2 manifest. The latter is itself a durable CAS chunk.
 * The 60 KiB ceiling fits the currently supported bounded worker frame. */
#define MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1 4096u

/* Trusted serialized CAS owner only. Caller has checked execution success and
 * output authorization. Attach to an unsigned SUCCEEDED result before signing
 * and committing the command journal. No result mutation on failure; preserve
 * COMMIT_UNKNOWN. Unreferenced chunks may remain after failures/crashes. */
m3_chunk_store_result_t mesh_mgmt_execution_object_attach_output_v1(
    m3_chunk_store_v1_t *store,const uint8_t *bytes,size_t size,size_t max_bytes,
    mesh_mgmt_execution_result_v1_t *result);

/* Import complete bounded output received from an authenticated peer. Caller
 * must resolve the exact signed RESULT and trusted executor key from its
 * durable requester inbox, not from an untrusted response. Verify signature,
 * object length/digest and canonical manifest digest before any CAS write.
 * No network authority or namespace is granted by import. */
m3_chunk_store_result_t mesh_mgmt_execution_object_import_output_v1(
    m3_chunk_store_v1_t *store,const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],const uint8_t *bytes,size_t size,
    size_t max_bytes);

/* The caller must authorize access to the exact persisted result. Verify its
 * signature against the trusted executor key and reconstruct the complete
 * artifact from CAS; no ambient CID lookup or guest path access. */
m3_chunk_store_result_t mesh_mgmt_execution_object_restore_output_v1(
    const m3_chunk_store_v1_t *store,const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],size_t max_bytes,
    m3_object_snapshot_v1_t *out);
#ifdef __cplusplus
}
#endif
#endif
