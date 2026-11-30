#include "mesh_mgmt_execution_object_broker.h"
#include "mesh_mgmt_crypto.h"
#include <stdlib.h>
#include <string.h>

typedef struct mesh_mgmt_execution_object_entry {
  mesh_mgmt_execution_requester_v1_t requester;
  uint8_t mount_id[16];
  m3_object_manifest_v2_t manifest;
} entry_t;

mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_mount_id_v1(
    const mesh_mgmt_execution_requester_v1_t *r,const m3_chunk_cid_v1_t *cid,uint8_t mount[16]) {
  static const uint8_t domain[16]={'M','M','P','-','O','B','J','-','M','O','U','N','T','1',0,0};
  if (!r || !cid || !mount || !mesh_mgmt_execution_requester_valid_v1(r) ||
      cid->hash_algorithm!=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256 || !cid->size ||
      cid->size>MESH_MGMT_EXECUTION_OBJECT_INPUT_MAX_BYTES_V1)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  uint8_t bytes[153],digest[32];
  memcpy(bytes,domain,16u);
  memcpy(bytes+16u,r->mesh_id,32u);
  memcpy(bytes+48u,r->node_id,32u);
  memcpy(bytes+80u,r->principal_key,32u);
  bytes[112u]=cid->hash_algorithm;
  for (size_t i=0;i<8u;++i) bytes[113u+i]=(uint8_t)(cid->size>>(56u-8u*i));
  memcpy(bytes+121u,cid->digest,32u);
  if (mesh_mgmt_blake2b_256(bytes,sizeof(bytes),digest)!=MESH_MGMT_CRYPTO_OK)
    return MESH_MGMT_EXECUTION_RUNNER_RUNTIME;
  memcpy(mount,digest,16u);
  return MESH_MGMT_EXECUTION_RUNNER_OK;
}
void mesh_mgmt_execution_object_broker_destroy_v1(mesh_mgmt_execution_object_broker_v1_t *b) {
  if (!b) return;
  for (size_t i=0;i<b->count;++i) {
    free((void *)b->entries[i].manifest.chunks);
    free((void *)b->entries[i].manifest.placements);
  }
  free(b->entries);
  m3_chunk_store_close_v1(&b->store);
  memset(b,0,sizeof(*b));
}
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_broker_init_v1(
    mesh_mgmt_execution_object_broker_v1_t *b,const mesh_mgmt_execution_object_broker_config_v1_t *c) {
  if (!b || b->initialized || b->entries || !c || !c->cas_root ||
      (c->resource_count && !c->resources) ||
      c->resource_count>MESH_MGMT_EXECUTION_OBJECT_RESOURCES_MAX ||
      !c->max_chunk_bytes || c->max_chunk_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  if (c->resource_count) {
    b->entries=calloc(c->resource_count,sizeof(*b->entries));
    if (!b->entries) return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
  }
  mesh_mgmt_execution_runner_result_t rc=MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  for (size_t i=0;i<c->resource_count;++i) {
    const mesh_mgmt_execution_object_resource_v1_t *res=&c->resources[i];
    entry_t *entry=&b->entries[i];
    if (m3_object_manifest_validate_v2(&res->manifest,M3_OBJECT_SNAPSHOT_MAX_BYTES,
        M3_OBJECT_SNAPSHOT_MAX_CHUNKS,M3_OBJECT_SNAPSHOT_MAX_PLACEMENTS)!=M3_OBJECT_MANIFEST_OK ||
        mesh_mgmt_execution_object_mount_id_v1(&res->requester,&res->manifest.object_cid,
          entry->mount_id)!=MESH_MGMT_EXECUTION_RUNNER_OK)
      goto failed;
    for (size_t j=0;j<i;++j)
      if (memcmp(b->entries[j].mount_id,entry->mount_id,16u)==0) goto failed;
    for (size_t j=0;j<res->manifest.chunk_count;++j)
      if (res->manifest.chunks[j].size>c->max_chunk_bytes) goto failed;
    entry->requester=res->requester;
    entry->manifest=res->manifest;
    entry->manifest.chunks=NULL;
    entry->manifest.placements=NULL;
    ++b->count;
    size_t n=res->manifest.chunk_count*sizeof(*res->manifest.chunks);
    if (n) {
      void *copy=malloc(n);
      if (!copy) {rc=MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;goto failed;}
      memcpy(copy,res->manifest.chunks,n);
      entry->manifest.chunks=copy;
    }
    n=res->manifest.placement_count*sizeof(*res->manifest.placements);
    if (n) {
      void *copy=malloc(n);
      if (!copy) {rc=MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;goto failed;}
      memcpy(copy,res->manifest.placements,n);
      entry->manifest.placements=copy;
    }
  }
  if (m3_chunk_store_open_v1(&b->store,c->cas_root,c->max_chunk_bytes)!=M3_CHUNK_STORE_OK) {
    rc=MESH_MGMT_EXECUTION_RUNNER_IO;goto failed;
  }
  b->initialized=1u;
  return MESH_MGMT_EXECUTION_RUNNER_OK;
failed:
  mesh_mgmt_execution_object_broker_destroy_v1(b);
  return rc;
}
static const entry_t *find(const mesh_mgmt_execution_object_broker_v1_t *b,
    const mesh_mgmt_execution_grant_v1_t *g,const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_request_v1_t *q,const mesh_mgmt_execution_effective_policy_v1_t *p) {
  if (!b || !b->initialized || !g || !r || !q || !p ||
      !(p->capabilities&MESH_MGMT_EXECUTION_CAP_OBJECT_READ) ||
      !(g->capabilities&MESH_MGMT_EXECUTION_CAP_OBJECT_READ) ||
      g->mount_count!=1u || g->service_count || g->provider_count ||
      memcmp(g->mesh_id,r->mesh_id,32u)!=0 || memcmp(g->subject_principal,r->principal_key,32u)!=0 ||
      mesh_mgmt_execution_runner_validate_input_v1(q,p)!=MESH_MGMT_EXECUTION_RUNNER_OK)
    return NULL;
  for (size_t i=0;i<b->count;++i) {
    const entry_t *e=&b->entries[i];
    if (memcmp(e->mount_id,g->mount_ids[0],16u)==0 &&
        memcmp(e->requester.mesh_id,r->mesh_id,32u)==0 &&
        memcmp(e->requester.node_id,r->node_id,32u)==0 &&
        memcmp(e->requester.principal_key,r->principal_key,32u)==0 &&
        e->manifest.object_cid.size==q->input_length &&
        memcmp(e->manifest.object_cid.digest,q->input_digest,32u)==0)
      return e;
  }
  return NULL;
}
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_authorize_v1(
    const mesh_mgmt_execution_object_broker_v1_t *b,
    const mesh_mgmt_execution_grant_v1_t *g,const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_request_v1_t *q,const mesh_mgmt_execution_effective_policy_v1_t *p) {
  return find(b,g,r,q,p)?MESH_MGMT_EXECUTION_RUNNER_OK:MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
}
mesh_mgmt_execution_runner_result_t mesh_mgmt_execution_object_load_v1(
    const mesh_mgmt_execution_object_broker_v1_t *b,
    const mesh_mgmt_execution_grant_v1_t *g,const mesh_mgmt_execution_requester_v1_t *r,
    const mesh_mgmt_execution_request_v1_t *q,const mesh_mgmt_execution_effective_policy_v1_t *p,
    m3_object_snapshot_v1_t *snapshot) {
  const entry_t *e=find(b,g,r,q,p);
  if (!e) return MESH_MGMT_EXECUTION_RUNNER_POLICY_DENIED;
  size_t budget=(size_t)(p->limits.input_bytes<M3_OBJECT_SNAPSHOT_MAX_BYTES
      ?p->limits.input_bytes:M3_OBJECT_SNAPSHOT_MAX_BYTES);
  switch (m3_object_snapshot_load_v1(&b->store,&e->manifest.object_cid,&e->manifest,budget,snapshot)) {
    case M3_OBJECT_SNAPSHOT_OK:return MESH_MGMT_EXECUTION_RUNNER_OK;
    case M3_OBJECT_SNAPSHOT_NOT_FOUND:return MESH_MGMT_EXECUTION_RUNNER_NOT_FOUND;
    case M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED:return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
    case M3_OBJECT_SNAPSHOT_INTEGRITY:return MESH_MGMT_EXECUTION_RUNNER_DIGEST_MISMATCH;
    default:return MESH_MGMT_EXECUTION_RUNNER_IO;
  }
}

static int artifact_shape(uint64_t size,size_t *chunks,size_t *manifest_size) {
  if (size>MESH_MGMT_EXECUTION_ARTIFACT_MAX_BYTES_V1) return 0;
  *chunks=size?1u+((size_t)size-1u)/MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1:0u;
  *manifest_size=m3_object_manifest_encoded_size_v2(*chunks,0u);
  return *manifest_size!=0u;
}

static m3_chunk_store_result_t persist_output(
    m3_chunk_store_v1_t *store,const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t *bytes,size_t size,size_t max_bytes,
    const uint8_t expected_manifest_digest[32],m3_chunk_cid_v1_t *manifest_cid) {
  if (!store || !store->open || !result || (!bytes && size) || !max_bytes ||
      result->state!=MESH_MGMT_EXECUTION_STATE_SUCCEEDED ||
      result->runtime_code || result->guest_exit_code ||
      result->stdout_bytes!=(uint64_t)size)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  size_t chunks=0u,manifest_size=0u;
  if (size>max_bytes || !artifact_shape(size,&chunks,&manifest_size) ||
      store->max_chunk_bytes<MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1 ||
      manifest_size>store->max_chunk_bytes)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  m3_chunk_cid_v1_t expected={.hash_algorithm=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,
      .size=(uint64_t)size};
  memcpy(expected.digest,result->stdout_digest,sizeof(expected.digest));
  return m3_object_prepare_local_v1(store,&expected,bytes,size,max_bytes,
      MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1,expected_manifest_digest,manifest_cid);
}

m3_chunk_store_result_t mesh_mgmt_execution_object_attach_output_v1(
    m3_chunk_store_v1_t *store,const uint8_t *bytes,size_t size,size_t max_bytes,
    mesh_mgmt_execution_result_v1_t *result) {
  if (!result || result->has_output_artifact) return M3_CHUNK_STORE_INVALID_ARG;
  m3_chunk_cid_v1_t manifest_cid={0};
  m3_chunk_store_result_t rc=persist_output(store,result,bytes,size,max_bytes,NULL,&manifest_cid);
  if (rc!=M3_CHUNK_STORE_OK) return rc;
  memcpy(result->output_artifact_digest,manifest_cid.digest,sizeof(manifest_cid.digest));
  result->has_output_artifact=1u;
  return M3_CHUNK_STORE_OK;
}

m3_chunk_store_result_t mesh_mgmt_execution_object_import_output_v1(
    m3_chunk_store_v1_t *store,const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],const uint8_t *bytes,size_t size,
    size_t max_bytes) {
  if (!result || !expected_executor_key || !result->has_output_artifact)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (mesh_mgmt_execution_result_verify_v1(result,expected_executor_key)!=
      MESH_MGMT_EXECUTION_RESULT_OK)
    return M3_CHUNK_STORE_DIGEST_MISMATCH;
  m3_chunk_cid_v1_t manifest_cid={0};
  return persist_output(store,result,bytes,size,max_bytes,result->output_artifact_digest,
      &manifest_cid);
}

m3_chunk_store_result_t mesh_mgmt_execution_object_restore_output_v1(
    const m3_chunk_store_v1_t *store,const mesh_mgmt_execution_result_v1_t *result,
    const uint8_t expected_executor_key[32],size_t max_bytes,
    m3_object_snapshot_v1_t *out) {
  if (!store || !store->open || !result || !expected_executor_key ||
      !max_bytes || !out || out->initialized || out->bytes ||
      !result->has_output_artifact ||
      result->state!=MESH_MGMT_EXECUTION_STATE_SUCCEEDED ||
      result->runtime_code || result->guest_exit_code)
    return M3_CHUNK_STORE_INVALID_ARG;
  if (store->faulted) return M3_CHUNK_STORE_COMMIT_UNKNOWN;
  if (mesh_mgmt_execution_result_verify_v1(result,expected_executor_key)!=
      MESH_MGMT_EXECUTION_RESULT_OK)
    return M3_CHUNK_STORE_DIGEST_MISMATCH;
  size_t chunks=0u,manifest_size=0u;
  if (result->stdout_bytes>max_bytes ||
      !artifact_shape(result->stdout_bytes,&chunks,&manifest_size) ||
      store->max_chunk_bytes<MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1 ||
      manifest_size>store->max_chunk_bytes)
    return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  m3_chunk_cid_v1_t manifest_cid={.hash_algorithm=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,
      .size=(uint64_t)manifest_size};
  memcpy(manifest_cid.digest,result->output_artifact_digest,sizeof(manifest_cid.digest));
  uint8_t *encoded=malloc(manifest_size);
  if (!encoded) return M3_CHUNK_STORE_RESOURCE_EXHAUSTED;
  size_t read=0u;
  m3_chunk_store_result_t rc=m3_chunk_store_read_range_v1(store,&manifest_cid,
      0u,manifest_size,encoded,&read);
  m3_object_manifest_owned_v2_t owned={0};
  if (rc==M3_CHUNK_STORE_OK) {
    if (read!=manifest_size) rc=M3_CHUNK_STORE_CORRUPT;
    else {
      m3_object_manifest_result_t mr=m3_object_manifest_decode_v2(encoded,read,
          MESH_MGMT_EXECUTION_ARTIFACT_MAX_BYTES_V1,chunks?chunks:1u,0u,&owned);
      if (mr!=M3_OBJECT_MANIFEST_OK)
        rc=mr==M3_OBJECT_MANIFEST_RESOURCE_EXHAUSTED
            ?M3_CHUNK_STORE_RESOURCE_EXHAUSTED:M3_CHUNK_STORE_CORRUPT;
    }
  }
  free(encoded);
  if (rc!=M3_CHUNK_STORE_OK) return rc;
  const m3_object_manifest_v2_t *manifest=&owned.manifest;
  m3_chunk_cid_v1_t expected={.hash_algorithm=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,
      .size=result->stdout_bytes};
  memcpy(expected.digest,result->stdout_digest,sizeof(expected.digest));
  uint64_t remaining=expected.size;
  if (manifest->chunk_count!=chunks || manifest->placement_count)
    rc=M3_CHUNK_STORE_CORRUPT;
  for (size_t i=0u;rc==M3_CHUNK_STORE_OK && i<chunks;++i) {
    uint64_t take=remaining<MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1
        ?remaining:MESH_MGMT_EXECUTION_ARTIFACT_CHUNK_BYTES_V1;
    if (manifest->chunks[i].size!=take) rc=M3_CHUNK_STORE_CORRUPT;
    remaining-=take;
  }
  if (rc==M3_CHUNK_STORE_OK) {
    switch (m3_object_snapshot_load_v1(store,&expected,manifest,max_bytes,out)) {
      case M3_OBJECT_SNAPSHOT_OK:break;
      case M3_OBJECT_SNAPSHOT_NOT_FOUND:rc=M3_CHUNK_STORE_NOT_FOUND;break;
      case M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED:rc=M3_CHUNK_STORE_RESOURCE_EXHAUSTED;break;
      case M3_OBJECT_SNAPSHOT_DENIED:
      case M3_OBJECT_SNAPSHOT_INTEGRITY:rc=M3_CHUNK_STORE_DIGEST_MISMATCH;break;
      default:rc=M3_CHUNK_STORE_IO;break;
    }
  }
  m3_object_manifest_owned_destroy_v2(&owned);
  return rc;
}
