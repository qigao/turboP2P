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
      !c->resources || !c->resource_count ||
      c->resource_count>MESH_MGMT_EXECUTION_OBJECT_RESOURCES_MAX ||
      !c->max_chunk_bytes || c->max_chunk_bytes>M3_OBJECT_SNAPSHOT_MAX_BYTES)
    return MESH_MGMT_EXECUTION_RUNNER_INVALID_ARG;
  b->entries=calloc(c->resource_count,sizeof(*b->entries));
  if (!b->entries) return MESH_MGMT_EXECUTION_RUNNER_RESOURCE_EXHAUSTED;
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
