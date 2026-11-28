#include <tinytest.h>
#include "m3_object_snapshot.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static int count_chunk(const m3_chunk_cid_v1_t *cid,uint64_t modified,void *context) {
  (void)cid;(void)modified;
  ++*(unsigned *)context;
  return 0;
}

static void chunk_path(const m3_chunk_store_v1_t *store,
    const m3_chunk_cid_v1_t *cid,char *out,size_t capacity) {
  char hex[65];
  for (size_t i=0;i<32u;++i) (void)snprintf(hex+i*2u,3u,"%02x",cid->digest[i]);
  (void)snprintf(out,capacity,"%s/%.2s/%s.chunk",store->chunks_path,hex,hex+2u);
}

static void test_verified_snapshot(void) {
  m3_chunk_store_v1_t store={0},second={0};
  m3_chunk_cid_v1_t chunks[2]={{0}},whole={0},wrong={0};
  m3_object_snapshot_v1_t snapshot={0},rejected={0};
  const uint8_t payload[]={1u,2u,3u,4u,5u,6u,7u};
  char *root=tt_make_temp_dir("m3-object-snapshot");
  check_not_null(root);
  if (!root) return;
  check_equal(m3_chunk_store_open_v1(&store,root,1024u),M3_CHUNK_STORE_OK);
  check_equal(m3_chunk_store_open_v1(&second,root,1024u),M3_CHUNK_STORE_LOCKED);
  check_equal(m3_chunk_cid_calculate_v1(payload,3u,&chunks[0]),M3_CHUNK_STORE_OK);
  check_equal(m3_chunk_cid_calculate_v1(payload+3u,4u,&chunks[1]),M3_CHUNK_STORE_OK);
  check_equal(m3_chunk_cid_calculate_v1(payload,sizeof(payload),&whole),M3_CHUNK_STORE_OK);
  m3_object_manifest_v2_t manifest={.version=M3_OBJECT_MANIFEST_VERSION_2,
      .object_cid=whole,.chunks=chunks,.chunk_count=2u};
  uint8_t created=0u;
  check_equal(m3_chunk_store_put_bytes_v1(&store,&chunks[0],payload,3u,&created),M3_CHUNK_STORE_OK);
  check_equal(created,1u);
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,7u,&rejected),M3_OBJECT_SNAPSHOT_NOT_FOUND);
  check_true(!rejected.initialized && !rejected.bytes);
  check_equal(m3_chunk_store_put_bytes_v1(&store,&chunks[1],payload+3u,4u,&created),M3_CHUNK_STORE_OK);
  check_equal(created,1u);
  check_equal(m3_chunk_store_put_bytes_v1(&store,&chunks[1],payload+3u,4u,&created),M3_CHUNK_STORE_OK);
  check_equal(created,0u);
  unsigned count=0u;
  check_equal(m3_chunk_store_enumerate_v1(&store,count_chunk,&count),M3_CHUNK_STORE_OK);
  check_equal(count,2u);
  m3_chunk_store_close_v1(&store);
  check_equal(m3_chunk_store_open_v1(&store,root,1024u),M3_CHUNK_STORE_OK);
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,6u,&rejected),M3_OBJECT_SNAPSHOT_RESOURCE_EXHAUSTED);
  wrong=whole;
  wrong.digest[0]^=1u;
  check_equal(m3_object_snapshot_load_v1(&store,&wrong,&manifest,7u,&rejected),M3_OBJECT_SNAPSHOT_DENIED);
  m3_chunk_cid_v1_t swapped[]={chunks[1],chunks[0]};
  manifest.chunks=swapped;
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,7u,&rejected),M3_OBJECT_SNAPSHOT_INTEGRITY);
  check_true(!rejected.initialized && !rejected.bytes);
  manifest.chunks=chunks;
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,7u,&snapshot),M3_OBJECT_SNAPSHOT_OK);
  uint8_t out[7]={0};
  check_equal(m3_object_snapshot_read_v1(&snapshot,1u,out,5u),M3_OBJECT_SNAPSHOT_OK);
  check_equal(out,payload+1u,5u);
  memset(out,0xa5,sizeof(out));
  check_equal(m3_object_snapshot_read_v1(&snapshot,6u,out,2u),M3_OBJECT_SNAPSHOT_RANGE);
  check_equal(out[0],0xa5u);
  /* Corrupt cached bytes without changing length. CAS must reject reads
   * and refuse to overwrite that existing corrupt CID. No partial snapshot. */
  char path[M3_CHUNK_STORE_PATH_MAX];
  chunk_path(&store,&chunks[1],path,sizeof(path));
  char corrupt[4]={9,9,9,9};
  fs_buf_t data={corrupt,sizeof(corrupt)};
  check_equal(fs_write_file(path,&data),0);
  check_equal(m3_chunk_store_put_bytes_v1(&store,&chunks[1],payload+3u,4u,&created),M3_CHUNK_STORE_CORRUPT);
  check_equal(created,0u);
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,7u,&rejected),M3_OBJECT_SNAPSHOT_INTEGRITY);
  check_true(!rejected.initialized && !rejected.bytes);
#ifndef _WIN32
  /* The rooted reader must not follow a final link, even if its target
   * contains exactly the expected bytes. */
  check_equal(fs_unlink(path),0);
  char outside[M3_CHUNK_STORE_PATH_MAX];
  (void)snprintf(outside,sizeof(outside),"%s/outside",root);
  fs_buf_t outside_data={(char *)(payload+3u),4u};
  check_equal(fs_write_file(outside,&outside_data),0);
  check_equal(symlink(outside,path),0);
  check_equal(m3_object_snapshot_load_v1(&store,&whole,&manifest,7u,&rejected),M3_OBJECT_SNAPSHOT_INTEGRITY);
  check_true(!rejected.bytes);
  check_equal(fs_unlink(path),0);
  check_equal(fs_unlink(outside),0);
#endif
  /* Snapshot lifetime is independent of later file mutation/removal. */
  m3_chunk_store_close_v1(&store);
  check_equal(m3_object_snapshot_read_v1(&snapshot,0u,out,7u),M3_OBJECT_SNAPSHOT_OK);
  check_equal(out,payload,7u);
  m3_object_snapshot_destroy_v1(&snapshot);
  check_true(!snapshot.bytes && !snapshot.initialized);
  (void)tt_remove_tree(root);
  free(root);
}

spec("Verified M3 local object snapshot") {
  it("reconstructs exact CAS chunks and rejects missing, corrupt and unauthorized content") {
    test_verified_snapshot();
  }
}
