#include "mesh_mgmt_execution_store.h"
#include "mesh_mgmt_execution_object_broker.h"
#include "mesh_mgmt_crypto.h"
#include "tinytest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fill_bytes(uint8_t *bytes, size_t size, uint8_t value) {
  memset(bytes, value, size);
}

static const uint8_t result_private_key[32] = {
    1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

static void make_signed_result(
    mesh_mgmt_execution_result_v1_t *result,
    const uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE],
    const uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE]) {

  memset(result, 0, sizeof(*result));
  result->version = MESH_MGMT_EXECUTION_RESULT_VERSION_V1;
  memcpy(result->command_id, command_id, sizeof(result->command_id));
  memcpy(result->request_digest, request_digest,
         sizeof(result->request_digest));
  fill_bytes(result->target_node_id, sizeof(result->target_node_id), 3u);
  fill_bytes(result->deployment_id, sizeof(result->deployment_id), 4u);
  result->deployment_generation = 5u;
  fill_bytes(result->package_digest, sizeof(result->package_digest), 6u);
  result->policy_epoch = 7u;
  fill_bytes(result->grant_id, sizeof(result->grant_id), 8u);
  result->state = MESH_MGMT_EXECUTION_STATE_SUCCEEDED;
  result->runtime_stage = 7;
  result->usage.invocations = 1u;
  fill_bytes(result->stdout_digest, sizeof(result->stdout_digest), 9u);
  fill_bytes(result->stderr_digest, sizeof(result->stderr_digest), 10u);
  result->started_at_ms = 100u;
  result->finished_at_ms = 110u;
  result->worker_generation = 1u;
  fill_bytes(result->correlation_id, sizeof(result->correlation_id), 11u);
  check_equal(mesh_mgmt_execution_result_sign_v1(result, result_private_key),
               MESH_MGMT_EXECUTION_RESULT_OK);
}

static void cleanup_store_files(const char *path) {
  char lock_path[SALTS_FS_MAX_PATH + 6u];
  char temp_path[SALTS_FS_MAX_PATH + 5u];

  (void)snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
  (void)snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);
  /* Only remove files that exist; unlink/stat of a missing file logs ERROR. */
  if (fs_access(path, SALTS_FS_ACCESS_EXISTS) == 0) (void)fs_unlink(path);
  if (fs_access(lock_path, SALTS_FS_ACCESS_EXISTS) == 0) (void)fs_unlink(lock_path);
  if (fs_access(temp_path, SALTS_FS_ACCESS_EXISTS) == 0) (void)fs_unlink(temp_path);
}

static void test_persists_dedupe_and_recovers_running(void) {
  mesh_mgmt_execution_store_v1_t first;
  mesh_mgmt_execution_store_v1_t second;
  mesh_mgmt_execution_journal_entry_v1_t entry;
  uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  size_t recovered = 0u;
  char *path = tt_make_temp_file("mesh-execution-store", ".bin");

  check_not_null(path);
  if (!path)
    return;
  cleanup_store_files(path);
  fill_bytes(command_id, sizeof(command_id), 1u);
  fill_bytes(request_digest, sizeof(request_digest), 2u);

  check_equal(mesh_mgmt_execution_store_open_v1(&first, path, 4u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_submit_v1(
                   &first, command_id, request_digest, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_submit_v1(
                   &first, command_id, request_digest, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(
                   &first, command_id, MESH_MGMT_EXECUTION_STATE_STAGING,
                   0, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(
                   &first, command_id, MESH_MGMT_EXECUTION_STATE_RUNNING,
                   0, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_open_v1(&second, path, 4u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_LOCKED);
  mesh_mgmt_execution_store_close_v1(&first);

  check_equal(mesh_mgmt_execution_store_open_v1(
                   &second, path, 4u, 1u, &recovered),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(recovered, 1u);
  check_equal(mesh_mgmt_execution_store_get_v1(
                   &second, command_id, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(entry.state,
               MESH_MGMT_EXECUTION_STATE_FAILED_INDETERMINATE);
  check_equal(entry.result_code, MESH_MGMT_EXECUTION_INVALID_STATE);
  mesh_mgmt_execution_store_close_v1(&second);
  cleanup_store_files(path);
  free(path);
}

static void test_rejects_corrupt_snapshot(void) {
  mesh_mgmt_execution_store_v1_t store;
  fs_buf_t data;
  char *path = tt_make_temp_file("mesh-execution-corrupt", ".bin");

  check_not_null(path);
  if (!path)
    return;
  data.base = "corrupt";
  data.len = 7u;
  check_equal(fs_write_file(path, &data), 0);
  check_equal(mesh_mgmt_execution_store_open_v1(&store, path, 2u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_CORRUPT);
  cleanup_store_files(path);
  free(path);
}

static void test_atomically_persists_terminal_result(void) {
  mesh_mgmt_execution_store_v1_t store;
  mesh_mgmt_execution_journal_entry_v1_t entry;
  mesh_mgmt_execution_result_v1_t result;
  mesh_mgmt_execution_result_v1_t restored;
  uint8_t command_id[MESH_MGMT_EXECUTION_ID_SIZE];
  uint8_t request_digest[MESH_MGMT_EXECUTION_DIGEST_SIZE];
  char *path = tt_make_temp_file("mesh-execution-result-store", ".bin");

  check_not_null(path);
  if (!path)
    return;
  cleanup_store_files(path);
  fill_bytes(command_id, sizeof(command_id), 12u);
  fill_bytes(request_digest, sizeof(request_digest), 13u);
  make_signed_result(&result, command_id, request_digest);

  /* Prepare actual multi-chunk bytes before signing/committing RESULT. */
  char *cas_root=tt_make_temp_dir("mesh-execution-result-cas");
  check_not_null(cas_root);
  if (!cas_root) {cleanup_store_files(path);free(path);return;}
  m3_chunk_store_v1_t cas={0};
  uint8_t payload[8193u];
  for (size_t i=0u;i<sizeof(payload);++i) payload[i]=(uint8_t)(i/4096u+i%251u);
  m3_chunk_cid_v1_t cid={0};
  check_equal(m3_chunk_cid_calculate_v1(payload,sizeof(payload),&cid),M3_CHUNK_STORE_OK);
  check_equal(m3_chunk_store_open_v1(&cas,cas_root,4096u),M3_CHUNK_STORE_OK);
  result.stdout_bytes=sizeof(payload);
  memcpy(result.stdout_digest,cid.digest,32u);
  result.stdout_digest[0]^=1u;
  check_equal(mesh_mgmt_execution_object_attach_output_v1(&cas,payload,sizeof(payload),
      sizeof(payload),&result),M3_CHUNK_STORE_DIGEST_MISMATCH);
  check_equal(result.has_output_artifact,0u);
  result.stdout_digest[0]^=1u;
  check_equal(mesh_mgmt_execution_object_attach_output_v1(&cas,payload,sizeof(payload),
      sizeof(payload)-1u,&result),M3_CHUNK_STORE_RESOURCE_EXHAUSTED);
  check_equal(result.has_output_artifact,0u);
  check_equal(mesh_mgmt_execution_object_attach_output_v1(&cas,payload,sizeof(payload),
      sizeof(payload),&result),M3_CHUNK_STORE_OK);
  check_equal(result.has_output_artifact,1u);
  check_equal(mesh_mgmt_execution_result_sign_v1(&result,result_private_key),
      MESH_MGMT_EXECUTION_RESULT_OK);
  m3_chunk_store_close_v1(&cas);

  check_equal(mesh_mgmt_execution_store_open_v1(&store, path, 2u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_submit_v1(
                   &store, command_id, request_digest, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(
                   &store, command_id, MESH_MGMT_EXECUTION_STATE_STAGING,
                   0, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(
                   &store, command_id, MESH_MGMT_EXECUTION_STATE_RUNNING,
                   0, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(
                   &store, command_id, MESH_MGMT_EXECUTION_STATE_SUCCEEDED,
                   0, &entry),
               MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(mesh_mgmt_execution_store_commit_result_v1(
                   &store, &result, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_commit_result_v1(
                   &store, &result, &entry),
               MESH_MGMT_EXECUTION_STORE_OK);
  mesh_mgmt_execution_store_close_v1(&store);

  check_equal(mesh_mgmt_execution_store_open_v1(&store, path, 2u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_get_result_v1(
                   &store, command_id, &restored),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(restored.signature, result.signature,
               sizeof(result.signature));
  check_equal(mesh_mgmt_execution_result_verify_v1(
                   &restored, restored.signer_public_key),
               MESH_MGMT_EXECUTION_RESULT_OK);
  /* Reopen with a different store limit: artifact split is canonical. */
  check_equal(m3_chunk_store_open_v1(&cas,cas_root,8192u),M3_CHUNK_STORE_OK);
  m3_object_snapshot_v1_t snapshot={0};
  check_equal(mesh_mgmt_execution_object_restore_output_v1(&cas,&restored,
      result.signer_public_key,sizeof(payload),&snapshot),M3_CHUNK_STORE_OK);
  check_equal(snapshot.size,sizeof(payload));
  check_equal(snapshot.bytes,payload,sizeof(payload));

  /* A separate requester CAS imports only the exact signed artifact.
   * Rejection must happen before any write, including a validly signed
   * result with an inconsistent manifest commitment. */
  char *receiver_root=tt_make_temp_dir("mesh-execution-receiver-cas");
  check_not_null(receiver_root);
  if (receiver_root) {
    m3_chunk_store_v1_t receiver={0};
    m3_object_snapshot_v1_t received={0};
    check_equal(m3_chunk_store_open_v1(&receiver,receiver_root,4096u),M3_CHUNK_STORE_OK);
    uint8_t corrupted[sizeof(payload)];
    memcpy(corrupted,snapshot.bytes,sizeof(corrupted));
    corrupted[0]^=1u;
    check_equal(mesh_mgmt_execution_object_import_output_v1(&receiver,&restored,
        result.signer_public_key,corrupted,sizeof(corrupted),sizeof(payload)),
        M3_CHUNK_STORE_DIGEST_MISMATCH);
    mesh_mgmt_execution_result_v1_t inconsistent=restored;
    inconsistent.output_artifact_digest[0]^=1u;
    check_equal(mesh_mgmt_execution_result_sign_v1(&inconsistent,result_private_key),
        MESH_MGMT_EXECUTION_RESULT_OK);
    check_equal(mesh_mgmt_execution_object_import_output_v1(&receiver,&inconsistent,
        result.signer_public_key,snapshot.bytes,snapshot.size,sizeof(payload)),
        M3_CHUNK_STORE_DIGEST_MISMATCH);
    check_equal(mesh_mgmt_execution_object_restore_output_v1(&receiver,&restored,
        result.signer_public_key,sizeof(payload),&received),M3_CHUNK_STORE_NOT_FOUND);
    check_equal(mesh_mgmt_execution_object_import_output_v1(&receiver,&restored,
        result.signer_public_key,snapshot.bytes,snapshot.size,sizeof(payload)),
        M3_CHUNK_STORE_OK);
    m3_chunk_store_close_v1(&receiver);
    check_equal(m3_chunk_store_open_v1(&receiver,receiver_root,8192u),M3_CHUNK_STORE_OK);
    check_equal(mesh_mgmt_execution_object_restore_output_v1(&receiver,&restored,
        result.signer_public_key,sizeof(payload),&received),M3_CHUNK_STORE_OK);
    check_equal(received.size,sizeof(payload));
    check_equal(received.bytes,payload,sizeof(payload));
    m3_object_snapshot_destroy_v1(&received);
    m3_chunk_store_close_v1(&receiver);
    (void)tt_remove_tree(receiver_root);
    free(receiver_root);
  }
  m3_object_snapshot_destroy_v1(&snapshot);
  restored.output_artifact_digest[0]^=1u;
  check_equal(mesh_mgmt_execution_object_restore_output_v1(&cas,&restored,
      result.signer_public_key,sizeof(payload),&snapshot),M3_CHUNK_STORE_DIGEST_MISMATCH);
  check_true(!snapshot.bytes && !snapshot.initialized);
  restored.output_artifact_digest[0]^=1u;
  m3_chunk_cid_v1_t manifest={.hash_algorithm=M3_CHUNK_STORE_HASH_ALGORITHM_SHA256,
      .size=m3_object_manifest_encoded_size_v2(3u,0u)};
  memcpy(manifest.digest,restored.output_artifact_digest,32u);
  check_equal(m3_chunk_store_delete_v1(&cas,&manifest),M3_CHUNK_STORE_OK);
  check_equal(mesh_mgmt_execution_object_restore_output_v1(&cas,&restored,
      result.signer_public_key,sizeof(payload),&snapshot),M3_CHUNK_STORE_NOT_FOUND);
  check_true(!snapshot.bytes && !snapshot.initialized);
  m3_chunk_store_close_v1(&cas);
  (void)tt_remove_tree(cas_root);
  free(cas_root);
  result.finished_at_ms++;
  check_equal(mesh_mgmt_execution_store_commit_result_v1(
                   &store, &result, &entry),
               MESH_MGMT_EXECUTION_STORE_INVALID_ARG);
  check_equal(mesh_mgmt_execution_store_forget_terminal_v1(
                   &store, command_id),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_get_v1(
                   &store, command_id, &entry),
               MESH_MGMT_EXECUTION_STORE_NOT_FOUND);
  mesh_mgmt_execution_store_close_v1(&store);
  check_equal(mesh_mgmt_execution_store_open_v1(
                   &store, path, 2u, 1u, NULL),
               MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_get_v1(
                   &store, command_id, &entry),
               MESH_MGMT_EXECUTION_STORE_NOT_FOUND);
  mesh_mgmt_execution_store_close_v1(&store);
  cleanup_store_files(path);
  free(path);
}

static void test_mixed_tombstone_and_live_records(void) {
  mesh_mgmt_execution_store_v1_t store={0};
  mesh_mgmt_execution_journal_entry_v1_t entry={0};
  mesh_mgmt_execution_result_v1_t result={0},restored={0};
  mesh_mgmt_execution_requester_v1_t requester={0},wrong;
  uint8_t command[16],digest[32],other_command[16],other_digest[32],third[16];
  uint8_t requester_key[32],receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1],
      actual[MESH_MGMT_EXECUTION_ACK_SIZE_V1],bad_key[32];
  fs_stat_t before={0},after={0};
  char *path=tt_make_temp_file("mesh-execution-tombstone",".bin");
  check_not_null(path);
  if (!path) return;
  cleanup_store_files(path);
  memset(command,0x11,16u);
  memset(digest,0x22,32u);
  memset(other_command,0x33,16u);
  memset(other_digest,0x44,32u);
  memset(third,0x55,16u);
  memset(requester.mesh_id,0x42,32u);
  memset(requester.node_id,0x32,32u);
  memset(requester_key,0x71,32u);
  check_equal(mesh_mgmt_ed25519_public_from_private(requester_key,requester.principal_key),
              MESH_MGMT_CRYPTO_OK);
  make_signed_result(&result,command,digest);
  check_equal(mesh_mgmt_execution_store_open_v1(&store,path,2u, 1u, NULL),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(&store,command,MESH_MGMT_EXECUTION_STATE_STAGING,0,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(&store,command,MESH_MGMT_EXECUTION_STATE_RUNNING,0,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_commit_result_v1(&store,&result,&entry),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_submit_v1(&store,other_command,other_digest,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_compact_acked_v1(&store,command,result.signer_public_key),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  check_equal(mesh_mgmt_execution_ack_build_v1(&requester,&result,result.signer_public_key,
          requester_key,receipt),MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&store,command,result.signer_public_key,
          receipt,sizeof(receipt)),MESH_MGMT_EXECUTION_STORE_OK);
  const uint64_t ack_generation=store.journal.generation;
  memcpy(bad_key,result.signer_public_key,32u);
  bad_key[0]^=1u;
  check_equal(mesh_mgmt_execution_store_compact_acked_v1(&store,command,bad_key),
              MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(store.journal.generation,ack_generation);
  check_equal(fs_stat(path,&before),0);
  check_equal(mesh_mgmt_execution_store_compact_acked_v1(&store,command,result.signer_public_key),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(fs_stat(path,&after),0);
  check_equal(before.size,64u+2u*980u);
  check_equal(after.size,64u+412u+980u);
  check_equal(store.journal.generation,ack_generation+1u);
  check_equal(store.journal.count,1u);
  check_equal(store.tombstone_count,1u);
  mesh_mgmt_execution_store_close_v1(&store);
  check_equal(mesh_mgmt_execution_store_open_v1(&store,path,2u,0u,NULL),MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED);
  check_equal(mesh_mgmt_execution_store_open_v1(&store,path,2u,1u,NULL),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(store.journal.count,1u);
  check_equal(store.tombstone_count,1u);
  check_equal(store.journal.generation,ack_generation+1u);
  check_equal(mesh_mgmt_execution_store_get_result_v1(&store,command,&restored),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  check_equal(mesh_mgmt_execution_store_get_v1(&store,other_command,&entry),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(entry.state,MESH_MGMT_EXECUTION_STATE_ACCEPTED);
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&store,command,actual),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(actual,receipt,sizeof(receipt));
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&store,command,result.signer_public_key,
      receipt,sizeof(receipt)),MESH_MGMT_EXECUTION_STORE_OK);
  actual[sizeof(actual)-1u]^=1u;
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&store,command,result.signer_public_key,
      actual,sizeof(actual)),MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&store,command,bad_key,
      receipt,sizeof(receipt)),MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  wrong=requester;
  wrong.node_id[0]^=1u;
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,digest,&wrong,&entry),
              MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,other_digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(mesh_mgmt_execution_store_submit_v1(&store,command,digest,&entry),
              MESH_MGMT_EXECUTION_STORE_CONFLICT);
  check_equal(mesh_mgmt_execution_store_forget_terminal_v1(&store,command),
              MESH_MGMT_EXECUTION_STORE_INVALID_STATE);
  /* Reuse the released active slot with another bound command. */
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,third,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(store.journal.count,2u);
  check_equal(store.tombstone_count,1u);
  check_equal(store.journal.generation,ack_generation+2u);
  check_equal(mesh_mgmt_execution_store_transition_v1(&store,third,MESH_MGMT_EXECUTION_STATE_STAGING,0,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_store_transition_v1(&store,third,MESH_MGMT_EXECUTION_STATE_RUNNING,0,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  mesh_mgmt_execution_result_v1_t third_result={0};
  uint8_t third_receipt[MESH_MGMT_EXECUTION_ACK_SIZE_V1],fourth[16];
  memset(fourth,0x66,16u);
  make_signed_result(&third_result,third,digest);
  check_equal(mesh_mgmt_execution_store_commit_result_v1(&store,&third_result,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(mesh_mgmt_execution_ack_build_v1(&requester,&third_result,third_result.signer_public_key,
      requester_key,third_receipt),MESH_MGMT_EXECUTION_RESULT_OK);
  check_equal(mesh_mgmt_execution_store_commit_ack_v1(&store,third,third_result.signer_public_key,
      third_receipt,sizeof(third_receipt)),MESH_MGMT_EXECUTION_STORE_OK);
  const uint64_t full_generation=store.journal.generation;
  /* Archive FULL cannot silently delete an old replay fence or a new result. */
  check_equal(mesh_mgmt_execution_store_compact_acked_v1(&store,third,third_result.signer_public_key),
              MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED);
  check_equal(store.journal.generation,full_generation);
  check_equal(mesh_mgmt_execution_store_get_result_v1(&store,third,&restored),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(restored.signature,third_result.signature,sizeof(restored.signature));
  check_equal(mesh_mgmt_execution_store_submit_v1(&store,fourth,digest,&entry),
              MESH_MGMT_EXECUTION_STORE_RESOURCE_EXHAUSTED);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  mesh_mgmt_execution_store_close_v1(&store);
  /* Explicitly increase independent archive budget on reopen. */
  check_equal(mesh_mgmt_execution_store_open_v1(&store,path,2u,2u,NULL),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(store.journal.generation,full_generation);
  check_equal(mesh_mgmt_execution_store_compact_acked_v1(&store,third,third_result.signer_public_key),
              MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(store.journal.count,1u);
  check_equal(store.tombstone_count,2u);
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&store,third,actual),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(actual,third_receipt,sizeof(actual));
  check_equal(mesh_mgmt_execution_store_get_ack_v1(&store,command,actual),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(actual,receipt,sizeof(actual));
  check_equal(mesh_mgmt_execution_store_submit_v1(&store,fourth,digest,&entry),
              MESH_MGMT_EXECUTION_STORE_OK);
  mesh_mgmt_execution_store_close_v1(&store);
  check_equal(mesh_mgmt_execution_store_open_v1(&store,path,2u,2u,NULL),MESH_MGMT_EXECUTION_STORE_OK);
  check_equal(store.journal.count,2u);
  check_equal(store.tombstone_count,2u);
  check_equal(store.journal.generation,full_generation+2u);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,third,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  check_equal(mesh_mgmt_execution_store_submit_bound_v1(&store,command,digest,&requester,&entry),
              MESH_MGMT_EXECUTION_STORE_RETIRED);
  mesh_mgmt_execution_store_close_v1(&store);
  cleanup_store_files(path);
  free(path);
}

spec("mesh management durable execution journal E2") {
  describe("single-writer persistence") {
    it("persists dedupe and makes interrupted work indeterminate") {
      test_persists_dedupe_and_recovers_running();
    }
    it("fails fast on a corrupt snapshot") {
      test_rejects_corrupt_snapshot();
    }
    it("commits terminal state and signed result in one snapshot") {
      test_atomically_persists_terminal_result();
    }
    it("compacts ACKed results, keeps replay fence and reopens mixed records") {
      test_mixed_tombstone_and_live_records();
    }
  }
}
