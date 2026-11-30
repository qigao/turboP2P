#ifndef MESH_MGMT_EXECUTION_ARTIFACT_CHECKPOINT_H
#define MESH_MGMT_EXECUTION_ARTIFACT_CHECKPOINT_H
#include "mesh_mgmt_execution_artifact.h"
#include "mesh_control_durable_outbox.h"
#ifdef __cplusplus
extern "C" {
#endif

/* One local authenticated ledger per active artifact download. The path and
 * independent authentication key are trusted administrative inputs. All calls
 * may block: execute on the serialized persistence owner, never inside an MMP
 * event/transport callback. The initialized download and exclusive scratch
 * must outlive this checkpoint; transfer ownership before crossing threads.
 *
 * After each authenticated range and settled send, commit before requesting
 * another range. A failed/ambiguous commit stops the download: close/reopen
 * from a fresh Inbox RESULT to learn the durable prefix, never guess/retry.
 * Recovered bytes remain staging data until complete object + manifest
 * verification by CAS import. Delete the checkpoint only after durable import
 * and close, under the administrative owner; retention is external policy. */
typedef struct {
  mesh_control_durable_outbox_v1_t ledger;
  mesh_mgmt_execution_artifact_download_v1_t *download;
  uint32_t durable_index;
} mesh_mgmt_execution_artifact_checkpoint_v1_t;

/* Caller zero-initializes checkpoint and supplies a freshly initialized
 * download (cursor zero) using the exact recovered Inbox RESULT. On success
 * restore the contiguous durable prefix and set download->next_index. */
mesh_control_durable_outbox_result_t mesh_mgmt_execution_artifact_checkpoint_open_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *checkpoint,const char *path,
    const uint8_t authentication_key[32],
    mesh_mgmt_execution_artifact_download_v1_t *download);
mesh_control_durable_outbox_result_t mesh_mgmt_execution_artifact_checkpoint_commit_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *checkpoint);
void mesh_mgmt_execution_artifact_checkpoint_close_v1(
    mesh_mgmt_execution_artifact_checkpoint_v1_t *checkpoint);

#ifdef __cplusplus
}
#endif
#endif
