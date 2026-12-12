#include "mesh_product_controller_store.h"

#include "mesh_control_document.h"
#include "mesh_control_mmp.h"
#include "mesh_mgmt_crypto.h"
#include "mesh_mgmt_envelope.h"
#include "mesh_product_intent_job.h"

#include <core/uuid.h>
#include <crypto/sha256.h>
#include <json_parser.h>
#include <sqlite3.h>

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  MESH_PRODUCT_STORE_SCHEMA_VERSION_V1 = 1,
  MESH_PRODUCT_STORE_SCHEMA_VERSION_V2 = 2,
  MESH_PRODUCT_STORE_SCHEMA_VERSION_V3 = 3,
  MESH_PRODUCT_STORE_PAGE_SIZE_V1 = 4096,
  MESH_PRODUCT_STORE_MIN_DATABASE_BYTES_V1 = 1024 * 1024,
  MESH_PRODUCT_STORE_JOB_PENDING_V1 = 1,
  MESH_PRODUCT_STORE_JOB_CLAIMED_V1 = 2,
  MESH_PRODUCT_STORE_JOB_COMPLETE_V1 = 3,
  MESH_PRODUCT_STORE_AUDIT_CANCEL_V1 = 3,
  MESH_PRODUCT_STORE_AUDIT_RECEIPT_V2 = 4,
  MESH_PRODUCT_STORE_AUDIT_TERMINAL_V3 = 5
};

static const char STORE_SCHEMA_V1[] =
    "CREATE TABLE IF NOT EXISTS resources("
    "mesh TEXT NOT NULL,kind INTEGER NOT NULL,resource_id TEXT NOT NULL,"
    "resource_digest BLOB NOT NULL,target_node_id BLOB NOT NULL,"
    "generation INTEGER NOT NULL,deleted INTEGER NOT NULL,document BLOB,"
    "document_digest BLOB NOT NULL,updated_at_ms INTEGER NOT NULL,"
    "PRIMARY KEY(mesh,kind,resource_id));"
    "CREATE TABLE IF NOT EXISTS sequences("
    "mesh TEXT NOT NULL,target_node_id BLOB NOT NULL,last_sequence INTEGER NOT NULL,"
    "PRIMARY KEY(mesh,target_node_id));"
    "CREATE TABLE IF NOT EXISTS operations("
    "mesh TEXT NOT NULL,operation_id TEXT NOT NULL,request_id TEXT NOT NULL,"
    "request_digest BLOB NOT NULL,resource_id TEXT NOT NULL,target_node_id BLOB NOT NULL,"
    "kind INTEGER NOT NULL,action INTEGER NOT NULL,state INTEGER NOT NULL,"
    "generation INTEGER NOT NULL,sequence INTEGER NOT NULL,cursor INTEGER NOT NULL,"
    "created_at_ms INTEGER NOT NULL,updated_at_ms INTEGER NOT NULL,"
    "cancel_requested INTEGER NOT NULL DEFAULT 0,terminal INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY(mesh,operation_id),UNIQUE(mesh,request_id));"
    "CREATE TABLE IF NOT EXISTS operation_cancellations("
    "mesh TEXT NOT NULL,request_id TEXT NOT NULL,operation_id TEXT NOT NULL,"
    "request_digest BLOB NOT NULL,created_at_ms INTEGER NOT NULL,"
    "PRIMARY KEY(mesh,request_id),"
    "FOREIGN KEY(mesh,operation_id) REFERENCES operations(mesh,operation_id) ON DELETE CASCADE);"
    "CREATE TABLE IF NOT EXISTS operation_events("
    "mesh TEXT NOT NULL,operation_id TEXT NOT NULL,cursor INTEGER NOT NULL,"
    "event_json TEXT NOT NULL,terminal INTEGER NOT NULL,created_at_ms INTEGER NOT NULL,"
    "PRIMARY KEY(mesh,operation_id,cursor),"
    "FOREIGN KEY(mesh,operation_id) REFERENCES operations(mesh,operation_id) ON DELETE CASCADE);"
    "CREATE TABLE IF NOT EXISTS audit_log("
    "audit_id INTEGER PRIMARY KEY AUTOINCREMENT,mesh TEXT NOT NULL,"
    "operation_id TEXT NOT NULL,request_id TEXT NOT NULL,actor TEXT NOT NULL,"
    "action INTEGER NOT NULL,resource_id TEXT NOT NULL,generation INTEGER NOT NULL,"
    "request_digest BLOB NOT NULL,created_at_ms INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS intent_jobs("
    "job_id INTEGER PRIMARY KEY AUTOINCREMENT,mesh TEXT NOT NULL,"
    "operation_id TEXT NOT NULL,target_node_id BLOB NOT NULL,"
    "sequence INTEGER NOT NULL,payload BLOB,"
    "state INTEGER NOT NULL,lease_generation INTEGER NOT NULL DEFAULT 0,"
    "lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,created_at_ms INTEGER NOT NULL,"
    "completed_at_ms INTEGER NOT NULL DEFAULT 0,"
    "FOREIGN KEY(mesh,operation_id) REFERENCES operations(mesh,operation_id) ON DELETE CASCADE);"
    "CREATE INDEX IF NOT EXISTS operation_events_next_idx ON "
    "operation_events(mesh,operation_id,cursor);"
    "CREATE INDEX IF NOT EXISTS intent_jobs_claim_idx ON "
    "intent_jobs(state,lease_expires_at_ms,job_id);"
    "CREATE INDEX IF NOT EXISTS operation_cancel_target_idx ON "
    "operation_cancellations(mesh,operation_id);";

static const char STORE_SCHEMA_V2[] =
    "CREATE TABLE IF NOT EXISTS operation_deliveries("
    "delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "job_id INTEGER NOT NULL,mesh TEXT NOT NULL,operation_id TEXT NOT NULL,"
    "attempt INTEGER NOT NULL,message_id BLOB NOT NULL,target_node_id BLOB NOT NULL,"
    "resource_digest BLOB NOT NULL,sequence INTEGER NOT NULL,signed_frame BLOB,"
    "signed_frame_size INTEGER NOT NULL,"
    "signed_frame_digest BLOB NOT NULL,state INTEGER NOT NULL,"
    "issued_at_ms INTEGER NOT NULL,expires_at_ms INTEGER NOT NULL,"
    "created_at_ms INTEGER NOT NULL,updated_at_ms INTEGER NOT NULL,"
    "receipt_digest BLOB,receipt_durable_through_index INTEGER,"
    "receipt_state_generation INTEGER,receipt_checkpoint_base_index INTEGER,"
    "receipt_at_ms INTEGER,"
    "UNIQUE(message_id),UNIQUE(mesh,operation_id,attempt),"
    "FOREIGN KEY(job_id) REFERENCES intent_jobs(job_id),"
    "FOREIGN KEY(mesh,operation_id) REFERENCES operations(mesh,operation_id) ON DELETE CASCADE,"
    "CHECK(length(message_id)=16),CHECK(length(target_node_id)=32),"
    "CHECK(length(resource_digest)=32),CHECK(length(signed_frame_digest)=32),"
    "CHECK(signed_frame IS NULL OR length(signed_frame)<=65536),"
    "CHECK(receipt_digest IS NULL OR length(receipt_digest)=32));"
    "CREATE INDEX IF NOT EXISTS operation_deliveries_operation_idx ON "
    "operation_deliveries(mesh,operation_id,attempt);"
    "CREATE INDEX IF NOT EXISTS operation_deliveries_state_idx ON "
    "operation_deliveries(state,delivery_id);";

static const char STORE_SCHEMA_V3[] =
    "CREATE TABLE IF NOT EXISTS provider_observations("
    "node_id BLOB NOT NULL,provider_id BLOB NOT NULL,runtime INTEGER NOT NULL,"
    "availability INTEGER NOT NULL,capabilities INTEGER NOT NULL,"
    "generation INTEGER NOT NULL,observed_at_ms INTEGER NOT NULL,"
    "received_at_ms INTEGER NOT NULL,PRIMARY KEY(node_id,provider_id),"
    "CHECK(length(node_id)=32),CHECK(length(provider_id)=32));"
    "CREATE TABLE IF NOT EXISTS execution_observations("
    "message_id BLOB PRIMARY KEY,mesh TEXT NOT NULL,operation_id TEXT NOT NULL,"
    "request_id TEXT NOT NULL,resource_id TEXT NOT NULL,node_id BLOB NOT NULL,"
    "resource_digest BLOB NOT NULL,kind INTEGER NOT NULL,action INTEGER NOT NULL,"
    "state INTEGER NOT NULL,generation INTEGER NOT NULL,"
    "observation_generation INTEGER NOT NULL,observed_at_ms INTEGER NOT NULL,"
    "received_at_ms INTEGER NOT NULL,"
    "FOREIGN KEY(mesh,operation_id) REFERENCES operations(mesh,operation_id) ON DELETE CASCADE,"
    "CHECK(length(message_id)=16),CHECK(length(node_id)=32),"
    "CHECK(length(resource_digest)=32));"
    "CREATE INDEX IF NOT EXISTS provider_observations_node_idx ON "
    "provider_observations(node_id,provider_id);"
    "CREATE INDEX IF NOT EXISTS execution_observations_resource_idx ON "
    "execution_observations(mesh,resource_id,received_at_ms DESC);";

static sqlite3 *store_db(mesh_product_controller_store_v1_t *store) {
  return store ? (sqlite3 *)store->database : NULL;
}

static int identifier_valid(const char *value) {
  size_t index;
  size_t size;
  if (!value)
    return 0;
  size = strlen(value);
  if (size == 0u || size >= MESH_PRODUCT_STORE_ID_CAPACITY_V1)
    return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.')
      return 0;
  }
  return 1;
}

static int request_id_valid(const char *value) {
  uuid_t uuid;
  char canonical[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  return value && strlen(value) < MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1 &&
         uuid_parse_text(value, uuid) == 0 &&
         uuid_format(uuid, canonical, sizeof(canonical)) == 0 &&
         strcmp(value, canonical) == 0;
}

static int certificate_valid(const char *value) {
  size_t index;
  if (!value || strlen(value) != 71u || strncmp(value, "sha256:", 7u) != 0)
    return 0;
  for (index = 7u; index < 71u; ++index)
    if (!((value[index] >= '0' && value[index] <= '9') ||
          (value[index] >= 'a' && value[index] <= 'f')))
      return 0;
  return 1;
}

static int bytes_nonzero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t combined = 0u;
  if (!bytes)
    return 0;
  for (index = 0u; index < size; ++index)
    combined |= bytes[index];
  return combined != 0u;
}

static int config_valid(const mesh_product_controller_store_config_v1_t *config) {
  return config && config->path && config->path[0] != '\0' && config->max_document_bytes > 0u &&
         config->max_job_bytes > 0u && config->max_event_bytes > 0u && config->max_resources > 0u &&
         config->max_operations > 0u && config->max_events > 0u && config->max_audit_entries > 0u &&
         config->max_jobs > 0u && config->max_deliveries > 0u &&
         config->max_prepared_delivery_bytes > 0u &&
         config->max_deliveries <= SIZE_MAX / MESH_CONTROL_MAX_FRAME_SIZE_V1 &&
         config->max_prepared_delivery_bytes <=
             config->max_deliveries * (size_t)MESH_CONTROL_MAX_FRAME_SIZE_V1 &&
         config->max_database_bytes >= MESH_PRODUCT_STORE_MIN_DATABASE_BYTES_V1 &&
         config->max_database_bytes <= (size_t)INT_MAX * MESH_PRODUCT_STORE_PAGE_SIZE_V1 &&
         config->busy_timeout_ms > 0u && config->busy_timeout_ms <= 30000u &&
         config->max_job_lease_ms > 0u && config->max_job_lease_ms <= (uint64_t)INT64_MAX;
}

static mesh_product_store_result_v1_t execute_sql(sqlite3 *database, const char *sql) {
  char *error = NULL;
  int result = sqlite3_exec(database, sql, NULL, NULL, &error);
  sqlite3_free(error);
  if (result == SQLITE_OK)
    return MESH_PRODUCT_STORE_OK;
  if (result == SQLITE_BUSY || result == SQLITE_LOCKED)
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  return MESH_PRODUCT_STORE_IO;
}

static mesh_product_store_result_v1_t begin_transaction(sqlite3 *database) {
  return execute_sql(database, "BEGIN IMMEDIATE;");
}

static void rollback_transaction(sqlite3 *database) {
  (void)sqlite3_exec(database, "ROLLBACK;", NULL, NULL, NULL);
}

static mesh_product_store_result_v1_t commit_transaction(sqlite3 *database) {
  if (sqlite3_exec(database, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK)
    return MESH_PRODUCT_STORE_OK;
  rollback_transaction(database);
  return MESH_PRODUCT_STORE_UNKNOWN_COMMIT;
}

static int prepare(sqlite3 *database, const char *sql, sqlite3_stmt **out) {
  return sqlite3_prepare_v2(database, sql, -1, out, NULL) == SQLITE_OK;
}

static int bind_text(sqlite3_stmt *statement, int index, const char *value) {
  return sqlite3_bind_text(statement, index, value, -1, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int bind_blob(sqlite3_stmt *statement, int index, const void *value, size_t size) {
  return size <= INT_MAX &&
         sqlite3_bind_blob(statement, index, value, (int)size, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int count_rows(sqlite3 *database, const char *table, size_t *out_count) {
  sqlite3_stmt *statement = NULL;
  char sql[96];
  int written;
  int ok = 0;
  sqlite3_int64 count;
  written = snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s;", table);
  if (written < 0 || (size_t)written >= sizeof(sql) || !prepare(database, sql, &statement) ||
      sqlite3_step(statement) != SQLITE_ROW)
    goto cleanup;
  count = sqlite3_column_int64(statement, 0);
  if (count < 0 || (uint64_t)count > SIZE_MAX)
    goto cleanup;
  *out_count = (size_t)count;
  ok = 1;
cleanup:
  sqlite3_finalize(statement);
  return ok;
}

static int copy_column_text(sqlite3_stmt *statement, int column, char *output, size_t capacity) {
  const unsigned char *text = sqlite3_column_text(statement, column);
  int size = sqlite3_column_bytes(statement, column);
  if (!text || size <= 0 || (size_t)size >= capacity)
    return 0;
  memcpy(output, text, (size_t)size);
  output[size] = '\0';
  return 1;
}

static int operation_from_row(sqlite3_stmt *statement, mesh_product_operation_view_v1_t *view) {
  const void *target;
  int target_size;
  int resource_kind;
  int action;
  int state;
  int cancel_requested;
  int terminal;
  sqlite3_int64 generation;
  sqlite3_int64 sequence;
  sqlite3_int64 cursor;
  sqlite3_int64 created_at_ms;
  sqlite3_int64 updated_at_ms;
  memset(view, 0, sizeof(*view));
  if (!copy_column_text(statement, 0, view->mesh, sizeof(view->mesh)) ||
      !copy_column_text(statement, 1, view->operation_id, sizeof(view->operation_id)) ||
      !copy_column_text(statement, 2, view->request_id, sizeof(view->request_id)) ||
      !copy_column_text(statement, 3, view->resource_id, sizeof(view->resource_id)))
    return 0;
  target = sqlite3_column_blob(statement, 4);
  target_size = sqlite3_column_bytes(statement, 4);
  if (!target || target_size != MESH_CONTROL_NODE_ID_SIZE)
    return 0;
  memcpy(view->target_node_id, target, MESH_CONTROL_NODE_ID_SIZE);
  resource_kind = sqlite3_column_int(statement, 5);
  action = sqlite3_column_int(statement, 6);
  state = sqlite3_column_int(statement, 7);
  generation = sqlite3_column_int64(statement, 8);
  sequence = sqlite3_column_int64(statement, 9);
  cursor = sqlite3_column_int64(statement, 10);
  created_at_ms = sqlite3_column_int64(statement, 11);
  updated_at_ms = sqlite3_column_int64(statement, 12);
  cancel_requested = sqlite3_column_int(statement, 13);
  terminal = sqlite3_column_int(statement, 14);
  if (resource_kind < MESH_CONTROL_RESOURCE_NODE ||
      resource_kind > MESH_CONTROL_RESOURCE_DEPLOYMENT ||
      (action != MESH_CONTROL_DESIRED_APPLY && action != MESH_CONTROL_DESIRED_DELETE) ||
      state < MESH_CONTROL_OPERATION_SUBMITTED || state > MESH_CONTROL_OPERATION_INTERRUPTED ||
      generation <= 0 || sequence <= 0 || cursor <= 0 || created_at_ms <= 0 ||
      updated_at_ms < created_at_ms || cancel_requested < 0 || cancel_requested > 1 ||
      terminal < 0 || terminal > 1 ||
      terminal !=
          mesh_control_operation_state_is_terminal_v1((mesh_control_operation_state_v1_t)state))
    return 0;
  view->resource_kind = (mesh_control_resource_kind_v1_t)resource_kind;
  view->action = (mesh_control_desired_action_v1_t)action;
  view->state = (mesh_control_operation_state_v1_t)state;
  view->generation = (uint64_t)generation;
  view->sequence = (uint64_t)sequence;
  view->cursor = (uint64_t)cursor;
  view->created_at_ms = (uint64_t)created_at_ms;
  view->updated_at_ms = (uint64_t)updated_at_ms;
  view->cancel_requested = (uint8_t)cancel_requested;
  view->terminal = (uint8_t)terminal;
  return 1;
}

static mesh_product_store_result_v1_t
get_operation(sqlite3 *database, const char *mesh, const char *identity, int by_request,
              mesh_product_operation_view_v1_t *out_operation) {
  static const char BY_OPERATION[] =
      "SELECT mesh,operation_id,request_id,resource_id,target_node_id,kind,action,"
      "state,generation,sequence,cursor,created_at_ms,updated_at_ms,"
      "cancel_requested,terminal FROM operations WHERE mesh=?1 AND operation_id=?2;";
  static const char BY_REQUEST[] =
      "SELECT mesh,operation_id,request_id,resource_id,target_node_id,kind,action,"
      "state,generation,sequence,cursor,created_at_ms,updated_at_ms,"
      "cancel_requested,terminal FROM operations WHERE mesh=?1 AND request_id=?2;";
  sqlite3_stmt *statement = NULL;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (!prepare(database, by_request ? BY_REQUEST : BY_OPERATION, &statement) ||
      !bind_text(statement, 1, mesh) || !bind_text(statement, 2, identity))
    goto cleanup;
  switch (sqlite3_step(statement)) {
  case SQLITE_ROW:
    result = operation_from_row(statement, out_operation) ? MESH_PRODUCT_STORE_OK
                                                          : MESH_PRODUCT_STORE_CORRUPT;
    break;
  case SQLITE_DONE:
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    break;
  default:
    break;
  }
cleanup:
  sqlite3_finalize(statement);
  return result;
}

static int digest_part(salts_crypto_sha256_ctx_t *context, const void *data, size_t size) {
  uint8_t length[8];
  size_t index;
  uint64_t value = (uint64_t)size;
  for (index = 0u; index < sizeof(length); ++index) {
    length[sizeof(length) - index - 1u] = (uint8_t)(value & 0xffu);
    value >>= 8u;
  }
  return salts_crypto_sha256_update(context, length, sizeof(length)) == SALTS_CRYPTO_OK &&
         (size == 0u || salts_crypto_sha256_update(context, data, size) == SALTS_CRYPTO_OK);
}

static int digest_u64(salts_crypto_sha256_ctx_t *context, uint64_t value) {
  uint8_t bytes[8];
  size_t index;
  for (index = 0u; index < sizeof(bytes); ++index) {
    bytes[sizeof(bytes) - index - 1u] = (uint8_t)(value & 0xffu);
    value >>= 8u;
  }
  return digest_part(context, bytes, sizeof(bytes));
}

static int mutation_digest(const mesh_product_store_mutation_v1_t *mutation,
                           uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  salts_crypto_sha256_ctx_t context;
  return salts_crypto_sha256_init(&context) == SALTS_CRYPTO_OK &&
         digest_part(&context, mutation->mesh, strlen(mutation->mesh)) &&
         digest_part(&context, mutation->actor_certificate_sha256,
                     strlen(mutation->actor_certificate_sha256)) &&
         digest_u64(&context, (uint64_t)mutation->resource_kind) &&
         digest_u64(&context, (uint64_t)mutation->action) &&
         digest_part(&context, mutation->resource_id, strlen(mutation->resource_id)) &&
         digest_part(&context, mutation->resource_digest, sizeof(mutation->resource_digest)) &&
         digest_u64(&context, mutation->generation) &&
         digest_part(&context, mutation->document, mutation->document_size) &&
         digest_part(&context, mutation->target_node_id, sizeof(mutation->target_node_id)) &&
         salts_crypto_sha256_final(&context, output) == SALTS_CRYPTO_OK;
}

static int sha256_bytes(const uint8_t *data, size_t size,
                        uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  static const uint8_t EMPTY = 0u;
  return salts_crypto_sha256(size > 0u ? data : &EMPTY, size, output) == SALTS_CRYPTO_OK;
}

static const char DELIVERY_SELECT_V2[] =
    "SELECT delivery_id,job_id,attempt,sequence,issued_at_ms,expires_at_ms,"
    "created_at_ms,updated_at_ms,COALESCE(receipt_durable_through_index,0),"
    "COALESCE(receipt_state_generation,0),COALESCE(receipt_checkpoint_base_index,0),"
    "COALESCE(receipt_at_ms,0),mesh,operation_id,message_id,target_node_id,"
    "resource_digest,signed_frame_digest,receipt_digest,signed_frame_size,state,"
    "signed_frame IS NOT NULL "
    "FROM operation_deliveries ";

static int delivery_from_row(sqlite3_stmt *statement, mesh_product_delivery_view_v2_t *view) {
  const void *blob;
  int blob_size;
  sqlite3_int64 values[12];
  int state;
  size_t index;
  memset(view, 0, sizeof(*view));
  for (index = 0u; index < 12u; ++index) {
    values[index] = sqlite3_column_int64(statement, (int)index);
    if (values[index] < 0)
      return 0;
  }
  if (values[0] <= 0 || values[1] <= 0 || values[2] <= 0 || values[3] <= 0 || values[4] <= 0 ||
      values[5] <= values[4] || values[6] < values[4] || values[7] < values[6] ||
      !copy_column_text(statement, 12, view->mesh, sizeof(view->mesh)) ||
      !copy_column_text(statement, 13, view->operation_id, sizeof(view->operation_id)))
    return 0;
  blob = sqlite3_column_blob(statement, 14);
  blob_size = sqlite3_column_bytes(statement, 14);
  if (!blob || blob_size != MESH_CONTROL_ID_SIZE)
    return 0;
  memcpy(view->message_id, blob, MESH_CONTROL_ID_SIZE);
  blob = sqlite3_column_blob(statement, 15);
  blob_size = sqlite3_column_bytes(statement, 15);
  if (!blob || blob_size != MESH_CONTROL_NODE_ID_SIZE)
    return 0;
  memcpy(view->target_node_id, blob, MESH_CONTROL_NODE_ID_SIZE);
  blob = sqlite3_column_blob(statement, 16);
  blob_size = sqlite3_column_bytes(statement, 16);
  if (!blob || blob_size != MESH_CONTROL_DIGEST_SIZE)
    return 0;
  memcpy(view->resource_digest, blob, MESH_CONTROL_DIGEST_SIZE);
  blob = sqlite3_column_blob(statement, 17);
  blob_size = sqlite3_column_bytes(statement, 17);
  if (!blob || blob_size != MESH_CONTROL_DIGEST_SIZE)
    return 0;
  memcpy(view->signed_frame_digest, blob, MESH_CONTROL_DIGEST_SIZE);
  blob = sqlite3_column_blob(statement, 18);
  blob_size = sqlite3_column_bytes(statement, 18);
  if (blob_size != 0 && (!blob || blob_size != MESH_CONTROL_DIGEST_SIZE))
    return 0;
  if (blob_size == MESH_CONTROL_DIGEST_SIZE)
    memcpy(view->receipt_digest, blob, MESH_CONTROL_DIGEST_SIZE);
  if (sqlite3_column_int64(statement, 19) <= 0 ||
      (uint64_t)sqlite3_column_int64(statement, 19) > SIZE_MAX)
    return 0;
  view->signed_frame_size = (size_t)sqlite3_column_int64(statement, 19);
  state = sqlite3_column_int(statement, 20);
  if (state < MESH_PRODUCT_DELIVERY_PREPARED_V2 || state > MESH_PRODUCT_DELIVERY_FAILED_V2 ||
      view->signed_frame_size == 0u || view->signed_frame_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      (state == MESH_PRODUCT_DELIVERY_PREPARED_V2 && sqlite3_column_int(statement, 21) != 1) ||
      (state != MESH_PRODUCT_DELIVERY_PREPARED_V2 && sqlite3_column_int(statement, 21) != 0) ||
      (state == MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2 &&
       (blob_size != MESH_CONTROL_DIGEST_SIZE || values[8] == 0 || values[9] == 0 ||
        values[11] == 0)))
    return 0;
  view->delivery_id = (uint64_t)values[0];
  view->job_id = (uint64_t)values[1];
  view->attempt = (uint64_t)values[2];
  view->sequence = (uint64_t)values[3];
  view->issued_at_ms = (uint64_t)values[4];
  view->expires_at_ms = (uint64_t)values[5];
  view->created_at_ms = (uint64_t)values[6];
  view->updated_at_ms = (uint64_t)values[7];
  view->receipt_durable_through_index = (uint64_t)values[8];
  view->receipt_state_generation = (uint64_t)values[9];
  view->receipt_checkpoint_base_index = (uint64_t)values[10];
  view->receipt_at_ms = (uint64_t)values[11];
  view->state = (mesh_product_delivery_state_v2_t)state;
  return 1;
}

static mesh_product_store_result_v1_t
delivery_by_message(sqlite3 *database, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
                    mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3_stmt *statement = NULL;
  char sql[1024];
  int written = snprintf(sql, sizeof(sql), "%sWHERE message_id=?1;", DELIVERY_SELECT_V2);
  int step;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (written < 0 || (size_t)written >= sizeof(sql) || !prepare(database, sql, &statement) ||
      !bind_blob(statement, 1, message_id, MESH_CONTROL_ID_SIZE))
    goto cleanup;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto cleanup;
  }
  if (step != SQLITE_ROW || !delivery_from_row(statement, out_delivery)) {
    result = step == SQLITE_ROW ? MESH_PRODUCT_STORE_CORRUPT : MESH_PRODUCT_STORE_IO;
    goto cleanup;
  }
  result =
      sqlite3_step(statement) == SQLITE_DONE ? MESH_PRODUCT_STORE_OK : MESH_PRODUCT_STORE_CORRUPT;
cleanup:
  sqlite3_finalize(statement);
  return result;
}

static int sum_prepared_frame_bytes(sqlite3 *database, size_t *out_bytes) {
  sqlite3_stmt *statement = NULL;
  sqlite3_int64 bytes;
  int ok = 0;
  if (!prepare(database,
               "SELECT COALESCE(SUM(length(signed_frame)),0) FROM operation_deliveries "
               "WHERE state=1;",
               &statement) ||
      sqlite3_step(statement) != SQLITE_ROW)
    goto cleanup;
  bytes = sqlite3_column_int64(statement, 0);
  if (bytes < 0 || (uint64_t)bytes > SIZE_MAX)
    goto cleanup;
  *out_bytes = (size_t)bytes;
  ok = 1;
cleanup:
  sqlite3_finalize(statement);
  return ok;
}

static int
signed_frame_matches_job(const mesh_product_store_prepare_delivery_v2_t *prepare_delivery,
                         const mesh_product_intent_job_v1_t *job, const char *operation_request_id,
                         const uint8_t *frame, size_t frame_size) {
  mesh_mgmt_verified_envelope_v1_t verified;
  mesh_control_envelope_v1_t envelope;
  mesh_control_intent_view_v1_t intent;
  uuid_t request_uuid;
  const uint8_t *body = NULL;
  size_t body_size = 0u;
  if (uuid_parse_text(operation_request_id, request_uuid) != 0 ||
      mesh_mgmt_envelope_verify_v1(frame, frame_size, &verified) != MESH_MGMT_ENVELOPE_OK ||
      verified.frame.kind != MESH_MGMT_KIND_CONTROL_FRAME ||
      mesh_control_mmp_payload_decode_v1(&verified, &envelope, &body, &body_size) !=
          MESH_CONTROL_MMP_OK ||
      mesh_control_intent_decode_v1(body, body_size, &intent) != MESH_CONTROL_OK)
    return 0;
  return envelope.schema_version == MESH_CONTROL_SCHEMA_V1 &&
         envelope.kind == MESH_CONTROL_MESSAGE_INTENT && envelope.flags == 0u &&
         memcmp(envelope.message_id, prepare_delivery->message_id, MESH_CONTROL_ID_SIZE) == 0 &&
         memcmp(envelope.request_id, request_uuid, MESH_CONTROL_ID_SIZE) == 0 &&
         memcmp(envelope.request_id, job->request_id, MESH_CONTROL_ID_SIZE) == 0 &&
         memcmp(envelope.mesh_id, job->mesh_id, MESH_CONTROL_DIGEST_SIZE) == 0 &&
         memcmp(envelope.target_node_id, job->target_node_id, MESH_CONTROL_NODE_ID_SIZE) == 0 &&
         memcmp(envelope.resource_id, job->resource_id, MESH_CONTROL_DIGEST_SIZE) == 0 &&
         envelope.resource_kind == job->resource_kind && envelope.epoch == job->generation &&
         envelope.sequence == job->sequence &&
         envelope.precondition_epoch == job->precondition_generation &&
         envelope.issued_at_ms == prepare_delivery->issued_at_ms &&
         envelope.expires_at_ms == prepare_delivery->expires_at_ms &&
         intent.action == job->action && intent.document_size == job->document_size &&
         (intent.document_size == 0u ||
          memcmp(intent.document, job->document, intent.document_size) == 0);
}

static int cancel_digest(const mesh_product_store_cancel_v1_t *cancel,
                         uint8_t output[MESH_CONTROL_DIGEST_SIZE]) {
  static const char DOMAIN[] = "mesh-product-cancel-v1";
  salts_crypto_sha256_ctx_t context;
  return salts_crypto_sha256_init(&context) == SALTS_CRYPTO_OK &&
         digest_part(&context, DOMAIN, sizeof(DOMAIN) - 1u) &&
         digest_part(&context, cancel->mesh, strlen(cancel->mesh)) &&
         digest_part(&context, cancel->operation_id, strlen(cancel->operation_id)) &&
         digest_part(&context, cancel->actor_certificate_sha256,
                     strlen(cancel->actor_certificate_sha256)) &&
         salts_crypto_sha256_final(&context, output) == SALTS_CRYPTO_OK;
}

static int mutation_valid(const mesh_product_controller_store_v1_t *store,
                          const mesh_product_store_mutation_v1_t *mutation) {
  return store && store->initialized && mutation && identifier_valid(mutation->mesh) &&
         request_id_valid(mutation->request_id) && identifier_valid(mutation->operation_id) &&
         certificate_valid(mutation->actor_certificate_sha256) &&
         mutation->resource_kind >= MESH_CONTROL_RESOURCE_NODE &&
         mutation->resource_kind <= MESH_CONTROL_RESOURCE_DEPLOYMENT &&
         (mutation->action == MESH_CONTROL_DESIRED_APPLY ||
          mutation->action == MESH_CONTROL_DESIRED_DELETE) &&
         identifier_valid(mutation->resource_id) && mutation->generation > 0u &&
         bytes_nonzero(mutation->resource_digest, sizeof(mutation->resource_digest)) &&
         mutation->generation <= (uint64_t)INT64_MAX && mutation->created_at_ms > 0u &&
         mutation->created_at_ms <= (uint64_t)INT64_MAX && mutation->build_job &&
         bytes_nonzero(mutation->target_node_id, sizeof(mutation->target_node_id)) &&
         mutation->document_size <= store->config.max_document_bytes &&
         (mutation->action == MESH_CONTROL_DESIRED_DELETE
              ? mutation->document_size == 0u && mutation->document == NULL
              : mutation->document && mutation->document_size > 0u);
}

static mesh_product_store_result_v1_t
next_sequence(sqlite3 *database, const char *mesh,
              const uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE], uint64_t *out_sequence) {
  sqlite3_stmt *statement = NULL;
  int step;
  uint64_t last = 0u;
  if (!prepare(database, "SELECT last_sequence FROM sequences WHERE mesh=?1 AND target_node_id=?2;",
               &statement) ||
      !bind_text(statement, 1, mesh) ||
      !bind_blob(statement, 2, target_node_id, MESH_CONTROL_NODE_ID_SIZE))
    goto failed;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW) {
    sqlite3_int64 value = sqlite3_column_int64(statement, 0);
    if (value <= 0)
      goto failed;
    last = (uint64_t)value;
  } else if (step != SQLITE_DONE) {
    goto failed;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  if (last == UINT64_MAX || last >= (uint64_t)INT64_MAX)
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  *out_sequence = last + 1u;
  return MESH_PRODUCT_STORE_OK;
failed:
  sqlite3_finalize(statement);
  return MESH_PRODUCT_STORE_IO;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_open_v1(mesh_product_controller_store_v1_t *store,
                                      const mesh_product_controller_store_config_v1_t *config) {
  sqlite3 *database = NULL;
  sqlite3_stmt *statement = NULL;
  char pragma[96];
  int version;
  int pages;
  if (!store || store->initialized || !config_valid(config))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  memset(store, 0, sizeof(*store));
  if (sqlite3_open_v2(config->path, &database,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      NULL) != SQLITE_OK ||
      !database)
    goto failed;
  sqlite3_extended_result_codes(database, 1);
  if (sqlite3_busy_timeout(database, (int)config->busy_timeout_ms) != SQLITE_OK ||
      execute_sql(database, "PRAGMA journal_mode=WAL;") != MESH_PRODUCT_STORE_OK ||
      execute_sql(database, "PRAGMA synchronous=FULL;") != MESH_PRODUCT_STORE_OK ||
      execute_sql(database, "PRAGMA foreign_keys=ON;") != MESH_PRODUCT_STORE_OK ||
      execute_sql(database, "PRAGMA secure_delete=FAST;") != MESH_PRODUCT_STORE_OK ||
      execute_sql(database, "PRAGMA page_size=4096;") != MESH_PRODUCT_STORE_OK)
    goto failed;
  pages = (int)(config->max_database_bytes / MESH_PRODUCT_STORE_PAGE_SIZE_V1);
  if (snprintf(pragma, sizeof(pragma), "PRAGMA max_page_count=%d;", pages) <= 0 ||
      !prepare(database, pragma, &statement) || sqlite3_step(statement) != SQLITE_ROW ||
      sqlite3_column_int(statement, 0) > pages)
    goto failed;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database, "PRAGMA page_size;", &statement) ||
      sqlite3_step(statement) != SQLITE_ROW ||
      sqlite3_column_int(statement, 0) != MESH_PRODUCT_STORE_PAGE_SIZE_V1)
    goto failed;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database, "PRAGMA user_version;", &statement) ||
      sqlite3_step(statement) != SQLITE_ROW)
    goto failed;
  version = sqlite3_column_int(statement, 0);
  sqlite3_finalize(statement);
  statement = NULL;
  if (version < 0 || version > MESH_PRODUCT_STORE_SCHEMA_VERSION_V3)
    goto unsupported;
  if (version == MESH_PRODUCT_STORE_SCHEMA_VERSION_V1 ||
      version == MESH_PRODUCT_STORE_SCHEMA_VERSION_V2) {
    int check_ok = 0;
    if (!prepare(database, "PRAGMA integrity_check;", &statement) ||
        sqlite3_step(statement) != SQLITE_ROW)
      goto failed;
    {
      const unsigned char *text = sqlite3_column_text(statement, 0);
      check_ok = text && strcmp((const char *)text, "ok") == 0;
    }
    sqlite3_finalize(statement);
    statement = NULL;
    if (!check_ok)
      goto failed;
    if (sqlite3_wal_checkpoint_v2(database, NULL, SQLITE_CHECKPOINT_TRUNCATE,
                                  NULL, NULL) != SQLITE_OK)
      goto failed;
  }
  if (version == 0) {
    if (begin_transaction(database) != MESH_PRODUCT_STORE_OK ||
        execute_sql(database, STORE_SCHEMA_V1) != MESH_PRODUCT_STORE_OK ||
        execute_sql(database, STORE_SCHEMA_V2) != MESH_PRODUCT_STORE_OK ||
        execute_sql(database, STORE_SCHEMA_V3) != MESH_PRODUCT_STORE_OK ||
        execute_sql(database, "PRAGMA user_version=3;") != MESH_PRODUCT_STORE_OK ||
        commit_transaction(database) != MESH_PRODUCT_STORE_OK)
      goto failed;
  } else if (version == MESH_PRODUCT_STORE_SCHEMA_VERSION_V1 ||
             version == MESH_PRODUCT_STORE_SCHEMA_VERSION_V2) {
    int current_version = 0;
    sqlite3_int64 table_count = 0;
    sqlite3_int64 claimed_count = 0;
    if (begin_transaction(database) != MESH_PRODUCT_STORE_OK)
      goto failed;
    if (!prepare(database, "PRAGMA user_version;", &statement) ||
        sqlite3_step(statement) != SQLITE_ROW)
      goto failed;
    current_version = sqlite3_column_int(statement, 0);
    sqlite3_finalize(statement);
    statement = NULL;
    if (current_version != MESH_PRODUCT_STORE_SCHEMA_VERSION_V3) {
      if (current_version != MESH_PRODUCT_STORE_SCHEMA_VERSION_V1 &&
          current_version != MESH_PRODUCT_STORE_SCHEMA_VERSION_V2) {
        rollback_transaction(database);
        goto unsupported;
      }
      if (!prepare(database,
                   "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND "
                   "name IN ('resources','operations','operation_events',"
                   "'audit_log','intent_jobs','sequences');",
                   &statement) ||
          sqlite3_step(statement) != SQLITE_ROW)
        goto failed;
      table_count = sqlite3_column_int64(statement, 0);
      sqlite3_finalize(statement);
      statement = NULL;
      if (table_count != 6) {
        rollback_transaction(database);
        goto unsupported;
      }
      if (!prepare(database,
                   "SELECT COUNT(*) FROM intent_jobs WHERE state=2;",
                   &statement) ||
          sqlite3_step(statement) != SQLITE_ROW)
        goto failed;
      claimed_count = sqlite3_column_int64(statement, 0);
      sqlite3_finalize(statement);
      statement = NULL;
      if (claimed_count != 0) {
        rollback_transaction(database);
        sqlite3_close_v2(database);
        return MESH_PRODUCT_STORE_CONFLICT;
      }
      if ((current_version == MESH_PRODUCT_STORE_SCHEMA_VERSION_V1 &&
           execute_sql(database, STORE_SCHEMA_V2) != MESH_PRODUCT_STORE_OK) ||
          execute_sql(database, STORE_SCHEMA_V3) != MESH_PRODUCT_STORE_OK ||
          execute_sql(database, "PRAGMA user_version=3;") != MESH_PRODUCT_STORE_OK)
        goto failed;
    }
    if (commit_transaction(database) != MESH_PRODUCT_STORE_OK)
      goto failed;
  }
  store->config = *config;
  store->database = database;
  store->initialized = 1u;
  return MESH_PRODUCT_STORE_OK;

unsupported:
  sqlite3_close_v2(database);
  return MESH_PRODUCT_STORE_INVALID_STATE;
failed:
  sqlite3_finalize(statement);
  if (database) {
    rollback_transaction(database);
    sqlite3_close_v2(database);
  }
  return MESH_PRODUCT_STORE_IO;
}

void mesh_product_controller_store_close_v1(mesh_product_controller_store_v1_t *store) {
  if (!store || !store->initialized)
    return;
  (void)sqlite3_wal_checkpoint_v2(store_db(store), NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  (void)sqlite3_close_v2(store_db(store));
  memset(store, 0, sizeof(*store));
}

mesh_product_store_result_v1_t
mesh_product_controller_store_commit_v1(mesh_product_controller_store_v1_t *store,
                                        const mesh_product_store_mutation_v1_t *mutation,
                                        mesh_product_operation_view_v1_t *out_operation) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  uint8_t request_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t document_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t *job = NULL;
  size_t job_size = 0u;
  size_t count;
  uint64_t sequence = 0u;
  sqlite3_int64 current_generation = 0;
  int resource_exists = 0;
  int step;
  char event[512];
  int event_size;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (out_operation)
    memset(out_operation, 0, sizeof(*out_operation));
  if (!mutation_valid(store, mutation) || !out_operation ||
      !mutation_digest(mutation, request_digest) ||
      !sha256_bytes(mutation->document, mutation->document_size, document_digest))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  job = (uint8_t *)malloc(store->config.max_job_bytes);
  if (!job)
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    goto cleanup;
  if (!prepare(database, "SELECT request_digest FROM operations WHERE mesh=?1 AND request_id=?2;",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) || !bind_text(statement, 2, mutation->request_id))
    goto rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW) {
    const void *existing = sqlite3_column_blob(statement, 0);
    int existing_size = sqlite3_column_bytes(statement, 0);
    int equal = existing && existing_size == MESH_CONTROL_DIGEST_SIZE &&
                mesh_mgmt_crypto_equal_32((const uint8_t *)existing, request_digest);
    sqlite3_finalize(statement);
    statement = NULL;
    if (!equal) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback;
    }
    result = get_operation(database, mutation->mesh, mutation->request_id, 1, out_operation);
    if (result == MESH_PRODUCT_STORE_OK)
      out_operation->replayed = 1u;
    goto rollback;
  }
  if (step != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "SELECT generation,deleted,target_node_id FROM resources "
               "WHERE mesh=?1 AND kind=?2 AND resource_id=?3;",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      sqlite3_bind_int(statement, 2, (int)mutation->resource_kind) != SQLITE_OK ||
      !bind_text(statement, 3, mutation->resource_id))
    goto rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW) {
    int existing_deleted = sqlite3_column_int(statement, 1);
    const void *existing_target = sqlite3_column_blob(statement, 2);
    int existing_target_size = sqlite3_column_bytes(statement, 2);
    resource_exists = 1;
    current_generation = sqlite3_column_int64(statement, 0);
    if (current_generation <= 0 || mutation->generation <= (uint64_t)current_generation ||
        (!existing_deleted &&
         (!existing_target || existing_target_size != MESH_CONTROL_NODE_ID_SIZE ||
          memcmp(existing_target, mutation->target_node_id, MESH_CONTROL_NODE_ID_SIZE) != 0))) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback;
    }
  } else if (step != SQLITE_DONE) {
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  {
    size_t open_ops = 0u;
    size_t receipted_open_ops = 0u;
    size_t reserved_slots = 0u;
    size_t event_count = 0u;
    size_t audit_count = 0u;
    if (!prepare(database, "SELECT COUNT(*) FROM operations WHERE terminal=0;", &statement) ||
        sqlite3_step(statement) != SQLITE_ROW)
      goto rollback;
    {
      sqlite3_int64 v = sqlite3_column_int64(statement, 0);
      sqlite3_finalize(statement);
      statement = NULL;
      if (v < 0)
        goto rollback;
      open_ops = (size_t)v;
    }
    if (!prepare(database,
                 "SELECT COUNT(DISTINCT o.mesh || '/' || o.operation_id) "
                 "FROM operations o JOIN operation_deliveries d "
                 "ON o.mesh=d.mesh AND o.operation_id=d.operation_id "
                 "WHERE o.terminal=0 AND d.state=?1;",
                 &statement) ||
        sqlite3_bind_int(statement, 1, MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_ROW)
      goto rollback;
    {
      sqlite3_int64 v = sqlite3_column_int64(statement, 0);
      sqlite3_finalize(statement);
      statement = NULL;
      if (v < 0)
        goto rollback;
      receipted_open_ops = (size_t)v;
    }
    if (receipted_open_ops > open_ops)
      receipted_open_ops = open_ops;
    /* Reserve 2 future slots (receipt + terminal) per unreceipted open op,
     * 1 future slot (terminal) per receipted open op, plus 3 total for this op. */
    if (open_ops > (SIZE_MAX - 3u) / 2u) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback;
    }
    reserved_slots = (open_ops - receipted_open_ops) * 2u + receipted_open_ops + 3u;
    if ((!resource_exists &&
         (!count_rows(database, "resources", &count) || count >= store->config.max_resources)) ||
        !count_rows(database, "operations", &count) || count >= store->config.max_operations ||
        !count_rows(database, "operation_events", &event_count) ||
        event_count > store->config.max_events ||
        reserved_slots > store->config.max_events - event_count ||
        !count_rows(database, "audit_log", &audit_count) ||
        audit_count > store->config.max_audit_entries ||
        reserved_slots > store->config.max_audit_entries - audit_count ||
        !count_rows(database, "intent_jobs", &count) || count >= store->config.max_jobs) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback;
    }
  }
  result = next_sequence(database, mutation->mesh, mutation->target_node_id, &sequence);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  result = mutation->build_job(mutation->build_job_context, sequence,
                               resource_exists ? (uint64_t)current_generation : 0u, job,
                               store->config.max_job_bytes, &job_size);
  if (result != MESH_PRODUCT_STORE_OK || job_size == 0u || job_size > store->config.max_job_bytes) {
    if (result == MESH_PRODUCT_STORE_OK)
      result = MESH_PRODUCT_STORE_INVALID_STATE;
    goto rollback;
  }
  if (!prepare(
          database,
          "INSERT INTO sequences(mesh,target_node_id,last_sequence) VALUES(?1,?2,?3) "
          "ON CONFLICT(mesh,target_node_id) DO UPDATE SET last_sequence=excluded.last_sequence;",
          &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      !bind_blob(statement, 2, mutation->target_node_id, sizeof(mutation->target_node_id)) ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)sequence) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO resources(mesh,kind,resource_id,resource_digest,target_node_id,"
               "generation,deleted,document,document_digest,updated_at_ms) "
               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) "
               "ON CONFLICT(mesh,kind,resource_id) DO UPDATE SET "
               "resource_digest=excluded.resource_digest,target_node_id=excluded.target_node_id,"
               "generation=excluded.generation,"
               "deleted=excluded.deleted,document=excluded.document,"
               "document_digest=excluded.document_digest,updated_at_ms=excluded.updated_at_ms;",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      sqlite3_bind_int(statement, 2, (int)mutation->resource_kind) != SQLITE_OK ||
      !bind_text(statement, 3, mutation->resource_id) ||
      !bind_blob(statement, 4, mutation->resource_digest, sizeof(mutation->resource_digest)) ||
      !bind_blob(statement, 5, mutation->target_node_id, sizeof(mutation->target_node_id)) ||
      sqlite3_bind_int64(statement, 6, (sqlite3_int64)mutation->generation) != SQLITE_OK ||
      sqlite3_bind_int(statement, 7, mutation->action == MESH_CONTROL_DESIRED_DELETE) !=
          SQLITE_OK ||
      (mutation->document_size > 0u
           ? !bind_blob(statement, 8, mutation->document, mutation->document_size)
           : sqlite3_bind_null(statement, 8) != SQLITE_OK) ||
      !bind_blob(statement, 9, document_digest, sizeof(document_digest)) ||
      sqlite3_bind_int64(statement, 10, (sqlite3_int64)mutation->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO operations(mesh,operation_id,request_id,request_digest,resource_id,"
               "target_node_id,kind,action,state,generation,sequence,cursor,created_at_ms,"
               "updated_at_ms,cancel_requested,terminal) "
               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,1,?12,?12,0,0);",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      !bind_text(statement, 2, mutation->operation_id) ||
      !bind_text(statement, 3, mutation->request_id) ||
      !bind_blob(statement, 4, request_digest, sizeof(request_digest)) ||
      !bind_text(statement, 5, mutation->resource_id) ||
      !bind_blob(statement, 6, mutation->target_node_id, sizeof(mutation->target_node_id)) ||
      sqlite3_bind_int(statement, 7, (int)mutation->resource_kind) != SQLITE_OK ||
      sqlite3_bind_int(statement, 8, (int)mutation->action) != SQLITE_OK ||
      sqlite3_bind_int(statement, 9, MESH_CONTROL_OPERATION_ACCEPTED) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 10, (sqlite3_int64)mutation->generation) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 11, (sqlite3_int64)sequence) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 12, (sqlite3_int64)mutation->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto constraint;
  sqlite3_finalize(statement);
  statement = NULL;
  event_size = snprintf(event, sizeof(event),
                        "{\"cursor\":1,\"generation\":%llu,\"operation_id\":\"%s\","
                        "\"resource_id\":\"%s\",\"state\":\"accepted\"}",
                        (unsigned long long)mutation->generation, mutation->operation_id,
                        mutation->resource_id);
  if (event_size <= 0 || (size_t)event_size >= sizeof(event) ||
      (size_t)event_size > store->config.max_event_bytes)
    goto rollback;
  if (!prepare(database,
               "INSERT INTO operation_events(mesh,operation_id,cursor,event_json,terminal,"
               "created_at_ms) VALUES(?1,?2,1,?3,0,?4);",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      !bind_text(statement, 2, mutation->operation_id) || !bind_text(statement, 3, event) ||
      sqlite3_bind_int64(statement, 4, (sqlite3_int64)mutation->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO audit_log(mesh,operation_id,request_id,actor,action,resource_id,"
               "generation,request_digest,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      !bind_text(statement, 2, mutation->operation_id) ||
      !bind_text(statement, 3, mutation->request_id) ||
      !bind_text(statement, 4, mutation->actor_certificate_sha256) ||
      sqlite3_bind_int(statement, 5, (int)mutation->action) != SQLITE_OK ||
      !bind_text(statement, 6, mutation->resource_id) ||
      sqlite3_bind_int64(statement, 7, (sqlite3_int64)mutation->generation) != SQLITE_OK ||
      !bind_blob(statement, 8, request_digest, sizeof(request_digest)) ||
      sqlite3_bind_int64(statement, 9, (sqlite3_int64)mutation->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO intent_jobs(mesh,operation_id,target_node_id,sequence,payload,state,"
               "created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7);",
               &statement) ||
      !bind_text(statement, 1, mutation->mesh) ||
      !bind_text(statement, 2, mutation->operation_id) ||
      !bind_blob(statement, 3, mutation->target_node_id, sizeof(mutation->target_node_id)) ||
      sqlite3_bind_int64(statement, 4, (sqlite3_int64)sequence) != SQLITE_OK ||
      !bind_blob(statement, 5, job, job_size) ||
      sqlite3_bind_int(statement, 6, MESH_PRODUCT_STORE_JOB_PENDING_V1) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 7, (sqlite3_int64)mutation->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    goto cleanup;
  result = get_operation(database, mutation->mesh, mutation->operation_id, 0, out_operation);
  goto cleanup;

constraint: {
  int extended = sqlite3_extended_errcode(database);
  result = (extended == SQLITE_CONSTRAINT_UNIQUE ||
            extended == SQLITE_CONSTRAINT_PRIMARYKEY)
               ? MESH_PRODUCT_STORE_CONFLICT
               : MESH_PRODUCT_STORE_IO;
}
rollback:
  sqlite3_finalize(statement);
  statement = NULL;
  rollback_transaction(database);
cleanup:
  sqlite3_finalize(statement);
  if (job) {
    mesh_mgmt_crypto_wipe(job, store->config.max_job_bytes);
    free(job);
  }
  mesh_mgmt_crypto_wipe(request_digest, sizeof(request_digest));
  mesh_mgmt_crypto_wipe(document_digest, sizeof(document_digest));
  return result;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_cancel_v1(mesh_product_controller_store_v1_t *store,
                                        const mesh_product_store_cancel_v1_t *cancel,
                                        mesh_product_operation_view_v1_t *out_operation) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_operation_view_v1_t current;
  uint8_t request_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t count;
  uint64_t cursor;
  int step;
  char event[512];
  int event_size;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;

  if (out_operation)
    memset(out_operation, 0, sizeof(*out_operation));
  if (!store || !store->initialized || !cancel || !identifier_valid(cancel->mesh) ||
      !request_id_valid(cancel->request_id) || !identifier_valid(cancel->operation_id) ||
      !certificate_valid(cancel->actor_certificate_sha256) || cancel->created_at_ms == 0u ||
      cancel->created_at_ms > (uint64_t)INT64_MAX || !out_operation ||
      !cancel_digest(cancel, request_digest))
    return MESH_PRODUCT_STORE_INVALID_ARG;

  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    goto cleanup;
  if (!prepare(database,
               "SELECT operation_id,request_digest FROM operation_cancellations "
               "WHERE mesh=?1 AND request_id=?2;",
               &statement) ||
      !bind_text(statement, 1, cancel->mesh) || !bind_text(statement, 2, cancel->request_id))
    goto rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW) {
    const unsigned char *operation_id = sqlite3_column_text(statement, 0);
    const void *digest = sqlite3_column_blob(statement, 1);
    int digest_size = sqlite3_column_bytes(statement, 1);
    int equal = operation_id && strcmp((const char *)operation_id, cancel->operation_id) == 0 &&
                digest && digest_size == MESH_CONTROL_DIGEST_SIZE &&
                mesh_mgmt_crypto_equal_32((const uint8_t *)digest, request_digest);
    sqlite3_finalize(statement);
    statement = NULL;
    if (!equal) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback;
    }
    result = get_operation(database, cancel->mesh, cancel->operation_id, 0, out_operation);
    if (result == MESH_PRODUCT_STORE_OK)
      out_operation->replayed = 1u;
    goto rollback;
  }
  if (step != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;

  result = get_operation(database, cancel->mesh, cancel->operation_id, 0, &current);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  if (current.state != MESH_CONTROL_OPERATION_ACCEPTED || current.terminal ||
      current.cancel_requested || cancel->created_at_ms < current.updated_at_ms) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (current.cursor == UINT64_MAX || current.cursor >= (uint64_t)INT64_MAX ||
      !count_rows(database, "operation_cancellations", &count) ||
      count >= store->config.max_operations || !count_rows(database, "operation_events", &count) ||
      count >= store->config.max_events || !count_rows(database, "audit_log", &count) ||
      count >= store->config.max_audit_entries) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto rollback;
  }
  if (!prepare(database,
               "SELECT state FROM intent_jobs WHERE mesh=?1 AND operation_id=?2 "
               "ORDER BY job_id DESC LIMIT 1;",
               &statement) ||
      !bind_text(statement, 1, cancel->mesh) || !bind_text(statement, 2, cancel->operation_id))
    goto rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW && sqlite3_column_int(statement, 0) != MESH_PRODUCT_STORE_JOB_PENDING_V1) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (step != SQLITE_ROW) {
    result = step == SQLITE_DONE ? MESH_PRODUCT_STORE_CORRUPT : MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;

  cursor = current.cursor + 1u;
  if (!prepare(database,
               "UPDATE operations SET state=?1,cursor=?2,updated_at_ms=?3,"
               "cancel_requested=1,terminal=1 WHERE mesh=?4 AND operation_id=?5;",
               &statement) ||
      sqlite3_bind_int(statement, 1, MESH_CONTROL_OPERATION_INTERRUPTED) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)cursor) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)cancel->created_at_ms) != SQLITE_OK ||
      !bind_text(statement, 4, cancel->mesh) || !bind_text(statement, 5, cancel->operation_id) ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "UPDATE intent_jobs SET state=3,payload=NULL,lease_expires_at_ms=0,"
               "completed_at_ms=?1 WHERE mesh=?2 AND operation_id=?3 AND state=1;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)cancel->created_at_ms) != SQLITE_OK ||
      !bind_text(statement, 2, cancel->mesh) || !bind_text(statement, 3, cancel->operation_id) ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO operation_cancellations(mesh,request_id,operation_id,"
               "request_digest,created_at_ms) VALUES(?1,?2,?3,?4,?5);",
               &statement) ||
      !bind_text(statement, 1, cancel->mesh) || !bind_text(statement, 2, cancel->request_id) ||
      !bind_text(statement, 3, cancel->operation_id) ||
      !bind_blob(statement, 4, request_digest, sizeof(request_digest)) ||
      sqlite3_bind_int64(statement, 5, (sqlite3_int64)cancel->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto constraint;
  sqlite3_finalize(statement);
  statement = NULL;
  event_size = snprintf(event, sizeof(event),
                        "{\"cancel_requested\":true,\"cursor\":%llu,\"operation_id\":\"%s\","
                        "\"state\":\"interrupted\"}",
                        (unsigned long long)cursor, cancel->operation_id);
  if (event_size <= 0 || (size_t)event_size >= sizeof(event) ||
      (size_t)event_size > store->config.max_event_bytes) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto rollback;
  }
  if (!prepare(database,
               "INSERT INTO operation_events(mesh,operation_id,cursor,event_json,terminal,"
               "created_at_ms) VALUES(?1,?2,?3,?4,1,?5);",
               &statement) ||
      !bind_text(statement, 1, cancel->mesh) || !bind_text(statement, 2, cancel->operation_id) ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)cursor) != SQLITE_OK ||
      !bind_text(statement, 4, event) ||
      sqlite3_bind_int64(statement, 5, (sqlite3_int64)cancel->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO audit_log(mesh,operation_id,request_id,actor,action,resource_id,"
               "generation,request_digest,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
               &statement) ||
      !bind_text(statement, 1, cancel->mesh) || !bind_text(statement, 2, cancel->operation_id) ||
      !bind_text(statement, 3, cancel->request_id) ||
      !bind_text(statement, 4, cancel->actor_certificate_sha256) ||
      sqlite3_bind_int(statement, 5, MESH_PRODUCT_STORE_AUDIT_CANCEL_V1) != SQLITE_OK ||
      !bind_text(statement, 6, current.resource_id) ||
      sqlite3_bind_int64(statement, 7, (sqlite3_int64)current.generation) != SQLITE_OK ||
      !bind_blob(statement, 8, request_digest, sizeof(request_digest)) ||
      sqlite3_bind_int64(statement, 9, (sqlite3_int64)cancel->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    goto cleanup;
  result = get_operation(database, cancel->mesh, cancel->operation_id, 0, out_operation);
  goto cleanup;

constraint: {
  int extended = sqlite3_extended_errcode(database);
  result = (extended == SQLITE_CONSTRAINT_UNIQUE ||
            extended == SQLITE_CONSTRAINT_PRIMARYKEY)
               ? MESH_PRODUCT_STORE_CONFLICT
               : MESH_PRODUCT_STORE_IO;
}
rollback:
  sqlite3_finalize(statement);
  statement = NULL;
  rollback_transaction(database);
cleanup:
  sqlite3_finalize(statement);
  mesh_mgmt_crypto_wipe(request_digest, sizeof(request_digest));
  return result;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_get_operation_v1(mesh_product_controller_store_v1_t *store,
                                               const char *mesh, const char *operation_id,
                                               mesh_product_operation_view_v1_t *out_operation) {
  if (!store || !store->initialized || !identifier_valid(mesh) || !identifier_valid(operation_id) ||
      !out_operation)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  return get_operation(store_db(store), mesh, operation_id, 0, out_operation);
}

mesh_product_store_result_v1_t
mesh_product_controller_store_get_request_v1(mesh_product_controller_store_v1_t *store,
                                             const char *mesh, const char *request_id,
                                             mesh_product_operation_view_v1_t *out_operation) {
  if (!store || !store->initialized || !identifier_valid(mesh) || !request_id_valid(request_id) ||
      !out_operation)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  {
    mesh_product_store_result_v1_t result =
        get_operation(store_db(store), mesh, request_id, 1, out_operation);
    sqlite3_stmt *statement = NULL;
    const unsigned char *operation_id;
    if (result != MESH_PRODUCT_STORE_NOT_FOUND)
      return result;
    if (!prepare(store_db(store),
                 "SELECT operation_id FROM operation_cancellations "
                 "WHERE mesh=?1 AND request_id=?2;",
                 &statement) ||
        !bind_text(statement, 1, mesh) || !bind_text(statement, 2, request_id)) {
      sqlite3_finalize(statement);
      return MESH_PRODUCT_STORE_IO;
    }
    {
      int step = sqlite3_step(statement);
      if (step != SQLITE_ROW) {
        sqlite3_finalize(statement);
        return step == SQLITE_DONE ? MESH_PRODUCT_STORE_NOT_FOUND : MESH_PRODUCT_STORE_IO;
      }
    }
    operation_id = sqlite3_column_text(statement, 0);
    if (!operation_id) {
      sqlite3_finalize(statement);
      return MESH_PRODUCT_STORE_CORRUPT;
    }
    result = get_operation(store_db(store), mesh, (const char *)operation_id, 0, out_operation);
    sqlite3_finalize(statement);
    return result;
  }
}

mesh_product_store_result_v1_t mesh_product_controller_store_list_operations_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, uint32_t limit,
    mesh_product_operation_view_v1_t *operations, size_t operation_capacity, size_t *out_count) {
  static const char SQL[] =
      "SELECT mesh,operation_id,request_id,resource_id,target_node_id,kind,action,"
      "state,generation,sequence,cursor,created_at_ms,updated_at_ms,"
      "cancel_requested,terminal FROM operations WHERE mesh=?1 "
      "ORDER BY created_at_ms DESC,operation_id ASC LIMIT ?2;";
  sqlite3_stmt *statement = NULL;
  size_t count = 0u;
  int step;
  if (out_count)
    *out_count = 0u;
  if (!store || !store->initialized || !identifier_valid(mesh) || limit == 0u ||
      limit > (uint32_t)INT_MAX || (size_t)limit > SIZE_MAX / sizeof(*operations) ||
      (size_t)limit > store->config.max_operations || !operations ||
      operation_capacity < (size_t)limit || !out_count)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  memset(operations, 0, (size_t)limit * sizeof(*operations));
  if (!prepare(store_db(store), SQL, &statement) || !bind_text(statement, 1, mesh) ||
      sqlite3_bind_int(statement, 2, (int)limit) != SQLITE_OK)
    goto io;
  while ((step = sqlite3_step(statement)) == SQLITE_ROW) {
    if (count >= operation_capacity || !operation_from_row(statement, &operations[count])) {
      sqlite3_finalize(statement);
      memset(operations, 0, (size_t)limit * sizeof(*operations));
      return count >= operation_capacity ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                                         : MESH_PRODUCT_STORE_CORRUPT;
    }
    ++count;
  }
  if (step != SQLITE_DONE)
    goto io;
  sqlite3_finalize(statement);
  *out_count = count;
  return MESH_PRODUCT_STORE_OK;
io:
  sqlite3_finalize(statement);
  memset(operations, 0, (size_t)limit * sizeof(*operations));
  return MESH_PRODUCT_STORE_IO;
}

mesh_product_store_result_v1_t mesh_product_controller_store_get_resource_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    mesh_control_resource_kind_v1_t resource_kind, const char *resource_id, uint8_t *document,
    size_t document_capacity, mesh_product_resource_view_v1_t *out_resource) {
  static const char SQL[] =
      "SELECT mesh,resource_id,kind,resource_digest,target_node_id,generation,"
      "updated_at_ms,deleted,document FROM resources "
      "WHERE mesh=?1 AND kind=?2 AND resource_id=?3;";
  sqlite3_stmt *statement = NULL;
  const void *digest;
  const void *target;
  const void *stored_document;
  int digest_size;
  int target_size;
  int stored_size;
  int kind;
  int deleted;
  sqlite3_int64 generation;
  sqlite3_int64 updated_at_ms;
  int step;
  if (out_resource)
    memset(out_resource, 0, sizeof(*out_resource));
  if (!store || !store->initialized || !identifier_valid(mesh) ||
      resource_kind < MESH_CONTROL_RESOURCE_NODE ||
      resource_kind > MESH_CONTROL_RESOURCE_DEPLOYMENT || !identifier_valid(resource_id) ||
      !document || document_capacity == 0u || !out_resource)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (!prepare(store_db(store), SQL, &statement) || !bind_text(statement, 1, mesh) ||
      sqlite3_bind_int(statement, 2, (int)resource_kind) != SQLITE_OK ||
      !bind_text(statement, 3, resource_id))
    goto io;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_NOT_FOUND;
  }
  if (step != SQLITE_ROW)
    goto io;
  digest = sqlite3_column_blob(statement, 3);
  digest_size = sqlite3_column_bytes(statement, 3);
  target = sqlite3_column_blob(statement, 4);
  target_size = sqlite3_column_bytes(statement, 4);
  kind = sqlite3_column_int(statement, 2);
  generation = sqlite3_column_int64(statement, 5);
  updated_at_ms = sqlite3_column_int64(statement, 6);
  deleted = sqlite3_column_int(statement, 7);
  stored_document = sqlite3_column_blob(statement, 8);
  stored_size = sqlite3_column_bytes(statement, 8);
  if (!copy_column_text(statement, 0, out_resource->mesh, sizeof(out_resource->mesh)) ||
      !copy_column_text(statement, 1, out_resource->resource_id,
                        sizeof(out_resource->resource_id)) ||
      kind != (int)resource_kind || !digest || digest_size != MESH_CONTROL_DIGEST_SIZE || !target ||
      target_size != MESH_CONTROL_NODE_ID_SIZE || generation <= 0 || updated_at_ms <= 0 ||
      deleted < 0 || deleted > 1 || stored_size < 0 ||
      (deleted ? stored_size != 0 : (!stored_document || stored_size == 0))) {
    sqlite3_finalize(statement);
    memset(out_resource, 0, sizeof(*out_resource));
    return MESH_PRODUCT_STORE_CORRUPT;
  }
  out_resource->resource_kind = resource_kind;
  memcpy(out_resource->resource_digest, digest, sizeof(out_resource->resource_digest));
  memcpy(out_resource->target_node_id, target, sizeof(out_resource->target_node_id));
  out_resource->generation = (uint64_t)generation;
  out_resource->updated_at_ms = (uint64_t)updated_at_ms;
  out_resource->deleted = (uint8_t)deleted;
  out_resource->document_size = (size_t)stored_size;
  if ((size_t)stored_size > document_capacity) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
  }
  if (stored_size > 0)
    memcpy(document, stored_document, (size_t)stored_size);
  sqlite3_finalize(statement);
  return MESH_PRODUCT_STORE_OK;
io:
  sqlite3_finalize(statement);
  memset(out_resource, 0, sizeof(*out_resource));
  return MESH_PRODUCT_STORE_IO;
}

mesh_product_store_result_v1_t mesh_product_controller_store_list_resources_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    mesh_control_resource_kind_v1_t resource_kind, uint32_t limit,
    mesh_product_resource_view_v1_t *resources, size_t resource_capacity, size_t *out_count) {
  static const char SQL[] =
      "SELECT mesh,resource_id,kind,resource_digest,target_node_id,generation,"
      "updated_at_ms,deleted,length(document) FROM resources "
      "WHERE mesh=?1 AND kind=?2 ORDER BY resource_id ASC LIMIT ?3;";
  sqlite3_stmt *statement = NULL;
  size_t count = 0u;
  int step;
  if (out_count)
    *out_count = 0u;
  if (!store || !store->initialized || !identifier_valid(mesh) ||
      resource_kind < MESH_CONTROL_RESOURCE_NODE ||
      resource_kind > MESH_CONTROL_RESOURCE_DEPLOYMENT || limit == 0u || !resources ||
      resource_capacity < (size_t)limit || !out_count || limit > (uint32_t)INT_MAX)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  memset(resources, 0, resource_capacity * sizeof(*resources));
  if (!prepare(store_db(store), SQL, &statement) || !bind_text(statement, 1, mesh) ||
      sqlite3_bind_int(statement, 2, (int)resource_kind) != SQLITE_OK ||
      sqlite3_bind_int(statement, 3, (int)limit) != SQLITE_OK)
    goto io;
  while ((step = sqlite3_step(statement)) == SQLITE_ROW) {
    mesh_product_resource_view_v1_t *view;
    const void *digest;
    const void *target;
    int digest_size;
    int target_size;
    int kind;
    int deleted;
    sqlite3_int64 generation;
    sqlite3_int64 updated_at_ms;
    sqlite3_int64 document_size;
    if (count >= resource_capacity)
      goto corrupt;
    view = &resources[count];
    digest = sqlite3_column_blob(statement, 3);
    digest_size = sqlite3_column_bytes(statement, 3);
    target = sqlite3_column_blob(statement, 4);
    target_size = sqlite3_column_bytes(statement, 4);
    kind = sqlite3_column_int(statement, 2);
    generation = sqlite3_column_int64(statement, 5);
    updated_at_ms = sqlite3_column_int64(statement, 6);
    deleted = sqlite3_column_int(statement, 7);
    document_size = sqlite3_column_int64(statement, 8);
    if (!copy_column_text(statement, 0, view->mesh, sizeof(view->mesh)) ||
        !copy_column_text(statement, 1, view->resource_id, sizeof(view->resource_id)) ||
        kind != (int)resource_kind || !digest || digest_size != MESH_CONTROL_DIGEST_SIZE ||
        !target || target_size != MESH_CONTROL_NODE_ID_SIZE || generation <= 0 ||
        updated_at_ms <= 0 || deleted < 0 || deleted > 1 || document_size < 0 ||
        (deleted ? document_size != 0 : document_size == 0))
      goto corrupt;
    view->resource_kind = resource_kind;
    memcpy(view->resource_digest, digest, sizeof(view->resource_digest));
    memcpy(view->target_node_id, target, sizeof(view->target_node_id));
    view->generation = (uint64_t)generation;
    view->updated_at_ms = (uint64_t)updated_at_ms;
    view->deleted = (uint8_t)deleted;
    view->document_size = (size_t)document_size;
    ++count;
  }
  if (step != SQLITE_DONE)
    goto io;
  sqlite3_finalize(statement);
  *out_count = count;
  return MESH_PRODUCT_STORE_OK;

corrupt:
  sqlite3_finalize(statement);
  memset(resources, 0, resource_capacity * sizeof(*resources));
  return MESH_PRODUCT_STORE_CORRUPT;
io:
  sqlite3_finalize(statement);
  memset(resources, 0, resource_capacity * sizeof(*resources));
  return MESH_PRODUCT_STORE_IO;
}

mesh_product_store_result_v1_t mesh_product_controller_store_append_event_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, const char *operation_id,
    mesh_control_operation_state_v1_t state, const char *event_json, size_t event_json_size,
    uint64_t created_at_ms, mesh_product_operation_view_v1_t *out_operation) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  json_value_t *json = NULL;
  mesh_product_operation_view_v1_t current;
  mesh_product_store_result_v1_t result;
  uint64_t cursor;
  size_t count;
  int terminal;
  if (out_operation)
    memset(out_operation, 0, sizeof(*out_operation));
  if (!store || !store->initialized || !identifier_valid(mesh) || !identifier_valid(operation_id) ||
      !event_json || event_json_size == 0u || event_json_size > store->config.max_event_bytes ||
      created_at_ms == 0u || created_at_ms > (uint64_t)INT64_MAX || !out_operation ||
      memchr(event_json, '\r', event_json_size) || memchr(event_json, '\n', event_json_size))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  json = json_parse(event_json, event_json_size);
  if (!json)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  json_free(json);
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = get_operation(database, mesh, operation_id, 0, &current);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  if (created_at_ms < current.updated_at_ms ||
      !mesh_control_operation_transition_allowed_v1(current.state, state)) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (current.cursor == UINT64_MAX || current.cursor >= (uint64_t)INT64_MAX ||
      !count_rows(database, "operation_events", &count) || count >= store->config.max_events ||
      !count_rows(database, "audit_log", &count) || count >= store->config.max_audit_entries) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto rollback;
  }
  cursor = current.cursor + 1u;
  terminal = mesh_control_operation_state_is_terminal_v1(state);
  if (!prepare(database,
               "UPDATE operations SET state=?1,cursor=?2,updated_at_ms=?3,terminal=?4 "
               "WHERE mesh=?5 AND operation_id=?6;",
               &statement) ||
      sqlite3_bind_int(statement, 1, (int)state) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)cursor) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)created_at_ms) != SQLITE_OK ||
      sqlite3_bind_int(statement, 4, terminal) != SQLITE_OK || !bind_text(statement, 5, mesh) ||
      !bind_text(statement, 6, operation_id) || sqlite3_step(statement) != SQLITE_DONE ||
      sqlite3_changes(database) != 1)
    goto io_rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO operation_events(mesh,operation_id,cursor,event_json,terminal,"
               "created_at_ms) VALUES(?1,?2,?3,?4,?5,?6);",
               &statement) ||
      !bind_text(statement, 1, mesh) || !bind_text(statement, 2, operation_id) ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)cursor) != SQLITE_OK ||
      sqlite3_bind_text(statement, 4, event_json, (int)event_json_size, SQLITE_TRANSIENT) !=
          SQLITE_OK ||
      sqlite3_bind_int(statement, 5, terminal) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 6, (sqlite3_int64)created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE)
    goto io_rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO audit_log(mesh,operation_id,request_id,actor,action,resource_id,"
               "generation,request_digest,created_at_ms) "
               "SELECT mesh,operation_id,request_id,'system',action,resource_id,generation,"
               "request_digest,?1 FROM operations WHERE mesh=?2 AND operation_id=?3;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)created_at_ms) != SQLITE_OK ||
      !bind_text(statement, 2, mesh) || !bind_text(statement, 3, operation_id) ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
    goto io_rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  return get_operation(database, mesh, operation_id, 0, out_operation);

io_rollback:
  result = MESH_PRODUCT_STORE_IO;
rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_watch_event_v1(
    mesh_product_controller_store_v1_t *store, const char *mesh, const char *operation_id,
    uint64_t after_cursor, char *output, size_t output_capacity, size_t *out_size,
    uint64_t *out_cursor, uint8_t *out_terminal) {
  sqlite3_stmt *statement = NULL;
  mesh_product_operation_view_v1_t operation;
  const void *json;
  int json_size;
  sqlite3_int64 stored_cursor;
  int stored_terminal;
  mesh_product_store_result_v1_t result;
  if (out_size)
    *out_size = 0u;
  if (out_cursor)
    *out_cursor = after_cursor;
  if (out_terminal)
    *out_terminal = 0u;
  if (!store || !store->initialized || !identifier_valid(mesh) || !identifier_valid(operation_id) ||
      !output || output_capacity == 0u || !out_size || !out_cursor || !out_terminal ||
      after_cursor >= (uint64_t)INT64_MAX)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = get_operation(store_db(store), mesh, operation_id, 0, &operation);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  if (!prepare(store_db(store),
               "SELECT cursor,event_json,terminal FROM operation_events "
               "WHERE mesh=?1 AND operation_id=?2 AND cursor>?3 ORDER BY cursor LIMIT 1;",
               &statement) ||
      !bind_text(statement, 1, mesh) || !bind_text(statement, 2, operation_id) ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)after_cursor) != SQLITE_OK)
    goto io;
  switch (sqlite3_step(statement)) {
  case SQLITE_DONE:
    result = MESH_PRODUCT_STORE_NO_EVENT;
    break;
  case SQLITE_ROW:
    json = sqlite3_column_text(statement, 1);
    json_size = sqlite3_column_bytes(statement, 1);
    *out_size = json_size > 0 ? (size_t)json_size : 0u;
    if (!json || json_size <= 0 || (size_t)json_size > output_capacity ||
        (size_t)json_size > store->config.max_event_bytes) {
      result = (size_t)(json_size > 0 ? json_size : 0) > output_capacity
                   ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                   : MESH_PRODUCT_STORE_CORRUPT;
      break;
    }
    stored_cursor = sqlite3_column_int64(statement, 0);
    stored_terminal = sqlite3_column_int(statement, 2);
    if (stored_cursor <= 0 || (uint64_t)stored_cursor <= after_cursor || stored_terminal < 0 ||
        stored_terminal > 1) {
      result = MESH_PRODUCT_STORE_CORRUPT;
      break;
    }
    memcpy(output, json, (size_t)json_size);
    *out_cursor = (uint64_t)stored_cursor;
    *out_terminal = (uint8_t)stored_terminal;
    result = MESH_PRODUCT_STORE_OK;
    break;
  default:
  io:
    result = MESH_PRODUCT_STORE_IO;
    break;
  }
  sqlite3_finalize(statement);
  if (result != MESH_PRODUCT_STORE_OK && result != MESH_PRODUCT_STORE_NO_EVENT)
    memset(output, 0, output_capacity);
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_claim_job_v1(
    mesh_product_controller_store_v1_t *store, uint64_t now_ms, uint64_t lease_ms, uint8_t *payload,
    size_t payload_capacity, mesh_product_job_view_v1_t *out_job) {
  sqlite3_stmt *statement = NULL;
  sqlite3 *database = store_db(store);
  const void *stored_payload;
  int stored_size;
  uint64_t lease_generation;
  sqlite3_int64 stored_job_id;
  sqlite3_int64 stored_sequence;
  sqlite3_int64 stored_lease_generation;
  mesh_product_store_result_v1_t result;
  int step;
  if (out_job)
    memset(out_job, 0, sizeof(*out_job));
  if (!store || !store->initialized || now_ms == 0u || lease_ms == 0u ||
      lease_ms > store->config.max_job_lease_ms || now_ms > UINT64_MAX - lease_ms ||
      now_ms > (uint64_t)INT64_MAX || lease_ms > (uint64_t)INT64_MAX ||
      now_ms + lease_ms > (uint64_t)INT64_MAX || !payload || payload_capacity == 0u || !out_job)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  if (!prepare(database,
               "SELECT job_id,mesh,operation_id,target_node_id,sequence,payload,"
               "lease_generation FROM intent_jobs WHERE "
               "(state=?1 AND lease_expires_at_ms<=?3) OR "
               "(state=?2 AND lease_expires_at_ms<=?3) "
               "ORDER BY lease_expires_at_ms ASC,job_id ASC LIMIT 1;",
               &statement) ||
      sqlite3_bind_int(statement, 1, MESH_PRODUCT_STORE_JOB_PENDING_V1) != SQLITE_OK ||
      sqlite3_bind_int(statement, 2, MESH_PRODUCT_STORE_JOB_CLAIMED_V1) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)now_ms) != SQLITE_OK)
    goto io_rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto rollback;
  }
  if (step != SQLITE_ROW)
    goto io_rollback;
  stored_job_id = sqlite3_column_int64(statement, 0);
  if (!copy_column_text(statement, 1, out_job->mesh, sizeof(out_job->mesh)) ||
      !copy_column_text(statement, 2, out_job->operation_id, sizeof(out_job->operation_id)) ||
      sqlite3_column_bytes(statement, 3) != MESH_CONTROL_NODE_ID_SIZE)
    goto corrupt_rollback;
  memcpy(out_job->target_node_id, sqlite3_column_blob(statement, 3), MESH_CONTROL_NODE_ID_SIZE);
  stored_sequence = sqlite3_column_int64(statement, 4);
  stored_payload = sqlite3_column_blob(statement, 5);
  stored_size = sqlite3_column_bytes(statement, 5);
  out_job->payload_size = stored_size > 0 ? (size_t)stored_size : 0u;
  stored_lease_generation = sqlite3_column_int64(statement, 6);
  if (!stored_payload || stored_size <= 0 || stored_job_id <= 0 || stored_sequence <= 0 ||
      stored_lease_generation < 0 || stored_lease_generation >= INT64_MAX)
    goto corrupt_rollback;
  out_job->job_id = (uint64_t)stored_job_id;
  out_job->sequence = (uint64_t)stored_sequence;
  lease_generation = (uint64_t)stored_lease_generation;
  if ((size_t)stored_size > payload_capacity) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto rollback;
  }
  memcpy(payload, stored_payload, (size_t)stored_size);
  sqlite3_finalize(statement);
  statement = NULL;
  out_job->lease_generation = lease_generation + 1u;
  out_job->lease_expires_at_ms = now_ms + lease_ms;
  if (!prepare(database,
               "UPDATE intent_jobs SET state=?1,lease_generation=?2,lease_expires_at_ms=?3 "
               "WHERE job_id=?4;",
               &statement) ||
      sqlite3_bind_int(statement, 1, MESH_PRODUCT_STORE_JOB_CLAIMED_V1) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)out_job->lease_generation) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)out_job->lease_expires_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 4, (sqlite3_int64)out_job->job_id) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
    goto io_rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    memset(payload, 0, payload_capacity);
  return result;

corrupt_rollback:
  result = MESH_PRODUCT_STORE_CORRUPT;
  goto rollback;
io_rollback:
  result = MESH_PRODUCT_STORE_IO;
rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(payload, 0, payload_capacity);
  return result;
}

static mesh_product_store_result_v1_t finish_job(mesh_product_controller_store_v1_t *store,
                                                 uint64_t job_id, uint64_t lease_generation,
                                                 uint64_t timestamp_ms, int complete) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_store_result_v1_t result;
  const char *sql = complete
                        ? "UPDATE intent_jobs SET state=3,payload=NULL,lease_expires_at_ms=0,"
                          "completed_at_ms=?1 WHERE job_id=?2 AND state=2 AND lease_generation=?3 "
                          "AND lease_expires_at_ms>=?1;"
                        : "UPDATE intent_jobs SET state=1,lease_expires_at_ms=?1 WHERE job_id=?2 "
                          "AND state=2 AND lease_generation=?3;";
  if (!store || !store->initialized || job_id == 0u || lease_generation == 0u ||
      job_id > (uint64_t)INT64_MAX || lease_generation > (uint64_t)INT64_MAX ||
      timestamp_ms > (uint64_t)INT64_MAX || (complete && timestamp_ms == 0u))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  if (!prepare(database, sql, &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)timestamp_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)job_id) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)lease_generation) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  if (sqlite3_changes(database) != 1) {
    result = MESH_PRODUCT_STORE_FENCED;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  return commit_transaction(database);
rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  return result;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_release_job_after_v1(mesh_product_controller_store_v1_t *store,
                                                   uint64_t job_id, uint64_t lease_generation,
                                                   uint64_t not_before_ms) {
  return finish_job(store, job_id, lease_generation, not_before_ms, 0);
}

mesh_product_store_result_v1_t
mesh_product_controller_store_complete_job_v1(mesh_product_controller_store_v1_t *store,
                                              uint64_t job_id, uint64_t lease_generation,
                                              uint64_t completed_at_ms) {
  return finish_job(store, job_id, lease_generation, completed_at_ms, 1);
}

mesh_product_store_result_v1_t mesh_product_controller_store_renew_job_v1(
    mesh_product_controller_store_v1_t *store, uint64_t job_id, uint64_t lease_generation,
    uint64_t now_ms, uint64_t lease_ms, uint64_t *out_lease_expires_at_ms) {
  sqlite3_stmt *statement = NULL;
  uint64_t expires_at_ms;
  if (out_lease_expires_at_ms)
    *out_lease_expires_at_ms = 0u;
  if (!store || !store->initialized || job_id == 0u || lease_generation == 0u || now_ms == 0u ||
      lease_ms == 0u || lease_ms > store->config.max_job_lease_ms || job_id > (uint64_t)INT64_MAX ||
      lease_generation > (uint64_t)INT64_MAX || now_ms > (uint64_t)INT64_MAX ||
      now_ms > UINT64_MAX - lease_ms || now_ms + lease_ms > (uint64_t)INT64_MAX ||
      !out_lease_expires_at_ms)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  expires_at_ms = now_ms + lease_ms;
  if (!prepare(store_db(store),
               "UPDATE intent_jobs SET lease_expires_at_ms=?1 WHERE job_id=?2 "
               "AND state=2 AND lease_generation=?3 AND lease_expires_at_ms>=?4;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)expires_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)job_id) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)lease_generation) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 4, (sqlite3_int64)now_ms) != SQLITE_OK) {
    int rc = sqlite3_errcode(store_db(store));
    sqlite3_finalize(statement);
    return (rc == SQLITE_BUSY || rc == SQLITE_LOCKED)
               ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
               : MESH_PRODUCT_STORE_IO;
  }
  {
    int step = sqlite3_step(statement);
    if (step != SQLITE_DONE) {
      sqlite3_finalize(statement);
      return (step == SQLITE_BUSY || step == SQLITE_LOCKED)
                 ? MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED
                 : MESH_PRODUCT_STORE_IO;
    }
  }
  if (sqlite3_changes(store_db(store)) != 1) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_FENCED;
  }
  sqlite3_finalize(statement);
  *out_lease_expires_at_ms = expires_at_ms;
  return MESH_PRODUCT_STORE_OK;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_release_job_v1(mesh_product_controller_store_v1_t *store,
                                             uint64_t job_id, uint64_t lease_generation) {
  return finish_job(store, job_id, lease_generation, 0u, 0);
}

mesh_product_store_result_v1_t mesh_product_controller_store_prepare_delivery_v2(
    mesh_product_controller_store_v1_t *store,
    const mesh_product_store_prepare_delivery_v2_t *delivery,
    mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_intent_job_v1_t job;
  mesh_product_delivery_view_v2_t existing;
  uint8_t frame_digest[MESH_CONTROL_DIGEST_SIZE];
  const void *job_payload;
  int job_payload_size;
  const void *target;
  int target_size;
  uint8_t target_node_id[MESH_CONTROL_NODE_ID_SIZE];
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  sqlite3_int64 stored_sequence;
  sqlite3_int64 stored_lease_generation;
  sqlite3_int64 stored_lease_expires_at_ms;
  sqlite3_int64 operation_generation;
  sqlite3_int64 operation_sequence;
  sqlite3_int64 max_attempt;
  sqlite3_int64 active_deliveries;
  int job_state;
  int operation_kind;
  int operation_action;
  int operation_state;
  int operation_terminal;
  size_t count;
  size_t prepared_bytes;
  int step;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (!store || !store->initialized || !delivery || !out_delivery || delivery->job_id == 0u ||
      delivery->job_id > (uint64_t)INT64_MAX || delivery->lease_generation == 0u ||
      delivery->lease_generation > (uint64_t)INT64_MAX ||
      !bytes_nonzero(delivery->message_id, sizeof(delivery->message_id)) ||
      !bytes_nonzero(delivery->resource_digest, sizeof(delivery->resource_digest)) ||
      !delivery->signed_frame || delivery->signed_frame_size == 0u ||
      delivery->signed_frame_size > MESH_CONTROL_MAX_FRAME_SIZE_V1 ||
      delivery->issued_at_ms == 0u || delivery->expires_at_ms <= delivery->issued_at_ms ||
      delivery->created_at_ms < delivery->issued_at_ms ||
      delivery->created_at_ms >= delivery->expires_at_ms ||
      delivery->expires_at_ms > (uint64_t)INT64_MAX ||
      delivery->created_at_ms > (uint64_t)INT64_MAX ||
      !sha256_bytes(delivery->signed_frame, delivery->signed_frame_size, frame_digest))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, delivery->message_id, &existing);
  if (result == MESH_PRODUCT_STORE_OK) {
    int identical =
        existing.state == MESH_PRODUCT_DELIVERY_PREPARED_V2 &&
        existing.job_id == delivery->job_id && existing.issued_at_ms == delivery->issued_at_ms &&
        existing.expires_at_ms == delivery->expires_at_ms &&
        existing.created_at_ms == delivery->created_at_ms &&
        existing.signed_frame_size == delivery->signed_frame_size &&
        memcmp(existing.resource_digest, delivery->resource_digest, MESH_CONTROL_DIGEST_SIZE) ==
            0 &&
        memcmp(existing.signed_frame_digest, frame_digest, MESH_CONTROL_DIGEST_SIZE) == 0;
    rollback_transaction(database);
    if (!identical)
      return MESH_PRODUCT_STORE_CONFLICT;
    *out_delivery = existing;
    return MESH_PRODUCT_STORE_OK;
  }
  if (result != MESH_PRODUCT_STORE_NOT_FOUND)
    goto rollback;
  result = MESH_PRODUCT_STORE_IO;
  if (!count_rows(database, "operation_deliveries", &count) ||
      !sum_prepared_frame_bytes(database, &prepared_bytes))
    goto rollback;
  if (count >= store->config.max_deliveries ||
      delivery->signed_frame_size > store->config.max_prepared_delivery_bytes ||
      prepared_bytes > store->config.max_prepared_delivery_bytes - delivery->signed_frame_size) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto rollback;
  }
  if (!prepare(database,
               "SELECT j.mesh,j.operation_id,j.target_node_id,j.sequence,j.payload,j.state,"
               "j.lease_generation,j.lease_expires_at_ms,o.request_id,o.kind,o.action,"
               "o.generation,o.sequence,o.state,o.terminal FROM intent_jobs j JOIN operations o "
               "ON o.mesh=j.mesh AND o.operation_id=j.operation_id WHERE j.job_id=?1;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)delivery->job_id) != SQLITE_OK)
    goto rollback;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto rollback;
  }
  if (step != SQLITE_ROW || !copy_column_text(statement, 0, mesh, sizeof(mesh)) ||
      !copy_column_text(statement, 1, operation_id, sizeof(operation_id)) ||
      !copy_column_text(statement, 8, request_id, sizeof(request_id)))
    goto rollback;
  target = sqlite3_column_blob(statement, 2);
  target_size = sqlite3_column_bytes(statement, 2);
  stored_sequence = sqlite3_column_int64(statement, 3);
  job_payload = sqlite3_column_blob(statement, 4);
  job_payload_size = sqlite3_column_bytes(statement, 4);
  job_state = sqlite3_column_int(statement, 5);
  stored_lease_generation = sqlite3_column_int64(statement, 6);
  stored_lease_expires_at_ms = sqlite3_column_int64(statement, 7);
  operation_kind = sqlite3_column_int(statement, 9);
  operation_action = sqlite3_column_int(statement, 10);
  operation_generation = sqlite3_column_int64(statement, 11);
  operation_sequence = sqlite3_column_int64(statement, 12);
  operation_state = sqlite3_column_int(statement, 13);
  operation_terminal = sqlite3_column_int(statement, 14);
  if (!target || target_size != MESH_CONTROL_NODE_ID_SIZE || !job_payload ||
      job_payload_size <= 0 || (size_t)job_payload_size > store->config.max_job_bytes ||
      stored_sequence <= 0 || job_state != MESH_PRODUCT_STORE_JOB_CLAIMED_V1 ||
      stored_lease_generation != (sqlite3_int64)delivery->lease_generation ||
      stored_lease_expires_at_ms < (sqlite3_int64)delivery->created_at_ms ||
      operation_kind < MESH_CONTROL_RESOURCE_NODE ||
      operation_kind > MESH_CONTROL_RESOURCE_DEPLOYMENT ||
      (operation_action != MESH_CONTROL_DESIRED_APPLY &&
       operation_action != MESH_CONTROL_DESIRED_DELETE) ||
      operation_generation <= 0 || operation_sequence != stored_sequence ||
      operation_state != MESH_CONTROL_OPERATION_ACCEPTED || operation_terminal != 0 ||
      mesh_product_intent_job_decode_v1((const uint8_t *)job_payload, (size_t)job_payload_size,
                                        &job) != MESH_CONTROL_OK ||
      job.sequence != (uint64_t)stored_sequence ||
      job.generation != (uint64_t)operation_generation ||
      job.resource_kind != (uint16_t)operation_kind || job.action != operation_action ||
      memcmp(job.target_node_id, target, MESH_CONTROL_NODE_ID_SIZE) != 0 ||
      memcmp(job.resource_id, delivery->resource_digest, MESH_CONTROL_DIGEST_SIZE) != 0 ||
      !signed_frame_matches_job(delivery, &job, request_id, delivery->signed_frame,
                                delivery->signed_frame_size)) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  memcpy(target_node_id, target, sizeof(target_node_id));
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "SELECT COALESCE(MAX(attempt),0),SUM(CASE WHEN state IN (1,2,3) THEN 1 ELSE 0 END) "
               "FROM operation_deliveries WHERE mesh=?1 AND operation_id=?2;",
               &statement) ||
      !bind_text(statement, 1, mesh) || !bind_text(statement, 2, operation_id) ||
      sqlite3_step(statement) != SQLITE_ROW)
    goto rollback;
  max_attempt = sqlite3_column_int64(statement, 0);
  active_deliveries = sqlite3_column_int64(statement, 1);
  if (max_attempt < 0 || max_attempt >= INT64_MAX || active_deliveries < 0)
    goto rollback;
  if (active_deliveries != 0) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO operation_deliveries(job_id,mesh,operation_id,attempt,message_id,"
               "target_node_id,resource_digest,sequence,signed_frame,signed_frame_size,"
               "signed_frame_digest,state,issued_at_ms,expires_at_ms,created_at_ms,updated_at_ms) "
               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?15);",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)delivery->job_id) != SQLITE_OK ||
      !bind_text(statement, 2, mesh) || !bind_text(statement, 3, operation_id) ||
      sqlite3_bind_int64(statement, 4, max_attempt + 1) != SQLITE_OK ||
      !bind_blob(statement, 5, delivery->message_id, MESH_CONTROL_ID_SIZE) ||
      !bind_blob(statement, 6, target_node_id, MESH_CONTROL_NODE_ID_SIZE) ||
      !bind_blob(statement, 7, delivery->resource_digest, MESH_CONTROL_DIGEST_SIZE) ||
      sqlite3_bind_int64(statement, 8, stored_sequence) != SQLITE_OK ||
      !bind_blob(statement, 9, delivery->signed_frame, delivery->signed_frame_size) ||
      sqlite3_bind_int64(statement, 10, (sqlite3_int64)delivery->signed_frame_size) != SQLITE_OK ||
      !bind_blob(statement, 11, frame_digest, sizeof(frame_digest)) ||
      sqlite3_bind_int(statement, 12, MESH_PRODUCT_DELIVERY_PREPARED_V2) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 13, (sqlite3_int64)delivery->issued_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 14, (sqlite3_int64)delivery->expires_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 15, (sqlite3_int64)delivery->created_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
    goto rollback;
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, delivery->message_id, out_delivery);
  return result;

rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(out_delivery, 0, sizeof(*out_delivery));
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_get_delivery_frame_v2(
    mesh_product_controller_store_v1_t *store, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    uint8_t *output, size_t output_capacity, size_t *out_size,
    mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3_stmt *statement = NULL;
  sqlite3 *database = store_db(store);
  const void *frame;
  int frame_size;
  char sql[1200];
  int written;
  int step;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (out_size)
    *out_size = 0u;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (!store || !store->initialized || !message_id ||
      !bytes_nonzero(message_id, MESH_CONTROL_ID_SIZE) || !output || output_capacity == 0u ||
      !out_size || !out_delivery)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  written = snprintf(sql, sizeof(sql), "%sWHERE message_id=?1;", DELIVERY_SELECT_V2);
  if (written < 0 || (size_t)written >= sizeof(sql) || !prepare(database, sql, &statement) ||
      !bind_blob(statement, 1, message_id, MESH_CONTROL_ID_SIZE))
    goto cleanup;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto cleanup;
  }
  if (step != SQLITE_ROW || !delivery_from_row(statement, out_delivery)) {
    result = step == SQLITE_ROW ? MESH_PRODUCT_STORE_CORRUPT : MESH_PRODUCT_STORE_IO;
    goto cleanup;
  }
  if (out_delivery->state != MESH_PRODUCT_DELIVERY_PREPARED_V2) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto cleanup;
  }
  /* DELIVERY_SELECT exposes frame presence only; fetch exact bytes separately. */
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database, "SELECT signed_frame FROM operation_deliveries WHERE message_id=?1;",
               &statement) ||
      !bind_blob(statement, 1, message_id, MESH_CONTROL_ID_SIZE) ||
      sqlite3_step(statement) != SQLITE_ROW)
    goto cleanup;
  frame = sqlite3_column_blob(statement, 0);
  frame_size = sqlite3_column_bytes(statement, 0);
  if (!frame || frame_size <= 0 || (size_t)frame_size != out_delivery->signed_frame_size) {
    result = MESH_PRODUCT_STORE_CORRUPT;
    goto cleanup;
  }
  *out_size = (size_t)frame_size;
  if ((size_t)frame_size > output_capacity) {
    result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  memcpy(output, frame, (size_t)frame_size);
  result = MESH_PRODUCT_STORE_OK;
cleanup:
  sqlite3_finalize(statement);
  if (result != MESH_PRODUCT_STORE_OK && result != MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED)
    memset(out_delivery, 0, sizeof(*out_delivery));
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_get_job_delivery_frame_v2(
    mesh_product_controller_store_v1_t *store, uint64_t job_id, uint8_t *output,
    size_t output_capacity, size_t *out_size,
    mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3_stmt *statement = NULL;
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  const void *stored_message_id;
  int message_id_size;
  int step;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (out_size)
    *out_size = 0u;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (!store || !store->initialized || job_id == 0u || job_id > (uint64_t)INT64_MAX || !output ||
      output_capacity == 0u || !out_size || !out_delivery)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (!prepare(store_db(store),
               "SELECT message_id FROM operation_deliveries WHERE job_id=?1 AND state=?2;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)job_id) != SQLITE_OK ||
      sqlite3_bind_int(statement, 2, MESH_PRODUCT_DELIVERY_PREPARED_V2) != SQLITE_OK)
    goto cleanup;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto cleanup;
  }
  if (step != SQLITE_ROW) {
    result = MESH_PRODUCT_STORE_IO;
    goto cleanup;
  }
  stored_message_id = sqlite3_column_blob(statement, 0);
  message_id_size = sqlite3_column_bytes(statement, 0);
  if (!stored_message_id || message_id_size != MESH_CONTROL_ID_SIZE) {
    result = MESH_PRODUCT_STORE_CORRUPT;
    goto cleanup;
  }
  memcpy(message_id, stored_message_id, sizeof(message_id));
  if (sqlite3_step(statement) != SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_CORRUPT;
    goto cleanup;
  }
  sqlite3_finalize(statement);
  return mesh_product_controller_store_get_delivery_frame_v2(
      store, message_id, output, output_capacity, out_size, out_delivery);
cleanup:
  sqlite3_finalize(statement);
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_expire_delivery_v2(
    mesh_product_controller_store_v1_t *store,
    const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    const uint8_t signed_frame_digest[MESH_CONTROL_DIGEST_SIZE],
    uint64_t job_lease_generation, uint64_t expired_at_ms,
    mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_delivery_view_v2_t delivery;
  mesh_product_store_result_v1_t result;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (!store || !store->initialized || !message_id || !signed_frame_digest ||
      !out_delivery || !bytes_nonzero(message_id, MESH_CONTROL_ID_SIZE) ||
      !bytes_nonzero(signed_frame_digest, MESH_CONTROL_DIGEST_SIZE) ||
      job_lease_generation == 0u ||
      job_lease_generation > (uint64_t)INT64_MAX || expired_at_ms == 0u ||
      expired_at_ms > (uint64_t)INT64_MAX)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, message_id, &delivery);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  if (memcmp(delivery.signed_frame_digest, signed_frame_digest,
             MESH_CONTROL_DIGEST_SIZE) != 0 ||
      expired_at_ms < delivery.expires_at_ms) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (delivery.state == MESH_PRODUCT_DELIVERY_EXPIRED_V2) {
    rollback_transaction(database);
    *out_delivery = delivery;
    return MESH_PRODUCT_STORE_OK;
  }
  if (delivery.state != MESH_PRODUCT_DELIVERY_PREPARED_V2) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (!prepare(database,
               "UPDATE intent_jobs SET state=1,lease_expires_at_ms=0 "
               "WHERE job_id=?1 AND state=2 AND lease_generation=?2 "
               "AND lease_expires_at_ms>=?3;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)delivery.job_id) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)job_lease_generation) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)expired_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  if (sqlite3_changes(database) != 1) {
    result = MESH_PRODUCT_STORE_FENCED;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "UPDATE operation_deliveries SET state=?1,signed_frame=NULL,updated_at_ms=?2 "
               "WHERE delivery_id=?3 AND state=?4 AND signed_frame_digest=?5;",
               &statement) ||
      sqlite3_bind_int(statement, 1, MESH_PRODUCT_DELIVERY_EXPIRED_V2) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)expired_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)delivery.delivery_id) != SQLITE_OK ||
      sqlite3_bind_int(statement, 4, MESH_PRODUCT_DELIVERY_PREPARED_V2) != SQLITE_OK ||
      !bind_blob(statement, 5, signed_frame_digest, MESH_CONTROL_DIGEST_SIZE) ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
    result = MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  return delivery_by_message(database, message_id, out_delivery);

rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(out_delivery, 0, sizeof(*out_delivery));
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_mark_delivery_outbox_durable_v2(
    mesh_product_controller_store_v1_t *store, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    const uint8_t signed_frame_digest[MESH_CONTROL_DIGEST_SIZE], uint64_t job_lease_generation,
    uint64_t completed_at_ms, mesh_product_delivery_view_v2_t *out_delivery) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_delivery_view_v2_t delivery;
  mesh_product_store_result_v1_t result;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (!store || !store->initialized || !message_id || !signed_frame_digest || !out_delivery ||
      !bytes_nonzero(message_id, MESH_CONTROL_ID_SIZE) ||
      !bytes_nonzero(signed_frame_digest, MESH_CONTROL_DIGEST_SIZE) || job_lease_generation == 0u ||
      job_lease_generation > (uint64_t)INT64_MAX || completed_at_ms == 0u ||
      completed_at_ms > (uint64_t)INT64_MAX)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, message_id, &delivery);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  if (memcmp(delivery.signed_frame_digest, signed_frame_digest, MESH_CONTROL_DIGEST_SIZE) != 0) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (delivery.state == MESH_PRODUCT_DELIVERY_OUTBOX_DURABLE_V2 ||
      delivery.state == MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2) {
    rollback_transaction(database);
    *out_delivery = delivery;
    return MESH_PRODUCT_STORE_OK;
  }
  if (delivery.state != MESH_PRODUCT_DELIVERY_PREPARED_V2 ||
      completed_at_ms < delivery.created_at_ms) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (!prepare(database,
               "UPDATE intent_jobs SET state=3,payload=NULL,lease_expires_at_ms=0,"
               "completed_at_ms=?1 WHERE job_id=?2 AND state=2 AND lease_generation=?3 "
               "AND lease_expires_at_ms>=?1;",
               &statement) ||
      sqlite3_bind_int64(statement, 1, (sqlite3_int64)completed_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)delivery.job_id) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)job_lease_generation) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  if (sqlite3_changes(database) != 1) {
    result = MESH_PRODUCT_STORE_FENCED;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "UPDATE operation_deliveries SET state=?1,signed_frame=NULL,updated_at_ms=?2 "
               "WHERE delivery_id=?3 AND state=?4 AND signed_frame_digest=?5;",
               &statement) ||
      sqlite3_bind_int(statement, 1, MESH_PRODUCT_DELIVERY_OUTBOX_DURABLE_V2) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)completed_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 3, (sqlite3_int64)delivery.delivery_id) != SQLITE_OK ||
      sqlite3_bind_int(statement, 4, MESH_PRODUCT_DELIVERY_PREPARED_V2) != SQLITE_OK ||
      !bind_blob(statement, 5, signed_frame_digest, MESH_CONTROL_DIGEST_SIZE) ||
      sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
    result = MESH_PRODUCT_STORE_IO;
    goto rollback;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  return delivery_by_message(database, message_id, out_delivery);

rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(out_delivery, 0, sizeof(*out_delivery));
  return result;
}

mesh_product_store_result_v1_t
mesh_product_controller_store_apply_receipt_v2(mesh_product_controller_store_v1_t *store,
                                               const mesh_product_store_apply_receipt_v2_t *apply,
                                               mesh_product_delivery_view_v2_t *out_delivery,
                                               mesh_product_operation_view_v1_t *out_operation) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_delivery_view_v2_t delivery;
  uint8_t canonical[MESH_CONTROL_RECEIPT_SIZE_V1];
  uint8_t receipt_digest[MESH_CONTROL_DIGEST_SIZE];
  uuid_t request_uuid;
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  int operation_kind;
  int operation_action;
  int operation_state;
  int operation_terminal;
  sqlite3_int64 operation_generation;
  sqlite3_int64 operation_cursor;
  uint64_t next_cursor;
  size_t canonical_size = 0u;
  size_t event_count;
  size_t audit_count;
  char event[256];
  int event_size;
  mesh_product_store_result_v1_t result;
  if (out_delivery)
    memset(out_delivery, 0, sizeof(*out_delivery));
  if (out_operation)
    memset(out_operation, 0, sizeof(*out_operation));
  if (!store || !store->initialized || !apply || !out_delivery || !out_operation ||
      !bytes_nonzero(apply->authenticated_node_id, MESH_CONTROL_NODE_ID_SIZE) ||
      apply->received_at_ms == 0u || apply->received_at_ms > (uint64_t)INT64_MAX ||
      apply->receipt.durable_through_index > (uint64_t)INT64_MAX ||
      apply->receipt.state_generation > (uint64_t)INT64_MAX ||
      apply->receipt.checkpoint_base_index > (uint64_t)INT64_MAX ||
      mesh_control_receipt_encode_v1(&apply->receipt, canonical, sizeof(canonical),
                                     &canonical_size) != MESH_CONTROL_OK ||
      canonical_size != sizeof(canonical) ||
      !sha256_bytes(canonical, canonical_size, receipt_digest))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, apply->receipt.operation.message_id, &delivery);
  if (result != MESH_PRODUCT_STORE_OK)
    goto rollback;
  if (memcmp(delivery.target_node_id, apply->authenticated_node_id, MESH_CONTROL_NODE_ID_SIZE) !=
          0 ||
      memcmp(delivery.message_id, apply->receipt.operation.operation_id, MESH_CONTROL_ID_SIZE) !=
          0 ||
      memcmp(delivery.resource_digest, apply->receipt.operation.resource_id,
             MESH_CONTROL_DIGEST_SIZE) != 0) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  if (delivery.state == MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2) {
    if (memcmp(delivery.receipt_digest, receipt_digest, MESH_CONTROL_DIGEST_SIZE) != 0) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback;
    }
    rollback_transaction(database);
    *out_delivery = delivery;
    return mesh_product_controller_store_get_operation_v1(store, delivery.mesh,
                                                          delivery.operation_id, out_operation);
  }
  if (delivery.state != MESH_PRODUCT_DELIVERY_OUTBOX_DURABLE_V2 &&
      delivery.state != MESH_PRODUCT_DELIVERY_PREPARED_V2) {
    result = MESH_PRODUCT_STORE_CONFLICT;
    goto rollback;
  }
  {
    uint64_t effective_received_at_ms = apply->received_at_ms < delivery.updated_at_ms
                                            ? delivery.updated_at_ms
                                            : apply->received_at_ms;
    sqlite3_int64 operation_created_at = 0;
    sqlite3_int64 operation_updated_at = 0;
    if (!prepare(database,
                 "SELECT request_id,resource_id,kind,action,generation,cursor,state,terminal,"
                 "created_at_ms,updated_at_ms "
                 "FROM operations WHERE mesh=?1 AND operation_id=?2;",
                 &statement) ||
        !bind_text(statement, 1, delivery.mesh) || !bind_text(statement, 2, delivery.operation_id) ||
        sqlite3_step(statement) != SQLITE_ROW ||
        !copy_column_text(statement, 0, request_id, sizeof(request_id)) ||
        !copy_column_text(statement, 1, resource_id, sizeof(resource_id))) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
    operation_kind = sqlite3_column_int(statement, 2);
    operation_action = sqlite3_column_int(statement, 3);
    operation_generation = sqlite3_column_int64(statement, 4);
    operation_cursor = sqlite3_column_int64(statement, 5);
    operation_state = sqlite3_column_int(statement, 6);
    operation_terminal = sqlite3_column_int(statement, 7);
    operation_created_at = sqlite3_column_int64(statement, 8);
    operation_updated_at = sqlite3_column_int64(statement, 9);
    if (uuid_parse_text(request_id, request_uuid) != 0 || operation_generation <= 0 ||
        operation_cursor <= 0 || operation_cursor >= INT64_MAX ||
        operation_state != MESH_CONTROL_OPERATION_ACCEPTED || operation_terminal != 0 ||
        operation_kind != (int)apply->receipt.operation.resource_kind ||
        operation_action != (int)apply->receipt.operation.action ||
        operation_generation != (sqlite3_int64)apply->receipt.operation.desired_epoch ||
        memcmp(request_uuid, apply->receipt.operation.request_id, MESH_CONTROL_ID_SIZE) != 0) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback;
    }
    if (operation_created_at > 0 && effective_received_at_ms < (uint64_t)operation_created_at)
      effective_received_at_ms = (uint64_t)operation_created_at;
    if (operation_updated_at > 0 && effective_received_at_ms < (uint64_t)operation_updated_at)
      effective_received_at_ms = (uint64_t)operation_updated_at;
    sqlite3_finalize(statement);
    statement = NULL;
    if (!count_rows(database, "operation_events", &event_count) ||
        !count_rows(database, "audit_log", &audit_count)) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
    if (event_count >= store->config.max_events || audit_count >= store->config.max_audit_entries) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback;
    }
    next_cursor = (uint64_t)operation_cursor + 1u;
    event_size =
        snprintf(event, sizeof(event),
                 "{\"delivery_attempt\":%llu,\"delivery_id\":%llu,"
                 "\"event\":\"node_durable_accepted\",\"state\":\"accepted\"}",
                 (unsigned long long)delivery.attempt, (unsigned long long)delivery.delivery_id);
    if (event_size <= 0 || (size_t)event_size >= sizeof(event) ||
        (size_t)event_size > store->config.max_event_bytes) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback;
    }
    if (delivery.state == MESH_PRODUCT_DELIVERY_PREPARED_V2) {
      if (!prepare(database,
                   "UPDATE intent_jobs SET state=3,payload=NULL,lease_expires_at_ms=0,"
                   "completed_at_ms=?1 WHERE job_id=?2 AND state IN (1,2);",
                   &statement) ||
          sqlite3_bind_int64(statement, 1, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
          sqlite3_bind_int64(statement, 2, (sqlite3_int64)delivery.job_id) != SQLITE_OK ||
          sqlite3_step(statement) != SQLITE_DONE) {
        result = MESH_PRODUCT_STORE_IO;
        goto rollback;
      }
      sqlite3_finalize(statement);
      statement = NULL;
    }
    if (!prepare(database,
                 "UPDATE operation_deliveries SET state=?1,signed_frame=NULL,receipt_digest=?2,"
                 "receipt_durable_through_index=?3,receipt_state_generation=?4,"
                 "receipt_checkpoint_base_index=?5,receipt_at_ms=?6,updated_at_ms=?6 "
                 "WHERE delivery_id=?7 AND state=?8;",
                 &statement) ||
        sqlite3_bind_int(statement, 1, MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2) != SQLITE_OK ||
        !bind_blob(statement, 2, receipt_digest, sizeof(receipt_digest)) ||
        sqlite3_bind_int64(statement, 3, (sqlite3_int64)apply->receipt.durable_through_index) !=
            SQLITE_OK ||
        sqlite3_bind_int64(statement, 4, (sqlite3_int64)apply->receipt.state_generation) !=
            SQLITE_OK ||
        sqlite3_bind_int64(statement, 5, (sqlite3_int64)apply->receipt.checkpoint_base_index) !=
            SQLITE_OK ||
        sqlite3_bind_int64(statement, 6, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 7, (sqlite3_int64)delivery.delivery_id) != SQLITE_OK ||
        sqlite3_bind_int(statement, 8, (int)delivery.state) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "UPDATE operations SET cursor=?1,updated_at_ms=?2 WHERE mesh=?3 AND "
                 "operation_id=?4 AND cursor=?5 AND state=?6 AND terminal=0;",
                 &statement) ||
        sqlite3_bind_int64(statement, 1, (sqlite3_int64)next_cursor) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 2, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        !bind_text(statement, 3, delivery.mesh) || !bind_text(statement, 4, delivery.operation_id) ||
        sqlite3_bind_int64(statement, 5, operation_cursor) != SQLITE_OK ||
        sqlite3_bind_int(statement, 6, MESH_CONTROL_OPERATION_ACCEPTED) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "INSERT INTO operation_events(mesh,operation_id,cursor,event_json,terminal,"
                 "created_at_ms) VALUES(?1,?2,?3,?4,0,?5);",
                 &statement) ||
        !bind_text(statement, 1, delivery.mesh) || !bind_text(statement, 2, delivery.operation_id) ||
        sqlite3_bind_int64(statement, 3, (sqlite3_int64)next_cursor) != SQLITE_OK ||
        sqlite3_bind_text(statement, 4, event, event_size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 5, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "INSERT INTO audit_log(mesh,operation_id,request_id,actor,action,resource_id,"
                 "generation,request_digest,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
                 &statement) ||
        !bind_text(statement, 1, delivery.mesh) || !bind_text(statement, 2, delivery.operation_id) ||
        !bind_text(statement, 3, request_id) || !bind_text(statement, 4, "system:agent-receipt") ||
        sqlite3_bind_int(statement, 5, MESH_PRODUCT_STORE_AUDIT_RECEIPT_V2) != SQLITE_OK ||
        !bind_text(statement, 6, resource_id) ||
        sqlite3_bind_int64(statement, 7, operation_generation) != SQLITE_OK ||
        !bind_blob(statement, 8, receipt_digest, sizeof(receipt_digest)) ||
        sqlite3_bind_int64(statement, 9, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1) {
      result = MESH_PRODUCT_STORE_IO;
      goto rollback;
    }
  }
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = delivery_by_message(database, apply->receipt.operation.message_id, out_delivery);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  return mesh_product_controller_store_get_operation_v1(store, out_delivery->mesh,
                                                        out_delivery->operation_id, out_operation);

rollback:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(out_delivery, 0, sizeof(*out_delivery));
  memset(out_operation, 0, sizeof(*out_operation));
  return result;
}

static int terminal_observation_row(
    sqlite3_stmt *statement,
    mesh_product_terminal_observation_view_v3_t *view) {
  const void *blob;
  int blob_size;
  sqlite3_int64 value;
  memset(view, 0, sizeof(*view));
  if (!copy_column_text(statement, 0, view->mesh, sizeof(view->mesh)) ||
      !copy_column_text(statement, 1, view->operation_id,
                        sizeof(view->operation_id)) ||
      !copy_column_text(statement, 2, view->request_id,
                        sizeof(view->request_id)) ||
      !copy_column_text(statement, 3, view->resource_id,
                        sizeof(view->resource_id)))
    return 0;
  blob = sqlite3_column_blob(statement, 4);
  blob_size = sqlite3_column_bytes(statement, 4);
  if (!blob || blob_size != MESH_CONTROL_NODE_ID_SIZE) return 0;
  memcpy(view->node_id, blob, sizeof(view->node_id));
  blob = sqlite3_column_blob(statement, 5);
  blob_size = sqlite3_column_bytes(statement, 5);
  if (!blob || blob_size != MESH_CONTROL_ID_SIZE) return 0;
  memcpy(view->message_id, blob, sizeof(view->message_id));
  blob = sqlite3_column_blob(statement, 6);
  blob_size = sqlite3_column_bytes(statement, 6);
  if (!blob || blob_size != MESH_CONTROL_DIGEST_SIZE) return 0;
  memcpy(view->resource_digest, blob, sizeof(view->resource_digest));
  view->resource_kind =
      (mesh_control_resource_kind_v1_t)sqlite3_column_int(statement, 7);
  view->action =
      (mesh_control_desired_action_v1_t)sqlite3_column_int(statement, 8);
  view->state =
      (mesh_control_operation_state_v1_t)sqlite3_column_int(statement, 9);
  value = sqlite3_column_int64(statement, 10);
  if (value <= 0) return 0;
  view->generation = (uint64_t)value;
  value = sqlite3_column_int64(statement, 11);
  if (value <= 0) return 0;
  view->observation_generation = (uint64_t)value;
  value = sqlite3_column_int64(statement, 12);
  if (value <= 0) return 0;
  view->observed_at_ms = (uint64_t)value;
  return 1;
}

static mesh_product_store_result_v1_t terminal_by_message_v3(
    sqlite3 *database, const uint8_t message_id[MESH_CONTROL_ID_SIZE],
    mesh_product_terminal_observation_view_v3_t *out_terminal) {
  sqlite3_stmt *statement = NULL;
  int step;
  if (!prepare(database,
               "SELECT mesh,operation_id,request_id,resource_id,node_id,message_id,"
               "resource_digest,kind,action,state,generation,observation_generation,"
               "observed_at_ms FROM execution_observations WHERE message_id=?1;",
               &statement) ||
      !bind_blob(statement, 1, message_id, MESH_CONTROL_ID_SIZE)) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_IO;
  }
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_NOT_FOUND;
  }
  if (step != SQLITE_ROW || !terminal_observation_row(statement, out_terminal) ||
      sqlite3_step(statement) != SQLITE_DONE) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_CORRUPT;
  }
  sqlite3_finalize(statement);
  return MESH_PRODUCT_STORE_OK;
}

static int terminal_view_matches(
    const mesh_product_terminal_observation_view_v3_t *view,
    const mesh_product_store_apply_observation_v3_t *apply) {
  const mesh_control_operation_v1_t *operation =
      &apply->observation.value.terminal.operation;
  uuid_t request_uuid;
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  if (uuid_parse_text(view->request_id, request_uuid) != 0 ||
      uuid_format(request_uuid, request_id, sizeof(request_id)) != 0)
    return 0;
  return memcmp(view->node_id, apply->authenticated_node_id,
                sizeof(view->node_id)) == 0 &&
         memcmp(view->message_id, operation->message_id,
                sizeof(view->message_id)) == 0 &&
         memcmp(view->resource_digest, operation->resource_id,
                sizeof(view->resource_digest)) == 0 &&
         memcmp(request_uuid, operation->request_id,
                MESH_CONTROL_ID_SIZE) == 0 &&
         view->resource_kind == operation->resource_kind &&
         view->action == operation->action && view->state == operation->state &&
         view->generation == operation->desired_epoch &&
         view->observation_generation ==
             apply->observation.value.terminal.generation &&
         view->observed_at_ms ==
             apply->observation.value.terminal.observed_at_ms;
}

static mesh_product_store_result_v1_t apply_provider_observation_v3(
    mesh_product_controller_store_v1_t *store,
    const mesh_product_store_apply_observation_v3_t *apply) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  const mesh_control_provider_observation_v1_t *provider =
      &apply->observation.value.provider;
  size_t count = 0u;
  int step;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = MESH_PRODUCT_STORE_IO;
  if (!prepare(database,
               "SELECT runtime,availability,capabilities,generation,observed_at_ms "
               "FROM provider_observations WHERE node_id=?1 AND provider_id=?2;",
               &statement) ||
      !bind_blob(statement, 1, apply->authenticated_node_id,
                 MESH_CONTROL_NODE_ID_SIZE) ||
      !bind_blob(statement, 2, provider->provider_id,
                 MESH_CONTROL_DIGEST_SIZE))
    goto rollback_provider;
  step = sqlite3_step(statement);
  if (step == SQLITE_ROW) {
    sqlite3_int64 generation = sqlite3_column_int64(statement, 3);
    if (generation < 1 || provider->generation < (uint64_t)generation) {
      result = MESH_PRODUCT_STORE_FENCED;
      goto rollback_provider;
    }
    if (provider->generation == (uint64_t)generation) {
      if (sqlite3_column_int(statement, 0) != provider->runtime ||
          sqlite3_column_int(statement, 1) != provider->availability ||
          (uint32_t)sqlite3_column_int64(statement, 2) != provider->capabilities) {
        result = MESH_PRODUCT_STORE_CONFLICT;
        goto rollback_provider;
      }
      if (provider->observed_at_ms <
          (uint64_t)sqlite3_column_int64(statement, 4)) {
        result = MESH_PRODUCT_STORE_FENCED;
        goto rollback_provider;
      }
      if (provider->observed_at_ms ==
          (uint64_t)sqlite3_column_int64(statement, 4)) {
        sqlite3_finalize(statement);
        statement = NULL;
        return commit_transaction(database);
      }
    }
  } else if (step != SQLITE_DONE) {
    goto rollback_provider;
  } else {
    sqlite3_finalize(statement);
    statement = NULL;
    if (!count_rows(database, "provider_observations", &count))
      goto rollback_provider;
    if (count >= store->config.max_resources) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback_provider;
    }
  }
  sqlite3_finalize(statement);
  statement = NULL;
  if (!prepare(database,
               "INSERT INTO provider_observations(node_id,provider_id,runtime,availability,"
               "capabilities,generation,observed_at_ms,received_at_ms) "
               "VALUES(?1,?2,?3,?4,?5,?6,?7,?8) "
               "ON CONFLICT(node_id,provider_id) DO UPDATE SET runtime=excluded.runtime,"
               "availability=excluded.availability,capabilities=excluded.capabilities,"
               "generation=excluded.generation,observed_at_ms=excluded.observed_at_ms,"
               "received_at_ms=excluded.received_at_ms;",
               &statement) ||
      !bind_blob(statement, 1, apply->authenticated_node_id,
                 MESH_CONTROL_NODE_ID_SIZE) ||
      !bind_blob(statement, 2, provider->provider_id,
                 MESH_CONTROL_DIGEST_SIZE) ||
      sqlite3_bind_int(statement, 3, provider->runtime) != SQLITE_OK ||
      sqlite3_bind_int(statement, 4, provider->availability) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 5, (sqlite3_int64)provider->capabilities) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 6, (sqlite3_int64)provider->generation) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 7, (sqlite3_int64)provider->observed_at_ms) != SQLITE_OK ||
      sqlite3_bind_int64(statement, 8, (sqlite3_int64)apply->received_at_ms) != SQLITE_OK ||
      sqlite3_step(statement) != SQLITE_DONE) {
    goto rollback_provider;
  }
  sqlite3_finalize(statement);
  return commit_transaction(database);

rollback_provider:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_apply_observation_v3(
    mesh_product_controller_store_v1_t *store,
    const mesh_product_store_apply_observation_v3_t *apply,
    mesh_product_terminal_observation_view_v3_t *out_terminal,
    mesh_product_operation_view_v1_t *out_operation) {
  sqlite3 *database = store_db(store);
  sqlite3_stmt *statement = NULL;
  mesh_product_terminal_observation_view_v3_t existing;
  const mesh_control_terminal_observation_v1_t *terminal;
  const mesh_control_operation_v1_t *operation;
  const void *blob;
  int blob_size;
  int step;
  sqlite3_int64 cursor;
  sqlite3_int64 generation;
  char mesh[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char product_operation_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  char request_id[MESH_PRODUCT_STORE_REQUEST_ID_CAPACITY_V1];
  char resource_id[MESH_PRODUCT_STORE_ID_CAPACITY_V1];
  uuid_t request_uuid;
  size_t event_count = 0u;
  size_t audit_count = 0u;
  size_t observation_count = 0u;
  uint64_t next_cursor;
  char event[384];
  int event_size;
  uint8_t canonical[MESH_CONTROL_TERMINAL_OBSERVATION_SIZE_V1];
  uint8_t observation_digest[MESH_CONTROL_DIGEST_SIZE];
  size_t canonical_size = 0u;
  mesh_product_store_result_v1_t result = MESH_PRODUCT_STORE_IO;
  if (out_terminal) memset(out_terminal, 0, sizeof(*out_terminal));
  if (out_operation) memset(out_operation, 0, sizeof(*out_operation));
  if (!store || !store->initialized || !apply || apply->received_at_ms == 0u ||
      apply->received_at_ms > (uint64_t)INT64_MAX ||
      !bytes_nonzero(apply->authenticated_node_id, MESH_CONTROL_NODE_ID_SIZE))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (mesh_control_observation_encode_v1(&apply->observation, canonical,
                                         sizeof(canonical), &canonical_size) !=
      MESH_CONTROL_OK)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (apply->observation.kind == MESH_CONTROL_OBSERVATION_PROVIDER_SNAPSHOT) {
    if (out_terminal || out_operation ||
        apply->observation.value.provider.generation > (uint64_t)INT64_MAX ||
        apply->observation.value.provider.observed_at_ms > (uint64_t)INT64_MAX)
      return MESH_PRODUCT_STORE_INVALID_ARG;
    return apply_provider_observation_v3(store, apply);
  }
  if (apply->observation.kind != MESH_CONTROL_OBSERVATION_EXECUTION_TERMINAL ||
      !out_terminal || !out_operation ||
      canonical_size != sizeof(canonical) ||
      !sha256_bytes(canonical, canonical_size, observation_digest))
    return MESH_PRODUCT_STORE_INVALID_ARG;
  terminal = &apply->observation.value.terminal;
  operation = &terminal->operation;
  if (terminal->generation > (uint64_t)INT64_MAX ||
      terminal->observed_at_ms > (uint64_t)INT64_MAX ||
      operation->desired_epoch > (uint64_t)INT64_MAX)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (!mesh_mgmt_crypto_equal_16(operation->operation_id, operation->message_id))
    return MESH_PRODUCT_STORE_CONFLICT;
  result = begin_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK)
    return result;
  result = terminal_by_message_v3(database, operation->message_id, &existing);
  if (result == MESH_PRODUCT_STORE_OK) {
    rollback_transaction(database);
    if (!terminal_view_matches(&existing, apply))
      return MESH_PRODUCT_STORE_CONFLICT;
    *out_terminal = existing;
    return mesh_product_controller_store_get_operation_v1(
        store, existing.mesh, existing.operation_id, out_operation);
  }
  if (result != MESH_PRODUCT_STORE_NOT_FOUND) {
    rollback_transaction(database);
    return result;
  }
  result = MESH_PRODUCT_STORE_IO;
  if (!prepare(database,
               "SELECT d.mesh,d.operation_id,d.target_node_id,d.resource_digest,d.state,"
               "o.request_id,o.resource_id,o.kind,o.action,o.state,o.generation,o.cursor,"
               "o.terminal,o.created_at_ms,o.updated_at_ms "
               "FROM operation_deliveries d JOIN operations o ON o.mesh=d.mesh AND "
               "o.operation_id=d.operation_id WHERE d.message_id=?1;",
               &statement) ||
      !bind_blob(statement, 1, operation->message_id, MESH_CONTROL_ID_SIZE))
    goto rollback_terminal;
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    result = MESH_PRODUCT_STORE_NOT_FOUND;
    goto rollback_terminal;
  }
  if (step != SQLITE_ROW ||
      !copy_column_text(statement, 0, mesh, sizeof(mesh)) ||
      !copy_column_text(statement, 1, product_operation_id,
                        sizeof(product_operation_id)) ||
      !copy_column_text(statement, 5, request_id, sizeof(request_id)) ||
      !copy_column_text(statement, 6, resource_id, sizeof(resource_id)))
    goto rollback_terminal;
  blob = sqlite3_column_blob(statement, 2);
  blob_size = sqlite3_column_bytes(statement, 2);
  if (!blob || blob_size != MESH_CONTROL_NODE_ID_SIZE ||
      memcmp(blob, apply->authenticated_node_id, MESH_CONTROL_NODE_ID_SIZE) != 0) {
    result = MESH_PRODUCT_STORE_FENCED;
    goto rollback_terminal;
  }
  blob = sqlite3_column_blob(statement, 3);
  blob_size = sqlite3_column_bytes(statement, 3);
  generation = sqlite3_column_int64(statement, 10);
  cursor = sqlite3_column_int64(statement, 11);
  {
    int op_state = sqlite3_column_int(statement, 9);
    sqlite3_int64 op_created_at = sqlite3_column_int64(statement, 13);
    sqlite3_int64 op_updated_at = sqlite3_column_int64(statement, 14);
    uint64_t effective_received_at_ms = apply->received_at_ms;
    if (op_created_at > 0 && effective_received_at_ms < (uint64_t)op_created_at)
      effective_received_at_ms = (uint64_t)op_created_at;
    if (op_updated_at > 0 && effective_received_at_ms < (uint64_t)op_updated_at)
      effective_received_at_ms = (uint64_t)op_updated_at;
    if (!blob || blob_size != MESH_CONTROL_DIGEST_SIZE ||
        memcmp(blob, operation->resource_id, MESH_CONTROL_DIGEST_SIZE) != 0 ||
        sqlite3_column_int(statement, 4) != MESH_PRODUCT_DELIVERY_RECEIPT_DURABLE_V2 ||
        sqlite3_column_int(statement, 7) != operation->resource_kind ||
        sqlite3_column_int(statement, 8) != operation->action ||
        (op_state != MESH_CONTROL_OPERATION_ACCEPTED &&
         op_state != MESH_CONTROL_OPERATION_RUNNING) ||
        generation <= 0 || (uint64_t)generation != operation->desired_epoch ||
        cursor <= 0 || cursor >= INT64_MAX || sqlite3_column_int(statement, 12) != 0 ||
        uuid_parse_text(request_id, request_uuid) != 0 ||
        memcmp(request_uuid, operation->request_id, MESH_CONTROL_ID_SIZE) != 0) {
      result = MESH_PRODUCT_STORE_CONFLICT;
      goto rollback_terminal;
    }
    sqlite3_finalize(statement);
    statement = NULL;
    if (!count_rows(database, "execution_observations", &observation_count) ||
        !count_rows(database, "operation_events", &event_count) ||
        !count_rows(database, "audit_log", &audit_count))
      goto rollback_terminal;
    if (observation_count >= store->config.max_operations ||
        event_count >= store->config.max_events ||
        audit_count >= store->config.max_audit_entries) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback_terminal;
    }
    next_cursor = (uint64_t)cursor + 1u;
    event_size = snprintf(event, sizeof(event),
                          "{\"event\":\"execution_terminal\",\"state\":%u,"
                          "\"observation_generation\":%llu}",
                          (unsigned)operation->state,
                          (unsigned long long)terminal->generation);
    if (event_size <= 0 || (size_t)event_size >= sizeof(event) ||
        (size_t)event_size > store->config.max_event_bytes) {
      result = MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED;
      goto rollback_terminal;
    }
    if (!prepare(database,
                 "INSERT INTO execution_observations(message_id,mesh,operation_id,request_id,"
                 "resource_id,node_id,resource_digest,kind,action,state,generation,"
                 "observation_generation,observed_at_ms,received_at_ms) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14);",
                 &statement) ||
        !bind_blob(statement, 1, operation->message_id, MESH_CONTROL_ID_SIZE) ||
        !bind_text(statement, 2, mesh) ||
        !bind_text(statement, 3, product_operation_id) ||
        !bind_text(statement, 4, request_id) || !bind_text(statement, 5, resource_id) ||
        !bind_blob(statement, 6, apply->authenticated_node_id, MESH_CONTROL_NODE_ID_SIZE) ||
        !bind_blob(statement, 7, operation->resource_id, MESH_CONTROL_DIGEST_SIZE) ||
        sqlite3_bind_int(statement, 8, operation->resource_kind) != SQLITE_OK ||
        sqlite3_bind_int(statement, 9, operation->action) != SQLITE_OK ||
        sqlite3_bind_int(statement, 10, operation->state) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 11, generation) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 12, (sqlite3_int64)terminal->generation) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 13, (sqlite3_int64)terminal->observed_at_ms) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 14, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
      goto rollback_terminal;
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "UPDATE operations SET state=?1,terminal=1,cursor=?2,updated_at_ms=?3 "
                 "WHERE mesh=?4 AND operation_id=?5 AND state=?6 AND terminal=0 AND cursor=?7;",
                 &statement) ||
        sqlite3_bind_int(statement, 1, operation->state) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 2, (sqlite3_int64)next_cursor) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 3, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        !bind_text(statement, 4, mesh) || !bind_text(statement, 5, product_operation_id) ||
        sqlite3_bind_int(statement, 6, op_state) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 7, cursor) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
      goto rollback_terminal;
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "INSERT INTO operation_events(mesh,operation_id,cursor,event_json,terminal,"
                 "created_at_ms) VALUES(?1,?2,?3,?4,1,?5);",
                 &statement) ||
        !bind_text(statement, 1, mesh) || !bind_text(statement, 2, product_operation_id) ||
        sqlite3_bind_int64(statement, 3, (sqlite3_int64)next_cursor) != SQLITE_OK ||
        sqlite3_bind_text(statement, 4, event, event_size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(statement, 5, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
      goto rollback_terminal;
    sqlite3_finalize(statement);
    statement = NULL;
    if (!prepare(database,
                 "INSERT INTO audit_log(mesh,operation_id,request_id,actor,action,resource_id,"
                 "generation,request_digest,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);",
                 &statement) ||
        !bind_text(statement, 1, mesh) || !bind_text(statement, 2, product_operation_id) ||
        !bind_text(statement, 3, request_id) ||
        !bind_text(statement, 4, "system:agent-observation") ||
        sqlite3_bind_int(statement, 5, MESH_PRODUCT_STORE_AUDIT_TERMINAL_V3) != SQLITE_OK ||
        !bind_text(statement, 6, resource_id) || sqlite3_bind_int64(statement, 7, generation) != SQLITE_OK ||
        !bind_blob(statement, 8, observation_digest, sizeof(observation_digest)) ||
        sqlite3_bind_int64(statement, 9, (sqlite3_int64)effective_received_at_ms) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE || sqlite3_changes(database) != 1)
      goto rollback_terminal;
  }
  sqlite3_finalize(statement);
  statement = NULL;
  result = commit_transaction(database);
  if (result != MESH_PRODUCT_STORE_OK) return result;
  result = terminal_by_message_v3(database, operation->message_id, out_terminal);
  if (result != MESH_PRODUCT_STORE_OK) return result;
  return mesh_product_controller_store_get_operation_v1(
      store, out_terminal->mesh, out_terminal->operation_id, out_operation);

rollback_terminal:
  sqlite3_finalize(statement);
  rollback_transaction(database);
  memset(out_terminal, 0, sizeof(*out_terminal));
  memset(out_operation, 0, sizeof(*out_operation));
  return result;
}

mesh_product_store_result_v1_t mesh_product_controller_store_list_providers_v3(
    mesh_product_controller_store_v1_t *store, const char *mesh, uint32_t limit,
    mesh_product_provider_observation_view_v3_t *providers,
    size_t provider_capacity, size_t *out_count) {
  sqlite3_stmt *statement = NULL;
  size_t count = 0u;
  int step;
  if (out_count) *out_count = 0u;
  if (!store || !store->initialized || !identifier_valid(mesh) || limit == 0u ||
      !providers || provider_capacity < limit || !out_count)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (!prepare(store_db(store),
               "SELECT p.node_id,p.provider_id,p.runtime,p.availability,p.capabilities,"
               "p.generation,p.observed_at_ms FROM provider_observations p "
               "WHERE EXISTS(SELECT 1 FROM resources r WHERE r.mesh=?1 AND r.deleted=0 "
               "AND r.target_node_id=p.node_id) ORDER BY p.node_id,p.provider_id LIMIT ?2;",
               &statement) ||
      !bind_text(statement, 1, mesh) ||
      sqlite3_bind_int64(statement, 2, (sqlite3_int64)limit) != SQLITE_OK) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_IO;
  }
  while ((step = sqlite3_step(statement)) == SQLITE_ROW) {
    const void *node;
    const void *provider;
    int node_size;
    int provider_size;
    sqlite3_int64 generation;
    sqlite3_int64 observed_at;
    if (count >= provider_capacity) {
      sqlite3_finalize(statement);
      return MESH_PRODUCT_STORE_CORRUPT;
    }
    node = sqlite3_column_blob(statement, 0);
    node_size = sqlite3_column_bytes(statement, 0);
    provider = sqlite3_column_blob(statement, 1);
    provider_size = sqlite3_column_bytes(statement, 1);
    generation = sqlite3_column_int64(statement, 5);
    observed_at = sqlite3_column_int64(statement, 6);
    if (!node || node_size != MESH_CONTROL_NODE_ID_SIZE || !provider ||
        provider_size != MESH_CONTROL_DIGEST_SIZE || generation <= 0 ||
        observed_at <= 0) {
      sqlite3_finalize(statement);
      return MESH_PRODUCT_STORE_CORRUPT;
    }
    memset(&providers[count], 0, sizeof(providers[count]));
    memcpy(providers[count].node_id, node, MESH_CONTROL_NODE_ID_SIZE);
    memcpy(providers[count].provider_id, provider, MESH_CONTROL_DIGEST_SIZE);
    providers[count].runtime = (uint16_t)sqlite3_column_int(statement, 2);
    providers[count].availability = (uint16_t)sqlite3_column_int(statement, 3);
    providers[count].capabilities = (uint32_t)sqlite3_column_int64(statement, 4);
    providers[count].generation = (uint64_t)generation;
    providers[count].observed_at_ms = (uint64_t)observed_at;
    count++;
  }
  sqlite3_finalize(statement);
  if (step != SQLITE_DONE) return MESH_PRODUCT_STORE_IO;
  *out_count = count;
  return MESH_PRODUCT_STORE_OK;
}

mesh_product_store_result_v1_t mesh_product_controller_store_get_function_status_v3(
    mesh_product_controller_store_v1_t *store, const char *mesh,
    const char *resource_id,
    mesh_product_terminal_observation_view_v3_t *out_terminal) {
  sqlite3_stmt *statement = NULL;
  int step;
  if (out_terminal) memset(out_terminal, 0, sizeof(*out_terminal));
  if (!store || !store->initialized || !identifier_valid(mesh) ||
      !identifier_valid(resource_id) || !out_terminal)
    return MESH_PRODUCT_STORE_INVALID_ARG;
  if (!prepare(store_db(store),
               "SELECT mesh,operation_id,request_id,resource_id,node_id,message_id,"
               "resource_digest,kind,action,state,generation,observation_generation,"
               "observed_at_ms FROM execution_observations WHERE mesh=?1 AND resource_id=?2 "
               "AND kind=?3 ORDER BY generation DESC,observation_generation DESC,"
               "received_at_ms DESC,message_id DESC LIMIT 1;",
               &statement) ||
      !bind_text(statement, 1, mesh) || !bind_text(statement, 2, resource_id) ||
      sqlite3_bind_int(statement, 3, MESH_CONTROL_RESOURCE_FUNCTION) != SQLITE_OK) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_IO;
  }
  step = sqlite3_step(statement);
  if (step == SQLITE_DONE) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_NOT_FOUND;
  }
  if (step != SQLITE_ROW || !terminal_observation_row(statement, out_terminal)) {
    sqlite3_finalize(statement);
    return MESH_PRODUCT_STORE_CORRUPT;
  }
  sqlite3_finalize(statement);
  return MESH_PRODUCT_STORE_OK;
}
