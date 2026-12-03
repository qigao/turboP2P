#ifndef M3_GATEWAY_PULL_FIXTURE_H
#define M3_GATEWAY_PULL_FIXTURE_H

#include "m3_gateway_chttp_pull.h"
#include "m3_gateway_test_http.h"
#include "mesh_mgmt_crypto.h"
#include <crypto/symmetric.h>
#include <tinytest.h>
#ifdef M3_GATEWAY_HAS_RAFT
#include "m3_namespace_raft_adapter.h"
#endif

typedef struct {
    m3_namespace_local_store_v1_t names;
    m3_namespace_lookup_adapter_v1_t lookup;
#ifdef M3_GATEWAY_HAS_RAFT
    m3_namespace_raft_adapter_v1_t *raft;
#endif
} gateway_pull_namespace;

#ifdef M3_GATEWAY_HAS_RAFT
static int single_member_enqueue(void *context,const tr_raft_message_t *message) {
    (void)context;
    (void)message;
    return SALTS_OK;
}

static void gateway_pull_open_raft(gateway_pull_namespace *ns, const char *root, bool create) {
    static const tr_raft_node_id_t voter=1u;
    char prefix[SALTS_FS_MAX_PATH];
    check_equal(SALTS_OK,fs_path_join(prefix,sizeof(prefix),root,"namespace-raft"));
    const tr_raft_tick_t election={.elapsed_ticks=3u,.next_election_timeout_ticks=3u};
    const m3_namespace_raft_wal_config_v1_t config={
        .wal={.path_prefix=prefix,.create_if_missing=create,.segment_bytes=TR_RAFT_WAL_MIN_SEGMENT_BYTES,
            .max_transaction_bytes=8192u,.max_live_segments=2u,.max_log_entries=16u,.max_snapshot_bytes=4096u},
        .core={.self_id=voter,.voters=&voter,.voter_count=1u,.heartbeat_ticks=1u,.election_min_ticks=3u,
            .election_max_ticks=5u,.initial_election_timeout_ticks=3u,.max_log_entries=16u},
        .transport={.enqueue=single_member_enqueue},.max_pending_reads=4u};
    check_equal(SALTS_OK,m3_namespace_raft_adapter_open_wal_v1(&config,&ns->names,&ns->raft));
    if (create) check_equal(SALTS_OK,tr_raft_service_tick(m3_namespace_raft_adapter_service_v1(ns->raft),&election));
    ns->lookup=m3_namespace_raft_lookup_adapter_v1(ns->raft);
}
#endif

static void gateway_pull_capture_manifest(m3_namespace_lookup_result_t result,
    const m3_namespace_lookup_response_v1_t *response,void *context) {
    check_equal(M3_NAMESPACE_LOOKUP_OK,result);
    check_not_null(response);
    check_equal(M3_CHUNK_STORE_OK,m3_chunk_cid_calculate_v1(response->manifest_bytes,
        response->manifest_size,context));
}

static void gateway_pull_publish(gateway_pull_namespace *ns,m3_chunk_store_v1_t *source,
    const m3_gateway_chttp_config_v1_t *read_config,const m3_namespace_lookup_request_v1_t *name,
    const char *target,const uint8_t *bytes,size_t size,m3_chunk_cid_v1_t *manifest) {
    check_equal(M3_NAMESPACE_LOCAL_OK,m3_namespace_local_store_init_v1(&ns->names,1u,
        name->bucket_size,name->object_key_size,size,size,1u));
    m3_gateway_chttp_config_v1_t writer=*read_config;
    writer.cas=source;
    m3_sigv4_credential_v1_t credential={.access_key="source-writer",.region="us-east-1",.service="s3"};
    check_equal(SALTS_CRYPTO_OK,salts_crypto_random(credential.secret_key,sizeof(credential.secret_key)));
    writer.write_credential=&credential;
#ifdef M3_GATEWAY_HAS_RAFT
    gateway_pull_open_raft(ns, source->root, true);
    writer.raft_writer=ns->raft;
#else
    writer.mesh_read_owner_generation=0u;
    writer.namespace_store=&ns->names;
    ns->lookup=m3_namespace_local_store_adapter_v1(&ns->names);
#endif
    m3_gateway_chttp_v1_t gateway={0};
    check_equal(SALTS_OK,m3_gateway_chttp_start_v1(&gateway,&writer));
    char hash[2u*M3_CHUNK_CID_DIGEST_SIZE+1u];
    check_equal(M3_CHUNK_STORE_OK,gateway_test_payload_hash(bytes,size,hash));
    gateway_http_job job={.request={.method=CHTTP_METHOD_PUT,.target=target,.signed_target=target,
        .credential=&credential,.payload_hash=hash,.body=bytes,.body_size=size},
        .max_response_bytes=256u,.timeout_ms=GATEWAY_TEST_IO_TIMEOUT_MS};
    check_equal(SALTS_OK,m3_gateway_chttp_port_v1(&gateway,&job.port));
#ifdef M3_GATEWAY_HAS_RAFT
    sync_thread_t worker;
    check_equal(0,sync_thread_create(&worker,gateway_http_job_run,&job));
    const uint64_t deadline=monotonic_ms()+GATEWAY_TEST_IO_TIMEOUT_MS;
    int status=SALTS_ENOENT;
    while(status==SALTS_ENOENT && monotonic_ms()<deadline) {
        status=m3_gateway_chttp_poll_raft_put_v1(&gateway);
        if(status==SALTS_ENOENT) sleep_ms(1u);
    }
    check_equal(SALTS_OK,status);
    check_equal(0,sync_thread_join(&worker));
    sync_thread_destroy(&worker);
#else
    gateway_http_job_run(&job);
#endif
    check_equal(SALTS_OK,job.result);
    check_equal(SALTS_OK,job.close_result);
    check_equal(200u,job.response.status_code);
    chttp_response_destroy(&job.response);
    check_equal(SALTS_OK,m3_gateway_chttp_close_v1(&gateway,GATEWAY_TEST_IO_TIMEOUT_MS));
    mesh_mgmt_crypto_wipe(credential.secret_key,sizeof(credential.secret_key));
    check_equal(M3_NAMESPACE_LOOKUP_OK,m3_namespace_local_store_lookup_at_least_v1(&ns->names,1u,
        name,gateway_pull_capture_manifest,manifest));
}

static void gateway_pull_tombstone(gateway_pull_namespace *ns,const m3_namespace_lookup_request_v1_t *name) {
#ifdef M3_GATEWAY_HAS_RAFT
    m3_namespace_raft_command_v1_t command={.type=M3_NAMESPACE_RAFT_COMMAND_TOMBSTONE,
        .bucket=name->bucket,.bucket_size=name->bucket_size,.object_key=name->object_key,
        .object_key_size=name->object_key_size};
    memcpy(command.tenant_id,name->tenant_id,sizeof(command.tenant_id));
    tr_raft_operation_status_t receipt;
    check_equal(SALTS_OK,m3_namespace_raft_propose_v1(ns->raft,2u,&command,&receipt));
    check_equal(TR_RAFT_OPERATION_APPLIED,receipt.state);
#else
    check_equal(M3_NAMESPACE_LOCAL_OK,m3_namespace_local_store_apply_tombstone_v1(&ns->names,2u,
        name->tenant_id,name->bucket,name->bucket_size,name->object_key,name->object_key_size));
#endif
}

typedef struct {
    unsigned calls;
    int result;
    m3_chunk_cid_v1_t expected;
    m3_gateway_pull_plan_v1_t plan;
} gateway_pull_policy;

static int gateway_test_select_pull(void *context,const m3_gateway_mesh_read_work_v1_t *work,
    const m3_chunk_cid_v1_t *cid,m3_gateway_pull_plan_v1_t *out) {
    gateway_pull_policy *policy=context;
    check_not_equal(0u,work->ticket.generation);
    check_equal(policy->expected.digest,cid->digest,sizeof(cid->digest));
    check_equal(policy->expected.size,cid->size);
    ++policy->calls;
    if(policy->result==MESH_OK) *out=policy->plan;
    return policy->result;
}

static void gateway_pull_wait_for_policy(m3_gateway_chttp_v1_t *gateway,
    m3_gateway_chttp_pull_reader_v1_t *reader,gateway_pull_namespace *ns,gateway_pull_policy *policy) {
    const uint64_t deadline=monotonic_ms()+GATEWAY_TEST_IO_TIMEOUT_MS;
    int status=SALTS_ENOENT;
    while(status==SALTS_ENOENT && monotonic_ms()<deadline) {
        status=m3_gateway_chttp_poll_pull_read_v1(gateway,reader);
        if(status==SALTS_ENOENT) sleep_ms(1u);
    }
    check_equal(SALTS_EBUSY,status);
#ifdef M3_GATEWAY_HAS_RAFT
    check_equal(0u,policy->calls);
    check_equal(M3_OBJECT_TRANSFER_LOOKUP_PENDING,reader->read.transfer.state);
    size_t completed=0u;
    check_equal(SALTS_OK,m3_namespace_raft_adapter_poll_v1(ns->raft,&completed));
    check_equal(1u,completed);
    check_equal(SALTS_EBUSY,m3_gateway_chttp_poll_pull_read_v1(gateway,reader));
#else
    (void)ns;
#endif
    check_equal(1u,policy->calls);
    check_equal(M3_OBJECT_TRANSFER_NEED_REQUEST,reader->read.transfer.state);
}
#endif
