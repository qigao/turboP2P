#include "mesh_control_artifact_provider.h"

#include <file/fs.h>
#include <threads/thread_pool.h>
#include <threads/threads.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  ARTIFACT_PROVIDER_IDLE = 0,
  ARTIFACT_PROVIDER_RUNNING = 1,
  ARTIFACT_PROVIDER_READY = 2
};

typedef struct artifact_provider_job_v1 {
  struct mesh_control_artifact_provider_impl_v1 *provider;
  mesh_control_operation_v1_t operation;
  mesh_control_artifact_document_v1_t artifact;
  mesh_control_deployment_document_v1_t deployment;
  char module_path[SALTS_FS_MAX_PATH];
  char stage_path[SALTS_FS_MAX_PATH];
  uint8_t staged_from_fetch;
} artifact_provider_job_v1_t;

struct mesh_control_artifact_provider_impl_v1 {
  mesh_control_artifact_provider_config_v1_t config;
  threadpool_t *pool;
  atomic_int phase;
  atomic_bool accepting;
  mesh_control_artifact_provider_completion_v1_t completion;
};

typedef struct {
  mesh_control_artifact_fetch_complete_fn complete;
  void *user_data;
} m3_fetch_completion_v1_t;

static mesh_control_result_t map_registry_result(
    mesh_control_artifact_registry_result_t result) {
  switch (result) {
  case MESH_CONTROL_ARTIFACT_REGISTRY_OK:
    return MESH_CONTROL_OK;
  case MESH_CONTROL_ARTIFACT_REGISTRY_RESOURCE_EXHAUSTED:
  case MESH_CONTROL_ARTIFACT_REGISTRY_BUSY:
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  case MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND:
    return MESH_CONTROL_EMPTY;
  case MESH_CONTROL_ARTIFACT_REGISTRY_INVALID_ARG:
    return MESH_CONTROL_INVALID_ARG;
  case MESH_CONTROL_ARTIFACT_REGISTRY_CONFLICT:
  case MESH_CONTROL_ARTIFACT_REGISTRY_STALE:
  case MESH_CONTROL_ARTIFACT_REGISTRY_UNAUTHORIZED:
  case MESH_CONTROL_ARTIFACT_REGISTRY_INTEGRITY:
    return MESH_CONTROL_CONFLICT;
  default:
    return MESH_CONTROL_INVALID_STATE;
  }
}

static void publish_completion(artifact_provider_job_v1_t *job,
                               uint16_t state) {
  struct mesh_control_artifact_provider_impl_v1 *provider;
  if (!job) return;
  provider = job->provider;
  memcpy(provider->completion.operation_id, job->operation.operation_id,
         sizeof(provider->completion.operation_id));
  provider->completion.state = state;
  memset(job, 0, sizeof(*job));
  free(job);
  atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_READY,
                        memory_order_release);
}

static mesh_control_result_t validate_request(
    void *context,
    const mesh_control_artifact_provider_request_v1_t *request) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  if (!provider || !request ||
      (request->operation.resource_kind != MESH_CONTROL_RESOURCE_ARTIFACT &&
       request->operation.resource_kind != MESH_CONTROL_RESOURCE_DEPLOYMENT) ||
      (request->operation.action != MESH_CONTROL_DESIRED_APPLY &&
       request->operation.action != MESH_CONTROL_DESIRED_DELETE))
    return MESH_CONTROL_INVALID_ARG;
  if (request->operation.action == MESH_CONTROL_DESIRED_DELETE)
    return request->document_size == 0u ? MESH_CONTROL_OK
                                        : MESH_CONTROL_INVALID_ARG;
  if (!request->document) return MESH_CONTROL_INVALID_ARG;
  if (request->operation.resource_kind == MESH_CONTROL_RESOURCE_ARTIFACT) {
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_result_t result = mesh_control_artifact_document_decode_v1(
        request->document, request->document_size, &artifact);
    if (result != MESH_CONTROL_OK) return result;
    if (memcmp(artifact.artifact_id, request->operation.resource_id,
               MESH_CONTROL_DIGEST_SIZE) != 0)
      return MESH_CONTROL_CONFLICT;
    return map_registry_result(
        mesh_control_artifact_registry_validate_artifact_v1(
            provider->config.registry, &artifact));
  } else {
    mesh_control_deployment_document_v1_t deployment;
    mesh_control_artifact_document_v1_t artifact;
    mesh_control_result_t result = mesh_control_deployment_document_decode_v1(
        request->document, request->document_size, &deployment);
    if (result != MESH_CONTROL_OK) return result;
    if (memcmp(deployment.deployment_resource_id,
               request->operation.resource_id, MESH_CONTROL_DIGEST_SIZE) != 0 ||
        deployment.generation != request->operation.desired_epoch)
      return MESH_CONTROL_CONFLICT;
    result = map_registry_result(mesh_control_artifact_registry_get_artifact_v1(
        provider->config.registry, deployment.artifact_id, &artifact));
    if (result != MESH_CONTROL_OK) return result;
    return artifact.runtime == deployment.runtime &&
                   memcmp(artifact.module_digest, deployment.module_digest,
                          MESH_CONTROL_DIGEST_SIZE) == 0
               ? MESH_CONTROL_OK
               : MESH_CONTROL_CONFLICT;
  }
}

static void run_registry_mutation(void *argument) {
  artifact_provider_job_v1_t *job = (artifact_provider_job_v1_t *)argument;
  mesh_control_artifact_registry_result_t result;
  if (!job) return;
  if (job->operation.resource_kind == MESH_CONTROL_RESOURCE_ARTIFACT) {
    if (job->operation.action == MESH_CONTROL_DESIRED_APPLY)
      result = mesh_control_artifact_registry_put_artifact_v1(
          job->provider->config.registry, &job->artifact);
    else
      result = mesh_control_artifact_registry_remove_artifact_v1(
          job->provider->config.registry, job->operation.resource_id);
  } else if (job->operation.action == MESH_CONTROL_DESIRED_DELETE) {
    result = mesh_control_artifact_registry_deactivate_v1(
        job->provider->config.registry, job->operation.resource_id,
        job->operation.desired_epoch);
  } else if (job->staged_from_fetch) {
    result = mesh_control_artifact_registry_activate_staged_v1(
        job->provider->config.registry, &job->deployment, job->stage_path);
    if (result != MESH_CONTROL_ARTIFACT_REGISTRY_OK)
      (void)fs_unlink(job->stage_path);
  } else {
    result = mesh_control_artifact_registry_activate_v1(
        job->provider->config.registry, &job->deployment, job->module_path);
  }
  if (result == MESH_CONTROL_ARTIFACT_REGISTRY_NOT_FOUND &&
      job->operation.action == MESH_CONTROL_DESIRED_DELETE)
    result = MESH_CONTROL_ARTIFACT_REGISTRY_OK;
  publish_completion(job, result == MESH_CONTROL_ARTIFACT_REGISTRY_OK
                              ? MESH_CONTROL_ARTIFACT_PROVIDER_COMPLETED
                              : MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
}

static void on_fetched(mesh_control_artifact_fetch_result_v1_t result,
                       const uint8_t object_digest[MESH_CONTROL_DIGEST_SIZE],
                       uint64_t object_size, const char *output_path,
                       void *user_data) {
  artifact_provider_job_v1_t *job = (artifact_provider_job_v1_t *)user_data;
  if (!job) return;
  if (result != MESH_CONTROL_ARTIFACT_FETCH_OK || !object_digest ||
      !output_path || strcmp(output_path, job->stage_path) != 0 ||
      object_size != job->artifact.object_size ||
      memcmp(object_digest, job->artifact.object_digest,
             MESH_CONTROL_DIGEST_SIZE) != 0) {
    if (job->stage_path[0] != '\0') (void)fs_unlink(job->stage_path);
    publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
    return;
  }
  {
    threadpool_task_t task = {run_registry_mutation, NULL, NULL, job};
    if (threadpool_try_submit_task(job->provider->pool, &task) != SALTS_OK) {
      if (job->stage_path[0] != '\0') (void)fs_unlink(job->stage_path);
      publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
    }
  }
}

static mesh_control_result_t provider_try_start(
    void *context,
    const mesh_control_artifact_provider_request_v1_t *request) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  artifact_provider_job_v1_t *job;
  mesh_control_result_t result;
  int expected = ARTIFACT_PROVIDER_IDLE;
  if (!provider || !request) return MESH_CONTROL_INVALID_ARG;
  if (!atomic_load_explicit(&provider->accepting, memory_order_acquire))
    return MESH_CONTROL_CLOSED;
  result = validate_request(context, request);
  if (result != MESH_CONTROL_OK) return result;
  if (!atomic_compare_exchange_strong_explicit(
          &provider->phase, &expected, ARTIFACT_PROVIDER_RUNNING,
          memory_order_acq_rel, memory_order_acquire))
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  job = (artifact_provider_job_v1_t *)calloc(1u, sizeof(*job));
  if (!job) {
    atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_IDLE,
                          memory_order_release);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  job->provider = provider;
  job->operation = request->operation;
  if (request->operation.action == MESH_CONTROL_DESIRED_APPLY &&
      request->operation.resource_kind == MESH_CONTROL_RESOURCE_ARTIFACT) {
    (void)mesh_control_artifact_document_decode_v1(
        request->document, request->document_size, &job->artifact);
  } else if (request->operation.action == MESH_CONTROL_DESIRED_APPLY) {
    fs_stat_t stat;
    mesh_control_artifact_fetch_result_v1_t fetch_result;
    (void)mesh_control_deployment_document_decode_v1(
        request->document, request->document_size, &job->deployment);
    if (mesh_control_artifact_registry_get_artifact_v1(
            provider->config.registry, job->deployment.artifact_id,
            &job->artifact) != MESH_CONTROL_ARTIFACT_REGISTRY_OK ||
        mesh_control_artifact_registry_activation_path_v1(
            provider->config.registry, job->deployment.runtime,
            job->deployment.module_digest, job->module_path,
            sizeof(job->module_path)) !=
            MESH_CONTROL_ARTIFACT_REGISTRY_OK) {
      publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
      return MESH_CONTROL_OK;
    }
    if (fs_lstat(job->module_path, &stat) == 0) {
      threadpool_task_t task = {run_registry_mutation, NULL, NULL, job};
      if (!stat.is_file || stat.is_symlink) {
        publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
        return MESH_CONTROL_OK;
      }
      if (threadpool_try_submit_task(provider->pool, &task) != SALTS_OK) {
        memset(job, 0, sizeof(*job));
        free(job);
        atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_IDLE,
                              memory_order_release);
        return MESH_CONTROL_RESOURCE_EXHAUSTED;
      }
      return MESH_CONTROL_OK;
    }
    {
      int stage_len = snprintf(job->stage_path, sizeof(job->stage_path),
                               "%s.stage", job->module_path);
      if (stage_len <= 0 || (size_t)stage_len >= sizeof(job->stage_path)) {
        publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
        return MESH_CONTROL_OK;
      }
    }
    (void)fs_unlink(job->stage_path);
    job->staged_from_fetch = 1u;
    fetch_result = provider->config.fetch.start(
        provider->config.fetch.context, job->artifact.tenant_id,
        job->artifact.bucket, job->artifact.bucket_size,
        job->artifact.object_key, job->artifact.object_key_size,
        job->stage_path, on_fetched, job);
    if (fetch_result != MESH_CONTROL_ARTIFACT_FETCH_OK) {
      if (job->stage_path[0] != '\0') (void)fs_unlink(job->stage_path);
      if (fetch_result == MESH_CONTROL_ARTIFACT_FETCH_RESOURCE_EXHAUSTED ||
          fetch_result == MESH_CONTROL_ARTIFACT_FETCH_BUSY ||
          fetch_result == MESH_CONTROL_ARTIFACT_FETCH_UNAVAILABLE) {
        memset(job, 0, sizeof(*job));
        free(job);
        atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_IDLE,
                              memory_order_release);
        return fetch_result == MESH_CONTROL_ARTIFACT_FETCH_UNAVAILABLE
                   ? MESH_CONTROL_PROVIDER_UNAVAILABLE
                   : MESH_CONTROL_RESOURCE_EXHAUSTED;
      }
      publish_completion(job, MESH_CONTROL_ARTIFACT_PROVIDER_FAILED);
      return MESH_CONTROL_OK;
    }
    return MESH_CONTROL_OK;
  }
  {
    threadpool_task_t task = {run_registry_mutation, NULL, NULL, job};
    if (threadpool_try_submit_task(provider->pool, &task) != SALTS_OK) {
      memset(job, 0, sizeof(*job));
      free(job);
      atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_IDLE,
                            memory_order_release);
      return MESH_CONTROL_RESOURCE_EXHAUSTED;
    }
  }
  return MESH_CONTROL_OK;
}

static mesh_control_result_t provider_peek(
    void *context,
    mesh_control_artifact_provider_completion_v1_t *completion) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  if (!provider || !completion) return MESH_CONTROL_INVALID_ARG;
  if (atomic_load_explicit(&provider->phase, memory_order_acquire) !=
      ARTIFACT_PROVIDER_READY)
    return MESH_CONTROL_EMPTY;
  *completion = provider->completion;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t provider_ack(
    void *context, const uint8_t operation_id[MESH_CONTROL_ID_SIZE]) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  if (!provider || !operation_id ||
      atomic_load_explicit(&provider->phase, memory_order_acquire) !=
          ARTIFACT_PROVIDER_READY ||
      memcmp(provider->completion.operation_id, operation_id,
             MESH_CONTROL_ID_SIZE) != 0)
    return MESH_CONTROL_CONFLICT;
  memset(&provider->completion, 0, sizeof(provider->completion));
  atomic_store_explicit(&provider->phase, ARTIFACT_PROVIDER_IDLE,
                        memory_order_release);
  return MESH_CONTROL_OK;
}

static void provider_close(void *context) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  if (provider)
    atomic_store_explicit(&provider->accepting, false, memory_order_release);
}

static int provider_is_drained(void *context) {
  struct mesh_control_artifact_provider_impl_v1 *provider =
      (struct mesh_control_artifact_provider_impl_v1 *)context;
  return provider &&
         !atomic_load_explicit(&provider->accepting, memory_order_acquire) &&
         atomic_load_explicit(&provider->phase, memory_order_acquire) ==
             ARTIFACT_PROVIDER_IDLE;
}

mesh_control_result_t mesh_control_artifact_provider_init_v1(
    mesh_control_artifact_provider_v1_t *provider,
    const mesh_control_artifact_provider_config_v1_t *config,
    mesh_control_artifact_provider_descriptor_v1_t *out_descriptor) {
  struct mesh_control_artifact_provider_impl_v1 *impl;
  threadpool_lf_config_t pool_config;
  if (!provider || provider->impl || !config || !config->registry ||
      !config->registry->impl || !config->fetch.start || !out_descriptor)
    return MESH_CONTROL_INVALID_ARG;
  impl = (struct mesh_control_artifact_provider_impl_v1 *)calloc(1u,
                                                                  sizeof(*impl));
  if (!impl) return MESH_CONTROL_RESOURCE_EXHAUSTED;
  impl->config = *config;
  memset(&pool_config, 0, sizeof(pool_config));
  pool_config.struct_size = sizeof(pool_config);
  pool_config.version = SALTS_THREADPOOL_LF_VERSION;
  pool_config.num_threads = 1;
  pool_config.queue_capacity = 1u;
  pool_config.max_batch = 1u;
  if (threadpool_create_leader_followers(&pool_config, &impl->pool) !=
          SALTS_OK ||
      !impl->pool) {
    free(impl);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  atomic_init(&impl->phase, ARTIFACT_PROVIDER_IDLE);
  atomic_init(&impl->accepting, true);
  memset(out_descriptor, 0, sizeof(*out_descriptor));
  out_descriptor->context = impl;
  out_descriptor->ops.validate = validate_request;
  out_descriptor->ops.try_start = provider_try_start;
  out_descriptor->ops.try_peek_completion = provider_peek;
  out_descriptor->ops.ack_completion = provider_ack;
  out_descriptor->ops.close = provider_close;
  out_descriptor->ops.is_drained = provider_is_drained;
  provider->impl = impl;
  return MESH_CONTROL_OK;
}

void mesh_control_artifact_provider_destroy_v1(
    mesh_control_artifact_provider_v1_t *provider) {
  struct mesh_control_artifact_provider_impl_v1 *impl;
  if (!provider || !provider->impl) return;
  impl = provider->impl;
  if (atomic_load_explicit(&impl->accepting, memory_order_acquire) ||
      atomic_load_explicit(&impl->phase, memory_order_acquire) !=
          ARTIFACT_PROVIDER_IDLE)
    return;
  (void)threadpool_shutdown_with_policy(impl->pool,
                                        SALTS_THREADPOOL_SHUTDOWN_DRAIN);
  (void)threadpool_wait_status(impl->pool);
  threadpool_destroy(impl->pool);
  memset(impl, 0, sizeof(*impl));
  free(impl);
  provider->impl = NULL;
}

static mesh_control_artifact_fetch_result_v1_t map_m3_result(
    m3_object_resolver_result_t result) {
  switch (result) {
  case M3_OBJECT_RESOLVER_OK:
    return MESH_CONTROL_ARTIFACT_FETCH_OK;
  case M3_OBJECT_RESOLVER_INVALID_ARG:
    return MESH_CONTROL_ARTIFACT_FETCH_INVALID_ARG;
  case M3_OBJECT_RESOLVER_BUSY:
    return MESH_CONTROL_ARTIFACT_FETCH_BUSY;
  case M3_OBJECT_RESOLVER_NOT_FOUND:
    return MESH_CONTROL_ARTIFACT_FETCH_NOT_FOUND;
  case M3_OBJECT_RESOLVER_DENIED:
    return MESH_CONTROL_ARTIFACT_FETCH_DENIED;
  case M3_OBJECT_RESOLVER_CORRUPT:
    return MESH_CONTROL_ARTIFACT_FETCH_INTEGRITY;
  case M3_OBJECT_RESOLVER_RESOURCE_EXHAUSTED:
    return MESH_CONTROL_ARTIFACT_FETCH_RESOURCE_EXHAUSTED;
  default:
    return MESH_CONTROL_ARTIFACT_FETCH_UNAVAILABLE;
  }
}

static void on_m3_fetched(m3_object_resolver_result_t result,
                          const uint8_t *bucket, size_t bucket_size,
                          const uint8_t *object_key, size_t object_key_size,
                          const m3_chunk_cid_v1_t *object_cid,
                          const char *output_path, uint64_t applied_index,
                          void *user_data) {
  m3_fetch_completion_v1_t *completion =
      (m3_fetch_completion_v1_t *)user_data;
  (void)bucket;
  (void)bucket_size;
  (void)object_key;
  (void)object_key_size;
  (void)applied_index;
  if (!completion) return;
  completion->complete(map_m3_result(result),
                       object_cid ? object_cid->digest : NULL,
                       object_cid ? object_cid->size : 0u, output_path,
                       completion->user_data);
  free(completion);
}

static mesh_control_artifact_fetch_result_v1_t m3_fetch_start(
    void *context,
    const uint8_t tenant_id[MESH_CONTROL_ARTIFACT_TENANT_ID_SIZE_V1],
    const uint8_t *bucket, size_t bucket_size, const uint8_t *object_key,
    size_t object_key_size, const char *output_path,
    mesh_control_artifact_fetch_complete_fn complete, void *user_data) {
  m3_object_resolver_v1_t *resolver = (m3_object_resolver_v1_t *)context;
  m3_fetch_completion_v1_t *completion;
  m3_object_resolver_result_t result;
  if (!resolver || !complete) return MESH_CONTROL_ARTIFACT_FETCH_INVALID_ARG;
  completion = (m3_fetch_completion_v1_t *)calloc(1u, sizeof(*completion));
  if (!completion) return MESH_CONTROL_ARTIFACT_FETCH_RESOURCE_EXHAUSTED;
  completion->complete = complete;
  completion->user_data = user_data;
  result = m3_object_resolver_get_v1(
      resolver, tenant_id, bucket, bucket_size, object_key, object_key_size,
      output_path, on_m3_fetched, completion);
  if (result != M3_OBJECT_RESOLVER_OK) free(completion);
  return map_m3_result(result);
}

mesh_control_result_t mesh_control_artifact_m3_fetch_adapter_v1(
    m3_object_resolver_v1_t *resolver,
    mesh_control_artifact_fetch_v1_t *out_fetch) {
  if (!resolver || !resolver->open || !out_fetch)
    return MESH_CONTROL_INVALID_ARG;
  out_fetch->context = resolver;
  out_fetch->start = m3_fetch_start;
  return MESH_CONTROL_OK;
}
