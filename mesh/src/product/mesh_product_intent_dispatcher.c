#include "mesh_product_intent_dispatcher.h"

#include "mesh_mgmt_crypto.h"

#include <stdlib.h>
#include <string.h>

static int bytes_zero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t aggregate = 0u;
  if (!bytes) return 1;
  for (index = 0u; index < size; ++index) aggregate |= bytes[index];
  return aggregate == 0u;
}

static int config_valid(
    const mesh_product_intent_dispatcher_config_v1_t *config) {
  return config && config->store && config->store->initialized &&
         config->now_ms && config->random_bytes && config->target_active &&
         config->author && config->take_author && config->submit_frame &&
         config->take_submit &&
         !bytes_zero(config->origin_node_id, sizeof(config->origin_node_id)) &&
         !bytes_zero(config->controller_session_id,
                     sizeof(config->controller_session_id)) &&
         config->principal_epoch != 0u && config->incarnation != 0u &&
         config->certificate_serial != 0u &&
         config->command_lifetime_ms != 0u && config->job_lease_ms != 0u &&
         config->job_lease_ms <= config->store->config.max_job_lease_ms &&
         config->lease_renew_margin_ms != 0u &&
         config->lease_renew_margin_ms < config->job_lease_ms &&
         config->offline_retry_ms != 0u;
}

static mesh_control_result_t control_from_store(
    mesh_product_store_result_v1_t result) {
  switch (result) {
    case MESH_PRODUCT_STORE_OK:
      return MESH_CONTROL_OK;
    case MESH_PRODUCT_STORE_INVALID_ARG:
      return MESH_CONTROL_INVALID_ARG;
    case MESH_PRODUCT_STORE_CONFLICT:
    case MESH_PRODUCT_STORE_FENCED:
      return MESH_CONTROL_CONFLICT;
    case MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED:
      return MESH_CONTROL_RESOURCE_EXHAUSTED;
    case MESH_PRODUCT_STORE_NOT_FOUND:
      return MESH_CONTROL_EMPTY;
    case MESH_PRODUCT_STORE_UNKNOWN_COMMIT:
    case MESH_PRODUCT_STORE_IO:
      return MESH_CONTROL_UNKNOWN_COMMIT;
    case MESH_PRODUCT_STORE_INVALID_STATE:
    case MESH_PRODUCT_STORE_CORRUPT:
    case MESH_PRODUCT_STORE_NO_EVENT:
    default:
      return MESH_CONTROL_INVALID_STATE;
  }
}

static void clear_claim(mesh_product_intent_dispatcher_v1_t *dispatcher) {
  memset(&dispatcher->claimed_job, 0, sizeof(dispatcher->claimed_job));
  memset(&dispatcher->author_request, 0, sizeof(dispatcher->author_request));
  memset(&dispatcher->delivery, 0, sizeof(dispatcher->delivery));
  if (dispatcher->payload)
    mesh_mgmt_crypto_wipe(dispatcher->payload, dispatcher->payload_capacity);
  if (dispatcher->frame)
    mesh_mgmt_crypto_wipe(dispatcher->frame, dispatcher->frame_capacity);
  dispatcher->frame_size = 0u;
  dispatcher->author_token = 0u;
  dispatcher->submit_token = 0u;
  dispatcher->waiting_author = 0u;
  dispatcher->author_ready = 0u;
  dispatcher->prepared_frame = 0u;
  dispatcher->waiting_submit = 0u;
  dispatcher->outbox_durable = 0u;
}

static mesh_control_result_t release_claim_deferred(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    uint64_t defer_until_ms, int set_global_backoff,
    mesh_control_result_t result) {
  mesh_product_store_result_v1_t released =
      defer_until_ms > 0u
          ? mesh_product_controller_store_release_job_after_v1(
                dispatcher->config.store, dispatcher->claimed_job.job_id,
                dispatcher->claimed_job.lease_generation, defer_until_ms)
          : mesh_product_controller_store_release_job_v1(
                dispatcher->config.store, dispatcher->claimed_job.job_id,
                dispatcher->claimed_job.lease_generation);
  if (released != MESH_PRODUCT_STORE_OK) {
    dispatcher->faulted = 1u;
    return released == MESH_PRODUCT_STORE_FENCED
               ? MESH_CONTROL_UNKNOWN_COMMIT
               : control_from_store(released);
  }
  dispatcher->counters.released++;
  clear_claim(dispatcher);
  if (set_global_backoff) {
    dispatcher->next_attempt_at_ms =
        now_ms > UINT64_MAX - dispatcher->config.offline_retry_ms
            ? UINT64_MAX
            : now_ms + dispatcher->config.offline_retry_ms;
  }
  return result;
}

static mesh_control_result_t release_claim(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    mesh_control_result_t result) {
  return release_claim_deferred(dispatcher, now_ms, 0u, 1, result);
}

static mesh_control_result_t renew_if_due(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress, int *out_renewed) {
  uint64_t renewed = 0u;
  mesh_product_store_result_v1_t result;
  *out_renewed = 0;
  if (dispatcher->claimed_job.job_id == 0u ||
      (now_ms < dispatcher->claimed_job.lease_expires_at_ms &&
       dispatcher->claimed_job.lease_expires_at_ms - now_ms >
           dispatcher->config.lease_renew_margin_ms))
    return MESH_CONTROL_OK;
  result = mesh_product_controller_store_renew_job_v1(
      dispatcher->config.store, dispatcher->claimed_job.job_id,
      dispatcher->claimed_job.lease_generation, now_ms,
      dispatcher->config.job_lease_ms, &renewed);
  if (result != MESH_PRODUCT_STORE_OK) {
    dispatcher->faulted = 1u;
    return result == MESH_PRODUCT_STORE_FENCED
               ? MESH_CONTROL_UNKNOWN_COMMIT
               : control_from_store(result);
  }
  dispatcher->claimed_job.lease_expires_at_ms = renewed;
  dispatcher->counters.renewed++;
  *out_progress = 1u;
  *out_renewed = 1;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t prepare_authored_frame(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress) {
  mesh_product_store_prepare_delivery_v2_t prepare;
  mesh_product_store_result_v1_t result;
  int renewed = 0;
  mesh_control_result_t renew_result =
      renew_if_due(dispatcher, now_ms, out_progress, &renewed);
  if (renew_result != MESH_CONTROL_OK || renewed) return renew_result;
  if (now_ms >= dispatcher->author_request.expires_at_ms) {
    mesh_mgmt_crypto_wipe(dispatcher->frame, dispatcher->frame_capacity);
    dispatcher->frame_size = 0u;
    dispatcher->author_ready = 0u;
    return release_claim(dispatcher, now_ms, MESH_CONTROL_INVALID_STATE);
  }
  memset(&prepare, 0, sizeof(prepare));
  prepare.job_id = dispatcher->claimed_job.job_id;
  prepare.lease_generation = dispatcher->claimed_job.lease_generation;
  memcpy(prepare.message_id, dispatcher->author_request.message_id,
         sizeof(prepare.message_id));
  memcpy(prepare.resource_digest, dispatcher->author_request.resource_id,
         sizeof(prepare.resource_digest));
  prepare.signed_frame = dispatcher->frame;
  prepare.signed_frame_size = dispatcher->frame_size;
  prepare.issued_at_ms = dispatcher->author_request.issued_at_ms;
  prepare.expires_at_ms = dispatcher->author_request.expires_at_ms;
  prepare.created_at_ms = now_ms < dispatcher->author_request.issued_at_ms
                              ? dispatcher->author_request.issued_at_ms
                              : now_ms;
  result = mesh_product_controller_store_prepare_delivery_v2(
      dispatcher->config.store, &prepare, &dispatcher->delivery);
  if (result == MESH_PRODUCT_STORE_OK) {
    dispatcher->author_ready = 0u;
    dispatcher->prepared_frame = 1u;
    dispatcher->counters.prepared++;
    return MESH_CONTROL_OK;
  }
  if (result == MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED) {
    dispatcher->counters.backpressure++;
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  if (result == MESH_PRODUCT_STORE_IO ||
      result == MESH_PRODUCT_STORE_UNKNOWN_COMMIT) {
    size_t recovered_size = 0u;
    mesh_product_store_result_v1_t recovered =
        mesh_product_controller_store_get_job_delivery_frame_v2(
            dispatcher->config.store, dispatcher->claimed_job.job_id,
            dispatcher->frame, dispatcher->frame_capacity, &recovered_size,
            &dispatcher->delivery);
    if (recovered == MESH_PRODUCT_STORE_OK) {
      dispatcher->frame_size = recovered_size;
      dispatcher->author_ready = 0u;
      dispatcher->prepared_frame = 1u;
      dispatcher->counters.recovered++;
      return MESH_CONTROL_OK;
    }
    if (recovered == MESH_PRODUCT_STORE_NOT_FOUND ||
        recovered == MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED ||
        recovered == MESH_PRODUCT_STORE_IO) {
      dispatcher->counters.backpressure++;
      return MESH_CONTROL_UNKNOWN_COMMIT;
    }
    dispatcher->faulted = 1u;
    return MESH_CONTROL_UNKNOWN_COMMIT;
  }
  dispatcher->faulted = 1u;
  return control_from_store(result);
}

static mesh_control_result_t finish_author(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress) {
  uint64_t token = 0u;
  size_t frame_size = 0u;
  int renewed = 0;
  mesh_control_result_t author_result = MESH_CONTROL_INVALID_STATE;
  mesh_control_result_t result = renew_if_due(dispatcher, now_ms, out_progress,
                                               &renewed);
  if (result != MESH_CONTROL_OK || renewed) return result;
  result = dispatcher->config.take_author(
      dispatcher->config.submit_context, &token, &author_result,
      dispatcher->frame, dispatcher->frame_capacity, &frame_size);
  if (result == MESH_CONTROL_EMPTY) return MESH_CONTROL_OK;
  if (result != MESH_CONTROL_OK || token != dispatcher->author_token) {
    dispatcher->faulted = 1u;
    return result == MESH_CONTROL_OK ? MESH_CONTROL_UNKNOWN_COMMIT : result;
  }
  dispatcher->waiting_author = 0u;
  if (author_result != MESH_CONTROL_OK)
    return release_claim(dispatcher, now_ms, author_result);
  if (frame_size == 0u || frame_size > dispatcher->frame_capacity ||
      now_ms >= dispatcher->author_request.expires_at_ms) {
    mesh_mgmt_crypto_wipe(dispatcher->frame, dispatcher->frame_capacity);
    dispatcher->frame_size = 0u;
    return release_claim(dispatcher, now_ms, MESH_CONTROL_INVALID_STATE);
  }
  dispatcher->frame_size = frame_size;
  dispatcher->author_ready = 1u;
  dispatcher->counters.authored++;
  *out_progress = 1u;
  return prepare_authored_frame(dispatcher, now_ms, out_progress);
}

static mesh_control_result_t submit_prepared_frame(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress) {
  int renewed = 0;
  mesh_product_store_result_v1_t store_result;
  mesh_control_result_t result = renew_if_due(dispatcher, now_ms, out_progress,
                                               &renewed);
  if (result != MESH_CONTROL_OK || renewed) return result;
  if (now_ms >= dispatcher->delivery.expires_at_ms) {
    uint8_t message_id[MESH_CONTROL_ID_SIZE];
    uint8_t frame_digest[MESH_CONTROL_DIGEST_SIZE];
    memcpy(message_id, dispatcher->delivery.message_id, sizeof(message_id));
    memcpy(frame_digest, dispatcher->delivery.signed_frame_digest,
           sizeof(frame_digest));
    store_result = mesh_product_controller_store_expire_delivery_v2(
        dispatcher->config.store, message_id, frame_digest,
        dispatcher->claimed_job.lease_generation, now_ms,
        &dispatcher->delivery);
    if (store_result == MESH_PRODUCT_STORE_OK) {
      dispatcher->counters.expired++;
      clear_claim(dispatcher);
      *out_progress = 1u;
      return MESH_CONTROL_OK;
    }
    if (store_result == MESH_PRODUCT_STORE_IO ||
        store_result == MESH_PRODUCT_STORE_UNKNOWN_COMMIT)
      return MESH_CONTROL_UNKNOWN_COMMIT;
    dispatcher->faulted = 1u;
    return control_from_store(store_result);
  }
  result = dispatcher->config.submit_frame(
      dispatcher->config.submit_context, dispatcher->frame,
      dispatcher->frame_size, &dispatcher->submit_token);
  if (result == MESH_CONTROL_RESOURCE_EXHAUSTED ||
      result == MESH_CONTROL_PROVIDER_UNAVAILABLE) {
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
      dispatcher->counters.backpressure++;
    dispatcher->next_attempt_at_ms =
        now_ms > UINT64_MAX - dispatcher->config.offline_retry_ms
            ? UINT64_MAX
            : now_ms + dispatcher->config.offline_retry_ms;
    return result;
  }
  if (result != MESH_CONTROL_OK || dispatcher->submit_token == 0u) {
    dispatcher->faulted = 1u;
    return result == MESH_CONTROL_OK ? MESH_CONTROL_INVALID_STATE : result;
  }
  dispatcher->waiting_submit = 1u;
  dispatcher->counters.submitted++;
  *out_progress = 1u;
  return MESH_CONTROL_OK;
}

static mesh_control_result_t commit_outbox_durable(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress) {
  uint8_t message_id[MESH_CONTROL_ID_SIZE];
  uint8_t frame_digest[MESH_CONTROL_DIGEST_SIZE];
  int renewed = 0;
  mesh_control_result_t renew_result =
      renew_if_due(dispatcher, now_ms, out_progress, &renewed);
  if (renew_result != MESH_CONTROL_OK || renewed) return renew_result;
  memcpy(message_id, dispatcher->delivery.message_id, sizeof(message_id));
  memcpy(frame_digest, dispatcher->delivery.signed_frame_digest,
         sizeof(frame_digest));
  {
    uint64_t effective_completed_at_ms =
        now_ms < dispatcher->delivery.created_at_ms
            ? dispatcher->delivery.created_at_ms
            : now_ms;
    mesh_product_store_result_v1_t result =
        mesh_product_controller_store_mark_delivery_outbox_durable_v2(
            dispatcher->config.store, message_id, frame_digest,
            dispatcher->claimed_job.lease_generation,
            effective_completed_at_ms, &dispatcher->delivery);
    if (result == MESH_PRODUCT_STORE_OK) {
      dispatcher->counters.durable++;
      clear_claim(dispatcher);
      *out_progress = 1u;
      return MESH_CONTROL_OK;
    }
    if (result == MESH_PRODUCT_STORE_RESOURCE_EXHAUSTED) {
      dispatcher->counters.backpressure++;
      return MESH_CONTROL_RESOURCE_EXHAUSTED;
    }
    if (result == MESH_PRODUCT_STORE_IO ||
        result == MESH_PRODUCT_STORE_UNKNOWN_COMMIT)
      return MESH_CONTROL_UNKNOWN_COMMIT;
    dispatcher->faulted = 1u;
    return control_from_store(result);
  }
}

static mesh_control_result_t finish_submit(
    mesh_product_intent_dispatcher_v1_t *dispatcher, uint64_t now_ms,
    size_t *out_progress) {
  uint64_t token = 0u;
  int renewed = 0;
  mesh_control_result_t durable_result = MESH_CONTROL_INVALID_STATE;
  mesh_control_result_t result = renew_if_due(dispatcher, now_ms, out_progress,
                                               &renewed);
  if (result != MESH_CONTROL_OK || renewed) return result;
  result = dispatcher->config.take_submit(dispatcher->config.submit_context,
                                           &token, &durable_result);
  if (result == MESH_CONTROL_EMPTY) return MESH_CONTROL_OK;
  if (result != MESH_CONTROL_OK || token != dispatcher->submit_token) {
    dispatcher->faulted = 1u;
    return result == MESH_CONTROL_OK ? MESH_CONTROL_UNKNOWN_COMMIT : result;
  }
  dispatcher->waiting_submit = 0u;
  dispatcher->submit_token = 0u;
  if (durable_result == MESH_CONTROL_RESOURCE_EXHAUSTED ||
      durable_result == MESH_CONTROL_PROVIDER_UNAVAILABLE ||
      durable_result == MESH_CONTROL_UNKNOWN_COMMIT) {
    if (durable_result == MESH_CONTROL_RESOURCE_EXHAUSTED)
      dispatcher->counters.backpressure++;
    dispatcher->next_attempt_at_ms =
        now_ms > UINT64_MAX - dispatcher->config.offline_retry_ms
            ? UINT64_MAX
            : now_ms + dispatcher->config.offline_retry_ms;
    return durable_result;
  }
  if (durable_result != MESH_CONTROL_OK) {
    dispatcher->faulted = 1u;
    return durable_result;
  }
  dispatcher->outbox_durable = 1u;
  *out_progress = 1u;
  return commit_outbox_durable(dispatcher, now_ms, out_progress);
}

mesh_control_result_t mesh_product_intent_dispatcher_init_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher,
    const mesh_product_intent_dispatcher_config_v1_t *config) {
  if (!dispatcher || dispatcher->initialized || !config_valid(config))
    return MESH_CONTROL_INVALID_ARG;
  memset(dispatcher, 0, sizeof(*dispatcher));
  dispatcher->payload_capacity = config->store->config.max_job_bytes;
  dispatcher->frame_capacity = MESH_CONTROL_MAX_FRAME_SIZE_V1;
  dispatcher->payload = (uint8_t *)calloc(1u, dispatcher->payload_capacity);
  dispatcher->frame = (uint8_t *)calloc(1u, dispatcher->frame_capacity);
  if (!dispatcher->payload || !dispatcher->frame) {
    free(dispatcher->payload);
    free(dispatcher->frame);
    memset(dispatcher, 0, sizeof(*dispatcher));
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  dispatcher->config = *config;
  dispatcher->accepting = 1u;
  dispatcher->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_dispatcher_poll_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher, size_t *out_progress) {
  mesh_product_intent_job_v1_t job;
  mesh_product_store_result_v1_t store_result;
  mesh_control_result_t result;
  size_t recovered_size = 0u;
  uint64_t now_ms;
  if (out_progress) *out_progress = 0u;
  if (!dispatcher || !dispatcher->initialized || dispatcher->faulted ||
      !out_progress)
    return MESH_CONTROL_INVALID_ARG;
  now_ms = dispatcher->config.now_ms(dispatcher->config.now_context);
  if (now_ms == 0u) return MESH_CONTROL_INVALID_STATE;
  /* Guard local retry backoff against NTP wall-clock backward jumps. */
  if (dispatcher->next_attempt_at_ms > now_ms &&
      dispatcher->next_attempt_at_ms - now_ms >
          dispatcher->config.offline_retry_ms) {
    dispatcher->next_attempt_at_ms =
        now_ms > UINT64_MAX - dispatcher->config.offline_retry_ms
            ? UINT64_MAX
            : now_ms + dispatcher->config.offline_retry_ms;
  }
  if (dispatcher->outbox_durable)
    return commit_outbox_durable(dispatcher, now_ms, out_progress);
  if (dispatcher->waiting_submit)
    return finish_submit(dispatcher, now_ms, out_progress);
  if (dispatcher->prepared_frame) {
    if (now_ms < dispatcher->next_attempt_at_ms) {
      int renewed = 0;
      return renew_if_due(dispatcher, now_ms, out_progress, &renewed);
    }
    return submit_prepared_frame(dispatcher, now_ms, out_progress);
  }
  if (dispatcher->author_ready)
    return prepare_authored_frame(dispatcher, now_ms, out_progress);
  if (dispatcher->waiting_author)
    return finish_author(dispatcher, now_ms, out_progress);
  if (!dispatcher->accepting || now_ms < dispatcher->next_attempt_at_ms)
    return MESH_CONTROL_OK;
  store_result = mesh_product_controller_store_claim_job_v1(
      dispatcher->config.store, now_ms, dispatcher->config.job_lease_ms,
      dispatcher->payload, dispatcher->payload_capacity,
      &dispatcher->claimed_job);
  if (store_result == MESH_PRODUCT_STORE_NOT_FOUND) return MESH_CONTROL_OK;
  if (store_result != MESH_PRODUCT_STORE_OK)
    return control_from_store(store_result);
  dispatcher->counters.claimed++;
  *out_progress = 1u;
  result = mesh_product_intent_job_decode_v1(
      dispatcher->payload, dispatcher->claimed_job.payload_size, &job);
  if (result != MESH_CONTROL_OK ||
      job.sequence != dispatcher->claimed_job.sequence ||
      memcmp(job.target_node_id, dispatcher->claimed_job.target_node_id,
             sizeof(job.target_node_id)) != 0) {
    dispatcher->counters.corrupt++;
    dispatcher->faulted = 1u;
    return MESH_CONTROL_INVALID_STATE;
  }
  store_result = mesh_product_controller_store_get_job_delivery_frame_v2(
      dispatcher->config.store, dispatcher->claimed_job.job_id,
      dispatcher->frame, dispatcher->frame_capacity, &recovered_size,
      &dispatcher->delivery);
  if (store_result == MESH_PRODUCT_STORE_OK) {
    dispatcher->frame_size = recovered_size;
    dispatcher->prepared_frame = 1u;
    dispatcher->counters.recovered++;
    return MESH_CONTROL_OK;
  }
  if (store_result != MESH_PRODUCT_STORE_NOT_FOUND) {
    dispatcher->faulted = 1u;
    return control_from_store(store_result);
  }
  result = dispatcher->config.target_active(
      dispatcher->config.target_active_context, job.target_node_id);
  if (result == MESH_CONTROL_EMPTY ||
      result == MESH_CONTROL_PROVIDER_UNAVAILABLE) {
    uint64_t defer_until_ms =
        now_ms > (uint64_t)INT64_MAX - dispatcher->config.offline_retry_ms
            ? (uint64_t)INT64_MAX
            : now_ms + dispatcher->config.offline_retry_ms;
    dispatcher->counters.offline++;
    return release_claim_deferred(dispatcher, now_ms, defer_until_ms, 0,
                                  MESH_CONTROL_OK);
  }
  if (result != MESH_CONTROL_OK)
    return release_claim(dispatcher, now_ms, result);
  memset(&dispatcher->author_request, 0,
         sizeof(dispatcher->author_request));
  dispatcher->author_request.action = job.action;
  dispatcher->author_request.resource_kind = job.resource_kind;
  memcpy(dispatcher->author_request.request_id, job.request_id,
         sizeof(job.request_id));
  memcpy(dispatcher->author_request.mesh_id, job.mesh_id,
         sizeof(job.mesh_id));
  memcpy(dispatcher->author_request.origin_node_id,
         dispatcher->config.origin_node_id, sizeof(job.target_node_id));
  memcpy(dispatcher->author_request.session_id,
         dispatcher->config.controller_session_id,
         sizeof(dispatcher->author_request.session_id));
  memcpy(dispatcher->author_request.target_node_id, job.target_node_id,
         sizeof(job.target_node_id));
  memcpy(dispatcher->author_request.resource_id, job.resource_id,
         sizeof(job.resource_id));
  dispatcher->author_request.epoch = job.generation;
  dispatcher->author_request.sequence = job.sequence;
  dispatcher->author_request.precondition_epoch = job.precondition_generation;
  dispatcher->author_request.issued_at_ms = now_ms;
  if (now_ms > UINT64_MAX - dispatcher->config.command_lifetime_ms)
    return release_claim(dispatcher, now_ms, MESH_CONTROL_INVALID_STATE);
  dispatcher->author_request.expires_at_ms =
      now_ms + dispatcher->config.command_lifetime_ms;
  dispatcher->author_request.principal_epoch =
      dispatcher->config.principal_epoch;
  dispatcher->author_request.incarnation = dispatcher->config.incarnation;
  dispatcher->author_request.certificate_serial =
      dispatcher->config.certificate_serial;
  dispatcher->author_request.document = job.document;
  dispatcher->author_request.document_size = job.document_size;
  if (dispatcher->config.random_bytes(
          dispatcher->config.random_context,
          dispatcher->author_request.message_id,
          sizeof(dispatcher->author_request.message_id)) != 0 ||
      bytes_zero(dispatcher->author_request.message_id,
                 sizeof(dispatcher->author_request.message_id)))
    return release_claim(dispatcher, now_ms, MESH_CONTROL_INVALID_STATE);
  result = dispatcher->config.author(dispatcher->config.submit_context,
                                     &dispatcher->author_request,
                                     &dispatcher->author_token);
  if (result == MESH_CONTROL_UNKNOWN_COMMIT) {
    dispatcher->faulted = 1u;
    return result;
  }
  if (result != MESH_CONTROL_OK || dispatcher->author_token == 0u) {
    if (result == MESH_CONTROL_RESOURCE_EXHAUSTED)
      dispatcher->counters.backpressure++;
    return release_claim(
        dispatcher, now_ms,
        result == MESH_CONTROL_OK ? MESH_CONTROL_INVALID_STATE : result);
  }
  dispatcher->waiting_author = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_dispatcher_get_stats_v1(
    const mesh_product_intent_dispatcher_v1_t *dispatcher,
    mesh_product_intent_dispatcher_stats_v1_t *out_stats) {
  if (!dispatcher || !dispatcher->initialized || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  *out_stats = dispatcher->counters;
  out_stats->waiting_author = dispatcher->waiting_author;
  out_stats->prepared_frame = dispatcher->prepared_frame;
  out_stats->waiting_submit = dispatcher->waiting_submit;
  out_stats->faulted = dispatcher->faulted;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_intent_dispatcher_stop_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher) {
  if (!dispatcher || !dispatcher->initialized)
    return MESH_CONTROL_INVALID_ARG;
  dispatcher->accepting = 0u;
  return dispatcher->claimed_job.job_id != 0u
             ? MESH_CONTROL_RESOURCE_EXHAUSTED
             : MESH_CONTROL_OK;
}

void mesh_product_intent_dispatcher_destroy_v1(
    mesh_product_intent_dispatcher_v1_t *dispatcher) {
  if (!dispatcher || !dispatcher->initialized ||
      dispatcher->claimed_job.job_id != 0u)
    return;
  if (dispatcher->payload) {
    mesh_mgmt_crypto_wipe(dispatcher->payload, dispatcher->payload_capacity);
    free(dispatcher->payload);
  }
  if (dispatcher->frame) {
    mesh_mgmt_crypto_wipe(dispatcher->frame, dispatcher->frame_capacity);
    free(dispatcher->frame);
  }
  memset(dispatcher, 0, sizeof(*dispatcher));
}
