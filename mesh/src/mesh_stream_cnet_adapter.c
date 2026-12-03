#include "mesh_stream_cnet_adapter.h"

#include <string.h>
#include <core/clock.h>

/* Bind frames share an 8-byte length/type/version/reserved prefix. */
#define BIND_TICKET_OFFSET 8u

static int same_connection(cnet_connection a, cnet_connection b) {
  return a.slot == b.slot && a.generation == b.generation;
}

static mesh_stream_bind_result_t export_binding(cnet_client *client, cnet_connection connection,
                                                uint8_t output[32]) {
  static const char required_version[] = "TLSv1.3";
  char version[sizeof(required_version)] = {0};
  size_t length = 0u;
  int status = cnet_tls_negotiated_version(client, connection, version,
                                           sizeof(version), &length);
  if (status != SALTS_OK)
    return status == SALTS_ENOTSUP || status == SALTS_EMSGSIZE
               ? MESH_STREAM_BIND_TLS_REQUIRED : MESH_STREAM_BIND_CHANNEL_EXPORT_FAILED;
  if (length != sizeof(required_version) - 1u ||
      memcmp(version, required_version, sizeof(required_version)) != 0)
    return MESH_STREAM_BIND_TLS_REQUIRED;
  status = cnet_tls_export_channel_binding(client, connection, output);
  if (status == SALTS_OK)
    return MESH_STREAM_BIND_OK;
  return status == SALTS_ENOTSUP ? MESH_STREAM_BIND_TLS_REQUIRED
                                 : MESH_STREAM_BIND_CHANNEL_EXPORT_FAILED;
}

static mesh_stream_bind_result_t fail_bind(mesh_stream_cnet_bind_v1_t *bind,
                                           mesh_stream_bind_result_t result, uint64_t now_ms) {
  if (bind->challenge_live) {
    (void)mesh_stream_bind_responder_abort_init_v1(bind->store, bind->accepted_init,
                                                   sizeof(bind->accepted_init), now_ms);
    bind->challenge_live = 0u;
  }
  mesh_mgmt_crypto_wipe(&bind->initiator, sizeof(bind->initiator));
  mesh_mgmt_crypto_wipe(&bind->ticket, sizeof(bind->ticket));
  mesh_mgmt_crypto_wipe(bind->channel_binding, sizeof(bind->channel_binding));
  mesh_mgmt_crypto_wipe(bind->accepted_init, sizeof(bind->accepted_init));
  bind->pending_bytes = 0u;
  bind->authorization_generation=0u;
  bind->request_started_ms=0u;
  bind->local_deadline_ms=0u;
  bind->state = MESH_STREAM_CNET_FAILED;
  bind->last_result = result;
  return result;
}

static mesh_stream_bind_result_t validate_binding(mesh_stream_cnet_bind_v1_t *bind,
                                                   uint64_t now_ms) {
  uint8_t current[32] = {0};
  mesh_stream_bind_result_t result;
  if (now_ms == 0u)
    return fail_bind(bind, MESH_STREAM_BIND_INVALID_ARG, now_ms);
  result = export_binding(bind->client, bind->connection, current);
  if (result == MESH_STREAM_BIND_OK &&
      !mesh_mgmt_crypto_equal_32(current, bind->channel_binding))
    result = MESH_STREAM_BIND_CHANNEL_MISMATCH;
  mesh_mgmt_crypto_wipe(current, sizeof(current));
  if (result != MESH_STREAM_BIND_OK)
    return fail_bind(bind, result, now_ms);
  return MESH_STREAM_BIND_OK;
}

static mesh_stream_bind_result_t submit(mesh_stream_cnet_bind_v1_t *bind,
                                         const uint8_t *wire, size_t len,
                                         mesh_stream_cnet_state_v1_t state, uint64_t now_ms) {
  mem_buffer_t *buffer = mem_get_buffer(mem_global(), len);
  int status;
  if (!buffer)
    return fail_bind(bind, MESH_STREAM_BIND_RESOURCE_EXHAUSTED, now_ms);
  memcpy(mem_buffer_data(buffer), wire, len);
  mem_set_used(buffer, len);
  status = cnet_send_buffer(bind->client, bind->connection, buffer);
  mem_buffer_release(buffer);
  if (status != SALTS_OK)
    return fail_bind(bind, MESH_STREAM_BIND_IO_FAILED, now_ms);
  bind->pending_bytes = len;
  bind->state = state;
  bind->last_result = MESH_STREAM_BIND_OK;
  return MESH_STREAM_BIND_OK;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_init_v1(
    mesh_stream_cnet_bind_v1_t *bind, cnet_client *client, cnet_connection connection,
    mesh_stream_cnet_role_v1_t role, mesh_stream_bind_store_v1_t *responder_store,
    const mesh_service_authorizer_v1_t *initiator_authority) {
  uint8_t exporter[32] = {0};
  mesh_stream_bind_result_t result;
  if (!bind || !client || !client->impl || bind->state != MESH_STREAM_CNET_UNINITIALIZED ||
      (role != MESH_STREAM_CNET_ROLE_INITIATOR && role != MESH_STREAM_CNET_ROLE_RESPONDER) ||
      (role == MESH_STREAM_CNET_ROLE_RESPONDER && (!responder_store || !responder_store->entries || initiator_authority)) ||
      (role == MESH_STREAM_CNET_ROLE_INITIATOR && (responder_store || !initiator_authority || !initiator_authority->authorize)))
    return MESH_STREAM_BIND_INVALID_ARG;
  result = export_binding(client, connection, exporter);
  if (result == MESH_STREAM_BIND_OK) {
    bind->client = client;
    bind->connection = connection;
    bind->role = role;
    bind->store = responder_store;
    if(initiator_authority) bind->initiator_authority=*initiator_authority;
    memcpy(bind->channel_binding, exporter, sizeof(exporter));
    bind->state = MESH_STREAM_CNET_READY;
  }
  mesh_mgmt_crypto_wipe(exporter, sizeof(exporter));
  return result;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_start_v1(
    mesh_stream_cnet_bind_v1_t *bind, const mesh_stream_bind_requester_ticket_v1_t *delivery,
    const uint8_t private_key[32], uint64_t now_ms) {
  uint8_t wire[MESH_STREAM_BIND_INIT_SIZE] = {0};
  mesh_stream_bind_result_t result;
  if (!bind || !delivery || !private_key)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (bind->state != MESH_STREAM_CNET_READY || bind->role != MESH_STREAM_CNET_ROLE_INITIATOR)
    return MESH_STREAM_BIND_INVALID_STATE;
  result = validate_binding(bind, now_ms);
  if(result==MESH_STREAM_BIND_OK) {
    if(now_ms<delivery->request_started_ms || now_ms>=delivery->deadline_ms)
      result=MESH_STREAM_BIND_EXPIRED;
    else if(!delivery->authorization_generation ||
        mesh_stream_bind_authorization_v1(&bind->initiator_authority,&delivery->ticket.claims)!=
            delivery->authorization_generation)
      result=MESH_STREAM_BIND_AUTH_FAILED;
    else {
      bind->authorization_generation=delivery->authorization_generation;
      bind->request_started_ms=delivery->request_started_ms;
      bind->local_deadline_ms=delivery->deadline_ms;
    }
  }
  if (result == MESH_STREAM_BIND_OK)
    result = mesh_stream_bind_initiator_start_v1(&bind->initiator, &delivery->ticket, private_key,
                                                   bind->channel_binding, wire);
  if (result == MESH_STREAM_BIND_OK)
    result = submit(bind, wire, sizeof(wire), MESH_STREAM_CNET_INIT_PENDING, now_ms);
  else
    result = fail_bind(bind, result, now_ms);
  mesh_mgmt_crypto_wipe(wire, sizeof(wire));
  return result;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_accept_v1(
    mesh_stream_cnet_bind_v1_t *bind, const uint8_t *init, size_t len,
    const uint8_t private_key[32], uint64_t now_ms) {
  uint8_t wire[MESH_STREAM_BIND_ACCEPT_SIZE] = {0};
  mesh_stream_bind_result_t result;
  if (!bind || !init || !private_key)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (bind->state != MESH_STREAM_CNET_READY || bind->role != MESH_STREAM_CNET_ROLE_RESPONDER)
    return MESH_STREAM_BIND_INVALID_STATE;
  result = validate_binding(bind, now_ms);
  if (result == MESH_STREAM_BIND_OK)
    result = mesh_stream_bind_responder_accept_v1(bind->store, init, len, private_key,
                                                   bind->channel_binding, now_ms, wire);
  if (result == MESH_STREAM_BIND_OK) {
    memcpy(bind->accepted_init, init, sizeof(bind->accepted_init));
    bind->challenge_live = 1u;
    result = submit(bind, wire, sizeof(wire), MESH_STREAM_CNET_ACCEPT_PENDING, now_ms);
  } else {
    result = fail_bind(bind, result, now_ms);
  }
  mesh_mgmt_crypto_wipe(wire, sizeof(wire));
  return result;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_confirm_v1(
    mesh_stream_cnet_bind_v1_t *bind, const uint8_t *accept, size_t len,
    const uint8_t private_key[32], uint64_t now_ms) {
  uint8_t wire[MESH_STREAM_BIND_CONFIRM_SIZE] = {0};
  mesh_stream_bind_result_t result;
  if (!bind || !accept || !private_key)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (bind->state != MESH_STREAM_CNET_WAIT_ACCEPT)
    return MESH_STREAM_BIND_INVALID_STATE;
  result = validate_binding(bind, now_ms);
  if (result == MESH_STREAM_BIND_OK &&
      (now_ms<bind->request_started_ms || now_ms>=bind->local_deadline_ms))
    result = MESH_STREAM_BIND_EXPIRED;
  if(result==MESH_STREAM_BIND_OK &&
     mesh_stream_bind_authorization_v1(&bind->initiator_authority,&bind->initiator.ticket.claims)!=
         bind->authorization_generation) result=MESH_STREAM_BIND_AUTH_FAILED;
  if (result == MESH_STREAM_BIND_OK)
    result = mesh_stream_bind_initiator_confirm_v1(&bind->initiator, accept, len, private_key,
                                                     bind->channel_binding, wire);
  if (result == MESH_STREAM_BIND_OK)
    result = submit(bind, wire, sizeof(wire), MESH_STREAM_CNET_CONFIRM_PENDING, now_ms);
  else
    result = fail_bind(bind, result, now_ms);
  mesh_mgmt_crypto_wipe(wire, sizeof(wire));
  return result;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_finish_v1(
    mesh_stream_cnet_bind_v1_t *bind, const uint8_t *confirm, size_t len, uint64_t now_ms) {
  mesh_stream_bind_result_t result;
  if (!bind || !confirm)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (bind->state != MESH_STREAM_CNET_WAIT_CONFIRM)
    return MESH_STREAM_BIND_INVALID_STATE;
  result = validate_binding(bind, now_ms);
  if (result == MESH_STREAM_BIND_OK &&
      (len != MESH_STREAM_BIND_CONFIRM_SIZE ||
       !mesh_mgmt_crypto_equal_32(confirm + BIND_TICKET_OFFSET,
                                   bind->accepted_init + BIND_TICKET_OFFSET)))
    result = MESH_STREAM_BIND_AUTH_FAILED;
  if (result == MESH_STREAM_BIND_OK)
    result = mesh_stream_bind_responder_finish_v1(bind->store, confirm, len,
                                                   bind->channel_binding, now_ms, &bind->ticket);
  if (result != MESH_STREAM_BIND_OK)
    return fail_bind(bind, result, now_ms);
  mesh_mgmt_crypto_wipe(bind->accepted_init, sizeof(bind->accepted_init));
  bind->challenge_live = 0u;
  bind->state = MESH_STREAM_CNET_AUTHENTICATED;
  return MESH_STREAM_BIND_OK;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_complete_send_v1(
    mesh_stream_cnet_bind_v1_t *bind, cnet_connection connection, int status,
    size_t bytes, uint64_t now_ms) {
  mesh_stream_bind_result_t result;
  if (!bind)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (!same_connection(connection, bind->connection) || bind->pending_bytes == 0u)
    return MESH_STREAM_BIND_INVALID_STATE;
  if (status != SALTS_OK || bytes != bind->pending_bytes)
    return fail_bind(bind, MESH_STREAM_BIND_IO_FAILED, now_ms);
  result = validate_binding(bind, now_ms);
  if (result != MESH_STREAM_BIND_OK)
    return result;
  if (bind->state == MESH_STREAM_CNET_INIT_PENDING) {
    bind->state = MESH_STREAM_CNET_WAIT_ACCEPT;
  } else if (bind->state == MESH_STREAM_CNET_ACCEPT_PENDING) {
    bind->state = MESH_STREAM_CNET_WAIT_CONFIRM;
  } else if (bind->state == MESH_STREAM_CNET_CONFIRM_PENDING) {
    if (now_ms<bind->request_started_ms || now_ms>=bind->local_deadline_ms)
      return fail_bind(bind, MESH_STREAM_BIND_EXPIRED, now_ms);
    if(mesh_stream_bind_authorization_v1(&bind->initiator_authority,&bind->initiator.ticket.claims)!=
       bind->authorization_generation) return fail_bind(bind,MESH_STREAM_BIND_AUTH_FAILED,now_ms);
    bind->ticket = bind->initiator.ticket;
    mesh_mgmt_crypto_wipe(&bind->initiator, sizeof(bind->initiator));
    bind->state = MESH_STREAM_CNET_AUTHENTICATED;
  } else {
    return fail_bind(bind, MESH_STREAM_BIND_INVALID_STATE, now_ms);
  }
  bind->pending_bytes = 0u;
  return MESH_STREAM_BIND_OK;
}

mesh_stream_bind_result_t mesh_stream_cnet_bind_abort_v1(
    mesh_stream_cnet_bind_v1_t *bind, cnet_connection connection, uint64_t now_ms) {
  if (!bind)
    return MESH_STREAM_BIND_INVALID_ARG;
  if (bind->state == MESH_STREAM_CNET_UNINITIALIZED || !same_connection(connection, bind->connection))
    return MESH_STREAM_BIND_INVALID_STATE;
  return fail_bind(bind, MESH_STREAM_BIND_IO_FAILED, now_ms);
}

int mesh_stream_cnet_bind_authorizes_v1(
    const mesh_stream_cnet_bind_v1_t *bind,
    const mesh_stream_channel_admission_v1_t *admission, uint64_t now_ms) {
  uint8_t exporter[32] = {0};
  const mesh_stream_bind_claims_v1_t *claims;
  const uint8_t *remote;
  int matches;
  if (!bind || !admission || bind->state != MESH_STREAM_CNET_AUTHENTICATED || now_ms == 0u)
    return 0;
  claims = &bind->ticket.claims;
  if(bind->role==MESH_STREAM_CNET_ROLE_RESPONDER) {
    if(!mesh_stream_bind_ticket_current_v1(bind->store,&bind->ticket,now_ms)) return 0;
  } else if(now_ms<bind->request_started_ms || now_ms>=bind->local_deadline_ms ||
            !bind->authorization_generation ||
            mesh_stream_bind_authorization_v1(&bind->initiator_authority,claims)!=
              bind->authorization_generation) return 0;
  remote = bind->role == MESH_STREAM_CNET_ROLE_INITIATOR ? claims->responder_node_id
                                                        : claims->initiator_node_id;
  matches = export_binding(bind->client, bind->connection, exporter) == MESH_STREAM_BIND_OK &&
            mesh_mgmt_crypto_equal_32(exporter, bind->channel_binding) &&
            mesh_mgmt_crypto_equal_32(remote, admission->remote_peer_id) &&
            mesh_mgmt_crypto_equal_16(claims->stream_id, admission->stream_id) &&
            mesh_mgmt_crypto_equal_32(claims->mesh_id_hash,admission->mesh_id_hash) &&
            mesh_service_scope_equal_v1(&claims->service,&admission->service) &&
            claims->stream_epoch == admission->stream_epoch &&
            claims->admission_generation == admission->generation;
  mesh_mgmt_crypto_wipe(exporter, sizeof(exporter));
  return matches;
}

mesh_stream_channel_v1_t *mesh_stream_cnet_channel_borrow_v1(
    const mesh_stream_cnet_channel_v1_t *adapter) {
  mesh_stream_channel_v1_t *channel = NULL;
  if (!adapter)
    return NULL;
  if (!adapter->registry)
    return (mesh_stream_channel_v1_t *)&adapter->channel;
  if (mesh_stream_registry_borrow_channel_v1(adapter->registry, adapter->registry_handle,
                                             &channel) != MESH_STREAM_REGISTRY_OK)
    return NULL;
  return channel;
}

static int channel_binding_is_current(const mesh_stream_cnet_channel_v1_t *adapter) {
  return adapter->binding && adapter->binding->client == adapter->client &&
         same_connection(adapter->binding->connection, adapter->connection);
}

static int channel_is_authorized(const mesh_stream_cnet_channel_v1_t *adapter, uint64_t now_ms) {
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  return channel && channel->state == MESH_STREAM_CHANNEL_READY &&
         channel_binding_is_current(adapter) &&
         mesh_stream_cnet_bind_authorizes_v1(adapter->binding, &channel->admission, now_ms);
}

static void retire_channel_binding(mesh_stream_cnet_channel_v1_t *adapter, uint64_t now_ms) {
  if (channel_binding_is_current(adapter))
    (void)mesh_stream_cnet_bind_abort_v1(adapter->binding, adapter->connection, now_ms);
}

static void retire_channel_owner(mesh_stream_cnet_channel_v1_t *adapter, uint64_t now_ms) {
  if (adapter->registry)
    (void)mesh_stream_registry_close_v1(adapter->registry, adapter->registry_handle);
  else
    retire_channel_binding(adapter, now_ms);
}

static int channel_set_hwm(void *context, size_t bytes) {
  mesh_stream_cnet_channel_v1_t *adapter = context;
  return adapter->policy.set_send_hwm(adapter->policy.context, bytes);
}

static int channel_set_timeout(void *context, uint64_t timeout_ms) {
  mesh_stream_cnet_channel_v1_t *adapter = context;
  return adapter->policy.set_receive_timeout(adapter->policy.context, timeout_ms);
}

static int channel_send_control(void *context, const uint8_t *bytes, size_t len, uint64_t token) {
  mesh_stream_cnet_channel_v1_t *adapter = context;
  mem_buffer_t *buffer;
  int status;
  if (!channel_is_authorized(adapter, monotonic_ms()))
    return SALTS_EPERM;
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  if (!channel || !channel->transport.send_pending ||
      token != channel->transport.pending_send_token)
    return SALTS_EINVAL;
  buffer = mem_get_buffer(mem_global(), len);
  if (!buffer)
    return SALTS_ENOMEM;
  memcpy(mem_buffer_data(buffer), bytes, len);
  mem_set_used(buffer, len);
  status = cnet_send_buffer(adapter->client, adapter->connection, buffer);
  mem_buffer_release(buffer);
  return status;
}

static int channel_deliver_event(void *context, const mesh_stream_receive_event_v1_t *event) {
  mesh_stream_cnet_channel_v1_t *adapter = context;
  if (!channel_is_authorized(adapter, monotonic_ms()))
    return SALTS_EPERM;
  return adapter->on_event(adapter->event_context, event);
}

static mesh_stream_channel_result_t validate_channel_lifetime(
    const mesh_stream_cnet_channel_v1_t *adapter, cnet_connection connection,
    uint64_t admission_generation, uint64_t now_ms) {
  if (!adapter || admission_generation == 0u || now_ms == 0u)
    return MESH_STREAM_CHANNEL_INVALID_ARG;
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  if (!channel || channel->state == MESH_STREAM_CHANNEL_UNINITIALIZED || !adapter->client ||
      !same_connection(adapter->connection, connection))
    return MESH_STREAM_CHANNEL_INVALID_STATE;
  if (channel->admission.generation != admission_generation)
    return MESH_STREAM_CHANNEL_STALE_ADMISSION;
  return MESH_STREAM_CHANNEL_OK;
}

static mesh_stream_channel_result_t require_channel_authorization(
    mesh_stream_cnet_channel_v1_t *adapter, uint64_t now_ms) {
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  if (!channel || channel->state != MESH_STREAM_CHANNEL_READY)
    return MESH_STREAM_CHANNEL_INVALID_STATE;
  if (channel_is_authorized(adapter, now_ms))
    return MESH_STREAM_CHANNEL_OK;
  (void)mesh_stream_channel_revoke_v1(channel, channel->admission.generation);
  retire_channel_owner(adapter, now_ms);
  return MESH_STREAM_CHANNEL_AUTH_REQUIRED;
}

static mesh_stream_channel_result_t finish_channel_operation(
    mesh_stream_cnet_channel_v1_t *adapter, mesh_stream_channel_result_t result, uint64_t now_ms) {
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  if (channel && channel->state != MESH_STREAM_CHANNEL_READY)
    retire_channel_owner(adapter, now_ms);
  return result;
}

static void clear_channel_route(mesh_stream_cnet_channel_v1_t *adapter) {
  adapter->binding = NULL;
  adapter->client = NULL;
  adapter->registry = NULL;
  memset(&adapter->registry_handle, 0, sizeof(adapter->registry_handle));
  memset(&adapter->connection, 0, sizeof(adapter->connection));
  memset(&adapter->policy, 0, sizeof(adapter->policy));
  adapter->on_event = NULL;
  adapter->event_context = NULL;
}

static mesh_stream_channel_result_t prepare_channel_route(
    mesh_stream_cnet_channel_v1_t *adapter, mesh_stream_cnet_bind_v1_t *binding,
    const mesh_stream_channel_admission_v1_t *admission,
    const mesh_stream_transport_config_v1_t *config,
    const mesh_stream_transport_io_v1_t *policy, uint64_t now_ms,
    mesh_stream_transport_event_fn on_event, void *event_context,
    mesh_stream_transport_io_v1_t *io) {
  if (!adapter || !binding || !admission || !config || !policy || !on_event || now_ms == 0u ||
      policy->send || policy->recv || policy->release_recv ||
      !policy->set_send_hwm || !policy->set_receive_timeout)
    return MESH_STREAM_CHANNEL_INVALID_ARG;
  if (adapter->registry || adapter->channel.state != MESH_STREAM_CHANNEL_UNINITIALIZED ||
      adapter->channel.transport.buffer)
    return MESH_STREAM_CHANNEL_INVALID_STATE;
  if (!mesh_stream_cnet_bind_authorizes_v1(binding, admission, now_ms))
    return MESH_STREAM_CHANNEL_AUTH_REQUIRED;
  adapter->binding = binding;
  adapter->client = binding->client;
  adapter->connection = binding->connection;
  adapter->policy = *policy;
  adapter->on_event = on_event;
  adapter->event_context = event_context;
  io->context = adapter;
  io->set_send_hwm = channel_set_hwm;
  io->set_receive_timeout = channel_set_timeout;
  return MESH_STREAM_CHANNEL_OK;
}

mesh_stream_channel_result_t mesh_stream_cnet_channel_init_v1(
    mesh_stream_cnet_channel_v1_t *adapter, mesh_stream_cnet_bind_v1_t *binding,
    const mesh_stream_channel_admission_v1_t *admission,
    const mesh_stream_transport_config_v1_t *config,
    const mesh_stream_transport_io_v1_t *policy, uint64_t now_ms,
    mesh_stream_transport_event_fn on_event, void *event_context) {
  mesh_stream_transport_io_v1_t io = {0};
  mesh_stream_channel_result_t result = prepare_channel_route(adapter, binding, admission,
      config, policy, now_ms, on_event, event_context, &io);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  result = mesh_stream_channel_init_async_v1(&adapter->channel, admission, config, &io,
                                             channel_send_control, channel_deliver_event, adapter);
  if (result != MESH_STREAM_CHANNEL_OK)
    clear_channel_route(adapter);
  return result;
}

static void registry_retire_binding(void *context) {
  retire_channel_binding(context, monotonic_ms());
}

mesh_stream_registry_result_t mesh_stream_cnet_channel_register_v1(
    mesh_stream_cnet_channel_v1_t *adapter, mesh_stream_registry_v1_t *registry,
    mesh_stream_cnet_bind_v1_t *binding, const mesh_stream_channel_admission_v1_t *admission,
    const mesh_stream_transport_config_v1_t *config,
    const mesh_stream_transport_io_v1_t *policy, uint64_t now_ms,
    mesh_stream_transport_event_fn on_event, void *event_context,
    mesh_stream_channel_handle_v1_t *out_handle) {
  mesh_stream_registry_async_open_v1_t request = {0};
  mesh_stream_registry_result_t result;
  mesh_stream_channel_result_t prepared;
  if (adapter && out_handle == &adapter->registry_handle)
    return MESH_STREAM_REGISTRY_INVALID_ARG;
  if (out_handle)
    memset(out_handle, 0, sizeof(*out_handle));
  if (!registry || !out_handle)
    return MESH_STREAM_REGISTRY_INVALID_ARG;
  prepared = prepare_channel_route(adapter, binding, admission, config, policy, now_ms,
      on_event, event_context, &request.channel.io);
  if (prepared != MESH_STREAM_CHANNEL_OK) {
    if (prepared == MESH_STREAM_CHANNEL_AUTH_REQUIRED)
      return MESH_STREAM_REGISTRY_AUTH_REQUIRED;
    return prepared == MESH_STREAM_CHANNEL_INVALID_ARG ? MESH_STREAM_REGISTRY_INVALID_ARG
                                                        : MESH_STREAM_REGISTRY_INVALID_STATE;
  }
  request.channel.admission = *admission;
  request.channel.transport = *config;
  request.channel.on_event = channel_deliver_event;
  request.channel.event_context = adapter;
  request.send_async = channel_send_control;
  request.on_retire = registry_retire_binding;
  request.retire_context = adapter;
  result = mesh_stream_registry_open_async_v1(registry, &request, out_handle);
  if (result != MESH_STREAM_REGISTRY_OK) {
    clear_channel_route(adapter);
    return result;
  }
  adapter->registry = registry;
  adapter->registry_handle = *out_handle;
  return MESH_STREAM_REGISTRY_OK;
}

mesh_stream_channel_result_t mesh_stream_cnet_channel_revalidate_v1(
    mesh_stream_cnet_channel_v1_t *adapter,cnet_connection connection,
    uint64_t admission_generation,uint64_t now_ms) {
  mesh_stream_channel_result_t rc=validate_channel_lifetime(adapter,connection,admission_generation,now_ms);
  return rc==MESH_STREAM_CHANNEL_OK ? require_channel_authorization(adapter,now_ms) : rc;
}

mesh_stream_channel_result_t mesh_stream_cnet_channel_feed_v1(
    mesh_stream_cnet_channel_v1_t *adapter, cnet_connection connection,
    uint64_t admission_generation, const uint8_t *bytes, size_t len,
    uint64_t now_ms, size_t *out_frames) {
  mesh_stream_channel_result_t result;
  if (!out_frames || (!bytes && len != 0u))
    return MESH_STREAM_CHANNEL_INVALID_ARG;
  *out_frames = 0u;
  result = validate_channel_lifetime(adapter, connection, admission_generation, now_ms);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  result = require_channel_authorization(adapter, now_ms);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  return finish_channel_operation(adapter,
      mesh_stream_channel_feed_v1(mesh_stream_cnet_channel_borrow_v1(adapter),
                                  admission_generation, bytes, len, out_frames),
      now_ms);
}

mesh_stream_channel_result_t mesh_stream_cnet_channel_complete_send_v1(
    mesh_stream_cnet_channel_v1_t *adapter, cnet_connection connection,
    uint64_t admission_generation, uint64_t token, int status, size_t bytes,
    uint64_t now_ms, size_t *out_frames) {
  mesh_stream_channel_result_t result;
  if (!out_frames)
    return MESH_STREAM_CHANNEL_INVALID_ARG;
  *out_frames = 0u;
  result = validate_channel_lifetime(adapter, connection, admission_generation, now_ms);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  mesh_stream_channel_v1_t *channel = mesh_stream_cnet_channel_borrow_v1(adapter);
  if (!channel || !channel->transport.send_pending ||
      token != channel->transport.pending_send_token)
    return MESH_STREAM_CHANNEL_INVALID_STATE;
  result = require_channel_authorization(adapter, now_ms);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  return finish_channel_operation(adapter,
      mesh_stream_channel_complete_send_v1(mesh_stream_cnet_channel_borrow_v1(adapter),
                                            admission_generation, token,
                                            status, bytes, out_frames), now_ms);
}

mesh_stream_channel_result_t mesh_stream_cnet_channel_close_v1(
    mesh_stream_cnet_channel_v1_t *adapter, cnet_connection connection,
    uint64_t admission_generation, uint64_t now_ms) {
  mesh_stream_channel_result_t result =
      validate_channel_lifetime(adapter, connection, admission_generation, now_ms);
  if (result != MESH_STREAM_CHANNEL_OK)
    return result;
  result = mesh_stream_channel_close_v1(mesh_stream_cnet_channel_borrow_v1(adapter),
                                        admission_generation);
  retire_channel_owner(adapter, now_ms);
  return result;
}

void mesh_stream_cnet_channel_destroy_v1(mesh_stream_cnet_channel_v1_t *adapter) {
  if (!adapter)
    return;
  if (adapter->registry) {
    /* The generation check runs before any borrowed binding access. */
    if (mesh_stream_cnet_channel_borrow_v1(adapter))
      (void)mesh_stream_registry_close_v1(adapter->registry, adapter->registry_handle);
  } else {
    retire_channel_binding(adapter, monotonic_ms());
    mesh_stream_channel_destroy_v1(&adapter->channel);
  }
  memset(adapter, 0, sizeof(*adapter));
}
