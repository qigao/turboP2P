#include "mesh_mgmt_coronet_adapter.h"

#include <core/error_codes.h>
#include <crypto/symmetric.h>

#include <string.h>

static int cnet_recv(void *context, uint8_t **out_bytes, size_t *out_len) {
  return mesh_cnet_conn_recv_v1((mesh_cnet_conn_v1_t *)context, out_bytes,
                                out_len);
}

static void cnet_release(void *context, uint8_t *bytes) {
  (void)context;
  mesh_cnet_conn_free_recv_v1(bytes);
}

static int cnet_send_bytes(void *context, const uint8_t *bytes, size_t len) {
  return mesh_cnet_conn_send_v1((mesh_cnet_conn_v1_t *)context, bytes, len);
}

mesh_mgmt_transport_result_t
mesh_mgmt_transport_init_coronet_v1(mesh_mgmt_transport_v1_t *transport,
                                    mesh_cnet_conn_v1_t *socket) {
  mesh_mgmt_transport_io_v1_t io;
  mesh_mgmt_transport_result_t result;

  if (!transport)
    return MESH_MGMT_TRANSPORT_INVALID_ARG;
  result = mesh_mgmt_transport_coronet_io_v1(&io, socket);
  if (result != MESH_MGMT_TRANSPORT_OK)
    return result;
  return mesh_mgmt_transport_init_v1(transport, &io);
}

mesh_mgmt_transport_result_t
mesh_mgmt_transport_coronet_io_v1(mesh_mgmt_transport_io_v1_t *out_io,
                                  mesh_cnet_conn_v1_t *socket) {
  uint8_t channel_binding[CNET_TLS_CHANNEL_BINDING_BYTES];
  int tls_result;

  if (!out_io || !socket)
    return MESH_MGMT_TRANSPORT_INVALID_ARG;
  memset(out_io, 0, sizeof(*out_io));
  memset(channel_binding, 0, sizeof(channel_binding));
  tls_result =
      mesh_cnet_conn_export_channel_binding_v1(socket, channel_binding);
  salts_crypto_clear(channel_binding, sizeof(channel_binding));
  if (tls_result != SALTS_OK)
    return MESH_MGMT_TRANSPORT_SECURE_CHANNEL_REQUIRED;
  out_io->context = socket;
  out_io->recv = cnet_recv;
  out_io->release = cnet_release;
  out_io->send = cnet_send_bytes;
  return MESH_MGMT_TRANSPORT_OK;
}
