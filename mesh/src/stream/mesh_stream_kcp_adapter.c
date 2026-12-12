#include "mesh_stream_kcp_adapter.h"

#include <core/clock.h>
#include <core/error_codes.h>

#include <stdlib.h>
#include <string.h>

/* P7: CNet KCP transport binding. KCP messages arrive on the owning endpoint's
 * cnet_packet_observer.on_receive callback into a bounded reassembly buffer;
 * kcp_live_recv polls cnet_packet_poll up to recv_timeout_ms and extracts
 * complete live frames via mesh_stream_live_frame_complete_v1. */

#define KCP_FEC_RECEIVE_GROUPS 16u
#define KCP_ADAPTER_MAX_BUFFER (4u * 1024u * 1024u)

struct mesh_stream_kcp_io_s {
  cnet_packet_endpoint *endpoint;
  cnet_packet_session session;
  uint64_t recv_timeout_ms;
  uint8_t *buf;
  size_t buf_cap;
  size_t buf_len;
  uint8_t closed;
  uint8_t failed;
};

void mesh_stream_kcp_adapter_io_on_receive_v1(mesh_stream_kcp_io_t *io,
                                              const void *data, size_t size) {
  if (!io || !data || size == 0u || io->failed)
    return;
  if (size > io->buf_cap - io->buf_len) {
    size_t new_cap = io->buf_cap == 0u ? 256u : io->buf_cap;
    uint8_t *grown;

    while (new_cap < io->buf_len + size) {
      if (new_cap >= KCP_ADAPTER_MAX_BUFFER) {
        io->failed = 1u;
        return;
      }
      new_cap *= 2u;
    }
    grown = (uint8_t *)realloc(io->buf, new_cap);
    if (!grown) {
      io->failed = 1u;
      return;
    }
    io->buf = grown;
    io->buf_cap = new_cap;
  }
  memcpy(io->buf + io->buf_len, data, size);
  io->buf_len += size;
}

void mesh_stream_kcp_adapter_io_on_closed_v1(mesh_stream_kcp_io_t *io,
                                             int status) {
  if (!io)
    return;
  if (status != SALTS_OK)
    io->failed = 1u;
  else
    io->closed = 1u;
}

static int kcp_live_send(void *context, const uint8_t *bytes, size_t len) {
  mesh_stream_kcp_io_t *io = (mesh_stream_kcp_io_t *)context;
  size_t events = 0u;
  int rc;

  if (!io || !io->endpoint || io->failed || io->closed)
    return -1;
  rc = cnet_packet_send(io->endpoint, io->session, bytes, len);
  if (rc != SALTS_OK)
    return -1;
  (void)cnet_packet_poll(io->endpoint, 0u, &events);
  return 0;
}

static int kcp_live_recv(void *context, uint8_t *bytes, size_t cap,
                         size_t *out_len) {
  mesh_stream_kcp_io_t *io = (mesh_stream_kcp_io_t *)context;
  uint64_t deadline;

  *out_len = 0u;
  if (!io || !io->endpoint)
    return -1;
  deadline = monotonic_ms() + io->recv_timeout_ms;
  for (;;) {
    size_t frame_len = 0u;
    uint64_t now;
    uint32_t slice;
    size_t events = 0u;
    int rc;

    if (mesh_stream_live_frame_complete_v1(io->buf, io->buf_len, &frame_len)) {
      if (frame_len > cap)
        return -1;
      memcpy(bytes, io->buf, frame_len);
      memmove(io->buf, io->buf + frame_len, io->buf_len - frame_len);
      io->buf_len -= frame_len;
      *out_len = frame_len;
      return 0;
    }
    if (io->failed)
      return -1;
    if (io->closed)
      return 0;
    now = monotonic_ms();
    if (now >= deadline)
      return 0; /* timeout with no complete frame yet */
    slice = (deadline - now) > 5u ? 5u : (uint32_t)(deadline - now);
    rc = cnet_packet_poll(io->endpoint, slice, &events);
    if (rc != SALTS_OK && rc != SALTS_ETIMEDOUT)
      return -1;
  }
}

mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_fec_config_v1(
    const mesh_stream_live_config_v1_t *live_config,
    cnet_kcp_fec_config *out_fec) {
  if (!live_config || !out_fec)
    return MESH_STREAM_KCP_ADAPTER_INVALID_ARG;
  memset(out_fec, 0, sizeof(*out_fec));
  if (live_config->fec_data_shards == 0u) {
    /* No live FEC: backend NONE signals "do not apply transport FEC".
     * Parity without data is a contradictory live config. */
    if (live_config->fec_parity_shards != 0u)
      return MESH_STREAM_KCP_ADAPTER_INVALID_ARG;
    out_fec->backend = CNET_KCP_FEC_NONE;
    return MESH_STREAM_KCP_ADAPTER_OK;
  }
  if (live_config->fec_data_shards > MESH_STREAM_LIVE_MAX_SHARDS ||
      live_config->fec_parity_shards == 0u ||
      live_config->fec_parity_shards > MESH_STREAM_LIVE_MAX_SHARDS ||
      live_config->max_block_bytes == 0u ||
      live_config->max_block_bytes > (UINT16_MAX - 2u)) {
    return MESH_STREAM_KCP_ADAPTER_INVALID_ARG;
  }
  out_fec->backend = CNET_KCP_FEC_REED_SOLOMON;
  out_fec->data_shards = (uint16_t)live_config->fec_data_shards;
  out_fec->parity_shards = (uint16_t)live_config->fec_parity_shards;
  out_fec->max_payload_bytes = (uint16_t)live_config->max_block_bytes;
  out_fec->receive_group_count = KCP_FEC_RECEIVE_GROUPS;
  return MESH_STREAM_KCP_ADAPTER_OK;
}

mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_io_create_v1(
    cnet_packet_endpoint *endpoint, cnet_packet_session session,
    uint64_t recv_timeout_ms, size_t max_frame_bytes,
    mesh_stream_kcp_io_t **out_io) {
  mesh_stream_kcp_io_t *io;

  if (!endpoint || (session.slot == 0u && session.generation == 0u) ||
      recv_timeout_ms == 0u || max_frame_bytes == 0u || !out_io) {
    return MESH_STREAM_KCP_ADAPTER_INVALID_ARG;
  }
  io = (mesh_stream_kcp_io_t *)calloc(1, sizeof(*io));
  if (!io)
    return MESH_STREAM_KCP_ADAPTER_IO;
  io->buf = (uint8_t *)malloc(max_frame_bytes);
  if (!io->buf) {
    free(io);
    return MESH_STREAM_KCP_ADAPTER_IO;
  }
  io->endpoint = endpoint;
  io->session = session;
  io->recv_timeout_ms = recv_timeout_ms;
  io->buf_cap = max_frame_bytes;
  *out_io = io;
  return MESH_STREAM_KCP_ADAPTER_OK;
}

void mesh_stream_kcp_adapter_io_destroy_v1(mesh_stream_kcp_io_t *io) {
  if (!io)
    return;
  free(io->buf);
  free(io);
}

mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_io_live_io_v1(
    mesh_stream_kcp_io_t *io, mesh_stream_live_io_v1_t *out_io) {
  if (!io || !out_io)
    return MESH_STREAM_KCP_ADAPTER_INVALID_ARG;
  out_io->send = kcp_live_send;
  out_io->recv = kcp_live_recv;
  out_io->context = io;
  return MESH_STREAM_KCP_ADAPTER_OK;
}
