#ifndef TURBO_P2P_MESH_STREAM_KCP_ADAPTER_H
#define TURBO_P2P_MESH_STREAM_KCP_ADAPTER_H

#include "mesh_stream_live.h"

#include <cnet/cnet.h>

#ifdef __cplusplus
extern "C" {
#endif

/* P7: bind mesh_stream_live onto CNet KCP (cnet_packet_endpoint with
 * CNET_PACKET_KCP + CNET_KCP_SECURITY_PSK_V1 + CNET_KCP_FEC_REED_SOLOMON).
 * The live session's FEC group maps onto cnet_kcp_fec_config, and the
 * datagram io bridges cnet_packet_send / cnet_packet_poll + on_receive with
 * a bounded stream-to-frame reassembler (mesh_stream_live_frame_complete_v1). */

typedef enum {
  MESH_STREAM_KCP_ADAPTER_OK = 0,
  MESH_STREAM_KCP_ADAPTER_INVALID_ARG = -1,
  MESH_STREAM_KCP_ADAPTER_UNSUPPORTED = -2,
  MESH_STREAM_KCP_ADAPTER_IO = -3,
} mesh_stream_kcp_adapter_result_t;

typedef struct mesh_stream_kcp_io_s mesh_stream_kcp_io_t;

/**
 * Map the live session's FEC group (fec_data_shards data + fec_parity_shards
 * parity, max block bytes as shard payload) to a CNet KCP Reed-Solomon FEC
 * config. A live config with no FEC yields CNET_KCP_FEC_NONE.
 */
mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_fec_config_v1(
    const mesh_stream_live_config_v1_t *live_config,
    cnet_kcp_fec_config *out_fec);

/**
 * Create a bounded frame-reassembling io bridge over one CNet KCP packet
 * endpoint and session. The caller drives on_receive into
 * mesh_stream_kcp_adapter_io_on_receive_v1() from the endpoint observer, and
 * owns the endpoint/session lifetime.
 */
mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_io_create_v1(
    cnet_packet_endpoint *endpoint, cnet_packet_session session,
    uint64_t recv_timeout_ms, size_t max_frame_bytes,
    mesh_stream_kcp_io_t **out_io);

/** Feed received KCP payload bytes from cnet_packet_observer.on_receive. */
void mesh_stream_kcp_adapter_io_on_receive_v1(mesh_stream_kcp_io_t *io,
                                              const void *data, size_t size);

/** Notify the bridge that the underlying KCP session closed or failed. */
void mesh_stream_kcp_adapter_io_on_closed_v1(mesh_stream_kcp_io_t *io,
                                             int status);

void mesh_stream_kcp_adapter_io_destroy_v1(mesh_stream_kcp_io_t *io);

/** Fill the live datagram io backed by the bridge. */
mesh_stream_kcp_adapter_result_t mesh_stream_kcp_adapter_io_live_io_v1(
    mesh_stream_kcp_io_t *io, mesh_stream_live_io_v1_t *out_io);

#ifdef __cplusplus
}
#endif

#endif
