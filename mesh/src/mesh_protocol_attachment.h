#ifndef TURBO_P2P_MESH_PROTOCOL_ATTACHMENT_H
#define TURBO_P2P_MESH_PROTOCOL_ATTACHMENT_H

#include "turbo_mesh.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_PROTOCOL_ATTACHMENT_MAX 4u

/* Internal host-side protocol registration, not service authorization.
 * One Mesh/P2P owner dispatches complete CUSTOM payloads by a four-byte
 * prefix. Prefixes must be disjoint from TMF2, retired TMF1/TMN2, MESH and IP payloads.
 * The descriptor is copied; context remains borrowed until successful detach.
 * All callbacks run on the Mesh owner, never retain a peer/message borrow
 * beyond its lifecycle, and may not mutate the attachment registry or
 * start/stop/poll/destroy Mesh reentrantly.
 *
 * start/stop: MESH_OK or a mesh_error_t; failure retains caller ownership.
 * on_peer_connected: zero to continue; nonzero only if the protocol has
 * rejected the physical peer and arranged disconnect (existing shared
 * admission behavior). on_peer_disconnected may be nested and must tolerate
 * a peer whose admission failed. on_message: zero or protocol error; a
 * matching prefix is consumed even on error, never reinterpreted as IP.
 */
typedef struct {
    uint8_t prefix[4];
    void *context;
    int (*start)(void *context);
    int (*stop)(void *context);
    int (*on_peer_connected)(void *context, p2p_peer_t *peer);
    void (*on_peer_disconnected)(void *context, p2p_peer_t *peer);
    int (*on_message)(void *context, p2p_node_t *node, p2p_peer_t *peer,
                      const void *bytes, size_t length);
} mesh_protocol_attachment_v1_t;

/* Borrowed P2P owner, never replace its callbacks or poll/destroy it. */
MESH_API p2p_node_t *mesh_protocol_borrow_p2p_node_v1(mesh_network_t *mesh);
/* Attach only before start. Context and prefix must be unique. */
MESH_API int mesh_protocol_attach_v1(mesh_network_t *mesh,
                                    const mesh_protocol_attachment_v1_t *attachment);
/* Detach may run while Mesh is live. Stops only the registered protocol;
 * Mesh retains its P2P owner. The host must drain its protocol-specific
 * terminal contexts before detach. A failed stop retains the attachment. */
MESH_API int mesh_protocol_detach_v1(mesh_network_t *mesh, void *context);

#ifdef __cplusplus
}
#endif

#endif
