#ifndef TURBO_MESH_TRANSPORT_SECURE_H
#define TURBO_MESH_TRANSPORT_SECURE_H

#include "mesh_stream_bind.h"
#include "mesh_stream_channel.h"
#include "turbo_mesh_delivery.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_TRANSPORT_SECURE_PROTOCOL_ID 3u
#define MESH_TRANSPORT_SECURE_PROTOCOL_MAJOR 1u
#define MESH_TRANSPORT_SECURE_HEADER 24u
#define MESH_TRANSPORT_SECURE_TAG 16u

typedef struct mesh_transport_secure_s mesh_transport_secure_t;
typedef enum {
    MESH_TRANSPORT_SECURE_HANDSHAKE=1,
    MESH_TRANSPORT_SECURE_BINDING=2,
    MESH_TRANSPORT_SECURE_READY=3,
    MESH_TRANSPORT_SECURE_CLOSED=4
} mesh_transport_secure_state_t;

typedef struct {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_service_authority_v1_t *authority;
    /* Exactly one role. The requester supplies the previously accepted
     * delivery (original deadline/grant generation); responder supplies
     * the expected issued ticket and its original store. Copied ticket,
     * borrowed store. The ticket ID supplies the session demux prefix. */
    const mesh_stream_bind_requester_ticket_v1_t *requester;
    mesh_stream_bind_store_v1_t *responder_store;
    const mesh_stream_bind_ticket_v1_t *responder_ticket;
} mesh_transport_secure_config_v1_t;

/* One explicitly provisioned endpoint Noise XX session, using the existing
 * Noise-C provider. Caller registers protocol 3/1.0 and demultiplexes
 * authenticated ingress to this object outside the Fabric callback.
 * The existing signed INIT/ACCEPT/CONFIRM runs inside the Noise channel
 * before application IO. No raw preauthorization record send. Both private
 * keys must match their certified identities. The responder store must
 * outlive the session; only an owned challenge is invalidated on close.
 * This slice requires adjacent grants; no routed reliability claim.
 * Network, authority, backend outlive open session. Close before detach or
 * destroying them. No automatic handshake retry, new socket or poll loop.
 * Only one pending write; early inbound records must be retained by owner. */
int mesh_transport_secure_create_v1(const mesh_transport_secure_config_v1_t *config,
    const uint8_t local_member_private[32],const uint8_t local_principal_private[32],
    mesh_transport_secure_t **out);
void mesh_transport_secure_close_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_destroy_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_revalidate_v1(mesh_transport_secure_t *session);
mesh_transport_secure_state_t mesh_transport_secure_state_v1(const mesh_transport_secure_t *session);
int mesh_transport_secure_pending_v1(const mesh_transport_secure_t *session);
/* Copy the last completed native write and its endpoint-lifetime result.
 * Returns NOT_FOUND until a write completes, BUSY while a write is pending.
 * Native success is neither peer acceptance nor a live grant. */
int mesh_transport_secure_get_terminal_v1(const mesh_transport_secure_t *session,
    mesh_fabric_send_terminal_v1_t *terminal,int *endpoint_result);

/* Advance the current outbound Noise or Ticket handshake flight. Success
 * admits exactly one original first-hop native write. The caller
 * must wait for its terminal (pending becomes zero) before advancing.
 * On failure after encryption/handshake advancement the session closes:
 * a consumed Noise counter cannot be retried on this ordered channel. */
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_send_record_v1(mesh_transport_secure_t *session,const uint8_t *plain,size_t length);

/* Authenticated origin is supplied by the selected delivery's actual receive
 * boundary, never decoded from attacker-controlled bytes. Output scratch
 * capacity for a record must cover its ciphertext length. Handshake returns
 * zero bytes, including encrypted Ticket handshake flights. Wrong ingress/session scope is rejected without consuming a
 * record; bad ordering/tag/replay in this session closes it. BUSY leaves
 * state unchanged while an admitted write owns its terminal. */
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *session,mesh_network_t *network,
    const uint8_t authenticated_source[32],const uint8_t *wire,size_t length,
    uint8_t *plain,size_t capacity,size_t *plain_length);
/* Immutable demultiplexing and ticket projection. This descriptor is NOT an
 * authorization proof until the original session reaches READY and revalidates.
 * It never exposes a key or allows caller-supplied admission claims. */
typedef struct {
    uint8_t ticket_prefix[16],remote_member[32];
    mesh_stream_channel_admission_v1_t admission;
    size_t wire_limit,plain_limit;
    int initiator;
} mesh_transport_secure_endpoint_v1_t;
int mesh_transport_secure_endpoint_v1(const mesh_transport_secure_t *session,
    mesh_transport_secure_endpoint_v1_t *out);
int mesh_transport_secure_wants_handshake_v1(const mesh_transport_secure_t *session);

/* Noise transcript, available only after the service bind is READY. */
int mesh_transport_secure_get_binding_v1(mesh_transport_secure_t *session,uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif
