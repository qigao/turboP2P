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
#define MESH_TRANSPORT_SECURE_PROTOCOL_MINOR 2u
#define MESH_TRANSPORT_SECURE_HEADER 40u
#define MESH_TRANSPORT_SECURE_ACK_KIND 5u
#define MESH_TRANSPORT_SECURE_ACK_SIZE 32u
#define MESH_TRANSPORT_SECURE_MIN_FRAGMENT (MESH_TRANSPORT_SECURE_HEADER+MESH_TRANSPORT_SECURE_ACK_SIZE)
#define MESH_TRANSPORT_SECURE_ACK_TIMEOUT_MS 250u
#define MESH_TRANSPORT_SECURE_MAX_ATTEMPTS 4u
#define MESH_TRANSPORT_SECURE_DRAIN_MS 2000u
#define MESH_TRANSPORT_SECURE_TAG 16u

typedef struct mesh_transport_secure_s mesh_transport_secure_t;
typedef enum {
    MESH_TRANSPORT_SECURE_HANDSHAKE=1,
    MESH_TRANSPORT_SECURE_BINDING=2,
    MESH_TRANSPORT_SECURE_READY=3,
    MESH_TRANSPORT_SECURE_DRAINING=4,
    MESH_TRANSPORT_SECURE_CLOSED=5
} mesh_transport_secure_state_t;

typedef struct {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_service_authority_v1_t *authority;
    size_t record_plain_limit; /* maximum application Stream frame, <= Noise plaintext limit */
    /* Exactly one role. The requester supplies the previously accepted
     * delivery (original deadline/grant generation); responder supplies
     * the expected issued ticket and its original store. Copied ticket,
     * borrowed store. The ticket ID supplies the session demux prefix. */
    const mesh_stream_bind_requester_ticket_v1_t *requester;
    mesh_stream_bind_store_v1_t *responder_store;
    const mesh_stream_bind_ticket_v1_t *responder_ticket;
} mesh_transport_secure_config_v1_t;

/* One explicitly provisioned endpoint Noise XX session, using the existing
 * Noise-C provider. Caller registers protocol 3/1.2 and demultiplexes
 * authenticated ingress into bounded record storage in the Fabric callback.
 * The existing signed INIT/ACCEPT/CONFIRM runs inside the Noise channel
 * before application IO. No raw preauthorization record send. Both private
 * keys must match their certified identities. The responder store must
 * outlive the session; only an owned challenge is invalidated on close.
 * Explicit Direct or Routed service grants, no backend substitution.
 * Network, authority, backend outlive open session. Close before detach or
 * destroying them. No new socket or poll loop. One logical record in flight,
 * one native fragment/ACK at a time. Four bounded reassembly slots. A missing
 * receipt retries only the retained body, at most MAX_ATTEMPTS total sends.
 * Routed ingress requires the authenticated MRP final-source callback. */
int mesh_transport_secure_create_v1(const mesh_transport_secure_config_v1_t *config,
    const uint8_t local_member_private[32],const uint8_t local_principal_private[32],
    mesh_transport_secure_t **out);
void mesh_transport_secure_close_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_destroy_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_revalidate_v1(mesh_transport_secure_t *session);
mesh_transport_secure_state_t mesh_transport_secure_state_v1(const mesh_transport_secure_t *session);
int mesh_transport_secure_pending_v1(const mesh_transport_secure_t *session);
/* Last native fragment terminal and independent logical record result.
 * record_size is the complete record body (Noise handshake or ciphertext,
 * excluding fragment headers). Success requires a native terminal and the
 * exact remote reassembly ACK. ACK is not Noise/Ticket/application acceptance.
 * Returns BUSY through the entire logical write, NOT_FOUND before any data
 * fragment terminal. The native terminal is never overwritten by ACK writes. */
int mesh_transport_secure_get_terminal_v1(const mesh_transport_secure_t *session,
    mesh_fabric_send_terminal_v1_t *terminal,int *endpoint_result,size_t *record_size);

/* Drive fragments, ACKs, and bounded timeout retransmission outside dispatch.
 * Revalidate the exact route and grant before every send. Never regenerate
 * Noise bytes or reuse a counter after a terminal transport failure. */
int mesh_transport_secure_progress_v1(mesh_transport_secure_t *session);
/* After successful remote Stream CLOSE/CANCEL, retain the last receipt for
 * bounded ACK-only drain; never accept another record or extend the ticket. */
int mesh_transport_secure_drain_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_send_record_v1(mesh_transport_secure_t *session,const uint8_t *plain,size_t length);

/* Ingress borrows actual authenticated Network/member and copies only into
 * preallocated storage. No crypto, authority or reentrant Fabric operations.
 * Wrong scope is rejected without mutation. Exact duplicate fragments and
 * gaps are suppressed; malformed matching ingress seals the receive queue.
 * ACK is bound to the actual authenticated delivery source and exact body. */
int mesh_transport_secure_ingress_v1(mesh_transport_secure_t *session,mesh_network_t *network,
    const uint8_t authenticated_source[32],const uint8_t *wire,size_t length);
int mesh_transport_secure_receive_ready_v1(const mesh_transport_secure_t *session);
int mesh_transport_secure_receive_pending_v1(const mesh_transport_secure_t *session);
/* Consume exactly one complete ordered record outside the Fabric callback.
 * Handshake returns zero plaintext bytes. BUSY during a logical send;
 * NOT_FOUND for no complete record. Progress sends its reassembly ACK before
 * receive consumes it. No plaintext before full Noise validation. */
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *session,
    uint8_t *plain,size_t capacity,size_t *plain_length);
/* Immutable demultiplexing and ticket projection. This descriptor is NOT an
 * authorization proof until the original session reaches READY and revalidates.
 * It never exposes a key or allows caller-supplied admission claims. */
typedef struct {
    uint8_t ticket_prefix[16],remote_member[32],local_member[32];
    mesh_delivery_mode_v1_t delivery_mode;
    uint64_t route_generation;
    mesh_stream_channel_admission_v1_t admission;
    size_t wire_limit,plain_limit,scratch_limit;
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
