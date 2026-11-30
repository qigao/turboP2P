#ifndef TURBO_MESH_TRANSPORT_SECURE_H
#define TURBO_MESH_TRANSPORT_SECURE_H

#include "mesh_service_authority.h"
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
    MESH_TRANSPORT_SECURE_READY=2,
    MESH_TRANSPORT_SECURE_CLOSED=3
} mesh_transport_secure_state_t;

typedef struct {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_service_authority_v1_t *authority;
    mesh_service_claim_v1_t claim;
    uint8_t session_id[16]; /* unique, explicitly provisioned for both endpoints */
    uint64_t deadline_ms; /* local monotonic, exclusive */
    int initiator; /* exactly 0 or 1 */
} mesh_transport_secure_config_v1_t;

/* One explicitly provisioned endpoint Noise XX session, using the existing
 * Noise-C provider. Caller registers protocol 3/1.0 and demultiplexes
 * authenticated ingress to this object outside the Fabric callback.
 * A separate endpoint proof of principal signing-key possession (the
 * existing ticket bind) must run inside this channel before service IO.
 * This slice requires adjacent grants; no routed reliability claim.
 * Network, authority, backend outlive open session. Close before detach or
 * destroying them. No automatic handshake retry, new socket or poll loop.
 * Only one pending write; early inbound records must be retained by owner. */
int mesh_transport_secure_create_v1(const mesh_transport_secure_config_v1_t *config,
    const uint8_t local_member_private[32],mesh_transport_secure_t **out);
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

/* Success admits exactly one original first-hop native write. The caller
 * must wait for its terminal (pending becomes zero) before advancing.
 * On failure after encryption/handshake advancement the session closes:
 * a consumed Noise counter cannot be retried on this ordered channel. */
int mesh_transport_secure_send_handshake_v1(mesh_transport_secure_t *session);
int mesh_transport_secure_send_record_v1(mesh_transport_secure_t *session,const uint8_t *plain,size_t length);

/* Authenticated origin is supplied by the selected delivery's actual receive
 * boundary, never decoded from attacker-controlled bytes. Output scratch
 * capacity for a record must cover its ciphertext length. Handshake returns
 * zero bytes. Wrong ingress/session scope is rejected without consuming a
 * record; bad ordering/tag/replay in this session closes it. BUSY leaves
 * state unchanged while an admitted write owns its terminal. */
int mesh_transport_secure_receive_v1(mesh_transport_secure_t *session,mesh_network_t *network,
    const uint8_t authenticated_source[32],const uint8_t *wire,size_t length,
    uint8_t *plain,size_t capacity,size_t *plain_length);
/* Noise transcript binding for the existing service ticket protocol. */
int mesh_transport_secure_get_binding_v1(mesh_transport_secure_t *session,uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif
