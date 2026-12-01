#ifndef TURBO_MESH_RECORD_CARRIER_H
#define TURBO_MESH_RECORD_CARRIER_H

#include "turbo_mesh_delivery.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_RECORD_HEADER_SIZE 40u
#define MESH_RECORD_ACK_KIND 5u
#define MESH_RECORD_ACK_SIZE 32u
#define MESH_RECORD_MIN_FRAGMENT (MESH_RECORD_HEADER_SIZE+MESH_RECORD_ACK_SIZE)
#define MESH_RECORD_ACK_TIMEOUT_MS 250u
#define MESH_RECORD_MAX_ATTEMPTS 4u
#define MESH_RECORD_DRAIN_MS 2000u
#define MESH_RECORD_BODY_MAX 65535u
#define MESH_RECORD_DATA_KINDS 4u

typedef struct mesh_record_carrier_s mesh_record_carrier_t;
typedef int (*mesh_record_authorize_fn)(void *context);
typedef void (*mesh_record_failed_fn)(void *context,int result);

typedef struct {
    mesh_network_t *network;
    const mesh_delivery_backend_v1_t *delivery;
    mesh_delivery_path_v1_t path; /* resolved once by the trusted composition */
    uint8_t magic[4],association_prefix[16];
    size_t body_limit;
    /* Kinds 1..4. Exact per-kind body size ranges; zero maximum disables a
     * kind. ACK (5) is internal. No application-specific parser here. */
    size_t min_body[MESH_RECORD_DATA_KINDS],max_body[MESH_RECORD_DATA_KINDS];
    mesh_record_authorize_fn authorize;
    mesh_record_failed_fn on_failed;
    void *context;
} mesh_record_carrier_config_v1_t;

/* One opaque Record carrier on the original Fabric owner. Copies the
 * immutable path and demux scope, preallocates one TX/four RX records,
 * and owns every admitted native callback through completion. No Noise,
 * service tickets, MMP or Stream dependency. Network, backend and policy
 * callbacks are borrowed until checked destroy succeeds.
 * authorize checks only the upper policy (must not reenter the carrier);
 * on_failed observes terminal failure after carrier closure and may seal
 * upper state, but must not destroy this object inside the callback. */
int mesh_record_carrier_create_v1(const mesh_record_carrier_config_v1_t *config,
    mesh_record_carrier_t **out);
void mesh_record_carrier_close_v1(mesh_record_carrier_t *carrier,int result);
int mesh_record_carrier_destroy_v1(mesh_record_carrier_t *carrier);
int mesh_record_carrier_revalidate_v1(mesh_record_carrier_t *carrier);
int mesh_record_carrier_progress_v1(mesh_record_carrier_t *carrier);
int mesh_record_carrier_drain_v1(mesh_record_carrier_t *carrier);
int mesh_record_carrier_closed_v1(const mesh_record_carrier_t *carrier);
/* Pending includes queued TX, native terminal and an unsent receipt ACK.
 * Upper owners must not consume RX or overwrite TX while it is pending. */
int mesh_record_carrier_pending_v1(const mesh_record_carrier_t *carrier);
const mesh_delivery_path_v1_t *mesh_record_carrier_path_v1(const mesh_record_carrier_t *carrier);
size_t mesh_record_carrier_wire_limit_v1(const mesh_record_carrier_t *carrier);

/* Borrow TX storage only while quiescent. Encode/encrypt once, then admit
 * the original body. Caller must never write it again until pending clears.
 * The carrier retains bytes through shared Fabric budget waits, retry and
 * matching authenticated ACK. MESH_OK admits the bounded logical record;
 * the first native fragment may remain queued until a later owner turn.
 * Genuine delivery admission or terminal errors still fail immediately. */
uint8_t *mesh_record_carrier_tx_buffer_v1(mesh_record_carrier_t *carrier);
int mesh_record_carrier_send_v1(mesh_record_carrier_t *carrier,unsigned kind,size_t length);
int mesh_record_carrier_get_terminal_v1(const mesh_record_carrier_t *carrier,
    mesh_fabric_send_terminal_v1_t *terminal,int *result,size_t *record_size);

/* Source is from actual authenticated final Delivery ingress. Callback only
 * copies bounded bytes and marks ACK/gap/error facts; no new IO or allocation.
 * peek borrows one complete record outside dispatch after ACK scheduling.
 * consume is called once after successful upper processing of that borrow;
 * neither operation advances a Noise counter or application state itself. */
/* Inspect only a complete, canonical sequence-one initial record with the
 * requested kind and body size. No admission, ACK, allocation or state
 * change; the authenticated protocol owner must check source and scope. */
int mesh_record_carrier_initial_v1(const uint8_t magic[4],const uint8_t *wire,
    size_t length,unsigned kind,size_t body_size);
int mesh_record_carrier_ingress_v1(mesh_record_carrier_t *carrier,mesh_network_t *network,
    const uint8_t authenticated_source[32],const uint8_t *wire,size_t length);
int mesh_record_carrier_receive_ready_v1(const mesh_record_carrier_t *carrier);
int mesh_record_carrier_receive_pending_v1(const mesh_record_carrier_t *carrier);
int mesh_record_carrier_peek_v1(mesh_record_carrier_t *carrier,unsigned *kind,
    const uint8_t **body,size_t *length);
void mesh_record_carrier_consume_v1(mesh_record_carrier_t *carrier);

#ifdef __cplusplus
}
#endif
#endif
