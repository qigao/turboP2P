#ifndef TURBO_MESH_SERVICE_ACCESS_H
#define TURBO_MESH_SERVICE_ACCESS_H
#include "mesh_mgmt_service_catalog.h"
#include "mesh_service_stream_control.h"

#ifdef __cplusplus
extern "C" {
#endif
typedef struct mesh_service_access_s mesh_service_access_t;
typedef enum {
    MESH_SERVICE_ACCESS_IDLE=0,
    MESH_SERVICE_ACCESS_DISCOVERING,
    MESH_SERVICE_ACCESS_CONNECTING,
    MESH_SERVICE_ACCESS_REQUESTING,
    MESH_SERVICE_ACCESS_AVAILABLE,
    MESH_SERVICE_ACCESS_FAILED,
    MESH_SERVICE_ACCESS_COMPLETE,
    MESH_SERVICE_ACCESS_LISTENING
} mesh_service_access_state_t;

/* One explicit single-acquisition owner; no pool or automatic retry.
 * Reuse the existing Network Association Registry and independently
 * configured Service Authority, Ticket Store and Endpoint Registry.
 * stream.link MUST be empty: this owner creates the actual management
 * association and the exclusive Stream Control registry. All borrowed
 * resources/keys/application callback contexts outlive this owner and
 * any handed-off endpoint that still borrows them. */
typedef struct {
    mesh_mgmt_association_registry_t *associations;
    mesh_service_stream_config_v1_t stream;
    mesh_mgmt_peer_signer_config_v1_t signer;
    mesh_mgmt_dispatch_config_v1_t dispatch;
    size_t control_capacity,catalog_capacity;
    uint64_t catalog_max_ttl_ms,association_ttl_ms;
} mesh_service_access_config_v1_t;
typedef struct {
    mesh_service_access_state_t state;
    int result;
    mesh_stream_mgmt_ticket_result_t last_event_result;
    uint8_t selected_owner[32];
    mesh_mgmt_association_info_v1_t management;
    mesh_service_stream_info_v1_t transaction;
} mesh_service_access_info_v1_t;

int mesh_service_access_create_v1(const mesh_service_access_config_v1_t *config,mesh_service_access_t **out);
/* Application supplies no destination address or managed node ID. The
 * original absolute request deadline covers discovery, handshake and
 * ticket admission. Existing exact application grant is required; a
 * service advertisement cannot authorize even management creation. */
int mesh_service_access_start_v1(mesh_service_access_t *access,
    const mesh_stream_mgmt_ticket_request_v1_t *request,const mesh_stream_transport_config_v1_t *sender);
/* Trusted responder explicitly listens for the named policy's initiator.
 * No policy or listener allocation from an unsolicited packet. */
int mesh_service_access_listen_v1(mesh_service_access_t *access,const uint8_t initiator_node[32]);
/* Drive outside original Fabric callbacks. Does not poll Fabric, create a
 * thread or retry a rejected operation. Per-acquisition errors are exposed
 * by query/take; actual owner errors are returned directly. */
int mesh_service_access_progress_v1(mesh_service_access_t *access);
int mesh_service_access_query_v1(const mesh_service_access_t *access,mesh_service_access_info_v1_t *out);
/* Requester transfers the exact activated handle once. BUSY until the
 * original transaction settles, including a signed cancellation result.
 * Responder uses accept for its exact incoming transaction key. Neither
 * API claims the data-plane handshake is READY. */
int mesh_service_access_take_v1(mesh_service_access_t *access,mesh_transport_endpoint_handle_v1_t *out);
int mesh_service_access_accept_v1(mesh_service_access_t *access,const mesh_service_stream_key_v1_t *key,
    mesh_transport_endpoint_handle_v1_t *out);
int mesh_service_access_cancel_v1(mesh_service_access_t *access);
/* Seal association, cancel DHT query, stop its control registry, drain
 * actual native callbacks, then free. BUSY retains the original owner;
 * continue Fabric progress and call destroy again. Already handed-off
 * endpoints are not closed by this operation. */
int mesh_service_access_destroy_v1(mesh_service_access_t *access);
#ifdef __cplusplus
}
#endif
#endif
