#ifndef TURBO_P2P_MESH_MGMT_AGENT_ROUTER_H
#define TURBO_P2P_MESH_MGMT_AGENT_ROUTER_H

#include "mesh_mgmt_p2p_peer.h"
#include "mesh_mgmt_execution_disabled_responder.h"
#include "mesh_mgmt_execution_consumer.h"
#include "mesh_mgmt_execution_response_consumer.h"

#include <cstl/vec.h>
#include <cnet/manager.h>
#include <cnet/client_pool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MGMT_AGENT_ROUTER_MAX_PEERS 64u

typedef enum {
  MESH_MGMT_AGENT_ROUTER_NOT_MMP = 1,
  MESH_MGMT_AGENT_ROUTER_OK = 0,
  MESH_MGMT_AGENT_ROUTER_INVALID_ARG = -1,
  MESH_MGMT_AGENT_ROUTER_INVALID_STATE = -2,
  MESH_MGMT_AGENT_ROUTER_CONFIG_INVALID = -3,
  MESH_MGMT_AGENT_ROUTER_IDENTITY_MISMATCH = -4,
  MESH_MGMT_AGENT_ROUTER_RANDOM_FAILED = -5,
  MESH_MGMT_AGENT_ROUTER_RESOURCE_EXHAUSTED = -6,
  MESH_MGMT_AGENT_ROUTER_DUPLICATE_PEER = -7,
  MESH_MGMT_AGENT_ROUTER_PEER_FAILED = -8,
  MESH_MGMT_AGENT_ROUTER_PEER_NOT_FOUND = -9,
} mesh_mgmt_agent_router_result_t;

typedef enum {
  MESH_MGMT_AGENT_ROUTER_UNINITIALIZED = 0,
  MESH_MGMT_AGENT_ROUTER_READY = 1,
  MESH_MGMT_AGENT_ROUTER_INSTALLED = 2,
} mesh_mgmt_agent_router_state_t;

typedef int (*mesh_mgmt_agent_router_random_fn)(void *context, uint8_t *output, size_t output_len);

typedef int (*mesh_mgmt_agent_router_event_fn)(void *context, p2p_peer_t *peer,
                                               const uint8_t remote_transport_peer_id[P2P_KEY_SIZE],
                                               const mesh_mgmt_dispatch_event_v1_t *event);

typedef void (*mesh_mgmt_agent_router_non_mmp_fn)(void *context, p2p_node_t *node, p2p_peer_t *peer,
                                                  const void *bytes, size_t length);

typedef void (*mesh_mgmt_agent_router_failure_fn)(void *context, p2p_peer_t *peer,
                                                  mesh_mgmt_agent_router_result_t router_result,
                                                  mesh_mgmt_p2p_peer_result_t peer_result);

typedef enum {
  MESH_MGMT_AGENT_ROUTER_CLOSE_TRANSPORT = 1,
  MESH_MGMT_AGENT_ROUTER_CLOSE_PROTOCOL = 2,
  MESH_MGMT_AGENT_ROUTER_CLOSE_LOCAL_STOP = 3,
} mesh_mgmt_agent_router_close_reason_t;

typedef void (*mesh_mgmt_agent_router_peer_closed_fn)(
    void *context, p2p_peer_t *peer, const uint8_t remote_transport_peer_id[P2P_KEY_SIZE],
    mesh_mgmt_agent_router_close_reason_t reason);

typedef struct {
  p2p_node_t *node;
  size_t max_peers;
  const mesh_mgmt_peer_signer_config_v1_t *signer_template;
  const mesh_mgmt_dispatch_config_v1_t *dispatch_template;
  mesh_mgmt_agent_router_random_fn random_bytes;
  void *random_context;
  mesh_mgmt_agent_router_event_fn on_event;
  mesh_mgmt_agent_router_non_mmp_fn on_non_mmp;
  mesh_mgmt_agent_router_failure_fn on_failure;
  mesh_mgmt_agent_router_peer_closed_fn on_peer_closed;
  void *callback_context;
} mesh_mgmt_agent_router_config_v1_t;

typedef struct mesh_mgmt_agent_router_v1_s mesh_mgmt_agent_router_v1_t;

typedef struct {
  mesh_mgmt_agent_router_v1_t *router;
  p2p_peer_t *peer;
  mesh_mgmt_p2p_peer_v1_t runtime;
  uint8_t remote_transport_peer_id[P2P_KEY_SIZE];
  uint8_t connection_id[16];
  uint8_t active;
  uint8_t disconnect_pending;
  uint8_t failure_reported;
  uint8_t close_reported;
  mesh_mgmt_agent_router_close_reason_t close_reason;
  const mesh_mgmt_dispatch_event_v1_t *active_event;
} mesh_mgmt_agent_router_slot_v1_t;

typedef struct {
  uint8_t remote_transport_peer_id[P2P_KEY_SIZE];
  uint8_t connection_id[16];
  mesh_mgmt_p2p_peer_state_t runtime_state;
  mesh_mgmt_session_state_t session_state;
} mesh_mgmt_agent_router_peer_snapshot_v1_t;

/* Connection-generation-bound, signed MMP protocol READY facts copied
 * only from a still-live Router session. This is not a Pool lease or a
 * permission to attach an unrelated Manager-owned TCP connection. */
#define MESH_MGMT_AGENT_ROUTER_READY_VERSION 1u
typedef struct {
  size_t size;
  uint32_t version;
  uint8_t remote_transport_peer_id[P2P_KEY_SIZE];
  uint8_t remote_managed_node_id[32];
  uint8_t connection_id[16]; /* unique local Router connection generation */
  uint8_t remote_session_id[16];
  uint64_t remote_incarnation;
} mesh_mgmt_agent_router_ready_v1_t;

/* Both proofs name the SAME physical P2P stream:
 * signed READY belongs to the live Router peer; Manager BOUND identity
 * belongs to its exact p2p_peer->conn CNet handle, never an unrelated
 * cohosted TCP connection with the same backend/Owner.
 * Borrowed manager pointer remains valid only while that P2P owner lives.
 * This is not itself a ClientPool lease or transport reservation. */
#define MESH_MGMT_AGENT_ROUTER_PHYSICAL_READY_VERSION 1u
typedef struct {
  size_t size;
  uint32_t version;
  mesh_mgmt_agent_router_ready_v1_t signed_session;
  cnet_manager *manager;
  cnet_managed_connection managed;
  cnet_connection physical;
} mesh_mgmt_agent_router_physical_ready_v1_t;

typedef struct {
  uint8_t managed_node_id[32];
  uint8_t certificate[MESH_MGMT_CERTIFICATE_V1_SIZE];
  size_t certificate_len;
} mesh_mgmt_agent_router_identity_snapshot_v1_t;

/**
 * Single-event-loop owner for all MMP runtimes attached to one P2P node.
 * signer_template and dispatch_template are immutable borrows and must outlive
 * the router. The router owns only its bounded slot vector, not the node or
 * peers. P2P callbacks are exclusive while the router is installed.
 */
struct mesh_mgmt_agent_router_v1_s {
  p2p_node_t *node;
  const mesh_mgmt_peer_signer_config_v1_t *signer_template;
  const mesh_mgmt_dispatch_config_v1_t *dispatch_template;
  mesh_mgmt_agent_router_random_fn random_bytes;
  void *random_context;
  mesh_mgmt_agent_router_event_fn on_event;
  mesh_mgmt_agent_router_non_mmp_fn on_non_mmp;
  mesh_mgmt_agent_router_failure_fn on_failure;
  mesh_mgmt_agent_router_peer_closed_fn on_peer_closed;
  void *callback_context;
  vec_t slots;
  size_t max_peers;
  size_t active_peers;
  uint8_t connection_namespace[16];
  uint64_t next_connection_sequence;
  mesh_mgmt_agent_router_state_t state;
  mesh_mgmt_agent_router_result_t last_error;
  mesh_mgmt_p2p_peer_result_t last_peer_result;
  mesh_mgmt_peer_signer_result_t last_signer_result;
  mesh_mgmt_dispatch_result_t last_dispatch_result;
  uint32_t callback_depth;
  uint8_t owns_callbacks;
};

mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_init_v1(mesh_mgmt_agent_router_v1_t *router,
                               const mesh_mgmt_agent_router_config_v1_t *config);

/** Install this router as the node's exclusive peer/message callback owner. */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_install_v1(mesh_mgmt_agent_router_v1_t *router);

/**
 * Activate the router without replacing P2P callbacks. The caller remains the
 * sole callback owner and must forward peer and message events through the
 * offer functions below.
 */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_start_embedded_v1(mesh_mgmt_agent_router_v1_t *router);

mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_offer_peer_connected_v1(
    mesh_mgmt_agent_router_v1_t *router, p2p_peer_t *peer);

mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_offer_peer_disconnected_v1(
    mesh_mgmt_agent_router_v1_t *router, p2p_peer_t *peer);

/**
 * Route one custom message. NOT_MMP means the caller retains ownership and
 * must continue its normal protocol dispatch. Every other result consumes the
 * message, including malformed or unauthorized MMP input.
 */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_offer_message_v1(
    mesh_mgmt_agent_router_v1_t *router, p2p_node_t *node, p2p_peer_t *peer,
    const void *bytes, size_t length);

/** Disconnect managed peers and unregister callbacks; the P2P node stays alive. */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_stop_v1(mesh_mgmt_agent_router_v1_t *router);

void mesh_mgmt_agent_router_destroy_v1(mesh_mgmt_agent_router_v1_t *router);

size_t mesh_mgmt_agent_router_active_peers_v1(const mesh_mgmt_agent_router_v1_t *router);

mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_peer_snapshot_v1(const mesh_mgmt_agent_router_v1_t *router,
                                        const p2p_peer_t *peer,
                                        mesh_mgmt_agent_router_peer_snapshot_v1_t *out_snapshot);

/**
 * Copy the direct enrollment identity of one established managed node.
 * Duplicate active sessions for the same node fail closed.
 */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_identity_snapshot_v1(
    const mesh_mgmt_agent_router_v1_t *router, const uint8_t managed_node_id[32],
    mesh_mgmt_agent_router_identity_snapshot_v1_t *out_snapshot);

/* Check actual signed MMP SESSION_ESTABLISHED and the exact currently
 * authenticated P2P peer, expected transport and managed-node identities,
 * and (optionally) an expected local Router connection_id. A copied token is
 * only a short-lived proof: revalidate it against the live Router immediately
 * before any protocol READY transition, and require that the underlying
 * CNet Manager physical connection is THE SAME P2P/MMP transport.
 *
 * CNet TCP CONNECTED, P2P Noise alone, arbitrary dispatch event objects and
 * expired connection_ids cannot grant this proof. Duplicate live signed
 * sessions for the same managed node are rejected rather than pooled.
 * Output is fully zeroed on failure. Only the Router Owner thread may call. */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_ready_session_v1(
    const mesh_mgmt_agent_router_v1_t *router,
    const p2p_peer_t *peer,
    const uint8_t expected_transport_peer_id[P2P_KEY_SIZE],
    const uint8_t expected_managed_node_id[32],
    const uint8_t expected_connection_id[16], /* NULL for first proof */
    mesh_mgmt_agent_router_ready_v1_t *out_ready);

/* Returns a copied signed MMP READY snapshot for the EXACT active Router
 * peer, deriving transport/managed-node identities only from the already
 * verified Router slot and its signed remote certificate. This avoids
 * introducing a caller-supplied "authenticated" flag during callbacks.
 * This is not a physical Manager or Pool lease; always use the same-peer
 * physical proof when granting ClientPool READY. Zeroes output on error. */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_ready_peer_v1(
    const mesh_mgmt_agent_router_v1_t *router,
    const p2p_peer_t *peer,
    mesh_mgmt_agent_router_ready_v1_t *out_ready);



/**
 * Sends one canonical COMMAND_REQUEST through the unique established session
 * authenticated for target_node_id. Physical peer addresses never cross this
 * boundary.
 */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_send_execution_request_v1(
    mesh_mgmt_agent_router_v1_t *router,
    const uint8_t target_node_id[32],
    const uint8_t *payload,
    size_t payload_len);

/**
 * Sends one canonical COMMAND_RESULT or COMMAND_STATUS through the unique
 * established session authenticated for target_node_id.
 */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_send_execution_response_v1(
    mesh_mgmt_agent_router_v1_t *router,
    uint8_t kind,
    const uint8_t target_node_id[32],
    const uint8_t *payload,
    size_t payload_len);

/**
 * Revalidates and copies an execution request from the dispatcher owned by
 * peer. This is safe only during the router event callback that supplied event.
 */
/* Combines the canonical signed MMP attestation with the exact
 * live Manager-owned physical connection of that SAME Router peer.
 * expected_manager is a required Owner-local capability, not an Owner ID:
 * another CNet Client/Manager on the same SG backend cannot pass.
 * No lookup from a physical address or signed identity alone.
 * The caller must still reserve/associate a CNet ClientPool CONNECTING
 * record for this precise Manager before calling Pool.bind_ready.
 * Failure always zeros the entire output, including signed proof. */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_physical_ready_v1(
    const mesh_mgmt_agent_router_v1_t *router,
    const p2p_peer_t *peer,
    const uint8_t expected_transport_peer_id[P2P_KEY_SIZE],
    const uint8_t expected_managed_node_id[32],
    const uint8_t expected_connection_id[16],
    cnet_manager *expected_manager,
    mesh_mgmt_agent_router_physical_ready_v1_t *out_ready);

/* Signed, same-physical opt-in ClientPool READY admission.
 * Precondition: Router peer is live and signed MMP SESSION_ESTABLISHED;
 * the Manager must own EXACTLY that P2P physical connection (not a Cohost
 * neighbor). Computes all CNet Pool security key fields from authenticated
 * Router session and configured trust; caller supplies only a nonzero host
 * Owner ID matching its initialized Pool. Since an inbound peer is unknown
 * before its signed HELLO, this reserves a Pool CONNECTING/physical budget
 * at *post-auth* admission, then binds READY once; earlier TCP admission is
 * already bounded by CNet Manager and Handoff. Do not claim pre-Noise Pool
 * connecting quotas. Output is zeroed on error and reservation is rolled
 * back; no retry or extra network poll is performed.
 *
 * Borrowed Pool must be initialized on the same Owner against the exact
 * Manager BEFORE calling, and drained/destroyed BEFORE its Manager. The
 * host must explicitly begin_drain and call pool_terminal after physical
 * Manager RETIRED, release every lease and destroy the Pool before stopping
 * that borrowed P2P Owner. This API creates no own Pool or socket. */
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_pool_bind_ready_v1(
    const mesh_mgmt_agent_router_v1_t *router, const p2p_peer_t *peer,
    const uint8_t expected_transport_peer_id[P2P_KEY_SIZE],
    const uint8_t expected_managed_node_id[32],
    const uint8_t expected_connection_id[16],
    cnet_manager *manager, cnet_client_pool *pool, uint64_t owner_id,
    cnet_pool_connection *out_physical, cnet_pool_key *out_key);

/* Rechecks the actual signed Router session, its current connection ID
 * AND its exact Manager physical BOUND generation on every lease admission,
 * rather than trusting an earlier copied key or TCP CONNECTED event.
 * Acquires a real one-slot CNet Pool lease only if the same authenticated
 * key is READY; cannot replay MMP/DHT/file sends or select another Owner.
 * Caller must explicitly release each lease even after peer disconnect. */
/* Unique signed target resolution before a CNet Pool Lease reservation;
 * no transport side effects, no discovery dial/retry and no fallback. */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_execution_target_v4(
    mesh_mgmt_agent_router_v1_t *router,
    const uint8_t target_node_id[32], p2p_peer_t **out_peer);

/* Sign one canonical execution request/result/status and submit its complete
 * encrypted P2P frame with a CNet full-wire-write/physical-failure callback.
 * Caller must first reserve an inbound signed ClientPool Lease and retain the
 * callback context until one terminal. On rejected send, no callback occurs.
 * Returns admission only, NEVER remote execution acknowledgement. */
mesh_mgmt_agent_router_result_t
mesh_mgmt_agent_router_send_execution_terminal_v4(
    mesh_mgmt_agent_router_v1_t *router, uint8_t kind,
    const uint8_t target_node_id[32],
    const uint8_t *payload, size_t payload_len,
    p2p_app_send_terminal_fn complete, void *context);

/* Borrow the exact current authenticated event's dispatcher, only inside
 * the originating event callback. Never retain it or the event. */
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_agent_router_event_dispatcher_v1(
    mesh_mgmt_agent_router_v1_t *router,p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event);

/* Owner-local borrow of the unique current READY target dispatcher,
 * outside callbacks. Use only synchronously to copy its connection identity;
 * never retain the pointer across owner progress. */
const mesh_mgmt_dispatcher_v1_t *mesh_mgmt_agent_router_target_dispatcher_v1(
    mesh_mgmt_agent_router_v1_t *router,const uint8_t target_node_id[32]);

/* Prepare a service control send against the actual signed frame and selected
 * current dispatcher, synchronously before native admission. A nonzero result
 * rejects the send. No reentry/retained frame or dispatcher borrow. */
typedef int (*mesh_mgmt_agent_router_signed_prepare_fn)(
    void *context,const mesh_mgmt_dispatcher_v1_t *dispatcher,
    const uint8_t *frame,size_t length);
mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_send_service_control_terminal_v1(
    mesh_mgmt_agent_router_v1_t *router,uint8_t kind,const uint8_t target_node_id[32],
    const uint8_t expected_connection_id[16],
    const uint8_t *payload,size_t payload_len,
    mesh_mgmt_agent_router_signed_prepare_fn prepare,void *prepare_context,
    p2p_app_send_terminal_fn complete,void *context);

mesh_mgmt_agent_router_result_t mesh_mgmt_agent_router_pool_acquire_v1(
    const mesh_mgmt_agent_router_v1_t *router, const p2p_peer_t *peer,
    const uint8_t expected_transport_peer_id[P2P_KEY_SIZE],
    const uint8_t expected_managed_node_id[32],
    const uint8_t expected_connection_id[16],
    cnet_manager *manager, cnet_client_pool *pool, uint64_t owner_id,
    cnet_pool_lease *out_lease);

mesh_mgmt_execution_consumer_result_t
mesh_mgmt_agent_router_execution_command_from_event_v1(
    mesh_mgmt_agent_router_v1_t *router,
    p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,
    uint64_t now_ms,
    mesh_mgmt_execution_shadow_command_v1_t *out_command);

/**
 * Sends a command-bound execution status during the router event callback
 * that supplied command. Peer and node identities are revalidated.
 */
mesh_mgmt_execution_disabled_responder_result_t
mesh_mgmt_agent_router_send_execution_status_from_command_v1(
    mesh_mgmt_agent_router_v1_t *router,
    p2p_peer_t *peer,
    const mesh_mgmt_execution_shadow_command_v1_t *command,
    uint16_t status_code);

/**
 * Converts an execution response event through the dispatcher owned by peer.
 * This may be called from the router event callback; the returned response is
 * already bound to the authenticated session and responder identity.
 */
mesh_mgmt_execution_response_consumer_result_t
mesh_mgmt_agent_router_execution_response_from_event_v1(
    mesh_mgmt_agent_router_v1_t *router,
    p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,
    mesh_mgmt_execution_response_v1_t *out_response);

mesh_mgmt_execution_disabled_responder_result_t
mesh_mgmt_agent_router_send_execution_disabled_from_event_v1(
    mesh_mgmt_agent_router_v1_t *router,
    p2p_peer_t *peer,
    const mesh_mgmt_dispatch_event_v1_t *event,
    uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif
