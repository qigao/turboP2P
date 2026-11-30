/**
 * @file turbo_mesh_multi_network.h
 * @brief Isolated logical Networks over one authenticated Mesh underlay.
 *
 * This API is additive. The legacy turbo_mesh.h API continues to represent
 * one implicit default Network. Multi-network V2 is an owner-loop API: create,
 * attach, send, poll, detach and destroy must be serialized by the caller.
 */
#ifndef TURBO_MESH_MULTI_NETWORK_H
#define TURBO_MESH_MULTI_NETWORK_H

#include "turbo_mesh.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_NETWORK_UID_SIZE 16u
#define MESH_NETWORK_IDENTITY_SIZE 32u
#define MESH_NETWORK_SIGNATURE_SIZE 64u
#define MESH_MEMBERSHIP_WIRE_SIZE 288u
#define MESH_NETWORK_NAME_MAX 63u
#define MESH_NETWORK_FRAME_MAX (64u * 1024u)
#define MESH_NETWORK_DEFAULT_LIMIT 16u
#define MESH_NETWORK_HARD_LIMIT 64u
#define MESH_NETWORK_BINDING_DEFAULT_LIMIT 1024u
#define MESH_NETWORK_BINDING_HARD_LIMIT 4096u
#define MESH_NETWORK_ISSUER_HARD_LIMIT 64u
#define MESH_NETWORK_PEER_HARD_LIMIT 256u
#define MESH_FABRIC_PROTOCOL_LIMIT 8u
#define MESH_FABRIC_SEND_DEFAULT_LIMIT 256u
#define MESH_FABRIC_SEND_HARD_LIMIT 4096u
#define MESH_NETWORK_PACKET_DEFAULT_MAX 65392u

typedef struct mesh_fabric_s mesh_fabric_t;
struct mesh_network_spec_v2_s;

typedef struct {
    uint8_t bytes[MESH_NETWORK_UID_SIZE];
} mesh_network_uid_t;

typedef enum {
    MESH_NETWORK_ACTIVE = 1,
    MESH_NETWORK_DRAINING = 2,
    MESH_NETWORK_TOMBSTONED = 3,
} mesh_network_lifecycle_v2_t;

typedef enum {
    MESH_NETWORK_ATTACH_USERSPACE = 1,
    MESH_NETWORK_ATTACH_OS_SHARED = 2,
    MESH_NETWORK_ATTACH_OS_ISOLATED = 3,
} mesh_network_attach_mode_v2_t;

typedef enum {
    MESH_NETWORK_PACKET_IN = 1,
    MESH_NETWORK_PACKET_OUT = 2,
} mesh_network_packet_direction_v2_t;

/** Controller issuer key copied by mesh_fabric_create_v2(). */
typedef struct {
    uint8_t key_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t public_key[MESH_NETWORK_IDENTITY_SIZE];
} mesh_network_issuer_v1_t;

/**
 * Canonical membership assertion. The signature is Ed25519 over the fixed
 * canonical body produced by mesh_network_membership_ticket_encode_v1().
 */
typedef struct {
    uint8_t mesh_id[MESH_NETWORK_IDENTITY_SIZE];
    mesh_network_uid_t network_uid;
    uint8_t membership_id[MESH_NETWORK_UID_SIZE];
    uint8_t managed_node_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t node_public_key_digest[MESH_NETWORK_IDENTITY_SIZE];
    uint64_t network_generation;
    uint64_t membership_generation;
    uint64_t node_key_epoch;
    uint64_t policy_epoch;
    uint64_t issued_at_unix_s;
    uint64_t not_before_unix_s;
    uint64_t not_after_unix_s;
    uint8_t issuer_key_id[MESH_NETWORK_IDENTITY_SIZE];
    uint8_t signature[MESH_NETWORK_SIGNATURE_SIZE];
} mesh_network_membership_ticket_v1_t;

/* Exact local upper protocol registration. Authorization applies in both
 * directions; callbacks return nonzero to permit and must not reenter.
 * Receive/authorize borrow bytes only during the call. The registration
 * context stays valid until retirement. Optional progress runs once after
 * native poll on the same owner, may send DATA and query snapshots, but
 * cannot mutate registries/snapshots or start/stop/poll/destroy. Optional
 * retire runs exactly once on unregister, replacement, detach or destroy;
 * no reentrant owner operations. Pending native-terminal contexts remain
 * independently owned until their callbacks, even after retirement.
 * Protocol IDs are claimed by registrations, not by the Fabric. */
typedef int (*mesh_fabric_frame_authorize_fn)(
    mesh_network_t *network,mesh_network_packet_direction_v2_t direction,
    const uint8_t remote[32],const uint8_t *payload,size_t length,void *context);
typedef void (*mesh_fabric_frame_receive_fn)(
    mesh_network_t *network,const uint8_t remote[32],
    const uint8_t *payload,size_t length,void *context);
typedef struct {
    uint32_t protocol_id;
    uint16_t major,minor;
    mesh_fabric_frame_authorize_fn authorize;
    mesh_fabric_frame_receive_fn receive;
    void *context;
    void (*progress)(mesh_network_t *network,void *context);
    void (*retire)(mesh_network_t *network,void *context);
} mesh_fabric_protocol_v1_t;

/* Optional snapshot-owned upper protocol. Factory inputs are borrowed only
 * during prepare; it validates and allocates its own independent context.
 * On success the descriptor must have the named ID and a retire callback.
 * A failed factory frees its own partial allocation. A prepared descriptor
 * is retired if another factory fails, or when replaced/detached/destroyed.
 * No owner mutation or sends inside prepare. */
typedef int (*mesh_fabric_protocol_prepare_fn)(
    const struct mesh_network_spec_v2_s *spec,const mesh_network_issuer_v1_t *issuer,
    const void *config,mesh_fabric_protocol_v1_t *out);
typedef struct {
    uint32_t protocol_id;
    mesh_fabric_protocol_prepare_fn prepare;
    const void *config;
} mesh_fabric_protocol_factory_v1_t;

/* Physical P2P configuration only. No virtual address, DNS, IP policy or
 * route configuration belongs to the shared Fabric underlay. */
typedef struct {
    int listen_port;
    const char *network_id;
    const char **bootstrap_peers;
    int bootstrap_count;
    const uint8_t *identity_private_key;
    size_t identity_private_key_size;
    const p2p_private_key_provider_v3_t *identity_private_key_provider;
    const p2p_blocking_private_key_provider_v4_t *identity_blocking_private_key_provider;
    const char **peer_allow_node_ids;
    int peer_allow_node_id_count;
} mesh_fabric_underlay_config_v1_t;

typedef struct {
    size_t struct_size;
    mesh_fabric_underlay_config_v1_t underlay;
    const mesh_network_issuer_v1_t *trusted_issuers;
    size_t trusted_issuer_count;
    size_t max_networks;
    size_t max_peer_network_bindings;
    size_t max_pending_sends;
    size_t max_packet_size;
    /** Reserved for the future platform adapter; V2 currently rejects OS modes. */
    int allow_os_overlap;
} mesh_fabric_config_v2_t;

typedef struct mesh_network_spec_v2_s {
    size_t struct_size;
    mesh_network_uid_t network_uid;
    const char *name;
    uint64_t generation;
    uint64_t policy_epoch;
    uint16_t mtu;
    mesh_network_lifecycle_v2_t lifecycle;
    mesh_network_attach_mode_v2_t attach_mode;
    mesh_network_membership_ticket_v1_t local_membership;
    /* Complete desired set of snapshot-owned protocols. Manual registrations
     * survive snapshot changes and cannot be overwritten by these factories. */
    const mesh_fabric_protocol_factory_v1_t *protocols;
    size_t protocol_count;
    /** Contiguous authorized_peer_count * 32-byte managed node IDs; copied. */
    const uint8_t *authorized_peer_node_ids;
    size_t authorized_peer_count;
} mesh_network_spec_v2_t;

typedef struct {
    size_t struct_size;
    mesh_network_uid_t network_uid;
    uint64_t generation;
    uint64_t policy_epoch;
    mesh_network_lifecycle_v2_t lifecycle;
    uint16_t mtu;
    size_t active_bindings;
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t rejected_frames;
    uint64_t replay_drops;
} mesh_network_status_v2_t;

typedef struct {
    size_t struct_size;
    size_t attached_networks;
    size_t active_bindings;
    size_t max_networks;
    size_t max_bindings;
    size_t pending_sends;
    size_t max_pending_sends;
    uint64_t rejected_frames;
    uint64_t unauthorized_opens;
    uint64_t capacity_rejections;
} mesh_fabric_status_v2_t;

/** Initialize bounded production defaults. */
MESH_API void mesh_fabric_config_init_v2(mesh_fabric_config_v2_t *config);

/** Deterministically derive the compatibility Network UID from network_id. */
MESH_API int mesh_network_default_uid_v2(
    const char *network_id, mesh_network_uid_t *out_uid);

/** Derive SHA-256(public_key), used by the ticket's identity binding. */
MESH_API int mesh_network_public_key_digest_v1(
    const uint8_t public_key[MESH_NETWORK_IDENTITY_SIZE],
    uint8_t out_digest[MESH_NETWORK_IDENTITY_SIZE]);

/** Encode the fixed canonical ticket, including its current signature. */
MESH_API int mesh_network_membership_ticket_encode_v1(
    const mesh_network_membership_ticket_v1_t *ticket,
    uint8_t *out, size_t out_capacity, size_t *out_len);
/** Decode an exact canonical ticket into caller-owned fields. */
MESH_API int mesh_network_membership_ticket_decode_v1(
    const uint8_t *input, size_t input_len,
    mesh_network_membership_ticket_v1_t *out_ticket);

/** Sign or verify the canonical ticket body using Ed25519. */
MESH_API int mesh_network_membership_ticket_sign_v1(
    mesh_network_membership_ticket_v1_t *ticket,
    const uint8_t private_key[MESH_NETWORK_IDENTITY_SIZE]);
MESH_API int mesh_network_membership_ticket_verify_v1(
    const mesh_network_membership_ticket_v1_t *ticket,
    const mesh_network_issuer_v1_t *issuer,
    uint64_t now_unix_s);

/**
 * Create one shared authenticated addressless underlay. Config and nested arrays are
 * borrowed only for the call; issuer keys are copied. The returned fabric is
 * caller-owned and starts in CREATED state.
 */
MESH_API int mesh_fabric_create_v2(
    const mesh_fabric_config_v2_t *config, mesh_fabric_t **out_fabric);
MESH_API int mesh_fabric_start_v2(mesh_fabric_t *fabric);
MESH_API int mesh_fabric_poll_v2(mesh_fabric_t *fabric, int timeout_ms);
MESH_API int mesh_fabric_stop_v2(mesh_fabric_t *fabric);
MESH_API int mesh_fabric_destroy_v2(mesh_fabric_t *fabric);

/**
 * Attach an isolated logical Network and copy its immutable specification.
 * The current V2 slice accepts USERSPACE only; OS modes fail UNSUPPORTED.
 */
MESH_API int mesh_fabric_attach_network_v2(
    mesh_fabric_t *fabric, const mesh_network_spec_v2_t *spec,
    mesh_network_t **out_network);

/**
 * Atomically replace one ACTIVE Network snapshot. expected_generation fences
 * concurrent/stale writers; the new generation must be strictly greater.
 * Existing peer bindings are closed and must reopen under the new epochs.
 */
MESH_API int mesh_network_apply_snapshot_v2(
    mesh_network_t *network, uint64_t expected_generation,
    const mesh_network_spec_v2_t *spec, uint64_t *out_generation);

/**
 * Logically detach a Network. On success its handle is destroyed and must not
 * be reused. CLOSE retires the link; admitted native DATA writes are not
 * cancelled or waited on here. A nonzero timeout remains required.
 * Original terminal contexts survive detach; checked Fabric stop drains them.
 */
MESH_API int mesh_fabric_detach_network_v2(
    mesh_fabric_t *fabric, const mesh_network_uid_t *network_uid,
    uint64_t drain_timeout_ms);

typedef enum {
    MESH_FABRIC_MEMBER_OPENING=1,
    MESH_FABRIC_MEMBER_READY=2,
    MESH_FABRIC_MEMBER_EXPIRED=3
} mesh_fabric_member_state_v1_t;

typedef struct {
    mesh_network_uid_t network_uid;
    uint8_t remote_member_id[32];
    uint64_t network_generation,policy_epoch;
    uint64_t local_link_id,remote_link_id;
    uint64_t generation; /* nonzero only for current READY lifetime */
    mesh_fabric_member_state_v1_t state;
} mesh_fabric_member_link_v1_t;

/* Copy current adjacent link facts, not a retained peer/Network handle.
 * OPENING cannot admit DATA or service grants; READY requires both ACCEPTs.
 * Local generation changes when a link is replaced, even at same epochs. */
MESH_API int mesh_network_get_member_link_v1(mesh_network_t *network,
    const uint8_t remote[32],mesh_fabric_member_link_v1_t *out);

/* Copy all current adjacent link records (including OPENING/EXPIRED).
 * On insufficient capacity return RESOURCE_EXHAUSTED and required count,
 * without a partial array. Capacity zero with NULL is a size query.
 * Link order is unspecified; no retained iterator or peer pointer. */
MESH_API int mesh_network_copy_member_links_v1(mesh_network_t *network,
    mesh_fabric_member_link_v1_t *links,size_t capacity,size_t *count);

/* Exact verified MFM1 assertion and its trusted issuer, both copied.
 * A proof is a snapshot, not an authorization lease. A consumer must
 * bind any service credential to the current link generation and recheck
 * that lifetime at admission. No VPN or management-specific fields. */
typedef struct {
    mesh_network_membership_ticket_v1_t member;
    mesh_network_issuer_v1_t issuer;
} mesh_fabric_membership_proof_v1_t;
MESH_API int mesh_network_get_local_proof_v1(mesh_network_t *network,
    mesh_fabric_membership_proof_v1_t *out);
MESH_API int mesh_network_get_member_proof_v1(mesh_network_t *network,
    const uint8_t remote[32],uint64_t expected_link_generation,
    mesh_fabric_membership_proof_v1_t *out);
/* Desired peer policy, not a live member or application grant. */
MESH_API int mesh_network_check_peer_policy_v1(mesh_network_t *network,
    const uint8_t remote[32]);

/* Register one upper protocol per Network; exact version, no wildcard.
 * These are local owner registrations, not peer-provisioned service grants. */
MESH_API int mesh_network_register_protocol_v1(mesh_network_t *network,
    const mesh_fabric_protocol_v1_t *protocol);
MESH_API int mesh_network_unregister_protocol_v1(mesh_network_t *network,uint32_t protocol_id);
/* Copy the installed descriptor; its context is borrowed until retirement.
 * Query only from the serialized owner. Consumers must identify their own
 * descriptor before interpreting the context. */
MESH_API int mesh_network_get_protocol_v1(mesh_network_t *network,uint32_t protocol_id,
    mesh_fabric_protocol_v1_t *out);
/* Available shared native terminal records; this is not a remote credit. */
MESH_API int mesh_network_get_send_budget_v1(mesh_network_t *network,size_t *available);
/* Effective local Fabric DATA payload bound, also available before start.
 * Does not imply any remote link or transport credit. */
MESH_API int mesh_network_get_frame_limit_v1(mesh_network_t *network,size_t *limit);
typedef struct {
    mesh_fabric_member_link_v1_t link; /* Original admitted link, copied. */
    uint32_t protocol_id;
    uint16_t major,minor;
    uint64_t sequence;
    size_t payload_size;
    int native_status; /* Exact P2P terminal; P2P_OK is local write only. */
    int admission_current; /* Original link AND protocol registration still live. */
} mesh_fabric_send_terminal_v1_t;

/* Owner-thread callback, exactly once after successful admission, never inline.
 * Result is borrowed for the callback. No reentrant mutation/poll/stop.
 * Context remains valid through terminal, even after detach/unregister.
 * Native success on a retired link is not permission to advance a new channel.
 * Upper layers must additionally check their own grant/channel generation. */
typedef void (*mesh_fabric_send_terminal_fn)(
    void *context,const mesh_fabric_send_terminal_v1_t *terminal);

/* Direct send to the exact READY generation from get_member_link.
 * MESH_OK means admitted, then exactly one native terminal follows.
 * Rejection has no callback. Payload is borrowed until return.
 * No route selection, fragmentation, retransmission or remote receipt. */
MESH_API int mesh_network_send_frame_v1(mesh_network_t *network,
    const uint8_t remote[32],uint64_t expected_link_generation,
    uint32_t protocol_id,uint16_t major,uint16_t minor,const uint8_t *payload,size_t length,
    mesh_fabric_send_terminal_fn complete,void *context);

MESH_API int mesh_network_get_status_v2(
    mesh_network_t *network, mesh_network_status_v2_t *out_status);
MESH_API int mesh_fabric_get_status_v2(
    mesh_fabric_t *fabric, mesh_fabric_status_v2_t *out_status);

#ifdef __cplusplus
}
#endif

#endif
