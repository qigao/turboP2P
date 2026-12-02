#ifndef M3_GATEWAY_CHTTP_H
#define M3_GATEWAY_CHTTP_H

#include "m3_gateway_mesh_read.h"
#include "m3_gateway_sigv4.h"
#include "m3_namespace_local_store.h"
#include <chttp_app/app.h>

#ifdef __cplusplus
extern "C" {
#endif

struct m3_namespace_raft_adapter_s;

/* A single-tenant profile. A nonzero mesh_read_owner_generation selects
 * Mesh owner handoff. For routed GET alone, leave both stores and the write
 * credential NULL. For routed PUT, supply a WAL-backed raft_writer, its
 * owner's CAS and the write credential. Start, poll and close on that owner.
 * Without a handoff an optional write credential enables local PUT.
 * The local writer exclusively owns the namespace at cas->root. Retain all
 * configured stores, credentials, TLS config and strings through checked close. */
typedef struct {
    const char *host;
    uint16_t port;
    const cnet_tls_server_config *tls;
    const m3_sigv4_credential_v1_t *read_credential;
    const m3_sigv4_credential_v1_t *write_credential;
    m3_namespace_local_store_v1_t *namespace_store;
    m3_chunk_store_v1_t *cas;
    uint8_t tenant_id[M3_CHUNK_CAPABILITY_TENANT_ID_SIZE];
    size_t max_object_bytes;
    uint32_t read_timeout_ms;
    uint64_t mesh_read_owner_generation;
    struct m3_namespace_raft_adapter_s *raft_writer;
} m3_gateway_chttp_config_v1_t;

typedef struct {
    chttp_application app;
    m3_gateway_chttp_config_v1_t config;
    m3_gateway_mesh_read_v1_t read_handoff;
    m3_gateway_mesh_read_ticket_v1_t local_read_ticket;
    m3_object_transfer_v1_t local_read;
    m3_gateway_mesh_read_ticket_v1_t put_ticket;
    uint64_t put_term, put_index;
    salts_configurator_provider_binding provider;
    salts_configurator_deployment deployment;
    chttp_action actions[2];
    chttp_controller controller;
} m3_gateway_chttp_v1_t;

/* Zero-initialize owner and keep its address stable. Close seals the handoff
 * and settles the App. On EBUSY, progress the claimed GET or PUT on the
 * original Mesh owner, then close again. */
int m3_gateway_chttp_start_v1(m3_gateway_chttp_v1_t *owner,
    const m3_gateway_chttp_config_v1_t *config);
int m3_gateway_chttp_port_v1(const m3_gateway_chttp_v1_t *owner,uint16_t *port);
/* On the handoff owner, serve one signed GET using the supplied linearizable
 * namespace and this owner's local CAS. Keep the CAS and accepted lookup alive
 * through completion. Drive the namespace separately, including after a timeout
 * or a busy close. The arguments select the provider only when claiming work.
 * ENOENT means idle, EBUSY means the callback is outstanding, OK means replied
 * and ECANCELED means sealed or detached. A missing local chunk yields HTTP 503. */
int m3_gateway_chttp_poll_local_read_v1(m3_gateway_chttp_v1_t *owner,
    const m3_namespace_lookup_adapter_v1_t *lookup,const m3_chunk_store_v1_t *cas);
#ifdef M3_GATEWAY_HAS_RAFT
/* Poll signed PUT on the configured CAS and
 * namespace owner. Drive Raft separately. ENOENT means idle, EBUSY means
 * pending, OK means a reply was posted, ECANCELED means detached/sealed.
 * Keep the adapter alive through gateway close. After a busy close, poll
 * again to release a claimed PUT. Submitted entries can still commit. */
int m3_gateway_chttp_poll_raft_put_v1(m3_gateway_chttp_v1_t *owner);
#endif
int m3_gateway_chttp_close_v1(m3_gateway_chttp_v1_t *owner,uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
#endif
