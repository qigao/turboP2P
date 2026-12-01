#ifndef M3_GATEWAY_CHTTP_H
#define M3_GATEWAY_CHTTP_H

#include "m3_gateway_mesh_read.h"
#include "m3_gateway_sigv4.h"
#include "m3_namespace_local_store.h"
#include <chttp_app/app.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A single-tenant profile. A nonzero mesh_read_owner_generation selects
 * read-only Mesh owner handoff and requires both local stores and the write
 * credential to be NULL. Start, claim, completion and close then run on that
 * original owner. Otherwise an optional write credential enables local PUT.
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
} m3_gateway_chttp_config_v1_t;

typedef struct {
    chttp_application app;
    m3_gateway_chttp_config_v1_t config;
    m3_gateway_mesh_read_v1_t read_handoff;
    m3_gateway_mesh_read_ticket_v1_t local_read_ticket;
    m3_object_transfer_v1_t local_read;
    salts_configurator_provider_binding provider;
    salts_configurator_deployment deployment;
    chttp_action actions[2];
    chttp_controller controller;
} m3_gateway_chttp_v1_t;

/* Zero-initialize owner and keep its address stable. Close seals the handoff
 * and settles the App. EBUSY with a claimed read requires continued progress
 * of the original Mesh owner, completion of the claim, and another close. */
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
int m3_gateway_chttp_close_v1(m3_gateway_chttp_v1_t *owner,uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
#endif
