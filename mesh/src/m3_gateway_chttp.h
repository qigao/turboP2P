#ifndef M3_GATEWAY_CHTTP_H
#define M3_GATEWAY_CHTTP_H

#include "m3_gateway_sigv4.h"
#include "m3_namespace_local_store.h"
#include "m3_object_transfer.h"
#include <chttp_app/app.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A single-tenant profile backed by the local namespace and CAS. A write
 * credential enables PUT. In that profile the caller provisions or loads
 * the namespace at cas->root and grants this worker exclusive access to
 * the namespace file. The caller retains both stores, credentials, TLS
 * config and strings through checked App close. */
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
} m3_gateway_chttp_config_v1_t;

typedef struct {
    chttp_application app;
    m3_gateway_chttp_config_v1_t config;
    salts_configurator_provider_binding provider;
    salts_configurator_deployment deployment;
    chttp_action actions[2];
    chttp_controller controller;
} m3_gateway_chttp_v1_t;

/* Zero-initialize owner and keep its address stable. On an incomplete start
 * or close, call close again while the App still owns an implementation. */
int m3_gateway_chttp_start_v1(m3_gateway_chttp_v1_t *owner,
    const m3_gateway_chttp_config_v1_t *config);
int m3_gateway_chttp_port_v1(const m3_gateway_chttp_v1_t *owner,uint16_t *port);
int m3_gateway_chttp_close_v1(m3_gateway_chttp_v1_t *owner,uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
#endif
