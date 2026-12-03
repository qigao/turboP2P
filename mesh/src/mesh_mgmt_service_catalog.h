#ifndef TURBO_MESH_MGMT_SERVICE_CATALOG_H
#define TURBO_MESH_MGMT_SERVICE_CATALOG_H
#include "mesh_mgmt_service_record.h"
#include "mesh_service_authority.h"

#ifdef __cplusplus
extern "C" {
#endif
#define MESH_MGMT_SERVICE_CATALOG_LIMIT 64u

typedef struct mesh_mgmt_service_catalog_s mesh_mgmt_service_catalog_t;

/* One bounded, owner-local discovery directory for the exact Network epoch.
 * Authority and Fabric outlive it. No wire input installs identities/grants.
 * Only current enrolled identities and canonical signed scoped records
 * enter it. Expiry keeps the original per-owner/scope epoch high-water;
 * exhaustion is explicit, not silent eviction of replay protection. */
int mesh_mgmt_service_catalog_create_v1(mesh_service_authority_v1_t *authority,
    mesh_network_t *network,size_t capacity,uint64_t max_ttl_ms,
    mesh_mgmt_service_catalog_t **out);
void mesh_mgmt_service_catalog_destroy_v1(mesh_mgmt_service_catalog_t *catalog);

/* Bytes may arrive from DHT or an explicit discovery exchange. The expected
 * owner is an independent enrolled identity, not inferred from an untrusted
 * address. Both signature and enrollment are checked; no grants allocated. */
int mesh_mgmt_service_catalog_ingest_v1(mesh_mgmt_service_catalog_t *catalog,
    const uint8_t expected_owner[32],const uint8_t *certificate,size_t certificate_len,
    const uint8_t *frame,size_t frame_len);

/* Query the full exact scope (service ID, resource, protocol and epochs).
 * Select the lexicographically first current remote owner. Selection is
 * query data only: it does not establish reachability, authorize a service,
 * create a management association or grant a Ticket. */
int mesh_mgmt_service_catalog_select_v1(mesh_mgmt_service_catalog_t *catalog,
    const mesh_service_scope_v1_t *scope,mesh_mgmt_service_record_v1_t *out);
/* Check the exact already selected verified record, including original
 * epoch, identity and monotonic expiry. No re-selection or TTL refresh. */
int mesh_mgmt_service_catalog_selection_current_v1(mesh_mgmt_service_catalog_t *catalog,
    const mesh_mgmt_service_record_v1_t *selected);
/* Discover by full scope, without an owner ID from the caller. Snapshot the
 * currently enrolled remote candidates (at most LIMIT), order by node ID,
 * use the original Fabric owner's nonblocking DHT GET, and stop at the first
 * verified current record. An already verified live candidate is a cache hit.
 * At most one original lookup is active; no dial target is derived from a
 * service record. Caller drives Fabric and calls progress outside dispatch.
 * BUSY means in progress; NOT_FOUND means candidates exhausted; a deadline
 * or invalid record is an explicit error, never an authorization fallback.
 * Cancel/destroy before destroying Fabric; no retained asynchronous callback. */
int mesh_mgmt_service_catalog_query_start_v1(mesh_mgmt_service_catalog_t *catalog,
    const mesh_service_scope_v1_t *scope,uint64_t deadline_ms);
/* Restrict discovery to one independently enrolled managed principal. NULL
 * retains the normal ordered search. Both paths verify the signed advert. */
int mesh_mgmt_service_catalog_query_owner_v1(mesh_mgmt_service_catalog_t *catalog,
    const mesh_service_scope_v1_t *scope, const uint8_t owner[32], uint64_t deadline_ms);
int mesh_mgmt_service_catalog_query_progress_v1(mesh_mgmt_service_catalog_t *catalog,
    mesh_mgmt_service_record_v1_t *out);
void mesh_mgmt_service_catalog_query_cancel_v1(mesh_mgmt_service_catalog_t *catalog);
#ifdef __cplusplus
}
#endif
#endif
