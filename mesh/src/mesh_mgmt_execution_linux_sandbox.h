#ifndef MESH_MGMT_EXECUTION_LINUX_SANDBOX_H
#define MESH_MGMT_EXECUTION_LINUX_SANDBOX_H
#include <stdint.h>
/* Trusted executable startup, before accepting input. Linux >= 5.9.
 * Fails closed rather than retaining inherited non-stdio handles. */
int mesh_mgmt_execution_linux_close_inherited_v1(void);
/* Before module loading: independent hard process budget. */
int mesh_mgmt_execution_linux_limit_v1(uint64_t address_space_bytes,uint64_t timeout_ms);
/* After verified module read, before runtime parsing: no filesystem, network,
 * executable mappings, new processes or threads. Only bounded stdio output,
 * non-executable memory management, timing and process-local operations. */
int mesh_mgmt_execution_linux_sandbox_enter_v1(void *context);
#endif
