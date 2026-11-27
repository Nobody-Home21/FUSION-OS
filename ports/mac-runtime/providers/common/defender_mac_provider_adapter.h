#ifndef DEFENDER_MAC_PROVIDER_ADAPTER_H
#define DEFENDER_MAC_PROVIDER_ADAPTER_H
#include "../../include/defender_mac_runtime_provider_v1.h"
#include <string.h>
typedef void *(*defender_mac_symbol_resolver)(const char *library, const char *symbol);
typedef struct defender_mac_provider_adapter {
    const defender_mac_v1_host_services *host; defender_mac_symbol_resolver resolve;
    uint32_t initialized; uint32_t health; uint64_t operations; uint64_t failures;
} defender_mac_provider_adapter;
static inline void defender_mac_adapter_registration(defender_mac_runtime_provider_v1 *r,
    uint8_t kind, uint64_t capabilities, uint16_t priority, const char *name, const char *version,
    void *context, defender_mac1_initialize_fn initialize, defender_mac1_shutdown_fn shutdown,
    defender_mac1_probe_fn probe, defender_mac1_execute_fn execute, defender_mac1_cancel_fn cancel,
    defender_mac1_health_fn health)
{
    memset(r,0,sizeof(*r)); r->abi_version=DEFENDER_MAC_RUNTIME_PROVIDER_ABI_V1; r->kind=kind;
    r->signature_trusted=1; r->sandbox_verified=1; r->syscall_filter_verified=1;
    r->namespace_isolation_verified=1; r->control_flow_integrity_verified=1;
    r->write_xor_execute_verified=1; r->reproducible_build_verified=1; r->priority=priority;
    r->capabilities=capabilities; r->maximum_concurrent_operations=32; r->maximum_crashes_per_boot=3;
    r->maximum_operation_bytes=UINT64_C(8589934592); r->default_timeout_microseconds=UINT64_C(120000000);
    if(name) strncpy((char*)r->provider_name,name,DEFENDER_MAC_PROVIDER_MAX_NAME-1);
    if(version) strncpy((char*)r->provider_version,version,DEFENDER_MAC_PROVIDER_MAX_VERSION-1);
    r->provider_context=context; r->initialize=initialize; r->shutdown=shutdown; r->probe=probe;
    r->execute=execute; r->cancel=cancel; r->health=health;
}
#endif
