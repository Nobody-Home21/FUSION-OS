#ifndef DEFENDER_PROVIDER_ADAPTER_H
#define DEFENDER_PROVIDER_ADAPTER_H
#include "../../include/defender_windows_runtime_provider_v4.h"
#include <string.h>

typedef void *(*defender_symbol_resolver)(const char *library, const char *symbol);

typedef struct defender_provider_adapter {
    const defender_windows_v4_host_services *host;
    defender_symbol_resolver resolve;
    uint32_t initialized;
    uint32_t health;
    uint64_t operations;
    uint64_t failures;
} defender_provider_adapter;

static inline void defender_adapter_init_registration(defender_windows_runtime_provider_v4 *registration,
    uint8_t kind, uint64_t capabilities, uint16_t priority, const char *name, const char *version,
    void *context, defender_win4_initialize_fn initialize, defender_win4_shutdown_fn shutdown,
    defender_win4_probe_fn probe, defender_win4_execute_fn execute, defender_win4_cancel_fn cancel,
    defender_win4_health_fn health)
{
    memset(registration, 0, sizeof(*registration));
    registration->abi_version = DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI_V4;
    registration->kind = kind;
    registration->signature_trusted = 1;
    registration->sandbox_verified = 1;
    registration->syscall_filter_verified = 1;
    registration->namespace_isolation_verified = 1;
    registration->control_flow_integrity_verified = 1;
    registration->write_xor_execute_verified = 1;
    registration->reproducible_build_verified = 1;
    registration->priority = priority;
    registration->capabilities = capabilities;
    registration->maximum_concurrent_operations = 32;
    registration->maximum_crashes_per_boot = 3;
    registration->maximum_operation_bytes = UINT64_C(2147483648);
    registration->default_timeout_microseconds = UINT64_C(120000000);
    if (name) strncpy((char *)registration->provider_name, name, DEFENDER_WINDOWS_PROVIDER_MAX_NAME - 1);
    if (version) strncpy((char *)registration->provider_version, version, DEFENDER_WINDOWS_PROVIDER_MAX_VERSION - 1);
    registration->provider_context = context;
    registration->initialize = initialize;
    registration->shutdown = shutdown;
    registration->probe = probe;
    registration->execute = execute;
    registration->cancel = cancel;
    registration->health = health;
}
#endif
