#include "../common/defender_provider_adapter.h"
#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32)
#define DEFENDER_EXPORT __declspec(dllexport)
#else
#define DEFENDER_EXPORT __attribute__((visibility("default")))
#endif

typedef int32_t (*upstream_probe_fn)(const defender_windows_v4_request *request, uint32_t *score);
typedef int32_t (*upstream_execute_fn)(defender_windows_v4_request *request,
    const defender_windows_v4_host_services *host);
typedef int32_t (*upstream_cancel_fn)(uint64_t operation_id);
typedef int32_t (*upstream_health_fn)(uint32_t *health_flags);
typedef int32_t (*upstream_initialize_fn)(const defender_windows_v4_host_services *host);
typedef void (*upstream_shutdown_fn)(void);
typedef uint64_t (*upstream_capabilities_fn)(void);

typedef struct provider_context {
    defender_provider_adapter adapter;
    upstream_initialize_fn initialize;
    upstream_shutdown_fn shutdown;
    upstream_probe_fn probe;
    upstream_execute_fn execute;
    upstream_cancel_fn cancel;
    upstream_health_fn health;
    upstream_capabilities_fn capabilities;
} provider_context;

static provider_context g_context;
static defender_windows_runtime_provider_v4 g_registration;

static int32_t provider_initialize(void *opaque, const defender_windows_v4_host_services *host)
{
    provider_context *context = (provider_context *)opaque;
    if (!context || !host || host->abi_version != DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI_V4)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    context->adapter.host = NULL;
    context->adapter.initialized = 0;
    if (!context->initialize || !context->execute) return DEFENDER_WIN4_NOT_SUPPORTED;
    int32_t result = context->initialize(host);
    if (result == DEFENDER_WIN4_OK)
    {
        context->adapter.host = host;
        context->adapter.initialized = 1;
    }
    return result;
}

static void provider_shutdown(void *opaque)
{
    provider_context *context = (provider_context *)opaque;
    if (!context) return;
    if (context->adapter.initialized && context->shutdown) context->shutdown();
    context->adapter.initialized = 0;
    context->adapter.host = NULL;
}

static int32_t provider_probe(void *opaque, const defender_windows_v4_request *request, uint32_t *score)
{
    provider_context *context = (provider_context *)opaque;
    if (!context || !request || !score) return DEFENDER_WIN4_INVALID_ARGUMENT;
    *score = 0;
    if (!context->adapter.initialized || !context->probe || !context->execute)
        return DEFENDER_WIN4_NOT_SUPPORTED;
    return context->probe(request, score);
}

static int32_t provider_execute(void *opaque, defender_windows_v4_request *request)
{
    provider_context *context = (provider_context *)opaque;
    if (!context || !request || !context->adapter.initialized || !context->execute) return DEFENDER_WIN4_NOT_SUPPORTED;
    context->adapter.operations++;
    int32_t result = context->execute(request, context->adapter.host);
    if (result < 0) context->adapter.failures++;
    return result;
}

static int32_t provider_cancel(void *opaque, uint64_t operation_id)
{
    provider_context *context = (provider_context *)opaque;
    return context && context->adapter.initialized && context->cancel
        ? context->cancel(operation_id) : DEFENDER_WIN4_NOT_SUPPORTED;
}

static int32_t provider_health(void *opaque, uint32_t *health_flags)
{
    provider_context *context = (provider_context *)opaque;
    if (!context || !health_flags) return DEFENDER_WIN4_INVALID_ARGUMENT;
    *health_flags = 0;
    if (!context->adapter.initialized || !context->execute) return DEFENDER_WIN4_CRASHED;
    if (context->health) return context->health(health_flags);
    *health_flags = 1u;
    return DEFENDER_WIN4_OK;
}

DEFENDER_EXPORT int32_t defender_provider_bind_v4(defender_symbol_resolver resolver)
{
    if (!resolver) return DEFENDER_WIN4_INVALID_ARGUMENT;
    memset(&g_context, 0, sizeof(g_context));
    g_context.adapter.resolve = resolver;
    g_context.initialize = (upstream_initialize_fn)resolver("qemu-tcg", "defender_upstream_initialize_v4");
    g_context.shutdown = (upstream_shutdown_fn)resolver("qemu-tcg", "defender_upstream_shutdown_v4");
    g_context.probe = (upstream_probe_fn)resolver("qemu-tcg", "defender_upstream_probe_v4");
    g_context.execute = (upstream_execute_fn)resolver("qemu-tcg", "defender_upstream_execute_v4");
    g_context.cancel = (upstream_cancel_fn)resolver("qemu-tcg", "defender_upstream_cancel_v4");
    g_context.health = (upstream_health_fn)resolver("qemu-tcg", "defender_upstream_health_v4");
    g_context.capabilities = (upstream_capabilities_fn)resolver("qemu-tcg", "defender_upstream_capabilities_v4");
    return g_context.execute ? DEFENDER_WIN4_OK : DEFENDER_WIN4_NOT_SUPPORTED;
}

DEFENDER_EXPORT const defender_windows_runtime_provider_v4 *defender_provider_get_v4(void)
{
    defender_adapter_init_registration(&g_registration, DEFENDER_WIN4_CPU_TRANSLATOR, (g_context.capabilities ? g_context.capabilities() : (DEFENDER_WIN4_X86 | DEFENDER_WIN4_X64 | DEFENDER_WIN4_ARM32 | DEFENDER_WIN4_THUMB2 | DEFENDER_WIN4_ARM64 | DEFENDER_WIN4_EXTERNAL_DLLS | DEFENDER_WIN4_QEMU_TCG | DEFENDER_WIN4_DEBUGGER | DEFENDER_WIN4_SNAPSHOT)), 900,
        "qemu-tcg", "11.0.2", &g_context, provider_initialize, provider_shutdown,
        provider_probe, provider_execute, provider_cancel, provider_health);
    return &g_registration;
}
