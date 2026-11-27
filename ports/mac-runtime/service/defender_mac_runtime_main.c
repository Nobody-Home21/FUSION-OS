#include "defender_mac_runtime_service_v1.h"
#include "defenderos_mac_runtime_transport_v1.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int32_t defender_mac_provider_bind_v1(void *(*resolver)(const char *, const char *));
extern const defender_mac_runtime_provider_v1 *defender_mac_provider_get_v1(void);

static void *resolve_symbol(const char *library, const char *symbol)
{
    (void)library;
    void *address = dlsym(RTLD_DEFAULT, symbol);
    if (address) return address;
    const char *external = getenv("DEFENDER_MAC_UPSTREAM_LIBRARY");
    if (!external || !*external) return NULL;
    static void *handle;
    if (!handle) handle = dlopen(external, RTLD_NOW | RTLD_LOCAL);
    return handle ? dlsym(handle, symbol) : NULL;
}

int main(void)
{
    int32_t bound = defender_mac_provider_bind_v1(resolve_symbol);
    if (bound < 0) { fprintf(stderr, "mac runtime: upstream binding failed: %d\n", bound); return 70; }
    const defender_mac_runtime_provider_v1 *provider = defender_mac_provider_get_v1();
    if (!provider) return 70;
    defender_mac_runtime_service_v1 service;
    int32_t initialized = defenderos_mac_runtime_service_initialize_v1(&service, provider);
    if (initialized < 0) { fprintf(stderr, "mac runtime: service initialization failed: %d\n", initialized); return 71; }
    int32_t result = defenderos_mac_runtime_service_run_v1(&service);
    defender_mac_runtime_service_shutdown_v1(&service);
    return result < 0 ? 72 : 0;
}
