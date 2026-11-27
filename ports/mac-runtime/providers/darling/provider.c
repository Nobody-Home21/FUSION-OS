#define PROVIDER_LIBRARY "darling"
#define PROVIDER_NAME "darling"
#define PROVIDER_VERSION "0.1.20260608"
#define PROVIDER_KIND DEFENDER_MAC1_DARWIN_RUNTIME
#define PROVIDER_CAPABILITIES (DEFENDER_MAC1_MACHO|DEFENDER_MAC1_DYLD|DEFENDER_MAC1_DYLD_SHARED_CACHE|DEFENDER_MAC1_MACH_IPC|DEFENDER_MAC1_DARWIN_BSD|DEFENDER_MAC1_LIBSYSTEM|DEFENDER_MAC1_OBJECTIVE_C|DEFENDER_MAC1_COREFOUNDATION|DEFENDER_MAC1_FOUNDATION|DEFENDER_MAC1_BLOCKS_RUNTIME|DEFENDER_MAC1_GCD|DEFENDER_MAC1_CODE_SIGNATURE|DEFENDER_MAC1_ENTITLEMENTS|DEFENDER_MAC1_SANDBOX)
#define PROVIDER_PRIORITY 950
#include "../common/defender_mac_provider_adapter.h"
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#define DEFENDER_EXPORT __declspec(dllexport)
#else
#define DEFENDER_EXPORT __attribute__((visibility("default")))
#endif
#ifndef PROVIDER_LIBRARY
#error PROVIDER_LIBRARY is required
#endif
#ifndef PROVIDER_NAME
#error PROVIDER_NAME is required
#endif
#ifndef PROVIDER_VERSION
#define PROVIDER_VERSION "source-port"
#endif
#ifndef PROVIDER_KIND
#error PROVIDER_KIND is required
#endif
#ifndef PROVIDER_CAPABILITIES
#error PROVIDER_CAPABILITIES is required
#endif
#ifndef PROVIDER_PRIORITY
#define PROVIDER_PRIORITY 700
#endif

typedef int32_t (*up_init)(const defender_mac_v1_host_services *);
typedef void (*up_shutdown)(void);
typedef int32_t (*up_probe)(const defender_mac_v1_request *,uint32_t *);
typedef int32_t (*up_execute)(defender_mac_v1_request *,const defender_mac_v1_host_services *);
typedef int32_t (*up_cancel)(uint64_t);
typedef int32_t (*up_health)(uint32_t *);
typedef uint64_t (*up_caps)(void);
typedef struct context { defender_mac_provider_adapter adapter; up_init init; up_shutdown shutdown; up_probe probe; up_execute execute; up_cancel cancel; up_health health; up_caps caps; } context;
static context g; static defender_mac_runtime_provider_v1 registration;
static int32_t initialize(void *opaque,const defender_mac_v1_host_services *host){context*c=(context*)opaque;if(!c||!host||host->abi_version!=DEFENDER_MAC_RUNTIME_PROVIDER_ABI_V1)return DEFENDER_MAC1_INVALID_ARGUMENT;c->adapter.host=0;c->adapter.initialized=0;if(!c->init||!c->execute)return DEFENDER_MAC1_NOT_SUPPORTED;int32_t result=c->init(host);if(result==DEFENDER_MAC1_OK){c->adapter.host=host;c->adapter.initialized=1;}return result;}
static void shutdown_provider(void *opaque){context*c=(context*)opaque;if(!c)return;if(c->adapter.initialized&&c->shutdown)c->shutdown();c->adapter.initialized=0;c->adapter.host=0;}
static int32_t probe(void *opaque,const defender_mac_v1_request *request,uint32_t *score){context*c=(context*)opaque;if(!c||!request||!score)return DEFENDER_MAC1_INVALID_ARGUMENT;*score=0;if(!c->adapter.initialized||!c->probe||!c->execute)return DEFENDER_MAC1_NOT_SUPPORTED;return c->probe(request,score);}
static int32_t execute(void *opaque,defender_mac_v1_request *request){context*c=(context*)opaque;if(!c||!request||!c->adapter.initialized||!c->execute)return DEFENDER_MAC1_NOT_SUPPORTED;c->adapter.operations++;int32_t result=c->execute(request,c->adapter.host);if(result<0)c->adapter.failures++;return result;}
static int32_t cancel(void *opaque,uint64_t operation){context*c=(context*)opaque;return c&&c->adapter.initialized&&c->cancel?c->cancel(operation):DEFENDER_MAC1_NOT_SUPPORTED;}
static int32_t health(void *opaque,uint32_t *flags){context*c=(context*)opaque;if(!c||!flags)return DEFENDER_MAC1_INVALID_ARGUMENT;*flags=0;if(!c->adapter.initialized||!c->execute)return DEFENDER_MAC1_CRASHED;if(c->health)return c->health(flags);*flags=1u;return DEFENDER_MAC1_OK;}
DEFENDER_EXPORT int32_t defender_mac_provider_bind_v1(defender_mac_symbol_resolver resolver){if(!resolver)return DEFENDER_MAC1_INVALID_ARGUMENT;memset(&g,0,sizeof(g));g.adapter.resolve=resolver;g.init=(up_init)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_initialize_v1");g.shutdown=(up_shutdown)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_shutdown_v1");g.probe=(up_probe)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_probe_v1");g.execute=(up_execute)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_execute_v1");g.cancel=(up_cancel)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_cancel_v1");g.health=(up_health)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_health_v1");g.caps=(up_caps)resolver(PROVIDER_LIBRARY,"defender_mac_upstream_capabilities_v1");return g.execute?DEFENDER_MAC1_OK:DEFENDER_MAC1_NOT_SUPPORTED;}
DEFENDER_EXPORT const defender_mac_runtime_provider_v1 *defender_mac_provider_get_v1(void){defender_mac_adapter_registration(&registration,PROVIDER_KIND,g.caps?g.caps():PROVIDER_CAPABILITIES,PROVIDER_PRIORITY,PROVIDER_NAME,PROVIDER_VERSION,&g,initialize,shutdown_provider,probe,execute,cancel,health);return &registration;}
