#define _POSIX_C_SOURCE 200809L
#include "../../include/defender_mac_runtime_provider_v1.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile uint64_t cancelled_operation;
static const defender_mac_v1_host_services *host_services;

static char *copy_path(const defender_mac_v1_buffer *buffer)
{
    if (!buffer || !buffer->data || !buffer->bytes || buffer->bytes > 4095) return NULL;
    char *value=(char*)malloc((size_t)buffer->bytes+1); if(!value)return NULL;
    memcpy(value,buffer->data,(size_t)buffer->bytes);value[buffer->bytes]='\0';return value;
}

static int32_t run_darling(const char *target, const defender_mac_v1_buffer *arguments)
{
    char *argument_text=copy_path(arguments); pid_t child=fork();
    if(child<0){free(argument_text);return DEFENDER_MAC1_CRASHED;}
    if(child==0)
    {
        const char *launcher=getenv("DEFENDER_DARLING_LAUNCHER"); if(!launcher||!*launcher)launcher="darling";
        if(argument_text&&*argument_text) execlp(launcher,launcher,"shell",target,argument_text,(char*)NULL);
        else execlp(launcher,launcher,"shell",target,(char*)NULL);
        _exit(127);
    }
    int status=0;
    for(;;)
    {
        pid_t waited=waitpid(child,&status,0);
        if(waited==child)break;
        if(waited<0&&errno==EINTR)continue;
        free(argument_text);return DEFENDER_MAC1_CRASHED;
    }
    free(argument_text);
    return WIFEXITED(status)&&WEXITSTATUS(status)==0?DEFENDER_MAC1_OK:DEFENDER_MAC1_CRASHED;
}

int32_t defender_mac_upstream_initialize_v1(const defender_mac_v1_host_services *host){host_services=host;return host?DEFENDER_MAC1_OK:DEFENDER_MAC1_INVALID_ARGUMENT;}
void defender_mac_upstream_shutdown_v1(void){host_services=NULL;cancelled_operation=0;}
int32_t defender_mac_upstream_probe_v1(const defender_mac_v1_request *request,uint32_t *score){if(!request||!score)return DEFENDER_MAC1_INVALID_ARGUMENT;if(request->operation==DEFENDER_MAC1_OP_LAUNCH_MACHO||request->operation==DEFENDER_MAC1_OP_LAUNCH_BUNDLE){*score=1000;return DEFENDER_MAC1_OK;}*score=0;return DEFENDER_MAC1_NOT_SUPPORTED;}
int32_t defender_mac_upstream_execute_v1(defender_mac_v1_request *request,const defender_mac_v1_host_services *host)
{
    if(!request||!host)return DEFENDER_MAC1_INVALID_ARGUMENT;
    if(cancelled_operation==request->operation_id||(host->check_cancelled&&host->check_cancelled(host->host_context,request->operation_id)>0))return DEFENDER_MAC1_TIMED_OUT;
    if(request->operation!=DEFENDER_MAC1_OP_LAUNCH_MACHO&&request->operation!=DEFENDER_MAC1_OP_LAUNCH_BUNDLE)return DEFENDER_MAC1_NOT_SUPPORTED;
    const defender_mac_v1_buffer *target=request->operation==DEFENDER_MAC1_OP_LAUNCH_BUNDLE?&request->input1:&request->input0;
    const defender_mac_v1_buffer *arguments=request->operation==DEFENDER_MAC1_OP_LAUNCH_BUNDLE?&request->input2:&request->input1;
    char *path=copy_path(target);if(!path)return DEFENDER_MAC1_INVALID_ARGUMENT;
    int32_t result=run_darling(path,arguments);free(path);return result;
}
int32_t defender_mac_upstream_cancel_v1(uint64_t operation_id){cancelled_operation=operation_id;return DEFENDER_MAC1_OK;}
int32_t defender_mac_upstream_health_v1(uint32_t *flags){if(!flags)return DEFENDER_MAC1_INVALID_ARGUMENT;*flags=host_services?1u:0u;return host_services?DEFENDER_MAC1_OK:DEFENDER_MAC1_CRASHED;}
uint64_t defender_mac_upstream_capabilities_v1(void){return DEFENDER_MAC1_X86_64|DEFENDER_MAC1_ARM64|DEFENDER_MAC1_UNIVERSAL2|DEFENDER_MAC1_MACHO|DEFENDER_MAC1_DYLD|DEFENDER_MAC1_MACH_IPC|DEFENDER_MAC1_DARWIN_BSD|DEFENDER_MAC1_LIBSYSTEM|DEFENDER_MAC1_OBJECTIVE_C|DEFENDER_MAC1_COREFOUNDATION|DEFENDER_MAC1_FOUNDATION|DEFENDER_MAC1_BLOCKS_RUNTIME|DEFENDER_MAC1_GCD|DEFENDER_MAC1_CODE_SIGNATURE|DEFENDER_MAC1_ENTITLEMENTS|DEFENDER_MAC1_SANDBOX;}
