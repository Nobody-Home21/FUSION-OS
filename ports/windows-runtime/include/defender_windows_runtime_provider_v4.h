#ifndef DEFENDER_WINDOWS_RUNTIME_PROVIDER_V4_H
#define DEFENDER_WINDOWS_RUNTIME_PROVIDER_V4_H
#include <stddef.h>
#include <stdint.h>

#define DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI_V4 4u
#define DEFENDER_WINDOWS_PROVIDER_MAX_NAME 32u
#define DEFENDER_WINDOWS_PROVIDER_MAX_VERSION 24u

typedef uint64_t defender_windows_v4_capabilities;
#define DEFENDER_WIN4_X86                    (UINT64_C(1) << 0)
#define DEFENDER_WIN4_X64                    (UINT64_C(1) << 1)
#define DEFENDER_WIN4_ARM32                  (UINT64_C(1) << 2)
#define DEFENDER_WIN4_THUMB2                 (UINT64_C(1) << 3)
#define DEFENDER_WIN4_ARM64                  (UINT64_C(1) << 4)
#define DEFENDER_WIN4_EXTERNAL_DLLS          (UINT64_C(1) << 5)
#define DEFENDER_WIN4_QEMU_TCG               (UINT64_C(1) << 6)
#define DEFENDER_WIN4_FEX                    (UINT64_C(1) << 7)
#define DEFENDER_WIN4_CORECLR                (UINT64_C(1) << 8)
#define DEFENDER_WIN4_MONO                   (UINT64_C(1) << 9)
#define DEFENDER_WIN4_FULL_BCL               (UINT64_C(1) << 10)
#define DEFENDER_WIN4_NETFRAMEWORK           (UINT64_C(1) << 11)
#define DEFENDER_WIN4_WINFORMS               (UINT64_C(1) << 12)
#define DEFENDER_WIN4_WPF                    (UINT64_C(1) << 13)
#define DEFENDER_WIN4_DXVK                   (UINT64_C(1) << 14)
#define DEFENDER_WIN4_VKD3D                  (UINT64_C(1) << 15)
#define DEFENDER_WIN4_DIRECTX_COMPLETE       (UINT64_C(1) << 16)
#define DEFENDER_WIN4_CAB_QUANTUM            (UINT64_C(1) << 17)
#define DEFENDER_WIN4_CAB_LZX                (UINT64_C(1) << 18)
#define DEFENDER_WIN4_WINE_MSI               (UINT64_C(1) << 19)
#define DEFENDER_WIN4_NT_DRIVER_TRANSLATION  (UINT64_C(1) << 20)
#define DEFENDER_WIN4_UMDF                   (UINT64_C(1) << 21)
#define DEFENDER_WIN4_KMDF                   (UINT64_C(1) << 22)
#define DEFENDER_WIN4_VULKAN                 (UINT64_C(1) << 23)
#define DEFENDER_WIN4_AUDIO                  (UINT64_C(1) << 24)
#define DEFENDER_WIN4_DEBUGGER               (UINT64_C(1) << 25)
#define DEFENDER_WIN4_SNAPSHOT               (UINT64_C(1) << 26)

typedef enum defender_windows_v4_kind {
    DEFENDER_WIN4_CPU_TRANSLATOR = 1,
    DEFENDER_WIN4_MANAGED_RUNTIME = 2,
    DEFENDER_WIN4_GRAPHICS_RUNTIME = 3,
    DEFENDER_WIN4_CABINET_CODEC = 4,
    DEFENDER_WIN4_MSI_ENGINE = 5,
    DEFENDER_WIN4_DRIVER_TRANSLATOR = 6
} defender_windows_v4_kind;

typedef enum defender_windows_v4_operation {
    DEFENDER_WIN4_OP_VALIDATE_EXECUTABLE = 1,
    DEFENDER_WIN4_OP_LAUNCH_EXECUTABLE = 2,
    DEFENDER_WIN4_OP_VALIDATE_MANAGED = 3,
    DEFENDER_WIN4_OP_LAUNCH_MANAGED = 4,
    DEFENDER_WIN4_OP_CREATE_GRAPHICS_OBJECT = 5,
    DEFENDER_WIN4_OP_DECODE_CABINET = 6,
    DEFENDER_WIN4_OP_EXECUTE_MSI = 7,
    DEFENDER_WIN4_OP_LOAD_DRIVER = 8,
    DEFENDER_WIN4_OP_QUERY_DIAGNOSTICS = 9,
    DEFENDER_WIN4_OP_CREATE_SNAPSHOT = 10,
    DEFENDER_WIN4_OP_RESTORE_SNAPSHOT = 11
} defender_windows_v4_operation;

typedef enum defender_windows_v4_status {
    DEFENDER_WIN4_OK = 0,
    DEFENDER_WIN4_NOT_SUPPORTED = -1,
    DEFENDER_WIN4_INVALID_ARGUMENT = -2,
    DEFENDER_WIN4_ACCESS_DENIED = -3,
    DEFENDER_WIN4_BUSY = -4,
    DEFENDER_WIN4_CRASHED = -5,
    DEFENDER_WIN4_TIMED_OUT = -6,
    DEFENDER_WIN4_INTEGRITY_FAILURE = -7,
    DEFENDER_WIN4_RESOURCE_LIMIT = -8
} defender_windows_v4_status;

typedef struct defender_windows_v4_buffer {
    void *data;
    uint64_t bytes;
} defender_windows_v4_buffer;

typedef struct defender_windows_v4_request {
    uint32_t structure_bytes;
    uint32_t operation;
    uint64_t operation_id;
    uint64_t required_capabilities;
    uint64_t memory_limit_bytes;
    uint64_t time_limit_microseconds;
    uint32_t owner_process_id;
    uint32_t flags;
    defender_windows_v4_buffer input0;
    defender_windows_v4_buffer input1;
    defender_windows_v4_buffer input2;
    defender_windows_v4_buffer output;
    uint64_t argument0;
    uint64_t argument1;
    uint64_t argument2;
    uint64_t argument3;
} defender_windows_v4_request;

typedef struct defender_windows_v4_host_services {
    uint32_t abi_version;
    uint32_t structure_bytes;
    void *host_context;
    void *(*allocate)(void *host_context, uint64_t bytes, uint32_t alignment, uint32_t flags);
    void (*release)(void *host_context, void *memory, uint64_t bytes);
    int32_t (*log)(void *host_context, uint32_t level, const uint8_t *component, uint32_t component_bytes,
                   const uint8_t *message, uint32_t message_bytes);
    int32_t (*read_file)(void *host_context, const uint8_t *path, uint32_t path_bytes,
                         uint64_t offset, void *destination, uint64_t capacity, uint64_t *read_bytes);
    int32_t (*write_file)(void *host_context, const uint8_t *path, uint32_t path_bytes,
                          uint64_t offset, const void *source, uint64_t source_bytes);
    int32_t (*open_channel)(void *host_context, uint32_t channel_kind, uint64_t *channel);
    int32_t (*channel_call)(void *host_context, uint64_t channel, uint32_t operation,
                            const void *request, uint64_t request_bytes, void *response,
                            uint64_t response_capacity, uint64_t *response_bytes);
    int32_t (*close_channel)(void *host_context, uint64_t channel);
    uint64_t (*monotonic_microseconds)(void *host_context);
    int32_t (*check_cancelled)(void *host_context, uint64_t operation_id);
} defender_windows_v4_host_services;

typedef int32_t (*defender_win4_initialize_fn)(void *provider_context,
    const defender_windows_v4_host_services *host_services);
typedef void (*defender_win4_shutdown_fn)(void *provider_context);
typedef int32_t (*defender_win4_probe_fn)(void *provider_context,
    const defender_windows_v4_request *request, uint32_t *score);
typedef int32_t (*defender_win4_execute_fn)(void *provider_context,
    defender_windows_v4_request *request);
typedef int32_t (*defender_win4_cancel_fn)(void *provider_context, uint64_t operation_id);
typedef int32_t (*defender_win4_health_fn)(void *provider_context, uint32_t *health_flags);

typedef struct defender_windows_runtime_provider_v4 {
    uint32_t abi_version;
    uint8_t kind;
    uint8_t signature_trusted;
    uint8_t sandbox_verified;
    uint8_t syscall_filter_verified;
    uint8_t namespace_isolation_verified;
    uint8_t control_flow_integrity_verified;
    uint8_t write_xor_execute_verified;
    uint8_t reproducible_build_verified;
    uint8_t reserved0;
    uint16_t priority;
    uint16_t reserved1;
    defender_windows_v4_capabilities capabilities;
    uint32_t maximum_concurrent_operations;
    uint32_t maximum_crashes_per_boot;
    uint64_t maximum_operation_bytes;
    uint64_t default_timeout_microseconds;
    uint8_t image_sha256[32];
    uint8_t provider_name[DEFENDER_WINDOWS_PROVIDER_MAX_NAME];
    uint8_t provider_version[DEFENDER_WINDOWS_PROVIDER_MAX_VERSION];
    void *provider_context;
    defender_win4_initialize_fn initialize;
    defender_win4_shutdown_fn shutdown;
    defender_win4_probe_fn probe;
    defender_win4_execute_fn execute;
    defender_win4_cancel_fn cancel;
    defender_win4_health_fn health;
} defender_windows_runtime_provider_v4;

_Static_assert(sizeof(defender_windows_v4_buffer) == 16, "v4 buffer ABI");
_Static_assert(sizeof(defender_windows_v4_request) == 144, "v4 request ABI");
_Static_assert(offsetof(defender_windows_runtime_provider_v4, capabilities) == 24, "v4 capabilities offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v4, image_sha256) == 56, "v4 digest offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v4, provider_context) == 144, "v4 context offset");
_Static_assert(sizeof(defender_windows_runtime_provider_v4) == 200, "v4 provider ABI");
#endif
