#ifndef DEFENDER_WINDOWS_RUNTIME_PROVIDER_H
#define DEFENDER_WINDOWS_RUNTIME_PROVIDER_H
#include <stddef.h>
#include <stdint.h>

#define DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI 3u

typedef enum defender_windows_provider_kind {
    DEFENDER_WINDOWS_CPU_TRANSLATOR = 1,
    DEFENDER_WINDOWS_MANAGED_RUNTIME = 2,
    DEFENDER_WINDOWS_GRAPHICS_TRANSLATION = 3,
    DEFENDER_WINDOWS_CABINET_CODEC = 4,
    DEFENDER_WINDOWS_MSI_ACTION_HOST = 5,
    DEFENDER_WINDOWS_DRIVER_HOST = 6
} defender_windows_provider_kind;

typedef uint64_t defender_windows_capabilities;
#define DEFENDER_WINCAP_X86                 (UINT64_C(1) << 0)
#define DEFENDER_WINCAP_ARM32               (UINT64_C(1) << 1)
#define DEFENDER_WINCAP_THUMB2              (UINT64_C(1) << 2)
#define DEFENDER_WINCAP_ARM64               (UINT64_C(1) << 3)
#define DEFENDER_WINCAP_EXTERNAL_DLLS       (UINT64_C(1) << 4)
#define DEFENDER_WINCAP_CORECLR             (UINT64_C(1) << 5)
#define DEFENDER_WINCAP_NETFRAMEWORK        (UINT64_C(1) << 6)
#define DEFENDER_WINCAP_MONO                (UINT64_C(1) << 7)
#define DEFENDER_WINCAP_WINFORMS            (UINT64_C(1) << 8)
#define DEFENDER_WINCAP_WPF                 (UINT64_C(1) << 9)
#define DEFENDER_WINCAP_D3D9                (UINT64_C(1) << 10)
#define DEFENDER_WINCAP_D3D10               (UINT64_C(1) << 11)
#define DEFENDER_WINCAP_D3D11               (UINT64_C(1) << 12)
#define DEFENDER_WINCAP_D3D12               (UINT64_C(1) << 13)
#define DEFENDER_WINCAP_DXGI                (UINT64_C(1) << 14)
#define DEFENDER_WINCAP_D2D                 (UINT64_C(1) << 15)
#define DEFENDER_WINCAP_DWRITE              (UINT64_C(1) << 16)
#define DEFENDER_WINCAP_XAUDIO              (UINT64_C(1) << 17)
#define DEFENDER_WINCAP_CAB_QUANTUM         (UINT64_C(1) << 18)
#define DEFENDER_WINCAP_CAB_LZX             (UINT64_C(1) << 19)
#define DEFENDER_WINCAP_MSI_OPAQUE_ACTIONS  (UINT64_C(1) << 20)
#define DEFENDER_WINCAP_NT_DRIVER_HOST      (UINT64_C(1) << 21)
#define DEFENDER_WINCAP_UMDF                (UINT64_C(1) << 22)
#define DEFENDER_WINCAP_KMDF                (UINT64_C(1) << 23)

typedef int32_t defender_windows_result;
typedef defender_windows_result (*defender_validate_executable_fn)(uint16_t machine, const uint8_t *path, int32_t path_len);
typedef defender_windows_result (*defender_launch_executable_fn)(uint16_t machine, const uint8_t *path, int32_t path_len, const uint8_t *command, int32_t command_len, uint32_t owner_pid);
typedef defender_windows_result (*defender_validate_managed_fn)(const uint8_t *path, int32_t path_len);
typedef defender_windows_result (*defender_launch_managed_fn)(const uint8_t *path, int32_t path_len, const uint8_t *command, int32_t command_len, uint32_t owner_pid);
typedef uint8_t (*defender_decode_cabinet_fn)(uint16_t compression, uint16_t parameter, const uint8_t *source, int32_t source_len, uint8_t *destination, int32_t destination_len, int32_t *produced);
typedef int32_t (*defender_execute_msi_action_fn)(void *context, int32_t type, int32_t phase, const uint8_t *source, int32_t source_len, const uint8_t *target, int32_t target_len);
typedef int32_t (*defender_create_graphics_object_fn)(uint32_t api, void *request);
typedef int32_t (*defender_load_windows_driver_fn)(const uint8_t *path, int32_t path_len, uint32_t flags);

typedef struct defender_windows_runtime_provider_v3 {
    uint32_t abi_version;
    uint8_t kind;
    uint8_t signature_trusted;
    uint8_t sandbox_verified;
    uint8_t syscall_filter_verified;
    uint8_t namespace_isolation_verified;
    uint8_t control_flow_integrity_verified;
    uint8_t write_xor_execute_verified;
    uint8_t alignment_pad;
    uint16_t reserved;
    defender_windows_capabilities capabilities;
    uint32_t maximum_concurrent_operations;
    uint32_t operation_alignment_pad;
    uint64_t maximum_operation_bytes;
    uint8_t image_sha256[32];
    defender_validate_executable_fn validate_executable;
    defender_launch_executable_fn launch_executable;
    defender_validate_managed_fn validate_managed;
    defender_launch_managed_fn launch_managed;
    defender_decode_cabinet_fn decode_cabinet_block;
    defender_execute_msi_action_fn execute_msi_action;
    defender_create_graphics_object_fn create_graphics_object;
    defender_load_windows_driver_fn load_windows_driver;
} defender_windows_runtime_provider_v3;

_Static_assert(offsetof(defender_windows_runtime_provider_v3, capabilities) == 16, "capabilities offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v3, maximum_concurrent_operations) == 24, "maximum operations offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v3, maximum_operation_bytes) == 32, "operation bytes offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v3, image_sha256) == 40, "digest offset");
_Static_assert(offsetof(defender_windows_runtime_provider_v3, validate_executable) == 72, "callback offset");
_Static_assert(sizeof(defender_windows_runtime_provider_v3) == 136, "provider registration size");
#endif
