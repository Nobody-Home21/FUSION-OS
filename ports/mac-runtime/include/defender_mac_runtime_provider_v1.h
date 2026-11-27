#ifndef DEFENDER_MAC_RUNTIME_PROVIDER_V1_H
#define DEFENDER_MAC_RUNTIME_PROVIDER_V1_H
#include <stddef.h>
#include <stdint.h>

#define DEFENDER_MAC_RUNTIME_PROVIDER_ABI_V1 1u
#define DEFENDER_MAC_PROVIDER_MAX_NAME 32u
#define DEFENDER_MAC_PROVIDER_MAX_VERSION 24u

typedef uint64_t defender_mac_v1_capabilities;
#define DEFENDER_MAC1_X86_64                 (UINT64_C(1) << 0)
#define DEFENDER_MAC1_ARM64                  (UINT64_C(1) << 1)
#define DEFENDER_MAC1_ARM64E                 (UINT64_C(1) << 2)
#define DEFENDER_MAC1_UNIVERSAL2             (UINT64_C(1) << 3)
#define DEFENDER_MAC1_ROSETTA_TRANSLATION    (UINT64_C(1) << 4)
#define DEFENDER_MAC1_MACHO                  (UINT64_C(1) << 5)
#define DEFENDER_MAC1_DYLD                   (UINT64_C(1) << 6)
#define DEFENDER_MAC1_DYLD_SHARED_CACHE      (UINT64_C(1) << 7)
#define DEFENDER_MAC1_MACH_IPC               (UINT64_C(1) << 8)
#define DEFENDER_MAC1_DARWIN_BSD             (UINT64_C(1) << 9)
#define DEFENDER_MAC1_LIBSYSTEM              (UINT64_C(1) << 10)
#define DEFENDER_MAC1_OBJECTIVE_C             (UINT64_C(1) << 11)
#define DEFENDER_MAC1_COREFOUNDATION          (UINT64_C(1) << 12)
#define DEFENDER_MAC1_FOUNDATION              (UINT64_C(1) << 13)
#define DEFENDER_MAC1_APPKIT                  (UINT64_C(1) << 14)
#define DEFENDER_MAC1_COCOA                   (UINT64_C(1) << 15)
#define DEFENDER_MAC1_QUARTZCORE              (UINT64_C(1) << 16)
#define DEFENDER_MAC1_COREGRAPHICS            (UINT64_C(1) << 17)
#define DEFENDER_MAC1_CORETEXT                (UINT64_C(1) << 18)
#define DEFENDER_MAC1_METAL                   (UINT64_C(1) << 19)
#define DEFENDER_MAC1_OPENGL                  (UINT64_C(1) << 20)
#define DEFENDER_MAC1_AUDIOTOOLBOX            (UINT64_C(1) << 21)
#define DEFENDER_MAC1_COREAUDIO               (UINT64_C(1) << 22)
#define DEFENDER_MAC1_AVFOUNDATION            (UINT64_C(1) << 23)
#define DEFENDER_MAC1_SWIFT_RUNTIME           (UINT64_C(1) << 24)
#define DEFENDER_MAC1_BLOCKS_RUNTIME          (UINT64_C(1) << 25)
#define DEFENDER_MAC1_GCD                     (UINT64_C(1) << 26)
#define DEFENDER_MAC1_DMG_UDIF                (UINT64_C(1) << 27)
#define DEFENDER_MAC1_HFSPLUS                 (UINT64_C(1) << 28)
#define DEFENDER_MAC1_APFS_READONLY           (UINT64_C(1) << 29)
#define DEFENDER_MAC1_CODE_SIGNATURE          (UINT64_C(1) << 30)
#define DEFENDER_MAC1_ENTITLEMENTS            (UINT64_C(1) << 31)
#define DEFENDER_MAC1_KEYCHAIN_COMPAT         (UINT64_C(1) << 32)
#define DEFENDER_MAC1_SANDBOX                 (UINT64_C(1) << 33)
#define DEFENDER_MAC1_DEBUGGER                (UINT64_C(1) << 34)
#define DEFENDER_MAC1_SNAPSHOT                (UINT64_C(1) << 35)
#define DEFENDER_MAC1_PKG_XAR                 (UINT64_C(1) << 36)
#define DEFENDER_MAC1_INSTALLER_SCRIPTS       (UINT64_C(1) << 37)
#define DEFENDER_MAC1_BOM_PAYLOAD             (UINT64_C(1) << 38)

typedef enum defender_mac_v1_kind {
    DEFENDER_MAC1_CPU_TRANSLATOR = 1,
    DEFENDER_MAC1_DARWIN_RUNTIME = 2,
    DEFENDER_MAC1_FRAMEWORK_RUNTIME = 3,
    DEFENDER_MAC1_GRAPHICS_RUNTIME = 4,
    DEFENDER_MAC1_DISK_IMAGE_RUNTIME = 5,
    DEFENDER_MAC1_SIGNATURE_RUNTIME = 6
} defender_mac_v1_kind;

typedef enum defender_mac_v1_operation {
    DEFENDER_MAC1_OP_INSPECT_MACHO = 1,
    DEFENDER_MAC1_OP_LAUNCH_MACHO = 2,
    DEFENDER_MAC1_OP_LAUNCH_BUNDLE = 3,
    DEFENDER_MAC1_OP_MOUNT_DISK_IMAGE = 4,
    DEFENDER_MAC1_OP_UNMOUNT_DISK_IMAGE = 5,
    DEFENDER_MAC1_OP_RESOLVE_FRAMEWORK = 6,
    DEFENDER_MAC1_OP_INVOKE_FRAMEWORK = 7,
    DEFENDER_MAC1_OP_CREATE_GRAPHICS_OBJECT = 8,
    DEFENDER_MAC1_OP_VERIFY_CODE_SIGNATURE = 9,
    DEFENDER_MAC1_OP_QUERY_DIAGNOSTICS = 10,
    DEFENDER_MAC1_OP_CREATE_SNAPSHOT = 11,
    DEFENDER_MAC1_OP_RESTORE_SNAPSHOT = 12,
    DEFENDER_MAC1_OP_INSTALL_PACKAGE = 13
} defender_mac_v1_operation;

typedef enum defender_mac_v1_status {
    DEFENDER_MAC1_OK = 0,
    DEFENDER_MAC1_NOT_SUPPORTED = -1,
    DEFENDER_MAC1_INVALID_ARGUMENT = -2,
    DEFENDER_MAC1_ACCESS_DENIED = -3,
    DEFENDER_MAC1_BUSY = -4,
    DEFENDER_MAC1_CRASHED = -5,
    DEFENDER_MAC1_TIMED_OUT = -6,
    DEFENDER_MAC1_INTEGRITY_FAILURE = -7,
    DEFENDER_MAC1_RESOURCE_LIMIT = -8
} defender_mac_v1_status;

typedef struct defender_mac_v1_buffer { void *data; uint64_t bytes; } defender_mac_v1_buffer;
typedef struct defender_mac_v1_request {
    uint32_t structure_bytes; uint32_t operation; uint64_t operation_id;
    uint64_t required_capabilities; uint64_t memory_limit_bytes; uint64_t time_limit_microseconds;
    uint32_t owner_process_id; uint32_t flags;
    defender_mac_v1_buffer input0; defender_mac_v1_buffer input1; defender_mac_v1_buffer input2; defender_mac_v1_buffer output;
    uint64_t argument0; uint64_t argument1; uint64_t argument2; uint64_t argument3;
} defender_mac_v1_request;

typedef struct defender_mac_v1_host_services {
    uint32_t abi_version; uint32_t structure_bytes; void *host_context;
    void *(*allocate)(void *, uint64_t, uint32_t, uint32_t);
    void (*release)(void *, void *, uint64_t);
    int32_t (*log)(void *, uint32_t, const uint8_t *, uint32_t, const uint8_t *, uint32_t);
    int32_t (*read_file)(void *, const uint8_t *, uint32_t, uint64_t, void *, uint64_t, uint64_t *);
    int32_t (*write_file)(void *, const uint8_t *, uint32_t, uint64_t, const void *, uint64_t);
    int32_t (*open_channel)(void *, uint32_t, uint64_t *);
    int32_t (*channel_call)(void *, uint64_t, uint32_t, const void *, uint64_t, void *, uint64_t, uint64_t *);
    int32_t (*close_channel)(void *, uint64_t);
    uint64_t (*monotonic_microseconds)(void *);
    int32_t (*check_cancelled)(void *, uint64_t);
} defender_mac_v1_host_services;

typedef int32_t (*defender_mac1_initialize_fn)(void *, const defender_mac_v1_host_services *);
typedef void (*defender_mac1_shutdown_fn)(void *);
typedef int32_t (*defender_mac1_probe_fn)(void *, const defender_mac_v1_request *, uint32_t *);
typedef int32_t (*defender_mac1_execute_fn)(void *, defender_mac_v1_request *);
typedef int32_t (*defender_mac1_cancel_fn)(void *, uint64_t);
typedef int32_t (*defender_mac1_health_fn)(void *, uint32_t *);

typedef struct defender_mac_runtime_provider_v1 {
    uint32_t abi_version; uint8_t kind; uint8_t signature_trusted; uint8_t sandbox_verified;
    uint8_t syscall_filter_verified; uint8_t namespace_isolation_verified; uint8_t control_flow_integrity_verified;
    uint8_t write_xor_execute_verified; uint8_t reproducible_build_verified; uint8_t reserved0;
    uint16_t priority; uint16_t reserved1; defender_mac_v1_capabilities capabilities;
    uint32_t maximum_concurrent_operations; uint32_t maximum_crashes_per_boot;
    uint64_t maximum_operation_bytes; uint64_t default_timeout_microseconds;
    uint8_t image_sha256[32]; uint8_t provider_name[32]; uint8_t provider_version[24];
    void *provider_context; defender_mac1_initialize_fn initialize; defender_mac1_shutdown_fn shutdown;
    defender_mac1_probe_fn probe; defender_mac1_execute_fn execute; defender_mac1_cancel_fn cancel; defender_mac1_health_fn health;
} defender_mac_runtime_provider_v1;

_Static_assert(sizeof(defender_mac_v1_buffer) == 16, "mac v1 buffer ABI");
_Static_assert(sizeof(defender_mac_v1_request) == 144, "mac v1 request ABI");
_Static_assert(offsetof(defender_mac_runtime_provider_v1, capabilities) == 24, "mac capabilities offset");
_Static_assert(offsetof(defender_mac_runtime_provider_v1, image_sha256) == 56, "mac digest offset");
_Static_assert(offsetof(defender_mac_runtime_provider_v1, provider_context) == 144, "mac context offset");
_Static_assert(sizeof(defender_mac_runtime_provider_v1) == 200, "mac provider ABI");
#endif
