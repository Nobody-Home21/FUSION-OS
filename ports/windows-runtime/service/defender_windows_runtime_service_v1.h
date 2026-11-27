#ifndef DEFENDER_WINDOWS_RUNTIME_SERVICE_V1_H
#define DEFENDER_WINDOWS_RUNTIME_SERVICE_V1_H
#include "../include/defender_windows_runtime_provider_v4.h"
#include <stddef.h>
#include <stdint.h>

#define DEFENDER_WINDOWS_RUNTIME_SERVICE_ABI_V1 UINT32_C(1)
#define DEFENDER_WINDOWS_RUNTIME_SERVICE_MESSAGE_MAGIC UINT32_C(0x31535744)
#define DEFENDER_WINDOWS_RUNTIME_REQUEST_MAGIC UINT32_C(0x51525744)
#define DEFENDER_WINDOWS_RUNTIME_RESPONSE_MAGIC UINT32_C(0x50525744)
#define DEFENDER_WINDOWS_RUNTIME_SERVICE_MESSAGE_BYTES 192u
#define DEFENDER_WINDOWS_RUNTIME_SERVICE_PROTOCOL_VERSION 2u
#define DEFENDER_WINDOWS_RUNTIME_SERVICE_FLAG_NO_REPLY 0x01u
#define DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES 128u
#define DEFENDER_WINDOWS_RUNTIME_RESPONSE_HEADER_BYTES 24u
#define DEFENDER_WINDOWS_RUNTIME_MAX_STAGED_BYTES (UINT64_C(8) * 1024u * 1024u)

typedef struct defender_windows_runtime_service_registration_v1 {
    uint32_t abi_version;
    uint32_t structure_bytes;
    uint8_t kind;
    uint8_t reserved0;
    uint16_t priority;
    uint32_t port_handle;
    uint32_t maximum_concurrent_operations;
    uint32_t maximum_crashes_per_boot;
    uint64_t capabilities;
    uint64_t maximum_operation_bytes;
    uint64_t default_timeout_microseconds;
    uint8_t image_sha256[32];
    uint8_t provider_name[32];
    uint8_t provider_version[24];
} defender_windows_runtime_service_registration_v1;

typedef struct defender_windows_runtime_service_transport_v1 {
    void *context;
    int32_t (*register_service)(void *context,
        const defender_windows_runtime_service_registration_v1 *registration);
    int32_t (*receive)(void *context, uint32_t port, void *message, uint32_t capacity,
        uint32_t *sender_process, uint32_t *correlation);
    int32_t (*reply)(void *context, uint32_t port, uint32_t recipient_process,
        const void *message, uint32_t message_bytes, uint32_t correlation);
    int32_t (*read_entire_file)(void *context, const uint8_t *path, uint32_t path_bytes,
        void **data, uint64_t *data_bytes);
    int32_t (*write_entire_file)(void *context, const uint8_t *path, uint32_t path_bytes,
        const void *data, uint64_t data_bytes);
    void (*release_file)(void *context, void *data, uint64_t data_bytes);
    int32_t (*remove_file)(void *context, const uint8_t *path, uint32_t path_bytes);
    int32_t (*log)(void *context, uint32_t level, const uint8_t *component,
        uint32_t component_bytes, const uint8_t *message, uint32_t message_bytes);
    uint64_t (*monotonic_microseconds)(void *context);
    int32_t (*channel_call)(void *context, uint32_t channel_kind, uint32_t operation,
        const void *request, uint64_t request_bytes, void *response,
        uint64_t response_capacity, uint64_t *response_bytes);
} defender_windows_runtime_service_transport_v1;

typedef struct defender_windows_runtime_service_v1 {
    const defender_windows_runtime_provider_v4 *provider;
    defender_windows_runtime_service_transport_v1 transport;
    uint32_t port_handle;
    uint32_t initialized;
    uint32_t worker_count;
    uint32_t reserved_worker;
    defender_windows_v4_host_services host_services;
    volatile uint32_t cancellation_lock;
    uint32_t reserved0;
    uint64_t cancelled_operations[32];
} defender_windows_runtime_service_v1;

int32_t defender_windows_runtime_service_initialize_v1(
    defender_windows_runtime_service_v1 *service,
    const defender_windows_runtime_provider_v4 *provider,
    const defender_windows_runtime_service_transport_v1 *transport,
    uint32_t port_handle);
int32_t defender_windows_runtime_service_run_once_v1(defender_windows_runtime_service_v1 *service);
void defender_windows_runtime_service_shutdown_v1(defender_windows_runtime_service_v1 *service);

_Static_assert(sizeof(defender_windows_runtime_service_registration_v1) == 136,
    "DWS1 service registration ABI");
#endif
