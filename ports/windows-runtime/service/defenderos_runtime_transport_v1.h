#ifndef DEFENDEROS_WINDOWS_RUNTIME_TRANSPORT_V1_H
#define DEFENDEROS_WINDOWS_RUNTIME_TRANSPORT_V1_H

#include "defender_windows_runtime_service_v1.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Native DefenderOS transport for DWS1 services running under the Linux/POSIX
 * personality. The process creates a public kernel IPC port, registers the
 * signed provider, and exchanges bounded staging-file requests with the kernel.
 */
int32_t defenderos_windows_runtime_transport_initialize_v1(
    defender_windows_runtime_service_transport_v1 *transport,
    const uint8_t *port_name,
    uint32_t port_name_bytes,
    uint32_t *port_handle);

int32_t defenderos_windows_runtime_service_initialize_v1(
    defender_windows_runtime_service_v1 *service,
    const defender_windows_runtime_provider_v4 *provider);

int32_t defenderos_windows_runtime_service_run_v1(
    defender_windows_runtime_service_v1 *service);

#ifdef __cplusplus
}
#endif
#endif
