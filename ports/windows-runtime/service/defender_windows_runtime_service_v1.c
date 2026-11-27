#include "defender_windows_runtime_service_v1.h"
#include <stdlib.h>
#include <string.h>

static uint16_t read_u16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t read_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t read_u64(const uint8_t *p) { return read_u32(p) | ((uint64_t)read_u32(p + 4) << 32); }
static void write_u16(uint8_t *p, uint16_t v) { p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); }
static void write_u32(uint8_t *p, uint32_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}
static void write_u64(uint8_t *p, uint64_t v) {
    write_u32(p, (uint32_t)v); write_u32(p + 4, (uint32_t)(v >> 32));
}


static void *service_allocate(void *opaque, uint64_t bytes, uint32_t alignment, uint32_t flags) {
    (void)opaque; (void)flags;
    if (!bytes || bytes > SIZE_MAX) return NULL;
    if (alignment < sizeof(void *)) alignment = (uint32_t)sizeof(void *);
    if ((alignment & (alignment - 1u)) != 0u) return NULL;
    size_t rounded = (size_t)bytes;
    size_t remainder = rounded % alignment;
    if (remainder) {
        if (rounded > SIZE_MAX - (alignment - remainder)) return NULL;
        rounded += alignment - remainder;
    }
    return aligned_alloc(alignment, rounded);
}

static void service_release(void *opaque, void *memory, uint64_t bytes) {
    (void)opaque; (void)bytes; free(memory);
}

static int32_t service_log(void *opaque, uint32_t level, const uint8_t *component,
    uint32_t component_bytes, const uint8_t *message, uint32_t message_bytes) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    if (!service) return DEFENDER_WIN4_INVALID_ARGUMENT;
    if (!service->transport.log) return DEFENDER_WIN4_OK;
    return service->transport.log(service->transport.context, level, component, component_bytes,
        message, message_bytes);
}

static int32_t service_read_file(void *opaque, const uint8_t *path, uint32_t path_bytes,
    uint64_t offset, void *destination, uint64_t capacity, uint64_t *read_bytes) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    void *data = NULL; uint64_t bytes = 0;
    if (read_bytes) *read_bytes = 0;
    if (!service || !path || !path_bytes || !destination || capacity > SIZE_MAX)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    int32_t result = service->transport.read_entire_file(service->transport.context,
        path, path_bytes, &data, &bytes);
    if (result < 0 || !data) return result < 0 ? result : DEFENDER_WIN4_INVALID_ARGUMENT;
    if (offset > bytes) result = DEFENDER_WIN4_INVALID_ARGUMENT;
    else {
        uint64_t available = bytes - offset;
        uint64_t take = available < capacity ? available : capacity;
        if (take) memcpy(destination, (const uint8_t *)data + offset, (size_t)take);
        if (read_bytes) *read_bytes = take;
        result = DEFENDER_WIN4_OK;
    }
    service->transport.release_file(service->transport.context, data, bytes);
    return result;
}

static int32_t service_write_file(void *opaque, const uint8_t *path, uint32_t path_bytes,
    uint64_t offset, const void *source, uint64_t source_bytes) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    if (!service || !path || !path_bytes || (!source && source_bytes) ||
        offset > SIZE_MAX || source_bytes > SIZE_MAX || offset + source_bytes < offset ||
        offset + source_bytes > SIZE_MAX) return DEFENDER_WIN4_INVALID_ARGUMENT;
    uint64_t required = offset + source_bytes;
    void *existing = NULL; uint64_t existing_bytes = 0;
    if (offset != 0) {
        int32_t loaded = service->transport.read_entire_file(service->transport.context,
            path, path_bytes, &existing, &existing_bytes);
        if (loaded < 0) { existing = NULL; existing_bytes = 0; }
    }
    uint64_t total = required > existing_bytes ? required : existing_bytes;
    uint8_t *merged = total ? (uint8_t *)calloc(1, (size_t)total) : NULL;
    if (total && !merged) {
        if (existing) service->transport.release_file(service->transport.context, existing, existing_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    if (existing && existing_bytes) memcpy(merged, existing, (size_t)existing_bytes);
    if (source_bytes) memcpy(merged + offset, source, (size_t)source_bytes);
    int32_t result = service->transport.write_entire_file(service->transport.context,
        path, path_bytes, merged, total);
    free(merged);
    if (existing) service->transport.release_file(service->transport.context, existing, existing_bytes);
    return result;
}

static int32_t service_open_channel(void *opaque, uint32_t channel_kind, uint64_t *channel) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    if (!service || !channel || !channel_kind || !service->transport.channel_call)
        return DEFENDER_WIN4_NOT_SUPPORTED;
    *channel = channel_kind;
    return DEFENDER_WIN4_OK;
}

static int32_t service_channel_call(void *opaque, uint64_t channel, uint32_t operation,
    const void *request, uint64_t request_bytes, void *response, uint64_t response_capacity,
    uint64_t *response_bytes) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    if (response_bytes) *response_bytes = 0;
    if (!service || !channel || channel > UINT32_MAX || !service->transport.channel_call)
        return DEFENDER_WIN4_NOT_SUPPORTED;
    return service->transport.channel_call(service->transport.context, (uint32_t)channel, operation,
        request, request_bytes, response, response_capacity, response_bytes);
}

static int32_t service_close_channel(void *opaque, uint64_t channel) {
    (void)opaque; return channel ? DEFENDER_WIN4_OK : DEFENDER_WIN4_INVALID_ARGUMENT;
}

static uint64_t service_monotonic(void *opaque) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    return service && service->transport.monotonic_microseconds ?
        service->transport.monotonic_microseconds(service->transport.context) : 0;
}

static void cancellation_lock(defender_windows_runtime_service_v1 *service) {
    while (__atomic_exchange_n(&service->cancellation_lock, 1u, __ATOMIC_ACQUIRE) != 0u) { }
}

static void cancellation_unlock(defender_windows_runtime_service_v1 *service) {
    __atomic_store_n(&service->cancellation_lock, 0u, __ATOMIC_RELEASE);
}

static int32_t service_check_cancelled(void *opaque, uint64_t operation_id) {
    defender_windows_runtime_service_v1 *service = (defender_windows_runtime_service_v1 *)opaque;
    if (!service || !operation_id) return 0;
    int32_t cancelled = 0;
    cancellation_lock(service);
    for (size_t index = 0; index < 32; index++) {
        if (service->cancelled_operations[index] == operation_id) { cancelled = 1; break; }
    }
    cancellation_unlock(service);
    return cancelled;
}

static void service_mark_cancelled(defender_windows_runtime_service_v1 *service, uint64_t operation_id) {
    if (!service || !operation_id) return;
    cancellation_lock(service);
    size_t free_slot = 32;
    for (size_t index = 0; index < 32; index++) {
        if (service->cancelled_operations[index] == operation_id) {
            cancellation_unlock(service);
            return;
        }
        if (!service->cancelled_operations[index] && free_slot == 32) free_slot = index;
    }
    if (free_slot < 32) service->cancelled_operations[free_slot] = operation_id;
    else service->cancelled_operations[operation_id & 31u] = operation_id;
    cancellation_unlock(service);
}

static void service_clear_cancelled(defender_windows_runtime_service_v1 *service, uint64_t operation_id) {
    if (!service || !operation_id) return;
    cancellation_lock(service);
    for (size_t index = 0; index < 32; index++)
        if (service->cancelled_operations[index] == operation_id) service->cancelled_operations[index] = 0;
    cancellation_unlock(service);
}

static int32_t validate_transport(const defender_windows_runtime_service_transport_v1 *transport) {
    if (!transport || !transport->register_service || !transport->receive || !transport->reply ||
        !transport->read_entire_file || !transport->write_entire_file || !transport->release_file)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    return DEFENDER_WIN4_OK;
}

int32_t defender_windows_runtime_service_initialize_v1(
    defender_windows_runtime_service_v1 *service,
    const defender_windows_runtime_provider_v4 *provider,
    const defender_windows_runtime_service_transport_v1 *transport,
    uint32_t port_handle) {
    if (!service || !provider || provider->abi_version != DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI_V4 ||
        port_handle == 0 || validate_transport(transport) < 0)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    memset(service, 0, sizeof(*service));
    service->provider = provider;
    service->transport = *transport;
    service->port_handle = port_handle;
    service->worker_count = provider->maximum_concurrent_operations;
    if (service->worker_count == 0) service->worker_count = 1;
    if (service->worker_count > 8) service->worker_count = 8;
    memset(&service->host_services, 0, sizeof(service->host_services));
    service->host_services.abi_version = DEFENDER_WINDOWS_RUNTIME_PROVIDER_ABI_V4;
    service->host_services.structure_bytes = (uint32_t)sizeof(service->host_services);
    service->host_services.host_context = service;
    service->host_services.allocate = service_allocate;
    service->host_services.release = service_release;
    service->host_services.log = service_log;
    service->host_services.read_file = service_read_file;
    service->host_services.write_file = service_write_file;
    service->host_services.open_channel = service_open_channel;
    service->host_services.channel_call = service_channel_call;
    service->host_services.close_channel = service_close_channel;
    service->host_services.monotonic_microseconds = service_monotonic;
    service->host_services.check_cancelled = service_check_cancelled;
    if (provider->initialize) {
        int32_t initialized = provider->initialize(provider->provider_context, &service->host_services);
        if (initialized < 0) { memset(service, 0, sizeof(*service)); return initialized; }
    }
    defender_windows_runtime_service_registration_v1 registration;
    memset(&registration, 0, sizeof(registration));
    registration.abi_version = DEFENDER_WINDOWS_RUNTIME_SERVICE_ABI_V1;
    registration.structure_bytes = (uint32_t)sizeof(registration);
    registration.kind = provider->kind;
    registration.priority = provider->priority;
    registration.port_handle = port_handle;
    registration.maximum_concurrent_operations = service->worker_count;
    registration.maximum_crashes_per_boot = provider->maximum_crashes_per_boot;
    registration.capabilities = provider->capabilities;
    registration.maximum_operation_bytes = provider->maximum_operation_bytes;
    registration.default_timeout_microseconds = provider->default_timeout_microseconds;
    memcpy(registration.image_sha256, provider->image_sha256, sizeof(registration.image_sha256));
    memcpy(registration.provider_name, provider->provider_name, sizeof(registration.provider_name));
    memcpy(registration.provider_version, provider->provider_version, sizeof(registration.provider_version));
    int32_t result = transport->register_service(transport->context, &registration);
    if (result < 0) {
        if (provider->shutdown) provider->shutdown(provider->provider_context);
        memset(service, 0, sizeof(*service));
        return result;
    }
    service->initialized = 1;
    return DEFENDER_WIN4_OK;
}

static int32_t process_request(defender_windows_runtime_service_v1 *service, uint64_t expected_operation_id,
    const uint8_t *request_path, uint32_t request_path_bytes,
    const uint8_t *response_path, uint32_t response_path_bytes) {
    void *file_data = NULL;
    uint64_t file_bytes = 0;
    int32_t result = service->transport.read_entire_file(service->transport.context,
        request_path, request_path_bytes, &file_data, &file_bytes);
    if (result < 0 || !file_data || file_bytes < DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES ||
        file_bytes > DEFENDER_WINDOWS_RUNTIME_MAX_STAGED_BYTES + DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES) {
        if (file_data) service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    }
    uint8_t *bytes = (uint8_t *)file_data;
    if (read_u32(bytes) != DEFENDER_WINDOWS_RUNTIME_REQUEST_MAGIC || read_u16(bytes + 4) != 1 ||
        read_u16(bytes + 6) != DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES ||
        read_u64(bytes + 16) != expected_operation_id) {
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    }
    uint64_t input0_bytes = read_u64(bytes + 88);
    uint64_t input1_bytes = read_u64(bytes + 96);
    uint64_t input2_bytes = read_u64(bytes + 104);
    uint64_t output_capacity = read_u64(bytes + 112);
    if (input0_bytes > UINT64_MAX - input1_bytes) {
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    uint64_t total_input = input0_bytes + input1_bytes;
    if (total_input > UINT64_MAX - input2_bytes) {
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    total_input += input2_bytes;
    if (total_input > DEFENDER_WINDOWS_RUNTIME_MAX_STAGED_BYTES ||
        total_input > UINT64_MAX - DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES ||
        total_input + DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES != file_bytes ||
        output_capacity > DEFENDER_WINDOWS_RUNTIME_MAX_STAGED_BYTES) {
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    void *output = output_capacity ? calloc(1, (size_t)output_capacity) : NULL;
    if (output_capacity && !output) {
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    defender_windows_v4_request request;
    memset(&request, 0, sizeof(request));
    request.structure_bytes = sizeof(request);
    request.operation = read_u32(bytes + 8);
    request.operation_id = read_u64(bytes + 16);
    request.required_capabilities = read_u64(bytes + 24);
    request.memory_limit_bytes = read_u64(bytes + 32);
    request.time_limit_microseconds = read_u64(bytes + 40);
    request.owner_process_id = read_u32(bytes + 48);
    request.flags = read_u32(bytes + 52);
    request.argument0 = read_u64(bytes + 56); request.argument1 = read_u64(bytes + 64);
    request.argument2 = read_u64(bytes + 72); request.argument3 = read_u64(bytes + 80);
    uint8_t *cursor = bytes + DEFENDER_WINDOWS_RUNTIME_REQUEST_HEADER_BYTES;
    request.input0.data = input0_bytes ? cursor : NULL; request.input0.bytes = input0_bytes; cursor += input0_bytes;
    request.input1.data = input1_bytes ? cursor : NULL; request.input1.bytes = input1_bytes; cursor += input1_bytes;
    request.input2.data = input2_bytes ? cursor : NULL; request.input2.bytes = input2_bytes;
    request.output.data = output; request.output.bytes = output_capacity;
    int32_t provider_result = service->provider->execute(service->provider->provider_context, &request);
    service_clear_cancelled(service, request.operation_id);
    uint64_t produced = request.output.bytes;
    if (produced > output_capacity) { produced = 0; provider_result = DEFENDER_WIN4_RESOURCE_LIMIT; }
    uint64_t response_bytes = DEFENDER_WINDOWS_RUNTIME_RESPONSE_HEADER_BYTES + produced;
    uint8_t *response = (uint8_t *)malloc((size_t)response_bytes);
    if (!response) {
        free(output);
        service->transport.release_file(service->transport.context, file_data, file_bytes);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    memset(response, 0, (size_t)response_bytes);
    write_u32(response, DEFENDER_WINDOWS_RUNTIME_RESPONSE_MAGIC);
    write_u16(response + 4, 2);
    write_u16(response + 6, DEFENDER_WINDOWS_RUNTIME_RESPONSE_HEADER_BYTES);
    write_u32(response + 8, (uint32_t)provider_result);
    write_u32(response + 12, (uint32_t)produced);
    write_u64(response + 16, expected_operation_id);
    if (produced) memcpy(response + DEFENDER_WINDOWS_RUNTIME_RESPONSE_HEADER_BYTES, output, (size_t)produced);
    int32_t write_result = service->transport.write_entire_file(service->transport.context,
        response_path, response_path_bytes, response, response_bytes);
    free(response);
    free(output);
    service->transport.release_file(service->transport.context, file_data, file_bytes);
    return write_result < 0 ? write_result : DEFENDER_WIN4_OK;
}

int32_t defender_windows_runtime_service_run_once_v1(defender_windows_runtime_service_v1 *service) {
    if (!service || !service->initialized || !service->provider) return DEFENDER_WIN4_INVALID_ARGUMENT;
    uint8_t message[DEFENDER_WINDOWS_RUNTIME_SERVICE_MESSAGE_BYTES];
    uint32_t sender = 0, correlation = 0;
    int32_t received = service->transport.receive(service->transport.context, service->port_handle,
        message, sizeof(message), &sender, &correlation);
    if (received < 0) return received;
    if ((uint32_t)received < 16 || read_u32(message) != DEFENDER_WINDOWS_RUNTIME_SERVICE_MESSAGE_MAGIC ||
        read_u16(message + 4) != DEFENDER_WINDOWS_RUNTIME_SERVICE_PROTOCOL_VERSION)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    uint8_t command = message[6];
    uint8_t flags = message[7];
    uint64_t operation_id = read_u64(message + 8);
    if (operation_id == 0) return DEFENDER_WIN4_INVALID_ARGUMENT;
    int32_t result = DEFENDER_WIN4_NOT_SUPPORTED;
    if (command == 1) {
        if ((uint32_t)received < 148) result = DEFENDER_WIN4_INVALID_ARGUMENT;
        else {
            uint32_t request_path_bytes = message[16], response_path_bytes = message[17];
            if (request_path_bytes == 0 || request_path_bytes > 63 ||
                response_path_bytes == 0 || response_path_bytes > 63 ||
                20u + request_path_bytes > (uint32_t)received ||
                84u + response_path_bytes > (uint32_t)received)
                result = DEFENDER_WIN4_INVALID_ARGUMENT;
            else result = process_request(service, operation_id,
                message + 20, request_path_bytes, message + 84, response_path_bytes);
        }
    } else if (command == 2) {
        service_mark_cancelled(service, operation_id);
        result = service->provider->cancel ?
            service->provider->cancel(service->provider->provider_context, operation_id) : DEFENDER_WIN4_OK;
    }
    if ((flags & DEFENDER_WINDOWS_RUNTIME_SERVICE_FLAG_NO_REPLY) != 0u) return result;
    uint8_t reply[24];
    memset(reply, 0, sizeof(reply));
    write_u32(reply, DEFENDER_WINDOWS_RUNTIME_SERVICE_MESSAGE_MAGIC);
    write_u16(reply + 4, DEFENDER_WINDOWS_RUNTIME_SERVICE_PROTOCOL_VERSION);
    reply[6] = command;
    write_u32(reply + 8, (uint32_t)result);
    write_u64(reply + 16, operation_id);
    int32_t replied = service->transport.reply(service->transport.context, service->port_handle,
        sender, reply, sizeof(reply), correlation);
    return replied < 0 ? replied : result;
}

void defender_windows_runtime_service_shutdown_v1(defender_windows_runtime_service_v1 *service) {
    if (!service) return;
    if (service->initialized && service->provider && service->provider->shutdown)
        service->provider->shutdown(service->provider->provider_context);
    memset(service, 0, sizeof(*service));
}
