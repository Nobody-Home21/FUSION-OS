#include "defenderos_runtime_transport_v1.h"
#include "../../native-runtime/include/defenderos_compat.h"

#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DOS_SYS_CLOCK_GETTIME 228UL
#define DOS_SYS_UNLINKAT 263UL
#define DOS_SEEK_SET 0UL
#define DOS_SEEK_END 2UL
#define DOS_O_CREAT 0x40UL
#define DOS_O_TRUNC 0x200UL
#define DOS_MAX_RUNTIME_PATH 4095u
#define DOS_MAX_RUNTIME_FILE (UINT64_C(256) * 1024u * 1024u)
#define DOS_MAX_IO_TRANSFER 65536u

struct defenderos_runtime_timespec {
    int64_t seconds;
    int64_t nanoseconds;
};

static int32_t result32(long value) {
    if (value > INT32_MAX) return INT32_MAX;
    if (value < INT32_MIN) return INT32_MIN;
    return (int32_t)value;
}

static char *copy_path(const uint8_t *path, uint32_t path_bytes) {
    if (!path || !path_bytes || path_bytes > DOS_MAX_RUNTIME_PATH) return NULL;
    char *copy = (char *)malloc((size_t)path_bytes + 1u);
    if (!copy) return NULL;
    memcpy(copy, path, path_bytes);
    copy[path_bytes] = '\0';
    return copy;
}

static int32_t transport_register(void *context,
    const defender_windows_runtime_service_registration_v1 *registration) {
    (void)context;
    if (!registration) return DEFENDER_WIN4_INVALID_ARGUMENT;
    return result32(dos_platform_call(DOS_PLATFORM_WINDOWS_RUNTIME_REGISTER,
        (unsigned long)(uintptr_t)registration, (unsigned long)sizeof(*registration), 0, 0, 0, 0));
}

static int32_t transport_receive(void *context, uint32_t port, void *message,
    uint32_t capacity, uint32_t *sender_process, uint32_t *correlation) {
    (void)context;
    if (!port || !message || !capacity || capacity > 256u) return DEFENDER_WIN4_INVALID_ARGUMENT;
    uint32_t metadata[2] = {0, 0};
    long result = dos_platform_call(DOS_PLATFORM_WINDOWS_RUNTIME_RECEIVE, port,
        (unsigned long)(uintptr_t)message, capacity,
        (unsigned long)(uintptr_t)metadata, 0, 0);
    if (result >= 0) {
        if (sender_process) *sender_process = metadata[0];
        if (correlation) *correlation = metadata[1];
    }
    return result32(result);
}

static int32_t transport_reply(void *context, uint32_t port, uint32_t recipient_process,
    const void *message, uint32_t message_bytes, uint32_t correlation) {
    (void)context;
    if (!port || !recipient_process || (!message && message_bytes) || message_bytes > 256u)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    return result32(dos_platform_call(DOS_PLATFORM_WINDOWS_RUNTIME_REPLY, port,
        recipient_process, (unsigned long)(uintptr_t)message, message_bytes, correlation, 0));
}

static int32_t transport_read_file(void *context, const uint8_t *path, uint32_t path_bytes,
    void **data, uint64_t *data_bytes) {
    (void)context;
    if (!data || !data_bytes) return DEFENDER_WIN4_INVALID_ARGUMENT;
    *data = NULL;
    *data_bytes = 0;
    char *native_path = copy_path(path, path_bytes);
    if (!native_path) return DEFENDER_WIN4_INVALID_ARGUMENT;
    long descriptor = dos_syscall6(DOS_SYS_OPENAT, (unsigned long)DOS_AT_FDCWD,
        (unsigned long)(uintptr_t)native_path, DOS_O_RDONLY | DOS_O_CLOEXEC, 0, 0, 0);
    free(native_path);
    if (descriptor < 0) return result32(descriptor);
    long end = dos_syscall6(DOS_SYS_LSEEK, (unsigned long)descriptor, 0, DOS_SEEK_END, 0, 0, 0);
    if (end < 0 || (uint64_t)end > DOS_MAX_RUNTIME_FILE) {
        (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
        return end < 0 ? result32(end) : DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    long reset = dos_syscall6(DOS_SYS_LSEEK, (unsigned long)descriptor, 0, DOS_SEEK_SET, 0, 0, 0);
    if (reset < 0) {
        (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
        return result32(reset);
    }
    size_t size = (size_t)end;
    uint8_t *buffer = (uint8_t *)malloc(size ? size : 1u);
    if (!buffer) {
        (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
        return DEFENDER_WIN4_RESOURCE_LIMIT;
    }
    size_t offset = 0;
    while (offset < size) {
        size_t remaining = size - offset;
        size_t transfer = remaining > DOS_MAX_IO_TRANSFER ? DOS_MAX_IO_TRANSFER : remaining;
        long received = dos_syscall6(DOS_SYS_READ, (unsigned long)descriptor,
            (unsigned long)(uintptr_t)(buffer + offset), (unsigned long)transfer, 0, 0, 0);
        if (received <= 0) {
            free(buffer);
            (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
            return received < 0 ? result32(received) : DEFENDER_WIN4_CRASHED;
        }
        offset += (size_t)received;
    }
    (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
    *data = buffer;
    *data_bytes = (uint64_t)size;
    return DEFENDER_WIN4_OK;
}

static int32_t transport_write_file(void *context, const uint8_t *path, uint32_t path_bytes,
    const void *data, uint64_t data_bytes) {
    (void)context;
    if ((!data && data_bytes) || data_bytes > DOS_MAX_RUNTIME_FILE || data_bytes > SIZE_MAX)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    char *native_path = copy_path(path, path_bytes);
    if (!native_path) return DEFENDER_WIN4_INVALID_ARGUMENT;
    long descriptor = dos_syscall6(DOS_SYS_OPENAT, (unsigned long)DOS_AT_FDCWD,
        (unsigned long)(uintptr_t)native_path,
        DOS_O_WRONLY | DOS_O_CREAT | DOS_O_TRUNC | DOS_O_CLOEXEC, 0600u, 0, 0);
    free(native_path);
    if (descriptor < 0) return result32(descriptor);
    const uint8_t *source = (const uint8_t *)data;
    size_t offset = 0;
    size_t size = (size_t)data_bytes;
    while (offset < size) {
        size_t remaining = size - offset;
        size_t transfer = remaining > DOS_MAX_IO_TRANSFER ? DOS_MAX_IO_TRANSFER : remaining;
        long written = dos_syscall6(DOS_SYS_WRITE, (unsigned long)descriptor,
            (unsigned long)(uintptr_t)(source + offset), (unsigned long)transfer, 0, 0, 0);
        if (written <= 0) {
            (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
            return written < 0 ? result32(written) : DEFENDER_WIN4_CRASHED;
        }
        offset += (size_t)written;
    }
    long synced = dos_syscall6(DOS_SYS_FSYNC, (unsigned long)descriptor, 0, 0, 0, 0, 0);
    (void)dos_syscall6(DOS_SYS_CLOSE, (unsigned long)descriptor, 0, 0, 0, 0, 0);
    return synced < 0 ? result32(synced) : DEFENDER_WIN4_OK;
}

static void transport_release_file(void *context, void *data, uint64_t data_bytes) {
    (void)context;
    (void)data_bytes;
    free(data);
}

static int32_t transport_remove_file(void *context, const uint8_t *path, uint32_t path_bytes) {
    (void)context;
    char *native_path = copy_path(path, path_bytes);
    if (!native_path) return DEFENDER_WIN4_INVALID_ARGUMENT;
    long result = dos_syscall6(DOS_SYS_UNLINKAT, (unsigned long)DOS_AT_FDCWD,
        (unsigned long)(uintptr_t)native_path, 0, 0, 0, 0);
    free(native_path);
    return result32(result);
}

static int32_t transport_log(void *context, uint32_t level, const uint8_t *component,
    uint32_t component_bytes, const uint8_t *message, uint32_t message_bytes) {
    (void)context;
    (void)level;
    if (component && component_bytes)
        (void)dos_syscall6(DOS_SYS_WRITE, 2, (unsigned long)(uintptr_t)component, component_bytes, 0, 0, 0);
    static const uint8_t separator[2] = {':', ' '};
    (void)dos_syscall6(DOS_SYS_WRITE, 2, (unsigned long)(uintptr_t)separator, 2, 0, 0, 0);
    if (message && message_bytes)
        (void)dos_syscall6(DOS_SYS_WRITE, 2, (unsigned long)(uintptr_t)message, message_bytes, 0, 0, 0);
    static const uint8_t newline = '\n';
    (void)dos_syscall6(DOS_SYS_WRITE, 2, (unsigned long)(uintptr_t)&newline, 1, 0, 0, 0);
    return DEFENDER_WIN4_OK;
}

static uint64_t transport_monotonic(void *context) {
    (void)context;
    struct defenderos_runtime_timespec value = {0, 0};
    long result = dos_syscall6(DOS_SYS_CLOCK_GETTIME, 1,
        (unsigned long)(uintptr_t)&value, 0, 0, 0, 0);
    if (result < 0 || value.seconds < 0 || value.nanoseconds < 0) return 0;
    return (uint64_t)value.seconds * UINT64_C(1000000) + (uint64_t)value.nanoseconds / 1000u;
}

static int32_t transport_channel_call(void *context, uint32_t channel_kind, uint32_t operation,
    const void *request, uint64_t request_bytes, void *response, uint64_t response_capacity,
    uint64_t *response_bytes) {
    (void)context;
    (void)channel_kind;
    (void)operation;
    (void)request;
    (void)request_bytes;
    (void)response;
    (void)response_capacity;
    if (response_bytes) *response_bytes = 0;
    return DEFENDER_WIN4_NOT_SUPPORTED;
}

int32_t defenderos_windows_runtime_transport_initialize_v1(
    defender_windows_runtime_service_transport_v1 *transport,
    const uint8_t *port_name,
    uint32_t port_name_bytes,
    uint32_t *port_handle) {
    if (!transport || !port_name || !port_name_bytes || port_name_bytes > 31u || !port_handle)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
    long created = dos_platform_call(DOS_PLATFORM_WINDOWS_RUNTIME_CREATE_PORT,
        (unsigned long)(uintptr_t)port_name, port_name_bytes, 0, 0, 0, 0);
    if (created < 0 || created > UINT32_MAX) return result32(created);
    memset(transport, 0, sizeof(*transport));
    transport->register_service = transport_register;
    transport->receive = transport_receive;
    transport->reply = transport_reply;
    transport->read_entire_file = transport_read_file;
    transport->write_entire_file = transport_write_file;
    transport->release_file = transport_release_file;
    transport->remove_file = transport_remove_file;
    transport->log = transport_log;
    transport->monotonic_microseconds = transport_monotonic;
    transport->channel_call = transport_channel_call;
    *port_handle = (uint32_t)created;
    return DEFENDER_WIN4_OK;
}

int32_t defenderos_windows_runtime_service_initialize_v1(
    defender_windows_runtime_service_v1 *service,
    const defender_windows_runtime_provider_v4 *provider) {
    if (!service || !provider) return DEFENDER_WIN4_INVALID_ARGUMENT;
    uint8_t port_name[31];
    uint32_t length = 0;
    static const uint8_t prefix[4] = {'d', 'w', 'r', '-'};
    memcpy(port_name, prefix, sizeof(prefix));
    length = (uint32_t)sizeof(prefix);
    while (length < sizeof(port_name) && provider->provider_name[length - sizeof(prefix)] != 0) {
        port_name[length] = provider->provider_name[length - sizeof(prefix)];
        length++;
    }
    defender_windows_runtime_service_transport_v1 transport;
    uint32_t port = 0;
    int32_t result = defenderos_windows_runtime_transport_initialize_v1(
        &transport, port_name, length, &port);
    if (result < 0) return result;
    return defender_windows_runtime_service_initialize_v1(service, provider, &transport, port);
}

typedef struct defenderos_windows_worker_context_v1 {
    defender_windows_runtime_service_v1 *service;
    volatile uint32_t stop;
    volatile int32_t failure;
} defenderos_windows_worker_context_v1;

static void *defenderos_windows_runtime_worker_v1(void *opaque) {
    defenderos_windows_worker_context_v1 *context =
        (defenderos_windows_worker_context_v1 *)opaque;
    if (!context || !context->service) return NULL;
    while (__atomic_load_n(&context->stop, __ATOMIC_ACQUIRE) == 0u) {
        int32_t result = defender_windows_runtime_service_run_once_v1(context->service);
        if (result == -11) {
            (void)dos_syscall6(DOS_SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
            continue;
        }
        // Request-scoped validation and provider errors have already been sent
        // to the exact caller; they must not terminate unrelated workers.
        if (result == DEFENDER_WIN4_CRASHED) {
            __atomic_store_n(&context->failure, result, __ATOMIC_RELEASE);
            __atomic_store_n(&context->stop, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    return NULL;
}

int32_t defenderos_windows_runtime_service_run_v1(
    defender_windows_runtime_service_v1 *service) {
    if (!service || !service->initialized || !service->provider)
        return DEFENDER_WIN4_INVALID_ARGUMENT;
#ifdef DEFENDEROS_PTHREAD_LITE
    if (pthread_runtime_init_np() != 0) return DEFENDER_WIN4_CRASHED;
#endif
    uint32_t workers = service->worker_count;
    if (workers == 0) workers = 1;
    if (workers > 8) workers = 8;
    pthread_t threads[7];
    uint32_t created = 0;
    defenderos_windows_worker_context_v1 context;
    memset(&context, 0, sizeof(context));
    context.service = service;
    for (uint32_t index = 1; index < workers; ++index) {
        int error = pthread_create(&threads[created], NULL,
            defenderos_windows_runtime_worker_v1, &context);
        if (error != 0) break;
        created++;
    }
    (void)defenderos_windows_runtime_worker_v1(&context);
    __atomic_store_n(&context.stop, 1u, __ATOMIC_RELEASE);
    for (uint32_t index = 0; index < created; ++index)
        (void)pthread_join(threads[index], NULL);
    int32_t failure = __atomic_load_n(&context.failure, __ATOMIC_ACQUIRE);
    return failure < 0 ? failure : DEFENDER_WIN4_INVALID_ARGUMENT;
}
