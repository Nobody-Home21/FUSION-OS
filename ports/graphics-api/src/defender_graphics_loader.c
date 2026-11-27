#include "defender_graphics_abi.h"
#include <stddef.h>
extern long defender_syscall4(uint64_t number, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
int defender_graphics_query(defender_graphics_status *status) {
    if (!status) return -1;
    return (int)defender_syscall4(DEFENDER_GRAPHICS_SYSCALL_QUERY,
        (uintptr_t)status, sizeof(*status), 0, 0);
}
int defender_graphics_create(const defender_graphics_context_create *request, uint32_t *handle) {
    if (!request || !handle || request->abi_version != DEFENDER_GRAPHICS_ABI_VERSION) return -1;
    return (int)defender_syscall4(DEFENDER_GRAPHICS_SYSCALL_CREATE,
        (uintptr_t)request, sizeof(*request), (uintptr_t)handle, sizeof(*handle));
}
int defender_graphics_upload_triangle(const defender_graphics_triangle *triangle) {
    if (!triangle || triangle->abi_version != DEFENDER_GRAPHICS_ABI_VERSION) return -1;
    return (int)defender_syscall4(DEFENDER_GRAPHICS_SYSCALL_UPLOAD_TRIANGLE,
        (uintptr_t)triangle, sizeof(*triangle), 0, 0);
}
int defender_graphics_submit(const defender_graphics_submit_request *request, uint64_t *fence) {
    if (!request || !fence || request->abi_version != DEFENDER_GRAPHICS_ABI_VERSION) return -1;
    return (int)defender_syscall4(DEFENDER_GRAPHICS_SYSCALL_SUBMIT,
        (uintptr_t)request, sizeof(*request), (uintptr_t)fence, sizeof(*fence));
}
int defender_graphics_compile(const defender_graphics_shader_request *request) {
    if (!request || request->abi_version != DEFENDER_GRAPHICS_ABI_VERSION) return -1;
    return (int)defender_syscall4(DEFENDER_GRAPHICS_SYSCALL_COMPILE,
        (uintptr_t)request, sizeof(*request), 0, 0);
}
