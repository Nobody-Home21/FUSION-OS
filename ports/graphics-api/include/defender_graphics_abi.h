#ifndef DEFENDER_GRAPHICS_ABI_H
#define DEFENDER_GRAPHICS_ABI_H
#include <stdint.h>
#define DEFENDER_GRAPHICS_ABI_VERSION 1u
#define DEFENDER_GRAPHICS_SYSCALL_QUERY 0xDF33u
#define DEFENDER_GRAPHICS_SYSCALL_CREATE 0xDF34u
#define DEFENDER_GRAPHICS_SYSCALL_UPLOAD_TRIANGLE 0xDF35u
#define DEFENDER_GRAPHICS_SYSCALL_SUBMIT 0xDF36u
#define DEFENDER_GRAPHICS_SYSCALL_COMPILE 0xDF37u
typedef enum defender_graphics_api {
    DEFENDER_GRAPHICS_NATIVE = 0,
    DEFENDER_GRAPHICS_OPENGL = 1,
    DEFENDER_GRAPHICS_OPENGL_ES = 2,
    DEFENDER_GRAPHICS_VULKAN = 3,
    DEFENDER_GRAPHICS_DIRECT3D11 = 4
} defender_graphics_api;
typedef struct defender_graphics_status {
    uint32_t abi_version;
    uint32_t native_command_submission;
    uint32_t shader_compiler;
    uint32_t opengl;
    uint32_t opengles;
    uint32_t vulkan;
    uint32_t direct3d11;
    uint32_t mesa;
    uint32_t angle;
    uint32_t software_renderer;
    uint32_t virtio_gpu_transport;
    uint32_t virtio_gpu_submission;
    uint32_t vmware_svga_transport;
    uint32_t vmware_svga_submission;
    uint32_t vendor_hardware_acceleration;
    uint32_t conformance_certified;
    uint64_t submitted_fence;
    uint64_t completed_fence;
} defender_graphics_status;
typedef struct defender_graphics_context_create {
    uint32_t abi_version;
    uint8_t api;
    uint8_t reserved0;
    uint16_t reserved1;
    uint32_t width;
    uint32_t height;
} defender_graphics_context_create;
typedef struct defender_graphics_vertex {
    int32_t x_16_4;
    int32_t y_16_4;
    uint32_t z_24;
    uint32_t rgba;
} defender_graphics_vertex;
typedef struct defender_graphics_triangle {
    uint32_t abi_version;
    uint32_t context_handle;
    defender_graphics_vertex a;
    defender_graphics_vertex b;
    defender_graphics_vertex c;
} defender_graphics_triangle;
typedef struct defender_graphics_submit_request {
    uint32_t abi_version;
    uint32_t context_handle;
    uint32_t clear_color;
    uint8_t backend;
    uint8_t reserved0;
    uint16_t reserved1;
} defender_graphics_submit_request;
typedef struct defender_graphics_shader_request {
    uint32_t abi_version;
    uint32_t context_handle;
    uint64_t vertex_source;
    uint32_t vertex_length;
    uint32_t reserved0;
    uint64_t fragment_source;
    uint32_t fragment_length;
    uint32_t reserved1;
} defender_graphics_shader_request;
#endif
