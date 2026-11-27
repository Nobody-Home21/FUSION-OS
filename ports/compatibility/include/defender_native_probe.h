#ifndef DEFENDER_NATIVE_PROBE_H
#define DEFENDER_NATIVE_PROBE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Versioned, freestanding ABI preflight; NOT an executable loader. */
#define DEFENDER_IMAGE_PROBE_ABI 1u
#define DEFENDER_FORMAT_UNKNOWN 0u
#define DEFENDER_FORMAT_PE 1u
#define DEFENDER_FORMAT_ELF 2u
#define DEFENDER_FORMAT_MACHO 3u
#define DEFENDER_FORMAT_DEX 4u
#define DEFENDER_FORMAT_APK 5u
#define DEFENDER_FORMAT_WASM 6u
#define DEFENDER_FORMAT_ZIP 7u
#define DEFENDER_ARCH_UNKNOWN 0u
#define DEFENDER_ARCH_X86 1u
#define DEFENDER_ARCH_X86_64 2u
#define DEFENDER_ARCH_ARM32 3u
#define DEFENDER_ARCH_ARM64 4u
#define DEFENDER_PROBE_VALID 1u
#define DEFENDER_PROBE_NEEDS_FOREIGN_ABI 2u
#define DEFENDER_PROBE_DYNAMIC 4u
#define DEFENDER_PROBE_MANAGED 8u
#define DEFENDER_PROBE_UNSUPPORTED_ARCH 16u
#define DEFENDER_PROBE_CONTAINER 32u
#define DEFENDER_PROBE_REQUIRES_RUNTIME 64u
#define DEFENDER_PROBE_ENCRYPTED 128u
struct defender_image_info {
    uint32_t abi_version;
    uint32_t format;
    uint32_t architecture;
    uint32_t flags;
    uint32_t image_offset;
    uint32_t image_size;
};
/* Returns 1 for a structurally recognized format, 0 for invalid/unknown.
 * Has no filesystem access, side effects, native code mapping, or execution.
 * Caller must separately enforce trust/signatures/capabilities before launch.
 */
int defender_image_probe(const uint8_t *image, size_t bytes, struct defender_image_info *info);
#ifdef __cplusplus
}
#endif
#endif
