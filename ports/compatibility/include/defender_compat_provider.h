#ifndef DEFENDER_COMPAT_PROVIDER_H
#define DEFENDER_COMPAT_PROVIDER_H
#include <stddef.h>
#include <stdint.h>
#define DEFENDER_COMPAT_ABI 2u
typedef enum defender_compat_personality { DEFENDER_COMPAT_PE64=1, DEFENDER_COMPAT_ELF64=2, DEFENDER_COMPAT_WASI=3 } defender_compat_personality;
typedef enum defender_compat_result { DEFENDER_COMPAT_SUCCESS=0, DEFENDER_COMPAT_INVALID_IMAGE=1, DEFENDER_COMPAT_UNSUPPORTED_ARCH=2, DEFENDER_COMPAT_PROVIDER_UNAVAILABLE=3, DEFENDER_COMPAT_SIGNATURE_REJECTED=4, DEFENDER_COMPAT_IMPORT_REJECTED=5, DEFENDER_COMPAT_RELOCATION_REJECTED=6, DEFENDER_COMPAT_ISOLATION_FAILURE=7, DEFENDER_COMPAT_RESOURCE_LIMIT=8, DEFENDER_COMPAT_LAUNCH_FAILURE=9 } defender_compat_result;
typedef struct defender_compat_provider_v2 {
 uint32_t abi_version;
 uint8_t personality, signature_trusted, sandbox_verified, syscall_filter_verified, namespace_isolation_verified;
 uint32_t maximum_processes;
 uint64_t maximum_process_bytes;
 uint8_t image_sha256[32];
 defender_compat_result (*validate_image)(const uint8_t*,int32_t);
 defender_compat_result (*launch)(const uint8_t*,int32_t,const uint8_t*,int32_t,uint32_t);
} defender_compat_provider_v2;
_Static_assert(offsetof(defender_compat_provider_v2, personality)==4, "personality offset mismatch");
_Static_assert(offsetof(defender_compat_provider_v2, maximum_processes)==12, "maximum_processes offset mismatch");
_Static_assert(offsetof(defender_compat_provider_v2, maximum_process_bytes)==16, "maximum_process_bytes offset mismatch");
_Static_assert(offsetof(defender_compat_provider_v2, image_sha256)==24, "image digest offset mismatch");
_Static_assert(offsetof(defender_compat_provider_v2, validate_image)==56, "validate callback offset mismatch");
#endif
