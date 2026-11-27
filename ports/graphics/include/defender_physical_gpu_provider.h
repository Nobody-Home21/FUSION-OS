#ifndef DEFENDER_PHYSICAL_GPU_PROVIDER_H
#define DEFENDER_PHYSICAL_GPU_PROVIDER_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#define DEFENDER_PHYSICAL_GPU_PROVIDER_ABI 1u
typedef enum defender_gpu_kind { DEFENDER_GPU_INTEL_CONSTRAINED=3, DEFENDER_GPU_AMDGPU=4, DEFENDER_GPU_NVIDIA_GSP=5 } defender_gpu_kind;
typedef struct defender_physical_gpu_provider_v1 {
 uint32_t abi_version, structure_bytes;
 uint8_t kind, generation_class; uint16_t vendor_id, device_id, reserved0;
 uint32_t broker_process_id, maximum_command_bytes;
 uint8_t signature_trusted, firmware_trusted, broker_isolated, reserved1;
 uint8_t image_sha256[32], firmware_sha256[32];
 bool (*probe_exact_device)(uint16_t,uint16_t,uint8_t);
 bool (*start)(uint32_t); void (*stop)(void);
 bool (*validate_command)(const uint8_t*,int32_t,const uint32_t*,int32_t,uint64_t*);
 bool (*submit)(const uint8_t*,int32_t,const uint32_t*,int32_t,uint64_t,uint64_t*);
 bool (*poll_fence)(uint64_t); bool (*handle_interrupt)(void); bool (*recover)(void);
} defender_physical_gpu_provider_v1;
_Static_assert(offsetof(defender_physical_gpu_provider_v1, kind) == 8, "kind ABI offset");
_Static_assert(offsetof(defender_physical_gpu_provider_v1, broker_process_id) == 16, "broker ABI offset");
_Static_assert(offsetof(defender_physical_gpu_provider_v1, image_sha256) == 28, "image digest ABI offset");
_Static_assert(offsetof(defender_physical_gpu_provider_v1, probe_exact_device) == 96, "probe ABI offset");
_Static_assert(offsetof(defender_physical_gpu_provider_v1, validate_command) == 120, "validate ABI offset");
_Static_assert(offsetof(defender_physical_gpu_provider_v1, recover) == 152, "recover ABI offset");
_Static_assert(sizeof(defender_physical_gpu_provider_v1) == 160, "provider ABI size");
#endif
