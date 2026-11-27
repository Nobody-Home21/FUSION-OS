/* DefenderOS clean-room foreign ABI dependency inventory, v1.
 * An admission aid, NOT a dynamic loader or an implementation of foreign APIs.
 * No allocations, disk access, or host OS API calls. No third-party runtime.
 */
#ifndef DEFENDER_ABI_DEPENDENCIES_H
#define DEFENDER_ABI_DEPENDENCIES_H
#include <stddef.h>
#include <stdint.h>
#define DEFENDER_ABI_MAX_DEPENDENCIES 96
#define DEFENDER_ABI_NAME_BYTES 128
#define DEFENDER_ABI_V1 1u

enum defender_abi_format { ABI_UNKNOWN=0, ABI_PE=1, ABI_ELF=2, ABI_MACHO=3 };
enum defender_abi_error { ABI_OK=0, ABI_BAD_IMAGE=1, ABI_BOUNDS=2,
    ABI_UNSUPPORTED=3, ABI_TOO_MANY=4 };
struct defender_abi_dependency {
    char name[DEFENDER_ABI_NAME_BYTES];
};
struct defender_abi_inventory {
    uint32_t abi_version;
    uint32_t format;
    uint32_t machine;
    uint32_t dependency_count;
    uint32_t error;
    uint32_t dynamic;
    struct defender_abi_dependency dependencies[DEFENDER_ABI_MAX_DEPENDENCIES];
};
int defender_abi_inventory_image(const uint8_t *data, size_t size,
    struct defender_abi_inventory *out);
#endif
