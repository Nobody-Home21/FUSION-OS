#ifndef DEFENDEROS_NATIVE_ABI_H
#define DEFENDEROS_NATIVE_ABI_H
/*
  Source-aligned C structures for selected NativeApplicationServices ABI v1
  methods. Struct layouts are ABI contracts only: this header does not
  provide invented system-call numbers, permission enforcement or loaders.
  Only supported on little-endian x86-64 at the moment.
*/
#include <stdint.h>
#define DEFENDER_NATIVE_ABI_VERSION 1u
#pragma pack(push, 1)
typedef struct defender_route_info {
    uint8_t abi_version;
    uint8_t family;
    uint8_t prefix_length;
    uint8_t interface_index;
    uint32_t destination;
    uint32_t gateway;
    uint32_t metric;
    uint32_t flags;
    uint8_t destination_v6[16];
    uint8_t gateway_v6[16];
} defender_route_info;

typedef struct defender_socket_info {
    uint8_t abi_version;
    uint8_t family;
    uint8_t type;
    uint8_t state;
    uint8_t protocol;
    uint8_t reserved0;
    uint16_t reserved1;
    int32_t owner_process_id;
    uint32_t local_address;
    uint32_t remote_address;
    uint16_t local_port;
    uint16_t remote_port;
    int32_t last_error;
    uint32_t receive_available;
    uint8_t local_address_v6[16];
    uint8_t remote_address_v6[16];
} defender_socket_info;
#pragma pack(pop)

/* Source NativeApplicationServices.NativeMediaStatus has default sequential
   alignment. Static checks catch accidental ABI drift in this SDK header. */
_Static_assert(sizeof(defender_route_info) == 52, "route ABI size mismatch");
_Static_assert(sizeof(defender_socket_info) == 64, "socket ABI size mismatch");
#endif
