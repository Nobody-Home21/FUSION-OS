/* FUSION OS VMXNET3 revision-1 ABI sanity fixture.
 * Public VMXNET3 device layout values; not a driver or emulator.
 * These static assertions never prove VM or DMA operation. */
#include <stddef.h>
#include <stdint.h>
#pragma pack(push, 1)
typedef struct { uint64_t addr; uint32_t first; uint32_t second; } fusion_vmx_desc;
typedef struct { uint64_t ring; uint64_t data; uint64_t completion;
    uint64_t driver; uint64_t reserved;
    uint32_t ring_len; uint32_t data_len; uint32_t comp_len; uint32_t driver_len;
    uint8_t irq; uint8_t pad[7]; } fusion_vmx_tx_conf;
typedef struct { uint64_t ring0; uint64_t ring1; uint64_t completion;
    uint64_t driver; uint64_t rx_data;
    uint32_t ring0_len; uint32_t ring1_len; uint32_t comp_len; uint32_t driver_len;
    uint8_t irq; uint8_t pad[7]; } fusion_vmx_rx_conf;
typedef struct { uint32_t version; uint32_t guest; uint32_t rev; uint32_t upt;
    uint64_t features; uint64_t driver; uint64_t queue;
    uint32_t driver_len; uint32_t queue_len; uint32_t mtu;
    uint16_t max_sg; uint8_t tx; uint8_t rx; uint32_t reserved[4]; } fusion_vmx_misc;
#pragma pack(pop)
_Static_assert(sizeof(fusion_vmx_desc) == 16, "hardware descriptor size");
_Static_assert(offsetof(fusion_vmx_desc, second) == 12, "descriptor generation field");
_Static_assert(sizeof(fusion_vmx_tx_conf) == 64, "TX queue config");
_Static_assert(sizeof(fusion_vmx_rx_conf) == 64, "RX queue config");
_Static_assert(offsetof(fusion_vmx_tx_conf, ring_len) == 40, "TX ring length offset");
_Static_assert(offsetof(fusion_vmx_rx_conf, ring0_len) == 40, "RX ring size offset");
_Static_assert(sizeof(fusion_vmx_misc) == 72, "shared misc config");
_Static_assert(offsetof(fusion_vmx_misc, queue) == 32, "queue PA offset");
_Static_assert(offsetof(fusion_vmx_misc, queue_len) == 44, "queue length offset");
_Static_assert(offsetof(fusion_vmx_misc, mtu) == 48, "MTU offset");
_Static_assert(offsetof(fusion_vmx_misc, tx) == 54, "TX queues offset");
_Static_assert(offsetof(fusion_vmx_misc, rx) == 55, "RX queues offset");
int main(void) { return 0; }
