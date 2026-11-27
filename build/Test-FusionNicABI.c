/* FUSION OS Phase 12: independent ABI shape/offset checks for new PCI NIC rings.
 * Host-compiled representation test only: does not validate device operation.
 */
#include <stdint.h>
#include <stddef.h>

#pragma pack(push,1)
typedef struct {
    uint32_t opts1;
    uint32_t opts2;
    uint64_t buffer_address;
} rtl8169_desc;
typedef struct {
    uint32_t address;
    uint16_t buffer_count;
    uint16_t status;
    uint32_t message_length;
    uint32_t reserved;
} pcnet_desc;
typedef struct {
    uint32_t mode_and_ring_lengths;
    uint32_t mac_low;
    uint32_t mac_high;
    uint32_t multicast_low;
    uint32_t multicast_high;
    uint32_t rx_ring_phys;
    uint32_t tx_ring_phys;
} pcnet_init;
#pragma pack(pop)
_Static_assert(sizeof(rtl8169_desc)==16,"RTL8169 descriptor ABI");
_Static_assert(offsetof(rtl8169_desc,buffer_address)==8,"RTL8169 DMA address offset");
_Static_assert(sizeof(pcnet_desc)==16,"PCnet SWSTYLE 2 descriptor ABI");
_Static_assert(offsetof(pcnet_desc,status)==6,"PCnet descriptor status offset");
_Static_assert(offsetof(pcnet_desc,message_length)==8,"PCnet descriptor message offset");
_Static_assert(sizeof(pcnet_init)==28,"PCnet SWSTYLE 2 initialization block ABI");
_Static_assert(offsetof(pcnet_init,rx_ring_phys)==20,"PCnet RX ring address offset");
_Static_assert(offsetof(pcnet_init,tx_ring_phys)==24,"PCnet TX ring address offset");
_Static_assert(32*16<=4096,"RX descriptor page bound");
_Static_assert(8*16<=4096,"TX descriptor page bound");
_Static_assert(8192+16+1536<=3*4096,"RTL8139 wrap ring bound");
int main(void) { return 0; }
