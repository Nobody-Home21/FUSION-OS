#include "dos_runtime.h"

static const char *interface_name(uint8_t index)
{
    if (index == 1) return "lo";
    if (index == 2) return "eth0";
    return "*";
}

int main(int argc, char **argv)
{
    struct dos_route_info routes[64];
    long bytes;
    size_t count;
    (void)argc; (void)argv;
    bytes = dos_platform_call(DOS_PLATFORM_NETWORK_ROUTES,
        (unsigned long)routes, sizeof(routes), 0, 0, 0, 0);
    if (bytes < 0) { dos_print_error("route: route query failed\n"); return 1; }
    count = (size_t)bytes / sizeof(routes[0]);
    dos_print("Kernel IP routing table\nDestination     Gateway         Prefix Metric Iface Flags\n");
    for (size_t i = 0; i < count; i++)
    {
        if (routes[i].family == 4)
        {
            dos_print_ipv4(routes[i].destination); dos_print("  ");
            dos_print_ipv4(routes[i].gateway); dos_print("  /");
            dos_print_u64(routes[i].prefix_length); dos_print("    ");
            dos_print_u64(routes[i].metric); dos_print("    ");
            dos_print(interface_name(routes[i].interface_index)); dos_print("  0x");
            for (int shift = 24; shift >= 0; shift -= 8)
                dos_print_hex_byte((uint8_t)(routes[i].flags >> shift));
            dos_print("\n");
        }
        else if (routes[i].family == 6)
        {
            dos_print("IPv6 /"); dos_print_u64(routes[i].prefix_length);
            dos_print(" metric "); dos_print_u64(routes[i].metric);
            dos_print(" dev "); dos_print(interface_name(routes[i].interface_index)); dos_print("\n");
        }
    }
    return 0;
}
