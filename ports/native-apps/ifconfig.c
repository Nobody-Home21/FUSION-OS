#include "dos_runtime.h"

int main(int argc, char **argv)
{
    struct dos_network_interface_info info;
    long result;
    (void)argc; (void)argv;
    result = dos_platform_call(DOS_PLATFORM_NETWORK_INTERFACE,
        (unsigned long)&info, sizeof(info), 0, 0, 0, 0);
    if (result < 0) { dos_print_error("ifconfig: interface query failed\n"); return 1; }
    dos_print("eth0: flags=");
    dos_print(info.link_up ? "UP,RUNNING" : "DOWN");
    dos_print(" mtu 1500\n        inet ");
    dos_print_ipv4(dos_htonl(info.address));
    dos_print("  netmask ");
    dos_print_ipv4(dos_htonl(info.netmask));
    dos_print("  gateway ");
    dos_print_ipv4(dos_htonl(info.gateway));
    dos_print("\n        dns ");
    dos_print_ipv4(dos_htonl(info.dns));
    dos_print("\n        inet6 ");
    for (int i = 0; i < 16; i++)
    {
        if (i != 0 && (i & 1) == 0) dos_print(":");
        dos_print_hex_byte(info.link_local_v6[i]);
    }
    dos_print(" scope link\n");
    return 0;
}
