#include "dos_runtime.h"

static const char *state_name(uint8_t state)
{
    switch (state)
    {
        case 1: return "OPEN";
        case 2: return "BOUND";
        case 3: return "LISTEN";
        case 4: return "SYN-SENT";
        case 5: return "SYN-RECV";
        case 6: return "ESTABLISHED";
        case 7: return "CLOSE-WAIT";
        case 8: return "FIN-WAIT";
        case 9: return "CLOSED";
        case 10: return "ERROR";
        default: return "FREE";
    }
}

int main(int argc, char **argv)
{
    struct dos_socket_info sockets[16];
    long bytes;
    size_t count;
    (void)argc; (void)argv;
    bytes = dos_platform_call(DOS_PLATFORM_NETWORK_SOCKETS,
        (unsigned long)sockets, sizeof(sockets), 0, 0, 0, 0);
    if (bytes < 0) { dos_print_error("netstat: socket query failed\n"); return 1; }
    count = (size_t)bytes / sizeof(sockets[0]);
    dos_print("Proto Local Address          Foreign Address        State       PID RX\n");
    for (size_t i = 0; i < count; i++)
    {
        dos_print(sockets[i].type == 1 ? "tcp   " : "udp   ");
        if (sockets[i].family == 4)
        {
            dos_print_ipv4(sockets[i].local_address); dos_print(":"); dos_print_u64(sockets[i].local_port);
            dos_print("  "); dos_print_ipv4(sockets[i].remote_address); dos_print(":"); dos_print_u64(sockets[i].remote_port);
        }
        else dos_print("[ipv6]                  [ipv6]");
        dos_print("  "); dos_print(state_name(sockets[i].state)); dos_print("  ");
        dos_print_u64((uint32_t)sockets[i].owner_process_id); dos_print(" ");
        dos_print_u64(sockets[i].receive_available); dos_print("\n");
    }
    return 0;
}
