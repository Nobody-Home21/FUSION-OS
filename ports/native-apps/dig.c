#include "dos_runtime.h"

int main(int argc, char **argv)
{
    uint8_t answer[8];
    long result;
    if (argc != 2) { dos_print_error("usage: dig HOSTNAME\n"); return 2; }
    result = dos_platform_call(DOS_PLATFORM_DNS_IPV4,
        (unsigned long)argv[1], dos_strlen(argv[1]), (unsigned long)answer, 0, 0, 0);
    if (result < 0) { dos_print_error("dig: resolution failed\n"); return 1; }
    dos_print("; Fusion OS DNS answer\n");
    dos_print(argv[1]); dos_print(".  60  IN  A  ");
    dos_print_u64(answer[4]); dos_print(".");
    dos_print_u64(answer[5]); dos_print(".");
    dos_print_u64(answer[6]); dos_print(".");
    dos_print_u64(answer[7]); dos_print("\n");
    return 0;
}
