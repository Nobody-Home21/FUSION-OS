#include "dos_runtime.h"

int main(int argc, char **argv)
{
    struct dos_ssh_status status;
    struct dos_ssh_algorithm_policy policy;
    long result;
    (void)argc; (void)argv;
    result = dos_platform_call(DOS_PLATFORM_SSH_STATUS,
        (unsigned long)&status, sizeof(status), 0, 0, 0, 0);
    if (result < 0) { dos_print_error("ssh-status: broker query failed\n"); return 1; }
    dos_print("SSH broker ABI "); dos_print_u64(status.abi_version); dos_print("\n");
    dos_print("entropy: "); dos_print(status.secure_random_ready ? "ready\n" : "unavailable\n");
    dos_print("client: "); dos_print(status.client_ready ? "ready\n" : "provider not installed\n");
    dos_print("server: "); dos_print(status.server_ready ? "ready\n" : "provider not installed\n");
    dos_print("scp: "); dos_print(status.scp_ready ? "ready\n" : "provider not installed\n");
    dos_print("sftp: "); dos_print(status.sftp_ready ? "ready\n" : "provider not installed\n");
    result = dos_platform_call(DOS_PLATFORM_SSH_ALGORITHM_POLICY,
        (unsigned long)&policy, sizeof(policy), 0, 0, 0, 0);
    if (result >= 0)
    {
        dos_print("minimum RSA bits: "); dos_print_u64(policy.minimum_rsa_bits); dos_print("\n");
        dos_print("password authentication: ");
        dos_print(policy.password_authentication_allowed ? "allowed\n" : "disabled\n");
        dos_print("root login: "); dos_print(policy.root_login_allowed ? "allowed\n" : "disabled\n");
    }
    return status.provider_ready ? 0 : 3;
}
