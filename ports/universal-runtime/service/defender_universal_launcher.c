#define _GNU_SOURCE 1
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum profile_mode {
    PROFILE_EXEC = 0,
    PROFILE_CLIENT = 1,
    PROFILE_WINDOWS = 2,
    PROFILE_LINUX = 3,
    PROFILE_ANDROID = 4,
    PROFILE_DARWIN = 5,
    PROFILE_NFS_CLIENT = 6,
    PROFILE_MSI = 7,
    PROFILE_DOMAIN = 8
};

struct profile {
    const char *alias;
    const char *program;
    const char *const *fixed_arguments;
    int append_user_arguments;
    enum profile_mode mode;
};

static const char *const smbd_args[] = {
    "smbd", "--foreground", "--no-process-group",
    "--configfile=/etc/samba/smb.conf", NULL
};
static const char *const nfsd_args[] = {
    "ganesha.nfsd", "-F", "-f", "/etc/ganesha/ganesha.conf",
    "-L", "/var/log/ganesha/ganesha.log", NULL
};
static const char *const atalkd_args[] = {
    "atalkd", "-f", "/etc/netatalk/atalkd.conf", NULL
};
static const char *const afpd_args[] = {
    "afpd", "-d", "-F", "/etc/netatalk/afp.conf", NULL
};
static const char *const ftpd_args[] = { "vsftpd", "/etc/vsftpd.conf", NULL };
static const char *const cupsd_args[] = {
    "cupsd", "-f", "-c", "/etc/cups/cupsd.conf", NULL
};
static const char *const ippd_args[] = {
    "ippeveprinter", "-p", "8631", "-v",
    "Fusion OS IPP Everywhere", NULL
};
static const char *const smbcli_args[] = { "smbclient", NULL };
static const char *const nfscli_args[] = { "nfs-ls", NULL };
static const char *const ftpcli_args[] = {
    "curl", "--fail", "--show-error", "--ftp-method", "singlecwd", NULL
};
static const char *const lp_args[] = { "lp", NULL };
static const char *const weston_args[] = {
    "weston", "--backend=headless-backend.so", "--xwayland",
    "--config=/etc/xdg/weston/weston.ini", "--socket=defender-0", "--idle-time=0", NULL
};
static const char *const pipewire_args[] = { "pipewire", "--config", "/etc/pipewire/pipewire.conf", NULL };
static const char *const wireplumber_args[] = { "wireplumber", NULL };
static const char *const usbguard_args[] = { "usbguard-daemon", "-f", "-c", "/etc/usbguard/usbguard-daemon.conf", NULL };
static const char *const sssd_args[] = { "sssd", "-i", "-c", "/etc/sssd/sssd.conf", NULL };
static const char *const vulkan_args[] = { "vulkaninfo", "--summary", NULL };
static const char *const audio_args[] = { "wpctl", NULL };
static const char *const camera_args[] = { "v4l2-ctl", NULL };
static const char *const usb_args[] = { "lsusb", NULL };
static const char *const domain_args[] = { "adcli", NULL };

static const struct profile profiles[] = {
    { "SMBD.DEXE", "/usr/sbin/smbd", smbd_args, 0, PROFILE_EXEC },
    { "NFSD.DEXE", "/usr/bin/ganesha.nfsd", nfsd_args, 0, PROFILE_EXEC },
    { "ATALKD.DEXE", "/usr/sbin/atalkd", atalkd_args, 0, PROFILE_EXEC },
    { "AFPD.DEXE", "/usr/sbin/afpd", afpd_args, 0, PROFILE_EXEC },
    { "FTPD.DEXE", "/usr/sbin/vsftpd", ftpd_args, 0, PROFILE_EXEC },
    { "CUPSD.DEXE", "/usr/sbin/cupsd", cupsd_args, 0, PROFILE_EXEC },
    { "IPPD.DEXE", "/usr/sbin/ippeveprinter", ippd_args, 0, PROFILE_EXEC },
    { "SMBCLI.DEXE", "/usr/bin/smbclient", smbcli_args, 1, PROFILE_CLIENT },
    { "NFSCLI.DEXE", "/usr/bin/nfs-ls", nfscli_args, 1, PROFILE_NFS_CLIENT },
    { "FTPCLI.DEXE", "/usr/bin/curl", ftpcli_args, 1, PROFILE_CLIENT },
    { "LPCLI.DEXE", "/usr/bin/lp", lp_args, 1, PROFILE_CLIENT },
    { "GUIRT.DEXE", "/usr/bin/weston", weston_args, 0, PROFILE_EXEC },
    { "AUDIOD.DEXE", "/usr/bin/pipewire", pipewire_args, 0, PROFILE_EXEC },
    { "CAMERAD.DEXE", "/usr/bin/wireplumber", wireplumber_args, 0, PROFILE_EXEC },
    { "USBD.DEXE", "/usr/sbin/usbguard-daemon", usbguard_args, 0, PROFILE_EXEC },
    { "IDENTITYD.DEXE", "/usr/sbin/sssd", sssd_args, 0, PROFILE_EXEC },
    { "GPUCLI.DEXE", "/usr/bin/vulkaninfo", vulkan_args, 1, PROFILE_CLIENT },
    { "AUDIOCLI.DEXE", "/usr/bin/wpctl", audio_args, 1, PROFILE_CLIENT },
    { "CAMERACLI.DEXE", "/usr/bin/v4l2-ctl", camera_args, 1, PROFILE_CLIENT },
    { "USBCLI.DEXE", "/usr/bin/lsusb", usb_args, 1, PROFILE_CLIENT },
    { "DOMAINCLI.DEXE", NULL, domain_args, 1, PROFILE_DOMAIN },
    { "MSIRUN.DEXE", NULL, NULL, 1, PROFILE_MSI },
    { "WINRT.DEXE", NULL, NULL, 1, PROFILE_WINDOWS },
    { "LINUXRT.DEXE", NULL, NULL, 1, PROFILE_LINUX },
    { "ANDROID.DEXE", NULL, NULL, 1, PROFILE_ANDROID },
    { "DARWIN.DEXE", NULL, NULL, 1, PROFILE_DARWIN }
};

static char *runtime_environment[] = {
    "PATH=/usr/lib/x86_64-linux-gnu/wine:/usr/sbin:/usr/bin:/sbin:/bin:/usr/libexec/defender",
    "HOME=/home/defender",
    "TMPDIR=/tmp",
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/usr/lib64:/lib64:/usr/lib:/lib",
    "WINEPREFIX=/var/lib/defender/wineprefix",
    "WINESERVER=/usr/lib/x86_64-linux-gnu/wine/wineserver",
    "WINEDEBUG=-all",
    "DARLING_PREFIX=/var/lib/defender/darling",
    "XDG_RUNTIME_DIR=/run/defender",
    "WAYLAND_DISPLAY=defender-0",
    "DISPLAY=:0",
    "PIPEWIRE_RUNTIME_DIR=/run/defender",
    "PULSE_RUNTIME_PATH=/run/defender/pulse",
    "LIBGL_DRIVERS_PATH=/usr/lib/x86_64-linux-gnu/dri",
    "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/defender/dbus/system_bus_socket",
    "KRB5_CONFIG=/etc/krb5.conf",
    "SSS_NSS_USE_MEMCACHE=YES",
    NULL
};

static char *android_environment[] = {
    "PATH=/system/bin:/system/xbin:/system_ext/bin:/product/bin:/vendor/bin:/usr/bin:/bin",
    "HOME=/data/local/tmp",
    "TMPDIR=/data/local/tmp",
    "LANG=C.UTF-8",
    "ANDROID_ROOT=/system",
    "ANDROID_DATA=/var/lib/defender/android/data",
    "ANDROID_ART_ROOT=/apex/com.android.art",
    "ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",
    "ANDROID_I18N_ROOT=/apex/com.android.i18n",
    "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
    "LD_LIBRARY_PATH=/apex/com.android.runtime/lib64/bionic:/apex/com.android.art/lib64:/system/lib64:/system_ext/lib64:/product/lib64:/vendor/lib64",
    NULL
};

static const char *base_name(const char *path)
{
    const char *result = path;
    if (path == NULL) return "";
    for (const char *cursor = path; *cursor != '\0'; ++cursor)
        if (*cursor == '/') result = cursor + 1;
    return result;
}

static int ascii_equal_ignore_case(const char *left, const char *right)
{
    if (left == NULL || right == NULL) return 0;
    while (*left != '\0' && *right != '\0') {
        unsigned char a = (unsigned char)*left++;
        unsigned char b = (unsigned char)*right++;
        if (a >= 'a' && a <= 'z') a = (unsigned char)(a - ('a' - 'A'));
        if (b >= 'a' && b <= 'z') b = (unsigned char)(b - ('a' - 'A'));
        if (a != b) return 0;
    }
    return *left == '\0' && *right == '\0';
}

static const struct profile *find_profile(const char *argv0)
{
    const char *name = base_name(argv0);
    for (size_t index = 0; index < sizeof(profiles) / sizeof(profiles[0]); ++index)
        if (ascii_equal_ignore_case(name, profiles[index].alias)) return &profiles[index];
    return NULL;
}

static int safe_argument(const char *value)
{
    if (value == NULL || *value == '\0' || strnlen(value, 2049U) > 2048U) return 0;
    for (const unsigned char *cursor = (const unsigned char *)value; *cursor != 0; ++cursor)
        if (*cursor < 0x20U || *cursor == 0x7FU) return 0;
    return 1;
}

static int safe_absolute_path(const char *value)
{
    if (!safe_argument(value) || value[0] != '/') return 0;
    const char *segment = value + 1;
    for (const char *cursor = segment;; ++cursor) {
        if (*cursor != '/' && *cursor != '\0') continue;
        size_t length = (size_t)(cursor - segment);
        if (length == 0U || (length == 1U && segment[0] == '.') ||
            (length == 2U && segment[0] == '.' && segment[1] == '.')) return 0;
        if (*cursor == '\0') break;
        segment = cursor + 1;
    }
    return 1;
}

static size_t count_arguments(const char *const *values)
{
    size_t count = 0;
    while (values != NULL && values[count] != NULL) ++count;
    return count;
}

static int exec_combined_environment(const char *program, const char *const *fixed, int argc,
    char **argv, int first_user_argument, char *const environment[])
{
    if (program == NULL || environment == NULL || !safe_absolute_path(program)) return 126;
    size_t fixed_count = count_arguments(fixed);
    size_t user_count = first_user_argument < argc ? (size_t)(argc - first_user_argument) : 0U;
    if (fixed_count > 64U || user_count > 128U || fixed_count + user_count + 1U > 193U)
        return 125;
    char *arguments[194];
    size_t output = 0;
    for (size_t index = 0; index < fixed_count; ++index)
        arguments[output++] = (char *)fixed[index];
    for (size_t index = 0; index < user_count; ++index) {
        char *value = argv[first_user_argument + (int)index];
        if (!safe_argument(value)) return 125;
        arguments[output++] = value;
    }
    arguments[output] = NULL;
    execve(program, arguments, environment);
    fprintf(stderr, "Fusion OS universal launcher: execve(%s) failed: %d\n", program, errno);
    return errno == ENOENT ? 127 : 126;
}

static int exec_combined(const char *program, const char *const *fixed, int argc,
    char **argv, int first_user_argument)
{
    return exec_combined_environment(program, fixed, argc, argv, first_user_argument,
        runtime_environment);
}

static int run_idle_service(void)
{
    struct timespec delay;
    delay.tv_sec = 3600;
    delay.tv_nsec = 0;
    for (;;) {
        if (nanosleep(&delay, &delay) == 0) {
            delay.tv_sec = 3600;
            delay.tv_nsec = 0;
        } else if (errno != EINTR) {
            return 126;
        }
    }
}

static int wait_child(pid_t child)
{
    int status = 0;
    for (;;) {
        pid_t result = waitpid(child, &status, 0);
        if (result == child) break;
        if (result < 0 && errno == EINTR) continue;
        return 126;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 126;
}


static int run_nfs_client(int argc, char **argv)
{
    static const char *const list_args[] = { "nfs-ls", NULL };
    static const char *const cat_args[] = { "nfs-cat", NULL };
    static const char *const copy_args[] = { "nfs-cp", NULL };
    if (argc > 1 && strcmp(argv[1], "--service") == 0) return run_idle_service();
    if (argc <= 1) return 64;
    const char *program = "/usr/bin/nfs-ls";
    const char *const *fixed = list_args;
    int first = 1;
    if (strcmp(argv[1], "ls") == 0) first = 2;
    else if (strcmp(argv[1], "cat") == 0) {
        program = "/usr/bin/nfs-cat";
        fixed = cat_args;
        first = 2;
    } else if (strcmp(argv[1], "cp") == 0) {
        program = "/usr/bin/nfs-cp";
        fixed = copy_args;
        first = 2;
    }
    if (first >= argc) return 64;
    return exec_combined(program, fixed, argc, argv, first);
}


static int run_domain_client(int argc, char **argv)
{
    static const char *const info_args[] = { "adcli", "info", NULL };
    static const char *const join_args[] = { "adcli", "join", NULL };
    static const char *const update_args[] = { "adcli", "update", NULL };
    static const char *const kinit_args[] = { "kinit", NULL };
    static const char *const test_args[] = { "wbinfo", "--check-secret", NULL };
    static const char *const users_args[] = { "wbinfo", "--domain-users", NULL };
    static const char *const groups_args[] = { "wbinfo", "--domain-groups", NULL };
    if (argc <= 1 || !safe_argument(argv[1])) return 64;
    if (strcmp(argv[1], "discover") == 0 || strcmp(argv[1], "info") == 0) {
        if (argc <= 2) return 64;
        return exec_combined("/usr/sbin/adcli", info_args, argc, argv, 2);
    }
    if (strcmp(argv[1], "join") == 0) {
        if (argc <= 2) return 64;
        return exec_combined("/usr/sbin/adcli", join_args, argc, argv, 2);
    }
    if (strcmp(argv[1], "update") == 0)
        return exec_combined("/usr/sbin/adcli", update_args, argc, argv, 2);
    if (strcmp(argv[1], "kinit") == 0) {
        if (argc <= 2) return 64;
        return exec_combined("/usr/bin/kinit", kinit_args, argc, argv, 2);
    }
    if (strcmp(argv[1], "test") == 0)
        return exec_combined("/usr/bin/wbinfo", test_args, 0, NULL, 0);
    if (strcmp(argv[1], "users") == 0)
        return exec_combined("/usr/bin/wbinfo", users_args, 0, NULL, 0);
    if (strcmp(argv[1], "groups") == 0)
        return exec_combined("/usr/bin/wbinfo", groups_args, 0, NULL, 0);
    return 64;
}

static int run_windows(int argc, char **argv)
{
    static const char *const service[] = { "wineserver", "-f", NULL };
    static const char *const wine[] = { "wine", NULL };
    if (argc > 1 && strcmp(argv[1], "--service") == 0)
        return exec_combined("/usr/lib/x86_64-linux-gnu/wine/wineserver", service, 0, NULL, 0);
    int first = argc > 1 && strcmp(argv[1], "--run-win") == 0 ? 2 : 1;
    if (first >= argc || !safe_absolute_path(argv[first])) return 64;
    return exec_combined("/usr/lib/x86_64-linux-gnu/wine/wine", wine, argc, argv, first);
}

static int run_windows_msi(int argc, char **argv)
{
    static const char *const msiexec_args[] = { "wine", "msiexec", "/i", NULL };
    int first = argc > 1 && strcmp(argv[1], "--run-msi") == 0 ? 2 : 1;
    if (first >= argc || !safe_absolute_path(argv[first])) return 64;
    return exec_combined("/usr/lib/x86_64-linux-gnu/wine/wine", msiexec_args, argc, argv, first);
}

static int run_linux(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--service") == 0) return run_idle_service();
    int first = argc > 1 && strcmp(argv[1], "--run-linux") == 0 ? 2 : 1;
    if (first >= argc || !safe_absolute_path(argv[first])) return 64;
    const char *program = argv[first];
    return exec_combined(program, NULL, argc, argv, first);
}

static int run_android(int argc, char **argv)
{
    static const char *const init_args[] = { "init", "second_stage", NULL };
    static const char *const manager_args[] = { "servicemanager", NULL };
    static const char *const process_args[] = { "app_process64", NULL };
    static const char *const dalvik_args[] = { "dalvikvm64", "-cp", NULL };
    if (argc > 1 && strcmp(argv[1], "--service") == 0) {
        if (access("/system/bin/init", X_OK) == 0)
            return exec_combined_environment("/system/bin/init", init_args, 0, NULL, 0,
                android_environment);
        return exec_combined_environment("/system/bin/servicemanager", manager_args, 0, NULL, 0,
            android_environment);
    }
    if (argc > 1 && strcmp(argv[1], "--run-class") == 0) {
        if (argc < 4 || !safe_absolute_path(argv[2]) || !safe_argument(argv[3])) return 64;
        char *arguments[194];
        size_t output = 0;
        arguments[output++] = (char *)dalvik_args[0];
        arguments[output++] = (char *)dalvik_args[1];
        for (int index = 2; index < argc; ++index) {
            if (!safe_argument(argv[index])) return 125;
            arguments[output++] = argv[index];
        }
        arguments[output] = NULL;
        execve("/system/bin/dalvikvm64", arguments, android_environment);
        return errno == ENOENT ? 127 : 126;
    }
    if (argc > 1 && strcmp(argv[1], "--run-apk") == 0) {
        if (argc < 4 || !safe_absolute_path(argv[2]) || !safe_argument(argv[3])) return 64;
        pid_t child = fork();
        if (child < 0) return 126;
        if (child == 0) {
            char *install[] = { "cmd", "package", "install", "-r", argv[2], NULL };
            execve("/system/bin/cmd", install, android_environment);
            _exit(127);
        }
        int install_result = wait_child(child);
        if (install_result != 0) return install_result;
        char *arguments[194];
        size_t output = 0;
        arguments[output++] = "am";
        arguments[output++] = "start";
        arguments[output++] = "-n";
        for (int index = 3; index < argc; ++index) {
            if (!safe_argument(argv[index])) return 125;
            arguments[output++] = argv[index];
        }
        arguments[output] = NULL;
        execve("/system/bin/am", arguments, android_environment);
        return errno == ENOENT ? 127 : 126;
    }
    return exec_combined_environment("/system/bin/app_process64", process_args, argc, argv, 1,
        android_environment);
}

static int run_darwin(int argc, char **argv)
{
    static const char *const server[] = { "darlingserver", NULL };
    static const char *const shell[] = { "darling", "shell", NULL };
    if (argc > 1 && strcmp(argv[1], "--service") == 0)
        return exec_combined("/usr/libexec/darling/darlingserver", server, 0, NULL, 0);
    int first = argc > 1 && strcmp(argv[1], "--run-macho") == 0 ? 2 : 1;
    if (first >= argc || !safe_absolute_path(argv[first])) return 64;
    return exec_combined("/usr/bin/darling", shell, argc, argv, first);
}

int main(int argc, char **argv)
{
    const struct profile *profile = find_profile(argc > 0 ? argv[0] : NULL);
    if (profile == NULL) {
        fputs("Fusion OS universal launcher: unknown or unauthorized profile\n", stderr);
        return 126;
    }
    if (profile->mode == PROFILE_WINDOWS) return run_windows(argc, argv);
    if (profile->mode == PROFILE_LINUX) return run_linux(argc, argv);
    if (profile->mode == PROFILE_MSI) return run_windows_msi(argc, argv);
    if (profile->mode == PROFILE_ANDROID) return run_android(argc, argv);
    if (profile->mode == PROFILE_DARWIN) return run_darwin(argc, argv);
    if (profile->mode == PROFILE_NFS_CLIENT) return run_nfs_client(argc, argv);
    if (profile->mode == PROFILE_DOMAIN) return run_domain_client(argc, argv);
    if (profile->mode == PROFILE_CLIENT && argc > 1 && strcmp(argv[1], "--service") == 0)
        return run_idle_service();
    return exec_combined(profile->program, profile->fixed_arguments, argc, argv,
        profile->append_user_arguments ? 1 : argc);
}
