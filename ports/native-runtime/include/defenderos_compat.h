#ifndef DEFENDEROS_COMPAT_H
#define DEFENDEROS_COMPAT_H

#include <stddef.h>
#include <stdint.h>

#define DOS_SYS_READ 0UL
#define DOS_SYS_WRITE 1UL
#define DOS_SYS_SCHED_YIELD 24UL
#define DOS_SYS_CLOSE 3UL
#define DOS_SYS_POLL 7UL
#define DOS_SYS_LSEEK 8UL
#define DOS_SYS_PREAD64 17UL
#define DOS_SYS_PWRITE64 18UL
#define DOS_SYS_READV 19UL
#define DOS_SYS_WRITEV 20UL
#define DOS_SYS_FSYNC 74UL
#define DOS_SYS_TRUNCATE 76UL
#define DOS_SYS_FTRUNCATE 77UL
#define DOS_SYS_RENAME 82UL
#define DOS_SYS_MKDIR 83UL
#define DOS_SYS_RMDIR 84UL
#define DOS_SYS_UNLINK 87UL
#define DOS_SYS_GETDENTS64 217UL
#define DOS_SYS_OPENAT 257UL
#define DOS_SYS_MKDIRAT 258UL
#define DOS_SYS_NEWFSTATAT 262UL
#define DOS_SYS_UNLINKAT 263UL
#define DOS_SYS_RENAMEAT 264UL
#define DOS_SYS_PPOLL 271UL
#define DOS_SYS_DUP3 292UL
#define DOS_SYS_MMAP 9UL
#define DOS_SYS_MPROTECT 10UL
#define DOS_SYS_MUNMAP 11UL
#define DOS_SYS_SOCKET 41UL
#define DOS_SYS_CONNECT 42UL
#define DOS_SYS_ACCEPT 43UL
#define DOS_SYS_SENDTO 44UL
#define DOS_SYS_RECVFROM 45UL
#define DOS_SYS_SENDMSG 46UL
#define DOS_SYS_RECVMSG 47UL
#define DOS_SYS_SHUTDOWN 48UL
#define DOS_SYS_BIND 49UL
#define DOS_SYS_LISTEN 50UL
#define DOS_SYS_GETSOCKNAME 51UL
#define DOS_SYS_GETPEERNAME 52UL
#define DOS_SYS_SOCKETPAIR 53UL
#define DOS_SYS_SETSOCKOPT 54UL
#define DOS_SYS_GETSOCKOPT 55UL
#define DOS_SYS_CLONE 56UL
#define DOS_SYS_EXIT_GROUP 231UL
#define DOS_SYS_EXIT 60UL
#define DOS_SYS_ARCH_PRCTL 158UL
#define DOS_SYS_GETTID 186UL
#define DOS_SYS_FUTEX 202UL
#define DOS_SYS_SET_TID_ADDRESS 218UL
#define DOS_SYS_SET_ROBUST_LIST 273UL
#define DOS_SYS_GET_ROBUST_LIST 274UL
#define DOS_SYS_EPOLL_WAIT 232UL
#define DOS_SYS_EPOLL_CTL 233UL
#define DOS_SYS_EVENTFD2 290UL
#define DOS_SYS_EPOLL_CREATE1 291UL
#define DOS_SYS_PIPE2 293UL
#define DOS_SYS_RENAMEAT2 316UL
#define DOS_SYS_GETRANDOM 318UL
#define DOS_SYS_CLONE3 435UL

#define DOS_PLATFORM_BASE 0xDF00UL
#define DOS_PLATFORM_QUERY 0UL
#define DOS_PLATFORM_APPLY_SANDBOX 1UL
#define DOS_PLATFORM_QUERY_POLICY 8UL
#define DOS_PLATFORM_CREATE_SHARED_MEMORY 11UL
#define DOS_PLATFORM_OFFER_HANDLE 12UL
#define DOS_PLATFORM_ACCEPT_HANDLE 13UL
#define DOS_PLATFORM_BROKER 14UL
#define DOS_PLATFORM_THREAD_POLICY 15UL
#define DOS_PLATFORM_IO_POLICY 16UL
#define DOS_PLATFORM_NETWORK_INTERFACE 17UL
#define DOS_PLATFORM_NETWORK_ROUTES 18UL
#define DOS_PLATFORM_DNS_IPV4 19UL
#define DOS_PLATFORM_NETWORK_SOCKETS 20UL
#define DOS_PLATFORM_SSH_STATUS 21UL
#define DOS_PLATFORM_MEDIA_STATUS 22UL
#define DOS_PLATFORM_MEDIA_INSPECT 23UL
#define DOS_PLATFORM_SSH_OPEN 24UL
#define DOS_PLATFORM_SSH_TRANSFER 25UL
#define DOS_PLATFORM_SSH_CLOSE 26UL
#define DOS_PLATFORM_SSH_ALGORITHM_POLICY 27UL
#define DOS_PLATFORM_MEDIA_PLATFORM 28UL
#define DOS_PLATFORM_MEDIA_CODEC 29UL
#define DOS_PLATFORM_MEDIA_CREATE 30UL
#define DOS_PLATFORM_MEDIA_APPEND 31UL
#define DOS_PLATFORM_MEDIA_CONTROL 32UL
#define DOS_PLATFORM_MEDIA_SESSION 33UL
#define DOS_PLATFORM_EME_CREATE 34UL
#define DOS_PLATFORM_EME_UPDATE 35UL
#define DOS_PLATFORM_FFMPEG_POLICY 36UL
#define DOS_PLATFORM_DEFENDER_AVC_AAC_POLICY 37UL
#define DOS_PLATFORM_IDENTITY 38UL
#define DOS_PLATFORM_REQUEST_ELEVATION 39UL
#define DOS_PLATFORM_CLEAR_ELEVATION 40UL
#define DOS_PLATFORM_EME_DECRYPT 41UL
#define DOS_PLATFORM_FUSION_STATUS 42UL
#define DOS_PLATFORM_PORTAL_QUERY 43UL
#define DOS_PLATFORM_PORTAL_REQUEST 44UL
#define DOS_PLATFORM_NOTIFICATION_POST 45UL
#define DOS_PLATFORM_WINDOWS_RUNTIME_CREATE_PORT 56UL
#define DOS_PLATFORM_WINDOWS_RUNTIME_RECEIVE 57UL
#define DOS_PLATFORM_WINDOWS_RUNTIME_REPLY 58UL
#define DOS_PLATFORM_WINDOWS_RUNTIME_REGISTER 59UL
#define DOS_PLATFORM_MAC_RUNTIME_CREATE_PORT 60UL
#define DOS_PLATFORM_MAC_RUNTIME_RECEIVE 61UL
#define DOS_PLATFORM_MAC_RUNTIME_REPLY 62UL
#define DOS_PLATFORM_MAC_RUNTIME_REGISTER 63UL
#define DOS_PLATFORM_SURFACE_CREATE 2UL
#define DOS_PLATFORM_SURFACE_SUBMIT 3UL
#define DOS_PLATFORM_SURFACE_DESTROY 9UL
#define DOS_PLATFORM_POLL_EVENT 64UL
#define DOS_PLATFORM_SET_CURSOR 65UL
#define DOS_PLATFORM_CLIPBOARD_READ 66UL
#define DOS_PLATFORM_CLIPBOARD_WRITE 67UL
#define DOS_PLATFORM_WINDOW_COMMAND 68UL
#define DOS_PLATFORM_CURSOR_MOVE 69UL
#define DOS_PLATFORM_CURSOR_CONFINE 70UL

#define DOS_SURFACE_FORMAT_BGRA8888 1U

#define DOS_EVENT_NONE 0U
#define DOS_EVENT_MOUSE_MOVE 1U
#define DOS_EVENT_MOUSE_DOWN 2U
#define DOS_EVENT_MOUSE_UP 3U
#define DOS_EVENT_MOUSE_WHEEL 4U
#define DOS_EVENT_KEY_DOWN 5U
#define DOS_EVENT_KEY_UP 6U
#define DOS_EVENT_TEXT 7U
#define DOS_EVENT_FOCUS 8U
#define DOS_EVENT_CLOSE 9U
#define DOS_EVENT_RESIZE 10U

#define DOS_PROT_READ 1UL
#define DOS_PROT_WRITE 2UL
#define DOS_PROT_EXEC 4UL
#define DOS_MAP_PRIVATE 2UL
#define DOS_MAP_ANONYMOUS 0x20UL
#define DOS_MAP_FAILED ((void *)(intptr_t)-1)

#define DOS_ROLE_BROWSER 1UL
#define DOS_ROLE_RENDERER 2UL
#define DOS_ROLE_GPU 3UL
#define DOS_ROLE_NETWORK_SERVICE 4UL
#define DOS_ROLE_UTILITY 5UL
#define DOS_ROLE_FONT_SERVICE 6UL
#define DOS_ROLE_STORAGE_SERVICE 7UL
#define DOS_ROLE_SECURE_SHELL_SERVICE 8UL
#define DOS_ROLE_MEDIA_SERVICE 9UL
#define DOS_ROLE_MEDIA_CODEC_SERVICE 10UL
#define DOS_ROLE_TLS_SERVICE 11UL
#define DOS_ROLE_WINDOWS_RUNTIME_SERVICE 12UL
#define DOS_ROLE_MAC_RUNTIME_SERVICE 13UL
#define DOS_ROLE_LINUX_APPLICATION 14UL
#define DOS_ROLE_NETWORK_DISCOVERY_SERVICE 15UL
#define DOS_ROLE_FILE_SHARING_SERVICE 16UL
#define DOS_ROLE_FILE_TRANSFER_SERVICE 17UL
#define DOS_ROLE_PRINT_SERVICE 18UL
#define DOS_ROLE_ANDROID_RUNTIME_SERVICE 19UL
#define DOS_ROLE_DARWIN_RUNTIME_SERVICE 20UL
#define DOS_ROLE_COMPATIBILITY_SERVICE 21UL

#define DOS_PORTAL_FILES 0U
#define DOS_PORTAL_FOLDERS 1U
#define DOS_PORTAL_CLIPBOARD 2U
#define DOS_PORTAL_NOTIFICATIONS 3U
#define DOS_PORTAL_SCREEN_CAPTURE 4U
#define DOS_PORTAL_BACKGROUND_ACTIVITY 5U
#define DOS_PORTAL_NETWORK_LISTEN 6U
#define DOS_PORTAL_EXTERNAL_LAUNCH 7U
#define DOS_PORTAL_USB_DEVICE 8U
#define DOS_PORTAL_CAMERA 9U
#define DOS_PORTAL_MICROPHONE 10U

#define DOS_PORTAL_ASK 0L
#define DOS_PORTAL_DENY 1L
#define DOS_PORTAL_ALLOW_SESSION 2L
#define DOS_PORTAL_ALLOW_ALWAYS 3L

struct dos_surface_descriptor {
    int32_t handle;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;
    uint64_t address;
    uint64_t length;
    uint32_t generation;
    uint32_t reserved;
};

struct dos_platform_event {
    uint32_t type;
    uint32_t modifiers;
    int32_t widget;
    int32_t x;
    int32_t y;
    int32_t delta_x;
    int32_t delta_y;
    uint32_t key_code;
    uint32_t scan_code;
    uint32_t unicode_code_point;
    uint32_t buttons;
    uint64_t timestamp_microseconds;
    uint32_t width;
    uint32_t height;
} __attribute__((packed));

struct dos_fusion_status {
    uint32_t version;
    uint32_t theme;
    uint32_t active_workspace;
    uint32_t workspace_count;
    uint32_t session_id;
    uint32_t notification_count;
    uint32_t unread_notification_count;
    uint32_t flags;
    uint32_t display_width;
    uint32_t display_height;
};

struct dos_portal_request {
    uint32_t version;
    uint32_t permission;
    uint8_t reason[96];
} __attribute__((packed));

struct dos_notification_post {
    uint32_t version;
    uint32_t severity;
    uint8_t title[48];
    uint8_t body[112];
} __attribute__((packed));

#define DOS_HANDLE_READ (1U << 0)
#define DOS_HANDLE_WRITE (1U << 1)
#define DOS_HANDLE_MAP (1U << 2)
#define DOS_HANDLE_TRANSFER (1U << 3)
#define DOS_HANDLE_INSPECT (1U << 4)

#define DOS_AT_FDCWD (-100L)
#define DOS_O_RDONLY 0UL
#define DOS_O_WRONLY 1UL
#define DOS_O_RDWR 2UL
#define DOS_O_CREAT 0x40UL
#define DOS_O_EXCL 0x80UL
#define DOS_O_TRUNC 0x200UL
#define DOS_O_APPEND 0x400UL
#define DOS_O_DIRECTORY 0x10000UL
#define DOS_O_CLOEXEC 0x80000UL
#define DOS_AT_REMOVEDIR 0x200UL
#define DOS_RENAME_NOREPLACE 1UL
#define DOS_POLLIN 0x001
#define DOS_POLLOUT 0x004

struct dos_iovec {
    uint64_t base;
    uint64_t length;
};

struct dos_pollfd {
    int32_t descriptor;
    int16_t events;
    int16_t returned_events;
};

#define DOS_AF_INET 2
#define DOS_AF_INET6 10
#define DOS_SOCK_STREAM 1
#define DOS_SOCK_DGRAM 2
#define DOS_IPPROTO_TCP 6
#define DOS_IPPROTO_UDP 17

struct dos_sockaddr_in {
    uint16_t family;
    uint16_t port;
    uint32_t address;
    uint8_t zero[8];
} __attribute__((packed));

struct dos_network_interface_info {
    uint8_t abi_version;
    uint8_t link_up;
    uint8_t configured;
    uint8_t ipv6_ready;
    uint32_t address;
    uint32_t netmask;
    uint32_t gateway;
    uint32_t dns;
    uint8_t ipv4_forwarding;
    uint8_t ipv6_forwarding;
    uint8_t reserved0[2];
    uint8_t link_local_v6[16];
    uint8_t global_v6[16];
    uint8_t reserved1[8];
} __attribute__((packed));

struct dos_route_info {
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
} __attribute__((packed));

struct dos_socket_info {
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
} __attribute__((packed));

struct dos_ssh_status {
    uint32_t abi_version;
    uint32_t provider_ready;
    uint32_t client_ready;
    uint32_t server_ready;
    uint32_t scp_ready;
    uint32_t sftp_ready;
    uint32_t secure_random_ready;
    uint32_t tls_independent;
    uint64_t supported_algorithms;
    uint32_t maximum_sessions;
    uint32_t reserved;
};


struct dos_ssh_open_request {
    uint32_t abi_version;
    uint32_t mode;
    uint32_t port;
    uint32_t flags;
    uint64_t host_pointer;
    uint32_t host_length;
    uint32_t reserved0;
    uint64_t user_pointer;
    uint32_t user_length;
    uint32_t reserved1;
};

struct dos_ssh_transfer_request {
    uint32_t abi_version;
    uint32_t protocol;
    uint32_t session_id;
    uint32_t direction;
    uint64_t local_path_pointer;
    uint32_t local_path_length;
    uint32_t reserved0;
    uint64_t remote_path_pointer;
    uint32_t remote_path_length;
    uint32_t reserved1;
};

struct dos_ssh_algorithm_policy {
    uint32_t abi_version;
    uint32_t provider_ready;
    uint64_t allowed_algorithms;
    uint64_t disallowed_algorithms;
    uint32_t minimum_rsa_bits;
    uint32_t maximum_sessions;
    uint32_t password_authentication_allowed;
    uint32_t root_login_allowed;
};


struct dos_media_platform_status {
    uint32_t abi_version;
    uint32_t builtin_bmp;
    uint32_t png_provider;
    uint32_t jpeg_provider;
    uint32_t gif_provider;
    uint32_t webp_provider;
    uint32_t wav_pcm_decoder;
    uint32_t ogg_vorbis_provider;
    uint32_t webm_vp8_provider;
    uint32_t webm_vp9_provider;
    uint32_t audio_output_provider;
    uint32_t video_presenter_provider;
    uint32_t media_source_extensions;
    uint32_t encrypted_media_extensions;
    uint32_t clear_key_test_system;
    uint32_t production_cdm;
    uint32_t https_media_fetch;
    uint32_t chromium_pipeline_bridge;
    uint32_t sandboxed_ffmpeg_policy;
    uint32_t defender_avc_aac_adapter;
    uint32_t maximum_sessions;
    uint32_t maximum_mse_bytes;
    uint32_t maximum_mse_segments;
    uint32_t provider_generation;
};

struct dos_identity_status {
    uint32_t abi_version;
    uint32_t real_uid;
    uint32_t effective_uid;
    uint32_t real_gid;
    uint32_t effective_gid;
    uint64_t supplementary_groups;
    uint32_t credential_generation;
    uint32_t no_new_privileges;
    uint32_t elevated;
    uint32_t elevation_generation;
    uint64_t elevation_expires_at;
};

struct dos_media_status {
    uint32_t abi_version;
    uint32_t header_inspection_ready;
    uint32_t bmp_decode_ready;
    uint32_t png_decode_ready;
    uint32_t jpeg_decode_ready;
    uint32_t webp_decode_ready;
    uint32_t audio_output_ready;
    uint32_t video_decode_ready;
    uint32_t browser_image_ready;
    uint32_t browser_audio_ready;
    uint32_t browser_video_ready;
    uint32_t provider_generation;
};

struct dos_media_file_info {
    uint32_t abi_version;
    uint8_t kind;
    uint8_t container;
    uint8_t codec;
    uint8_t flags;
    uint32_t width;
    uint32_t height;
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t bits_per_sample;
    uint64_t duration_milliseconds;
    uint64_t file_size;
    uint32_t decoder_ready;
    uint32_t playback_ready;
    uint32_t browser_ready;
    uint32_t reserved;
};

struct dos_io_policy_info {
    uint32_t policy_sealed;
    uint32_t maximum_vector_count;
    uint32_t maximum_poll_descriptors;
    uint32_t maximum_transfer_bytes;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint32_t operations;
    uint32_t errors;
    uint32_t direct_file_read;
    uint32_t direct_file_write;
    uint32_t native_async_ready;
    uint32_t reserved;
};

struct dos_platform_info {
    uint32_t abi_major;
    uint32_t abi_minor;
    uint64_t features;
    uint32_t maximum_processes;
    uint32_t maximum_descriptors;
    uint32_t maximum_surfaces;
    uint32_t maximum_surface_bytes;
    uint32_t tls_provider_ready;
    uint32_t hardware_nx_enforced;
    uint32_t native_threads_available;
    uint32_t reserved;
};

struct dos_shared_memory_descriptor {
    int32_t descriptor;
    uint32_t object_token;
    uint64_t address;
    uint64_t length;
    uint32_t rights;
    uint32_t generation;
};

struct dos_handle_offer {
    uint64_t transfer_token;
    int32_t target_process_id;
    uint32_t rights;
    uint64_t expires_at_tick;
};

struct dos_broker_request {
    uint16_t version;
    uint16_t operation;
    uint32_t structure_size;
    int32_t source_process_id;
    int32_t target_process_id;
    uint64_t correlation_id;
    int32_t descriptor;
    uint32_t rights;
    uint64_t transfer_token;
    uint64_t payload_pointer;
    uint32_t payload_length;
    uint32_t reserved;
};

struct dos_broker_response {
    uint16_t version;
    uint16_t status_class;
    uint32_t structure_size;
    int64_t result;
    uint64_t correlation_id;
    uint64_t object_token;
    uint64_t address;
    uint64_t length;
    uint32_t rights;
    uint32_t reserved;
};

static inline long dos_syscall6(unsigned long number, unsigned long a1,
    unsigned long a2, unsigned long a3, unsigned long a4,
    unsigned long a5, unsigned long a6)
{
    register unsigned long r10 __asm__("r10") = a4;
    register unsigned long r8 __asm__("r8") = a5;
    register unsigned long r9 __asm__("r9") = a6;
    long result;
    __asm__ volatile("syscall"
        : "=a"(result)
        : "a"(number), "D"(a1), "S"(a2), "d"(a3),
          "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return result;
}

static inline long dos_platform_call(unsigned long operation,
    unsigned long a1, unsigned long a2, unsigned long a3,
    unsigned long a4, unsigned long a5, unsigned long a6)
{
    return dos_syscall6(DOS_PLATFORM_BASE + operation, a1, a2, a3, a4, a5, a6);
}

#endif
