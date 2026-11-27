#ifndef DEFENDER_INSTALLER_PROVIDER_H
#define DEFENDER_INSTALLER_PROVIDER_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define DEFENDER_INSTALLER_PROVIDER_ABI 3u

typedef struct defender_installer_provider_v3 {
    uint32_t abi_version;
    uint32_t structure_bytes;
    uint8_t image_sha256[32];
    bool (*verify_source_manifest)(const uint8_t*, int32_t, uint64_t*, uint32_t*);
    bool (*format_ext4)(int32_t, uint64_t, uint64_t, uint32_t);
    bool (*format_fat32)(int32_t, uint64_t, uint64_t, uint32_t);
    bool (*create_journal)(int32_t, uint64_t, uint64_t);
    bool (*replay_journal)(int32_t, uint64_t, uint64_t);
    bool (*create_directory)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t);
    bool (*copy_verified_ext4_file)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*verify_ext4_file)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*copy_verified_fat32_file)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*verify_fat32_file)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*flush)(int32_t, uint64_t, uint64_t);
    bool (*check)(int32_t, uint64_t, uint64_t);
    bool (*install_uefi_boot_entry)(int32_t, uint64_t, uint64_t, const uint8_t*, int32_t);
} defender_installer_provider_v3;

/* Optional companion ABI for installing the ENTIRE verified runtime tree.
 * The original ext4 writer v3 never provided a bulk runtime-copy operation.
 * v1 callback implementations MUST verify CMS trust + each source file digest,
 * extract/copy the tree on the ext4 volume, then independently verify it.
 * Format 0: verified INSTALL tree; format 1: SquashFS v4/Zstandard.
 * A NULL callback means installer unavailable, never a simulated success. */
#define FUSION_RUNTIME_PAYLOAD_PROVIDER_ABI 1u
#define FUSION_RUNTIME_DIRECTORY_V1 0u
#define FUSION_RUNTIME_SQUASHFS_ZSTD_V1 1u

typedef struct fusion_runtime_payload_provider_v1 {
    uint32_t abi_version;
    uint32_t structure_bytes;
    uint8_t parent_provider_image_sha256[32];
    bool (*verify_signed_source)(uint32_t format, const uint8_t* source, int32_t source_length,
                                 const uint8_t* catalog, int32_t catalog_length,
                                 uint64_t* expanded_bytes);
    bool (*install_tree)(int32_t device, uint64_t first_sector, uint64_t sector_count,
                         uint32_t format, const uint8_t* source, int32_t source_length,
                         const uint8_t* catalog, int32_t catalog_length);
    bool (*verify_installed_tree)(int32_t device, uint64_t first_sector, uint64_t sector_count,
                                  uint32_t format, const uint8_t* source, int32_t source_length,
                                  const uint8_t* catalog, int32_t catalog_length);
} fusion_runtime_payload_provider_v1;

_Static_assert(offsetof(fusion_runtime_payload_provider_v1, verify_signed_source) == 40,
               "companion ABI field layout changed");
_Static_assert(offsetof(defender_installer_provider_v3, verify_source_manifest) > 32,
               "provider ABI layout changed");
#endif
