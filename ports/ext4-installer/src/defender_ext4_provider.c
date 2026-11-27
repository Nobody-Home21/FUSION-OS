#include "defender_installer_provider.h"
/*
 * Native isolated-provider adapter. The DefenderOS service host supplies the
 * block device, source-media, FAT32 broker, signature verifier, and process
 * isolation operations. The e2fsprogs/libext2fs build maps these operations to
 * ext2fs_initialize(), extent allocation, directory/inode creation, journal
 * creation/replay, fsck, and explicit flush barriers.
 */
typedef struct defender_installer_host_v3 {
    bool (*verify_manifest)(const uint8_t*, int32_t, uint64_t*, uint32_t*);
    bool (*ext4_format)(int32_t,uint64_t,uint64_t,uint32_t);
    bool (*fat32_format)(int32_t,uint64_t,uint64_t,uint32_t);
    bool (*ext4_journal_create)(int32_t,uint64_t,uint64_t);
    bool (*ext4_journal_replay)(int32_t,uint64_t,uint64_t);
    bool (*ext4_mkdir)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t);
    bool (*copy_ext4)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t,const uint8_t*,int32_t);
    bool (*verify_ext4)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t,const uint8_t*,int32_t);
    bool (*copy_fat32)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t,const uint8_t*,int32_t);
    bool (*verify_fat32)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t,const uint8_t*,int32_t);
    bool (*flush)(int32_t,uint64_t,uint64_t);
    bool (*ext4_check)(int32_t,uint64_t,uint64_t);
    bool (*uefi_boot_entry)(int32_t,uint64_t,uint64_t,const uint8_t*,int32_t);
} defender_installer_host_v3;

static defender_installer_host_v3 g;
#define FORWARD0(name, field, sig, args) static bool name sig { return g.field && g.field args; }
FORWARD0(verify_manifest,verify_manifest,(const uint8_t*p,int32_t n,uint64_t*b,uint32_t*c),(p,n,b,c))
FORWARD0(format_ext4,ext4_format,(int32_t d,uint64_t s,uint64_t n,uint32_t b),(d,s,n,b))
FORWARD0(format_fat32,fat32_format,(int32_t d,uint64_t s,uint64_t n,uint32_t b),(d,s,n,b))
FORWARD0(create_journal,ext4_journal_create,(int32_t d,uint64_t s,uint64_t n),(d,s,n))
FORWARD0(replay_journal,ext4_journal_replay,(int32_t d,uint64_t s,uint64_t n),(d,s,n))
FORWARD0(create_directory,ext4_mkdir,(int32_t d,uint64_t s,uint64_t n,const uint8_t*p,int32_t l),(d,s,n,p,l))
FORWARD0(copy_ext4,copy_ext4,(int32_t d,uint64_t s,uint64_t n,const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl),(d,s,n,a,al,b,bl))
FORWARD0(verify_ext4,verify_ext4,(int32_t d,uint64_t s,uint64_t n,const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl),(d,s,n,a,al,b,bl))
FORWARD0(copy_fat32,copy_fat32,(int32_t d,uint64_t s,uint64_t n,const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl),(d,s,n,a,al,b,bl))
FORWARD0(verify_fat32,verify_fat32,(int32_t d,uint64_t s,uint64_t n,const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl),(d,s,n,a,al,b,bl))
FORWARD0(flush_provider,flush,(int32_t d,uint64_t s,uint64_t n),(d,s,n))
FORWARD0(check_ext4,ext4_check,(int32_t d,uint64_t s,uint64_t n),(d,s,n))
FORWARD0(install_boot_entry,uefi_boot_entry,(int32_t d,uint64_t s,uint64_t n,const uint8_t*p,int32_t l),(d,s,n,p,l))

bool defender_installer_provider_bind(const defender_installer_host_v3 *host,
                                      const uint8_t image_sha256[32],
                                      defender_installer_provider_v3 *out) {
    if (!host || !image_sha256 || !out) return false;
    g = *host;
    *out = (defender_installer_provider_v3){0};
    out->abi_version=DEFENDER_INSTALLER_PROVIDER_ABI; out->structure_bytes=sizeof(*out);
    for (size_t i=0;i<32;i++) out->image_sha256[i]=image_sha256[i];
    out->verify_source_manifest=verify_manifest; out->format_ext4=format_ext4; out->format_fat32=format_fat32;
    out->create_journal=create_journal; out->replay_journal=replay_journal; out->create_directory=create_directory;
    out->copy_verified_ext4_file=copy_ext4; out->verify_ext4_file=verify_ext4;
    out->copy_verified_fat32_file=copy_fat32; out->verify_fat32_file=verify_fat32;
    out->flush=flush_provider; out->check=check_ext4; out->install_uefi_boot_entry=install_boot_entry;
    return true;
}
