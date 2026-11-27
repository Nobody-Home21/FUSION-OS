#include "defender_installer_provider.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

typedef struct fusion_runtime_payload_host_v1 {
    bool (*verify_signed_source)(uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t, uint64_t*);
    bool (*install_tree)(int32_t, uint64_t, uint64_t, uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
    bool (*verify_installed_tree)(int32_t, uint64_t, uint64_t, uint32_t, const uint8_t*, int32_t, const uint8_t*, int32_t);
} fusion_runtime_payload_host_v1;
bool fusion_runtime_payload_adapter_bind(const fusion_runtime_payload_host_v1 *, const uint8_t[32], fusion_runtime_payload_provider_v1 *);

static bool source_ok(uint32_t fmt, const uint8_t*s, int32_t sn, const uint8_t*c, int32_t cn, uint64_t*bytes) {
    (void)s;(void)sn;(void)c;(void)cn;
    if (!bytes || fmt != FUSION_RUNTIME_SQUASHFS_ZSTD_V1) return false;
    *bytes=8192; return true;
}
static bool install_ok(int32_t d, uint64_t x, uint64_t y, uint32_t fmt, const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl) {
    (void)x;(void)y;(void)a;(void)al;(void)b;(void)bl;
    return d==3 && fmt == FUSION_RUNTIME_SQUASHFS_ZSTD_V1;
}
static bool check_ok(int32_t d, uint64_t x, uint64_t y, uint32_t fmt, const uint8_t*a,int32_t al,const uint8_t*b,int32_t bl) {
    return install_ok(d,x,y,fmt,a,al,b,bl);
}
int main(void) {
    uint8_t digest[32]={1}; uint8_t zero[32]={0};
    fusion_runtime_payload_provider_v1 provider={0};
    fusion_runtime_payload_host_v1 host={source_ok,install_ok,check_ok};
    assert(!fusion_runtime_payload_adapter_bind(NULL,digest,&provider));
    assert(!fusion_runtime_payload_adapter_bind(&host,zero,&provider));
    fusion_runtime_payload_host_v1 incomplete={source_ok,NULL,check_ok};
    assert(!fusion_runtime_payload_adapter_bind(&incomplete,digest,&provider));
    assert(fusion_runtime_payload_adapter_bind(&host,digest,&provider));
    assert(provider.abi_version==1 && provider.structure_bytes==sizeof(provider));
    assert(memcmp(digest,provider.parent_provider_image_sha256,32)==0);
    uint64_t bytes=0;
    assert(provider.verify_signed_source(FUSION_RUNTIME_SQUASHFS_ZSTD_V1,NULL,0,NULL,0,&bytes));
    assert(bytes==8192);
    assert(provider.install_tree(3,4,5,FUSION_RUNTIME_SQUASHFS_ZSTD_V1,NULL,0,NULL,0));
    assert(provider.verify_installed_tree(3,4,5,FUSION_RUNTIME_SQUASHFS_ZSTD_V1,NULL,0,NULL,0));
    puts("PASS: companion runtime installer provider ABI gate and callbacks");
    return 0;
}
