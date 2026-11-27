/* Clean-room foreign executable dependency inventory from public format specs.
 * PE: IMAGE_IMPORT_DESCRIPTOR imports. ELF64 LE: DT_NEEDED via PT_DYNAMIC.
 * Mach-O 64 LE: LC_LOAD_DYLIB / weak/reexport/upward dylib load commands.
 * Import names are data, never executed or resolved with a host loader.
 */
#include "defender_abi_dependencies.h"
#include <string.h>

static int range(size_t start, size_t length, size_t total) {
    return start <= total && length <= total - start;
}
static uint16_t u16(const uint8_t *p) {return (uint16_t)(p[0] | ((uint16_t)p[1]<<8));}
static uint32_t u32(const uint8_t *p) {return (uint32_t)p[0] | ((uint32_t)p[1]<<8) |
    ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);}
static uint64_t u64(const uint8_t *p) {return (uint64_t)u32(p) | ((uint64_t)u32(p+4)<<32);}
static int add(struct defender_abi_inventory *out, const uint8_t *buf, size_t sz, size_t at) {
    if (at >= sz) return ABI_BOUNDS;
    size_t n=0;
    while (n<DEFENDER_ABI_NAME_BYTES && range(at,n+1,sz) && buf[at+n]) {
        unsigned char c=buf[at+n];
        if (c<32 || c>126 || c=='\\') return ABI_BAD_IMAGE;
        n++;
    }
    if (!n || n==DEFENDER_ABI_NAME_BYTES || !range(at,n+1,sz)) return ABI_BAD_IMAGE;
    if (out->dependency_count==DEFENDER_ABI_MAX_DEPENDENCIES) return ABI_TOO_MANY;
    char *name=out->dependencies[out->dependency_count++].name;
    memcpy(name,buf+at,n); name[n]=0;
    return ABI_OK;
}
static int pe_rva(const uint8_t *p, size_t n, size_t table, uint16_t sections,
    uint32_t rva, size_t *offset) {
    for(uint16_t i=0;i<sections;i++) {
        size_t s=table+(size_t)i*40;
        if (!range(s,40,n)) return ABI_BOUNDS;
        uint32_t virt=u32(p+s+12), virtual_size=u32(p+s+8);
        uint32_t raw=u32(p+s+20), raw_size=u32(p+s+16);
        uint32_t span=virtual_size>raw_size?virtual_size:raw_size;
        if(rva>=virt && (uint64_t)(rva-virt)<span && (rva-virt)<raw_size) {
            size_t candidate=(size_t)raw+(rva-virt);
            if(candidate>=n) return ABI_BOUNDS;
            *offset=candidate;return ABI_OK;
        }
    }
    return ABI_BOUNDS;
}
static int pe(const uint8_t *p,size_t n,struct defender_abi_inventory *out) {
    if(!range(0,64,n)) return ABI_BAD_IMAGE;
    size_t at=u32(p+60);
    if(!range(at,24,n) || u32(p+at)!=0x4550) return ABI_BAD_IMAGE;
    uint16_t sections=u16(p+at+6), optsize=u16(p+at+20);
    if(sections==0 || sections>96 || !range(at+24,optsize,n)) return ABI_BAD_IMAGE;
    size_t opt=at+24;
    uint16_t magic=u16(p+opt);
    size_t directory = magic==0x20b?112:magic==0x10b?96:0;
    if (!directory || optsize<directory+16) return ABI_BAD_IMAGE;
    size_t sec=opt+optsize;
    if(!range(sec,(size_t)sections*40,n)) return ABI_BOUNDS;
    out->format=ABI_PE;out->machine=u16(p+at+4);
    uint32_t import_rva=u32(p+opt+directory+8);
    uint32_t import_size=u32(p+opt+directory+12);
    if(!import_rva && !import_size) return ABI_OK;
    if(!import_rva || import_size<20) return ABI_BAD_IMAGE;
    size_t imp;
    if(pe_rva(p,n,sec,sections,import_rva,&imp)) return ABI_BOUNDS;
    out->dynamic=1;
    int terminated=0;
    for(size_t k=0; k<DEFENDER_ABI_MAX_DEPENDENCIES+1; k++) {
        size_t d=imp+k*20;
        if(!range(d,20,n) || (k+1)*20 > import_size) return ABI_BOUNDS;
        if(!u32(p+d) && !u32(p+d+4) && !u32(p+d+8) &&
            !u32(p+d+12) && !u32(p+d+16)) {terminated=1;break;}
        uint32_t rva=u32(p+d+12);
        size_t loc;
        if(!rva || pe_rva(p,n,sec,sections,rva,&loc)) return ABI_BOUNDS;
        int err=add(out,p,n,loc);
        if(err) return err;
    }
    return terminated ? ABI_OK : ABI_TOO_MANY;
}
static int elf64(const uint8_t *p,size_t n,struct defender_abi_inventory *out) {
    if(!range(0,64,n) || p[4]!=2 || p[5]!=1 || p[6]!=1) return ABI_UNSUPPORTED;
    size_t phoff=(size_t)u64(p+32);
    uint16_t entsize=u16(p+54), count=u16(p+56);
    if(entsize<56 || !count || !range(phoff,(size_t)entsize*count,n)) return ABI_BOUNDS;
    out->format=ABI_ELF;out->machine=u16(p+18);
    size_t dyn=0,dyn_size=0; uint64_t strv=0,strsize=0;
    for(uint16_t i=0;i<count;i++) {
        size_t e=phoff+(size_t)i*entsize;
        if(u32(p+e)==2) {
            uint64_t offset=u64(p+e+8),len=u64(p+e+32);
            if(offset>SIZE_MAX || len>SIZE_MAX || !range((size_t)offset,(size_t)len,n)) return ABI_BOUNDS;
            dyn=(size_t)offset;dyn_size=(size_t)len;out->dynamic=1;
        }
    }
    if(!dyn_size) return ABI_OK;
    for(size_t at=dyn;at+16<=dyn+dyn_size;at+=16) {
        if(u64(p+at)==5) strv=u64(p+at+8);
        if(u64(p+at)==10) strsize=u64(p+at+8);
    }
    if(!strv || !strsize || strsize>SIZE_MAX) return ABI_BAD_IMAGE;
    size_t str_off=0;
    int found=0;
    for(uint16_t i=0;i<count;i++) {
        size_t e=phoff+(size_t)i*entsize;
        if(u32(p+e)!=1) continue;
        uint64_t base=u64(p+e+16),filesz=u64(p+e+32),raw=u64(p+e+8);
        if(strv>=base && strv-base<filesz && strsize<=filesz-(strv-base) &&
            raw<=SIZE_MAX && strv-base<=SIZE_MAX && range((size_t)raw+(size_t)(strv-base),(size_t)strsize,n)) {
            str_off=(size_t)raw+(size_t)(strv-base);found=1;break;
        }
    }
    if(!found) return ABI_BOUNDS;
    for(size_t at=dyn;at+16<=dyn+dyn_size;at+=16) {
        uint64_t tag=u64(p+at);
        if(tag==0) break;
        if(tag!=1) continue;
        uint64_t off=u64(p+at+8);
        if(off>=strsize) return ABI_BOUNDS;
        int err=add(out,p,n,str_off+(size_t)off);
        if(err) return err;
        if((size_t)off+strlen(out->dependencies[out->dependency_count-1].name)>=strsize)
            return ABI_BOUNDS;
    }
    return ABI_OK;
}
static int macho(const uint8_t *p,size_t n,struct defender_abi_inventory *out) {
    if(!range(0,32,n)) return ABI_BAD_IMAGE;
    uint32_t count=u32(p+16), cmds=u32(p+20);
    if(count>4096 || !range(32,cmds,n)) return ABI_BOUNDS;
    out->format=ABI_MACHO;out->machine=u32(p+4);
    size_t at=32,limit=32+(size_t)cmds;
    for(uint32_t i=0;i<count;i++) {
        if(!range(at,8,limit)) return ABI_BOUNDS;
        uint32_t command=u32(p+at),bytes=u32(p+at+4);
        if(bytes<8 || !range(at,bytes,limit)) return ABI_BOUNDS;
        uint32_t type=command & 0x7fffffffu;
        if(type==0xc || type==0x18 || type==0x1f || type==0x23) {
            if(bytes<24) return ABI_BAD_IMAGE;
            uint32_t name=u32(p+at+8);
            if(name<24 || name>=bytes) return ABI_BOUNDS;
            int err=add(out,p,at+bytes,at+name);
            if(err) return err;
            out->dynamic=1;
        }
        at+=bytes;
    }
    return at==limit?ABI_OK:ABI_BAD_IMAGE;
}
int defender_abi_inventory_image(const uint8_t *p,size_t n,struct defender_abi_inventory *out) {
    if(!out) return 0;
    memset(out,0,sizeof(*out));out->abi_version=DEFENDER_ABI_V1;
    if(!p || n<4) {out->error=ABI_BAD_IMAGE;return 0;}
    int error=ABI_UNSUPPORTED;
    if(n>=64 && p[0]=='M' && p[1]=='Z') error=pe(p,n,out);
    else if(n>=4 && p[0]==0x7f && p[1]=='E' && p[2]=='L' && p[3]=='F') error=elf64(p,n,out);
    else if(n>=4 && u32(p)==0xfeedfacf) error=macho(p,n,out);
    out->error=(uint32_t)error;
    return error==ABI_OK;
}
