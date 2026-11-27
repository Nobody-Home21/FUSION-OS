/* DefenderOS first-party cross-format executable admission, ABI v1.
 * Freestanding, endian-explicit, no malloc, I/O, filesystem, or host API calls.
 * Parsing is not loading: PE/ELF/Mach-O/DEX/APK still require independent
 * OS ABI implementations, trusted dependencies, and protected processes.
 */
#include "defender_native_probe.h"
static int within(size_t at, size_t count, size_t limit) {
    return at <= limit && count <= limit - at;
}
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)(p[1] << 8)); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | ((uint32_t)p[2]<<8) | (uint32_t)p[3]; }
static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0]<<8) | p[1]); }
static uint32_t arch_pe(uint16_t machine) {
    return machine == 0x14c ? DEFENDER_ARCH_X86 : machine == 0x8664 ? DEFENDER_ARCH_X86_64 :
        machine == 0xaa64 ? DEFENDER_ARCH_ARM64 : DEFENDER_ARCH_UNKNOWN;
}
static uint32_t arch_elf(uint16_t machine) {
    return machine == 3 ? DEFENDER_ARCH_X86 : machine == 62 ? DEFENDER_ARCH_X86_64 :
        machine == 40 ? DEFENDER_ARCH_ARM32 : machine == 183 ? DEFENDER_ARCH_ARM64 : DEFENDER_ARCH_UNKNOWN;
}
static uint32_t arch_macho(uint32_t cpu) {
    return cpu == 7u ? DEFENDER_ARCH_X86 : cpu == 0x01000007u ? DEFENDER_ARCH_X86_64 :
        cpu == 12u ? DEFENDER_ARCH_ARM32 : cpu == 0x0100000cu ? DEFENDER_ARCH_ARM64 : DEFENDER_ARCH_UNKNOWN;
}
static int bytes_equal(const uint8_t *a, const char *literal, size_t length) {
    for (size_t i=0;i<length;i++) if (a[i]!=(uint8_t)literal[i]) return 0;
    return 1;
}
static int classify_zip(const uint8_t *p, size_t n, struct defender_image_info *info) {
    if (n < 22 || !(p[0]=='P' && p[1]=='K' && p[2]==3 && p[3]==4)) return 0;
    size_t eocd = n;
    size_t floor = n > 65557u ? n - 65557u : 0;
    for (size_t i=n-22u;;i--) {
        if (within(i,22,n) && le32(p+i)==0x06054b50u &&
            within(i,22u+(size_t)le16(p+i+20),n)) { eocd = i; break; }
        if (i == floor) break;
    }
    if (eocd == n) return 0;
    if (le16(p+eocd+4)!=0 || le16(p+eocd+6)!=0 ||
        le16(p+eocd+8)!=le16(p+eocd+10)) return 0; /* multi-disk unsupported */
    uint32_t count=le16(p+eocd+10);
    uint32_t offset=le32(p+eocd+16), size=le32(p+eocd+12);
    if (count > 32768u || offset == 0xffffffffu || size == 0xffffffffu ||
        !within(offset,size,n) || (size_t)offset+size>eocd) return 0;
    size_t cursor=offset, stop=(size_t)offset+size;
    int has_manifest=0,has_dex=0;
    for(uint32_t k=0;k<count;k++) {
        if (!within(cursor,46,stop) || le32(p+cursor)!=0x02014b50u) return 0;
        size_t name_len=le16(p+cursor+28),extra_len=le16(p+cursor+30),comment_len=le16(p+cursor+32);
        size_t record=46+name_len+extra_len+comment_len;
        if (!within(cursor,record,stop) || name_len==0 || name_len>4096) return 0;
        const uint8_t *name=p+cursor+46;
        if ((le16(p+cursor+8)&1u)!=0) return 0; /* encrypted ZIP */
        for(size_t j=0;j<name_len;j++) if (name[j]==0 || name[j]=='\\') return 0;
        if ((name_len>=3 && name[0]=='.' && name[1]=='.' && name[2]=='/') ||
            (name[0]=='/' )) return 0;
        for(size_t j=0;j+1<name_len;j++)
            if (name[j]=='/' && name[j+1]=='.' && j+2<name_len && name[j+2]=='.' &&
                (j+3==name_len || name[j+3]=='/')) return 0;
        if (name_len==19 && bytes_equal(name,"AndroidManifest.xml",19)) has_manifest=1;
        if (name_len==11 && bytes_equal(name,"classes.dex",11)) has_dex=1;
        cursor+=record;
    }
    if (cursor!=stop) return 0;
    info->format = has_manifest && has_dex ? DEFENDER_FORMAT_APK : DEFENDER_FORMAT_ZIP;
    info->flags = DEFENDER_PROBE_VALID|DEFENDER_PROBE_CONTAINER|DEFENDER_PROBE_REQUIRES_RUNTIME;
    if (info->format==DEFENDER_FORMAT_APK) info->flags |= DEFENDER_PROBE_NEEDS_FOREIGN_ABI|DEFENDER_PROBE_MANAGED;
    return 1;
}
int defender_image_probe(const uint8_t *p, size_t n, struct defender_image_info *i) {
    if (!p || !i) return 0;
    i->abi_version=DEFENDER_IMAGE_PROBE_ABI; i->format=DEFENDER_FORMAT_UNKNOWN;
    i->architecture=DEFENDER_ARCH_UNKNOWN; i->flags=0;
    i->image_offset=0; i->image_size=n>0xffffffffu?0xffffffffu:(uint32_t)n;
    if (n>=64 && p[0]=='M' && p[1]=='Z') {
        size_t off=le32(p+60);
        if (!within(off,24,n) || le32(p+off)!=0x00004550u) return 0;
        uint16_t machine=le16(p+off+4), sections=le16(p+off+6), optional=le16(p+off+20);
        if (!sections || sections>96 || !within(off+24,optional,n) || optional<96) return 0;
        uint16_t optmagic=le16(p+off+24);
        if ((optmagic==0x10b && optional<96) || (optmagic==0x20b && optional<112) ||
            (optmagic!=0x10b && optmagic!=0x20b)) return 0;
        i->format=DEFENDER_FORMAT_PE; i->architecture=arch_pe(machine);
        i->flags=DEFENDER_PROBE_VALID|DEFENDER_PROBE_NEEDS_FOREIGN_ABI;
        if(!i->architecture) i->flags|=DEFENDER_PROBE_UNSUPPORTED_ARCH;
        /* The import table and runtime APIs must be resolved separately. */
        i->flags|=DEFENDER_PROBE_REQUIRES_RUNTIME;
        return 1;
    }
    if(n>=52 && p[0]==0x7f && p[1]=='E' && p[2]=='L' && p[3]=='F') {
        if((p[4]!=1 && p[4]!=2) || (p[5]!=1 && p[5]!=2) || p[6]!=1) return 0;
        if(p[4]==2 && n<64) return 0;
        int big=p[5]==2; uint16_t machine=big?be16(p+18):le16(p+18);
        i->format=DEFENDER_FORMAT_ELF; i->architecture=arch_elf(machine);
        i->flags=DEFENDER_PROBE_VALID;
        if(!i->architecture) i->flags|=DEFENDER_PROBE_UNSUPPORTED_ARCH;
        /* PT_INTERP, not simply 'has a program-header table', marks an ELF
         * requiring a platform dynamic linker. Refuse truncated/malformed PHT. */
        if (p[4] == 2) {
            uint64_t phoff=0;
            if (big) for (size_t b=0;b<8;b++) phoff=(phoff<<8)|p[32+b];
            else for (size_t b=0;b<8;b++) phoff|=((uint64_t)p[32+b])<<(8*b);
            size_t phsize=big?be16(p+54):le16(p+54);
            size_t phcount=big?be16(p+56):le16(p+56);
            if (phcount) {
                if (phsize<56 || phoff>n || phcount>(n-(size_t)phoff)/phsize) return 0;
                for(size_t index=0;index<phcount;index++) {
                    const uint8_t *header=p+(size_t)phoff+index*phsize;
                    if ((big?be32(header):le32(header))==3u) i->flags|=DEFENDER_PROBE_DYNAMIC;
                }
            }
        } else {
            size_t phoff=big?be32(p+28):le32(p+28);
            size_t phsize=big?be16(p+42):le16(p+42);
            size_t phcount=big?be16(p+44):le16(p+44);
            if (phcount) {
                if(phsize<32 || phoff>n || phcount>(n-phoff)/phsize) return 0;
                for(size_t index=0;index<phcount;index++) {
                    const uint8_t *header=p+phoff+index*phsize;
                    if ((big?be32(header):le32(header))==3u) i->flags|=DEFENDER_PROBE_DYNAMIC;
                }
            }
        }
        return 1;
    }
    if (n>=32 && ((le32(p)==0xfeedfacfu) || (be32(p)==0xfeedfacfu))) {
        int big=be32(p)==0xfeedfacfu;
        uint32_t cpu=big?be32(p+4):le32(p+4);
        i->format=DEFENDER_FORMAT_MACHO; i->architecture=arch_macho(cpu);
        i->flags=DEFENDER_PROBE_VALID|DEFENDER_PROBE_NEEDS_FOREIGN_ABI|DEFENDER_PROBE_REQUIRES_RUNTIME;
        if(!i->architecture) i->flags|=DEFENDER_PROBE_UNSUPPORTED_ARCH;
        return 1;
    }
    if(n>=8 && (be32(p)==0xcafebabeu || le32(p)==0xcafebabeu)) {
        int big=be32(p)==0xcafebabeu;
        uint32_t count=big?be32(p+4):le32(p+4);
        if (count==0 || count>64 || !within(8,(size_t)count*20,n)) return 0;
        uint32_t preferred=DEFENDER_ARCH_UNKNOWN;
        for(uint32_t j=0;j<count;j++) {
            const uint8_t *a=p+8+(size_t)j*20;
            uint32_t cpu=big?be32(a):le32(a);
            uint32_t arch=arch_macho(cpu);
            if(arch==DEFENDER_ARCH_X86_64 || (!preferred && arch)) preferred=arch;
        }
        i->format=DEFENDER_FORMAT_MACHO;i->architecture=preferred;
        i->flags=DEFENDER_PROBE_VALID|DEFENDER_PROBE_NEEDS_FOREIGN_ABI|DEFENDER_PROBE_REQUIRES_RUNTIME;
        if(!preferred) i->flags|=DEFENDER_PROBE_UNSUPPORTED_ARCH;
        return 1;
    }
    if (n>=8 && bytes_equal(p,"dex\n",4) && p[7]==0 &&
        p[4]>='0'&&p[4]<='9' && p[5]>='0'&&p[5]<='9' && p[6]>='0'&&p[6]<='9') {
        i->format=DEFENDER_FORMAT_DEX; i->flags=DEFENDER_PROBE_VALID|DEFENDER_PROBE_MANAGED|
            DEFENDER_PROBE_NEEDS_FOREIGN_ABI|DEFENDER_PROBE_REQUIRES_RUNTIME;
        return 1;
    }
    if (n>=8 && p[0]==0 && p[1]=='a' && p[2]=='s' && p[3]=='m' && le32(p+4)==1) {
        i->format=DEFENDER_FORMAT_WASM; i->flags=DEFENDER_PROBE_VALID|DEFENDER_PROBE_REQUIRES_RUNTIME;
        return 1;
    }
    return classify_zip(p,n,i);
}
