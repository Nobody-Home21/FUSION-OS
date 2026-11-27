#!/usr/bin/env python3
"""C11 ABI parser functional fixtures and bounded native mutation regression."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
exe=ROOT/'build/phase5/defender_abi_inspect'
exe.parent.mkdir(parents=True,exist_ok=True)
subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',
                '-I'+str(ROOT/'ports/compatibility/include'),
                str(ROOT/'ports/compatibility/src/defender_abi_dependencies.c'),
                str(ROOT/'tools/native-abi/defender_abi_inspect.c'),'-o',str(exe)],check=True)
checks=0

def check(condition,description):
    global checks
    assert condition,description
    checks+=1

def inspect(path):
    result=subprocess.run([str(exe),str(path)],capture_output=True,text=True)
    return result.returncode,json.loads(result.stdout)

with tempfile.TemporaryDirectory(prefix='defender-abi-') as temporary:
    directory=Path(temporary)
    host=shutil.which('ls') or '/bin/ls'
    rc,obj=inspect(Path(host))
    check(rc==0 and obj['format']==2 and obj['dynamic'],'real ELF64 dependency inventory')
    check(any(x.startswith('libc') for x in obj['dependencies']),'ELF libc dependency')
    # A tiny valid PE32+ import-directory section with two DLLs.
    p=bytearray(1024);p[:2]=b'MZ';struct.pack_into('<I',p,60,0x80)
    p[0x80:0x84]=b'PE\0\0';struct.pack_into('<HHIIIHH',p,0x84,0x8664,1,0,0,0,240,0x22)
    opt=0x98;struct.pack_into('<H',p,opt,0x20b);struct.pack_into('<I',p,opt+112+8,0x1000)
    struct.pack_into('<I',p,opt+112+12,60)
    sec=0x80+24+240;struct.pack_into('<IIII',p,sec+8,512,0x1000,512,0x200)
    struct.pack_into('<I',p,0x200+12,0x1080)
    struct.pack_into('<I',p,0x214+12,0x10a0)
    p[0x280:0x28d]=b'KERNEL32.dll\0';p[0x2a0:0x2ab]=b'USER32.dll\0'
    fp=directory/'sample.exe';fp.write_bytes(p)
    rc,obj=inspect(fp)
    check(rc==0 and obj['format']==1,'PE32+ import section')
    check(obj['dependencies']==['KERNEL32.dll','USER32.dll'],'PE names and order')
    bad=bytearray(p);struct.pack_into('<I',bad,0x200+12,0xf00000)
    bp=directory/'bad.exe';bp.write_bytes(bad)
    rc,obj=inspect(bp)
    check(rc!=0 and obj['error']!=0,'PE RVA out of range denied')
    # Mach-O 64: valid LC_LOAD_DYLIB containing /usr/lib/libSystem.B.dylib
    m=bytearray(160);struct.pack_into('<IIIIIIII',m,0,0xfeedfacf,0x01000007,3,2,1,64,0,0)
    struct.pack_into('<IIIIII',m,32,0xc,64,24,0,0,0)
    m[56:56+27]=b'/usr/lib/libSystem.B.dylib\0'
    mp=directory/'sample.macho';mp.write_bytes(m)
    rc,obj=inspect(mp)
    check(rc==0 and obj['format']==3,'Mach-O image')
    check(obj['dependencies']==['/usr/lib/libSystem.B.dylib'],'Mach-O dependent dylib')
    m2=bytearray(m);struct.pack_into('<I',m2,36,0x7fffffff)
    b=directory/'bad.macho';b.write_bytes(m2)
    rc,obj=inspect(b)
    check(rc!=0,'Mach-O command overflow rejected')
    # Unsupported 32-bit ELF should fail closed, not guess its ABI.
    b=directory/'elf32';b.write_bytes(b'\x7fELF'+bytes([1,1,1])+bytes(45))
    rc,obj=inspect(b)
    check(rc!=0 and obj['error']==3,'unsupported ELF32 denied')
    unknown=directory/'unknown';unknown.write_bytes(b'UNKNOWN')
    rc,obj=inspect(unknown)
    check(rc!=0 and obj['format']==0,'unknown format denied')
    # Deterministic bulk mutation fuzz using same parser in one process.
    fuzz=directory/'fuzz.c'
    fuzz.write_text('''#include "defender_abi_dependencies.h"\n#include <stdlib.h>\n#include <string.h>\n#include <stdio.h>\nint main(void){unsigned char b[1024];struct defender_abi_inventory *o=malloc(sizeof(*o));\nif(!o){return 2;}
unsigned int x=1234567;
for(int i=0;i<25000;i++){\nmemset(b,0,sizeof b);x=x*1664525u+1013904223u;\nint n=(int)(x%sizeof(b));for(int j=0;j<n;j++){x=x*1664525u+1013904223u;b[j]=(unsigned char)(x>>24);}\n(void)defender_abi_inventory_image(b,(size_t)n,o);
if(o->dependency_count>DEFENDER_ABI_MAX_DEPENDENCIES){return 1;}
}\nfree(o);puts("fuzz-ok");return 0;}\n''')
    fuzzbin=directory/'fuzz'
    subprocess.run(['gcc','-std=c11','-O1','-g','-Wall','-Wextra','-Werror',
       '-fsanitize=undefined','-fno-sanitize-recover=all','-I'+str(ROOT/'ports/compatibility/include'),
       str(ROOT/'ports/compatibility/src/defender_abi_dependencies.c'),str(fuzz),'-o',str(fuzzbin)],check=True)
    res=subprocess.run([str(fuzzbin)],capture_output=True,text=True,timeout=25)
    check(res.returncode==0 and 'fuzz-ok' in res.stdout,'25,000 bounded format mutations passed UBSan')
print(f'PASS: {checks} ABI compatibility tests')
