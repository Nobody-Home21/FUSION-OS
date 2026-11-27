#!/usr/bin/env python3
"""Compile and test the OS-owned image-format probe; no executable launch."""
from pathlib import Path
import ctypes
import io
import os
import struct
import subprocess
import sys
import tempfile
import zipfile

project=Path(__file__).resolve().parents[1]
source=project/'ports/compatibility/src/defender_native_probe.c'
header=project/'ports/compatibility/include'
checks={}
def check(label, value):
    checks[label]=bool(value)
    print(('PASS' if value else 'FAIL')+': '+label)

class Info(ctypes.Structure):
    _fields_=[('version',ctypes.c_uint32),('format',ctypes.c_uint32),('arch',ctypes.c_uint32),
             ('flags',ctypes.c_uint32),('offset',ctypes.c_uint32),('size',ctypes.c_uint32)]

with tempfile.TemporaryDirectory() as tmp:
    output=str(Path(tmp)/'native_probe.so')
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-pedantic',
                    '-shared','-fPIC','-I',str(header),str(source),'-o',output],check=True)
    lib=ctypes.CDLL(output)
    lib.defender_image_probe.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(Info)]
    lib.defender_image_probe.restype=ctypes.c_int
    def probe(blob):
        blob=bytes(blob)
        info=Info()
        buf=ctypes.create_string_buffer(blob)
        valid=lib.defender_image_probe(buf,len(blob),ctypes.byref(info))
        return valid,info
    def pe(machine):
        binary=bytearray(512);binary[:2]=b'MZ';struct.pack_into('<I',binary,0x3c,0x80)
        binary[0x80:0x84]=b'PE\x00\x00'
        struct.pack_into('<HH',binary,0x84,machine,2)
        struct.pack_into('<H',binary,0x80+20,0xF0)
        struct.pack_into('<H',binary,0x80+24,0x20b)
        return binary
    check('PE AMD64 recognized', (lambda v,i:v==1 and i.format==1 and i.arch==2)(*probe(pe(0x8664))))
    check('PE ARM64 recognized',probe(pe(0xaa64))[1].arch==4)
    invalid=pe(0x8664);struct.pack_into('<I',invalid,0x3c,0xffffffff)
    check('PE out-of-bounds header rejected',probe(invalid)[0]==0)
    elf=bytearray(64);elf[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<H',elf,18,62)
    check('ELF64 x86-64 recognized',(lambda v,i:v==1 and i.format==2 and i.arch==2)(*probe(elf)))
    struct.pack_into('<H',elf,18,183)
    check('ELF64 ARM64 recognized',probe(elf)[1].arch==4)
    # Distinguish static binaries from dynamically linked files by PT_INTERP.
    elfph=bytearray(256);elfph[:64]=elf
    struct.pack_into('<Q',elfph,32,64)
    struct.pack_into('<H',elfph,54,56)
    struct.pack_into('<H',elfph,56,1)
    check('ELF PT_LOAD alone is not dynamic',bool(probe(elfph)[0]) and
          not bool(probe(elfph)[1].flags&4))
    struct.pack_into('<I',elfph,64,3)  # PT_INTERP
    check('ELF PT_INTERP marks dynamic ABI dependency',bool(probe(elfph)[1].flags&4))
    struct.pack_into('<Q',elfph,32,0xffffffffffffffff)
    check('Overflow ELF program header refused',probe(elfph)[0]==0)
    elf32=bytearray(52);elf32[:7]=b'\x7fELF\x01\x01\x01'
    struct.pack_into('<H',elf32,18,3)
    check('Minimal ELF32 recognized',probe(elf32)[1].format==2)
    mach=bytearray(32);mach[:4]=b'\xcf\xfa\xed\xfe';struct.pack_into('<I',mach,4,0x01000007)
    check('thin Mach-O recognized',(lambda v,i:v==1 and i.format==3 and i.arch==2)(*probe(mach)))
    fat=bytearray(48);fat[:4]=b'\xca\xfe\xba\xbe';struct.pack_into('>I',fat,4,2)
    struct.pack_into('>I',fat,8,0x0100000c);struct.pack_into('>I',fat,28,0x01000007)
    check('universal Mach-O selects x86_64',probe(fat)[1].arch==2)
    check('DEX recognized',probe(b'dex\n039\x00'+bytes(200))[1].format==4)
    check('WASM recognized',probe(b'\x00asm\x01\x00\x00\x00')[1].format==6)
    def archive(names):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w',zipfile.ZIP_STORED) as zipf:
            for name in names:zipf.writestr(name,b'placeholder')
        return stream.getvalue()
    check('APK manifest and DEX detected',probe(archive(['AndroidManifest.xml','classes.dex']))[1].format==5)
    check('ordinary ZIP is not mislabeled APK',probe(archive(['readme.txt']))[1].format==7)
    check('Rooted APK entry refused',probe(archive(['/x','AndroidManifest.xml','classes.dex']))[0]==0)
    check('ZIP traversal refused',probe(archive(['../etc/passwd','classes.dex','AndroidManifest.xml']))[0]==0)
    check('truncated ZIP refused',probe(archive(['AndroidManifest.xml','classes.dex'])[:-10])[0]==0)
    check('garbage refused',probe(os.urandom(101))[0]==0)
    check('unknown architecture reported but not admitted as runnable',
          bool(probe(pe(0x9999))[1].flags&16))
print(f'{sum(checks.values())}/{len(checks)}')
if not all(checks.values()):sys.exit(1)
