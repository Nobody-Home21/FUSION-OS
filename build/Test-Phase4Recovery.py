#!/usr/bin/env python3
"""Phase 4 host recovery tests; do not imply successful UEFI/hardware boot."""
from pathlib import Path
import os
import struct
import sys
import tempfile
import zlib

project=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(project/'tools'))
from defender_ab_efi import initialize,records,emulate_preboot,confirm,rollback,decode,encode,verify_dki,stage
from defender_fat32_scrub import Fat32Scrubber,repair_fsinfo_copy
from defender_recovery import snapshot,signing_keys,hash_file

checks={}
def check(name,result):
    checks[name]=bool(result)
    print(('PASS' if result else 'FAIL')+': '+name)

def raises(f):
    try:f();return False
    except (ValueError, OSError):return True

# Generate a valid FAT32 VOLUME image with 65K clusters and two FAT copies.
# Never tests/opens a real block device.
def make_fat(path):
    bps=512; reserved=32; fats=2; fat_sectors=513; clusters=65526
    total=reserved+fats*fat_sectors+clusters
    with path.open('wb') as stream:
        stream.truncate(total*bps)
        bs=bytearray(512)
        bs[0:3]=b'\xebX\x90';bs[3:11]=b'DEFENDOS'
        struct.pack_into('<H',bs,11,bps);bs[13]=1
        struct.pack_into('<H',bs,14,reserved);bs[16]=fats;bs[21]=0xF8
        struct.pack_into('<I',bs,32,total);struct.pack_into('<I',bs,36,fat_sectors)
        struct.pack_into('<I',bs,44,2);struct.pack_into('<H',bs,48,1)
        struct.pack_into('<H',bs,50,6);bs[66]=0x29;bs[510:512]=b'\x55\xaa'
        stream.seek(0);stream.write(bs)
        stream.seek(6*bps);stream.write(bs)
        info=bytearray(512)
        struct.pack_into('<I',info,0,0x41615252)
        struct.pack_into('<I',info,484,0x61417272)
        struct.pack_into('<I',info,488,clusters-2)
        struct.pack_into('<I',info,492,4)
        struct.pack_into('<I',info,508,0xAA550000)
        stream.seek(512);stream.write(info)
        stream.seek(7*bps);stream.write(info)
        fat=bytearray(fat_sectors*bps)
        for cluster,value in ((0,0x0ffffff8),(1,0xffffffff),(2,0x0fffffff),(3,0x0fffffff)):
            struct.pack_into('<I',fat,4*cluster,value)
        for copy in range(fats):
            stream.seek((reserved+copy*fat_sectors)*bps);stream.write(fat)
        data_offset=(reserved+fats*fat_sectors)*bps
        directory=bytearray(512)
        directory[:11]=b'HELLO   TXT'
        directory[11]=0x20
        struct.pack_into('<H',directory,26,3)
        struct.pack_into('<I',directory,28,5)
        stream.seek(data_offset);stream.write(directory)
        stream.seek(data_offset+bps);stream.write(b'hello')
        stream.flush();os.fsync(stream.fileno())

with tempfile.TemporaryDirectory() as temporary:
    root=Path(temporary)
    esp=root/'esp';control=esp/'EFI'/'DEFENDER';control.mkdir(parents=True)
    (control/'SLOT-A').mkdir();(control/'SLOT-B').mkdir()
    initial=initialize(esp,'A',2)
    check('ESP boot-state initialized with mirrored records',records(esp)[0]['active']==0 and initial['generation']==2)
    check('Cannot silently reinitialize existing boot state',raises(lambda: initialize(esp)))
    # Fake but structurally valid DefenderKernel package used only in offline test.
    payload=b'\x90'*4096
    header=struct.pack('<QIIQQQQIIQ',0x31304E52454B4644,1,64,0x400000, len(payload), 8,
                       0,zlib.crc32(payload),1,0)
    package=root/'candidate.dki';package.write_bytes(header+payload)
    check('DKI kernel package CRC and header verified',verify_dki(package)['image_bytes']==len(payload))
    mutated=bytearray(package.read_bytes());mutated[-1]^=1
    broken=root/'bad.dki';broken.write_bytes(mutated)
    check('DKI tampering refused',raises(lambda: verify_dki(broken)))
    _,Private,Public=signing_keys()
    from cryptography.hazmat.primitives import serialization
    private=Private.generate()
    private_file=root/'signer.pem';private_file.write_bytes(private.private_bytes(
        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    trusted=root/'trusted.pem';trusted.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    store=root/'snapshots'
    candidate=snapshot(store,package,'test signed kernel',private_file)
    staged=stage(esp,store,candidate['snapshot_id'],trusted)
    check('Authenticated kernel staged to inactive B',staged['staged_slot']=='B' and
          (control/'SLOT-B'/'DefenderKernel.dki').read_bytes()==package.read_bytes() and
          records(esp)[0]['pending']==1)
    check('Confirmation requires an actual boot and external approval',raises(lambda: confirm(esp,True)) and
          raises(lambda: confirm(esp,False)))
    first=emulate_preboot(esp)
    check('Pending B attempt 1 recorded',first['slot']=='B' and first['state']['attempts']==1)
    check('Cannot confirm without explicit health attestation',raises(lambda: confirm(esp,False)))
    confirmed=confirm(esp,True)
    check('Independently confirmed B becomes last-good',confirmed['last_good']==1 and
          confirmed['pending']==0)
    # For second staging, last-good=B, pending A.
    staged2=stage(esp,store,candidate['snapshot_id'],trusted)
    check('Second stage chooses inactive A',staged2['staged_slot']=='A')
    steps=[emulate_preboot(esp) for _ in range(3)]
    check('Repeated failures return to B after two attempts',
          [s['slot'] for s in steps]==['A','A','B'] and records(esp)[0]['pending']==0)
    # Corrupt the latest mirror; older authenticated-by-checksum record is chosen.
    state,latest=records(esp)
    newest=control/f'BOOTSTATE.{latest}'
    content=bytearray(newest.read_bytes());content[-1]^=0xA4;newest.write_bytes(content)
    check('Torn boot-state copy rejected; previous mirror recovered',records(esp)[1]!=latest)
    check('Boot-state checksum fails closed',raises(lambda: decode(bytes(content))))
    # Offline FAT32 checks
    image=root/'volume.img';make_fat(image)
    checker=Fat32Scrubber(image)
    try:diagnostics=checker.inspect()
    finally:checker.close()
    check('Real FAT32 geometry and cluster enumeration',diagnostics['ok'] and
          diagnostics['geometry']['clusters']==65526 and diagnostics['entries']==1)
    check('FAT root and file clusters referenced',diagnostics['allocated_reachable']==2 and
          diagnostics['free_clusters']==65524)
    check('Consistent FSInfo hints verified',diagnostics['fsinfo']['free_count_hint']==65524)
    with image.open('r+b') as stream:
        stream.seek(512+488);stream.write((123).to_bytes(4,'little'))
    original=hash_file(image)[0]
    repaired=root/'repaired.img';after=repair_fsinfo_copy(image,repaired)
    check('FSInfo repair creates independently validated copy',after['validation']['ok'] and
          after['validation']['fsinfo']['free_count_hint']==65524)
    check('FSInfo repair leaves source byte-for-byte unchanged',hash_file(image)[0]==original)
    check('Repair never overwrites an existing target',raises(lambda: repair_fsinfo_copy(image,repaired)))
    # FAT corruption: edits only one FAT copy, validator blocks.
    with image.open('r+b') as stream:
        stream.seek(32*512+3*4);stream.write((2).to_bytes(4,'little'))
    checker=Fat32Scrubber(image)
    try:bad=checker.inspect()
    finally:checker.close()
    check('Mismatched FAT mirror detected',not bad['ok'] and any('FAT copy' in e for e in bad['errors']))
    check('Structurally damaged volume cannot be auto-repaired',
          raises(lambda: repair_fsinfo_copy(image,root/'nope.img')))

print(f'{sum(checks.values())}/{len(checks)} passed')
if not all(checks.values()):sys.exit(1)
