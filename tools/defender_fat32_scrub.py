#!/usr/bin/env python3
"""Offline read-only FAT32 consistency scrub and conservative FSInfo repair.

Reads raw regular disk/partition IMAGE, not a mounted block device. The only
repair is to recalculate FSInfo free-cluster hints IN A NEW COPY after proving
both FAT copies agree and no cluster-chain problems were found. This is NOT a
full FAT fsck, bad-block recovery, disk snapshot driver, or in-kernel repair.
"""
from __future__ import annotations
import argparse
import json
import mmap
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tempfile
from defender_recovery import hash_file, sync_dir

MAX_DEPTH=64
MAX_DIRECTORY_ENTRIES=2_000_000
MAX_ISSUES=200


def u16(buf,at):return struct.unpack_from('<H',buf,at)[0]
def u32(buf,at):return struct.unpack_from('<I',buf,at)[0]


class Fat32Scrubber:
    def __init__(self,image:Path):
        if image.is_symlink() or not image.is_file() or not stat.S_ISREG(image.stat().st_mode):
            raise ValueError('Source must be a regular stopped offline image')
        self.image=image
        self.stream=image.open('rb')
        self.raw=mmap.mmap(self.stream.fileno(),0,access=mmap.ACCESS_READ)
        self.errors=[];self.warnings=[];self.visited={};self.total_entries=0
        self.geometry=self.parse_geometry()
        self.cluster_count=self.geometry['clusters']
        self.fat_start=self.geometry['reserved']*self.geometry['sector_bytes']
        self.fat_bytes=self.geometry['fat_sectors']*self.geometry['sector_bytes']
        self.data_start=(self.geometry['reserved']+self.geometry['fats']*self.geometry['fat_sectors'])*self.geometry['sector_bytes']

    def close(self):
        self.raw.close();self.stream.close()

    def parse_geometry(self)->dict:
        b=self.raw
        if len(b)<512 or b[510:512]!=b'\x55\xaa':
            raise ValueError('Invalid FAT boot-sector signature')
        sector=u16(b,11);spc=b[13];reserved=u16(b,14);fats=b[16]
        if sector not in (512,1024,2048,4096) or not spc or spc>128 or spc&(spc-1) or \
           reserved<2 or fats not in (1,2) or u16(b,17) or u16(b,22) or b[66] not in (0,0x28,0x29):
            raise ValueError('Invalid FAT32 BPB geometry')
        sectors=u32(b,32) or u16(b,19)
        fat_secs=u32(b,36)
        fsinfo=u16(b,48)
        backup=u16(b,50)
        if not sectors or not fat_secs or reserved+fats*fat_secs>=sectors or \
           sector*sectors>len(b) or fat_secs*sector<8:
            raise ValueError('FAT32 volume size exceeds image or has invalid FAT')
        data_secs=sectors-reserved-fats*fat_secs
        count=data_secs//spc
        # FAT32 is identified by at least 65525 clusters, not just a FAT32 label.
        if count<65525 or count>0x0FFFFFEE or fat_secs*sector//4 < count+2:
            raise ValueError('Unsupported FAT32 cluster count/FAT capacity')
        root=u32(b,44)
        if root<2 or root>=count+2 or not 0<fsinfo<reserved or (backup and backup>=reserved):
            raise ValueError('Invalid root cluster or FSInfo/backup geometry')
        return dict(sector_bytes=sector,sectors_per_cluster=spc,reserved=reserved,
                    fats=fats,fat_sectors=fat_secs,total_sectors=sectors,clusters=count,
                    root_cluster=root,fsinfo_sector=fsinfo,backup_boot_sector=backup)

    def issue(self,message,warning=False):
        collection=self.warnings if warning else self.errors
        if len(collection)<MAX_ISSUES:collection.append(message)

    def fat(self,cluster):
        if cluster<0 or cluster>=self.cluster_count+2:raise ValueError('FAT cluster outside volume')
        return u32(self.raw,self.fat_start+4*cluster)&0x0fffffff

    def cluster_offset(self,cluster):
        if cluster<2 or cluster>=self.cluster_count+2:raise ValueError('Invalid directory cluster')
        return self.data_start+(cluster-2)*self.geometry['sectors_per_cluster']*self.geometry['sector_bytes']

    def walk_chain(self,start,owner,required=0):
        chain=[];seen=set();current=start
        if start==0:
            if required:self.issue(f'{owner}: missing first cluster')
            return chain
        while True:
            if current<2 or current>=self.cluster_count+2:
                self.issue(f'{owner}: invalid cluster {current}');break
            if current in seen:
                self.issue(f'{owner}: FAT cycle at {current}');break
            if current in self.visited:
                self.issue(f'{owner}: cross-linked cluster {current} also in {self.visited[current]}');break
            seen.add(current);self.visited[current]=owner
            chain.append(current)
            if len(chain)>self.cluster_count:
                self.issue(f'{owner}: chain exceeds volume');break
            following=self.fat(current)
            if 0x0ffffff8<=following<=0x0fffffff:break
            if following in (0,1,0x0ffffff7) or 0x0ffffff0<=following<0x0ffffff8:
                self.issue(f'{owner}: truncated/bad FAT chain at {current}');break
            current=following
        if len(chain)<required:self.issue(f'{owner}: chain shorter than file size')
        return chain

    def scan_directory(self,start,path,depth=0):
        if depth>MAX_DEPTH:
            self.issue(f'{path}: maximum directory recursion exceeded');return
        chain=self.walk_chain(start,path,1)
        cbytes=self.geometry['sector_bytes']*self.geometry['sectors_per_cluster']
        for cluster in chain:
            offset=self.cluster_offset(cluster)
            for pos in range(offset,offset+cbytes,32):
                item=self.raw[pos:pos+32]
                if item[0]==0:return
                if item[0]==0xE5 or item[11]==0x0f or item[11]&0x08:continue
                self.total_entries+=1
                if self.total_entries>MAX_DIRECTORY_ENTRIES:
                    self.issue('Directory entry budget exceeded');return
                base=item[0:8].decode('latin-1').rstrip(' ')
                suffix=item[8:11].decode('latin-1').rstrip(' ')
                name=base+('.'+suffix if suffix else '')
                if name in ('.','..'):continue
                child=f'{path}/{name}'
                first=(u16(item,20)<<16)|u16(item,26)
                size=u32(item,28)
                if item[11]&0x10:
                    if first==0:self.issue(child+': directory without first cluster')
                    else:self.scan_directory(first,child,depth+1)
                else:
                    needed=(size+cbytes-1)//cbytes
                    self.walk_chain(first,child,needed)

    def fat_copies(self):
        start=self.fat_start
        for index in range(1,self.geometry['fats']):
            other=start+index*self.fat_bytes
            if self.raw[start:start+self.fat_bytes]!=self.raw[other:other+self.fat_bytes]:
                self.issue(f'FAT copy {index} disagrees with FAT copy 0')

    def fsinfo(self):
        sector=self.geometry['fsinfo_sector']*self.geometry['sector_bytes']
        value=self.raw[sector:sector+512]
        valid=u32(value,0)==0x41615252 and u32(value,484)==0x61417272 and u32(value,508)==0xaa550000
        return dict(valid=valid,free_count_hint=u32(value,488),next_free_hint=u32(value,492),offset=sector)

    def inspect(self):
        self.fat_copies()
        self.scan_directory(self.geometry['root_cluster'],'ROOT')
        free=0;orphans=0;bad=0;first_free=0xffffffff
        for cluster in range(2,self.cluster_count+2):
            value=self.fat(cluster)
            if value==0:
                free+=1
                if first_free==0xffffffff:first_free=cluster
            elif value==0x0ffffff7:bad+=1
            elif cluster not in self.visited and value>=2:
                orphans+=1
        if orphans:self.issue(f'{orphans} unreferenced allocated clusters detected (no automatic repair)')
        info=self.fsinfo()
        if not info['valid']:
            self.issue('FSInfo signature invalid',True)
        elif info['free_count_hint']!=0xffffffff and info['free_count_hint']!=free:
            self.issue('FSInfo free-cluster count differs from FAT',True)
        if info['valid'] and info['next_free_hint'] not in (0xffffffff,first_free) and \
            (info['next_free_hint']<2 or info['next_free_hint']>=self.cluster_count+2 or
             self.fat(info['next_free_hint'])!=0):
            self.issue('FSInfo next-free hint points to an allocated/out-of-range cluster',True)
        return dict(ok=not self.errors,geometry=self.geometry,errors=self.errors,warnings=self.warnings,
                    allocated_reachable=len(self.visited),free_clusters=free,bad_clusters=bad,
                    orphan_clusters=orphans,entries=self.total_entries,fsinfo=info,
                    calculated_next_free=first_free)


def repair_fsinfo_copy(source:Path,destination:Path)->dict:
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise ValueError('Repair requires a NEW output image in an existing directory')
    scanner=Fat32Scrubber(source)
    try:
        report=scanner.inspect()
        if not report['ok']:
            raise ValueError('Filesystem contains structural issues; FSInfo-only repair refused')
        offset=report['fsinfo']['offset']
        original_hash,original_size=hash_file(source)
        fd,name=tempfile.mkstemp(prefix='.defender-fat-repair-',dir=destination.parent)
        try:
            with os.fdopen(fd,'w+b') as stream,source.open('rb') as original:
                shutil.copyfileobj(original,stream,1024*1024)
                stream.flush();os.fsync(stream.fileno())
                stream.seek(offset)
                contents=bytearray(stream.read(512))
                struct.pack_into('<I',contents,0,0x41615252)
                struct.pack_into('<I',contents,484,0x61417272)
                struct.pack_into('<I',contents,488,report['free_clusters'])
                struct.pack_into('<I',contents,492,report['calculated_next_free'])
                struct.pack_into('<I',contents,508,0xaa550000)
                stream.seek(offset);stream.write(contents)
                stream.flush();os.fsync(stream.fileno())
            if hash_file(source)!=(original_hash,original_size):
                raise ValueError('Source changed during copy; refusing publication')
            candidate=Fat32Scrubber(Path(name))
            try:
                after=candidate.inspect()
            finally:
                candidate.close()
            if not after['ok'] or not after['fsinfo']['valid'] or \
               after['fsinfo']['free_count_hint']!=after['free_clusters']:
                raise ValueError('Post-repair validation failed')
            os.link(name,destination)
            sync_dir(destination.parent)
            return dict(original_sha256=original_hash,output_sha256=hash_file(destination)[0],
                        output=str(destination),original_unchanged=True,operation='FSInfo hints only',
                        validation=after)
        finally:
            os.unlink(name)
    finally:
        scanner.close()


def main()->int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path)
    p.add_argument('--repair-fsinfo-copy',type=Path,default=None)
    a=p.parse_args()
    try:
        if a.repair_fsinfo_copy is not None:
            result=repair_fsinfo_copy(a.image,a.repair_fsinfo_copy)
        else:
            checker=Fat32Scrubber(a.image)
            try:result=checker.inspect()
            finally:checker.close()
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0 if result.get('ok',True) else 1
    except Exception as error:
        print('ERROR:',error,file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
