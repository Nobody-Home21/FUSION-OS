#!/usr/bin/env python3
from __future__ import annotations
import argparse, hashlib, json, shutil, subprocess, tarfile, tempfile, urllib.request
from pathlib import Path

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def safe_extract(archive: Path, destination: Path) -> None:
    destination=destination.resolve()
    with tarfile.open(archive,'r:*') as tf:
        for member in tf.getmembers():
            target=(destination/member.name).resolve()
            if destination not in target.parents and target != destination: raise ValueError(f'unsafe archive member: {member.name}')
            if member.issym() or member.islnk(): raise ValueError(f'links are not accepted: {member.name}')
        tf.extractall(destination)

def main() -> int:
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=Path,required=True); ap.add_argument('--lock-digests',type=Path); ap.add_argument('--allow-unpinned',action='store_true'); a=ap.parse_args()
    root=a.root.resolve(); lock=json.loads((root/'ports/mac-runtime/vendor.lock.json').read_text()); digests={}
    if a.lock_digests and a.lock_digests.exists(): digests=json.loads(a.lock_digests.read_text())
    out=root/'third_party/mac-runtime/src'; cache=root/'third_party/mac-runtime/cache'; out.mkdir(parents=True,exist_ok=True); cache.mkdir(parents=True,exist_ok=True)
    for item in lock['sources']:
        name=item['name']; url=item['url']; expected=digests.get(name,item.get('sha256',''))
        if url.endswith('.git'):
            revision=digests.get(name,item.get('revision',''))
            if not revision or revision.startswith('REQUIRED'):
                if not a.allow_unpinned: raise SystemExit(f'{name}: immutable revision is required')
                revision='HEAD'
            dest=out/f"{name}-{item['version']}"
            if dest.exists(): shutil.rmtree(dest)
            subprocess.run(['git','clone','--filter=blob:none',url,str(dest)],check=True)
            subprocess.run(['git','-C',str(dest),'checkout','--detach',revision],check=True)
            actual=subprocess.check_output(['git','-C',str(dest),'rev-parse','HEAD'],text=True).strip()
            (dest/'.defender-source.json').write_text(json.dumps({'name':name,'revision':actual},indent=2))
            continue
        filename=cache/f'{name}.tar'
        if not filename.exists(): urllib.request.urlretrieve(url,filename)
        actual=sha256(filename)
        if not expected or str(expected).startswith('REQUIRED'):
            if not a.allow_unpinned: raise SystemExit(f'{name}: SHA-256 must be supplied in --lock-digests')
        elif actual.lower()!=str(expected).lower(): raise SystemExit(f'{name}: digest mismatch')
        dest=out/f"{name}-{item['version']}"
        if dest.exists(): shutil.rmtree(dest)
        dest.mkdir(parents=True); safe_extract(filename,dest)
        (dest/'.defender-source.json').write_text(json.dumps({'name':name,'version':item['version'],'sha256':actual,'url':url},indent=2))
    return 0
if __name__=='__main__': raise SystemExit(main())
