#!/usr/bin/env python3
"""Policy-gated authenticated *offline host* DefenderOS .dapp installer.

The policy is a local administrator-controlled allow-list; it is not itself
trusted when obtained from the same untrusted bundle. This does not enforce
capabilities at runtime inside DefenderOS or execute apps.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from defender_app_sdk import install, verify_bundle, CAPABILITIES, validate_id, normalized_path
from defender_recovery import signing_keys, sync_dir


def checked_policy(path: Path) -> dict:
    if path.is_symlink():
        raise ValueError('Policy symlink refused')
    s = path.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_size > 1024*1024 or s.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
        raise ValueError('Policy must be a bounded, non-group/world-writable regular file')
    p = json.loads(path.read_text('utf-8'))
    if not isinstance(p, dict) or set(p) != {'schema','publishers'} or p['schema'] != 1:
        raise ValueError('Invalid policy schema')
    if not isinstance(p['publishers'], list) or len(p['publishers']) > 100:
        raise ValueError('Invalid publisher entries')
    fingerprints=set()
    for publisher in p['publishers']:
        if not isinstance(publisher, dict) or set(publisher) != {'key_id','apps'}:
            raise ValueError('Invalid publisher policy entry')
        ident=publisher['key_id']
        if not isinstance(ident,str) or len(ident)!=64 or any(c not in '0123456789abcdef' for c in ident):
            raise ValueError('Invalid publisher key fingerprint')
        if ident in fingerprints:
            raise ValueError('Duplicate publisher policy')
        fingerprints.add(ident)
        apps=publisher['apps']
        if not isinstance(apps,dict) or len(apps)>256:
            raise ValueError('Invalid app allow-list')
        for app_id, grants in apps.items():
            validate_id(app_id)
            if not isinstance(grants,list) or len(grants)>len(CAPABILITIES) or len(grants)!=len(set(grants)) or \
                    any(c not in CAPABILITIES for c in grants):
                raise ValueError('Invalid capability allow-list')
    return p


def trusted_key_id(path: Path) -> str:
    serialization, _, Ed25519PublicKey=signing_keys()
    key=serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key,Ed25519PublicKey):
        raise ValueError('Trusted publisher key must use Ed25519')
    return hashlib.sha256(key.public_bytes(serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).hexdigest()


def check_grant(policy: dict, manifest: dict, key_id: str) -> list[str]:
    for publisher in policy['publishers']:
        if publisher['key_id']!=key_id:
            continue
        if manifest['id'] not in publisher['apps']:
            raise PermissionError('Publisher key not allowed to install this app ID')
        grants=set(publisher['apps'][manifest['id']])
        requested=set(manifest['requested_capabilities'])
        if not requested.issubset(grants):
            raise PermissionError('Requested capabilities exceed admin-approved install policy')
        return sorted(grants)
    raise PermissionError('Untrusted publisher key (not pinned by local admin policy)')


def audit(path: Path, event: dict) -> None:
    if path.is_symlink() or not path.parent.is_dir():
        raise ValueError('Audit log cannot be symlinked')
    flags=os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_CLOEXEC|os.O_NOFOLLOW
    fd=os.open(path,flags,0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Audit target must be a regular file')
        data=(json.dumps(event,sort_keys=True,separators=(',',':'))+'\n').encode()
        if os.write(fd,data)!=len(data):
            raise OSError('Audit append short write')
        os.fsync(fd)
    finally:
        os.close(fd)


def managed_install(bundle: Path, trusted_key: Path, policy_path: Path, install_root: Path,
                    audit_path: Path, replace=False, dry_run=False) -> dict:
    policy=checked_policy(policy_path)
    key_id=trusted_key_id(trusted_key)
    if not install_root.is_dir() or install_root.is_symlink():
        raise ValueError('Expected offline app destination directory')
    if bundle.is_symlink() or not bundle.is_file():
        raise ValueError('Bundle must be a regular file')
    # Copy once to a private staging location to prevent a bundle swap between
    # policy evaluation and the SDK's independent install-time signature check.
    with tempfile.TemporaryDirectory(prefix='dapp-auth-',dir=install_root) as temp:
        staged=Path(temp)/'verified.dapp'
        with bundle.open('rb') as src, staged.open('xb') as dst:
            shutil.copyfileobj(src,dst,length=1024*1024)
            dst.flush();os.fsync(dst.fileno())
        manifest=verify_bundle(staged,trusted_key)
        grants=check_grant(policy,manifest,key_id)
        digest=hashlib.sha256(staged.read_bytes()).hexdigest()
        info=dict(id=manifest['id'],version=manifest['version'],publisher=key_id,
                  sha256=digest,requested_capabilities=manifest['requested_capabilities'],
                  allowed_capabilities=grants,policy_approved=True,
                  guest_runtime_capability_enforcement=False)
        if not dry_run:
            result=install(staged,trusted_key,install_root,replace)
            info['path']=result['path']
        info['status']='offline install completed' if not dry_run else 'policy approved; dry-run only'
        audit(audit_path,dict(info,utc=datetime.now(timezone.utc).isoformat()))
        return info


def main() -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('bundle',type=Path)
    p.add_argument('--trusted-key',type=Path,required=True)
    p.add_argument('--policy',type=Path,required=True)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--audit',type=Path,required=True)
    p.add_argument('--replace',action='store_true')
    p.add_argument('--dry-run',action='store_true')
    a=p.parse_args()
    try:
        result=managed_install(a.bundle,a.trusted_key,a.policy,a.root,a.audit,a.replace,a.dry_run)
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0
    except Exception as exc:
        print(f'ERROR: {exc}',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
