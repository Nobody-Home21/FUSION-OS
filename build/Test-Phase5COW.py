#!/usr/bin/env python3
"""Host functional COW image and protocol tests (NOT real in-guest power loss)."""
import importlib.util
import hashlib
import os
from pathlib import Path
import tempfile

p = Path(__file__).resolve().parents[1] / 'tools/defender_cow_snapshot.py'
spec = importlib.util.spec_from_file_location('cow', p)
cow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cow)
checks = 0

def check(ok, message):
    global checks
    assert ok, message
    checks += 1

with tempfile.TemporaryDirectory(prefix='defender-cow-') as temp:
    base=Path(temp)
    original=b''.join(hashlib.sha256(f'block-{i}'.encode()).digest()*16 for i in range(32))
    for point in [None,'sentinel','data','header','source']:
        src=base/f'source-{point}.img'
        backing=base/f'backing-{point}.img'
        out=base/f'original-{point}.img'
        src.write_bytes(original)
        cow.initialize(src,backing,0xabcdef,0x123456)
        check(cow.inspect(src,backing,0xabcdef,0x123456)['captured_sectors']==0,'fresh store')
        failed=False
        try:
            cow.snapshot_write(src,backing,0xabcdef,0x123456,7,b'Z'*512,point)
        except RuntimeError:
            failed=True
        check(failed==(point is not None),'expected fault injection')
        inspect=cow.inspect(src,backing,0xabcdef,0x123456)
        check(inspect['digest_verified'],'snapshot records verified')
        check(inspect['captured_sectors']==(0 if point in ('sentinel','data') else 1), 'commit order')
        cow.materialize(src,backing,out,0xabcdef,0x123456)
        check(out.read_bytes()==original,'recovered exact pre-write snapshot')
        if point in (None,'source'):
            cow.snapshot_write(src,backing,0xabcdef,0x123456,7,b'Q'*512)
            check(cow.inspect(src,backing,0xabcdef,0x123456)['captured_sectors']==1,
                  'multiple writes to same sector capture original once')
            out2=base/f'updated-{point}.img'
            cow.materialize(src,backing,out2,0xabcdef,0x123456)
            check(out2.read_bytes()==original,'stable point in time')
    src=base/'source-None.img';backing=base/'backing-None.img'
    try: cow.inspect(src,backing,0xabcdef,999)
    except ValueError: check(True,'wrong backing device identity refused')
    else: raise AssertionError('wrong device identity accepted')
    with backing.open('r+b') as f:
        f.seek(2*512+14);f.write(b'\xff')
    try: cow.inspect(src,backing,0xabcdef,0x123456)
    except ValueError: check(True,'tampered captured sector rejected')
    else: raise AssertionError('tampered sector accepted')
    try: cow.initialize(src,backing,1,2)
    except FileExistsError: check(True,'existing backing never clobbered')
    else: raise AssertionError('clobbered existing backing')
    bad=base/'symlink.img';bad.symlink_to(src)
    try: cow.disk(bad,True)
    except OSError: check(True,'symlink image blocked')
    else: raise AssertionError('symlink accepted')
    try: cow.initialize(src,src,1,2)
    except FileExistsError: check(True,'source used as backing not overwritten')
    else: raise AssertionError('backing is source accepted')
print(f'PASS: {checks} COW image checks')
