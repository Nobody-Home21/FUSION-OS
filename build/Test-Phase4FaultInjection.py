#!/usr/bin/env python3
"""Abrupt subprocess exits at filesystem mutation boundaries; only host testing.
This is NOT simulated AC power loss or guest/hardware certification.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from defender_tree_transactions import TreeTransactions

project=Path(__file__).resolve().parents[1]
checks={}
def check(name,condition):
    checks[name]=bool(condition)
    print(('PASS' if condition else 'FAIL')+': '+name)

def crash(root,db,job,mode):
    script='''
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import defender_tree_transactions as t
real_rename=t.no_replace
real_write=os.pwrite
mode=sys.argv[5]
if mode in ('publish','archive','undo'):
    def patched_rename(oldfd,old,newfd,new):
        result=real_rename(oldfd,old,newfd,new)
        if (mode=='publish' and old.startswith('.defender-stage-')) or \\
           (mode=='archive' and new.startswith('.defender-archived-')) or \\
           (mode=='undo' and old.startswith('.defender-archived-')):
            os.fsync(newfd)
            os._exit(77)
        return result
    t.no_replace=patched_rename
if mode=='stage':
    def patched_write(fd,buffer,offset):
        value=real_write(fd,buffer,offset)
        os._exit(78)
    os.pwrite=patched_write
svc=t.TreeTransactions(Path(sys.argv[2]),Path(sys.argv[3]))
if mode=='undo':svc.undo(sys.argv[4])
else:svc.run(sys.argv[4])
sys.exit(99)
'''
    completed=subprocess.run([sys.executable,'-c',script,str(project/'tools'),str(root),str(db),job,mode],
                             capture_output=True,text=True,timeout=45)
    if completed.returncode not in (77,78):
        print('Unexpected result:',completed.returncode,completed.stderr)
    return completed.returncode

with tempfile.TemporaryDirectory() as work:
    root=Path(work)/'volume';root.mkdir();(root/'from').mkdir();(root/'to').mkdir()
    db=Path(work)/'work.sqlite'
    (root/'from'/'large').write_bytes(os.urandom(2_200_000))
    (root/'from'/'nested').mkdir();(root/'from'/'nested'/'hello').write_bytes(b'HELLO')
    svc=TreeTransactions(root,db)
    job=svc.submit('from','to')
    check('Abrupt exit during partial write',crash(root,db,job,'stage')==78)
    svc.close();svc=TreeTransactions(root,db)
    check('Restart recovers partial write for resumable staging',any(s['id']==job and s['state']=='queued' for s in svc.recover()))
    check('Resumed copy verifies full file',svc.run(job)['state']=='completed' and
          (root/'to'/'from'/'large').read_bytes()==(root/'from'/'large').read_bytes())
    undone=svc.undo(job)
    check('Undo after recovered copy retains recoverable data',undone['state']=='undone' and
          (root/'to'/('.defender-undo-'+job)/'large').is_file())
    job2=svc.submit('from','to')
    check('Abrupt exit immediately after atomic directory publish',crash(root,db,job2,'publish')==77)
    svc.close();svc=TreeTransactions(root,db)
    check('Recovery verifies published directory',any(s['id']==job2 and s['state']=='completed' for s in svc.recover()) and
          (root/'to'/'from'/'nested'/'hello').read_bytes()==b'HELLO')
    (root/'movable').mkdir();(root/'movable'/'p').write_bytes(b'M')
    job3=svc.submit('movable','to',kind='move')
    check('Abrupt exit after archiving original during move',crash(root,db,job3,'archive')==77)
    svc.close();svc=TreeTransactions(root,db)
    check('Recovery recognizes both verified move and archived original',
          any(s['id']==job3 and s['state']=='completed' for s in svc.recover()) and
          (root/'to'/'movable'/'p').read_bytes()==b'M' and not (root/'movable').exists())
    check('Abrupt exit midway through two-rename undo',crash(root,db,job3,'undo')==77)
    svc.close();svc=TreeTransactions(root,db)
    check('Two-rename interrupted undo refuses unsafe automatic replay',
          any(s['id']==job3 and s['state']=='manual-review' for s in svc.recover()) and
          (root/'movable'/'p').read_bytes()==b'M' and
          (root/'to'/'movable'/'p').read_bytes()==b'M')
    svc.close()
print(f'{sum(checks.values())}/{len(checks)} passed')
if not all(checks.values()):sys.exit(1)
