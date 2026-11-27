#!/usr/bin/env python3
"""Functional offline, no-overwrite, crash-recovery directory transaction tests."""
from pathlib import Path
import os
import sqlite3
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from defender_tree_transactions import TreeTransactions, no_replace, directory_at, safe_parts
checks={}
def check(name,result):
    checks[name]=bool(result)
    print(('PASS' if result else 'FAIL')+': '+name)
def refuses(fn):
    try: fn();return False
    except (OSError,ValueError):return True

with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp); root=tmp/'tree';root.mkdir();(root/'input').mkdir();(root/'output').mkdir()
    (root/'input'/'nested').mkdir();(root/'input'/'nested'/'empty').mkdir()
    data=os.urandom(1536*1024+127)
    (root/'input'/'nested'/'large.bin').write_bytes(data)
    (root/'input'/'unicode-🙂.txt').write_text('Unicode names are preserved',encoding='utf8')
    for i in range(260):
        (root/'input'/'nested'/f'item-{i:04d}.dat').write_bytes(bytes([i%256])*19)
    db=tmp/'tree.sqlite'
    service=TreeTransactions(root,db)
    id1=service.submit('input','output')
    check('Complete inventory beyond 256 entries',service.get(id1)['total']==264)
    check('Full directory copy stages and atomically publishes',service.run(id1)['state']=='completed')
    check('Deep binary file copied byte-exactly',(root/'output'/'input'/'nested'/'large.bin').read_bytes()==data)
    check('Empty directories preserved',(root/'output'/'input'/'nested'/'empty').is_dir())
    check('Unicode names preserved',(root/'output'/'input'/'unicode-🙂.txt').is_file())
    check('Source remains unchanged after copy',(root/'input'/'nested'/'large.bin').read_bytes()==data)
    check('Journal records all file completions',service.get(id1)['done']==262)
    check('Completed copy can be undone',service.undo(id1)['state']=='undone' and not (root/'output'/'input').exists())
    check('Undo preserves archived destination',(root/'output'/('.defender-undo-'+id1)/'nested'/'large.bin').read_bytes()==data)
    # Collisions should not overwrite existing user files/directories.
    (root/'output'/'input').mkdir();(root/'output'/'input'/'KEEP.txt').write_text('KEEP!')
    failed=service.submit('input','output')
    check('No-overwrite collision fails',service.run(failed)['state']=='manual-review' and
          (root/'output'/'input'/'KEEP.txt').read_text()=='KEEP!')
    skipped=service.submit('input','output',collision='skip')
    check('Skip collision preserves previous data',service.run(skipped)['state']=='skipped' and
          (root/'output'/'input'/'KEEP.txt').read_text()=='KEEP!')
    both=service.submit('input','output',collision='keep-both')
    check('Keep-both avoids existing target',service.run(both)['state']=='completed' and
          (root/'output'/service.get(both)['target']/'nested'/'large.bin').read_bytes()==data)
    # Restart before run.
    waiting=service.submit('input','output',collision='keep-both')
    check('Pause jobs before start',service.control(waiting,'pause')['state']=='paused')
    check('Resume jobs explicitly',service.control(waiting,'resume')['state']=='queued')
    check('Cancel queued jobs',service.control(waiting,'cancel')['state']=='canceled')
    check('Explicit retry of canceled jobs',service.control(waiting,'retry')['state']=='queued')
    check('Resumed copy completes',service.run(waiting)['state']=='completed')
    # Interrupted partial file restart: service sees the in-progress temp file.
    partial=service.submit('input','output',collision='keep-both')
    partjob=service.get(partial)
    stage=root/'output'/partjob['stage']
    (stage/'nested').mkdir(parents=True)
    (stage/'nested'/'.defender-part-large.bin').write_bytes(data[:300000])
    service.state(partial,'running')
    service.close()
    service=TreeTransactions(root,db)
    rec=service.recover()
    check('Interrupted directory stage requeued',any(x['id']==partial and x['state']=='queued' for x in rec))
    check('Interrupted regular-file prefix resumed',service.run(partial)['state']=='completed' and
          (root/'output'/service.get(partial)['target']/'nested'/'large.bin').read_bytes()==data)
    # Stage corruption must be rejected instead of publishing incomplete/corrupt data.
    damaged=service.submit('input','output',collision='keep-both')
    j=service.get(damaged);target=root/'output'/j['stage']
    (target/'nested').mkdir(parents=True)
    (target/'nested'/'.defender-part-large.bin').write_bytes(b'BAD DATA!')
    check('Tampered partial prefix rejected',service.run(damaged)['state']=='failed')
    # Mutation after source inventory causes failure.
    edit=service.submit('input','output',collision='keep-both')
    (root/'input'/'nested'/'extra.txt').write_text('mutation')
    check('New source entry prevents stale publication',service.run(edit)['state']=='failed')
    (root/'input'/'nested'/'extra.txt').unlink()
    # Publish succeeded but SQLite completion interrupted: verify and finish automatically.
    pending=service.submit('input','output',collision='keep-both')
    pendingjob=service.get(pending)
    service._stage_tree(pendingjob)
    service.state(pending,'committing')
    with directory_at(service.fd,safe_parts(pendingjob['destination'],directory=True)) as dfd:
        no_replace(dfd,pendingjob['stage'],dfd,pendingjob['target'])
        os.fsync(dfd)
    recovered=service.recover()
    check('Published directory reconciled after simulated crash',
          any(x['id']==pending and x['state']=='completed' for x in recovered))
    # Filesystem/move-style archive supports reversible operations.
    (root/'move-source').mkdir();(root/'move-source'/'only.bin').write_bytes(b'MOVE'*1024)
    moved=service.submit('move-source','output',kind='move',collision='fail')
    check('Move archives original instead of deleting',service.run(moved)['state']=='completed' and
          not (root/'move-source').exists() and
          (root/service.get(moved)['archive']/'only.bin').exists())
    check('Move undo restores original',service.undo(moved)['state']=='undone' and
          (root/'move-source'/'only.bin').read_bytes()==b'MOVE'*1024)
    # Tampered destination must never be renamed into undo.
    (root/'untouched').mkdir();(root/'untouched'/'a.bin').write_bytes(b'OLD')
    tamper=service.submit('untouched','output')
    service.run(tamper);(root/'output'/'untouched'/'a.bin').write_bytes(b'NEW')
    check('Modified final destination blocks undo',refuses(lambda: service.undo(tamper)) and
          (root/'output'/'untouched'/'a.bin').read_bytes()==b'NEW')
    # Unsupported filesystem entities refused at planning phase.
    (root/'untouched'/'link').symlink_to(tmp/'outside')
    check('Symlink inside source refused',refuses(lambda: service.submit('untouched','output')))
    check('Traversal refused',refuses(lambda: service.submit('../etc','output')))
    check('Recursive self-copy refused',refuses(lambda: service.submit('input','input/nested')))
    check('Managed destination symlink refused',
          (root/'outlink').symlink_to(tmp, target_is_directory=True) is None and
          refuses(lambda: service.submit('input','outlink')))
    service.close()
print(f'{sum(checks.values())}/{len(checks)} passed')
if not all(checks.values()):sys.exit(1)
