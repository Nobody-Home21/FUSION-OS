#!/usr/bin/env python3
"""Real host-side file/SQLite tests, not guest kernel/boot certification."""
from pathlib import Path
import os
import hashlib
import tempfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from defender_durable_transfers import TransferService, InterruptedForTest

checks={}
def check(key, predicate):
    checks[key]=bool(predicate)
    print(('PASS' if checks[key] else 'FAIL')+': '+key)

def write(path, content):
    path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(content)

with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp); root=tmp/'root'; root.mkdir(); database=tmp/'journal.db'
    (root/'input').mkdir(); (root/'output').mkdir()
    s=TransferService(root,database)
    data=os.urandom(3*1024*1024+27)
    write(root/'input'/'alpha.bin',data)
    jid=s.submit('input/alpha.bin','output')
    try: s.run(jid,crash_after_bytes=CHUNK if False else 512*1024)
    except InterruptedForTest: pass
    check('durable_bytes_checkpointed_before_crash',s.get(jid)['bytes_done']>=512*1024)
    s.close()
    s=TransferService(root,database)
    check('interrupted_job_requeued',[x['id'] for x in s.recover()]==[jid] and s.get(jid)['state']=='queued')
    result=s.run(jid)
    check('resume_completes_hash_matched_copy',result['state']=='completed' and (root/'output'/'alpha.bin').read_bytes()==data)
    check('source_unchanged_after_copy',(root/'input'/'alpha.bin').read_bytes()==data)
    write(root/'input'/'empty.dat',b'')
    empty=s.submit('input/empty.dat','output')
    check('zero_byte_transfer',s.run(empty)['state']=='completed' and (root/'output'/'empty.dat').stat().st_size==0)
    check('committed_copy_has_verified_sha256',s.get(jid)['digest']==hashlib.sha256(data).hexdigest())
    check('completed_copy_undo',s.undo(jid)['state']=='undone' and not (root/'output'/'alpha.bin').exists())
    # copy collision: fail, skip and keep both; no overwrite allowed
    write(root/'output'/'alpha.bin',b'preexisting-user-data')
    fail=s.submit('input/alpha.bin','output',policy='fail')
    check('collision_fail_does_not_overwrite',s.run(fail)['state']=='failed' and (root/'output'/'alpha.bin').read_bytes()==b'preexisting-user-data')
    skip=s.submit('input/alpha.bin','output',policy='skip')
    check('collision_skip_preserves_content',s.run(skip)['state']=='skipped' and (root/'output'/'alpha.bin').read_bytes()==b'preexisting-user-data')
    other=s.submit('input/alpha.bin','output',policy='keep-both')
    check('keep_both_preserves_existing',s.run(other)['state']=='completed' and (root/'output'/'alpha.bin').read_bytes()==b'preexisting-user-data' and (root/'output'/'alpha.bin (1)').read_bytes()==data)
    # changed source before execution refuses copy
    mutated=s.submit('input/alpha.bin','output',policy='keep-both')
    write(root/'input'/'alpha.bin',b'new data')
    check('changed_source_rejected',s.run(mutated)['state']=='failed')
    # altered staged prefix fails rather than resuming untrusted/corrupted data
    write(root/'input'/'beta.bin',os.urandom(1024*1024+128))
    tampered=s.submit('input/beta.bin','output')
    try: s.run(tampered,crash_after_bytes=262144)
    except InterruptedForTest: pass
    write(root/'output'/s.stage_name(s.get(tampered)),b'X'*s.get(tampered)['bytes_done'])
    s.recover()
    check('tampered_stage_rejected',s.run(tampered)['state']=='failed')
    s.control(tampered,'retry')
    check('retry_revalidates_stage_and_fails_closed',s.run(tampered)['state']=='failed')
    # move and undo back to original location, with digest verification
    write(root/'input'/'gamma.bin',b'old gamma'*1000)
    moved=s.submit('input/gamma.bin','output',kind='move')
    check('move_verified_and_source_removed',s.run(moved)['state']=='completed' and not (root/'input'/'gamma.bin').exists() and (root/'output'/'gamma.bin').exists())
    check('move_undo_restores_original',s.undo(moved)['state']=='undone' and (root/'input'/'gamma.bin').read_bytes()==b'old gamma'*1000 and not (root/'output'/'gamma.bin').exists())
    # unsigned manual edit after successful copy must never be undone
    fresh=s.submit('input/gamma.bin','output')
    check('second_copy_succeeds',s.run(fresh)['state']=='completed')
    (root/'output'/'gamma.bin').write_bytes(b'tampered content')
    try: s.undo(fresh); safe=False
    except ValueError: safe=True
    check('undo_refuses_modified_output',safe and (root/'output'/'gamma.bin').read_bytes()==b'tampered content')
    # malicious symlink parents and traversal fail without following outside root
    (root/'escape').symlink_to(tmp,target_is_directory=True)
    try: s.submit('input/gamma.bin','escape'); blocked=False
    except OSError: blocked=True
    check('destination_symlink_escape_blocked',blocked)
    (root/'input'/'alias').symlink_to(root/'input'/'gamma.bin')
    try: s.submit('input/alias','output'); blocked=False
    except OSError: blocked=True
    check('source_symlink_refused',blocked)
    for val in ('../outside','input/../alpha.bin','/etc/passwd','foo//bar','foo\\bar'):
        try: s.submit(val,'output'); blocked=False
        except (ValueError,OSError): blocked=True
        check('invalid_path_'+val.replace('/','_').replace('\\','_'),blocked)
    # No auto-deletion of staged data in ambiguous commit recovery.
    write(root/'input'/'epsilon.bin',b'epsilon')
    uncertain=s.submit('input/epsilon.bin','output')
    s.set_state(uncertain,'committing',target_name='epsilon.bin',digest=hashlib.sha256(b'epsilon').hexdigest())
    check('uncertain_commit_review_not_assumed',s.recover()[0]['state']=='manual-review' and (root/'input'/'epsilon.bin').exists())
    # A linked stage/final pair following publish can be recovered by inode identity.
    write(root/'input'/'zeta.bin',b'zeta')
    interrupted=s.submit('input/zeta.bin','output')
    staging=root/'output'/s.stage_name(s.get(interrupted)); write(staging,b'zeta')
    os.link(staging,root/'output'/'zeta.bin')
    s.set_state(interrupted,'committing',target_name='zeta.bin',digest=hashlib.sha256(b'zeta').hexdigest())
    check('publish_recovery_matches_exact_inode',s.recover()[0]['state']=='completed')
    s.close()

print('Host durable transfer checks:',sum(checks.values()),'/',len(checks))
if not all(checks.values()): sys.exit(1)
