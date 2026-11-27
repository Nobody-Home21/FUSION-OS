#!/usr/bin/env python3
from pathlib import Path
import tempfile,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from defender_vm_boot_smoke import smoke

with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)
    required=['READY_DESKTOP','READY_FILES']
    ok=smoke([sys.executable,'-u','-c',
        'import time;print("READY_DE",end="",flush=True);time.sleep(.04);print("SKTOP");print("READY_FILES",flush=True);time.sleep(.4)'],
        required,['PANIC'],3,.1,p/'ok.log',False)
    assert ok['result']=='PASS' and not ok['boot_guard_automatically_approved']
    print('PASS: split markers and stable boot readiness')
    fatal=smoke([sys.executable,'-u','-c',
        'print("READY_DESKTOP"); print("PANIC"); print("READY_FILES",flush=True)'],
        required,['PANIC'],3,.1,p/'fatal.log',False)
    assert fatal['result']=='FAIL' and fatal['forbidden_observed']==['PANIC']
    print('PASS: fatal marker rejects readiness')
    timeout=smoke([sys.executable,'-u','-c','import time;time.sleep(3)'],
        required,['PANIC'],1,.1,p/'timeout.log',False)
    assert timeout['result']=='FAIL' and timeout['timeout']
    print('PASS: unresponsive boot rejected by bounded timeout')
    early=smoke([sys.executable,'-u','-c','print("READY_DESKTOP",flush=True)'],
        required,['PANIC'],8,.1,p/'early.log',False)
    assert early['result']=='FAIL' and early['missing_markers']==['READY_FILES']
    print('PASS: missing service readiness marker rejected')
print('Boot smoke host functional tests: 4/4')
