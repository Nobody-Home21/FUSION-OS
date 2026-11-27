#!/usr/bin/env python3
"""Host-only Ed25519 operator boot-health authorization tests (no TPM/UEFI attestation)."""
from pathlib import Path
import json
import struct
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from defender_ab_efi import (initialize, records, emulate_preboot, prepare_health_ticket,
                             confirm_signed, verify_dki)
from defender_recovery import signing_keys, canonical
from cryptography.hazmat.primitives import serialization

results=[]
def check(name, predicate):
    results.append(bool(predicate))
    print(('PASS' if predicate else 'FAIL') + ': ' + name)
def fails(func):
    try: func();return False
    except (ValueError, OSError, KeyError, TypeError, UnicodeError): return True

with tempfile.TemporaryDirectory() as directory:
    base=Path(directory)
    esp=base/'esp';efi=esp/'EFI'/'DEFENDER';efi.mkdir(parents=True)
    (efi/'SLOT-A').mkdir();(efi/'SLOT-B').mkdir()
    initialize(esp)
    payload=b'\x90'*4096
    header=struct.pack('<QIIQQQQIIQ',0x31304E52454B4644,1,64,0x400000,
                       len(payload),8,0,zlib.crc32(payload),1,0)
    kernel=efi/'SLOT-B'/'DefenderKernel.dki';kernel.write_bytes(header+payload)
    from defender_ab_efi import write_next
    state,chosen=records(esp)
    state.update(active=1,pending=1,attempts=0)
    write_next(esp,state,chosen)
    check('Reject ticket before any real boot attempt', fails(lambda: prepare_health_ticket(
        esp,base/'serial.log',base/'operator.pem','READY',True)))
    emulate_preboot(esp)
    _,Private,_=signing_keys()
    op=Private.generate()
    private=base/'operator.pem';public=base/'trusted.pem';wrong=base/'other.pem'
    private.write_bytes(op.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    public.write_bytes(op.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo))
    other=Private.generate()
    wrong.write_bytes(other.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    evidence=base/'serial.log';evidence.write_bytes(b'BOOTSERVICE START\nBOOT READY\n')
    check('Independent verification mandatory',fails(lambda:prepare_health_ticket(
        esp,evidence,private,'BOOT READY',False)))
    check('Reject missing readiness marker',fails(lambda:prepare_health_ticket(
        esp,evidence,private,'NO SUCH MARKER',True)))
    ticket=prepare_health_ticket(esp,evidence,private,'BOOT READY',True)
    file=base/'health.json';file.write_bytes(canonical(ticket))
    check('Bind ticket to pending B SHA256 and attempt generation',
          ticket['kernel_sha256']==verify_dki(kernel)['package_sha256'] and
          ticket['generation']==records(esp)[0]['generation'] and ticket['attempts']==1)
    check('Reject wrong operator key',fails(lambda:confirm_signed(esp,file,evidence,wrong)))
    tampered=dict(ticket);tampered['attempts']=2
    changed=base/'tampered.json';changed.write_bytes(canonical(tampered))
    check('Reject signed-field tampering',fails(lambda:confirm_signed(esp,changed,evidence,public)))
    evidence.write_bytes(b'BOOT READY\nFOREIGN RUN\n')
    check('Reject serial evidence substitution',fails(lambda:confirm_signed(esp,file,evidence,public)))
    evidence.write_bytes(b'BOOTSERVICE START\nBOOT READY\n')
    # Simulate a later failed/another boot; invalidate first ticket due generation drift.
    emulate_preboot(esp)
    check('Reject replay across boot-state generation',fails(lambda:confirm_signed(esp,file,evidence,public)))
    ticket=prepare_health_ticket(esp,evidence,private,'BOOT READY',True)
    file.write_bytes(canonical(ticket))
    confirmed=confirm_signed(esp,file,evidence,public)
    check('Signed independently verified boot confirms B',
          confirmed['last_good']==1 and confirmed['pending']==0 and
          confirmed['authentication']=='independently signed host evidence')
    check('Ticket cannot be reused after confirmation',fails(lambda:confirm_signed(esp,file,evidence,public)))

print(f'{sum(results)}/{len(results)} passed')
if not all(results):sys.exit(1)
