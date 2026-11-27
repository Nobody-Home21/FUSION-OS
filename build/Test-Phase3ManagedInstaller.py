#!/usr/bin/env python3
"""Real Ed25519 publisher-policy offline integration tests."""
from pathlib import Path
import json,hashlib,tempfile,sys,zipfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from defender_recovery import signing_keys
from defender_app_sdk import make_bundle
from defender_managed_app_install import managed_install

serialization,Ed25519PrivateKey,_=signing_keys()
checks={}
def check(name,okay):
    checks[name]=bool(okay); print(('PASS' if okay else 'FAIL')+': '+name)
def rejected(fn):
    try: fn(); return False
    except (ValueError,PermissionError,zipfile.BadZipFile): return True
with tempfile.TemporaryDirectory() as t:
    d=Path(t); source=d/'source'; source.mkdir(); (source/'app.bin').write_bytes(b'DEFENDEROS-NATIVE-TEST-EXE')
    private=Ed25519PrivateKey.generate()
    signing=d/'sign.pem'; public=d/'trust.pem'
    signing.write_bytes(private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    public.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    keyid=hashlib.sha256(private.public_key().public_bytes(serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).hexdigest()
    bundle=d/'editor.dapp'
    make_bundle(source,bundle,'com.example.editor','1.2.3','app.bin',['filesystem.read'],signing)
    root=d/'installs';root.mkdir()
    policy=d/'policy.json';audit=d/'audit.jsonl'
    policy.write_text(json.dumps({'schema':1,'publishers':[{'key_id':keyid,'apps':{'com.example.editor':['filesystem.read']}}]}))
    policy.chmod(0o600)
    info=managed_install(bundle,public,policy,root,audit,dry_run=True)
    check('publisher_policy_dry_run_without_install',info['policy_approved'] and info['guest_runtime_capability_enforcement'] is False and len(list(root.iterdir()))==0)
    info=managed_install(bundle,public,policy,root,audit)
    check('authenticated_app_installed',(root/'com.example.editor-1.2.3'/'app.bin').read_bytes()==b'DEFENDEROS-NATIVE-TEST-EXE')
    check('audit_log_appended_and_durable',len(audit.read_text().splitlines())==2)
    policy.write_text(json.dumps({'schema':1,'publishers':[{'key_id':keyid,'apps':{'com.example.editor':[]}}]}))
    check('capability_escalation_rejected',rejected(lambda:managed_install(bundle,public,policy,root,audit,dry_run=True)))
    policy.write_text(json.dumps({'schema':1,'publishers':[{'key_id':'0'*64,'apps':{'com.example.editor':['filesystem.read']}}]}))
    check('unapproved_publisher_rejected',rejected(lambda:managed_install(bundle,public,policy,root,audit,dry_run=True)))
    policy.write_text(json.dumps({'schema':1,'publishers':[{'key_id':keyid,'apps':{'com.example.other':['filesystem.read']}}]}))
    check('app_id_impersonation_rejected',rejected(lambda:managed_install(bundle,public,policy,root,audit,dry_run=True)))
    policy.write_text(json.dumps({'schema':1,'publishers':[{'key_id':keyid,'apps':{'com.example.editor':['filesystem.read']}}]}))
    bundle.write_bytes(bundle.read_bytes()[:-6]+b'!')
    check('tampered_bundle_rejected',rejected(lambda:managed_install(bundle,public,policy,root,audit,dry_run=True)))
    policy.chmod(0o666)
    check('world_writable_trust_policy_rejected',rejected(lambda:managed_install(bundle,public,policy,root,audit,dry_run=True)))
    check('failed_attempt_did_not_modify_audit',len(audit.read_text().splitlines())==2)
print('Managed app installer functional tests:',sum(checks.values()),'/',len(checks))
if not all(checks.values()):sys.exit(1)
