#!/usr/bin/env python3
"""Read-only synthetic APK safety/dependency tests."""
from pathlib import Path
import importlib.util
import os
import stat
import tempfile
import zipfile
import sys
spec=importlib.util.spec_from_file_location('defender_android_inventory',
    Path(__file__).resolve().parents[1]/'tools/native-abi/defender_android_inventory.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
checks=[]
def check(name,truth):
    checks.append(bool(truth));print(('PASS' if truth else 'FAIL')+': '+name)
def rejects(path):
    try:mod.inspect_apk(path);return False
    except (ValueError,zipfile.BadZipFile):return True
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)
    p=root/'app.apk'
    with zipfile.ZipFile(p,'w') as z:
        z.writestr('AndroidManifest.xml',b'Binary Android manifest (inventory only)')
        z.writestr('classes.dex',b'dex\n035\0'+bytes(112))
        z.writestr('lib/x86_64/libapp.so',b'\x7fELF'+bytes(128))
        z.writestr('lib/arm64-v8a/libapp.so',b'\x7fELF'+bytes(128))
        z.writestr('resources.arsc',b'resources')
    report=mod.inspect_apk(p)
    check('Detect x86_64 and arm64 native requirements',
          set(report['native_libraries_by_abi'])=={'x86_64','arm64-v8a'})
    check('Inventory never represents an executable runtime',
          report['independent_android_runtime_required'] and not report['executable_on_defenderos']
          and not report['signature_authenticated'])
    check('Recognize validated classes.dex',report['dex_files']==['classes.dex'])
    def make_bad(name,entry,contents,extra=None):
        path=root/name
        with zipfile.ZipFile(path,'w') as z:
            z.writestr('AndroidManifest.xml',b'manifest')
            z.writestr('classes.dex',b'dex\n035\0'+bytes(112))
            z.writestr(entry,contents)
            if extra:z.writestr(*extra)
        return path
    check('Reject parent traversal',rejects(make_bad('traversal.apk','../evil',b'bad')))
    check('Reject rooted paths',rejects(make_bad('rooted.apk','/root',b'bad')))
    check('Reject invalid native ELF library',rejects(make_bad('invalid-elf.apk','lib/x86_64/libbad.so',b'hello')))
    check('Reject malformed DEX magic',rejects(make_bad('malformed-dex.apk','classes2.dex',b'bad')))
    check('Reject duplicate entries',rejects(make_bad('duplicate.apk','classes.dex',b'other')))
    symlink=root/'symlink.apk';symlink.symlink_to(p)
    check('Reject symlink APK input',rejects(symlink))
    with zipfile.ZipFile(root/'special.apk','w') as z:
        z.writestr('AndroidManifest.xml',b'manifest');z.writestr('classes.dex',b'dex\n035\0'+bytes(112))
        info=zipfile.ZipInfo('lib/x86_64/secret.so');info.create_system=3
        info.external_attr=(stat.S_IFLNK|0o777)<<16
        z.writestr(info,b'target')
    check('Reject ZIP symlink entries',rejects(root/'special.apk'))
    check('Reject nonexistent input',rejects(root/'nope.apk'))
print(f'{sum(checks)}/{len(checks)} passed')
if not all(checks):sys.exit(1)
