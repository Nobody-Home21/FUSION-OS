#!/usr/bin/env python3
"""Host-side staging/security regression for the FUSION OS ISO path.

The ISO authoring and FAT commands below are controlled test doubles; the test
verifies their invocation and exact staged bytes. It does NOT certify a bootable
ISO or VM runtime. Native authoring/boot must be checked on the Windows host.
"""
from pathlib import Path
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHELL = ROOT / 'build/New-DefenderBootableIso.sh'
SPLASH = ROOT / 'assets/boot/FusionSplash.dfs'
SIDE = ROOT / 'assets/boot/FusionSplash.dfs.sha256'


def run(command, **kwargs):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, **kwargs)


def test():
    data = SPLASH.read_bytes()
    assert len(data) == 1572896
    assert struct.unpack('<QIIIIII', data[:32]) == (
        0x3130474D49534644, 1, 32, 1024, 768, 1, 1572864)
    sha = hashlib.sha256(data).hexdigest()
    assert SIDE.read_text().split()[0] == sha
    assert 'FusionSplash.dfs' in (ROOT / 'src/Defender.Boot/KernelLoader.cs').read_text()
    fast = (ROOT / 'build/Build-IsoFast.ps1').read_text()
    assert 'Verify-FusionSplash.ps1' in fast and "'--splash'" in fast
    assert 'Test-DefenderBuildStamp' in fast
    cache = (ROOT / 'build/BuildCacheFingerprint.ps1').read_text()
    assert "'assets/boot'" not in cache.split("if ($Component -eq 'BootKernel')", 1)[1].split('} elseif', 1)[0]
    assert "'FUSIONOS062'" in fast
    assert 'FUSION-OS-v062-installer.iso' in fast

    with tempfile.TemporaryDirectory(prefix='fusionos-iso-staging-') as tmp:
        w = Path(tmp)
        cmd_path = w / 'bin'
        cmd_path.mkdir()
        log = w / 'efi-copy.log'
        for name in ('mcopy','mmd','mkfs.fat'):
            stub = cmd_path / name
            if name == 'mcopy':
                stub.write_text('''#!/bin/sh
printf '%s\n' "$*" >> "$FUSION_TEST_EFI_COPY_LOG"
case "$*" in
    *'::/EFI/DEFENDER/FusionSplash.dfs'*) ;;
    *) exit 0 ;;
esac
for last; do :; done
if [ "$last" != '::/EFI/DEFENDER/FusionSplash.dfs' ]; then
    cp "$FUSION_TEST_SPLASH_FILE" "$last"
fi
exit 0
''')
            else:
                stub.write_text('#!/bin/sh\nexit 0\n')
            stub.chmod(0o755)
        stub = cmd_path / 'xorriso'
        stub.write_text('''#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
if '-o' in args:
    p = pathlib.Path(args[args.index('-o') + 1])
    p.write_bytes(b'CONTROLLED ISO TEST DOUBLE -- NOT BOOTABLE')
    stage = str(args[-1])
    payload = None
    graft = [x for x in args if x.startswith('INSTALL=')]
    if graft:
        payload = graft[0][len('INSTALL='):]
    pathlib.Path(str(p) + '.fake.json').write_text(json.dumps({'stage':stage,'payload':payload}))
    if os.environ.get('FUSION_TEST_ZERO_COPY_INSPECTION') and (pathlib.Path(stage)/'INSTALL/PAYLOAD.MANIFEST').is_file():
        report = pathlib.Path(os.environ['FUSION_TEST_ZERO_COPY_INSPECTION'])
        report.write_text(json.dumps({
            'payload': payload,
            'stagedRuntimeExists': (pathlib.Path(stage)/'INSTALL/SYSTEM/RUNTIME/runtime-manifest.json').exists(),
            'grafted': any(x.startswith('INSTALL=') for x in args),
            'manifest': (pathlib.Path(stage)/'INSTALL/PAYLOAD.MANIFEST').read_text(),
        }))
elif '-indev' in args and '-extract' in args:
    p = pathlib.Path(args[args.index('-indev') + 1])
    cfg = json.loads(pathlib.Path(str(p)+'.fake.json').read_text())
    stage = pathlib.Path(cfg['stage'])
    payload = pathlib.Path(cfg['payload']) if cfg['payload'] else None
    for i, token in enumerate(args):
        if token != '-extract':
            continue
        src, dst = args[i + 1], pathlib.Path(args[i + 2])
        candidate = stage / src.lstrip('/')
        if not candidate.is_file() and payload is not None and src.startswith('/INSTALL/'):
            candidate = payload / src[len('/INSTALL/'):]
        if not candidate.is_file():
            print('missing in controlled ISO: ' + src, file=sys.stderr)
            sys.exit(1)
        shutil.copyfile(candidate, dst)
else:
    raise SystemExit('unsupported controlled xorriso call')
''')
        stub.chmod(0o755)
        # These are test fixture bytes only; not a UEFI application or a kernel.
        efi, kernel = w / 'test.BOOTX64.EFI', w / 'test.DefenderKernel.dki'
        efi.write_bytes(b'UEFI FIXTURE')
        kernel.write_bytes(b'SIGNED KERNEL FIXTURE')
        payload = w / 'payload'
        (payload / 'EFI/DEFENDER').mkdir(parents=True)
        (payload / 'EFI/DEFENDER/FusionSplash.dfs').write_bytes(b'STALE-SPLASH')
        (payload / 'FusionSplash.dfs').write_bytes(b'STALE-SPLASH')
        (payload / 'BOOTX64.EFI').write_bytes(b'STALE-BOOT')
        (payload / 'DefenderKernel.dki').write_bytes(b'STALE-KERNEL')
        cert, key = w / 'cert.pem', w / 'key.pem'
        signed = run(['openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-sha256',
                      '-days','1','-subj','/CN=FUSION OS test only','-out',str(cert),
                      '-keyout',str(key)])
        assert signed.returncode == 0, signed.stderr
        iso = w / 'FUSION-OS-v062-installer.iso'
        stage = w / 'stage'
        args = ['bash',str(SHELL),'--boot-efi',str(efi),'--kernel',str(kernel),
                '--splash',str(SPLASH),'--splash-checksum',str(SIDE),
                '--output',str(iso),'--volume-label','FUSIONOS062',
                '--payload-dir',str(payload),'--payload-signing-cert',str(cert),
                '--payload-signing-key',str(key),'--keep-stage',str(stage)]
        env = dict(os.environ)
        env['PATH'] = str(cmd_path) + os.pathsep + env.get('PATH','')
        env['FUSION_TEST_EFI_COPY_LOG'] = str(log)
        env['FUSION_TEST_SPLASH_FILE'] = str(SPLASH)
        result = run(args,env=env)
        assert result.returncode == 0, result.stderr[-2500:]
        assert iso.is_file() and iso.stat().st_size > 0
        assert (iso.with_suffix(iso.suffix+'.sha256')).read_text().startswith(hashlib.sha256(iso.read_bytes()).hexdigest())
        for rel in ('EFI/DEFENDER/FusionSplash.dfs','INSTALL/EFI/DEFENDER/FusionSplash.dfs',
                    'INSTALL/FusionSplash.dfs'):
            assert (stage/rel).read_bytes() == data, rel
        assert (stage/'INSTALL/BOOTX64.EFI').read_bytes() == efi.read_bytes()
        assert (stage/'INSTALL/DefenderKernel.dki').read_bytes() == kernel.read_bytes()
        logged = log.read_text()
        assert '::/EFI/DEFENDER/FusionSplash.dfs' in logged
        assert (stage/'INSTALL/PAYLOAD.MANIFEST').read_bytes().find(b'INSTALL/FusionSplash.dfs') >= 0
        verify = run(['openssl','cms','-verify','-binary','-inform','DER',
                      '-in',str(stage/'INSTALL/PAYLOAD.MANIFEST.p7s'),
                      '-content',str(stage/'INSTALL/PAYLOAD.MANIFEST'),
                      '-certfile',str(cert),'-noverify','-out',os.devnull])
        assert verify.returncode == 0,verify.stderr
        assert not (stage/'INSTALL/key.pem').exists()
        print('PASS: exact FUSION OS splash bytes staged into signed INSTALL tree and EFI-copy command')
        print('PASS: signed payload/boot files override stale runtime payload copies')
        print('PASS: signed payload manifest validates with OpenSSL')
        print('NOTE: xorriso/mtools were test doubles; no bootable ISO was created')
        sidecar_bad = w/'wrong.sha256'
        sidecar_bad.write_text('0'*64+'  FusionSplash.dfs\n')
        old_content = iso.read_bytes()
        args[args.index('--splash-checksum')+1] = str(sidecar_bad)
        fail = run(args,env=env)
        assert fail.returncode != 0 and iso.read_bytes() == old_content
        assert 'checksum mismatch' in fail.stderr.lower()
        print('PASS: invalid checksum rejected without overwriting existing ISO')
        malformed = w/'malformed.dfs'
        malformed.write_bytes(b'NOT DFSIMG01'+data[12:])
        matching = w/'matching.sha256'
        matching.write_text(hashlib.sha256(malformed.read_bytes()).hexdigest()+'  malformed.dfs\n')
        args[args.index('--splash')+1] = str(malformed)
        args[args.index('--splash-checksum')+1] = str(matching)
        fail = run(args,env=env)
        assert fail.returncode != 0 and iso.read_bytes() == old_content
        assert 'DFSIMG01' in fail.stderr
        print('PASS: malformed splash header rejected even with matching checksum')

        # Default production path MUST NOT copy large verified runtime trees to
        # WSL /tmp. The xorriso test double captures the actual mapping and
        # generated signed manifest, while mtools remains a controlled stand-in.
        runtime = w / 'verified-runtime'
        (runtime / 'SYSTEM/RUNTIME').mkdir(parents=True)
        (runtime / 'SYSTEM/BIN').mkdir(parents=True)
        (runtime / 'SYSTEM/RUNTIME/runtime-manifest.json').write_text('{"schema":4}')
        (runtime / 'SYSTEM/BIN/fusion-runtime.dll').write_bytes(b'RUNTIME-MUST-BE-GRAFTED')
        reference_hash = hashlib.sha256((runtime / 'SYSTEM/BIN/fusion-runtime.dll').read_bytes()).hexdigest()
        iso_stream = w / 'FUSION-STREAM-TEST.iso'
        inspection = w / 'stream-inspection.json'
        env['FUSION_TEST_ZERO_COPY_INSPECTION'] = str(inspection)
        argv = ['bash', str(SHELL), '--boot-efi', str(efi), '--kernel', str(kernel),
                '--splash', str(SPLASH), '--splash-checksum', str(SIDE),
                '--output', str(iso_stream), '--payload-dir', str(runtime),
                '--payload-signing-cert', str(cert), '--payload-signing-key', str(key)]
        streamed = run(argv, env=env)
        assert streamed.returncode == 0, streamed.stderr[-1500:]
        import json
        outcome = json.loads(inspection.read_text())
        assert outcome['payload'] == str(runtime) and outcome['grafted']
        assert not outcome['stagedRuntimeExists'], 'runtime was copied to WSL staging area'
        assert f'{reference_hash}  INSTALL/SYSTEM/BIN/fusion-runtime.dll' in outcome['manifest']
        assert 'INSTALL/DefenderKernel.dki' in outcome['manifest']
        assert 'INSTALL/FusionSplash.dfs' in outcome['manifest']
        assert hashlib.sha256((runtime / 'SYSTEM/BIN/fusion-runtime.dll').read_bytes()).hexdigest() == reference_hash
        print('PASS: default ISO path grafts unmodified runtime without copying it to /tmp')
        print('PASS: streamed runtime files are included in the exact signed payload manifest')
        # An old runtime with a conflicting boot file must be rejected rather
        # than letting xorriso silently choose which one the manifest signs.
        (runtime / 'BOOTX64.EFI').write_bytes(b'UNTRUSTED COLLISION')
        conflicting_iso = w / 'FUSION-COLLISION.iso'
        argv[argv.index('--output') + 1] = str(conflicting_iso)
        rejected = run(argv, env=env)
        assert rejected.returncode != 0 and 'collisions' in rejected.stderr
        assert not conflicting_iso.exists()
        print('PASS: ambiguous runtime/boot overlay collisions fail closed')

        # Disk-space failure must occur before writing or publishing an ISO.
        # This shim supplies a low-availability response without touching the
        # actual host filesystem; all other tools remain unchanged.
        fake_df = cmd_path / 'df'
        fake_df.write_text('''#!/bin/sh
if [ "${FUSION_TEST_LOW_DISK:-}" = '1' ]; then
  printf 'Avail\n1024\n'
else
  exec /usr/bin/df "$@"
fi
''')
        fake_df.chmod(0o755)
        (runtime / 'BOOTX64.EFI').unlink()
        low_env = dict(env)
        low_env['FUSION_TEST_LOW_DISK'] = '1'
        out_of_space = w / 'FUSION-NO-SPACE.iso'
        argv[argv.index('--output') + 1] = str(out_of_space)
        low_result = run(argv, env=low_env)
        assert low_result.returncode != 0 and 'output drive lacks space' in low_result.stderr
        assert not out_of_space.exists()
        print('PASS: inadequate ISO output disk space is detected before creating an image')


if __name__ == '__main__':
    test()
