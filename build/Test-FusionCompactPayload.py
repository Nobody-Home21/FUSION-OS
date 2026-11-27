#!/usr/bin/env python3
"""FUSION OS compact media regressions.

The SquashFS commands are controlled test doubles because squashfs-tools is
not installed in this execution environment; these tests do NOT constitute a
real SquashFS compression test or guest UEFI installer certification.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / 'build/FusionCompactPayload.py'
MANIFEST = ROOT / 'build/Compose-FusionIsoManifest.py'
ISO = ROOT / 'build/Verify-FusionIsoCompact.py'


def load_iso():
    spec = importlib.util.spec_from_file_location('fusion_iso_checker', ISO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signature(data):
    return hashlib.sha256(data).hexdigest()


def record(extent: int, size: int, flag: int, name: bytes) -> bytes:
    count = 33 + len(name)
    size_record = count + (count & 1)
    result = bytearray(size_record)
    result[0] = size_record
    result[2:6] = extent.to_bytes(4, 'little')
    result[6:10] = extent.to_bytes(4, 'big')
    result[10:14] = size.to_bytes(4, 'little')
    result[14:18] = size.to_bytes(4, 'big')
    result[25] = flag
    result[28:30] = (1).to_bytes(2, 'little')
    result[30:32] = (1).to_bytes(2, 'big')
    result[32] = len(name)
    result[33:33 + len(name)] = name
    return bytes(result)


def mini_iso(path, image, catalog, manifest=None, cms=None):
    iso = bytearray(28 * 2048)
    root = record(19, 2048, 2, b'\x00')
    for sector, dtype in ((16, 1), (17, 2)):
        start = sector * 2048
        iso[start] = dtype
        iso[start + 1:start + 6] = b'CD001'
        iso[start + 6] = 1
        iso[start + 156:start + 156 + len(root)] = root
        if dtype == 2:
            iso[start + 88:start + 91] = b'%/E'
    iso[18 * 2048] = 255
    iso[18 * 2048 + 1:18 * 2048 + 6] = b'CD001'
    iso[18 * 2048 + 6] = 1
    directory = [
        (19, [record(20, 2048, 2, 'INSTALL'.encode('utf-16-be'))]),
        (20, [record(21, 2048, 2, 'PACKAGES'.encode('utf-16-be'))]),
        (21, [record(22, len(image), 0, 'COMPAT-RUNTIME.SQFS'.encode('utf-16-be')),
              record(23, len(catalog), 0, 'COMPAT-RUNTIME.CATALOG.json'.encode('utf-16-be'))])
    ]
    if manifest is not None and cms is not None:
        directory[1][1].extend((
            record(24, len(manifest), 0, 'PAYLOAD.MANIFEST'.encode('utf-16-be')),
            record(25, len(cms), 0, 'PAYLOAD.MANIFEST.p7s'.encode('utf-16-be'))))
        iso[24 * 2048:24 * 2048 + len(manifest)] = manifest
        iso[25 * 2048:25 * 2048 + len(cms)] = cms
    for sector, entries in directory:
        blob = b''.join(entries)
        iso[sector * 2048:sector * 2048 + len(blob)] = blob
    iso[22 * 2048:22 * 2048 + len(image)] = image
    iso[23 * 2048:23 * 2048 + len(catalog)] = catalog
    path.write_bytes(iso)


class Compact(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='fusion-compact-contract-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'runtime'
        (self.source / 'SYSTEM/RUNTIME/LINUX/bin').mkdir(parents=True)
        (self.source / 'CONFIG').mkdir(parents=True)
        self.native = self.source / 'SYSTEM/RUNTIME/LINUX/bin/fusiontool'
        self.native.write_bytes(b'FUSION ORIGINAL NATIVE EXECUTABLE\x00' * 2)
        content = {'schema': 4, 'architecture': 'x86_64', 'files': [
            {'path': 'SYSTEM/RUNTIME/LINUX/bin/fusiontool', 'bytes': self.native.stat().st_size,
             'sha256': signature(self.native.read_bytes())}],
             'directories': [], 'components': [], 'composition_model': 'deterministic-multi-root-elf-graph-v1'}
        meta = self.source / 'SYSTEM/RUNTIME/runtime-manifest.json'
        meta.write_text(json.dumps(content) + '\n')
        (meta.parent / 'runtime-manifest.sha256').write_text(signature(meta.read_bytes()) + '  runtime-manifest.json\n')
        self.image = self.root / 'cache/COMPAT-RUNTIME.SQFS'
        self.catalog = self.root / 'cache/COMPAT-RUNTIME.CATALOG.json'
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        # Synthetic compressor with a valid *header*, NOT a real SquashFS.
        (self.tools / 'mksquashfs').write_text('''#!/usr/bin/env python3
import os,pathlib,sys
source=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]); h=bytearray(128)
h[:4]=b'hsqs';h[20:22]=(6).to_bytes(2,'little');h[28:30]=(4).to_bytes(2,'little')
out.write_bytes(h+source.joinpath('SYSTEM/RUNTIME/LINUX/bin/fusiontool').read_bytes())
''')
        (self.tools / 'unsquashfs').write_text('''#!/usr/bin/env python3
import os,pathlib,shutil,sys
args=sys.argv[1:];root=pathlib.Path(os.environ['FUSION_FAKE_SOURCE'])
if '-stat' in args: sys.exit(0)
if '-cat' in args:
    sys.stdout.buffer.write((root/args[-1]).read_bytes());sys.exit(0)
if '-dest' in args:
    dst=pathlib.Path(args[args.index('-dest')+1]);shutil.copytree(root,dst);sys.exit(0)
raise SystemExit(2)
''')
        for name in ('mksquashfs','unsquashfs'):
            (self.tools/name).chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.tools)+os.pathsep+os.environ.get('PATH',''),
                        FUSION_FAKE_SOURCE=str(self.source))

    def command(self, *args):
        return subprocess.run([sys.executable, str(BUILDER), *map(str,args)],
                              env=self.env, capture_output=True, text=True)

    def make(self):
        return self.command('build','--source',self.source,'--image',self.image,'--catalog',self.catalog)

    def test_build_verify_extract_roundtrip_with_controlled_tools(self):
        result=self.make()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(self.image.is_file())
        self.assertEqual(json.loads(self.catalog.read_text())['compression'],'zstd')
        self.assertIn('CACHE HIT',self.make().stdout)
        verify=self.command('verify','--image',self.image,'--catalog',self.catalog,'--source',self.source)
        self.assertEqual(verify.returncode,0,verify.stderr)
        dest=self.root/'installed'
        extract=self.command('extract','--image',self.image,'--catalog',self.catalog,'--destination',dest)
        self.assertEqual(extract.returncode,0,extract.stderr)
        self.assertEqual((dest/self.native.relative_to(self.source)).read_bytes(),self.native.read_bytes())
        self.assertNotEqual(self.command('extract','--image',self.image,'--catalog',self.catalog,'--destination',dest).returncode,0)

    def test_file_permissions_change_invalidates_compressed_cache(self):
        self.assertEqual(self.make().returncode, 0)
        initial = json.loads(self.catalog.read_text())['sourceMetadataSha256']
        self.native.chmod(0o751)
        latest = self.make()
        self.assertEqual(latest.returncode, 0, latest.stderr)
        self.assertNotIn('CACHE HIT', latest.stdout)
        self.assertNotEqual(initial, json.loads(self.catalog.read_text())['sourceMetadataSha256'])

    def test_corrupted_image_rejected(self):
        self.assertEqual(self.make().returncode,0)
        with self.image.open('ab') as f: f.write(b'INVALID')
        result=self.command('verify','--image',self.image,'--catalog',self.catalog)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('SHA-256 mismatch',result.stderr)

    def test_modified_source_rejected_by_manifest(self):
        self.native.write_bytes(b'CHANGED')
        result=self.make()
        self.assertNotEqual(result.returncode,0)
        self.assertIn('runtime file size mismatch',result.stderr)

    def test_unmanifested_file_and_symlink_rejected(self):
        extra=self.source/'CONFIG/hidden.tmp';extra.write_bytes(b'hidden')
        self.assertIn('unmanifested',self.make().stderr)
        extra.unlink()
        (self.source/'CONFIG/link').symlink_to(self.native)
        self.assertIn('symlink',self.make().stderr)

    def test_corrupted_catalog_rejected(self):
        self.assertEqual(self.make().returncode,0)
        meta=json.loads(self.catalog.read_text());meta['archiveSha256']='0'*64
        self.catalog.write_text(json.dumps(meta))
        self.assertIn('SHA-256 mismatch',self.command('verify','--image',self.image,'--catalog',self.catalog).stderr)

    def test_external_iso_graft_is_in_signed_manifest(self):
        self.assertEqual(self.make().returncode,0)
        stage=self.root/'stage';stage.mkdir()
        (stage/'FUSION.OS').write_bytes(b'kernel')
        manifest=self.root/'PAYLOAD.MANIFEST'
        r=subprocess.run([sys.executable,str(MANIFEST),'--overlay-dir',str(stage),
            '--extra-file','PACKAGES/COMPAT-RUNTIME.SQFS='+str(self.image),
            '--output',str(manifest)],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn(signature(self.image.read_bytes())+'  INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS',manifest.read_text())
        self.assertFalse((stage/'PACKAGES/COMPAT-RUNTIME.SQFS').exists())
        (stage/'PACKAGES').mkdir()
        (stage/'PACKAGES/COMPAT-RUNTIME.SQFS').write_bytes(b'collision')
        r=subprocess.run([sys.executable,str(MANIFEST),'--overlay-dir',str(stage),
            '--extra-file','PACKAGES/COMPAT-RUNTIME.SQFS='+str(self.image),
            '--output',str(manifest)],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)

    def test_iso_joliet_streaming_readback_and_tamper(self):
        image=b'hsqs' + b'Z'*120
        catalog=b'{"schema":"fusionos-compact-runtime-v1"}\n'
        local_image=self.root/'sample.sqfs';local_image.write_bytes(image)
        local_catalog=self.root/'sample.json';local_catalog.write_bytes(catalog)
        iso_path=self.root/'test.iso'
        mini_iso(iso_path,image,catalog)
        result=subprocess.run([sys.executable,str(ISO),'--iso',str(iso_path),
            '--image',str(local_image),'--catalog',str(local_catalog)],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        blob=bytearray(iso_path.read_bytes());blob[22*2048+7]^=1;iso_path.write_bytes(blob)
        result=subprocess.run([sys.executable,str(ISO),'--iso',str(iso_path),
            '--image',str(local_image),'--catalog',str(local_catalog)],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)

    def test_external_cms_trust_and_archive_manifest_binding(self):
        image = b'hsqs' + b'Z' * 120
        catalog = b'{"schema":"fusionos-compact-runtime-v1"}\n'
        local_image = self.root / 'signed.sqfs'; local_image.write_bytes(image)
        local_catalog = self.root / 'signed.json'; local_catalog.write_bytes(catalog)
        manifest = (f'{signature(image)}  INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS\n'
                    f'{signature(catalog)}  INSTALL/PACKAGES/COMPAT-RUNTIME.CATALOG.json\n').encode()
        (self.root / 'PAYLOAD.MANIFEST').write_bytes(manifest)
        cert, key = self.root / 'test-cert.pem', self.root / 'test-key.pem'
        gen = subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes',
            '-days','1','-subj','/CN=FUSION OS compact test','-addext',
            'basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(cert)],
            capture_output=True,text=True)
        self.assertEqual(gen.returncode,0,gen.stderr)
        cms_file = self.root / 'PAYLOAD.MANIFEST.p7s'
        signed = subprocess.run(['openssl','cms','-sign','-binary','-in',str(self.root/'PAYLOAD.MANIFEST'),
            '-signer',str(cert),'-inkey',str(key),'-noattr','-nosmimecap','-md','sha256',
            '-outform','DER','-out',str(cms_file)],capture_output=True,text=True)
        self.assertEqual(signed.returncode,0,signed.stderr)
        iso_file = self.root / 'signed.iso'
        mini_iso(iso_file,image,catalog,manifest,cms_file.read_bytes())
        cmd = [sys.executable,str(ISO),'--iso',str(iso_file),
               '--image',str(local_image),'--catalog',str(local_catalog),'--trusted-cert',str(cert)]
        valid = subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(valid.returncode,0,valid.stderr)
        self.assertIn('detached CMS manifest verified',valid.stdout)
        bad_cert = self.root / 'not-trusted.pem'
        bad_cert.write_text('NOT A X509 CERTIFICATE\n')
        invalid = subprocess.run(cmd[:-1] + [str(bad_cert)],capture_output=True,text=True)
        self.assertNotEqual(invalid.returncode,0)
        bad_manifest = manifest.replace(b'INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS',
                                        b'INSTALL/PACKAGES/NOT-THE-ARCHIVE.SQFS')
        mini_iso(iso_file,image,catalog,bad_manifest,cms_file.read_bytes())
        missing_binding = subprocess.run(cmd,capture_output=True,text=True)
        self.assertNotEqual(missing_binding.returncode,0)
        self.assertIn('not bound',missing_binding.stderr)

    def test_source_wired_into_builder_and_guarded_installer(self):
        shell=(ROOT/'build/New-DefenderBootableIso.sh').read_text()
        self.assertIn('"INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS=$runtime_squashfs"',shell)
        self.assertIn('Verify-FusionIsoCompact.py',shell)
        self.assertIn('RUNTIME_PAYLOAD=$(if ((compact_mode))',shell)
        ps=(ROOT/'build/Build-IsoFast.ps1').read_text()
        self.assertIn("RuntimePayloadFormat = 'Directory'",ps)
        self.assertIn('FusionCompactPayload.py',ps)
        installer=(ROOT/'src/Defender.Kernel/CertifiedExt4InstallerRuntime.cs').read_text()
        self.assertIn('RegisterRuntimePayloadProvider',installer)
        self.assertIn('VerifySignedSource',installer)
        self.assertIn('InstallTree',installer)
        self.assertIn('VerifyInstalledTree',installer)
        self.assertIn('return Rollback(plan)',installer)
        self.assertIn('!s_runtimeProviderActive',installer)

if __name__ == '__main__':
    unittest.main(verbosity=2)
