#!/usr/bin/env python3
"""Real host-side functional tests for snapshot, boot guard, and signed SDK.

Does NOT compile or boot the DefenderOS kernel and is not a FAT driver test.
"""
from __future__ import annotations
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import defender_app_sdk as sdk
import defender_boot_guard as guard
import defender_recovery as recovery


class TestPhase2HostWorkflows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='defender-phase2-')
        self.root = Path(self.temp.name)
        self.private = self.root / 'signing.pem'
        self.public = self.root / 'trusted.pem'
        self.private2 = self.root / 'other.pem'
        self.public2 = self.root / 'other.pub'
        serialization, private_type, _ = recovery.signing_keys()
        for name, pub in ((self.private, self.public), (self.private2, self.public2)):
            key = private_type.generate()
            name.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))

    def tearDown(self):
        self.temp.cleanup()

    def snapshot(self, content=b'guest first image\x00' * 4096):
        live = self.root / 'system.img'
        live.write_bytes(content)
        store = self.root / 'snapshots'
        info = recovery.snapshot(store, live, 'baseline', self.private)
        return live, store, info

    def test_authenticated_snapshot_and_restore_previous(self):
        live, store, info = self.snapshot()
        doc, image, trust = recovery.open_snapshot(store, info['snapshot_id'], self.public)
        self.assertEqual(trust, 'authenticated Ed25519 manifest')
        original = live.read_bytes()
        live.write_bytes(b'corrupted boot sector')
        restored = recovery.restore(store, info['snapshot_id'], live, force=True, trusted_public=self.public)
        self.assertEqual(live.read_bytes(), original)
        self.assertEqual(Path(restored['previous_image']).read_bytes(), b'corrupted boot sector')

    def test_snapshot_wrong_key_rejected(self):
        live, store, info = self.snapshot()
        with self.assertRaises(Exception):
            recovery.open_snapshot(store, info['snapshot_id'], self.public2)

    def test_snapshot_corruption_rejected(self):
        live, store, info = self.snapshot()
        data = store / info['snapshot_id'] / 'disk.img'
        with data.open('r+b') as f:
            f.seek(4); f.write(b'Z')
        with self.assertRaises(ValueError):
            recovery.open_snapshot(store, info['snapshot_id'], self.public)

    def test_unsigned_snapshot_cannot_satisfy_trust(self):
        live = self.root / 'u.img'
        live.write_bytes(b'unsigned')
        info = recovery.snapshot(self.root / 'unsignedstore', live, 'no signer')
        with self.assertRaises(ValueError):
            recovery.open_snapshot(self.root / 'unsignedstore', info['snapshot_id'], self.public)

    def test_signature_metadata_tamper_rejected(self):
        live, store, info = self.snapshot()
        path = store / info['snapshot_id'] / 'manifest.json'
        doc = json.loads(path.read_text())
        doc['label'] = 'replaced label'
        path.write_text(json.dumps(doc))
        with self.assertRaises(Exception):
            recovery.open_snapshot(store, info['snapshot_id'], self.public)

    def test_boot_attempt_threshold_restores_original(self):
        target = self.root / 'system.img'
        original = b'old boot image' * 1000
        target.write_bytes(original)
        candidate = self.root / 'candidate.img'
        candidate.write_bytes(b'new kernel' * 1000)
        store = self.root / 'snapshots'
        info = recovery.snapshot(store, candidate, 'update', self.private)
        state_file = self.root / 'boot-state.json'
        state = guard.stage(store, info['snapshot_id'], target, state_file, self.public, 2)
        self.assertEqual(state['phase'], 'pending')
        self.assertEqual(target.read_bytes(), candidate.read_bytes())
        self.assertEqual(guard.preboot(state_file)['attempt'], 1)
        # An actual VM writes to its disk. Reboots must still reach the guard.
        target.write_bytes(b'candidate changed by guest after first boot')
        self.assertEqual(guard.preboot(state_file)['attempt'], 2)
        self.assertEqual(guard.preboot(state_file)['phase'], 'rolled-back')
        self.assertEqual(target.read_bytes(), original)
        self.assertTrue(Path(state['target'] + '.failed-' + info['snapshot_id']).exists())

    def test_boot_mark_healthy_stops_auto_rollback(self):
        target = self.root / 'system.img'
        target.write_bytes(b'old')
        candidate = self.root / 'candidate.img'; candidate.write_bytes(b'new')
        info = recovery.snapshot(self.root / 'snapshots', candidate, 'update', self.private)
        state_file = self.root / 'state.json'
        guard.stage(self.root / 'snapshots', info['snapshot_id'], target, state_file, self.public, 1)
        with self.assertRaises(ValueError):
            guard.mark_healthy(state_file, True) # no boot verified yet
        guard.preboot(state_file)
        target.write_bytes(b'updated filesystem, successful boot')
        with self.assertRaises(ValueError):
            guard.mark_healthy(state_file, False)
        self.assertEqual(guard.mark_healthy(state_file, True)['phase'], 'healthy')
        self.assertIn('healthy', guard.preboot(state_file)['status'])

    def test_unfinished_stage_requires_manual_recovery(self):
        target = self.root / 'system.img'; target.write_bytes(b'old')
        backup = self.root / 'system.img.pre-restore-id'
        state_file = self.root / 'state.json'
        import hashlib
        data = dict(schema=1, phase='staging', target=str(target), previous=str(backup),
                    previous_sha256=hashlib.sha256(b'old').hexdigest(), previous_size=3,
                    candidate_sha256=hashlib.sha256(b'new').hexdigest(), snapshot_id='id',
                    attempts=0, maximum_attempts=2)
        guard.write_state(state_file, data)
        with self.assertRaises(ValueError):
            guard.preboot(state_file)
        self.assertEqual(guard.rollback(state_file)['phase'], 'rolled-back')

    def app(self):
        source = self.root / 'app'
        source.mkdir()
        (source / 'app.bin').write_bytes(b'Executable placeholder for package signing')
        (source / 'assets').mkdir()
        (source / 'assets' / 'config.txt').write_bytes(b'hello\x00world')
        output = self.root / 'test.dapp'
        sdk.make_bundle(source, output, 'com.example.editor', '1.0.0', 'app.bin',
                        ['filesystem.read'], self.private)
        return output

    def test_signed_app_pack_verify_install(self):
        bundle = self.app()
        manifest = sdk.verify_bundle(bundle, self.public)
        self.assertEqual(manifest['id'], 'com.example.editor')
        installroot = self.root / 'installed'; installroot.mkdir()
        result = sdk.install(bundle, self.public, installroot, False)
        self.assertEqual((Path(result['path']) / 'app.bin').read_bytes(), b'Executable placeholder for package signing')
        self.assertFalse(result['enforced_capabilities'])

    def test_offline_app_replace_and_rollback(self):
        bundle = self.app()
        targetroot = self.root / 'installed'; targetroot.mkdir()
        first = sdk.install(bundle, self.public, targetroot, False)
        target = Path(first['path'])
        (target / 'app.bin').write_bytes(b'previous-app-version')
        sdk.install(bundle, self.public, targetroot, True)
        self.assertEqual((target / 'app.bin').read_bytes(), b'Executable placeholder for package signing')
        result = sdk.rollback(targetroot, 'com.example.editor', '1.0.0')
        self.assertEqual((target / 'app.bin').read_bytes(), b'previous-app-version')
        self.assertTrue(Path(result['failed_version']).exists())

    def test_signed_app_wrong_signer_rejected(self):
        bundle = self.app()
        with self.assertRaises(Exception):
            sdk.verify_bundle(bundle, self.public2)

    def test_signed_app_tampered_archive_rejected(self):
        bundle = self.app()
        with zipfile.ZipFile(bundle, 'a') as z:
            z.writestr('payload/hacker.bin', b'unauthorized')
        with self.assertRaises(ValueError):
            sdk.verify_bundle(bundle, self.public)

    def test_signed_app_payload_change_rejected(self):
        bundle = self.app()
        tampered = self.root / 'tampered.dapp'
        with zipfile.ZipFile(bundle) as orig, zipfile.ZipFile(tampered, 'w') as dest:
            for item in orig.infolist():
                data = orig.read(item.filename)
                if item.filename == 'payload/app.bin': data = b'Z' * len(data)
                dest.writestr(item, data)
        with self.assertRaises(ValueError):
            sdk.verify_bundle(tampered, self.public)

    def test_path_traversal_rejected(self):
        for name in ('../escape', '/etc/passwd', 'evil/../../test', 'x\\bad', './app'):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    sdk.normalized_path(name)

    def test_declared_capabilities_are_not_enforced_in_host_bundle(self):
        self.app()
        with self.assertRaises(ValueError):
            sdk.manifest_from_tree(self.root / 'app', 'com.example.app', '1.0.0', 'app.bin', ['kernel.root'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
