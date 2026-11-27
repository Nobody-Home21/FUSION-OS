#!/usr/bin/env python3
"""Security/integrity regressions for streamed FUSION OS installer manifests."""

from pathlib import Path
import hashlib
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / 'build/Compose-FusionIsoManifest.py'


def run(payload, overlay, output):
    return subprocess.run(['python3', str(GENERATOR), '--payload-dir', str(payload),
                           '--overlay-dir', str(overlay), '--output', str(output)],
                          text=True, capture_output=True)


class IsoManifest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='fusion-iso-zerocopy-')
        self.addCleanup(self.tmp.cleanup)
        self.w = Path(self.tmp.name)
        self.source = self.w / 'runtime'
        self.overlay = self.w / 'INSTALL'
        self.output = self.w / 'MANIFEST'
        self.source.mkdir()
        self.overlay.mkdir()

    def fixture(self, rel, data, *, overlay=False):
        dest = (self.overlay if overlay else self.source) / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return dest

    def test_direct_manifest_matches_gnu_sha256sum(self):
        a = self.fixture('SYSTEM/RUNTIME/linux.so', b'linux' * 512)
        b = self.fixture('CONFIG/settings.cfg', b'\x00\x01config')
        c = self.fixture('BOOTX64.EFI', b'boot', overlay=True)
        result = run(self.source, self.overlay, self.output)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.output.read_text().splitlines()
        expected = []
        for rel, file in sorted((('CONFIG/settings.cfg', b),
                                 ('SYSTEM/RUNTIME/linux.so', a),
                                 ('BOOTX64.EFI', c))):
            expected.append(f'{hashlib.sha256(file.read_bytes()).hexdigest()}  INSTALL/{rel}')
        self.assertEqual(lines, expected)
        self.assertEqual(a.read_bytes(), b'linux' * 512)
        self.assertFalse((self.overlay / 'SYSTEM/RUNTIME/linux.so').exists())

    def test_file_collision_rejected(self):
        self.fixture('BOOTX64.EFI', b'old')
        self.fixture('BOOTX64.EFI', b'new', overlay=True)
        result = run(self.source, self.overlay, self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('collisions', result.stderr)

    def test_source_file_vs_stage_directory_rejected(self):
        self.fixture('SYSTEM/FIRMWARE', b'impossible-to-merge')
        self.fixture('SYSTEM/FIRMWARE/ROOT.CER', b'overlay', overlay=True)
        result = run(self.source, self.overlay, self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('collisions', result.stderr)

    def test_stage_file_vs_source_directory_rejected(self):
        self.fixture('CONFIG/values/b.dat', b'source')
        self.fixture('CONFIG/values', b'overlay', overlay=True)
        result = run(self.source, self.overlay, self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('collisions', result.stderr)

    def test_symlink_rejected(self):
        self.fixture('SYSTEM/bin/file', b'bin')
        (self.source / 'SYSTEM/bin/alias').symlink_to('file')
        result = run(self.source, self.overlay, self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('symlink or special file', result.stderr)

    def test_unsigned_source_must_not_ship_stale_manifest(self):
        self.fixture('PAYLOAD.MANIFEST', b'stale')
        result = run(self.source, self.overlay, self.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('stale payload-signing metadata', result.stderr)

    def test_empty_source_keeps_overlay_signed(self):
        p = self.fixture('FUSION.OS', b'branding', overlay=True)
        result = run(self.source, self.overlay, self.output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(),
                         f'{hashlib.sha256(p.read_bytes()).hexdigest()}  INSTALL/FUSION.OS\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
