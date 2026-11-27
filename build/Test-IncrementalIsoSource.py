#!/usr/bin/env python3
"""Fail-closed source contract checks; not a Windows NativeAOT compile test."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent

def source(path):
    return (ROOT / path).read_text(encoding='utf-8-sig')

class IncrementalIsoSourceTests(unittest.TestCase):
    def test_fixed_apostrophe_char_literal(self):
        s = source('src/Defender.Kernel/DefenderKernel.cs')
        self.assertIn("(byte)'\\'' => 0x000002084UL", s)
        self.assertNotIn("(byte)'\\\\'' =>", s)
    def test_build_launcher_is_nondestructive(self):
        s = source('BUILD-EVERYTHING.cmd')
        line = next(x for x in s.splitlines() if 'Build-Everything.ps1' in x)
        self.assertIn(' -Resume ', line)
        self.assertNotIn(' -Clean ', line)
        self.assertNotIn(' -RecreateVhdx ', line)
    def test_broker_preserves_sdk_intermediates(self):
        s = source('build/Build-BrowserBroker.ps1')
        self.assertNotIn("Remove-Item -LiteralPath (Join-Path $projectDirectory 'bin')",s)
        self.assertNotIn("Remove-Item -LiteralPath (Join-Path $projectDirectory 'obj')",s)
        self.assertNotIn('RestoreForce=true',s)
        self.assertIn('Save-DefenderBuildStamp',s)
    def test_boot_cached_objects_and_stamp(self):
        s=source('build/Build-FirstBoot.ps1')
        self.assertNotIn('Remove-Item $nativeShimObject, $nativeStackProbeObject',s)
        self.assertIn('nativeShimSignature',s)
        self.assertIn('ReuseBrowserBroker',s)
        self.assertIn('Save-DefenderBuildStamp',s)
        self.assertIn('DefenderKernel.NativeAOT.log',s)
    def test_fast_iso_rechecks_stamp_and_signing(self):
        s=source('build/Build-IsoFast.ps1')
        for name in ['Test-DefenderBuildStamp','-PayloadSigningCert','-PayloadSigningKey',
                     'Get-DefenderUniversalRuntimeManifest','New-DefenderBootableIso.sh',
                     'Get-FileHash -Algorithm SHA256','[switch]$RebuildBinaries']:
            self.assertIn(name,s)
    def test_iso_builder_sized_and_atomic(self):
        s=source('build/New-DefenderBootableIso.sh')
        self.assertIn('esp_payload_bytes=',s)
        self.assertIn('count="$esp_mib"',s)
        self.assertNotIn('count=64 status=none',s)
        self.assertIn('output_tmp=',s)
        self.assertIn('mv -f -- "$output_tmp" "$output"',s)
        self.assertIn('RELEASE_MILESTONE=V062',s)
    def test_resume_runtime_and_basic_validation(self):
        s=source('build/Build-Everything.ps1')
        for name in ['[switch]$Resume','Get-DefenderUniversalRuntimeManifest',
                     'Test-DefenderBuildStamp','Get-DefenderBasicPayloadManifest',
                     'Get-DefenderAvRuntimeManifest']:
            self.assertIn(name,s)
    def test_unique_basic_cache_logic(self):
        s=source('build/BuildCacheFingerprint.ps1')
        self.assertEqual(s.count("elseif ($Component -eq 'DefenderBasic')"),1)
        self.assertIn('Get-FileHash -Algorithm SHA256',s)
        self.assertIn('Get-DefenderBuildFingerprint',s)
        s2=source('build/Build-DefenderBasic.ps1')
        self.assertEqual(s2.count('Save-DefenderBuildStamp'),1)
    def test_iso_tools_bootstrap(self):
        s=source('build/Bootstrap-WSLBuildEnvironment.sh')
        self.assertIn('xorriso dosfstools mtools',s)

if __name__ == '__main__':
    unittest.main(verbosity=2)
