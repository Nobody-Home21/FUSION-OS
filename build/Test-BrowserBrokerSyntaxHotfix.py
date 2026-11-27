#!/usr/bin/env python3
"""Offline source guards. Real PowerShell AST parsing runs in the Windows launcher."""
from pathlib import Path
import re
import unittest
ROOT=Path(__file__).resolve().parent.parent

class BrowserBrokerSyntaxHotfix(unittest.TestCase):
    def test_restore_argument_array_has_no_dangling_comma(self):
        t=(ROOT/'build/Build-BrowserBroker.ps1').read_text(encoding='utf-8-sig')
        self.assertRegex(t,r"'--ignore-failed-sources',\s*'--disable-parallel'\s*\)")
        self.assertNotRegex(t,r"'--disable-parallel',\s*\)")
    def test_no_other_dangling_array_argument_commas(self):
        for p in (ROOT/'build').glob('*.ps1'):
            text=p.read_text(encoding='utf-8-sig')
            with self.subTest(script=p.name):
                self.assertNotRegex(text,r",\s*\n\s*\)")
    def test_no_bin_obj_cleanup_or_forced_restore(self):
        t=(ROOT/'build/Build-BrowserBroker.ps1').read_text(encoding='utf-8-sig')
        self.assertNotIn("Remove-Item -LiteralPath (Join-Path $projectDirectory 'bin')",t)
        self.assertNotIn("Remove-Item -LiteralPath (Join-Path $projectDirectory 'obj')",t)
        self.assertNotIn('RestoreForce=true',t)
        self.assertIn('Save-DefenderBuildStamp',t)
    def test_host_ast_parser_is_used(self):
        t=(ROOT/'build/Test-FusionPowerShellSyntax.ps1').read_text()
        self.assertIn('[System.Management.Automation.Language.Parser]::ParseFile',t)
        self.assertIn('if ($issues.Count -gt 0)',t)
        self.assertNotRegex(t,r'(?im)\bRemove-Item\b|\bdotnet\b|\bwsl\.exe\b')
    def test_entrypoints_run_preflight_before_heavy_work(self):
        for name, entry in [('BUILD-EVERYTHING.cmd','Build-Everything.ps1'),
                             ('BUILD-ISO-ONECLICK.cmd','Invoke-OneClickIso.ps1')]:
            text=(ROOT/name).read_text(encoding='utf-8-sig')
            self.assertIn('Test-FusionPowerShellSyntax.ps1',text)
            self.assertLess(text.index('Test-FusionPowerShellSyntax.ps1'),text.index(entry))
            self.assertIn('if errorlevel 1 (',text)
if __name__=='__main__':unittest.main(verbosity=2)
