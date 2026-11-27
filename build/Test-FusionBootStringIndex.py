#!/usr/bin/env python3
"""Host-only regression for the freestanding EFI MODE=INSTALL parser (CS0021).

Does not publish NativeAOT or emulate a VM. The byte cases are a behavioral
reference for the exact line-bounded ASCII token contract in KernelLoader.cs.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
BOOT = ROOT / 'src' / 'Defender.Boot'
LOADER = (BOOT / 'KernelLoader.cs').read_text(encoding='utf-8')
SYSTEM = (BOOT / 'DefenderBoot.cs').read_text(encoding='utf-8')
PREFLIGHT = (ROOT / 'build' / 'Test-FusionCSharpTypes.ps1').read_text(encoding='utf-8')
START = LOADER.index('private static bool ReadInstallerMode(')
END = LOADER.index('private static ulong ReadKernelPackage(', START)
METHOD = LOADER[START:END]
TOKEN = b'MODE=INSTALL'


def reference_read_mode(data):
    """Reference meaning of the checked C# byte loop (not the C# implementation)."""
    if not data or len(data) > 1024:
        return False
    for i in range(0, len(data) - len(TOKEN) + 1):
        if i > 0 and data[i - 1] not in (10, 13):
            continue
        end = i + len(TOKEN)
        if end < len(data) and data[end] not in (10, 13):
            continue
        if data[i:end] == TOKEN:
            return True
    return False


class BootStringIndexTests(unittest.TestCase):
    def test_freestanding_string_does_not_expose_indexer(self):
        self.assertRegex(SYSTEM, r'public sealed class String\s*\{\s*public readonly int Length;\s*\}')

    def test_installer_token_is_pinned_to_a_character_pointer(self):
        self.assertIn('const string expected = "MODE=INSTALL";', METHOD)
        self.assertRegex(METHOD, r'fixed\s*\(char\*\s+expectedChars\s*=\s*expected\)')
        self.assertIn('data[i + (nuint)j] != (byte)expectedChars[j]', METHOD)
        self.assertNotRegex(METHOD, r'\bexpected\s*\[')

    def test_existing_uefi_path_and_bounded_read_retained(self):
        self.assertIn('"\\\\EFI\\\\DEFENDER\\\\BOOT.CFG"', METHOD)
        self.assertIn('byte* data = stackalloc byte[1025];', METHOD)
        self.assertIn('nuint bytes = 1024;', METHOD)
        self.assertIn('if (IsError(status) || bytes == 0 || bytes > 1024) return false;', METHOD)
        self.assertIn('file->Close(file);', METHOD)

    def test_exact_token_and_line_boundary_conditions_retained(self):
        self.assertIn('data[i - 1] != 10 && data[i - 1] != 13', METHOD)
        self.assertIn('data[end] != 10 && data[end] != 13', METHOD)
        self.assertIn('if (match) return true;', METHOD)
        self.assertIn('return false;', METHOD)

    def test_accepts_exact_full_line(self):
        for sample in (b'MODE=INSTALL', b'MODE=INSTALL\r\n', b'MODE=INSTALL\n',
                       b'FOO=BAR\r\nMODE=INSTALL\r\n', b'MODE=INSTALL\rX=1',
                       b'X=1\nMODE=INSTALL', b'X=1\rMODE=INSTALL'):
            with self.subTest(sample=sample):
                self.assertTrue(reference_read_mode(sample))

    def test_rejects_partial_or_embedded_record(self):
        for sample in (b'', b'MODE=INSTAL', b'MODE=INSTALLER', b'MODE=INSTALL ',
                       b'XMODE=INSTALL', b'X=MODE=INSTALL', b'mode=install',
                       b'MODE=INSTALL\x00', b'\xef\xbb\xbfMODE=INSTALL',
                       b'X=1\nMODE=INSTALLER', b'X=1\nXMODE=INSTALL'):
            with self.subTest(sample=sample):
                self.assertFalse(reference_read_mode(sample))

    def test_accepts_maximum_supported_read_size(self):
        self.assertTrue(reference_read_mode(b'X' * 1010 + b'\n' + TOKEN + b'\n'))
        self.assertFalse(reference_read_mode(b'X' * 1011 + b'\n' + TOKEN + b'\n'))

    def test_preflight_detects_string_indexer_regression(self):
        self.assertIn("IndexOf('private static bool ReadInstallerMode('", PREFLIGHT)
        self.assertIn("IsMatch($reader, '\\bexpected\\s*\\[')", PREFLIGHT)
        self.assertIn('MODE=INSTALL token must be compared through a pinned char pointer', PREFLIGHT)

    def test_existing_freestanding_fixed_string_pattern_retained(self):
        firmware = (BOOT / 'EarlyMicrocodeLoader.cs').read_text(encoding='utf-8')
        self.assertIn('fixed (char* expected = prefix)', firmware)
        self.assertIn('expected[i]', firmware)  # This is char*, not the System.String.
        self.assertIn('fixed (char* path = configPath)', METHOD)


if __name__ == '__main__':
    unittest.main(verbosity=2)
