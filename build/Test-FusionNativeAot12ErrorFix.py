#!/usr/bin/env python3
"""Regression source contracts for the 12 Nov-18 FUSION OS CoreCompile errors.

This deliberately checks the actual kernel source, not just that an error log
contains no errors. These are source-contract tests, not a replacement for the
Windows x64 C# compiler, NativeAOT linker, or a live boot test.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'src' / 'Defender.Kernel'


def source(name):
    return (SRC / name).read_text(encoding='utf-8-sig')


def between(text, first, last):
    if first not in text or last not in text:
        raise AssertionError(f'missing marker {first!r} or {last!r}')
    return text.split(first, 1)[1].split(last, 1)[0]


class NativeAotNov18Regression(unittest.TestCase):
    def test_snapshot_uses_stack_locals_not_addresses_of_out_parameters(self):
        s = between(source('BlockCowSnapshot.cs'), 'private static bool Eligible(', 'private static bool EnsureIndex(')
        self.assertIn('BlockDeviceSnapshot sourceSnapshot = default;', s)
        self.assertIn('BlockDeviceSnapshot backingSnapshot = default;', s)
        self.assertIn('GetSnapshot(source, &sourceSnapshot)', s)
        self.assertIn('GetSnapshot(backing, &backingSnapshot)', s)
        self.assertIn('src = sourceSnapshot;', s)
        self.assertIn('dest = backingSnapshot;', s)
        self.assertNotIn('&src', s)
        self.assertNotIn('&dest', s)

    def test_module_import_thunk_has_initialized_api(self):
        s = source('DefenderWin32DynamicLibraryRuntime.cs')
        self.assertIn('DefenderWin32Api api = default;', s)
        self.assertIn('return mapped ? DefenderWin32ImportResolver.GetOrCreateThunk(process, state, api) : 0;', s)

    def test_win32_file_normalization_preserves_ascii_byte_contract(self):
        s = source('DefenderWin32FileApiRuntime.cs')
        self.assertIn("output[outputLength++] = (byte)'/';", s)
        self.assertNotIn("output[outputLength++] = '/';", s)

    def test_file_jobs_use_public_kernel_scheduler_interface(self):
        k = source('DefenderKernel.cs')
        f = source('FileOperationsService.cs')
        self.assertIn('internal static int CreateKernelWorker(delegate* unmanaged<void*, void> entry,', k)
        self.assertIn('s_thread = Kernel.CreateKernelWorker(&RunWorker, null, 1);', f)
        self.assertIn('[UnmanagedCallersOnly]\n    private static void RunWorker(void* ignored)', f)
        self.assertNotIn('PreemptiveScheduler.', f)

    def test_framebuffer_reporting_uses_nonnegative_unsigned_conversion(self):
        s = between(source('DefenderKernel.cs'), 'private static void PrintVirtualMachineCompatibility()', 'private static int LocalBufferLength(')
        self.assertIn('FramebufferWidth > 0 && FramebufferHeight > 0', s)
        self.assertIn('ConsoleWriteUnsigned((ulong)FramebufferWidth);', s)
        self.assertIn('ConsoleWriteUnsigned((ulong)FramebufferHeight);', s)

    def test_pe_import_buffer_is_outside_descriptor_loop(self):
        s = between(source('DefenderWin32Runtime.cs'), 'private static bool ResolveImportTable(', 'private static bool ResolveThunkArray(')
        self.assertEqual(1, s.count('byte* dll = stackalloc byte[96];'))
        self.assertLess(s.index('byte* dll = stackalloc byte[96];'), s.index('while (consumed <= tableBytes - descriptorBytes)'))
        self.assertIn('ReadAsciiAtRva(file, fileBytes, image, nameRva, dll, 96,', s)

    def test_journal_buffer_is_outside_record_loops(self):
        s = between(source('FileJobJournal.cs'), 'internal static bool Initialize()', 'internal static bool Write(')
        self.assertEqual(1, s.count('byte* path = stackalloc byte[40];'))
        self.assertLess(s.index('byte* path = stackalloc byte[40];'), s.index('while (true)'))
        self.assertIn('int pathLength = BuildPath(id, path);', s)

    def test_file_operation_child_buffers_are_outside_directory_loops(self):
        s = between(source('FileOperationsService.cs'), 'private static StorageOperationResult CopyStagedDirectory(', 'private static StorageOperationResult CopyStagedFile(')
        self.assertEqual(1, s.count('byte* sourceChild = stackalloc byte[MaximumPath];'))
        self.assertEqual(1, s.count('byte* targetChild = stackalloc byte[MaximumPath];'))
        self.assertLess(s.index('byte* sourceChild = stackalloc byte[MaximumPath];'), s.index('while (true)'))
        self.assertLess(s.index('byte* targetChild = stackalloc byte[MaximumPath];'), s.index('while (true)'))
        self.assertIn('if (depth >= 12)', s)
        self.assertIn('if (result != StorageOperationResult.Success) return result;', s)

    def test_build_preserves_runtime_and_incremental_outputs(self):
        s = (ROOT / 'BUILD-ISO-ONECLICK.cmd').read_text(errors='replace').lower()
        self.assertIn('build', s)
        b = (ROOT / 'build' / 'Build-IsoFast.ps1').read_text(errors='replace')
        self.assertIn('boot-kernel-build.stamp.json', b)
        self.assertIn('Get-FileHash', b)

    def test_fusion_boot_splash_retained(self):
        png = ROOT / 'assets' / 'boot' / 'FusionSplash.png'
        dfs = ROOT / 'assets' / 'boot' / 'FusionSplash.dfs'
        self.assertTrue(png.is_file())
        self.assertTrue(dfs.is_file())
        self.assertEqual(32 + 1024 * 768 * 2, dfs.stat().st_size)
        self.assertEqual(b'DFSIMG01', dfs.read_bytes()[:8])


if __name__ == '__main__':
    unittest.main(verbosity=2)
