#!/usr/bin/env python3
"""Source-contract tests for freestanding NativeAOT unmanaged static diagnostics.

This is not a substitute for publishing on Windows/MSVC. It protects the
NoStdLib invariant that failure reporting does not require RhpAssignRef.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
KERNEL_ROOT = ROOT / 'src' / 'Defender.Kernel'
KERNEL = (KERNEL_ROOT / 'DefenderKernel.cs').read_text(encoding='utf-8')
DRIVER = (KERNEL_ROOT / 'DeviceStorageManagement.cs').read_text(encoding='utf-8')
PREFLIGHT = (ROOT / 'build' / 'Test-FusionCSharpTypes.ps1').read_text(encoding='utf-8')
NATIVE_SHIM = (KERNEL_ROOT / 'KernelNativeRuntime.c').read_text(encoding='utf-8')


def static_field_pattern():
    # The PS guard expression is the single authoritative scan pattern.
    text = PREFLIGHT.split('$managedStaticPattern = ', 1)[1].splitlines()[0]
    return re.compile(text.strip()[1:-1])


class FreestandingManagedReferenceTests(unittest.TestCase):
    def test_01_no_mutable_managed_string_or_object_statics(self):
        pattern = static_field_pattern()
        found = []
        for path in KERNEL_ROOT.rglob('*.cs'):
            if 'bin' in path.parts or 'obj' in path.parts:
                continue
            for match in pattern.finditer(path.read_text(encoding='utf-8')):
                found.append(f'{path.relative_to(ROOT)}:{match.group().strip()}')
        self.assertEqual(found, [], '\n'.join(found))

    def test_02_preflight_detects_original_linker_regression(self):
        pattern = static_field_pattern()
        self.assertIsNotNone(pattern.search('private static string s_lastFailureReason;'))
        self.assertIsNotNone(pattern.search('private static string s_storageFailureReason;'))
        self.assertIsNotNone(pattern.search('internal static object s_ref = null;'))

    def test_03_preflight_ignores_expression_properties_and_const_literals(self):
        pattern = static_field_pattern()
        self.assertIsNone(pattern.search('internal static string LastFailureReason => "TEXT";'))
        self.assertIsNone(pattern.search('private const string Message = "TEXT";'))
        self.assertIsNone(pattern.search('internal static string GetMessage() { return "TEXT"; }'))

    def test_04_platform_failure_enum_and_value_type_state(self):
        self.assertRegex(KERNEL, r'private enum PlatformFailureCode\s*:\s*byte')
        self.assertIn('private static PlatformFailureCode s_lastFailureCode;', KERNEL)
        self.assertNotIn('private static string s_lastFailureReason', KERNEL)
        self.assertIn('internal static string LastFailureReason => s_lastFailureCode switch', KERNEL)

    def test_05_driver_failure_enum_and_value_type_state(self):
        self.assertRegex(DRIVER, r'private enum StorageProbeFailureCode\s*:\s*byte')
        self.assertIn('private static StorageProbeFailureCode s_storageFailureCode;', DRIVER)
        self.assertNotIn('private static string s_storageFailureReason', DRIVER)
        self.assertIn('internal static string StorageFailureReason => s_storageFailureCode switch', DRIVER)

    def test_06_original_stage_diagnostic_literals_preserved(self):
        expected = (
            'Platform memory allocation for ACPI/PCI inventory failed.',
            'ACPI topology parsing failed; check UEFI firmware and VM chipset.',
            'ACPI APIC/PCI ECAM MMIO mapping failed.',
            'PCI device MMIO mapping failed.',
            'PCI device inventory capacity exceeded.',
            'Built-in device-driver registration failed.',
        )
        for message in expected:
            with self.subTest(message=message):
                self.assertIn('"'+message+'"', KERNEL)

    def test_07_original_storage_diagnostic_literals_preserved(self):
        expected = (
            'Built-in driver registration failed.',
            'BLOCK DEVICE REGISTERED BUT PRIMARY DISK IS NOT READY.',
            'STORAGE DRIVER FAILED; CHECK VM DISK CONTROLLER.',
            'UNSUPPORTED STORAGE BUS; USE VIRTIO, SATA/AHCI, OR NVME.',
            'NO STORAGE CONTROLLER DETECTED; ATTACH A VIRTUAL DISK.',
        )
        for message in expected:
            with self.subTest(message=message):
                self.assertIn('"'+message+'"', DRIVER)

    def test_08_all_storage_failure_states_assigned(self):
        for code in ('DriverRegistration','PrimaryDiskNotReady','DriverStartFailed',
                     'UnsupportedController','ControllerMissing'):
            with self.subTest(code=code):
                self.assertIn('s_storageFailureCode = StorageProbeFailureCode.'+code+';', DRIVER)

    def test_09_platform_and_storage_failure_path_remain_connected(self):
        self.assertIn('s_lastFailureCode = PlatformFailureCode.StorageDriver;', KERNEL)
        self.assertIn('PlatformFailureCode.StorageDriver => DefenderDriverService.StorageFailureReason', KERNEL)
        self.assertIn('DefenderDriverService.Initialize(s_devices, installerSession)', KERNEL)
        self.assertIn('if (!installerSession)', DRIVER)

    def test_10_no_fake_runtime_write_barrier_stub(self):
        self.assertNotRegex(NATIVE_SHIM, r'\bRhp(?:AssignRef|CheckedAssignRef)\b')
        self.assertNotRegex(KERNEL, r'RuntimeExport\("RhpAssignRef"\)')

    def test_11_launcher_runs_preflight_before_costly_build(self):
        for script in ('Build-FirstBoot.ps1','Build-IsoFast.ps1','Build-Everything.ps1'):
            with self.subTest(script=script):
                text = (ROOT / 'build' / script).read_text(encoding='utf-8')
                self.assertIn('Test-FusionCSharpTypes.ps1', text)
        self.assertIn('NoGC static-reference guard:', PREFLIGHT)

    def test_12_storage_boot_diagnostics_still_report_controller_state(self):
        self.assertIn('[STORAGE-PCI] vendor=0x', DRIVER)
        self.assertIn('s_storageFailureCode = StorageProbeFailureCode.UnsupportedController;', DRIVER)
        self.assertIn('s_storageFailureCode = StorageProbeFailureCode.ControllerMissing;', DRIVER)


if __name__ == '__main__':
    unittest.main(verbosity=2)
