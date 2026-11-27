#!/usr/bin/env python3
"""Source contract checks for safe ISO boot when no block device is attached.

These verify the critical conditional and call graph but are NOT VM execution tests.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL = (ROOT / 'src/Defender.Kernel/DefenderKernel.cs').read_text()
DRIVERS = (ROOT / 'src/Defender.Kernel/DeviceStorageManagement.cs').read_text()
INSTALLER = (ROOT / 'src/Defender.Kernel/DefenderInstallerRuntime.cs').read_text()
STORAGE = (ROOT / 'src/Defender.Kernel/StorageStack.cs').read_text()


def segment(src, start, end):
    a = src.index(start)
    b = src.index(end, a+len(start))
    return src[a:b]


class InstallerStorageBootContracts(unittest.TestCase):
    def test_boot_mode_derived_from_bootinfo(self):
        self.assertIn('bool installerSession = (bootInfo->KernelFlags & KernelFlagInstallerSession) != 0;', KERNEL)
        self.assertIn('KernelFlagAlwaysOnNetworkTls | KernelFlagInstallerSession;', KERNEL)

    def test_platform_passes_boot_mode_only_to_driver_policy(self):
        self.assertIn('s_in32, installerSession))', KERNEL)
        self.assertIn('DefenderDriverService.Initialize(s_devices, installerSession)', KERNEL)
        self.assertNotIn('DefenderDriverService.Initialize(s_devices)', KERNEL)

    def test_device_manager_registration_is_still_required(self):
        section = segment(KERNEL, 'internal static bool Initialize(BootInfo* bootInfo,', 'private static bool MapPlatformMmio(')
        self.assertIn('if (!s_devices->RegisterPciDevices(s_pciDevices)) return false;', section)
        self.assertIn('if (!DefenderDriverService.Initialize(s_devices, installerSession))', section)

    def test_installed_boot_fails_closed_if_disk_missing(self):
        section = segment(DRIVERS, 'if (!BlockDeviceManager.PrimaryReady)', '// Storage must be available first,')
        self.assertRegex(section, r'if \(!installerSession\)\s*\{[^}]*s_ready = false;\s*return false;')
        self.assertIn('ReportStorageProbeFailure(manager);', section)

    def test_installer_boot_degrades_truthfully(self):
        section = segment(DRIVERS, 'if (!BlockDeviceManager.PrimaryReady)', '// Storage must be available first,')
        self.assertRegex(section, r'MatchAndStartNonStorageDrivers\(\);\s*UpdateProblems\(\);\s*s_generation = 1;\s*s_ready = true;\s*Kernel.ConsoleWrite')
        self.assertIn('Target disk unavailable', section)
        self.assertNotIn('BlockDeviceManager.Register(', section)
        self.assertNotIn('SelectPrimary(', section)

    def test_failed_storage_is_not_restarted_when_loading_optional_devices(self):
        section = segment(KERNEL, 'internal int MatchAndStartNonStorageDrivers()', 'internal int MatchAndStartBootCriticalDrivers()')
        self.assertIn('if (device->Pci.ClassCode == 0x01 || device->Pci.ClassCode == 0x02 ||', section)
        self.assertIn('BootStorageRank(&device->Pci) >= 0) continue;', section)
        self.assertIn('MatchAndStartOneDevice(device, false)', section)

    def test_probing_reports_real_pci_identity_and_failure(self):
        section = segment(DRIVERS, 'private static void ReportStorageProbeFailure(', 'internal static void LoadPersistentState()')
        for token in ('device->Pci.VendorId', 'device->Pci.DeviceId', 'device->Pci.Subclass',
                      'device->Pci.ProgrammingInterface', 'device->State', 'supportedControllers',
                      'BlockDeviceManager.DeviceCount', 's_storageFailureCode = StorageProbeFailureCode.'):
            self.assertIn(token, section)

    def test_platform_reports_specific_failure_to_panic(self):
        self.assertIn('Panic(bootInfo, PlatformManager.LastFailureReason);', KERNEL)
        self.assertIn('s_lastFailureCode = PlatformFailureCode.StorageDriver;', KERNEL)
        self.assertIn('PlatformFailureCode.StorageDriver => DefenderDriverService.StorageFailureReason', KERNEL)
        self.assertIn('"ACPI topology parsing failed;', KERNEL)

    def test_storage_absence_remains_ephemeral_and_non_destructive(self):
        section = segment(STORAGE, 'internal static void Initialize()', 'BlockDeviceSnapshot snapshot = default;')
        self.assertIn('s_blockReady = selected && BlockDeviceManager.PrimaryReady;', section)
        self.assertIn('StorageInitializationStatus.DataDiskMissing;', section)
        self.assertIn('Persistent root unavailable; runtime changes remain ephemeral.', section)
        self.assertIsNotNone(re.search(r'if \(!s_blockReady\).*?return;', section, re.S))

    def test_installer_never_synthesizes_target_disk(self):
        self.assertIn('s_plan.TargetDeviceIndex = FindBestTargetDisk();', INSTALLER)
        self.assertIn('if (s_plan.TargetDeviceIndex < 0) return s_plan.Result = DefenderInstallerResult.NoTargetDisk;', INSTALLER)
        self.assertIn('"NO ELIGIBLE TARGET DISK"', KERNEL)
        self.assertIn('"ATTACH A VIRTUAL DISK IN THE VM SETTINGS, THEN REBOOT."', KERNEL)

    def test_certified_install_guard_unchanged(self):
        self.assertIn('CertifiedExt4InstallerRuntime.ProviderActive', KERNEL)
        self.assertIn('RuntimeInstallProviderReady => CertifiedExt4InstallerRuntime.RuntimePayloadProviderActive', INSTALLER)


if __name__ == '__main__':
    unittest.main(verbosity=2)
