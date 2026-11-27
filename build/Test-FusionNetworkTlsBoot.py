#!/usr/bin/env python3
"""Source contracts for optional NIC/TLS boot and honest VMware recovery.

These checks cannot replace booting the NativeAOT kernel under VMware.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
KERNEL = (ROOT/'src/Defender.Kernel/DefenderKernel.cs').read_text()
TLS = (ROOT/'src/Defender.Kernel/ChromiumTlsRuntime.cs').read_text()
NIC = (ROOT/'src/Defender.Kernel/VirtioNetRuntime.cs').read_text()
NETWORK = (ROOT/'src/Defender.Kernel/NetworkStack.cs').read_text()
BROWSER = (ROOT/'src/Defender.Kernel/BrowserNetworkRuntime.cs').read_text()
VM = (ROOT/'build/Repair-FusionVmwareNic.ps1').read_text()

class BootServices(unittest.TestCase):
    def test_desktop_entry_still_runs(self):
        self.assertIn('DesktopEnvironment.Run(bootInfo);', KERNEL)

    def test_boot_still_respects_always_on_flag(self):
        self.assertIn('KernelFlagAlwaysOnNetworkTls', KERNEL)
        self.assertIn('if (alwaysOnNetworkTls)', KERNEL)

    def test_network_absence_is_not_kernel_panic(self):
        self.assertNotIn('Panic(bootInfo, "Always-on networking requires a bound Ethernet adapter.");', KERNEL)
        self.assertIn('if (NetworkStack.IsInitialized)', KERNEL)
        self.assertIn('NetworkStack.BeginAutomaticConfiguration();', KERNEL)
        self.assertIn('Network configuration deferred until a supported adapter is bound.', KERNEL)

    def test_scheduler_absence_is_not_kernel_panic(self):
        self.assertNotIn('Panic(bootInfo, "Isolated TLS service scheduler could not be armed.");', KERNEL)
        self.assertNotIn('Panic(bootInfo, "Always-on TLS service scheduler is unavailable.");', KERNEL)
        self.assertIn('schedulerGateReady && PreemptiveScheduler.ServiceReady', KERNEL)

    def test_tls_absence_is_not_kernel_panic(self):
        self.assertNotIn('Panic(bootInfo, "Always-on TLS provider or trusted root store initialization failed.");', KERNEL)
        self.assertIn('nativeServiceSchedulerReady && ChromiumTlsRuntime.Initialize()', KERNEL)
        self.assertIn('ChromiumTlsRuntime.PrintBootReadinessDiagnostic();', KERNEL)

    def test_tls_never_uses_plaintext_fallback(self):
        self.assertIn('no plaintext fallback or certificate bypass', KERNEL)
        self.assertIn('(!ProviderReady && !RefreshAvailability())', TLS)
        self.assertIn('TlsProviderPinsGenerated.CopyExpectedSha256(expected)', TLS)
        self.assertIn('TrustedRootStore.LoadInto((byte*)s_caPhysical, CaCapacity, out loaded)', TLS)
        self.assertIn('s_providerVerified != 0 && s_trustStoreVerified != 0 && CryptographicEntropy.Ready', TLS)
        self.assertIn('!ChromiumTlsBroker.ProviderReady', BROWSER)

    def test_installer_boot_contract_preserved(self):
        self.assertIn('KernelFlagInstallerSession', KERNEL)
        self.assertIn('DesktopEnvironment.ConfigureRuntime(asynchronousDesktop, classicRecoveryShell,', KERNEL)
        self.assertIn('!classicRecoveryShell && (bootInfo->KernelFlags & KernelFlagInstallerSession) != 0', KERNEL)

    def test_tls_direct_efi_fallback_preserves_pins(self):
        self.assertIn('if (!StorageStack.IsMounted && !FusionBootTlsAssets.Available)', TLS)
        self.assertIn('FusionBootTlsAssets.Provider(out sourceLength)', TLS)
        self.assertIn('TrustedRootStore.LoadFromBootBuffer', TLS)
        self.assertIn('TrustedRootStoreStatus.HashMismatch', TLS)
        self.assertIn('TrustedRootStoreStatus.CountMismatch', TLS)

    def test_vmxnet3_has_real_driver_dispatch(self):
        drivers=(ROOT/'src/Defender.Kernel/DeviceStorageManagement.cs').read_text()
        kernel=(ROOT/'src/Defender.Kernel/DefenderKernel.cs').read_text()
        self.assertIn('pci->VendorId == 0x15AD && pci->DeviceId == 0x07B0', NIC)
        for marker in ('Vmxnet3Device.TryReceive', 'Vmxnet3Device.Send',
                       'Vmxnet3Device.Service', 'manager->StartSelectedNetworkDevice(device)'):
            self.assertIn(marker, NIC)
        self.assertIn('Vmxnet3Device.Initialize(device)', drivers)
        self.assertIn('Vmxnet3Device.Shutdown()', drivers)
        self.assertIn('if (device->Pci.ClassCode == 0x02) continue',kernel)
        self.assertIn('internal static string DeviceName => NetworkDeviceRuntime.DeviceName;', NETWORK)

    def test_safe_vmx_modification_procedure(self):
        for contract in ('[string]$VmxPath','[switch]$InspectOnly','*.lck',
                         "if ($current -ne 'vmxnet3')", " + 'e1000' + ",
                         '[System.IO.File]::Copy($resolved, $backup, $false)',
                         '[System.IO.File]::Replace($temp, $resolved, $null, $true)'):
            self.assertIn(contract, VM)
        self.assertNotIn('Remove-Item -LiteralPath $backup', VM)

    def test_no_mutable_managed_reference_static_added(self):
        for f in (KERNEL,TLS,NIC,NETWORK):
            self.assertNotRegex(f, r'(?m)^\s*(?:internal|private|public)\s+static\s+(?:string|object)\s+\w+\s*;')

if __name__ == '__main__':
    unittest.main(verbosity=2)
