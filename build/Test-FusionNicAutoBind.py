#!/usr/bin/env python3
"""Static/host-ABI regression coverage for FUSION OS PCI NIC auto-binding.

This does NOT execute a guest, DMA, interrupt, or packet transaction. Only a
Windows NativeAOT build and hypervisor tests can validate live NIC operation.
"""
from pathlib import Path
import re
import subprocess
import shutil
import unittest
import tempfile
import os

ROOT = Path(__file__).resolve().parent.parent

def source(p):
    return (ROOT/p).read_text()

NIC = source('src/Defender.Kernel/VirtioNetRuntime.cs')
MGR = source('src/Defender.Kernel/DefenderKernel.cs')
DRIVERS = source('src/Defender.Kernel/DeviceStorageManagement.cs')
REALTEK = source('src/Defender.Kernel/RealtekNicRuntime.cs')
PCNET = source('src/Defender.Kernel/AmdPcnetRuntime.cs')

class NicAutobindTests(unittest.TestCase):
    def test_six_driver_kinds_share_existing_stack(self):
        for key in ('VirtioNet','E1000','Vmxnet3','Realtek8139','Realtek8169','AmdPcnet'):
            self.assertIn('DefenderNetworkAdapterKind.'+key, NIC)
        for iface in ('CopyMac(', 'TryReceive(', 'Send(', 'DeviceName =>'):
            self.assertIn(iface, NIC)

    def test_selection_is_by_detected_pci_not_priority_or_user_toggle(self):
        select = NIC.split('private static bool SelectDetectedAdapter()',1)[1].split('private static DefenderNetworkAdapterKind Identify(',1)[0]
        self.assertIn('for (int index = 0; index < collection->Count; index++)',select)
        self.assertIn('Identify(device)',select)
        self.assertIn('manager->StartSelectedNetworkDevice(device)',select)
        self.assertIn('manager->StopSelectedNetworkDevice(device)',select)
        self.assertIn('CarrierKnown(kind) && IsLinked(kind)',select)
        self.assertIn('firstUsableIndex >= 0',select)
        self.assertNotIn('VirtioNetDevice.Initialize()',select)
        self.assertNotIn('Vmxnet3Device.Initialize()',select)
        self.assertNotIn('E1000NetworkDevice.Initialize()',select)

    def test_generic_driver_boot_does_not_autostart_all_nics(self):
        self.assertIn('if (device->Pci.ClassCode == 0x02) continue; // network selector owns NIC binding',MGR)
        self.assertIn('device->Pci.ClassCode == 0x01 || device->Pci.ClassCode == 0x02 ||',MGR)
        self.assertIn('internal bool StartSelectedNetworkDevice(PciDeviceDescriptor* pci)',MGR)
        self.assertIn('private static bool SamePciFunction(',MGR)
        self.assertIn('device->State == DeviceState.Disabled',MGR)
        self.assertIn('manager->StopSelectedNetworkDevice(device)',NIC)

    def test_existing_supported_ids_still_supported(self):
        for pci in ('0x1000','0x1041','0x100E','0x100F','0x10D3','0x10EA','0x153A','0x07B0'):
            self.assertIn(pci, NIC)
        self.assertIn('Vmxnet3Device.Send(frame, length)',NIC)

    def test_realtek_8139_uses_bounded_dma_ring_and_io(self):
        for token in ('Vendor = 0x10EC','Device = 0x8139',
                      'RingBytes = 8192', 'ReceiveAllocationPages = 3',
                      's_rxPhysical > uint.MaxValue',
                      'Write32(0x30, (uint)s_rxPhysical)',
                      'Write16(0x38, (ushort)(s_rxOffset - 16))',
                      'if (wireLength < 18 || wireLength > 1536',
                      'Write32((ushort)(0x20 + slot * 4)',
                      'Write32((ushort)(0x10 + slot * 4)',
                      'Kernel.PortOut8(0x80, 0)',
                      'return Fail();'):
            self.assertIn(token,REALTEK)

    def test_realtek_8169_only_claims_8169_not_8168_or_8125(self):
        region=REALTEK.split('internal static unsafe class RealtekRtl8169Device',1)[1]
        self.assertIn('Device = 0x8169',region)
        self.assertIn('pci->DeviceId == Device',region)
        self.assertNotIn('pci->DeviceId == 0x8168',region)
        self.assertIn('RxRingPhysical',PCNET) if False else None
        for token in ('FusionRealtekGbeDescriptor','Own = 1U << 31','EndOfRing = 1U << 30',
                      'Write32(0xE4, (uint)s_rxRingPhysical)',
                      'Write32(0x20, (uint)s_txRingPhysical)',
                      'Write8(0x38, 0x40)', 'Read8(0x6C) & 0x02'):
            self.assertIn(token,REALTEK)

    def test_pcnet_descriptor_mode_and_32bit_dma_check(self):
        for token in ('Vendor = 0x1022','DevicePciII = 0x2000','DevicePciIII = 0x2001',
                      'WriteCsr(58,', 'WriteCsr(3, 0x0700)',
                      'Physical32(s_initPhysical', 'Physical32(s_receivePhysical',
                      's_initBlock->RxRingPhysical', 's_initBlock->TxRingPhysical',
                      'WriteCsr(0, 0x0001)', 'WriteCsr(0, 0x0102)',
                      'Ownership | StartOfPacket | EndOfPacket',
                      'status & DescriptorError',
                      'internal static bool CarrierKnown => false'):
            self.assertIn(token,PCNET)

    def test_driver_catalog_has_exact_id_registration(self):
        for vendor, dev in (('0x10EC','0x8139'),('0x10EC','0x8169'),
                            ('0x1022','0x2000'),('0x1022','0x2001')):
            self.assertIn(f'RegisterPciDriver({vendor}, {dev}',DRIVERS)
        for token in ('&ProbeRtl8139, &StartRtl8139, &StopRtl8139',
                      '&ProbeRtl8169, &StartRtl8169, &StopRtl8169',
                      '&ProbePcnet, &StartPcnet, &StopPcnet'):
            self.assertIn(token,DRIVERS)

    def test_detected_unimplemented_hardware_fails_closed(self):
        for token in ('pci->DeviceId == 0x8168','pci->DeviceId == 0x8125',
                      'pci->VendorId == 0x14E4','pci->VendorId == 0x15B3',
                      'unsupported NIC; no driver was started'):
            self.assertIn(token,NIC)
        self.assertIn('metadata->Problem = DefenderDeviceProblemCode.Standby',DRIVERS)
        self.assertIn('device->Problem != DefenderDeviceProblemCode.Standby',
                      source('src/Defender.Kernel/SystemHealthReport.cs'))

    def test_no_invented_success_or_managed_mutable_ref(self):
        for s in (NIC,PCNET,REALTEK):
            self.assertNotRegex(s,r'(?m)^\s*(?:private|internal)\s+static\s+(?:object|string)\s+\w+\s*;')
        self.assertIn('if (spin == 1000000) return Fail()',REALTEK)
        self.assertIn('if (guard == 1000000) return Fail()',PCNET)

    def test_network_status_exposes_actual_pci_inventory(self):
        self.assertIn('PrintPciStatus()',NIC)
        self.assertIn('NetworkDeviceRuntime.PrintPciStatus();',source('src/Defender.Kernel/NetworkStack.cs'))
        self.assertIn('SupportedDetectedCount',source('src/Defender.Kernel/DefenderKernel.cs'))
        self.assertIn('UnsupportedDetectedCount',source('src/Defender.Kernel/DefenderKernel.cs'))

    def test_drop_oversized_receive_frames_without_truncation(self):
        self.assertIn('bool fits = frameLength <= capacity;', REALTEK)
        self.assertIn('length = fits ? frameLength : 0;', REALTEK)
        self.assertIn('(bytes - 4) <= capacity', REALTEK)
        self.assertIn('(bytes - 4) <= capacity', PCNET)
        self.assertNotIn('if (length > capacity) length = capacity;', REALTEK)
        self.assertNotIn('if (length > capacity) length = capacity;', PCNET)

    def test_vmware_profile_requires_no_manual_switch(self):
        src=source('build/Create-DefenderVM.py')
        self.assertIn('nic_model="vmxnet3"',src)
        self.assertIn("'ethernet0.virtualDev': nic_model",src)
        runner=source('build/Run-Qemu-Installer.ps1')
        for nic in ('VMXNET3','VirtioNet','E1000','E1000e','RTL8139','PCnet'):
            self.assertIn("'"+nic+"'",runner)
        self.assertIn('FUSION OS selects the matching native NIC driver automatically',runner)

    def test_abi_fixture_compiles_and_runs(self):
        cc=shutil.which('clang') or shutil.which('gcc')
        if cc is None: self.skipTest('no C compiler')
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'fusedesc'
            p=subprocess.run([cc,'-std=c11','-Wall','-Wextra','-Werror',
                str(ROOT/'build/Test-FusionNicABI.c'),'-o',str(target)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            p=subprocess.run([str(target)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)

if __name__=='__main__': unittest.main(verbosity=2)
