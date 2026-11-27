#!/usr/bin/env python3
"""Phase 11 source/ABI contracts. NOT a substitute for live VMware traffic or HTTPS tests."""
import ctypes
import pathlib
import re
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / 'src'

def load(rel):
    return (ROOT / rel).read_text(encoding='utf-8')

class VmXNet3Tls(unittest.TestCase):
    def test_nic_descriptor_layout(self):
        class Desc(ctypes.LittleEndianStructure):
            _pack_=1
            _fields_=[('address',ctypes.c_uint64),('word2',ctypes.c_uint32),('word3',ctypes.c_uint32)]
        self.assertEqual(ctypes.sizeof(Desc),16)
        self.assertEqual(Desc.word2.offset,8)
        self.assertEqual(Desc.word3.offset,12)
        s=load('src/Defender.Kernel/Vmxnet3Runtime.cs')
        self.assertIn('Pack = 1',s)
        self.assertIn('internal ulong Address;',s)
        self.assertIn('internal uint Word2;',s)
        self.assertIn('internal uint Word3;',s)
    def test_nic_pci_revision_busmaster(self):
        s=load('src/Defender.Kernel/Vmxnet3Runtime.cs')
        for marker in ('Vendor = 0x15AD','Device = 0x07B0','EnablePciBusMaster','RegRevision','RegUptVersion','if (ReadDevice(RegRevision) != 1U)',
                       'if (ReadDevice(RegUptVersion) != 1U)','Kernel.TryMapPhysicalMmio','SharedMagic = 0xBABEFEE1U'):
            self.assertIn(marker,s)
    def test_rx_tx_ring_lifecycle(self):
        s=load('src/Defender.Kernel/Vmxnet3Runtime.cs')
        for marker in ('DmaAllocator.AllocatePages','s_txCompleted','s_rxCompleted','s_txOutstanding',
                       's_txGen ^= 1','s_rxCompleteGen ^= 1','WritePt(RegTxProducer','WritePt(ringId == 0 ? RegRxProducer : RegRxProducer2,',
                       'completion->Word2','completion->Word3','Shutdown()','s_rxErrors++',
                       'WritePt(RegRxProducer, RingEntries - 1);',
                       'WritePt(RegRxProducer2, RingEntries - 1);'):
            self.assertIn(marker,s)
    def test_network_stack_activation(self):
        selector=load('src/Defender.Kernel/VirtioNetRuntime.cs')
        drivers=load('src/Defender.Kernel/DeviceStorageManagement.cs')
        kernel=load('src/Defender.Kernel/DefenderKernel.cs')
        self.assertIn('Vmxnet3Device.Initialize(device)',drivers)
        self.assertIn('Vmxnet3Device.Shutdown()',drivers)
        for marker in ('manager->StartSelectedNetworkDevice(device)',
                       'manager->StopSelectedNetworkDevice(device)',
                       'Vmxnet3Device.TryReceive', 'Vmxnet3Device.Send',
                       'Vmxnet3Device.Service'):
            self.assertIn(marker,selector)
        self.assertIn('StartSelectedNetworkDevice(PciDeviceDescriptor* pci)',kernel)
        self.assertIn('DeviceName => NetworkDeviceRuntime.DeviceName',load('src/Defender.Kernel/NetworkStack.cs'))
    def test_optional_interrupt_safe_fallback(self):
        s=load('src/Defender.Kernel/InterruptRouter.cs')
        for marker in ('RegisterMsi(', 'FindLegacyMsiCapability', 'ProgramLegacyMsi(', 'DisableLegacyMsi(',
                       'route->MsiPci', 'route->MsiCap'):
            self.assertIn(marker,s)
        self.assertIn('if (InterruptRouter.RegisterMsi(',load('src/Defender.Kernel/Vmxnet3Runtime.cs'))
    def test_bootinfo_v13_abi_synchronized(self):
        bs=[]
        for path in ('src/Defender.Boot/DefenderBoot.cs','src/Defender.Kernel/DefenderKernel.cs'):
            s=load(path)
            m=re.search(r'\bstruct BootInfo\s*\{(.+?)\n\}',s,re.S)
            self.assertIsNotNone(m,path)
            bs.append(re.findall(r'\binternal\s+(?:readonly\s+)?(?:fixed\s+)?[\w*]+\s+(\w+)\s*(?:\[[^]]+\])?;',m.group(1)))
            self.assertIn('BootInfoVersion = 13;',s)
        self.assertEqual(bs[0],bs[1])
        self.assertEqual(bs[0][-6:],['TlsImageAddress','TlsImageBytes','TlsImageReserved',
                                      'TlsRootsAddress','TlsRootsBytes','TlsRootsReserved'])
    def test_efi_sealed_preload_prior_to_handoff(self):
        s=load('src/Defender.Boot/KernelLoader.cs')
        self.assertIn('LoadSealedTlsBootAssets(services, root, bootInfo)',s)
        self.assertLess(s.find('LoadSealedTlsBootAssets(services, root, bootInfo)'),s.find('root->Close(root)'))
        for marker in ('\\\\SYSTEM\\\\CODECS\\\\TLSFETCH.ELF','\\\\CONFIG\\\\CERTS\\\\ROOTS.PEM',
                       'bootInfo->TlsImageAddress','bootInfo->TlsRootsAddress','services->FreePool(image)','services->FreePool(roots)'):
            self.assertIn(marker,s)
    def test_kernel_fails_closed_without_pins(self):
        s=load('src/Defender.Kernel/ChromiumTlsRuntime.cs')
        self.assertIn('FusionBootTlsAssets.Available',s)
        self.assertIn('TlsProviderPinsGenerated.CopyExpectedSha256(expected)',s)
        self.assertIn('VerifySha256(image, length, expected)',s)
        self.assertIn('TrustedRootStore.LoadFromBootBuffer',s)
        t=load('src/Defender.Kernel/TrustedRootStore.cs')
        self.assertIn('TrustedRootStoreGenerated.CopyExpectedSha256(expected)',t)
        self.assertIn('ValidatePemBundle(destination, read, out count)',t)
        self.assertIn('count != TrustedRootStoreGenerated.CertificateCount',t)
    def test_efi_pool_payload_bounds(self):
        s=load('src/Defender.Kernel/FusionBootTlsAssets.cs')
        self.assertIn('16U * 1024 * 1024',s)
        self.assertIn('512U * 1024',s)
        self.assertIn('ulong.MaxValue - info->TlsImageBytes',s)
        self.assertNotRegex(s,r'private static string\s+\w+;')
    def test_iso_pins_and_fat_readback(self):
        ps=load('build/Build-IsoFast.ps1')
        self.assertIn('Assert-DefenderTlsPayloadIntegrity',ps)
        for token in ('--tls-provider','--tls-roots','--tls-provider-sha256','--tls-roots-sha256'):
            self.assertIn(token,ps)
            self.assertIn(token,load('build/New-DefenderBootableIso.sh'))
        sh=load('build/New-DefenderBootableIso.sh')
        for token in ('::/SYSTEM/CODECS/TLSFETCH.ELF','::/CONFIG/CERTS/ROOTS.PEM',
                      'EFI-TLS-PAYLOAD.MANIFEST','EFI FAT32 TLS provider or root store failed exact byte readback',
                      '/SYSTEM/CODECS/TLSFETCH.ELF','/CONFIG/CERTS/ROOTS.PEM'):
            self.assertIn(token,sh)
        self.assertLess(sh.find('EFI-TLS-PAYLOAD.MANIFEST'),sh.find('generated_manifest='))
    def test_safe_vmware_opt_in_and_fallback(self):
        forward=load('build/Enable-FusionVmwareVmxnet3.ps1')
        fallback=load('build/Repair-FusionVmwareNic.ps1')
        for marker in ('[switch]$InspectOnly', '*.lck', "'vmxnet3' + $configuration.Substring($end)",
                       '[System.IO.File]::Copy($resolved, $backup, $false)',
                       '[System.IO.File]::Replace($temp, $resolved, $null, $true)'):
            self.assertIn(marker,forward)
        self.assertIn("'e1000' + $configuration.Substring($end)",fallback)

    def test_not_general_tls_bypass(self):
        s=load('src/Defender.Kernel/ChromiumTlsRuntime.cs')
        for marker in ('CryptographicEntropy.Ready','ProtectedExecution.DirectServiceExecutionReady',
                       'CertificateVerified != 1','HostnameVerified != 1', 'TlsVersion < 0x0303U'):
            self.assertIn(marker,s)

if __name__=='__main__':
    unittest.main(verbosity=2)
