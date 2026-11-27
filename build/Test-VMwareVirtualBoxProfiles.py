#!/usr/bin/env python3
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'build' / 'Create-DefenderVM.py'
spec = importlib.util.spec_from_file_location('vmprofiles', SCRIPT)
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class VirtualMachineProfiles(unittest.TestCase):
    def fake_iso(self, root):
        p = root / 'test.iso'
        b = bytearray(65536)
        b[32769:32774] = b'CD001'
        p.write_bytes(b)
        return p

    def fake_gpt_raw(self, root):
        p = root / 'gpt.img'
        with p.open('wb') as f:
            f.truncate(2 * 1024 * 1024)
        with p.open('r+b') as f:
            f.seek(510); f.write(b'\x55\xaa')
            f.seek(512); f.write(b'EFI PART')
        return p

    def test_rejects_missing_media(self):
        with self.assertRaises(ValueError):
            vm.inspect_boot_media()

    def test_rejects_invalid_iso(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)/'bad.iso'; p.write_bytes(b'not an ISO'*5000)
            with self.assertRaises(ValueError):
                vm.inspect_boot_media(iso=p)

    def test_rejects_invalid_gpt(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)/'bad.img'; p.write_bytes(b'\0'*(1<<20))
            with self.assertRaises(ValueError):
                vm.inspect_boot_media(raw=p)

    def test_name_rejects_vmware_injection(self):
        for name in ('evil"\nusb.present="TRUE', '..', 'A/B', 'E' * 100, 'C:bad'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                vm.clean_name(name)

    def test_vmware_disk_and_vmx(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            iso = self.fake_iso(root)
            result = vm.create_vmware(root/'vmware', 'Fusion OS Lab', 4096, 2, 8, iso, None)
            descriptor = (root/'vmware'/'DefenderOS.vmdk').read_text()
            text = (root/'vmware'/'DefenderOS.vmx').read_text()
            self.assertIn('RW 16777216 FLAT "DefenderOS-flat.img" 0', descriptor)
            self.assertIn('firmware = "efi"', text)
            self.assertIn('ethernet0.virtualDev = "vmxnet3"', text)
            self.assertIn('sata0:0.fileName = "DefenderOS.vmdk"', text)
            self.assertIn('usb.present = "FALSE"', text)
            self.assertIn('uefi.secureBoot.enabled = "FALSE"', text)
            self.assertIn('mks.enable3d = "FALSE"', text)
            self.assertEqual((root/'vmware'/'DefenderOS-flat.img').stat().st_size, 8 << 30)
            self.assertEqual(result['vmx'], 'DefenderOS.vmx')
            self.assertEqual(result['nic_model'], 'vmxnet3')

    def test_vmware_protects_existing_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            iso = self.fake_iso(root)
            output = root/'vmware';output.mkdir()
            (output/'DefenderOS.vmx').write_text('DO NOT DESTROY')
            with self.assertRaises(FileExistsError):
                vm.create_vmware(output, 'Fusion OS', 4096, 2, 8, iso, None)
            self.assertEqual((output/'DefenderOS.vmx').read_text(), 'DO NOT DESTROY')

    def test_vmware_sparse_raw_clone(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            raw=self.fake_gpt_raw(root)
            output=root/'vmware'
            vm.create_vmware(output,'Fusion OS',4096,2,8,None,raw)
            self.assertEqual((output/'DefenderOS-flat.img').read_bytes(),raw.read_bytes())

    def test_virtualbox_commands(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);iso=self.fake_iso(root);raw=self.fake_gpt_raw(root)
            output=root/'vbox'
            vm.create_virtualbox(output,'Fusion OS',4096,2,8,iso,raw)
            steps=json.loads((output/'VBoxManage-plan.json').read_text())
            flat=[v for step in steps for v in step]
            self.assertIn('IntelAhci',flat)
            self.assertIn('82540EM',flat)
            self.assertIn('vmsvga',flat)
            self.assertIn('ps2',flat)
            self.assertIn('convertfromraw',flat)
            self.assertIn('--accelerate-3d',flat)
            self.assertNotIn('vmxnet3',flat)
            self.assertNotIn('pvscsi',flat)
            self.assertTrue((output/'Deploy-VirtualBox.ps1').exists())
            self.assertTrue((output/'Deploy-VirtualBox.sh').exists())
            self.assertTrue((output/'DefenderOS-install.iso').exists())

    def test_command_line_does_not_invent_iso(self):
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run([sys.executable,str(SCRIPT),'--hypervisor','both','--output-dir',d+'/demo'],capture_output=True,text=True)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('Provide --iso',p.stderr)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            iso=self.fake_iso(root)
            out=root/'existing';out.mkdir();(out/'retain').write_text('data')
            p=subprocess.run([sys.executable,str(SCRIPT),'--hypervisor','vmware','--output-dir',str(out),'--iso',str(iso)],capture_output=True,text=True)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual((out/'retain').read_text(),'data')

    def test_kernel_contains_cpuid_and_command(self):
        platform=(ROOT/'src/Defender.Kernel/PlatformCompatibilityRuntime.cs').read_text()
        kernel=(ROOT/'src/Defender.Kernel/DefenderKernel.cs').read_text()
        gfx=(ROOT/'src/Defender.Kernel/GraphicsDriverRuntime.cs').read_text()
        for item in ('0x40000000U','VBoxVBoxVBox','VMwareVMware','HypervisorVendorConfirmed','0x80EE'):
            self.assertIn(item,platform)
        for item in ('vmcompat','PrintVirtualMachineCompatibility','AhciBlock.IsReady','NetworkDeviceRuntime.DeviceName'):
            self.assertIn(item,kernel)
        self.assertIn('DefenderGraphicsVendor.VirtualBox',gfx)


if __name__=='__main__':
    unittest.main(verbosity=2)
