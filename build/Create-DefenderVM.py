#!/usr/bin/env python3
"""Create conservative VirtualBox/VMware Workstation guest profiles for FUSION OS.

No claims of bootability: a separately compiled bootable ISO or installed GPT
image is mandatory. Real guest device readiness must be checked with vmcompat.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

DEFAULT_GIB = 16
CHUNK = 1024 * 1024


def clean_name(name):
    if not (1 <= len(name) <= 64) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._ -]*', name):
        raise ValueError('VM name must be 1-64 letters, digits, spaces, periods, underscores or hyphens')
    if name.rstrip('. ') != name or name in ('.', '..'):
        raise ValueError('unsafe VM name')
    return name


def inspect_boot_media(iso=None, raw=None):
    if not iso and not raw:
        raise ValueError('Provide --iso (UEFI installer) or --raw (installed GPT disk); cannot create a bootable OS without media')
    if iso:
        iso = Path(iso).expanduser().resolve(strict=True)
        if not iso.is_file() or iso.stat().st_size < 32774:
            raise ValueError('ISO file is too small')
        with iso.open('rb') as f:
            f.seek(32769)
            if f.read(5) != b'CD001':
                raise ValueError('ISO9660 primary volume descriptor not found; supply a genuine bootable ISO')
    if raw:
        raw = Path(raw).expanduser().resolve(strict=True)
        if not raw.is_file() or raw.stat().st_size < 1024 * 1024 or raw.stat().st_size % 512:
            raise ValueError('raw disk must be at least 1 MiB and 512-byte-sector aligned')
        with raw.open('rb') as f:
            f.seek(510)
            mbr = f.read(2)
            f.seek(512)
            gpt = f.read(8)
        if mbr != b'\x55\xaa' or gpt != b'EFI PART':
            raise ValueError('raw disk must contain a protective MBR and GPT header')
    return iso, raw


def copy_sparse(src, dest):
    if src == dest:
        raise ValueError('source disk and destination cannot be identical')
    if dest.exists():
        raise FileExistsError(f'destination already exists: {dest}')
    length = src.stat().st_size
    with src.open('rb') as s, dest.open('xb') as d:
        while True:
            b = s.read(CHUNK)
            if not b:
                break
            if any(b):
                d.write(b)
            else:
                d.seek(len(b), os.SEEK_CUR)
        d.truncate(length)
        d.flush()
        os.fsync(d.fileno())
    return length


def write_file_exclusive(path, data):
    with path.open('x', encoding='utf-8', newline='\n') as f:
        f.write(data)


def make_vmdk_descriptor(sectors, backing):
    if sectors < 2048 or sectors >= (1 << 40):
        raise ValueError('invalid disk sectors')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', backing):
        raise ValueError('unsafe extent name')
    heads, sectors_per_track = 255, 63
    cylinders = min(16383, max(1, sectors // (heads * sectors_per_track)))
    return ('# Disk DescriptorFile\nversion=1\nencoding="UTF-8"\n'
            'CID=fffffffe\nparentCID=ffffffff\ncreateType="monolithicFlat"\n\n'
            f'RW {sectors} FLAT "{backing}" 0\n\n'
            '# The disk uses the emulated SATA controller in the VMX.\n'
            'ddb.virtualHWVersion = "17"\n'
            f'ddb.geometry.cylinders = "{cylinders}"\n'
            f'ddb.geometry.heads = "{heads}"\n'
            f'ddb.geometry.sectors = "{sectors_per_track}"\n'
            'ddb.adapterType = "ide"\n')


def vmx_value(s):
    # VMware VMX parser uses quoted values: avoid injection through filenames.
    if '\n' in s or '\r' in s or '"' in s or '\\' in s:
        raise ValueError('unsafe VMX value; paths with quotes/backslashes are not supported in VMware media names')
    return s


def create_vmware(out, name, memory, cpus, gib, iso, raw, nic_model="vmxnet3"):
    if nic_model not in ("vmxnet3", "e1000", "e1000e"):
        raise ValueError("unsupported VMware virtual NIC model")
    out.mkdir(parents=True, exist_ok=False)
    disk = out / 'DefenderOS-flat.img'
    if raw:
        copy_sparse(raw, disk)
    else:
        with disk.open('xb') as f:
            f.truncate(gib * (1 << 30))
    disk_bytes = disk.stat().st_size
    write_file_exclusive(out / 'DefenderOS.vmdk', make_vmdk_descriptor(disk_bytes // 512, disk.name))
    if iso:
        shutil.copyfile(iso, out / 'DefenderOS-install.iso')
    conf = {
        '.encoding': 'UTF-8',
        'config.version': '8',
        'virtualHW.version': '17',
        'displayName': name,
        'guestOS': 'other-64',
        'firmware': 'efi',
        'uefi.secureBoot.enabled': 'FALSE',
        'memsize': str(memory),
        'numvcpus': str(cpus),
        'mks.enable3d': 'FALSE',
        'svga.autodetect': 'TRUE',
        'svga.vramSize': '134217728',
        'sata0.present': 'TRUE',
        'sata0:0.present': 'TRUE',
        'sata0:0.fileName': 'DefenderOS.vmdk',
        'ethernet0.present': 'TRUE',
        'ethernet0.connectionType': 'nat',
        'ethernet0.virtualDev': nic_model,
        'ethernet0.addressType': 'generated',
        'usb.present': 'FALSE',
        'ehci.present': 'FALSE',
        'usb_xhci.present': 'FALSE',
        'sound.present': 'FALSE',
        'tools.syncTime': 'FALSE',
        'disk.EnableUUID': 'TRUE',
        'bios.bootDelay': '1000',
    }
    if iso:
        conf.update({'sata0:1.present': 'TRUE', 'sata0:1.deviceType': 'cdrom-image',
                     'sata0:1.fileName': 'DefenderOS-install.iso'})
    write_file_exclusive(out / 'DefenderOS.vmx', ''.join(f'{key} = "{vmx_value(value)}"\n' for key, value in conf.items()))
    return {'profile': 'vmware-workstation', 'vmx': 'DefenderOS.vmx', 'disk': 'DefenderOS.vmdk',
            'boot_media': 'DefenderOS-install.iso' if iso else 'installed raw GPT disk',
            'nic_model': nic_model,
            'warning': 'Requires VMware guest verification of NIC DMA, link and DHCP; all supported adapters auto-bind in FUSION OS.'}


def vbox_commands(name, out, memory, cpus, gib, iso, raw):
    vdi = str(out / 'DefenderOS.vdi')
    cmd = [
        ['createvm', '--name', name, '--ostype', 'Other_64', '--register', '--basefolder', str(out)],
        ['modifyvm', name, '--firmware', 'efi', '--chipset', 'piix3', '--ioapic', 'on',
         '--memory', str(memory), '--cpus', str(cpus), '--vram', '128',
         '--graphicscontroller', 'vmsvga', '--accelerate-3d', 'off',
         '--mouse', 'ps2', '--keyboard', 'ps2', '--nic1', 'nat', '--nic-type1', '82540EM',
         '--audio', 'none', '--rtc-use-utc', 'on', '--boot1', 'dvd' if iso else 'disk',
         '--boot2', 'disk' if iso else 'none'],
        ['storagectl', name, '--name', 'Defender SATA', '--add', 'sata',
         '--controller', 'IntelAhci', '--portcount', '2'],
    ]
    if raw:
        cmd.append(['convertfromraw', str(raw), vdi, '--format', 'VDI'])
    else:
        cmd.append(['createmedium', 'disk', '--filename', vdi, '--size', str(gib * 1024), '--format', 'VDI'])
    cmd.append(['storageattach', name, '--storagectl', 'Defender SATA', '--port', '0',
                '--device', '0', '--type', 'hdd', '--medium', vdi])
    if iso:
        cmd.append(['storageattach', name, '--storagectl', 'Defender SATA', '--port', '1',
                    '--device', '0', '--type', 'dvddrive', '--medium', str(iso)])
    return cmd


def create_virtualbox(out, name, memory, cpus, gib, iso, raw, execute=False, command='VBoxManage'):
    out.mkdir(parents=True, exist_ok=False)
    iso_copy = out / 'DefenderOS-install.iso' if iso else None
    raw_copy = out / 'DefenderOS-installed.img' if raw else None
    if iso:
        shutil.copyfile(iso, iso_copy)
    if raw:
        copy_sparse(raw, raw_copy)
    cmds = vbox_commands(name, out, memory, cpus, gib, iso_copy, raw_copy)
    write_file_exclusive(out / 'VBoxManage-plan.json', json.dumps(cmds, indent=2) + '\n')
    shell = ['#!/bin/sh', 'set -eu', 'command -v VBoxManage >/dev/null || { echo "VBoxManage missing" >&2; exit 1; }']
    shell += ['VBoxManage ' + shlex.join(args) for args in cmds]
    write_file_exclusive(out / 'Deploy-VirtualBox.sh', '\n'.join(shell) + '\n')
    (out / 'Deploy-VirtualBox.sh').chmod(0o755)
    # PowerShell interprets arguments as argv arrays, not as source expressions.
    ps = '''$ErrorActionPreference = "Stop"
$cmd = Get-Command VBoxManage -ErrorAction Stop
$steps = Get-Content -LiteralPath (Join-Path $PSScriptRoot "VBoxManage-plan.json") -Raw | ConvertFrom-Json
foreach ($step in $steps) {
    $argv = [string[]]@($step)
    & $cmd.Source @argv
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage failed ($LASTEXITCODE): $($argv[0])" }
}
Write-Host "VirtualBox machine registered. Boot only with valid Fusion OS installation media."
'''
    write_file_exclusive(out / 'Deploy-VirtualBox.ps1', ps)
    if execute:
        executable = shutil.which(command)
        if not executable:
            raise RuntimeError('VBoxManage not installed: generated plan is ready but machine was NOT created')
        for command_args in cmds:
            subprocess.run([executable, *command_args], check=True)
    return {'profile': 'oracle-virtualbox', 'execution': 'executed' if execute else 'command plan only',
            'plan': 'VBoxManage-plan.json', 'powershell': 'Deploy-VirtualBox.ps1',
            'shell': 'Deploy-VirtualBox.sh', 'warning': 'Requires VirtualBox on host and real EFI guest boot validation.'}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hypervisor', choices=('virtualbox', 'vmware', 'both'), required=True)
    p.add_argument('--name', default='Fusion OS')
    p.add_argument('--output-dir', required=True)
    p.add_argument('--iso', help='Prebuilt UEFI-bootable installer ISO; never automatically fabricated')
    p.add_argument('--raw', help='Already installed GPT disk image (raw sectors)')
    p.add_argument('--memory-mib', type=int, default=4096)
    p.add_argument('--cpus', type=int, default=2)
    p.add_argument('--disk-gib', type=int, default=DEFAULT_GIB)
    p.add_argument('--vmware-nic', choices=('vmxnet3','e1000','e1000e'), default='vmxnet3',
                   help='VMware virtual hardware model; FUSION OS automatically binds its detected native driver')
    p.add_argument('--execute-vbox', action='store_true', help='Actually run VBoxManage (default: generate scripts)')
    args = p.parse_args(argv)
    try:
        name = clean_name(args.name)
        if not 2048 <= args.memory_mib <= 131072 or not 1 <= args.cpus <= 32 or not 8 <= args.disk_gib <= 1024:
            raise ValueError('memory must be 2048..131072 MiB, CPUs 1..32, disk 8..1024 GiB')
        iso, raw = inspect_boot_media(args.iso, args.raw)
        out = Path(args.output_dir).expanduser().resolve()
        if out.exists() and any(out.iterdir()):
            raise FileExistsError(f'output directory is not empty: {out}')
        out.mkdir(parents=True, exist_ok=True)
        results = {}
        if args.hypervisor in ('vmware', 'both'):
            results['vmware'] = create_vmware(out / 'VMware-Workstation', name, args.memory_mib,
                                              args.cpus, args.disk_gib, iso, raw, args.vmware_nic)
        if args.hypervisor in ('virtualbox', 'both'):
            results['virtualbox'] = create_virtualbox(out / 'Oracle-VirtualBox', name, args.memory_mib,
                            args.cpus, args.disk_gib, iso, raw, args.execute_vbox)
        manifest = {'schema': 'defenderos-vm-profiles-v1', 'boot_status': 'UNTESTED',
                    'guest_native_driver_verification': 'NOT PERFORMED',
                    'media_kind': 'installed-gpt-raw' if raw else 'installer-iso',
                    'profiles': results, 'guest_validation_command': 'vmcompat'}
        write_file_exclusive(out / 'defender-vm-manifest.json', json.dumps(manifest, indent=2) + '\n')
        print(json.dumps(manifest, indent=2))
        return 0
    except (ValueError, FileNotFoundError, FileExistsError, OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'VM creation failed safely: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
