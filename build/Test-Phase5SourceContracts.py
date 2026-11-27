#!/usr/bin/env python3
"""Static structural checks only; NEVER a substitute for NativeAOT build/UEFI boot."""
from pathlib import Path
import sys
root=Path(__file__).resolve().parents[1]
reads={
    'blockcow':(root/'src/Defender.Kernel/BlockCowSnapshot.cs').read_text(),
    'block':(root/'src/Defender.Kernel/BlockDeviceManager.cs').read_text(),
    'transfer':(root/'src/Defender.Kernel/FileOperationsService.cs').read_text(),
    'ipc':(root/'src/Defender.Kernel/PlatformServices.cs').read_text(),
    'windows':(root/'src/Defender.Kernel/DefenderWindowsRuntimeServiceProxy.cs').read_text(),
    'darwin':(root/'src/Defender.Kernel/DefenderMacRuntimeServiceProxy.cs').read_text(),
    'kernel':(root/'src/Defender.Kernel/DefenderKernel.cs').read_text(),
    'boot':(root/'tools/defender_ab_efi.py').read_text(),
    'abi':(root/'ports/compatibility/src/defender_abi_dependencies.c').read_text()
}
checks={
    'COW rejects unqualified independent backing device': all(k in reads['blockcow'] for k in ['Eligible(', 'src.DeviceId != dest.DeviceId', 'BlockDeviceCapabilities.Flush']),
    'COW write barrier is installed in the block manager': 'BlockCowSnapshot.BeforeSourceWrite(' in reads['block'],
    'COW checks source/backing identities after startup': all(k in reads['blockcow'] for k in ['s_sourceDeviceId', 's_backingDeviceId', 's_faulted=true']),
    'COW preserves record before original-source write': all(k in reads['blockcow'] for k in ['WriteSnapshotBackingSector(s_backing,headerLba+1,original)', 'FlushDevice(s_backing)', 'WriteSnapshotBackingSector(s_backing,headerLba,header)']),
    'COW not exposed through a destructive user command': 'snapshotstatus' in reads['kernel'] and 'snapshotcreate' not in reads['kernel'],
    'Transfer service stages directory trees': 'CopyStagedDirectory(' in reads['transfer'] and 'CopyStagedFile(' in reads['transfer'],
    'Transfer service pages directories': 'StorageStack.ListDirectoryPage(source, sourceLength, entries, 8' in reads['transfer'],
    'Transfer service verifies source and staging files': 'DigestPath(target, targetLength' in reads['transfer'] and 'DigestPath(source, sourceLength' in reads['transfer'],
    'Transfer publication uses commit intent': 'BeginCommit(job)' in reads['transfer'] and 'MoveAndRenamePath(stagePath, stageLength' in reads['transfer'],
    'Late cancellation does not misreport published copy': 'directoryPublished ? FileJobState.Completed' in reads['transfer'] and 'filePublished ? FileJobState.Completed' in reads['transfer'],
    'Failed uncertain commit retains staged copy': 'job->State != FileJobState.Committing' in reads['transfer'],
    'IPC connection membership required': all(k in reads['ipc'] for k in ['s_connections', 'GrantConnectionLocked', 'CanAccessPort(port, processId)']),
    'IPC reservation does not overlap normal PID': 'TrustedKernelBrokerId = int.MaxValue' in reads['ipc'],
    'IPC table covers the configured process budget': 'ConnectedClientsPerPort = UserProcessLimits.MaximumProcesses + 1' in reads['ipc'],
    'Windows compatibility broker uses trusted reserved identity': 'IpcManager.TrustedKernelBrokerId' in reads['windows'],
    'Darwin compatibility broker uses trusted reserved identity': 'IpcManager.TrustedKernelBrokerId' in reads['darwin'],
    'Native ABI inspection parses PE import dependencies': 'static int pe(' in reads['abi'] and 'out->format=ABI_PE' in reads['abi'],
    'Native ABI inspection parses Linux DT_NEEDED': 'static int elf64(' in reads['abi'] and 'tag!=1' in reads['abi'],
    'Native ABI inspection parses Mach-O dylib loads': 'static int macho(' in reads['abi'] and 'type==0xc' in reads['abi'],
    'Boot health requires detached Ed25519 verification': 'confirm_signed(' in reads['boot'] and 'verify_document(ticket, trusted_public_key)' in reads['boot'],
    'Boot approval binds to kernel package identity': "ticket['kernel_sha256']" in reads['boot'],
    'Boot approval checks exact boot-state generation': "ticket['generation'] != state['generation']" in reads['boot'],
    'Old untrusted CLI confirmation path disabled': "raise ValueError('Use confirm-signed" in reads['boot'],
}
for item,passed in checks.items():print(('PASS' if passed else 'FAIL')+': '+item)
print(f'{sum(checks.values())}/{len(checks)} passed')
if not all(checks.values()):sys.exit(1)
