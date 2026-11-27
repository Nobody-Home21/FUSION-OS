#!/usr/bin/env python3
"""Static guards for phase-2 kernel source changes; not a kernel build/boot test."""
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'src/Defender.Kernel'
k = (SRC/'DefenderKernel.cs').read_text()
st = (SRC/'StorageStack.cs').read_text()
fat = (SRC/'StorageMutation.cs').read_text()
jobs = (SRC/'FileOperationsService.cs').read_text()
posix = (SRC/'PosixIoFoundation.cs').read_text()
profile = (SRC/'UserProfileRuntime.cs').read_text()
recycle = (SRC/'ShellCompletionRuntime.cs').read_text()
health = (SRC/'SystemHealthReport.cs').read_text()
checks = {
    'directory_paging_fat32_total_has_more': 'CollectDirectoryVfatPage(' in fat and 'out int totalCount, out bool hasMore' in fat,
    'directory_paging_aggregate_mounts': 'totalCount = physicalCount + mounts;' in st,
    'directory_paging_explorer': 'window->ExplorerPageStart' in k and 'NavigateExplorerPage' in k,
    'directory_find_all_pages': 'int global = offset + i;' in k and 'ListDirectoryPage(window->ExplorerPath' in k,
    'directory_paging_posix_getdents': 'item->Offset = (ulong)(start + index);' in posix and 'entries, 32, start, out count, out total' in posix,
    'directory_paging_shortcut_seed': 'ListDirectoryPage(source, sourceLength, entries, 32,' in profile,
    'directory_paging_recycle_policy': 'ListDirectoryPage(root, rootLength,' in recycle,
    'recursive_delete_first_child_rescan': 'CollectDirectoryVfatPage(span.FirstCluster, child, 1, 0,' in fat,
    'recursive_copy_pages_all_files': 'pageOffset += count;' in fat,
    'file_queue_bounded': 'MaximumJobs = 256' in jobs and 'FileJobState.Paused' in jobs,
    'file_queue_cancellable': 'job->CancelRequested = 1;' in jobs and 'job->State = FileJobState.Canceled;' in jobs,
    'file_queue_uses_sha256': 'DefenderCrypto.Sha256Initialize' in jobs and 'DigestPath(staging' in jobs,
    'file_queue_staged_publish': 'stagingName[0]' in jobs and 'StorageStack.MoveAndRenamePath(staging' in jobs,
    'file_queue_handles_conflicts': 'FileCollisionPolicy.KeepBoth' in jobs and 'DestinationExists' in jobs,
    'file_queue_clipboard_multi': 'ExplorerSelected[ExplorerCapacity]' in k and 'FileOperationsService.CanAccept(count)' in k,
    'file_queue_pause_ui': 'FileOperationsService.Pause(latestJob)' in k and 'FileOperationsService.Cancel(latestJob)' in k,
    'support_report_export': 'SystemHealthReport.Export()' in k and 'SUPPORT.TXT' in health,
    'support_security_limitations_visible': 'AsymmetricVerifierAvailable' in health and 'HMAC shared-secret' in health,
    'secure_update_transport_still_disabled': 's_tlsAvailable = false;' in (SRC/'PlatformServices.cs').read_text(),
    'snapshot_restore_available': (ROOT/'tools/defender_recovery.py').is_file(),
    'boot_guard_available': (ROOT/'tools/defender_boot_guard.py').is_file(),
    'signed_package_sdk_available': (ROOT/'tools/defender_app_sdk.py').is_file(),
}
for name, ok in checks.items():
    print(('PASS' if ok else 'FAIL') + ': ' + name)
print(f'Phase-2 static source contracts: {sum(checks.values())}/{len(checks)}')
if '--output' in sys.argv:
    path = Path(sys.argv[sys.argv.index('--output') + 1])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'type':'static_contract_not_runtime', 'checks':checks}, indent=2))
sys.exit(0 if all(checks.values()) else 1)
