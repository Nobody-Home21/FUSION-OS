#!/usr/bin/env python3
"""Static source-contract gates for the v0.62 Explorer modernization.

These checks do NOT compile the kernel, execute filesystem I/O, or boot the OS.
A VM/real disk verification remains mandatory before release.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('--root', type=Path, default=Path(__file__).resolve().parent.parent)
    cli.add_argument('--output', type=Path)
    args = cli.parse_args()
    root = args.root.resolve()
    kernel = (root / 'src/Defender.Kernel/DefenderKernel.cs').read_text(encoding='utf-8')
    storage = (root / 'src/Defender.Kernel/StorageMutation.cs').read_text(encoding='utf-8')
    profile = (root / 'src/Defender.Kernel/UserProfileRuntime.cs').read_text(encoding='utf-8')
    checks = {
        'capacity_increased_from_32': 'private const int ExplorerCapacity = 256;' in kernel,
        'per_window_navigation_history': 'ExplorerHistoryLengths[ExplorerHistoryCapacity]' in kernel and 'NavigateExplorerHistory' in kernel,
        'editable_rename_dialog': 'BeginExplorerRename' in kernel and 'RENAME ITEM' in kernel and 'StorageStack.RenamePath(' in kernel,
        'new_folder_dialog': 'BeginExplorerNewFolder' in kernel and 'StorageStack.CreateDirectory(' in kernel,
        'address_bar_navigation': 'BeginExplorerAddress' in kernel and 'GO TO FOLDER' in kernel,
        'directory_find': 'BeginExplorerFind' in kernel and 'ExplorerSearchMatches' in kernel,
        'scrolling_and_selection': 'EnsureExplorerSelectionVisible' in kernel and 'ExplorerOffset' in kernel,
        'three_actual_view_modes': 'return 76;' in kernel and 'index < 3' in kernel and '"ICONS"' in kernel and '"DETAILS"' in kernel,
        'file_keybindings': all(x in kernel for x in ('HandleExplorerKey', 'Ps2Input.ControlDown', 'BeginExplorerFind(window)', 'BeginExplorerNewFolder(window)', 'NavigateExplorerUp(window)')),
        'selection_restoration': 'RestoreExplorerRecycleSelection' in kernel and 'RecycleBinCompletionRuntime.Restore' in kernel,
        'recycle_bin_delete_protected': 'if (IsExplorerRecycleRoot(window)) { window->StatusCode = 3; return; }' in kernel,
        'current_theme_colors': 'DefenderThemeRuntime.TextPrimary' in kernel and 'DefenderThemeRuntime.PanelRaised' in kernel,
        'small_window_no_folder_view_overlap': 'if (width >= 480)' in kernel and 'if (filesWidth >= 480 && Hit(' in kernel,
        'package_actions_only_for_package_types': 'ExplorerSelectionIsPackage' in kernel,
        'directory_truncation_reports_error': 'DirectoryListingTruncated' in storage and 'DirectoryListingTruncated' in kernel,
        'invalid_fat_chain_fails_closed': 'return cluster >= 0x0FFFFFF8 && cluster <= 0x0FFFFFFF;' in storage,
        'recursive_delete_fails_closed': 'CollectDirectoryVfatPage(span.FirstCluster, child, 1, 0' in storage and 'if (!recursive) return StorageOperationResult.DirectoryNotEmpty;' in storage,
        'recursive_copy_fails_closed': 'CollectDirectoryVfatPage(source.FirstCluster, entries, 32,' in storage and 'if (!listed)' in storage,
        'recycle_empty_batches': 'while (true)' in profile[profile.index('internal static bool EmptyRecycle'):profile.index('private static bool EnsureDefaultTemplate')],
        'no_invalid_single_backslash_char_literals': re.search(r"\(byte\)'\\'(?!')", kernel) is None,
        'explicit_list_limit': 'window->ExplorerHasMore' in kernel and 'NavigateExplorerPage' in kernel,
    }
    payload = {'type': 'static_source_contract_only', 'passes': sum(checks.values()), 'total': len(checks), 'checks': checks}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    for name, result in checks.items():
        print(f"{'PASS' if result else 'FAIL'}: {name}")
    print(f"Static source contracts: {payload['passes']}/{payload['total']}")
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
