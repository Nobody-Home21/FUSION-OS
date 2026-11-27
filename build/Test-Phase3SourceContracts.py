#!/usr/bin/env python3
"""Kernel SOURCE-level contracts. No compilation, emulation or device I/O."""
from pathlib import Path
import json,sys
R=Path(__file__).resolve().parents[1]
S=R/'src/Defender.Kernel'
def read(n):return (S/n).read_text()
files={name:read(name) for name in ('ReadOnlyFileSystems.cs','DeviceStorageManagement.cs','StorageStack.cs',
                                    'FileJobJournal.cs','FileOperationsService.cs','GlobalFileSearchService.cs',
                                    'DefenderKernel.cs','SystemHealthReport.cs')}
f=files
checks={
 'vfs_ext4_paged':'Ext4FileSystem.ListDirectoryPage(relative' in f['StorageStack.cs'],
 'vfs_apfs_paged':'ApfsReadOnlyFileSystem.ListDirectoryPage(relative' in f['StorageStack.cs'],
 'vfs_iso9660_paged':'Iso9660FileSystem.ListDirectoryPage(relative' in f['StorageStack.cs'],
 'vfs_squashfs_ero_fs_paged':f['StorageStack.cs'].count('LinuxImageReadOnlyFileSystem.ListDirectoryPage(relative')==2,
 'ext4_scans_complete_pages':'position < size && ok' in f['DeviceStorageManagement.cs'] and 'totalCount++' in f['DeviceStorageManagement.cs'],
 'iso9660_page_count':'out Node found, int pageOffset, out int totalCount' in f['ReadOnlyFileSystems.cs'],
 'apfs_inventory_scope_explicit':'APFS currently exposes verified container inventory' in f['DeviceStorageManagement.cs'],
 'erofs_squash_inventory_scope_explicit':'totalCount = 2;' in f['ReadOnlyFileSystems.cs'],
 'journal_reserved_system_path':'SYSTEM/XFJOBS/' in f['FileJobJournal.cs'],
 'journal_boot_scan':'InterruptedFromPreviousBoot' in f['FileJobJournal.cs'] and 'ListDirectoryPage(dir, dirLen' in f['FileJobJournal.cs'],
 'journal_id_persists_across_boot':'s_nextId = FileJobJournal.HighestId + 1;' in f['FileOperationsService.cs'],
 'journal_commit_intent_before_publish':'allowed = FileJobJournal.Write(job);' in f['FileOperationsService.cs'] and 'BeginCommit(job)' in f['FileOperationsService.cs'],
 'journal_checksum_torn_record_detection':'record->Checksum == Checksum(record)' in f['FileJobJournal.cs'],
 'journal_no_unverified_auto_replay':'No automatic rollback of unknown states' in f['FileJobJournal.cs'],
 'no_durable_flush_false_claim':'BlockDeviceManager.PrimarySupportsFlush' in f['FileJobJournal.cs'],
 'global_search_paged_read':'StorageStack.ListDirectoryPage(frame->Path' in f['GlobalFileSearchService.cs'],
 'global_search_bounded':'const int ScanLimit = 100000;' in f['GlobalFileSearchService.cs'] and 'PARTIAL RESULTS' in f['GlobalFileSearchService.cs'],
 'global_search_shell':'RunGlobalFileSearch(line + argument' in f['DefenderKernel.cs'],
 'transfer_status_shell':'FileOperationsService.PrintStatus()' in f['DefenderKernel.cs'],
 'transfer_control_shell':'FileOperationsService.Cancel(id)' in f['DefenderKernel.cs'],
 'support_export_exposes_recovery_state':'FileJobJournal.InterruptedFromPreviousBoot' in f['SystemHealthReport.cs'],
 'host_durable_service_present':(R/'tools/defender_durable_transfers.py').is_file(),
 'host_boot_smoke_present':(R/'tools/defender_vm_boot_smoke.py').is_file(),
 'host_managed_app_install_present':(R/'tools/defender_managed_app_install.py').is_file(),
}

def braces_balanced(source):
    # A simple structural sanity check that strips comments/normal string
    # tokens. It is NOT a replacement for the C# compiler.
    depth=[]; state='normal';i=0
    while i<len(source):
        c=source[i];n=source[i+1] if i+1<len(source) else ''
        if state=='normal':
            if c=='/' and n=='/':state='line';i+=1
            elif c=='/' and n=='*':state='block';i+=1
            elif c=='"':state='string'
            elif c=="'":state='char'
            elif c in '([{':depth.append(c)
            elif c in ')]}':
                if not depth or depth.pop() != {')':'(',']':'[','}':'{'}[c]:return False
        elif state=='line':
            if c=='\n':state='normal'
        elif state=='block':
            if c=='*' and n=='/':state='normal';i+=1
        elif state in ('string','char'):
            if c=='\\':i+=1
            elif c==('"' if state=='string' else "'"):state='normal'
        i+=1
    return not depth and state in ('normal','line')

for name,source in files.items():
    if name=='DefenderKernel.cs':continue # many pre-existing verbatim/interpolated forms
    checks['lexical_balance_'+name]=braces_balanced(source)
for name,okay in checks.items():print(('PASS' if okay else 'FAIL')+': '+name)
report={'verification':'static source contracts, NOT kernel compile or boot',
        'passed':sum(checks.values()),'total':len(checks),'checks':checks}
if '--output' in sys.argv:
    i=sys.argv.index('--output');Path(sys.argv[i+1]).write_text(json.dumps(report,indent=2))
print('Phase 3 static source checks:',report['passed'],'/',report['total'])
sys.exit(0 if all(checks.values()) else 1)
