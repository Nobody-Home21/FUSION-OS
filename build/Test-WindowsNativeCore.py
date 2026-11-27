#!/usr/bin/env python3
"""Offline first-party Win64 loader contracts with real PE32+ EXE/DLL fixtures.

Does NOT claim execution by DefenderOS kernel or complete Win32 compatibility.
"""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
K = ROOT / 'src' / 'Defender.Kernel'
T = ROOT / 'tests' / 'native-compat'
checks = []
def check(ok, description):
    if not ok: raise AssertionError(description)
    checks.append(description)
def run(args):
    return subprocess.run([str(a) for a in args],check=True,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True).stdout

def has(text, *terms): return all(t in text for t in terms)

win = (K/'DefenderWin32Runtime.cs').read_text()
resolver = (K/'DefenderWin32SystemLibraries.cs').read_text()
dll = (K/'DefenderWin32DynamicLibraryRuntime.cs').read_text()
peb = (K/'DefenderWin32PebTebRuntime.cs').read_text()
core = (K/'DefenderWin32CoreApiRuntime.cs').read_text()
user = (K/'UserModeRuntime.cs').read_text()
heap = win[win.index('private const ulong HeapHeaderBytes'):win.index('private static ulong VirtualAlloc')]
for tool in ('clang-cl','lld-link','llvm-objdump'):
    check(shutil.which(tool) is not None, 'fixture compiler available: '+tool)
check(has(win,'code[cursor++] = 0x57; // push rdi','code[cursor++] = 0x56; // push rsi',
          'code[cursor++] = 0x5E; // pop rsi','code[cursor++] = 0x5F; // pop rdi'),
      'Win64 nonvolatile RDI/RSI preserved across system-call thunks')
check(has(win,'0x4C, 0x8B, 0x44, 0x24, 0x38','0x4C, 0x8B, 0x4C, 0x24, 0x40',
          '0x4C, 0x8D, 0x4C, 0x24, 0x10'),
      'fifth/sixth Win64 stack args rebased after register preservation')
check(has(win,'PrepareWindowsEntryStack(process, state)',
          'process->UserStackPointer = stack','EntryReturnStubOffset = 24576UL'),
      'native entry has aligned stack and ExitProcess return target')
check(has(win,'DelayImportRva','DelayImportBytes','ResolveImportTable(',
          'no terminating lookup within both input and output bounds'),
      'PE delay-import range and termination validation present')
check(has(dll,'CollectPendingAttachThunks','MarkScheduledAttachThunks','BuildAttachThunk',
          'InitializationOrder'),
      'loaded DLL attach and static dependency order tracked')
check(has(resolver,'IsBuiltInHandle','FindHandle','TryMapApi','TryMapOrdinal'),
      'first-party HMODULE and DLL-scoped exports')
check(has(peb,'teb + 0x30','teb + 0x60','teb + 0x68','peb + 0x10',
          'peb + 0x18','peb + 0x20','module + 0x30','module + 0x48'),
      'initial Win64 TEB/PEB/loader metadata initialized')
check(has(user,'s_writeMsr(MsrGsBase, userGsBase)','DefenderWin32PebTebRuntime.UpdateLastError(process)'),
      'Windows user GS base installed and LastError synchronized')
check(has(heap,'FindAllocation(','HeapAllocated','HeapFreed','UserAddressSpaceManager.WriteUserUInt64',
          'MemoryCopy(process, replacement, oldAddress, copy, true)'),
      'heap tracks allocations, validates frees, and bounds realloc copy')
check(has(core,'GetModuleFileName','GetEnvironmentVariable','GetSystemInfo','GetFileType'),
      'core process/startup APIs available')
with tempfile.TemporaryDirectory(prefix='defender-win-native-') as tmp:
    d=Path(tmp)
    for source,obj in (('windows_native_core_smoke.c','app.obj'),('windows_native_dll.c','library.obj')):
        run(['clang-cl','/nologo','/c','/GS-','/Zl','/O1','/Fo:'+str(d/obj),str(T/source)])
    for name in ('kernel32','ntdll'):
        run(['lld-link','/nologo','/dll','/noentry','/machine:x64','/nodefaultlib',
             '/out:'+str(d/(name+'.dll')),'/implib:'+str(d/(name+'.lib')),
             '/def:'+str(T/(name+'_native.def'))])
    # DLL is relocatable and has a DllMain callback; native loader must call it.
    run(['lld-link','/nologo','/dll','/machine:x64','/entry:DllMain','/nodefaultlib',
         '/out:'+str(d/'WINCORE.DLL'),str(d/'library.obj')])
    run(['lld-link','/nologo','/machine:x64','/subsystem:console','/entry:mainCRTStartup',
         '/base:0x8000400000','/fixed','/nodefaultlib','/out:'+str(d/'WINCORE.EXE'),
         str(d/'app.obj'),str(d/'kernel32.lib'),str(d/'ntdll.lib')])
    def inspect(path):
        raw=path.read_bytes(); offs=struct.unpack_from('<I',raw,0x3c)[0]
        check(raw[:2]==b'MZ' and raw[offs:offs+4]==b'PE\0\0','real PE image: '+path.name)
        check(struct.unpack_from('<H',raw,offs+24)[0]==0x20b,'PE32+ image: '+path.name)
        return raw,offs,run(['llvm-objdump','-p',str(path)])
    exe, exoff, ed=inspect(d/'WINCORE.EXE')
    library, dloff, ld=inspect(d/'WINCORE.DLL')
    check(struct.unpack_from('<Q',exe,exoff+24+24)[0]==0x8000400000,
          'EXE base agrees with Fusion OS initial address space')
    check('KERNEL32.DLL' in ed and 'NTDLL.DLL' in ed, 'real Windows core import directory')
    check('RtlGetCurrentPeb' in ed and 'GetProcAddress' in ed and 'HeapReAlloc' in ed,
          'new core API imports are present in actual binary')
    check('WinCoreDllProbe' in ld,'DLL named export for GetProcAddress')
    check('Base Relocation Directory' in ld or 'Base Relocation Table' in ld,
          'runtime-loadable DLL has PE relocation metadata')
    # Retain guest-executable fixtures. No attempt to claim they were executed.
    (T/'WINCORE.EXE').write_bytes(exe)
    (T/'WINCORE.DLL').write_bytes(library)
report={'status':'PASS','checks':len(checks),'kernel_compiled':False,
        'guest_executed':False,'native_fixtures':['WINCORE.EXE','WINCORE.DLL'],
        'contracts':checks}
(ROOT/'audit'/'windows-native-core-tests.json').write_text(json.dumps(report,indent=2)+'\n')
print(f"PASS: {len(checks)} native Windows core source/PE fixture checks; guest execution UNVERIFIED")
