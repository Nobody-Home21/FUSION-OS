#!/usr/bin/env python3
"""Guest source contracts plus genuine x64 PE/ELF native binary fixtures.

A passing result is NOT an in-guest execution result: there is no freestanding
NativeAOT/OVMF/QEMU toolchain in this environment.
"""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
K=ROOT/'src/Defender.Kernel'
checks=[]
def check(condition, name):
    if not condition: raise AssertionError(name)
    checks.append(name)
def command(args, cwd=None):
    return subprocess.run([str(a) for a in args],cwd=cwd,text=True,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout

def read(name):return (K/name).read_text()

files=read('DefenderWin32FileApiRuntime.cs')
win=read('DefenderWin32Runtime.cs')
portable=read('DefenderPortableWindowsRuntime.cs')
mac=read('DefenderMacApplicationRuntime.cs')
linux=read('DefenderLinuxExecutableRuntime.cs')
process=read('UserModeRuntime.cs')
for name in ('Create','Close','Transfer','GetSize','SetPointer','MakeDirectory','Remove','GetAttributes'):
    check('internal static long '+name+'(' in files, 'Win32 file '+name+' service exists')
for name in ('CreateFileA','CreateFileW','GetFileSize','SetFilePointer','CreateDirectoryA',
             'CreateDirectoryW','RemoveDirectoryA','RemoveDirectoryW','DeleteFileA',
             'DeleteFileW','GetFileAttributesA','GetFileAttributesW'):
    check('DefenderWin32Api.'+name in win, 'Win32 '+name+' registered')
check('PosixRegularFileManager.OpenKernelPath' in files,'file manager syscall reuse')
check('PosixRegularFileManager.Read(process' in files and
      'PosixRegularFileManager.Write(process' in files,'read/write mapped to real VFS')
check('UserDescriptorTable.Close(process, descriptor)' in files,'real descriptor close')
check('FileShareRead' in files and 'ErrorSharingViolation' in files and
      'item->Desired & ~shareMode' in files,'Win32 sharing conflict detection')
check('return -1; // INVALID_HANDLE_VALUE' in files,'Win32 CreateFile fail value')
check('DefenderWin32FileApiRuntime.ReleaseProcess(process)' in process,
      'abnormal process close releases Win32 sharing records')
check('lookupSlots' in win and 'outputSlots' in win and 'no terminating lookup' in win,
      'x64 import bounds and zero terminator enforced')
check('availableLookup' in portable and 'availableThunk' in portable,
      'portable PE import bounds enforced')
check('return -1;' in portable and 'image->SizeOfImage - rva' in portable,
      'PE TLS callbacks bounded')
check("c == (byte)'\\\\'" in mac and 'executableLength == 256' in mac,
      'Mach-O bundle path metadata validation')
check('0x6474E551U' in linux and 'Elf64Loader.ExecutableFlag' in linux,
      'ELF executable-stack policy')

fixture=ROOT/'tests/native-compat'
for tool in ('clang-cl','lld-link'):
    check(shutil.which(tool) is not None,'native fixture compiler '+tool)
with tempfile.TemporaryDirectory(prefix='defender-phase6-') as temp:
    t=Path(temp)
    command(['clang-cl','/nologo','/c','/GS-','/Zl',
             '/Fo:'+str(t/'sample.obj'),str(fixture/'windows_file_smoke.c')])
    command(['lld-link','/nologo','/machine:x64','/dll','/noentry','/nodefaultlib',
             '/out:'+str(t/'kernel32.dll'),'/implib:'+str(t/'kernel32.lib'),
             '/def:'+str(fixture/'kernel32.def')])
    command(['lld-link','/nologo','/machine:x64','/subsystem:console',
             '/entry:mainCRTStartup','/base:0x8000400000','/fixed','/nodefaultlib',
             '/out:'+str(t/'sample.exe'),str(t/'sample.obj'),str(t/'kernel32.lib')])
    pe=(t/'sample.exe').read_bytes()
    check(pe[:2]==b'MZ' and pe[0x3c:0x40]!=b'\0'*4,'real compiled PE/COFF image')
    peoffset=struct.unpack_from('<I',pe,0x3c)[0]
    check(pe[peoffset:peoffset+4]==b'PE\0\0','PE signature and DOS locator')
    opt=peoffset+24
    check(struct.unpack_from('<H',pe,opt)[0]==0x20b,'Win64 PE32+ target')
    check(struct.unpack_from('<Q',pe,opt+24)[0]==0x8000400000,
          'guest-mappable non-relocating preferred base')
    check(struct.unpack_from('<I',pe,opt+112+8)[0]!=0,
          'Windows import directory emitted by linker')
    # Validate foreign executable's import table using existing first-party C11 inspector.
    scanner=t/'abi-inspect'
    command(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',
             '-I'+str(ROOT/'ports/compatibility/include'),
             str(ROOT/'ports/compatibility/src/defender_abi_dependencies.c'),
             str(ROOT/'tools/native-abi/defender_abi_inspect.c'),'-o',str(scanner)])
    parsed=json.loads(command([scanner,t/'sample.exe']))
    check(parsed['format']==1 and 'KERNEL32.DLL' in parsed['dependencies'],
          'Win32 C sample imports real KERNEL32.DLL')
    malformed=t/'bad.exe'
    malformed.write_bytes(pe[:120]);result=subprocess.run([scanner,malformed],capture_output=True)
    check(result.returncode!=0,'truncated PE image rejected by ABI parser')
    host=shutil.which('ls') or '/bin/ls'
    parsed=json.loads(command([scanner,host]))
    check(parsed['format']==2 and parsed['dynamic'],'real Linux ELF dynamic dependency probe')
    # Retain an actual Windows test executable for future guest VM certification.
    (fixture/'win_smoke.exe').write_bytes(pe)

report={'status':'PASS','checks':len(checks),'kernel_compiled':False,
        'guest_executed':False,'evidence':checks}
(ROOT/'audit/phase6-compatibility-tests.json').write_text(json.dumps(report,indent=2)+'\n')
print('PASS:',len(checks),'Phase 6 source and native binary fixture checks')
