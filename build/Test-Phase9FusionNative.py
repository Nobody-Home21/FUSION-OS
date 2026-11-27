#!/usr/bin/env python3
"""Phase 9 source/PE contract verification; never treats linking as guest execution."""
from pathlib import Path
import re, struct, subprocess, tempfile, shutil, json

ROOT=Path(__file__).resolve().parents[1]
K=ROOT/'src/Defender.Kernel'
T=ROOT/'tests/native-compat'
results=[]
def check(ok, reason):
    if not ok: raise AssertionError(reason)
    results.append(reason)
def run(cmd):
    p=subprocess.run([str(s) for s in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE,text=True)
    if p.returncode: raise RuntimeError(f"{' '.join(map(str,cmd))}\n{p.stdout}\n{p.stderr}")
    return p.stdout
win=(K/'DefenderWin32Runtime.cs').read_text()
file_api=(K/'DefenderWin32FileApiRuntime.cs').read_text()
core=(K/'DefenderWin32CoreApiRuntime.cs').read_text()
shell=(K/'DefenderKernel.cs').read_text()
theme=(K/'DefenderFusionRuntime.cs').read_text()
icons=(K/'DefenderIconAtlas.Generated.cs').read_text()
body=win.split('internal enum DefenderWin32Api : uint',1)[1].split('}',1)[0]
ids={n:int(v) for n,v in re.findall(r'^\s*(\w+)\s*=\s*(\d+)',body,re.M)}
check(len(ids)==len(set(ids.values())), 'unique stable Win32 thunk identifiers')
refs=set()
for f in K.glob('*.cs'):
    refs|=set(re.findall(r'\bDefenderWin32Api\.(\w+)',f.read_text()))
check(not (refs-set(ids)),f'no undefined Win32 API enum symbols: {sorted(refs-set(ids))}')
check(max(ids.values())<256, 'native thunk budget not exceeded')
for name,value in {'ExitProcess':1,'GetProcAddress':23,'RtlTryEnterCriticalSection':213,
                   'CreateFileA':214,'GetFileAttributesW':225,'GetFileSizeEx':226,
                   'SetFilePointerEx':227,'CoTaskMemRealloc':233}.items():
    check(ids.get(name)==value,f'API ID stable: {name}')
for name in ['GetFileSizeEx','SetFilePointerEx','GetFileAttributesExA','GetFileAttributesExW','HeapSize']:
    check(f'"{name}"' in win and f'case DefenderWin32Api.{name}:' in win, f'{name} imported and dispatched')
for name in ['RtlSizeHeap','RtlReAllocateHeap','CoTaskMemRealloc']:
    check(f'"{name}"' in win and f'case DefenderWin32Api.{name}:' in win, f'{name} imported and dispatched')
check('FreeAllocation(process, state, argument1, true)' in win, 'CoTaskMemFree actually releases task memory')
check('sizePointer, 8, true' in file_api and 'Seek(process, descriptor, position, 0)' in file_api,
      'GetFileSizeEx validates user buffer and restores the file offset')
check('unchecked((long)argument2)' in win and 'SetPointerEx' in file_api, 'signed Win64 seek displacement handled')
check('infoLevel != 0' in file_api and 'GetFileInfo(path, length, out uint size' in file_api and
      'result[32 + index]' in file_api, 'GetFileAttributesEx uses supported metadata and bounded output')
check('const string name = "FUSIONOS"' in core, 'Win32 hostname has valid NetBIOS characters')
check('DefenderWin32FileApiRuntime.Flush(process, state, argument1)' in win and
      'if (!StorageStack.Sync()) return Fail(state, ErrorNotSupported);' in file_api,
      'FlushFileBuffers enforces supported persistent storage flush')
for name in ('LonghornJade','LonghornAurora','LonghornGraphite'):
    check('DefenderThemeKind.'+name in theme, f'{name} appearance mode exists')
check('FUSION GLASS (CYAN)' in shell and 'FusionGlassCursorRow' in shell and
      's_cursorScheme = (s_cursorScheme + 1) % 5' in shell,
      'new glass cursor with persistent, reversible 5-scheme selection')
check('DrawJadeDesktopBackdrop' in shell and 'DrawJadeSidebarShortcut' in shell and
      'HandleJadeSidebarClick' in shell and 'FUSION OS' in shell,
      'Longhorn-style shell shortcut hit targets preserved')
check('DefenderThemeRuntime.IsLonghorn' in icons and 'DrawMask(x + 1, y + 1, icon' in icons,
      'light/shadow icon-mask rendering available for all Longhorn modes')
for command in ('clang-cl','lld-link','llvm-objdump'):
    check(shutil.which(command) is not None, 'Windows PE tool available: '+command)
with tempfile.TemporaryDirectory(prefix='fusion-win-pe9-') as directory:
    d=Path(directory)
    run(['clang-cl','/nologo','/c','/GS-','/Zl','/O1',
         '/Fo:'+str(d/'file.obj'),str(T/'windows_file64_smoke.c')])
    for dll in ('kernel32','ntdll','ole32'):
        run(['lld-link','/nologo','/dll','/noentry','/machine:x64','/nodefaultlib',
            '/out:'+str(d/(dll+'.dll')),'/implib:'+str(d/(dll+'.lib')),
            '/def:'+str(T/(dll+'_native.def'))])
    exe=d/'WINFILE.EXE'
    run(['lld-link','/nologo','/machine:x64','/subsystem:console','/entry:mainCRTStartup',
         '/base:0x8000400000','/fixed','/nodefaultlib','/out:'+str(exe),
         str(d/'file.obj'),str(d/'kernel32.lib'),str(d/'ntdll.lib'),str(d/'ole32.lib')])
    raw=exe.read_bytes()
    offset=struct.unpack_from('<I',raw,0x3C)[0]
    check(raw[:2]==b'MZ' and raw[offset:offset+4]==b'PE\0\0', 'compiled real PE32+ executable')
    check(struct.unpack_from('<H',raw,offset+24)[0]==0x20b, '64-bit PE32+ optional header')
    pe=run(['llvm-objdump','-p',str(exe)])
    for name in ('KERNEL32.DLL','NTDLL.DLL','OLE32.DLL','GetFileSizeEx','SetFilePointerEx',
                 'GetFileAttributesExW','HeapSize','RtlSizeHeap','CoTaskMemRealloc','CoTaskMemFree','FlushFileBuffers'):
        check(name in pe, 'compiled PE import: '+name)
    (T/'WINFILE.EXE').write_bytes(raw)

report={ 'phase':'FusionOS-9','source_checks':len(results),'status':'PASS',
        'nativeaot_compiled':False,'guest_executed':False,'iso_built':False,
        'fixture':'tests/native-compat/WINFILE.EXE','checks':results}
(ROOT/'audit').mkdir(exist_ok=True)
(ROOT/'audit/phase9-fusion-native.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'PASS Phase 9: {len(results)} source and compiled PE checks. Guest execution UNVERIFIED.')
