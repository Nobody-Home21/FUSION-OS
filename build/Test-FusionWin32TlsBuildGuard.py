#!/usr/bin/env python3
"""Read-only Phase 9 TLS source/build-preflight regression checks.

These checks do not claim NativeAOT compilation or booted guest execution.
"""
from __future__ import annotations
from collections import defaultdict
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'src' / 'Defender.Kernel'
BOOT = ROOT / 'src' / 'Defender.Boot'
MODIFIERS = r'(?:public|internal|private|protected|file|static|unsafe|partial|readonly|ref|sealed|abstract|new)'
DECLARATION = re.compile(rf'(?m)^(?P<modifiers>(?:{MODIFIERS}\s+)*)(?P<kind>class|struct|enum|interface|record)\s+(?P<name>[A-Za-z_]\w*)\b')
checks = []

def require(condition: bool, label: str) -> None:
    if not condition:
        raise AssertionError(label)
    checks.append(label)

def declarations(name: str, contents: str):
    return [(m.group('name'), m.group('kind'), 'partial' in m.group('modifiers').split(), name)
            for m in DECLARATION.finditer(contents)]

def conflicts(file_declarations):
    groups = defaultdict(list)
    for entry in file_declarations:
        groups[entry[0]].append(entry)
    return {
        name: entries for name, entries in groups.items()
        if len(entries) > 1 and not all(item[2] and item[1] == entries[0][1] for item in entries)
    }

for project in (KERNEL, BOOT):
    all_declarations = []
    for source in project.rglob('*.cs'):
        if any(name in ('obj', 'bin') for name in source.parts):
            continue
        all_declarations.extend(declarations(str(source.relative_to(ROOT)), source.read_text(encoding='utf-8-sig')))
    found = conflicts(all_declarations)
    require(not found, f'no conflicting file-scope C# types in {project.name}: {found}')

require(bool(conflicts(declarations('a.cs', 'internal unsafe struct DuplicateTlsStorage {}\n') +
                       declarations('b.cs', 'internal unsafe struct DuplicateTlsStorage {}\n'))),
        'duplicate non-partial structs are rejected')
require(not conflicts(declarations('a.cs', 'internal static unsafe partial class Kernel {}\n') +
                      declarations('b.cs', 'internal static unsafe partial class Kernel {}\n')),
        'intentional partial class declarations are retained')

callback = (KERNEL / 'DefenderWin32TlsRuntime.cs').read_text()
api = (KERNEL / 'DefenderWin32SynchronizationRuntime.cs').read_text()
win = (KERNEL / 'DefenderWin32Runtime.cs').read_text()
limits = (KERNEL / 'UserModeRuntime.cs').read_text()

def once(text: str, pattern: str) -> bool:
    return len(re.findall(pattern, text)) == 1

require(once(callback, r'internal unsafe struct DefenderWin32TlsStorage\b') and
        once(callback, r'private static DefenderWin32TlsStorage s_storage;'),
        'PE image callback TLS pool retains its existing private storage')
require(once(api, r'internal unsafe struct DefenderWin32ApiTlsStorage\b') and
        once(api, r'private static DefenderWin32ApiTlsStorage s_storage;') and
        'DefenderWin32TlsStorage' not in api,
        'Win32 API TLS has independent uniquely named storage')
require('internal const int MaximumProcesses = 128;' in limits and
        'private const int MaxProcesses = UserProcessLimits.MaximumProcesses;' in api,
        'Win32 API TLS capacity follows 128-slot kernel process table')
require('Size = UserProcessLimits.MaximumProcesses * 544' in api and
        'fixed byte Bytes[UserProcessLimits.MaximumProcesses * 544]' in api and
        'private const int RecordBytes = 544;' in api,
        'Win32 TLS storage allocation and record stride remain consistent')
require('Size = UserProcessLimits.MaximumProcesses * 520' in callback and
        'fixed byte Bytes[UserProcessLimits.MaximumProcesses * 520]' in callback,
        'PE TLS callback storage retains its 520-byte record layout')
require('internal fixed ulong Values[64]' in api and
        'internal ulong UsedSlots;' in api and
        'internal uint OwnerThreadId;' in api,
        'Win32 TLS slot value, allocation bitmap, and owner tracking preserved')
for api_name in ('TlsAlloc', 'TlsFree', 'TlsGetValue', 'TlsSetValue'):
    require(f'DefenderWin32SynchronizationRuntime.{api_name}(process, state' in win,
            f'Win32 import dispatcher retains {api_name} implementation')
require('DefenderWin32TlsRuntime.RegisterImageCallbacks' in win and
        'DefenderWin32TlsRuntime.ReleaseProcess(process)' in win,
        'PE TLS image callback registration and cleanup remain reachable')
require('DefenderWin32SynchronizationRuntime.ReleaseProcess(process)' in win,
        'Win32 TLS process cleanup remains reachable')
preflight = (ROOT / 'build' / 'Test-FusionCSharpTypes.ps1').read_text()
syntax = (ROOT / 'build' / 'Test-FusionPowerShellSyntax.ps1').read_text()
firstboot = (ROOT / 'build' / 'Build-FirstBoot.ps1').read_text()
fullbuild = (ROOT / 'build' / 'Build-Everything.ps1').read_text()
fastiso = (ROOT / 'build' / 'Build-IsoFast.ps1').read_text()
require('Get-ChildItem' in preflight and 'partial' in preflight and
        '[C# TYPE COLLISION]' in preflight and "'Defender.Kernel', 'Defender.Boot'" in preflight,
        'read-only C# duplicate-type preflight scans both freestanding projects')
require('Test-FusionCSharpTypes.ps1' in syntax and
        'Test-FusionCSharpTypes.ps1' in fullbuild and
        'Test-FusionCSharpTypes.ps1' in fastiso and
        'Test-FusionCSharpTypes.ps1' in firstboot and
        firstboot.index('Test-FusionCSharpTypes.ps1') < firstboot.index('dotnet', firstboot.index('Test-FusionCSharpTypes.ps1')),
        'preflight runs in both normal launcher and direct first-boot build')
for filename in ('BUILD-EVERYTHING.cmd', 'BUILD-ISO-ONECLICK.cmd'):
    require('-Clean -RecreateVhdx' not in (ROOT / filename).read_text().split('powershell.exe')[-1],
            f'{filename} does not invoke destructive clean')
print(f'PASS FUSION OS TLS build guard: {len(checks)} source and preflight checks; NativeAOT/guest execution unverified.')
