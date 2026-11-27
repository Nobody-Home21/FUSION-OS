#!/usr/bin/env python3
"""Production source-contract validator for Fusion Basic Studio."""
from __future__ import annotations
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1]).resolve()
required = [
    'DEFENDER-BASIC-STUDIO.md',
    'tools/Defender.Basic.Core/Defender.Basic.Core.csproj',
    'tools/Defender.Basic.Compiler/Defender.Basic.Compiler.csproj',
    'tools/Defender.Basic.Studio/Defender.Basic.Studio.csproj',
    'ports/defender-basic-runtime/include/defender_basic_runtime.h',
    'ports/defender-basic-runtime/src/defender_basic_runtime.c',
    'ports/defender-basic-native/src/basic_studio.c',
    'ports/defender-basic-native/src/hello_defender_basic.c',
    'build/Build-DefenderBasic.ps1',
    'build/Build-DefenderBasicNative.sh',
    'build/DefenderBasicPayloadIntegrity.ps1',
    'build/Register-DefenderBasicStudio.ps1',
    'REGISTER-DEFENDER-BASIC-STUDIO.cmd',
    'START-DEFENDER-BASIC-STUDIO.cmd',
    'templates/DefenderBasic/HelloApp/HelloApp.dbproj',
    'templates/DefenderBasic/HelloApp/MainForm.dbas',
    'templates/DefenderBasic/BlankApp/BlankApp.dbproj',
    'templates/DefenderBasic/BlankApp/MainForm.dbas',
]
missing = [p for p in required if not (root / p).is_file()]
if missing:
    raise SystemExit('Fusion Basic source is incomplete: ' + ', '.join(missing))

for project_file in [
    root / 'tools/Defender.Basic.Core/Defender.Basic.Core.csproj',
    root / 'tools/Defender.Basic.Compiler/Defender.Basic.Compiler.csproj',
    root / 'tools/Defender.Basic.Studio/Defender.Basic.Studio.csproj',
]:
    ET.parse(project_file)

for project in (root / 'templates/DefenderBasic').glob('*/*.dbproj'):
    data = json.loads(project.read_text(encoding='utf-8'))
    if data.get('schema') != 1 or not data.get('forms') or not data.get('sources'):
        raise SystemExit(f'invalid Fusion Basic template: {project}')
    names: list[str] = []
    for form in data['forms']:
        names.append(form['name'])
        names.extend(c['name'] for c in form.get('controls', []))
    if len({n.lower() for n in names}) != len(names):
        raise SystemExit(f'duplicate form/control identifier in {project}')
    for source in data['sources']:
        source_path = project.parent / source['path']
        if not source_path.is_file():
            raise SystemExit(f'template source is missing: {source_path}')

core_source = '\n'.join(p.read_text(encoding='utf-8') for p in sorted((root / 'tools/Defender.Basic.Core').glob('*.cs')))
for token in [
    'class BasicProjectCompiler', 'class BasicInterpreter', 'class BasicDebugger',
    'class NativeCGenerator', 'class BasicBlockDocument', 'GenerateNativeSource',
    'OptionSafe', 'BasicCapability', 'DefenderElfMarker'
]:
    if token not in core_source:
        raise SystemExit('missing compiler contract: ' + token)

compiler = (root / 'tools/Defender.Basic.Compiler/Program.cs').read_text(encoding='utf-8')
for token in ['"selftest" => SelfTest(options)', 'Fusion Basic compiler self-test passed.', 'Block-to-text round-trip']:
    if token not in compiler:
        raise SystemExit('compiler qualification is incomplete: ' + token)

studio_source = '\n'.join(p.read_text(encoding='utf-8') for p in sorted((root / 'tools/Defender.Basic.Studio').glob('*.cs')))
for token in [
    'class StudioMainForm', 'class DesignerSurface', 'class PreviewForm', 'PropertyGrid',
    'ToggleBreakpoint', 'BuildProjectAsync', 'BasicBlockDocument', 'EditCapabilities'
]:
    if token not in studio_source:
        raise SystemExit('visual Studio contract is incomplete: ' + token)

header = (root / 'ports/native-runtime/include/defenderos_compat.h').read_text(encoding='utf-8')
for token in ['DOS_PLATFORM_SURFACE_CREATE', 'DOS_PLATFORM_POLL_EVENT', 'struct dos_platform_event']:
    if token not in header:
        raise SystemExit('native UI ABI missing: ' + token)

runtime_header = (root / 'ports/defender-basic-runtime/include/defender_basic_runtime.h').read_text(encoding='utf-8')
for token in [
    'DB_CONTROL_TEXTBOX', 'DB_CONTROL_TABCONTROL', 'DB_EVENT_CLICK', 'db_app_begin',
    'db_control_add', 'db_app_run', 'db_builtin_message', 'db_sequence'
]:
    if token not in runtime_header:
        raise SystemExit('Fusion Basic native runtime ABI missing: ' + token)

broker = (root / 'src/Defender.Kernel/ChromiumPlatformBroker.cs').read_text(encoding='utf-8')
if 'ChromiumProcessRole.LinuxApplication' not in broker:
    raise SystemExit('native application UI role is not authorized')

kernel = (root / 'src/Defender.Kernel/DefenderKernel.cs').read_text(encoding='utf-8')
for token in [
    'LaunchDefenderBasicStudio()', 'PROGRAMS/DEVELOPMENT/DEFENDERBASIC/STUDIO.DEXE',
    'SupportedFileKind.BasicProject', '"DBPROJ"', 'Build native Fusion OS apps'
]:
    if token not in kernel:
        raise SystemExit('Fusion OS shell integration is incomplete: ' + token)

fusion = (root / 'src/Defender.Kernel/DefenderFusionRuntime.cs').read_text(encoding='utf-8')
if 'FUSION BASIC STUDIO' not in fusion or 'ResultCount = 16' not in fusion:
    raise SystemExit('Fusion OS search integration is incomplete')

build_everything = (root / 'build/Build-Everything.ps1').read_text(encoding='utf-8')
build_first_boot = (root / 'build/Build-FirstBoot.ps1').read_text(encoding='utf-8')
create_vhdx = (root / 'build/Create-Vhdx.ps1').read_text(encoding='utf-8')
update_system = (root / 'build/Update-InstalledSystem.ps1').read_text(encoding='utf-8')
for source, tokens, description in [
    (build_everything, ['Build-DefenderBasic.ps1', 'DefenderBasicDirectory'], 'master build'),
    (build_first_boot, ['DefenderBasicDirectory', 'Get-DefenderBasicPayloadManifest'], 'first-boot build'),
    (create_vhdx, ['Copy-DefenderBasicPayload', 'DBPROJ=DEFENDER-BASIC-PROJECT'], 'VHDX creation'),
    (update_system, ['Copy-DefenderBasicPayload', 'DEFENDERBASIC'], 'installed-system update'),
]:
    for token in tokens:
        if token not in source:
            raise SystemExit(f'{description} integration is incomplete: {token}')

basic_build = (root / 'build/Build-DefenderBasic.ps1').read_text(encoding='utf-8')
for token in [
    'Invoke-DefenderPython', 'Write-JsonUtf8NoBom', "'selftest'", 'defender-basic-payload-v1',
    'Build-DefenderBasicNative.sh'
]:
    if token not in basic_build:
        raise SystemExit('Fusion Basic build orchestration is incomplete: ' + token)
if '[IO.Path]::GetRelativePath' in basic_build:
    raise SystemExit('Build-DefenderBasic.ps1 uses an API unavailable in Windows PowerShell 5.1')

solution = (root / 'DefenderOS.sln').read_text(encoding='utf-8')
for name in ['Defender.Basic.Core', 'Defender.Basic.Compiler', 'Defender.Basic.Studio']:
    if f'= "{name}"' not in solution:
        raise SystemExit('solution is missing project: ' + name)

script_text = '\n'.join((root / p).read_text(errors='ignore') for p in required if (root / p).suffix in {'.ps1', '.sh', '.py'})
if re.search(r'(?i)docker\s+(build|run|pull)', script_text):
    raise SystemExit('Fusion Basic build must not invoke Docker')

# Lightweight C# source hygiene. The authoritative C# compile occurs in
# Build-DefenderBasic.ps1 with the pinned SDK; this early gate catches truncation
# and binary/control-character corruption without mis-parsing interpolated strings.
for source_file in sorted((root / 'tools').glob('Defender.Basic.*/*.cs')):
    text = source_file.read_text(encoding='utf-8')
    if '\x00' in text or '\r' in text.replace('\r\n', ''):
        raise SystemExit(f'corrupted C# source encoding: {source_file}')
    if text.count('{') != text.count('}'):
        raise SystemExit(f'C# brace count mismatch: {source_file}')
    if not text.rstrip().endswith('}'):
        raise SystemExit(f'C# source appears truncated: {source_file}')

print('Fusion Basic source contracts passed.')
