# Universal Runtime Windows Path Namespace Hotfix

## Failure class

The universal runtime is composed on ext4, where filenames such as
`App::Cpan.3pm` are valid. The staged image is then exported through a Windows
build tree, where `:` is a Win32-forbidden filename character and may also be
interpreted as an NTFS alternate-data-stream delimiter.

The previous portable namespace controls normalized case-colliding files and
directories, but did not normalize the complete Win32 component contract.
Consequently, the final PowerShell verifier rejected:

`SYSTEM/RUNTIME/LINUX/usr/libexec/darling/usr/share/man/man3/App::Cpan.3pm`

## Permanent correction

Win32 path normalization now occurs in `RuntimePlanner.normalize_portable_paths`
before directory merging, file collision handling, staging, smoke tests,
manifest generation, or NTFS export.

For inert static resources only, source components are translated with a
reversible UTF-8 byte escape. The production failure becomes:

`App::Cpan.3pm` -> `App~3A~3ACpan.3pm`

The literal escape marker is escaped as `~7E`, preventing an original filename
from impersonating an encoded filename. Reserved DOS device names, trailing
dots/spaces, control characters, all Win32-forbidden characters, and overlong
components use the same deterministic policy.

Executables, ELF objects, libraries, and operational configuration are never
silently renamed. An invalid component in those paths fails the aggregate
preflight.

## Independent enforcement layers

1. `RuntimeComposition.py` translates approved static-resource paths and emits
   provenance.
2. `Stage-UniversalRuntimeRoot.py` validates every staged file and directory
   against the shared Win32 policy.
3. `Transfer-UniversalRuntimeImage.py` independently rejects unsafe manifest
   and physical paths before Windows export.
4. `UniversalRuntimeIntegrity.ps1` validates forbidden characters, device
   names, trailing dots/spaces, controls, component length, Unicode-normalized
   aliases, and manifest inventory on Windows.

## Provenance

The immutable image records each translation in:

- `SYSTEM/RUNTIME/windows-path-map.json`
- `SYSTEM/RUNTIME/portable-case-map.json`
- `SYSTEM/RUNTIME/runtime-manifest.json`
- `artifacts/runtime-analysis/windows-path-normalizations.json`

The original path, final path, component-level defects, source root, byte
length, and SHA-256 are preserved.

## Executable-bit documentation correction

Production validation subsequently revealed 1,617 Darling Perl manpages whose
upstream package metadata set executable permission bits. The original path
normalizer rejected them even though their contents were inert documentation.
The policy now distinguishes executable content by signature, not permission
bits alone, for recognized documentation trees. Normalized documentation has
its execute bits removed and both modes are recorded in provenance. Scripts,
PE, Mach-O, ELF, and operational paths remain fail-closed.
