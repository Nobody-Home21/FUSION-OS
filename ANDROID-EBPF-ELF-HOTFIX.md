# Fusion OS 0.61 Android eBPF ELF Classification Hotfix v2

## Failures corrected

The universal runtime composer originally stopped at:

`unsupported ELF architecture 'Linux BPF' in android-root:/system/etc/bpf/bpfRingbufProg.o`

After ELF architecture support was added, a second valid Android object exposed an overly narrow filename gate:

`Android eBPF object is outside the approved data trees: android-root:/system/etc/bpf/timeInState.bpf -> /system/etc/bpf/timeInState.bpf`

Both payloads are ELF64 `ET_REL` objects for the Linux kernel BPF virtual machine. The second failure occurred because the security policy incorrectly required every approved BPF object to end in `.o`, even though the file was already inside `/system/etc/bpf` and its ELF header identified it as `EM_BPF`.

## Definitive behavior

The runtime composer now separates host ELF code from approved non-host ELF data without trusting filename extensions:

- x86-64 ELF files retain the existing dependency, SONAME, loader, and ownership validation.
- Android eBPF objects are accepted only when all of these conditions are true:
  - ELF class is ELF64.
  - `e_machine` is `EM_BPF` (`247`).
  - ELF type is `ET_REL` (`1`).
  - The requested and fully resolved paths remain under an approved Android BPF data tree.
  - No interpreter, `DT_NEEDED`, SONAME, RPATH, or RUNPATH metadata is present.
- The filename may use `.o`, `.bpf`, or another vendor-selected name because the filename is not used as executable trust evidence.
- Approved fixed trees are `/system/etc/bpf`, `/system_ext/etc/bpf`, `/product/etc/bpf`, `/vendor/etc/bpf`, and `/odm/etc/bpf`.
- Flattened APEX paths matching `/apex/<module>/etc/bpf/.../<object-name>` are supported.
- Every accepted non-host ELF asset is recorded in `non-host-elf-assets.json` and the normal ELF/staging reports.
- All other non-x86 ELF architectures remain fatal.

## Security posture

This is not a blanket bypass for `Linux BPF`. Location and content are both enforced. BPF files outside approved trees, BPF executables, ELF32 BPF objects, symlink-resolved path escapes, objects with host-loader metadata, and AArch64/other CPU objects remain rejected.

## Regression coverage

The source tests reproduce both `bpfRingbufProg.o` and `timeInState.bpf`, exercise Android atomic staging and flattened APEX placement, verify non-host ELF inventory generation, and retain the negative path, symlink, ELF-class, ELF-type, architecture, collision, ownership, and transactional tests.
