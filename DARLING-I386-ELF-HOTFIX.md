# Fusion OS Darling i386 ELF compatibility correction

## Failure corrected

The universal runtime composer rejected Darling's `/usr/libexec/darling/usr/libexec/darling/mldr32` because it is an ELF32 `EM_386` host helper. Darling normally builds 32-bit and 64-bit components so it can run 32-bit macOS programs; `mldr32` is created with `-m32`.

## Security model

Fusion OS remains an x86-64 operating system. ELF32/i386 is admitted only as a compatibility ABI when both the requested and resolved paths are inside:

- a recognized Darling installation prefix; or
- an explicit Linux multilib directory used to satisfy a Darling i386 dependency.

Android, Wine, arbitrary paths, ELF32 with a non-i386 machine, and i386 files outside those trees remain rejected. i386 and x86-64 dependency graphs are kept separate, including `$LIB`, `$PLATFORM`, interpreter, SONAME, and DT_NEEDED resolution.

## Build behavior

- `mldr32` and approved Darling i386 helpers are staged as `host-i386`.
- `/lib/ld-linux.so.2` and 32-bit glibc dependencies are sourced from the canonical Linux root.
- Architecture mismatches between a requester and an interpreter/library are fatal.
- The preflight scans all selected runtime inputs and reports every unsupported ELF architecture in one failure.
- The runtime manifest records x86-64 and i386 host-ELF counts.
