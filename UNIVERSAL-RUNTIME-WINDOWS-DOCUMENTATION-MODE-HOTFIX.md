# Universal Runtime Windows Documentation-Mode Hotfix

## Production failure

The full Darling runtime contained 1,617 Perl manual pages under its private
`usr/share/man/man3` tree. Their names use Perl package separators such as
`App::Cpan.3pm`, which must be reversibly escaped before the runtime crosses a
Win32/NTFS build boundary.

The upstream package also marked these manpages executable. The prior portable
path policy treated any execute permission bit as proof that a file was an
operational executable. It therefore refused to normalize all 1,617 inert
manpages and emitted two diagnostics per file, producing 3,234 defects.

## Permanent correction

Documentation is now classified by all of the following:

1. The path is inside a recognized `share/man`, `share/doc`, or `share/info`
   tree, including nested compatibility prefixes.
2. The payload is not ELF.
3. The payload does not carry an executable signature: shebang, PE/MZ, Mach-O,
   fat Mach-O, or ELF.

Permission bits alone no longer classify documentation as executable. When a
Win32-unsafe documentation name is normalized, accidental execute bits are
removed from the staged mode and the original and normalized modes are written
to path-normalization provenance.

Operational paths remain fail-closed. A script or executable payload placed in
a documentation directory is rejected even when its extension resembles a
manpage.

## Diagnostic correction

A path that cannot be normalized now produces one root-cause diagnostic rather
than a second duplicate diagnostic against the unchanged path.

## Production corpus regression

The regression suite materializes 1,617 executable-bit manpages containing
`::`, matching the cardinality of the production failure. It requires:

- all 1,617 files to remain present;
- all names to be reversibly Win32-safe;
- all normalization provenance records to be present;
- executable bits to be removed;
- scripts, PE, and Mach-O payloads in the same tree to remain rejected.
