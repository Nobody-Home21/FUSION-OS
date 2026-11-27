# Fusion OS 0.61 Android Optional Partition Symlink Hotfix

## Failure corrected

Some Android OCI/GSI roots retain structural links for device-specific optional
partitions even when the selected generic x86-64 image does not contain those
payloads. The immediate failure was `/odm/app`, commonly linked to an absent
`/vendor/odm/app` tree.

## Policy

Fusion OS now uses one shared fail-closed classifier in both Android
normalization and final runtime staging.

Allowed omissions are limited to:

- source-kernel module trees that Fusion OS never loads; and
- links whose source and normalized target both remain inside ODM, ODM-DLKM,
  SYSTEM-DLKM, VENDOR-DLKM, or recognized system-as-root aliases.

Product, system_ext, framework, executable, security, unknown, escaping, and
looping links remain fatal.

Every approved omission is recorded with path, target, and reason in Android
source provenance and the universal runtime manifest.
