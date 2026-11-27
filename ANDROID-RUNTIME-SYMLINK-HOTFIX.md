# Fusion OS 0.61 Android Runtime Symlink Hotfix

The Android OCI root may expose `/system/lib/modules` as a symlink to a vendor or DLKM module tree that is not included in the userspace image. Fusion OS does not load Android kernel modules, so this specific dangling kernel-module placeholder is not a runtime dependency.

The normalizer now removes only an explicit allowlist of dangling Android kernel-module directory links. The universal stager independently recognizes the same allowlist and records any omission in the runtime manifest. All other dangling links, link escapes, loops, executable links, framework links, and unresolved ELF dependencies remain fatal.

The DWR4/DMR1 signing and certified-service notices are nonfatal. They continue to prevent unsigned provider packages from being emitted, while the universal Wine/Linux/Android/Darling runtime image is built separately.
