#!/usr/bin/env python3
"""Fail-closed policy for Darling package and live-prefix symlinks.

Darling packages contain three materially different link classes:

* ordinary package-internal aliases, which must resolve inside the same
  installed Darling prefix and are materialized as regular content;
* a small, exact set of live-prefix namespace bindings, which are inventoried
  and deferred until Darling constructs its runtime prefix; and
* optional package aliases whose providers are absent from the selected release
  bundle, which are safely omitted only when both source path and resolved
  target match this policy exactly.

Unknown dangling links, altered targets, root escapes, and loops remain fatal.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

DARLING_INSTALL_BASES = (
    "/usr/libexec/darling",
    "/usr/lib/darling",
    "/usr/lib64/darling",
    "/opt/darling",
    "/opt/darling/usr/lib",
    "/usr/local/libexec/darling",
    "/usr/local/lib/darling",
)

# Exact suffix + literal target pairs derived from Darling's installed live
# prefix layout. No wildcard target or arbitrary link-to-root exception exists.
DARLING_RUNTIME_BINDINGS: dict[tuple[str, ...], tuple[str, str, str]] = {
    ("Volumes", "DarlingEmulatedDrive"): (
        "/", "darling-emulated-drive-root-binding", "directory"
    ),
    ("Volumes", "SystemRoot"): (
        "/", "darling-system-root-binding", "directory"
    ),
    ("dev",): (
        "/Volumes/SystemRoot/dev", "darling-system-dev-binding", "directory"
    ),
    ("var", "run", "syslog"): (
        "/dev/log", "darling-system-syslog-binding", "socket"
    ),
    # The installer creates var -> private/var before creating var/run/syslog,
    # so filesystem enumeration commonly exposes the canonical physical path.
    ("private", "var", "run", "syslog"): (
        "/dev/log", "darling-system-syslog-binding", "socket"
    ),
    ("private", "etc", "mtab"): (
        "/proc/self/mounts", "darling-system-mtab-binding", "file"
    ),
    ("private", "etc", "machine-id"): (
        "/Volumes/SystemRoot/etc/machine-id", "darling-system-machine-id-binding", "file"
    ),
    ("private", "etc", "nsswitch.conf"): (
        "/Volumes/SystemRoot/etc/nsswitch.conf", "darling-system-nsswitch-binding", "file"
    ),
    ("private", "etc", "localtime"): (
        "/Volumes/SystemRoot/etc/localtime", "darling-system-localtime-binding", "file"
    ),
    ("usr", "share", "zoneinfo"): (
        "/Volumes/SystemRoot/usr/share/zoneinfo", "darling-system-zoneinfo-binding", "directory"
    ),
}

# Exact optional aliases observed in the official all-package release bundle.
# The value is (resolved target relative to the same Darling install base,
# reason, capability group). These entries are omitted only when the resolved
# provider is actually absent. If the provider exists, normal materialization
# proceeds and this table is not consulted.
DARLING_OPTIONAL_DANGLING_LINKS: dict[tuple[str, ...], tuple[tuple[str, ...], str, str]] = {
    ("usr", "bin", "bunzip2"): (("usr", "bin", "bzip2"), "darling-optional-bzip2-alias-provider-absent", "compression-tools"),
    ("usr", "bin", "bzcat"): (("usr", "bin", "bzip2"), "darling-optional-bzip2-alias-provider-absent", "compression-tools"),
    ("usr", "bin", "cupsdisable"): (("usr", "bin", "cupsaccept"), "darling-optional-cups-admin-alias-provider-absent", "printing-admin-tools"),
    ("usr", "bin", "cupsenable"): (("usr", "bin", "cupsaccept"), "darling-optional-cups-admin-alias-provider-absent", "printing-admin-tools"),
    ("usr", "bin", "cupsreject"): (("usr", "bin", "cupsaccept"), "darling-optional-cups-admin-alias-provider-absent", "printing-admin-tools"),
    ("usr", "bin", "erb"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "erb"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "gem"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "gem"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "irb"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "irb"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "rake"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "rake"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "rdoc"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "rdoc"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "ri"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "ri"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "ruby"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "ruby"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "testrb"): (("System", "Library", "Frameworks", "Ruby.framework", "Versions", "2.6", "usr", "bin", "testrb"), "darling-optional-ruby-framework-tool-provider-absent", "ruby-2.6-tools"),
    ("usr", "bin", "zcmp"): (("usr", "bin", "zdiff"), "darling-optional-zdiff-alias-provider-absent", "compression-tools"),
    ("usr", "bin", "zmore"): (("usr", "bin", "zless"), "darling-optional-zless-alias-provider-absent", "compression-tools"),
    ("usr", "lib", "cron"): (("var", "at"), "darling-optional-at-spool-provider-absent", "scheduled-jobs"),
    ("usr", "lib", "libcom_err.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libdes425.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libgssapi_krb5.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libk5crypto.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libkrb4.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libkrb5.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libkrb524.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "libkrb5support.dylib"): (("System", "Library", "Frameworks", "Kerberos.framework", "Kerberos"), "darling-optional-kerberos-framework-alias-provider-absent", "kerberos-compatibility"),
    ("usr", "lib", "sasl2", "libcrammd5.2.so"): (("usr", "lib", "libcrammd5.2.so"), "darling-optional-sasl-plugin-alias-provider-absent", "sasl-plugins"),
    ("usr", "lib", "sasl2", "libgssapiv2.2.so"): (("usr", "lib", "libgssapiv2.2.so"), "darling-optional-sasl-plugin-alias-provider-absent", "sasl-plugins"),
    ("usr", "share", "man", "man1", "less.1"): (("usr", "share", "man", "man1", "less", "less.nro"), "darling-optional-manpage-source-absent", "documentation"),
    ("usr", "share", "man", "man1", "lessecho.1"): (("usr", "share", "man", "man1", "less", "lessecho.nro"), "darling-optional-manpage-source-absent", "documentation"),
    ("usr", "share", "man", "man1", "more.1"): (("usr", "share", "man", "man1", "less", "less.nro"), "darling-optional-manpage-source-absent", "documentation"),
    ("usr", "share", "man", "man1", "post-grohtml.1"): (("usr", "share", "man", "man1", "grohtml.1"), "darling-optional-manpage-source-absent", "documentation"),
    ("usr", "share", "man", "man1", "pre-grohtml.1"): (("usr", "share", "man", "man1", "grohtml.1"), "darling-optional-manpage-source-absent", "documentation"),
    ("usr", "share", "man", "man7", "mdoc.7"): (("usr", "share", "man", "man7", "groff_mdoc.7"), "darling-optional-manpage-source-absent", "documentation"),
}

DARLING_OPTIONAL_DIRECTORY_TARGETS = {
    ("usr", "lib", "cron"),
}

# Some package revisions encode an optional alias as a chain rather than a
# direct link to the final provider. The first hop remains exact and
# fail-closed, while the caller must supply the fully resolved terminal target
# before the alias can be admitted.
DARLING_OPTIONAL_FIRST_HOP_TARGETS: dict[tuple[str, ...], tuple[tuple[str, ...], ...]] = {
    ("usr", "share", "man", "man1", "more.1"): (
        ("usr", "share", "man", "man1", "less.1"),
        ("usr", "share", "man", "man1", "less", "less.nro"),
    ),
}


def _normalize_absolute(value: str) -> str:
    path = PurePosixPath(value)
    if not path.is_absolute():
        raise ValueError(f"Darling runtime link path is not absolute: {value!r}")
    parts: list[str] = []
    for part in path.parts:
        if part in {"", "/", "."}:
            continue
        if part == "..":
            if not parts:
                raise ValueError(f"Darling runtime link path escapes root: {value!r}")
            parts.pop()
        else:
            parts.append(part)
    return "/" + "/".join(parts) if parts else "/"


def _relative_to_install_base(path: str) -> tuple[str, tuple[str, ...]] | None:
    normalized = _normalize_absolute(path)
    for base in sorted(DARLING_INSTALL_BASES, key=len, reverse=True):
        if normalized == base:
            return base, ()
        prefix = base.rstrip("/") + "/"
        if normalized.startswith(prefix):
            relative = normalized[len(prefix):]
            return base, tuple(PurePosixPath(relative).parts)
    return None


def resolve_darling_link_target(path: str, target: str) -> str:
    """Resolve a Darling link in its prefix namespace, not the build host.

    Absolute links below an installed Darling prefix are absolute *inside that
    prefix*. Exact live-prefix bindings are classified before this resolver is
    used. Relative links retain normal POSIX parent-relative semantics.
    """
    normalized_path = _normalize_absolute(path)
    target_path = PurePosixPath(target)
    located = _relative_to_install_base(normalized_path)
    if target_path.is_absolute():
        if located is None:
            return _normalize_absolute(target)
        base, relative_parts = located
        if target == "/":
            policy = DARLING_RUNTIME_BINDINGS.get(relative_parts)
            if policy is not None and policy[0] == "/":
                return base
            raise ValueError(
                f"unapproved Darling install-root binding: {normalized_path} -> /"
            )
        normalized_target = _normalize_absolute(target)
        # Some package revisions emit an already installation-rooted absolute
        # target while others emit a prefix-absolute target such as /System.
        # Accept both representations without duplicating the install base.
        if any(
            normalized_target == candidate
            or normalized_target.startswith(candidate.rstrip("/") + "/")
            for candidate in DARLING_INSTALL_BASES
        ):
            return normalized_target
        return _normalize_absolute(base.rstrip("/") + normalized_target)
    resolved = _normalize_absolute(str(PurePosixPath(normalized_path).parent / target_path))
    if located is not None:
        base, _ = located
        if resolved != base and not resolved.startswith(base.rstrip("/") + "/"):
            raise ValueError(
                f"Darling package link escapes its install prefix: "
                f"{normalized_path} -> {target} ({resolved})"
            )
    return resolved



def darling_optional_expected_target(path: str) -> str | None:
    """Return the exact lexical provider path for a known optional alias."""
    located = _relative_to_install_base(path)
    if located is None:
        return None
    base, relative_parts = located
    policy = DARLING_OPTIONAL_DANGLING_LINKS.get(relative_parts)
    if policy is None:
        return None
    expected_relative, _reason, _capability = policy
    return _normalize_absolute(base.rstrip("/") + "/" + "/".join(expected_relative))


def canonicalize_optional_policy_target(path: str) -> str:
    """Collapse a missing known optional-alias hop to its policy terminal.

    Cached Darling roots created by an older normalizer can legitimately be
    partially pruned.  For example ``more.1`` may still point at ``less.1``
    after ``less.1`` was removed.  The exact policy graph is sufficient to
    recover the intended terminal path without accepting arbitrary missing
    intermediates.
    """
    current = _normalize_absolute(path)
    seen: set[str] = set()
    while True:
        if current in seen:
            raise ValueError(f"Darling optional-alias policy loop through {current}")
        seen.add(current)
        expected = darling_optional_expected_target(current)
        if expected is None or expected == current:
            return current
        current = expected


def _root_path(root: Path, absolute: str) -> Path:
    normalized = _normalize_absolute(absolute)
    return root.joinpath(*PurePosixPath(normalized).parts[1:])


def resolve_darling_terminal_path(
    root: Path, absolute: str, *, max_symlinks: int = 128,
) -> tuple[Path, str]:
    """Resolve all symlink components using Darling prefix semantics.

    ``Path.resolve`` cannot be used here: an absolute link inside a Darling
    prefix is absolute in that prefix, not in the WSL host namespace.  This
    resolver walks every path component, follows both final and intermediate
    links, rejects live-prefix bindings as package providers, detects loops,
    and returns the first missing terminal path without mutating the tree.
    """
    root = root.resolve()
    current = _normalize_absolute(absolute)
    seen: set[tuple[str, str]] = set()
    hops = 0
    while True:
        parts = PurePosixPath(current).parts[1:]
        physical = root
        virtual = "/"
        restarted = False
        for index, part in enumerate(parts):
            physical = physical / part
            virtual = _normalize_absolute(str(PurePosixPath(virtual) / part))
            if physical.is_symlink():
                target = os.readlink(physical)
                state = (virtual, target)
                if state in seen:
                    raise ValueError(f"symlink loop through {virtual}")
                seen.add(state)
                hops += 1
                if hops > max_symlinks:
                    raise ValueError(f"symlink depth exceeded while resolving {absolute}")
                binding = classify_darling_runtime_binding(virtual, target)
                if binding is not None:
                    raise ValueError(
                        f"Darling live-prefix binding cannot satisfy a package alias: "
                        f"{virtual} -> {target}"
                    )
                redirected = resolve_darling_link_target(virtual, target)
                remaining = parts[index + 1:]
                current = _normalize_absolute(
                    str(PurePosixPath(redirected).joinpath(*remaining))
                )
                restarted = True
                break
            if not physical.exists():
                for remainder in parts[index + 1:]:
                    physical = physical / remainder
                return physical, current
            if index < len(parts) - 1 and not physical.is_dir():
                raise ValueError(f"non-directory path component while resolving {current}: {virtual}")
        if restarted:
            continue
        return physical, current

def classify_darling_runtime_binding(path: str, target: str) -> dict[str, str] | None:
    """Return a binding record only for an exact approved path/target pair."""
    located = _relative_to_install_base(path)
    if located is None:
        return None
    base, relative_parts = located
    policy = DARLING_RUNTIME_BINDINGS.get(relative_parts)
    if policy is None:
        return None
    expected_target, reason, object_kind = policy
    if target != expected_target:
        raise ValueError(
            f"Darling runtime binding has unexpected target: {path} -> {target}; "
            f"expected {expected_target}"
        )
    return {
        "path": _normalize_absolute(path),
        "target": target,
        "install_base": base,
        "reason": reason,
        "object_kind": object_kind,
        "materialization": "deferred-to-darling-live-prefix",
    }


def classify_darling_optional_dangling_link(
    path: str, target: str, *, resolved_target: str | None = None,
    canonical_expected_target: str | None = None,
) -> dict[str, str] | None:
    """Classify an exact optional alias whose provider is absent.

    ``target`` is the literal first-hop link target. ``resolved_target`` is the
    fully resolved terminal path after following any package-internal alias
    chain. Callers that encounter a multi-hop alias must provide it; this keeps
    the policy strict without confusing a valid intermediate link with the
    canonical provider.

    Callers must invoke this only after confirming that the terminal provider
    does not exist, or when validating the object type of an existing terminal
    provider.
    """
    located = _relative_to_install_base(path)
    if located is None:
        return None
    base, relative_parts = located
    policy = DARLING_OPTIONAL_DANGLING_LINKS.get(relative_parts)
    if policy is None:
        return None
    expected_relative, reason, capability = policy
    direct_resolved = resolve_darling_link_target(path, target)
    allowed_first_hops = DARLING_OPTIONAL_FIRST_HOP_TARGETS.get(
        relative_parts, (expected_relative,)
    )
    allowed_first_hop_paths = {
        _normalize_absolute(base.rstrip("/") + "/" + "/".join(parts))
        for parts in allowed_first_hops
    }
    if direct_resolved not in allowed_first_hop_paths:
        rendered = ", ".join(sorted(allowed_first_hop_paths))
        raise ValueError(
            f"Darling optional alias has unexpected first-hop target: "
            f"{path} -> {target}; resolved {direct_resolved}, expected one of {rendered}"
        )
    lexical_expected = _normalize_absolute(base.rstrip("/") + "/" + "/".join(expected_relative))
    expected = (
        _normalize_absolute(canonical_expected_target)
        if canonical_expected_target is not None
        else canonicalize_optional_policy_target(lexical_expected)
    )
    terminal = _normalize_absolute(resolved_target) if resolved_target is not None else direct_resolved
    terminal = canonicalize_optional_policy_target(terminal)
    if terminal != expected:
        raise ValueError(
            f"Darling optional alias has unexpected canonical target: {path} -> {target}; "
            f"resolved {terminal}, expected {expected}"
        )
    return {
        "path": _normalize_absolute(path),
        "target": target,
        "first_hop_target": direct_resolved,
        "resolved_target": terminal,
        "expected_target": expected,
        "install_base": base,
        "reason": reason,
        "capability": capability,
        "target_kind": "directory" if relative_parts in DARLING_OPTIONAL_DIRECTORY_TARGETS else "file",
        "materialization": "omitted-optional-package-alias",
    }


def is_known_darling_binding_path(path: str) -> bool:
    located = _relative_to_install_base(path)
    return located is not None and located[1] in DARLING_RUNTIME_BINDINGS


def is_known_darling_optional_path(path: str) -> bool:
    located = _relative_to_install_base(path)
    return located is not None and located[1] in DARLING_OPTIONAL_DANGLING_LINKS
