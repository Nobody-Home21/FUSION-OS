#!/usr/bin/env python3
"""Shared release gates for DefenderOS compatibility-provider packages.

The kernel trusts the package header and HMAC, so the build pipeline must refuse
host-linked, adapter-only, placeholder, dynamically loaded, or unverified images.
Only a marked, static DefenderOS x86-64 service image with a matching readiness
descriptor can be packaged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import struct
import tempfile
from pathlib import Path
from typing import Any, Iterable

ELF_MAGIC = b"\x7fELF"
ELF_CLASS_64 = 2
ELF_DATA_LITTLE = 1
ELF_VERSION_CURRENT = 1
ELF_OSABI_DEFENDER = 0xDF
ELF_ABI_DEFENDER_V1 = 1
ELF_TYPE_EXEC = 2
ELF_MACHINE_X86_64 = 62
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2
PF_R = 4
USER_MINIMUM = 0x0000008000000000
USER_MAXIMUM = 0x000000FFFFFFFFFF
MAXIMUM_IMAGE_BYTES = 256 * 1024 * 1024
MAXIMUM_PROGRAM_HEADERS = 128
REQUIRED_READINESS_CHECKS = (
    "provider_self_test",
    "transport_handshake",
    "health_check",
    "sandbox_policy",
    "license_reviewed",
)


class PackagingError(RuntimeError):
    """Release-gate failure that should stop package emission."""


def sha256_file(path: Path) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.digest()


def load_signing_key(explicit_path: Path | None) -> tuple[bytes | None, str]:
    """Load an exact 32-byte release key without development fallbacks.

    Precedence: --key, DEFENDER_RUNTIME_PACKAGE_KEY_FILE, then the hexadecimal
    DEFENDER_RUNTIME_PACKAGE_KEY_HEX value. Raw text keys are intentionally not
    accepted because encoding and truncation are ambiguous.
    """
    selected = explicit_path
    source = ""
    if selected is None:
        environment_file = os.environ.get("DEFENDER_RUNTIME_PACKAGE_KEY_FILE", "").strip()
        if environment_file:
            selected = Path(environment_file)
    if selected is not None:
        selected = selected.expanduser()
        if selected.is_symlink():
            raise PackagingError(f"runtime signing key must not be a symbolic link: {selected}")
        selected = selected.resolve(strict=True)
        if not selected.is_file():
            raise PackagingError(f"runtime signing key is not a regular file: {selected}")
        key = selected.read_bytes()
        if len(key) != 32:
            raise PackagingError(f"runtime signing key must be exactly 32 bytes: {selected}")
        if os.name == "posix":
            permissions = stat.S_IMODE(selected.stat().st_mode)
            if permissions & 0o077:
                raise PackagingError(
                    f"runtime signing key must not be group/world accessible: {selected} "
                    f"(mode {permissions:04o}; use chmod 600)"
                )
        source = str(selected)
        return key, source

    hexadecimal = os.environ.get("DEFENDER_RUNTIME_PACKAGE_KEY_HEX", "").strip()
    if hexadecimal:
        if len(hexadecimal) != 64:
            raise PackagingError("DEFENDER_RUNTIME_PACKAGE_KEY_HEX must contain exactly 64 hexadecimal characters")
        try:
            key = bytes.fromhex(hexadecimal)
        except ValueError as error:
            raise PackagingError("DEFENDER_RUNTIME_PACKAGE_KEY_HEX contains non-hexadecimal characters") from error
        if len(key) != 32:
            raise PackagingError("decoded runtime signing key must be exactly 32 bytes")
        return key, "DEFENDER_RUNTIME_PACKAGE_KEY_HEX"

    return None, ""


def validate_defender_service_elf(path: Path) -> dict[str, Any]:
    """Validate the exact executable form accepted for provider services."""
    if not path.is_file() or path.is_symlink():
        raise PackagingError(f"provider image is not a regular file: {path}")
    size = path.stat().st_size
    if size < 64 or size > MAXIMUM_IMAGE_BYTES:
        raise PackagingError(f"provider image size is outside 64..{MAXIMUM_IMAGE_BYTES} bytes: {path}")

    with path.open("rb") as stream:
        header = stream.read(64)
        identity = header[:16]
        if identity[:4] != ELF_MAGIC or identity[4] != ELF_CLASS_64 or identity[5] != ELF_DATA_LITTLE or identity[6] != ELF_VERSION_CURRENT:
            raise PackagingError(f"provider image must be current-version little-endian ELF64: {path}")
        if identity[7] != ELF_OSABI_DEFENDER or identity[8] != ELF_ABI_DEFENDER_V1:
            raise PackagingError(f"provider image is missing Fusion OS OSABI 0xDF / ABI 1: {path}")

        fields = struct.unpack_from("<HHIQQQIHHHHHH", header, 16)
        elf_type, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, _, _, _ = fields
        if elf_type != ELF_TYPE_EXEC or machine != ELF_MACHINE_X86_64 or version != ELF_VERSION_CURRENT:
            raise PackagingError(f"provider image must be x86-64 ET_EXEC: {path}")
        if ehsize < 64 or phentsize < 56 or phnum == 0 or phnum > MAXIMUM_PROGRAM_HEADERS:
            raise PackagingError(f"provider image has an invalid program-header table: {path}")
        table_bytes = phentsize * phnum
        if phoff < ehsize or phoff + table_bytes > size:
            raise PackagingError(f"provider program-header table is out of bounds: {path}")
        stream.seek(phoff)
        table = stream.read(table_bytes)
        if len(table) != table_bytes:
            raise PackagingError(f"provider program-header table is truncated: {path}")

    load_ranges: list[tuple[int, int]] = []
    total_memory = 0
    entry_is_executable = False
    load_count = 0
    for index in range(phnum):
        offset = index * phentsize
        p_type, flags, file_offset, virtual, _, file_size, memory_size, alignment = struct.unpack_from(
            "<IIQQQQQQ", table, offset
        )
        if p_type in (PT_DYNAMIC, PT_INTERP):
            label = "PT_DYNAMIC" if p_type == PT_DYNAMIC else "PT_INTERP"
            raise PackagingError(f"provider image contains forbidden {label} metadata: {path}")
        if p_type != PT_LOAD:
            continue
        load_count += 1
        if flags & ~(PF_R | PF_W | PF_X):
            raise PackagingError(f"provider image has unsupported PT_LOAD flags: {path}")
        if (flags & (PF_W | PF_X)) == (PF_W | PF_X):
            raise PackagingError(f"provider image contains a writable-executable segment: {path}")
        if memory_size < file_size or file_offset > size or file_size > size - file_offset:
            raise PackagingError(f"provider image contains an invalid segment file range: {path}")
        if virtual < USER_MINIMUM or virtual > USER_MAXIMUM or virtual + memory_size < virtual:
            raise PackagingError(f"provider image segment is outside the Fusion OS user range: {path}")
        end = virtual + memory_size
        if end > USER_MAXIMUM + 1:
            raise PackagingError(f"provider image segment exceeds the Fusion OS user range: {path}")
        if alignment > 1:
            if alignment > MAXIMUM_IMAGE_BYTES or alignment & (alignment - 1):
                raise PackagingError(f"provider image has an invalid segment alignment: {path}")
            if (virtual & (alignment - 1)) != (file_offset & (alignment - 1)):
                raise PackagingError(f"provider image segment address/offset alignment does not match: {path}")
        for prior_start, prior_end in load_ranges:
            if virtual < prior_end and prior_start < end:
                raise PackagingError(f"provider image contains overlapping load segments: {path}")
        load_ranges.append((virtual, end))
        total_memory += memory_size
        if total_memory > MAXIMUM_IMAGE_BYTES:
            raise PackagingError(f"provider image exceeds the in-memory size ceiling: {path}")
        if flags & PF_X and virtual <= entry < end:
            entry_is_executable = True

    if load_count == 0 or total_memory == 0 or not entry_is_executable:
        raise PackagingError(f"provider image does not contain an executable entry segment: {path}")
    return {
        "format": "ELF64-x86_64-ET_EXEC",
        "osabi": "0xDF",
        "abi_version": 1,
        "bytes": size,
        "load_segments": load_count,
        "memory_bytes": total_memory,
        "entry": f"0x{entry:016x}",
        "static": True,
        "w_x_enforced": True,
    }


def _existing_source_locks(root: Path, value: Any, descriptor_path: Path) -> list[str]:
    values: Iterable[Any]
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, list):
        values = value
    else:
        raise PackagingError(f"source_lock must be a string or list: {descriptor_path}")
    output: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item or Path(item).is_absolute():
            raise PackagingError(f"source_lock contains an invalid relative path: {descriptor_path}")
        candidate = (root / item).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as error:
            raise PackagingError(f"source_lock escapes the repository root: {descriptor_path}") from error
        if not candidate.is_file():
            raise PackagingError(f"source_lock does not exist: {item} ({descriptor_path})")
        output.append(item.replace("\\", "/"))
    if not output:
        raise PackagingError(f"source_lock must contain at least one file: {descriptor_path}")
    return output


def load_readiness_descriptor(
    *,
    root: Path,
    runtime: Path,
    image: Path,
    name: str,
    provider_abi: int,
    service_abi: int,
    allowed_capabilities: set[str],
    capability_bits: dict[str, int],
    default_priority: int,
) -> tuple[int, int, str, dict[str, Any]]:
    descriptor_path = runtime / f"{name}.capabilities.json"
    if not descriptor_path.is_file() or descriptor_path.is_symlink():
        raise PackagingError(f"certified provider image requires a readiness descriptor: {descriptor_path}")
    try:
        descriptor = json.loads(descriptor_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PackagingError(f"cannot parse provider readiness descriptor: {descriptor_path}: {error}") from error
    if not isinstance(descriptor, dict):
        raise PackagingError(f"provider readiness descriptor must be a JSON object: {descriptor_path}")

    expected = {
        "schema": 1,
        "provider": name,
        "ready": True,
        "target": "defenderos-x86_64",
        "provider_abi": provider_abi,
        "service_abi": service_abi,
        "image": image.name,
    }
    for field, expected_value in expected.items():
        if descriptor.get(field) != expected_value:
            raise PackagingError(
                f"descriptor field {field!r} must equal {expected_value!r}: {descriptor_path}"
            )
    if descriptor.get("adapter_only", False) is not False:
        raise PackagingError(f"adapter-only images cannot be release packaged: {descriptor_path}")

    version = descriptor.get("version")
    if not isinstance(version, str) or not version or len(version.encode("ascii", "strict")) >= 24:
        raise PackagingError(f"provider version must be 1..23 ASCII bytes: {descriptor_path}")
    priority = descriptor.get("priority", default_priority)
    if isinstance(priority, bool) or not isinstance(priority, int) or priority <= 0 or priority > 65535:
        raise PackagingError(f"provider priority must be in 1..65535: {descriptor_path}")

    capabilities = descriptor.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities or any(not isinstance(item, str) for item in capabilities):
        raise PackagingError(f"capabilities must be a non-empty string list: {descriptor_path}")
    if len(capabilities) != len(set(capabilities)):
        raise PackagingError(f"capabilities contain duplicates: {descriptor_path}")
    unknown = set(capabilities) - set(capability_bits)
    disallowed = set(capabilities) - allowed_capabilities
    if unknown:
        raise PackagingError(f"descriptor contains unknown capabilities {sorted(unknown)}: {descriptor_path}")
    if disallowed:
        raise PackagingError(f"descriptor exceeds the provider allowlist {sorted(disallowed)}: {descriptor_path}")
    capability_mask = 0
    for capability in capabilities:
        capability_mask |= capability_bits[capability]
    if capability_mask == 0:
        raise PackagingError(f"provider capability mask cannot be zero: {descriptor_path}")

    expected_sha256 = descriptor.get("image_sha256")
    actual_sha256 = sha256_file(image).hex()
    if not isinstance(expected_sha256, str) or not hmac.compare_digest(expected_sha256.lower(), actual_sha256):
        raise PackagingError(f"descriptor image_sha256 does not match {image.name}: {descriptor_path}")

    readiness = descriptor.get("readiness")
    if not isinstance(readiness, dict):
        raise PackagingError(f"descriptor readiness must be an object: {descriptor_path}")
    missing_checks = [name for name in REQUIRED_READINESS_CHECKS if readiness.get(name) is not True]
    if missing_checks:
        raise PackagingError(f"descriptor readiness checks are not certified {missing_checks}: {descriptor_path}")

    descriptor["source_lock"] = _existing_source_locks(root, descriptor.get("source_lock"), descriptor_path)
    descriptor["capabilities"] = sorted(capabilities)
    return capability_mask, priority, version, descriptor


def write_atomic(path: Path, payload: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=path.name + ".tmp-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def write_json_atomic(path: Path, value: Any) -> None:
    write_atomic(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def clean_package_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    for child in path.iterdir():
        if child.is_file() or child.is_symlink():
            child.unlink()
        elif child.is_dir():
            import shutil
            shutil.rmtree(child)


def build_authenticated_package(
    *,
    magic: bytes,
    image: Path,
    output: Path,
    signing_key: bytes,
    provider_name: str,
    kind: int,
    priority: int,
    capability_mask: int,
    manifest: dict[str, Any],
    header_bytes: int = 160,
) -> dict[str, Any]:
    if len(magic) != 4 or len(signing_key) != 32:
        raise PackagingError("invalid package magic or signing key length")
    encoded_name = provider_name.encode("ascii", "strict")
    if not encoded_name or len(encoded_name) >= 32:
        raise PackagingError(f"provider name must be 1..31 ASCII bytes: {provider_name}")
    if any(not (character == 45 or 48 <= character <= 57 or 97 <= character <= 122) for character in encoded_name):
        raise PackagingError(f"provider name contains unsafe characters: {provider_name}")

    image_hash = sha256_file(image)
    manifest_payload = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    image_bytes = image.stat().st_size
    manifest_offset = header_bytes
    image_offset = manifest_offset + len(manifest_payload)
    header = bytearray(header_bytes)
    struct.pack_into(
        "<4sHHBBHQQQQQ",
        header,
        0,
        magic,
        1,
        header_bytes,
        kind,
        1,
        priority,
        capability_mask,
        image_offset,
        image_bytes,
        manifest_offset,
        len(manifest_payload),
    )
    header[52:52 + len(encoded_name)] = encoded_name
    header[84:116] = image_hash
    authenticator = hmac.new(signing_key, digestmod=hashlib.sha256)
    authenticator.update(header)
    authenticator.update(manifest_payload)
    with image.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            authenticator.update(block)
    header[116:148] = authenticator.digest()

    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=output.name + ".tmp-", dir=output.parent)
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as target, image.open("rb") as source:
            target.write(header)
            target.write(manifest_payload)
            for block in iter(lambda: source.read(1024 * 1024), b""):
                target.write(block)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()

    return {
        "package": output.name,
        "package_bytes": output.stat().st_size,
        "package_sha256": sha256_file(output).hex(),
        "image": image.name,
        "image_bytes": image_bytes,
        "image_sha256": image_hash.hex(),
        "manifest_bytes": len(manifest_payload),
    }
