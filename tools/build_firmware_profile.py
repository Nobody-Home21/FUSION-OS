#!/usr/bin/env python3
"""Build a validated DefenderOS runtime/early-firmware payload from a profile.

The operation is transactional. The destination and generated boot trust pin are
replaced only after source hashes, redistribution evidence, selectors, CMS
signature verification, and all output hashes have passed validation. Private
keys are inputs only and are never copied into the output tree.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

PROFILE_SCHEMA = "defenderos-firmware-profile-v1"
CATALOG_SCHEMA = "defenderos-firmware-catalog-v2"
MAX_FIRMWARE_BYTES = 4 * 1024 * 1024
ALLOWED_CLASSES = {
    "cpu-microcode", "gpu", "apu", "network", "storage", "wireless", "usb", "platform"
}
MAGIC = 0x31434644  # DFC1
VERSION = 1
HEADER = struct.Struct("<IHHIIIIQ32s")
ENTRY = struct.Struct("<BBHIIII32s96s")
VENDORS = {"intel": 1, "amd": 2}
CLASS_ENUM = {
    "cpu-microcode": "CpuMicrocode", "gpu": "Graphics", "apu": "Apu",
    "network": "Network", "storage": "Storage", "wireless": "Wireless",
    "usb": "Usb", "platform": "Platform",
}
PLACEHOLDER_MARKERS = ("REPLACE_", "PLACEHOLDER", "CHANGEME")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_json_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def require_text(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text or text.lower() in {"unknown", "none", "n/a"} or any(marker in text.upper() for marker in PLACEHOLDER_MARKERS):
        raise ValueError(f"{label} must contain reviewed, non-placeholder evidence")
    return text


def require_hex(value: Any, label: str) -> str:
    text = str(value or "").lower()
    if len(text) != 64 or any(ch not in "0123456789abcdef" for ch in text):
        raise ValueError(f"{label} must be a 64-character SHA-256 value")
    return text


def safe_source(root: Path, relative: Any) -> Path:
    if not isinstance(relative, str):
        raise ValueError("firmware source path must be a string")
    rel = PurePosixPath(relative)
    if rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise ValueError(f"unsafe firmware source path: {relative}")
    root_resolved = root.resolve(strict=True)
    candidate = root.joinpath(*rel.parts)
    if candidate.is_symlink():
        raise ValueError(f"firmware source symlink rejected: {relative}")
    resolved = candidate.resolve(strict=True)
    resolved.relative_to(root_resolved)
    if not resolved.is_file():
        raise ValueError(f"firmware source is not a regular file: {relative}")
    return resolved


def safe_flat_name(value: Any) -> str:
    text = str(value or "")
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    if not text or len(text) > 90 or any(ch not in allowed for ch in text):
        raise ValueError(f"invalid runtime firmware destination name: {text}")
    return text


def safe_efi_destination(value: Any) -> str:
    text = str(value or "").replace("\\", "/")
    if not text.startswith("EFI/DEFENDER/FIRMWARE/"):
        raise ValueError("early microcode destination must be under EFI/DEFENDER/FIRMWARE/")
    rel = PurePosixPath(text)
    if rel.is_absolute() or ".." in rel.parts or len(text) > 220:
        raise ValueError(f"unsafe early firmware destination: {text}")
    try:
        text.encode("ascii", "strict")
    except UnicodeEncodeError as exc:
        raise ValueError("early microcode destination must be ASCII") from exc
    return text


def parse_number(value: Any, label: str, maximum: int = 0xFFFFFFFF) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} is not a number")
    try:
        number = int(str(value), 0) if isinstance(value, str) else int(value)
    except Exception as exc:
        raise ValueError(f"invalid {label}: {value}") from exc
    if number < 0 or number > maximum:
        raise ValueError(f"{label} is outside range 0..0x{maximum:X}")
    return number


def normalize_devices(value: Any, label: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    result: list[dict[str, Any]] = []
    seen: set[tuple[int, int, int]] = set()
    for index, record in enumerate(value):
        if not isinstance(record, dict):
            raise ValueError(f"{label}[{index}] must be an object")
        vendor = parse_number(record.get("vendorId"), f"{label}[{index}].vendorId", 0xFFFF)
        device = parse_number(record.get("deviceId"), f"{label}[{index}].deviceId", 0xFFFF)
        minimum = parse_number(record.get("minimumRevision", 0), f"{label}[{index}].minimumRevision")
        key = (vendor, device, minimum)
        if key in seen:
            raise ValueError(f"duplicate device selector in {label}: {key}")
        seen.add(key)
        result.append({
            "vendorId": f"0x{vendor:04X}",
            "deviceId": f"0x{device:04X}",
            "minimumRevision": minimum,
        })
    return result


def run(command: list[str]) -> None:
    subprocess.run(command, check=True)


def generate_boot_pin_source(enabled: bool, digest: str) -> str:
    if enabled:
        data = bytes.fromhex(digest)
        lines = ["            " + ",".join(f"0x{x:02x}" for x in data[i:i + 8]) for i in range(0, 32, 8)]
        body = ",\n".join(lines)
        return f"""internal static unsafe class FirmwareTrustPinsGenerated
{{
    internal static readonly bool EarlyMicrocodeRootConfigured = true;

    internal static void CopyEarlyMicrocodeRootSha256(byte* destination)
    {{
        byte* value = stackalloc byte[32]
        {{
{body}
        }};
        for (int index = 0; index < 32; index++) destination[index] = value[index];
    }}
}}
"""
    return """internal static unsafe class FirmwareTrustPinsGenerated
{
    internal static readonly bool EarlyMicrocodeRootConfigured = false;

    internal static void CopyEarlyMicrocodeRootSha256(byte* destination)
    {
        for (int index = 0; index < 32; index++) destination[index] = 0;
    }
}
"""


def generate_runtime_pin_source(records: list[dict[str, Any]]) -> str:
    if not records:
        return """internal static unsafe class FirmwarePayloadPinsGenerated
{
    internal static readonly bool RuntimeFirmwareConfigured = false;

    internal static bool TryGetRuntimeFirmware(byte* name, int length, DefenderFirmwareClass firmwareClass,
        ushort vendorId, ushort deviceId, uint revision, byte* destination)
    {
        return false;
    }
}
"""
    methods: list[str] = []
    branches: list[str] = []
    for index, record in enumerate(records):
        name = record["path"].encode("ascii")
        comparisons = " && ".join(f"name[{offset}] == 0x{value:02X}" for offset, value in enumerate(name))
        methods.append(
            f"    private static bool Match{index}(byte* name, int length) =>\n"
            f"        name != null && length == {len(name)} && {comparisons};\n"
        )
        digest = bytes.fromhex(record["sha256"])
        digest_lines = ["            " + ",".join(f"0x{x:02x}" for x in digest[i:i + 8]) for i in range(0, 32, 8)]
        methods.append(
            f"    private static void Copy{index}(byte* destination)\n"
            "    {\n"
            "        byte* value = stackalloc byte[32]\n"
            "        {\n" + ",\n".join(digest_lines) + "\n"
            "        };\n"
            "        for (int offset = 0; offset < 32; offset++) destination[offset] = value[offset];\n"
            "    }\n"
        )
        selectors = record.get("devices", [])
        selector_check = ""
        if selectors:
            selector_expr = " ||\n                ".join(
                f"(vendorId == 0x{int(item['vendorId'], 0):04X} && deviceId == 0x{int(item['deviceId'], 0):04X} && revision >= {int(item['minimumRevision'])}U)"
                for item in selectors
            )
            selector_check = f"            if (!({selector_expr})) return false;\n"
        branches.append(
            f"        // Firmware: {record['path']}\n"
            f"        if (Match{index}(name, length))\n"
            "        {\n"
            f"            if (firmwareClass != DefenderFirmwareClass.{CLASS_ENUM[record['class']]}) return false;\n"
            f"{selector_check}"
            f"            Copy{index}(destination);\n"
            "            return true;\n"
            "        }\n"
        )
    return (
        "internal static unsafe class FirmwarePayloadPinsGenerated\n"
        "{\n"
        "    internal static readonly bool RuntimeFirmwareConfigured = true;\n\n"
        "    internal static bool TryGetRuntimeFirmware(byte* name, int length, DefenderFirmwareClass firmwareClass,\n"
        "        ushort vendorId, ushort deviceId, uint revision, byte* destination)\n"
        "    {\n"
        "        if (name == null || destination == null || length <= 0) return false;\n" +
        "".join(branches) +
        "        return false;\n"
        "    }\n\n" +
        "\n".join(methods) +
        "}\n"
    )


def build_early_catalog(
    entries: list[dict[str, Any]], source_root: Path, output: Path,
    generation: int, expected_root_sha256: str, certificate: Path,
    private_key: Path, openssl: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not certificate.is_file() or not private_key.is_file():
        raise ValueError("early microcode signing certificate and private key are required")
    if shutil.which(openssl) is None:
        raise ValueError(f"OpenSSL executable not found: {openssl}")

    selectors: set[tuple[int, int, int, int]] = set()
    packed: list[bytes] = []
    payload_records: list[dict[str, Any]] = []
    normalized_entries: list[dict[str, Any]] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise ValueError("earlyMicrocode entries must be objects")
        vendor_name = str(raw.get("vendor", "")).lower()
        vendor = VENDORS.get(vendor_name)
        if vendor is None:
            raise ValueError("early microcode vendor must be intel or amd")
        cpu = parse_number(raw.get("cpuSignature"), "cpuSignature")
        platform = parse_number(raw.get("platformMask"), "platformMask")
        revision = parse_number(raw.get("revision"), "revision")
        key = (vendor, cpu, platform, revision)
        if key in selectors:
            raise ValueError(f"duplicate early microcode selector: {key}")
        selectors.add(key)
        source = safe_source(source_root, raw.get("source"))
        expected = require_hex(raw.get("sha256"), f"SHA-256 for {source.name}")
        actual = sha256_file(source)
        if actual != expected:
            raise ValueError(f"early microcode SHA-256 mismatch: {source}")
        size = source.stat().st_size
        if size < 48 or size > MAX_FIRMWARE_BYTES:
            raise ValueError(f"early microcode size outside 48 bytes..4 MiB: {source}")
        destination = safe_efi_destination(raw.get("destination"))
        encoded = ("\\" + destination.replace("/", "\\")).encode("ascii")
        if len(encoded) >= 96:
            raise ValueError(f"early microcode destination is too long: {destination}")
        normalized_entries.append({
            "vendorNumber": vendor,
            "vendor": vendor_name,
            "cpu": cpu,
            "platform": platform,
            "revision": revision,
            "source": source,
            "destination": destination,
            "sha256": actual,
            "license": require_text(raw.get("license"), f"redistribution license for {destination}"),
            "provenance": require_text(raw.get("provenance"), f"provenance for {destination}"),
        })

    normalized_entries.sort(key=lambda item: (item["vendorNumber"], item["cpu"], item["platform"], item["revision"]))
    for item in normalized_entries:
        payload = item["source"].read_bytes()
        path_bytes = ("\\" + item["destination"].replace("/", "\\")).encode("ascii")
        packed.append(ENTRY.pack(
            item["vendorNumber"], 0, len(path_bytes), item["cpu"], item["platform"], item["revision"],
            len(payload), bytes.fromhex(item["sha256"]), path_bytes.ljust(96, b"\0")
        ))
        target = output / item["destination"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item["source"], target)
        payload_records.append({
            "path": item["destination"],
            "destination": item["destination"],
            "bytes": len(payload),
            "sha256": item["sha256"],
            "kind": "microcode-payload",
            "license": item["license"],
            "provenance": item["provenance"],
            "selector": {
                "vendor": item["vendor"],
                "cpuSignature": f"0x{item['cpu']:08X}",
                "platformMask": f"0x{item['platform']:08X}",
                "revision": f"0x{item['revision']:08X}",
            },
        })

    catalog_size = HEADER.size + len(packed) * ENTRY.size
    header = HEADER.pack(
        MAGIC, VERSION, HEADER.size, len(packed), ENTRY.size, catalog_size, 0,
        generation, bytes(32)
    )
    efi_root = output / "EFI" / "DEFENDER" / "FIRMWARE"
    efi_root.mkdir(parents=True, exist_ok=True)
    catalog = efi_root / "CATALOG.BIN"
    catalog.write_bytes(header + b"".join(packed))
    root_der = efi_root / "ROOT.CER"
    run([openssl, "x509", "-in", str(certificate), "-outform", "DER", "-out", str(root_der)])
    root_sha = sha256_file(root_der)
    if root_sha != expected_root_sha256:
        raise ValueError(
            f"early microcode signer certificate SHA-256 mismatch: expected {expected_root_sha256}, found {root_sha}"
        )
    signature = efi_root / "CATALOG.P7S"
    run([
        openssl, "cms", "-sign", "-binary", "-in", str(catalog),
        "-signer", str(certificate), "-inkey", str(private_key),
        "-outform", "DER", "-out", str(signature), "-nosmimecap", "-md", "sha256"
    ])
    verify_out = output / ".catalog-verify.tmp"
    try:
        run([
            openssl, "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
            "-content", str(catalog), "-certfile", str(certificate), "-noverify", "-out", str(verify_out)
        ])
    finally:
        verify_out.unlink(missing_ok=True)

    catalog_records: list[dict[str, Any]] = []
    for path, kind in ((catalog, "catalog"), (signature, "signature"), (root_der, "trust-root")):
        relative = path.relative_to(output).as_posix()
        catalog_records.append({
            "path": relative,
            "destination": relative,
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "kind": kind,
        })
    artifacts = catalog_records + payload_records
    evidence = {
        "generation": generation,
        "entries": len(normalized_entries),
        "catalogSha256": sha256_file(catalog),
        "signatureSha256": sha256_file(signature),
        "rootCertificateSha256": root_sha,
    }
    return artifacts, evidence


def transactional_commit(
    destination: Path, temporary: Path, pin_pairs: list[tuple[Path, Path]]
) -> None:
    destination_backup = destination.with_name(destination.name + ".previous")
    if destination_backup.exists():
        if destination_backup.is_dir():
            shutil.rmtree(destination_backup)
        else:
            destination_backup.unlink()
    pin_backups: list[tuple[Path, Path, bool]] = []
    for target, _temporary in pin_pairs:
        backup = target.with_name(target.name + ".previous")
        if backup.exists():
            if backup.is_dir():
                shutil.rmtree(backup)
            else:
                backup.unlink()
        had_value = target.exists()
        if had_value:
            target.replace(backup)
        pin_backups.append((target, backup, had_value))
    if destination.exists():
        destination.replace(destination_backup)
    try:
        temporary.replace(destination)
        for target, temporary_pin in pin_pairs:
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary_pin.replace(target)
    except Exception:
        if destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        if destination_backup.exists():
            destination_backup.replace(destination)
        for target, backup, had_value in pin_backups:
            if target.exists():
                target.unlink(missing_ok=True)
            if had_value and backup.exists():
                backup.replace(target)
        raise
    if destination_backup.exists():
        shutil.rmtree(destination_backup)
    for _target, backup, _had_value in pin_backups:
        if backup.exists():
            backup.unlink()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--boot-pin-source", required=True, type=Path)
    parser.add_argument("--kernel-pin-source", required=True, type=Path)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--private-key", type=Path)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()

    profile_path = args.profile.resolve(strict=True)
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    if profile.get("schema") != PROFILE_SCHEMA:
        raise ValueError(f"unsupported firmware profile schema: {profile.get('schema')}")
    profile_name = str(profile.get("name", ""))
    platform = str(profile.get("platform", ""))
    if not profile_name or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for ch in profile_name):
        raise ValueError("firmware profile name is invalid")
    if not platform:
        raise ValueError("firmware profile platform is required")
    requires_external = bool(profile.get("requiresExternalFirmware", False))
    source_meta = profile.get("source") or {}
    source_id = require_text(source_meta.get("id"), "firmware profile source id")
    source_pin = str(source_meta.get("pin", "")).strip()
    if requires_external:
        source_pin = require_text(source_pin, "firmware profile source pin")
    elif not source_pin:
        raise ValueError("no-external-firmware profile must still declare a source pin such as 'none'")

    runtime_items = profile.get("files")
    early = profile.get("earlyMicrocode") or {}
    if not isinstance(runtime_items, list) or not isinstance(early, dict):
        raise ValueError("firmware profile files/earlyMicrocode fields are invalid")
    early_enabled = bool(early.get("enabled", False))
    early_entries = early.get("entries", [])
    if not isinstance(early_entries, list):
        raise ValueError("earlyMicrocode.entries must be an array")
    if requires_external and not runtime_items and not (early_enabled and early_entries):
        raise ValueError("profile requires external firmware but selects no payloads")
    if not requires_external and (runtime_items or early_enabled or early_entries):
        raise ValueError("no-external-firmware profile must not select payloads")

    source_root: Path | None = None
    if runtime_items or early_entries:
        if args.source_root is None:
            raise ValueError("--source-root is required for a profile that selects firmware")
        source_root = args.source_root.resolve(strict=True)
        if not source_root.is_dir():
            raise ValueError("firmware source root must be a directory")

    destination = args.destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    pin_target = args.boot_pin_source.resolve()
    kernel_pin_target = args.kernel_pin_source.resolve()
    pin_target.parent.mkdir(parents=True, exist_ok=True)
    kernel_pin_target.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{destination.name}.new-", dir=destination.parent))
    pin_fd, pin_name = tempfile.mkstemp(prefix=f".{pin_target.name}.new-", dir=pin_target.parent)
    os.close(pin_fd)
    pin_temporary = Path(pin_name)
    kernel_pin_fd, kernel_pin_name = tempfile.mkstemp(
        prefix=f".{kernel_pin_target.name}.new-", dir=kernel_pin_target.parent
    )
    os.close(kernel_pin_fd)
    kernel_pin_temporary = Path(kernel_pin_name)
    try:
        runtime_records: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for raw in runtime_items:
            if not isinstance(raw, dict):
                raise ValueError("runtime firmware entries must be objects")
            assert source_root is not None
            name = safe_flat_name(raw.get("destination"))
            folded = name.casefold()
            if folded in seen_names:
                raise ValueError(f"duplicate runtime firmware destination: {name}")
            seen_names.add(folded)
            firmware_class = str(raw.get("class", ""))
            if firmware_class not in ALLOWED_CLASSES:
                raise ValueError(f"unsupported firmware class for {name}: {firmware_class}")
            license_ref = require_text(raw.get("license"), f"redistribution license for {name}")
            provenance = require_text(raw.get("provenance"), f"provenance for {name}")
            source = safe_source(source_root, raw.get("source"))
            expected = require_hex(raw.get("sha256"), f"SHA-256 for {name}")
            actual = sha256_file(source)
            if actual != expected:
                raise ValueError(f"runtime firmware SHA-256 mismatch: {name}")
            size = source.stat().st_size
            if size <= 0 or size > MAX_FIRMWARE_BYTES:
                raise ValueError(f"runtime firmware size rejected for {name}: {size}")
            target = temporary / name
            shutil.copyfile(source, target)
            (temporary / f"{name}.SHA").write_text(actual + "\n", encoding="ascii")
            devices = normalize_devices(raw.get("devices", []), f"devices for {name}")
            if firmware_class in {"gpu", "apu", "network", "storage", "wireless", "usb"} and not devices:
                raise ValueError(f"device-specific firmware requires at least one PCI selector: {name}")
            runtime_records.append({
                "path": name,
                "class": firmware_class,
                "bytes": size,
                "sha256": actual,
                "license": license_ref,
                "provenance": provenance,
                "devices": devices,
            })

        early_artifacts: list[dict[str, Any]] = []
        early_evidence: dict[str, Any] = {"generation": 0, "entries": 0, "rootCertificateSha256": ""}
        if early_enabled:
            if not early_entries:
                raise ValueError("early microcode is enabled but entries is empty")
            if args.certificate is None or args.private_key is None:
                raise ValueError("--certificate and --private-key are required for early microcode")
            assert source_root is not None
            generation = parse_number(early.get("generation", 1), "earlyMicrocode.generation")
            expected_root_sha = require_hex(
                early.get("rootCertificateSha256"), "earlyMicrocode.rootCertificateSha256"
            )
            early_artifacts, early_evidence = build_early_catalog(
                early_entries, source_root, temporary, generation, expected_root_sha,
                args.certificate.resolve(strict=True), args.private_key.resolve(strict=True), args.openssl
            )

        profile_sha = sha256_file(profile_path)
        builder_sha = sha256_file(Path(__file__).resolve())
        catalog = {
            "schema": CATALOG_SCHEMA,
            "builderSha256": builder_sha,
            "profile": profile_name,
            "platform": platform,
            "description": str(profile.get("description", "")),
            "profileSha256": profile_sha,
            "requiresExternalFirmware": requires_external,
            "source": {"id": source_id, "pin": source_pin},
            "files": runtime_records,
            "earlyMicrocode": {
                "enabled": early_enabled,
                "generation": early_evidence["generation"],
                "entries": early_evidence["entries"],
                "catalogSha256": early_evidence.get("catalogSha256", ""),
                "signatureSha256": early_evidence.get("signatureSha256", ""),
                "rootCertificateSha256": early_evidence.get("rootCertificateSha256", ""),
                "artifacts": early_artifacts,
            },
            "selectionSha256": canonical_json_hash({
                "profileSha256": profile_sha,
                "runtime": runtime_records,
                "early": early_artifacts,
            }),
        }
        (temporary / "FIRMWARE-CATALOG.json").write_text(
            json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        pin_temporary.write_text(
            generate_boot_pin_source(early_enabled, early_evidence.get("rootCertificateSha256", "")),
            encoding="utf-8", newline="\n"
        )
        kernel_pin_temporary.write_text(
            generate_runtime_pin_source(runtime_records), encoding="utf-8", newline="\n"
        )
        transactional_commit(
            destination, temporary,
            [(pin_target, pin_temporary), (kernel_pin_target, kernel_pin_temporary)]
        )
    except Exception:
        if temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)
        pin_temporary.unlink(missing_ok=True)
        kernel_pin_temporary.unlink(missing_ok=True)
        raise


    print(f"profile={profile_name}")
    print(f"runtime_files={len(runtime_records)}")
    print(f"early_microcode={str(early_enabled).lower()}")
    print(f"destination={destination}")
    print(f"boot_pin_source={pin_target}")
    print(f"kernel_pin_source={kernel_pin_target}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(f"firmware profile build command failed with exit code {exc.returncode}: {exc.cmd}", file=sys.stderr)
        raise SystemExit(exc.returncode)
    except Exception as exc:
        print(f"firmware profile build failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
