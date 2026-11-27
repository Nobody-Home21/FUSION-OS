#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from runtime_package_common import (
    PackagingError,
    build_authenticated_package,
    clean_package_directory,
    load_readiness_descriptor,
    load_signing_key,
    sha256_file,
    validate_defender_service_elf,
    write_json_atomic,
)

MAGIC = b"DMR1"
HEADER_BYTES = 160
PROVIDER_ABI = 1
SERVICE_ABI = 1

CAPABILITIES = {
    "x86_64": 1 << 0,
    "arm64": 1 << 1,
    "arm64e": 1 << 2,
    "universal2": 1 << 3,
    "rosetta": 1 << 4,
    "macho": 1 << 5,
    "dyld": 1 << 6,
    "dyld-cache": 1 << 7,
    "mach-ipc": 1 << 8,
    "darwin-bsd": 1 << 9,
    "libsystem": 1 << 10,
    "objc": 1 << 11,
    "corefoundation": 1 << 12,
    "foundation": 1 << 13,
    "appkit": 1 << 14,
    "cocoa": 1 << 15,
    "quartzcore": 1 << 16,
    "coregraphics": 1 << 17,
    "coretext": 1 << 18,
    "metal": 1 << 19,
    "opengl": 1 << 20,
    "audiotoolbox": 1 << 21,
    "coreaudio": 1 << 22,
    "avfoundation": 1 << 23,
    "swift": 1 << 24,
    "blocks": 1 << 25,
    "gcd": 1 << 26,
    "dmg": 1 << 27,
    "hfsplus": 1 << 28,
    "apfs-ro": 1 << 29,
    "codesign": 1 << 30,
    "entitlements": 1 << 31,
    "keychain": 1 << 32,
    "sandbox": 1 << 33,
    "debugger": 1 << 34,
    "snapshot": 1 << 35,
    "pkg-xar": 1 << 36,
    "installer-scripts": 1 << 37,
    "bom-payload": 1 << 38,
}

PROVIDERS = {
    "darling": {
        "kind": 2,
        "priority": 950,
        "allowed": {
            "x86_64", "arm64", "arm64e", "universal2", "macho", "dyld",
            "dyld-cache", "mach-ipc", "darwin-bsd", "libsystem", "objc",
            "corefoundation", "foundation", "blocks", "gcd", "codesign",
            "entitlements", "keychain", "sandbox", "debugger", "snapshot",
        },
    },
    "gnustep": {
        "kind": 3,
        "priority": 850,
        "allowed": {"objc", "corefoundation", "foundation", "appkit", "cocoa", "coregraphics", "coretext"},
    },
    "swift-runtime": {
        "kind": 3,
        "priority": 820,
        "allowed": {"swift", "blocks", "gcd", "foundation"},
    },
    "macho-loader": {
        "kind": 2,
        "priority": 900,
        "allowed": {"x86_64", "arm64", "arm64e", "universal2", "macho", "dyld", "dyld-cache", "codesign"},
    },
    "dmg": {
        "kind": 5,
        "priority": 800,
        "allowed": {"dmg", "hfsplus", "apfs-ro"},
    },
    "pkg-installer": {
        "kind": 5,
        "priority": 830,
        "allowed": {"pkg-xar", "codesign", "snapshot", "installer-scripts", "bom-payload"},
    },
    "apfs": {
        "kind": 5,
        "priority": 780,
        "allowed": {"dmg", "apfs-ro"},
    },
    "metal": {
        "kind": 4,
        "priority": 840,
        "allowed": {"metal", "opengl", "quartzcore", "coregraphics", "coretext", "audiotoolbox", "coreaudio", "avfoundation"},
    },
    "rosetta": {
        "kind": 1,
        "priority": 920,
        "allowed": {"x86_64", "arm64", "arm64e", "universal2", "rosetta", "debugger", "snapshot"},
    },
}


def reject_unexpected_runtime_files(runtime: Path) -> None:
    if not runtime.exists():
        return
    for path in runtime.iterdir():
        if path.name == "README.txt":
            continue
        if path.name.endswith(".capabilities.json"):
            provider = path.name.removesuffix(".capabilities.json")
            if provider not in PROVIDERS:
                raise PackagingError(f"unknown macOS readiness descriptor: {path}")
            if not (runtime / f"{provider}.elf").is_file():
                raise PackagingError(f"orphan macOS readiness descriptor without image: {path}")
            continue
        if path.suffix == ".elf":
            if path.stem not in PROVIDERS:
                raise PackagingError(f"unknown macOS provider image: {path}")
            continue
        raise PackagingError(
            f"unexpected file in certified macOS runtime directory: {path}; "
            "host builds and shared-library adapters belong outside runtime/"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Package certified Fusion OS macOS runtime services")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--require-packages", action="store_true")
    args = parser.parse_args()

    root = args.root.resolve()
    output = args.output.resolve()
    runtime = output / "runtime"
    packages = output / "packages"
    reports = output / "manifests"
    clean_package_directory(packages)
    reports.mkdir(parents=True, exist_ok=True)

    signing_key, key_source = load_signing_key(args.key)
    reject_unexpected_runtime_files(runtime)
    summary: dict = {
        "schema": 1,
        "platform": "macos",
        "package_format": "DMR1",
        "provider_abi": PROVIDER_ABI,
        "service_abi": SERVICE_ABI,
        "signing_key_supplied": signing_key is not None,
        "signing_key_source": key_source,
        "packaged": [],
        "skipped": [],
    }

    for name, profile in PROVIDERS.items():
        image = runtime / f"{name}.elf"
        if not image.exists():
            summary["skipped"].append({"provider": name, "reason": "no certified Fusion OS service image"})
            print(f"skipped {name}: no certified Fusion OS service image")
            continue
        elf = validate_defender_service_elf(image)
        capability_mask, priority, version, descriptor = load_readiness_descriptor(
            root=root,
            runtime=runtime,
            image=image,
            name=name,
            provider_abi=PROVIDER_ABI,
            service_abi=SERVICE_ABI,
            allowed_capabilities=set(profile["allowed"]),
            capability_bits=CAPABILITIES,
            default_priority=int(profile["priority"]),
        )
        capability_names = sorted(name for name, bit in CAPABILITIES.items() if capability_mask & bit)
        image_hash = sha256_file(image).hex()
        manifest = {
            "schema": 1,
            "name": name,
            "provider": name,
            "package_format": "DMR1",
            "provider_abi": PROVIDER_ABI,
            "service_abi": SERVICE_ABI,
            "target": "defenderos-x86_64",
            "version": version,
            "kind": int(profile["kind"]),
            "priority": priority,
            "capabilities": capability_mask,
            "capability_names": capability_names,
            "image": image.name,
            "image_sha256": image_hash,
            "adapter_only": False,
            "elf": elf,
            "source_lock": descriptor["source_lock"],
            "readiness": descriptor["readiness"],
            "descriptor_sha256": sha256_file(runtime / f"{name}.capabilities.json").hex(),
        }
        record = {
            "provider": name,
            "image": image.name,
            "image_sha256": image_hash,
            "capability_names": capability_names,
            "validated": True,
            "signed": signing_key is not None,
        }
        if signing_key is not None:
            package_record = build_authenticated_package(
                magic=MAGIC,
                image=image,
                output=packages / f"{name}.dmr1",
                signing_key=signing_key,
                provider_name=name,
                kind=int(profile["kind"]),
                priority=priority,
                capability_mask=capability_mask,
                manifest=manifest,
                header_bytes=HEADER_BYTES,
            )
            record.update(package_record)
            print(f"packaged {name}: {package_record['package']}")
        else:
            print(f"validated {name}; package not emitted because no release signing key was supplied")
        summary["packaged"].append(record)

    summary["package_count"] = sum(1 for record in summary["packaged"] if record["signed"])
    summary["validated_image_count"] = len(summary["packaged"])
    report_path = reports / "mac-runtime-packaging.json"
    write_json_atomic(report_path, summary)

    if signing_key is None:
        print("No runtime signing key supplied. Set DEFENDER_RUNTIME_PACKAGE_KEY_FILE, "
              "DEFENDER_RUNTIME_PACKAGE_KEY_HEX, or pass --key; no DMR1 packages were emitted.")
    if args.require_packages and summary["package_count"] == 0:
        raise PackagingError("production packaging required at least one signed DMR1 provider")
    print(f"macOS runtime packaging report: {report_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PackagingError, OSError, UnicodeError, ValueError) as error:
        print(f"macOS runtime packaging failed: {error}", file=sys.stderr)
        raise SystemExit(2)
