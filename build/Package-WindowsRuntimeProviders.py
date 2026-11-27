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

MAGIC = b"DWR4"
HEADER_BYTES = 160
PROVIDER_ABI = 4
SERVICE_ABI = 1

CAPABILITIES = {
    "x86": 1 << 0,
    "x64": 1 << 1,
    "arm32": 1 << 2,
    "thumb2": 1 << 3,
    "arm64": 1 << 4,
    "external-dlls": 1 << 5,
    "qemu-tcg": 1 << 6,
    "fex": 1 << 7,
    "coreclr": 1 << 8,
    "mono": 1 << 9,
    "full-bcl": 1 << 10,
    "net-framework": 1 << 11,
    "winforms": 1 << 12,
    "wpf": 1 << 13,
    "dxvk": 1 << 14,
    "vkd3d": 1 << 15,
    "directx-complete": 1 << 16,
    "cab-quantum": 1 << 17,
    "cab-lzx": 1 << 18,
    "wine-msi": 1 << 19,
    "nt-driver": 1 << 20,
    "umdf": 1 << 21,
    "kmdf": 1 << 22,
    "vulkan": 1 << 23,
    "audio": 1 << 24,
    "debugger": 1 << 25,
    "snapshot": 1 << 26,
}

PROVIDERS = {
    "qemu-tcg": {
        "kind": 1,
        "priority": 900,
        "allowed": {"x86", "x64", "arm32", "thumb2", "arm64", "external-dlls", "qemu-tcg", "debugger", "snapshot"},
    },
    "fex": {
        "kind": 1,
        "priority": 1000,
        "allowed": {"x86", "x64", "external-dlls", "fex", "debugger", "snapshot"},
    },
    "coreclr": {
        "kind": 2,
        "priority": 1000,
        "allowed": {"coreclr", "full-bcl"},
    },
    "mono": {
        "kind": 2,
        "priority": 800,
        "allowed": {"mono", "full-bcl", "net-framework"},
    },
    "managed-desktop": {
        "kind": 2,
        "priority": 1100,
        "allowed": {"coreclr", "mono", "full-bcl", "net-framework", "winforms", "wpf"},
    },
    "dxvk": {
        "kind": 3,
        "priority": 1000,
        "allowed": {"dxvk", "vulkan"},
    },
    "vkd3d": {
        "kind": 3,
        "priority": 1000,
        "allowed": {"vkd3d", "vulkan"},
    },
    "directx-suite": {
        "kind": 3,
        "priority": 1100,
        "allowed": {"dxvk", "vkd3d", "directx-complete", "vulkan", "audio"},
    },
    "libmspack": {
        "kind": 4,
        "priority": 1000,
        "allowed": {"cab-quantum", "cab-lzx"},
    },
    "wine-msi": {
        "kind": 5,
        "priority": 1000,
        "allowed": {"external-dlls", "wine-msi"},
    },
    "nt-driver": {
        "kind": 6,
        "priority": 900,
        "allowed": {"external-dlls", "nt-driver"},
    },
    "windows-driver-suite": {
        "kind": 6,
        "priority": 1000,
        "allowed": {"external-dlls", "nt-driver", "umdf", "kmdf"},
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
                raise PackagingError(f"unknown Windows readiness descriptor: {path}")
            if not (runtime / f"{provider}.elf").is_file():
                raise PackagingError(f"orphan Windows readiness descriptor without image: {path}")
            continue
        if path.suffix == ".elf":
            if path.stem not in PROVIDERS:
                raise PackagingError(f"unknown Windows provider image: {path}")
            continue
        raise PackagingError(
            f"unexpected file in certified Windows runtime directory: {path}; "
            "host builds and shared-library adapters belong outside runtime/"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Package certified Fusion OS Windows runtime services")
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
        "platform": "windows",
        "package_format": "DWR4",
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
            "package_format": "DWR4",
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
                output=packages / f"{name}.dwr4",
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
    report_path = reports / "windows-runtime-packaging.json"
    write_json_atomic(report_path, summary)

    if signing_key is None:
        print("No runtime signing key supplied. Set DEFENDER_RUNTIME_PACKAGE_KEY_FILE, "
              "DEFENDER_RUNTIME_PACKAGE_KEY_HEX, or pass --key; no DWR4 packages were emitted.")
    if args.require_packages and summary["package_count"] == 0:
        raise PackagingError("production packaging required at least one signed DWR4 provider")
    print(f"Windows runtime packaging report: {report_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PackagingError, OSError, UnicodeError, ValueError) as error:
        print(f"Windows runtime packaging failed: {error}", file=sys.stderr)
        raise SystemExit(2)
