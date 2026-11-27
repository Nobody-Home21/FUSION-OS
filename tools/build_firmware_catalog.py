#!/usr/bin/env python3
"""Build and sign a DefenderOS early-firmware catalog.

The private signing key is an input only. It is never copied into the output tree.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass

MAGIC = 0x31434644  # DFC1
VERSION = 1
HEADER = struct.Struct("<IHHIIIIQ32s")
ENTRY = struct.Struct("<BBHIIII32s96s")
VENDORS = {"intel": 1, "amd": 2}


@dataclass(frozen=True)
class CatalogEntry:
    vendor: int
    cpu_signature: int
    platform_mask: int
    revision: int
    source: Path
    destination: str


def number(value: str) -> int:
    return int(value, 0)


def parse_entry(value: str) -> CatalogEntry:
    # vendor,cpu_signature,platform_mask,revision,source,destination
    parts = [item.strip() for item in value.split(",", 5)]
    if len(parts) != 6:
        raise argparse.ArgumentTypeError(
            "entry must be vendor,cpu_signature,platform_mask,revision,source,destination"
        )
    vendor_name, cpu, platform, revision, source, destination = parts
    vendor = VENDORS.get(vendor_name.lower())
    if vendor is None:
        raise argparse.ArgumentTypeError("vendor must be intel or amd")
    src = Path(source).resolve()
    if not src.is_file():
        raise argparse.ArgumentTypeError(f"payload not found: {src}")
    normalized = destination.replace("/", "\\")
    if not normalized.startswith("\\EFI\\DEFENDER\\FIRMWARE\\"):
        raise argparse.ArgumentTypeError(
            "destination must be under \\EFI\\DEFENDER\\FIRMWARE\\"
        )
    encoded = normalized.encode("ascii", "strict")
    if not encoded or len(encoded) >= 96 or b".." in encoded:
        raise argparse.ArgumentTypeError("destination is invalid or too long")
    return CatalogEntry(vendor, number(cpu), number(platform), number(revision), src, normalized)


def run(command: list[str]) -> None:
    subprocess.run(command, check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate", required=True, type=Path, help="X.509 signer certificate (PEM or DER)")
    parser.add_argument("--private-key", required=True, type=Path, help="private key used only for signing")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--generation", type=number, default=1)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--entry", action="append", required=True, type=parse_entry)
    args = parser.parse_args()

    if not args.certificate.is_file() or not args.private_key.is_file():
        parser.error("certificate and private key must exist")
    if shutil.which(args.openssl) is None:
        parser.error(f"OpenSSL executable not found: {args.openssl}")

    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    entries = sorted(args.entry, key=lambda e: (e.vendor, e.cpu_signature, e.platform_mask, e.revision))
    seen: set[tuple[int, int, int, int]] = set()
    packed_entries: list[bytes] = []

    for item in entries:
        key = (item.vendor, item.cpu_signature, item.platform_mask, item.revision)
        if key in seen:
            parser.error(f"duplicate catalog selector: {key}")
        seen.add(key)
        payload = item.source.read_bytes()
        if len(payload) < 48 or len(payload) > 4 * 1024 * 1024:
            parser.error(f"payload size outside 48 bytes..4 MiB: {item.source}")
        digest = hashlib.sha256(payload).digest()
        path_bytes = item.destination.encode("ascii")
        packed_entries.append(
            ENTRY.pack(
                item.vendor,
                0,
                len(path_bytes),
                item.cpu_signature,
                item.platform_mask,
                item.revision,
                len(payload),
                digest,
                path_bytes.ljust(96, b"\0"),
            )
        )
        relative = item.destination.lstrip("\\").replace("\\", os.sep)
        staged = out / relative
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item.source, staged)

    catalog_bytes = HEADER.size + len(packed_entries) * ENTRY.size
    header = HEADER.pack(
        MAGIC,
        VERSION,
        HEADER.size,
        len(packed_entries),
        ENTRY.size,
        catalog_bytes,
        0,
        args.generation,
        bytes(32),
    )
    catalog_path = out / "CATALOG.BIN"
    catalog_path.write_bytes(header + b"".join(packed_entries))

    # UEFI consumes a DER certificate and a detached DER CMS/PKCS#7 signature.
    root_der = out / "ROOT.CER"
    run([
        args.openssl, "x509", "-in", str(args.certificate), "-outform", "DER", "-out", str(root_der)
    ])
    signature = out / "CATALOG.P7S"
    run([
        args.openssl, "cms", "-sign", "-binary", "-in", str(catalog_path),
        "-signer", str(args.certificate), "-inkey", str(args.private_key),
        "-outform", "DER", "-out", str(signature), "-nosmimecap", "-md", "sha256"
    ])
    run([
        args.openssl, "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
        "-content", str(catalog_path), "-certfile", str(args.certificate), "-noverify", "-out", os.devnull
    ])

    manifest = out / "CATALOG.SHA256"
    lines = []
    for path in sorted(out.rglob("*")):
        if path.is_file() and path != manifest:
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(out).as_posix()}")
    manifest.write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"catalog={catalog_path}")
    print(f"entries={len(entries)} header_bytes={HEADER.size} entry_bytes={ENTRY.size}")
    print(f"certificate_sha256={hashlib.sha256(root_der.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(f"command failed with exit code {exc.returncode}: {exc.cmd}", file=sys.stderr)
        raise SystemExit(exc.returncode)
