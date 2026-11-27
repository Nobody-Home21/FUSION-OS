#!/usr/bin/env python3
"""Fetch and stage the pinned upstream Windows runtime provider sources.

This command intentionally keeps upstream source outside the Defender kernel tree. It records
SHA-256 digests for every downloaded archive, optionally verifies detached signatures, and
refuses mutable source identities unless --allow-unpinned is explicitly supplied.
"""
from __future__ import annotations
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, tempfile, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "ports" / "windows-runtime" / "vendor.lock.json"
CACHE = ROOT / "third_party" / "windows-runtime" / "downloads"
SOURCE = ROOT / "third_party" / "windows-runtime" / "src"
DIGESTS = ROOT / "third_party" / "windows-runtime" / "SOURCE_DIGESTS.json"

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def download(url: str, target: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "DefenderOS-runtime-fetch/1"})
    with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as output:
        shutil.copyfileobj(response, output, 1024 * 1024)

def safe_extract(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    mode = "r:*"
    with tarfile.open(archive, mode) as bundle:
        base = destination.resolve()
        for member in bundle.getmembers():
            resolved = (destination / member.name).resolve()
            if base not in resolved.parents and resolved != base:
                raise RuntimeError(f"archive path escapes destination: {member.name}")
        bundle.extractall(destination)

def verify_signature(archive: Path, signature: Path) -> None:
    gpgv = shutil.which("gpgv")
    if not gpgv:
        raise RuntimeError("gpgv is required for a source with a detached signature")
    subprocess.run([gpgv, str(signature), str(archive)], check=True)

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--allow-unpinned", action="store_true")
    parser.add_argument("--no-extract", action="store_true")
    parser.add_argument("--source", action="append", default=[])
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    CACHE.mkdir(parents=True, exist_ok=True)
    SOURCE.mkdir(parents=True, exist_ok=True)
    records = []
    selected = set(args.source)
    for entry in lock["sources"]:
        if selected and entry["name"] not in selected:
            continue
        url = entry["source"]
        mutable = "heads/main" in url or "heads/master" in url
        if mutable and not args.allow_unpinned:
            raise RuntimeError(f"{entry['name']} uses a mutable source; pass --allow-unpinned or pin a revision")
        suffix = ".tar.xz" if url.endswith(".tar.xz") else ".tar.gz"
        archive = CACHE / f"{entry['name']}-{entry['version']}{suffix}"
        if not archive.exists():
            print(f"fetch {entry['name']} {entry['version']}")
            download(url, archive)
        signature_path = None
        if entry.get("signature"):
            signature_path = archive.with_suffix(archive.suffix + ".sig")
            if not signature_path.exists():
                download(entry["signature"], signature_path)
            verify_signature(archive, signature_path)
        digest = sha256(archive)
        records.append({"name": entry["name"], "version": entry["version"], "sha256": digest,
                        "source": url, "signature_verified": bool(signature_path)})
        if not args.no_extract:
            destination = SOURCE / f"{entry['name']}-{entry['version']}"
            if destination.exists():
                shutil.rmtree(destination)
            with tempfile.TemporaryDirectory(dir=SOURCE) as temporary:
                temp = Path(temporary)
                safe_extract(archive, temp)
                children = list(temp.iterdir())
                if len(children) == 1 and children[0].is_dir():
                    shutil.move(str(children[0]), destination)
                else:
                    destination.mkdir()
                    for child in children:
                        shutil.move(str(child), destination / child.name)
    DIGESTS.write_text(json.dumps({"schema": 1, "sources": records}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {DIGESTS}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
