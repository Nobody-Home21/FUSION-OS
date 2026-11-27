#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

SOURCE_ROOT=
ANDROID_REFERENCE=redroid/redroid:16.0.0_64only-latest
ANDROID_OVERRIDE=
DARLING_ARCHIVE=
DARLING_SHA256=
DARLING_RELEASE=v0.1.20260608
DARLING_ASSET=debs_20260608.zip
DARWIN_OVERRIDE=
LOCK_OUTPUT=
CACHE_ROOT=/opt/defender/cache
RUNTIME_ROOT=/opt/defender/runtime-roots
TOOLCHAIN_LOCK=/opt/defender/toolchain/toolchain-lock.json
OFFLINE=0
FORCE=0

usage() {
  cat <<'USAGE'
Usage: Acquire-CompatibilityDependencies-WSL.sh [options]

Required:
  --source-root PATH          DefenderOS source tree visible in WSL.
  --lock-output PATH          Dependency lock output path.

Required unless --darwin-override is used:
  --darling-archive PATH      Verified Darling release archive.
  --darling-sha256 HEX        SHA-256 of the Darling release archive.

Optional:
  --android-reference REF     x86-64 Android OCI image reference.
  --android-override PATH      Use a supplied Android runtime root.
  --darling-release TAG        Darling release tag.
  --darling-asset NAME         Darling release asset name.
  --darwin-override PATH       Use a supplied Darling runtime root.
  --cache-root PATH            Persistent WSL cache root.
  --runtime-root PATH          Materialized runtime-root parent.
  --toolchain-lock PATH        WSL toolchain lock path.
  --offline                    Use only already cached inputs.
  --force                      Re-materialize runtime roots.
  -h, --help                   Show this help.
USAGE
}

fail() {
  printf 'Compatibility dependency staging: %s\n' "$*" >&2
  exit 2
}

need_value() {
  (($# >= 2)) || fail "$1 requires a value"
}

while (($#)); do
  case "$1" in
    --source-root) need_value "$@"; SOURCE_ROOT=$2; shift 2 ;;
    --android-reference) need_value "$@"; ANDROID_REFERENCE=$2; shift 2 ;;
    --android-override) need_value "$@"; ANDROID_OVERRIDE=$2; shift 2 ;;
    --darling-archive) need_value "$@"; DARLING_ARCHIVE=$2; shift 2 ;;
    --darling-sha256) need_value "$@"; DARLING_SHA256=${2,,}; shift 2 ;;
    --darling-release) need_value "$@"; DARLING_RELEASE=$2; shift 2 ;;
    --darling-asset) need_value "$@"; DARLING_ASSET=$2; shift 2 ;;
    --darwin-override) need_value "$@"; DARWIN_OVERRIDE=$2; shift 2 ;;
    --lock-output) need_value "$@"; LOCK_OUTPUT=$2; shift 2 ;;
    --cache-root) need_value "$@"; CACHE_ROOT=$2; shift 2 ;;
    --runtime-root) need_value "$@"; RUNTIME_ROOT=$2; shift 2 ;;
    --toolchain-lock) need_value "$@"; TOOLCHAIN_LOCK=$2; shift 2 ;;
    --offline) OFFLINE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || fail 'run this script as root inside the dedicated WSL distribution'
[[ -n $SOURCE_ROOT && -d $SOURCE_ROOT ]] || fail "source root is missing: ${SOURCE_ROOT:-<blank>}"
[[ -n $LOCK_OUTPUT ]] || fail '--lock-output is required'
[[ -f $TOOLCHAIN_LOCK ]] || fail "WSL toolchain lock is missing: $TOOLCHAIN_LOCK"
if [[ -z $DARWIN_OVERRIDE ]]; then
  [[ $DARLING_SHA256 =~ ^[0-9a-f]{64}$ ]] || fail 'Darling SHA-256 must contain exactly 64 lowercase hexadecimal characters'
  [[ -f $DARLING_ARCHIVE ]] || fail "Darling archive is missing: $DARLING_ARCHIVE"
fi
[[ $DARLING_RELEASE =~ ^v[0-9A-Za-z._-]+$ ]] || fail "unsafe Darling release: $DARLING_RELEASE"
[[ $DARLING_ASSET =~ ^[0-9A-Za-z._-]+\.zip$ ]] || fail "unsafe Darling asset name: $DARLING_ASSET"
[[ $ANDROID_REFERENCE =~ ^[0-9A-Za-z][0-9A-Za-z._/:@-]+$ ]] || fail "unsafe Android reference: $ANDROID_REFERENCE"

for command_name in python3 rsync sha256sum file readelf; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command is unavailable: $command_name"
done
if [[ -z $ANDROID_OVERRIDE ]]; then
  for command_name in jq umoci; do
    command -v "$command_name" >/dev/null 2>&1 || fail "required Android acquisition command is unavailable: $command_name"
  done
fi
for source_file in \
  "$SOURCE_ROOT/build/Extract-AndroidApex.py" \
  "$SOURCE_ROOT/build/Prepare-AndroidRuntimeRoot.sh"; do
  [[ -f $source_file ]] || fail "required dependency helper is missing: $source_file"
done
if [[ -z $ANDROID_OVERRIDE ]]; then
  [[ -f $SOURCE_ROOT/build/Acquire-OciArtifact.py ]] || \
    fail "required OCI helper is missing: $SOURCE_ROOT/build/Acquire-OciArtifact.py"
fi
if [[ -z $DARWIN_OVERRIDE ]]; then
  [[ -f $SOURCE_ROOT/build/Install-DarlingRuntime.py ]] || \
    fail "required Darling helper is missing: $SOURCE_ROOT/build/Install-DarlingRuntime.py"
fi

mkdir -p -- "$CACHE_ROOT/android" "$RUNTIME_ROOT" "$(dirname -- "$LOCK_OUTPUT")"
ANDROID_ROOT=$RUNTIME_ROOT/android
DARWIN_ROOT=$RUNTIME_ROOT/darling

sha256_file() {
  sha256sum -- "$1" | awk '{print $1}'
}

critical_attestation() {
  local root=$1
  shift
  python3 - "$root" "$@" <<'PY'
from __future__ import annotations
import hashlib
import os
import pathlib
import stat
import sys

root = pathlib.Path(sys.argv[1]).resolve()
digest = hashlib.sha256()
for raw in sorted(sys.argv[2:]):
    relative = pathlib.PurePosixPath(raw)
    if relative.is_absolute():
        relative = pathlib.PurePosixPath(*relative.parts[1:])
    path = root.joinpath(*relative.parts)
    try:
        path.resolve(strict=False).relative_to(root)
    except ValueError:
        raise SystemExit(f"attestation path escapes root: {raw}")
    if path.is_symlink():
        payload = os.readlink(path).encode("utf-8", "surrogateescape")
        kind = b"L"
        size = len(payload)
    elif path.is_file():
        payload = path.read_bytes()
        kind = b"F"
        size = len(payload)
    else:
        raise SystemExit(f"attestation path is missing or unsupported: {path}")
    digest.update(kind)
    digest.update(str(relative).encode("utf-8"))
    digest.update(b"\0")
    digest.update(str(size).encode("ascii"))
    digest.update(b"\0")
    digest.update(hashlib.sha256(payload).digest())
print(digest.hexdigest())
PY
}

copy_runtime_root() {
  local source=$1
  local destination=$2
  [[ -d $source ]] || fail "runtime override is not a directory: $source"
  rm -rf -- "$destination"
  mkdir -p -- "$destination"

  # DrvFS cannot reliably round-trip Linux ownership, ACL, and xattr metadata.
  # Runtime overrides supplied from Windows are therefore copied as content and
  # executable modes only; WSL-native roots retain their complete Linux metadata.
  local -a metadata_options=(-aHAX --numeric-ids)
  case "$source/" in
    /mnt/[A-Za-z]/*)
      metadata_options=(-aH --no-owner --no-group --no-acls --no-xattrs)
      ;;
  esac
  rsync "${metadata_options[@]}" --delete \
    --exclude '/dev/***' --exclude '/proc/***' --exclude '/sys/***' \
    --exclude '/run/***' --exclude '/tmp/***' --exclude '/data/***' \
    --exclude '/mnt/***' -- "$source/" "$destination/"
}

normalize_android_override() {
  local supplied=$1
  if [[ -e $supplied/system/bin/init ]]; then
    printf '%s\n' "$supplied"
  elif [[ -e $supplied/usr/lib/android/system/bin/init ]]; then
    printf '%s\n' "$supplied/usr/lib/android"
  else
    fail "Android override has neither /system/bin/init nor /usr/lib/android/system/bin/init: $supplied"
  fi
}

android_source=daemonless-oci-registry
android_requested=$ANDROID_REFERENCE
android_resolved=
android_manifest_digest=
android_platform=linux/amd64
android_cache_path=

if [[ -n $ANDROID_OVERRIDE ]]; then
  effective_android=$(normalize_android_override "$ANDROID_OVERRIDE")
  copy_runtime_root "$effective_android" "$ANDROID_ROOT"
  android_source=local-runtime-root
  android_requested=$effective_android
  android_cache_path=$effective_android
else
  state_file=$CACHE_ROOT/android/current.json
  acquire_arguments=(
    --reference "$ANDROID_REFERENCE"
    --cache-root "$CACHE_ROOT/android"
    --output-state "$state_file"
    --platform linux/amd64
  )
  if ((OFFLINE)); then acquire_arguments+=(--offline); fi
  if ((FORCE)); then acquire_arguments+=(--force); fi
  python3 "$SOURCE_ROOT/build/Acquire-OciArtifact.py" "${acquire_arguments[@]}" >/dev/null

  [[ -f $state_file ]] || fail "Android OCI state was not produced: $state_file"
  android_resolved=$(jq -er '.resolved_reference' "$state_file")
  android_manifest_digest=$(jq -er '.manifest_digest' "$state_file")
  cached_requested=$(jq -er '.requested_reference' "$state_file")
  android_platform=$(jq -er '.platform' "$state_file")
  oci_layout=$(jq -er '.oci_layout' "$state_file")
  [[ $cached_requested == "$ANDROID_REFERENCE" ]] || \
    fail "Android OCI cache was created for '$cached_requested', not '$ANDROID_REFERENCE'"
  [[ $android_manifest_digest =~ ^sha256:[0-9a-f]{64}$ ]] || \
    fail "OCI registry returned an invalid Android manifest digest: $android_manifest_digest"
  [[ $android_platform == linux/amd64 ]] || \
    fail "Android artifact must be linux/amd64; received $android_platform"
  [[ -f $oci_layout/oci-layout && -f $oci_layout/index.json ]] || \
    fail "Android OCI layout is incomplete: $oci_layout"

  android_cache_path=$oci_layout
  digest_hex=${android_manifest_digest#sha256:}
  bundle=$CACHE_ROOT/android/$digest_hex/bundle
  if ((FORCE)); then rm -rf -- "$bundle" "$ANDROID_ROOT"; fi
  if [[ ! -d $bundle/rootfs ]]; then
    rm -rf -- "$bundle"
    umoci unpack --image "$oci_layout:runtime" "$bundle"
  fi
  [[ -d $bundle/rootfs ]] || fail "Android OCI root filesystem was not unpacked: $bundle/rootfs"
  copy_runtime_root "$bundle/rootfs" "$ANDROID_ROOT"
fi

python3 "$SOURCE_ROOT/build/Extract-AndroidApex.py" "$ANDROID_ROOT"
bash "$SOURCE_ROOT/build/Prepare-AndroidRuntimeRoot.sh" "$ANDROID_ROOT" \
  "${android_resolved:-$android_requested}"

android_required=(
  /system/bin/init
  /system/bin/servicemanager
  /system/bin/app_process64
  /system/bin/dalvikvm64
  /system/bin/cmd
  /system/bin/am
  /defender-runtime-source.json
)
for relative in "${android_required[@]}"; do
  [[ -e $ANDROID_ROOT$relative ]] || fail "normalized Android runtime is missing: $relative"
done
for executable in init servicemanager app_process64 dalvikvm64 cmd; do
  description=$(file -L -- "$ANDROID_ROOT/system/bin/$executable")
  if [[ $description == *ELF* && $description != *x86-64* && $description != *x86_64* ]]; then
    fail "Android executable is not x86-64: /system/bin/$executable ($description)"
  fi
done
android_root_attestation=$(critical_attestation "$ANDROID_ROOT" "${android_required[@]}")
if [[ -z $android_resolved ]]; then
  android_resolved=local-root@sha256:$android_root_attestation
  android_manifest_digest=sha256:$android_root_attestation
fi

if [[ -n $DARWIN_OVERRIDE ]]; then
  copy_runtime_root "$DARWIN_OVERRIDE" "$DARWIN_ROOT"
  python3 "$SOURCE_ROOT/build/Install-DarlingRuntime.py" \
    --normalize-existing \
    --destination "$DARWIN_ROOT" >/dev/null
  darling_source=local-runtime-root
  darling_archive_path=$DARWIN_OVERRIDE
  DARLING_SHA256=$(critical_attestation "$DARWIN_ROOT" \
    /usr/bin/darling /usr/libexec/darling/darlingserver)
  mkdir -p -- "$DARWIN_ROOT/usr/share/defender"
  python3 - \
    "$DARWIN_ROOT/usr/share/defender/darling-runtime-source.json" \
    "$DARWIN_ROOT/usr/share/defender/darling-runtime-normalization.json" \
    "$DARWIN_OVERRIDE" "$DARLING_SHA256" <<'PY'
from __future__ import annotations
import json
import pathlib
import sys

output, normalization_path, source, attestation = sys.argv[1:]
path = pathlib.Path(output)
normalization = json.loads(pathlib.Path(normalization_path).read_text(encoding="utf-8"))
normalization.pop("schema", None)
record = {
    "schema": "defenderos-darling-runtime-source-v2",
    "source": "local-runtime-root",
    "input_root": source,
    "critical_files_sha256": attestation,
    "packages": [],
    **normalization,
}
path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
path.chmod(0o644)
PY
else
  actual_darling_sha=$(sha256_file "$DARLING_ARCHIVE")
  [[ $actual_darling_sha == "$DARLING_SHA256" ]] || \
    fail "Darling archive SHA-256 mismatch: expected $DARLING_SHA256, received $actual_darling_sha"
  darling_source=darlinghq-github-release
  darling_archive_path=$DARLING_ARCHIVE
  if ((FORCE)); then rm -rf -- "$DARWIN_ROOT"; fi
  if [[ ! -x $DARWIN_ROOT/usr/bin/darling \
        || ! -x $DARWIN_ROOT/usr/libexec/darling/darlingserver \
        || ! -f $DARWIN_ROOT/usr/share/defender/darling-runtime-source.json ]]; then
    rm -rf -- "$DARWIN_ROOT"
    mkdir -p -- "$DARWIN_ROOT"
    python3 "$SOURCE_ROOT/build/Install-DarlingRuntime.py" \
      --archive "$DARLING_ARCHIVE" \
      --sha256 "$DARLING_SHA256" \
      --release "$DARLING_RELEASE" \
      --asset "$DARLING_ASSET" \
      --destination "$DARWIN_ROOT"
  else
    # Revalidate cached roots so a stale or manually altered layout cannot pass
    # merely because both canonical filenames exist.
    python3 "$SOURCE_ROOT/build/Install-DarlingRuntime.py" \
      --normalize-existing \
      --destination "$DARWIN_ROOT" >/dev/null
  fi
fi

darling_required=(
  /usr/bin/darling
  /usr/libexec/darling/darlingserver
  /usr/share/defender/darling-runtime-source.json
  /usr/share/defender/darling-runtime-normalization.json
)
for relative in "${darling_required[@]}"; do
  [[ -e $DARWIN_ROOT$relative ]] || fail "Darling runtime is missing: $relative"
done
darling_root_attestation=$(critical_attestation "$DARWIN_ROOT" "${darling_required[@]}")
toolchain_sha=$(sha256_file "$TOOLCHAIN_LOCK")
android_source_record_sha=$(sha256_file "$ANDROID_ROOT/defender-runtime-source.json")
darling_source_record_sha=$(sha256_file "$DARWIN_ROOT/usr/share/defender/darling-runtime-source.json")

python3 - \
  "$LOCK_OUTPUT" "$TOOLCHAIN_LOCK" "$toolchain_sha" \
  "$android_source" "$android_requested" "$android_resolved" "$android_manifest_digest" \
  "$android_platform" "$ANDROID_ROOT" "$android_cache_path" "$android_root_attestation" "$android_source_record_sha" \
  "$darling_source" "$DARLING_RELEASE" "$DARLING_ASSET" "$DARLING_ARCHIVE" "$DARLING_SHA256" \
  "$DARWIN_ROOT" "$darling_root_attestation" "$darling_source_record_sha" <<'PY'
from __future__ import annotations
import json
import os
import pathlib
import sys
import tempfile
from datetime import datetime, timezone

(
    output, toolchain_lock, toolchain_sha,
    android_source, android_requested, android_resolved, android_digest,
    android_platform, android_root, android_cache, android_root_sha, android_source_sha,
    darling_source, darling_release, darling_asset, darling_archive, darling_sha,
    darling_root, darling_root_sha, darling_source_sha,
) = sys.argv[1:]
record = {
    "schema": "defenderos-compatibility-dependencies-wsl-v3",
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "build_environment": {
        "kind": "wsl2",
        "distribution": "ubuntu",
        "version": "26.04",
        "architecture": "x86_64",
        "toolchain_lock": toolchain_lock,
        "toolchain_lock_sha256": toolchain_sha,
        "container_engine": False,
    },
    "android": {
        "source": android_source,
        "requested_reference": android_requested,
        "resolved_reference": android_resolved,
        "manifest_digest": android_digest,
        "platform": android_platform,
        "runtime_root": android_root,
        "cache_path": android_cache,
        "root_attestation_sha256": android_root_sha,
        "source_record_sha256": android_source_sha,
    },
    "darling": {
        "source": darling_source,
        "release": darling_release,
        "asset": darling_asset,
        "archive_path": darling_archive,
        "sha256": darling_sha,
        "runtime_root": darling_root,
        "root_attestation_sha256": darling_root_sha,
        "source_record_sha256": darling_source_sha,
    },
}
path = pathlib.Path(output)
path.parent.mkdir(parents=True, exist_ok=True)
fd, temporary_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
os.close(fd)
temporary = pathlib.Path(temporary_name)
try:
    temporary.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
finally:
    temporary.unlink(missing_ok=True)
PY

printf 'Compatibility runtime roots are ready.\n'
printf '  Android: %s\n' "$ANDROID_ROOT"
printf '  Darling: %s\n' "$DARWIN_ROOT"
printf '  Lock:    %s\n' "$LOCK_OUTPUT"
