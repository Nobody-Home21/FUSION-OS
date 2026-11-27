#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

usage(){ cat <<'USAGE'
Create a UEFI installer ISO that boots FUSION OS, installs to a target disk, and
leaves the target independently bootable through EFI/BOOT/BOOTX64.EFI and A/B slots.

Usage:
  New-DefenderBootableIso.sh --boot-efi FILE --kernel FILE --output FILE [options]

Required:
  --boot-efi FILE       DefenderBoot EFI application to stage as BOOTX64.EFI
  --kernel FILE         Signed DefenderKernel.dki payload
  --splash FILE         Verified FUSION OS DFSIMG01 splash
  --output FILE         Resulting ISO path

Options:
  --splash-checksum FILE  SHA-256 sidecar for --splash
  --payload-dir DIR     Verified uncompressed INSTALL tree grafted into the ISO
  --runtime-squashfs FILE  Verified SquashFS/Zstandard runtime image, grafted directly
  --runtime-catalog FILE   Signed compact runtime metadata catalog
  --firmware-dir DIR    Validated FUSION OS firmware profile directory. Supports
                        FIRMWARE-CATALOG.json v2 and the legacy three-file layout.
  --recovery-kernel FILE Recovery kernel; defaults to --kernel
  --payload-signing-cert FILE  X.509 signer certificate for PAYLOAD.MANIFEST
  --payload-signing-key FILE   Private key used only to create the detached CMS signature
  --volume-label TEXT   ISO/FAT label, default FUSIONOS062
  --source-date-epoch N  Reproducible timestamp (1980 or later), default SOURCE_DATE_EPOCH
  --keep-stage DIR      Preserve a full staging tree in DIR (requires extra disk space)
USAGE
}

runtime_squashfs=''; runtime_catalog=''; boot_efi=''; kernel=''; splash=''; splash_checksum=''; output=''; payload_dir=''; firmware_dir=''; recovery_kernel=''; signing_cert=''; signing_key=''; tls_provider=''; tls_roots=''; tls_provider_sha=''; tls_roots_sha=''; label='FUSIONOS062'; keep_stage=''; source_date_epoch=${SOURCE_DATE_EPOCH:-1784419200}
while (($#)); do
  case "$1" in
    --boot-efi) (($# >= 2)) || { usage >&2; exit 2; }; boot_efi=$2; shift 2;;
    --kernel) (($# >= 2)) || { usage >&2; exit 2; }; kernel=$2; shift 2;;
    --splash) (($# >= 2)) || { usage >&2; exit 2; }; splash=$2; shift 2;;
    --splash-checksum) (($# >= 2)) || { usage >&2; exit 2; }; splash_checksum=$2; shift 2;;
    --tls-provider) (($# >= 2)) || { usage >&2; exit 2; }; tls_provider=$2; shift 2;;
    --tls-roots) (($# >= 2)) || { usage >&2; exit 2; }; tls_roots=$2; shift 2;;
    --tls-provider-sha256) (($# >= 2)) || { usage >&2; exit 2; }; tls_provider_sha=$2; shift 2;;
    --tls-roots-sha256) (($# >= 2)) || { usage >&2; exit 2; }; tls_roots_sha=$2; shift 2;;
    --output) (($# >= 2)) || { usage >&2; exit 2; }; output=$2; shift 2;;
    --payload-dir) (($# >= 2)) || { usage >&2; exit 2; }; payload_dir=$2; shift 2;;
    --runtime-squashfs) (($# >= 2)) || { usage >&2; exit 2; }; runtime_squashfs=$2; shift 2;;
    --runtime-catalog) (($# >= 2)) || { usage >&2; exit 2; }; runtime_catalog=$2; shift 2;;
    --firmware-dir) (($# >= 2)) || { usage >&2; exit 2; }; firmware_dir=$2; shift 2;;
    --recovery-kernel) (($# >= 2)) || { usage >&2; exit 2; }; recovery_kernel=$2; shift 2;;
    --payload-signing-cert) (($# >= 2)) || { usage >&2; exit 2; }; signing_cert=$2; shift 2;;
    --payload-signing-key) (($# >= 2)) || { usage >&2; exit 2; }; signing_key=$2; shift 2;;
    --volume-label) (($# >= 2)) || { usage >&2; exit 2; }; label=$2; shift 2;;
    --source-date-epoch) (($# >= 2)) || { usage >&2; exit 2; }; source_date_epoch=$2; shift 2;;
    --keep-stage) (($# >= 2)) || { usage >&2; exit 2; }; keep_stage=$2; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2;;
  esac
done

[[ -f "$boot_efi" && -f "$kernel" && -f "$splash" && -f "$splash_checksum" && -n "$output" ]] || { usage >&2; exit 2; }
[[ "$source_date_epoch" =~ ^[0-9]+$ ]] && ((source_date_epoch >= 315532800)) || { echo 'invalid --source-date-epoch' >&2; exit 2; }
export SOURCE_DATE_EPOCH=$source_date_epoch TZ=UTC LC_ALL=C
[[ -n "$recovery_kernel" ]] || recovery_kernel=$kernel
[[ -f "$recovery_kernel" ]] || { echo "recovery kernel not found: $recovery_kernel" >&2; exit 2; }
for tool in xorriso dd mkfs.fat mcopy mmd sha256sum openssl python3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 4; }
done
if [[ -n "$payload_dir" && ! -d "$payload_dir" ]]; then echo "payload directory not found: $payload_dir" >&2; exit 2; fi
compact_mode=0
if [[ -n "$runtime_squashfs" || -n "$runtime_catalog" ]]; then
  [[ -f "$runtime_squashfs" && -f "$runtime_catalog" ]] || { echo 'compact mode requires both image and catalog' >&2; exit 2; }
  [[ -z "$payload_dir" ]] || { echo 'cannot place compressed and uncompressed runtimes in one installer ISO' >&2; exit 2; }
  [[ -n "$signing_cert" && -n "$signing_key" ]] || { echo 'compact payload requires a fresh signed manifest' >&2; exit 2; }
  compact_mode=1
  python3 "$(dirname "$0")/FusionCompactPayload.py" verify --image "$runtime_squashfs" --catalog "$runtime_catalog"
fi
if [[ -n "$signing_cert" || -n "$signing_key" ]]; then
  [[ -f "$signing_cert" && -f "$signing_key" ]] || { echo 'both --payload-signing-cert and --payload-signing-key are required' >&2; exit 2; }
fi
if [[ -n "$firmware_dir" && ! -d "$firmware_dir" ]]; then echo "firmware directory not found: $firmware_dir" >&2; exit 2; fi
if [[ -n "$tls_provider" || -n "$tls_roots" || -n "$tls_provider_sha" || -n "$tls_roots_sha" ]]; then
  [[ -f "$tls_provider" && -f "$tls_roots" && "$tls_provider_sha" =~ ^[0-9a-f]{64}$ && "$tls_roots_sha" =~ ^[0-9a-f]{64}$ ]] || {
    echo 'EFI TLS staging requires both provider/root files and pinned SHA-256 digests' >&2; exit 5;
  }
  [[ $(stat -c %s "$tls_provider") -ge 128 && $(stat -c %s "$tls_provider") -le 16777216 ]] || {
    echo 'EFI TLS provider must be between 128 bytes and 16 MiB' >&2; exit 5;
  }
  [[ $(stat -c %s "$tls_roots") -ge 128 && $(stat -c %s "$tls_roots") -le 524288 ]] || {
    echo 'EFI TLS roots must be between 128 bytes and 512 KiB' >&2; exit 5;
  }
  [[ $(sha256sum "$tls_provider" | cut -d ' ' -f 1) == "$tls_provider_sha" &&
     $(sha256sum "$tls_roots" | cut -d ' ' -f 1) == "$tls_roots_sha" ]] || {
    echo 'EFI TLS payload does not match sealed provider/root SHA-256 pins' >&2; exit 5;
  }
fi

# Reject a malformed or tampered splash before publishing or touching the output ISO.
python3 - "$splash" "$splash_checksum" <<'PYSPLASH'
import hashlib, pathlib, struct, sys
source = pathlib.Path(sys.argv[1])
sidecar = pathlib.Path(sys.argv[2])
data = source.read_bytes()
expected = sidecar.read_text(encoding='ascii').split()[0].lower()
if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
    raise SystemExit('invalid FUSION OS splash sidecar')
if hashlib.sha256(data).hexdigest() != expected:
    raise SystemExit('FUSION OS splash checksum mismatch')
if len(data) != 1572896 or struct.unpack('<QIIIIII', data[:32]) != (
        0x3130474D49534644, 1, 32, 1024, 768, 1, 1572864):
    raise SystemExit('invalid FUSION OS DFSIMG01 splash geometry/format')
PYSPLASH

# Default mode streams the verified payload from its existing location; never
# duplicate a multi-gigabyte universal runtime onto WSL /tmp. Full copying is
# available only for explicitly requested diagnostic staging or pre-signed media.
stream_payload=0
if [[ -n "$payload_dir" && -n "$signing_cert" && -z "$keep_stage" ]]; then
  stream_payload=1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if ((stream_payload)); then
  # Check both independent destinations. WSL /tmp needs only a small boot
  # overlay, but the Windows output drive must hold the *entire resulting ISO*.
  mkdir -p "$(dirname "$output")"
  payload_bytes=$(du -sb --apparent-size -- "$payload_dir" | awk '{print $1}')
  output_avail=$(df -B1 --output=avail "$(dirname "$output")" | tail -n 1 | tr -d '[:space:]')
  scratch_avail=$(df -B1 --output=avail "$work" | tail -n 1 | tr -d '[:space:]')
  kernel_bytes=$(stat -c '%s' "$kernel")
  boot_bytes=$(stat -c '%s' "$boot_efi")
  # Conservative estimate: full runtime ISO, multiple boot/kernel copies,
  # FAT32 boot image, ISO metadata, and one GiB of free-space headroom.
  output_needed=$((payload_bytes + kernel_bytes * 9 + boot_bytes * 5 + 1073741824))
  scratch_needed=$((kernel_bytes * 8 + boot_bytes * 5 + 134217728))
  echo "[ISO] Runtime: $payload_bytes bytes; output available: $output_avail bytes; WSL temporary available: $scratch_avail bytes."
  if ((output_avail < output_needed)); then
    echo "FUSION OS ISO output drive lacks space: need approximately $output_needed bytes, have $output_avail. Choose -OutputIso on a volume with sufficient space. Runtime and build caches are unchanged." >&2
    exit 5
  fi
  if ((scratch_avail < scratch_needed)); then
    echo "FUSION OS boot overlay needs approximately $scratch_needed bytes of WSL temporary space, but only $scratch_avail are free. Configure TMPDIR on a larger WSL filesystem; the runtime itself is NOT copied there." >&2
    exit 5
  fi
fi
if ((compact_mode)); then
  # Unlike the original 8.5 GB runtime tree, a compact image is grafted by
  # xorriso directly from the existing cache, never copied under WSL /tmp.
  mkdir -p "$(dirname "$output")"
  compressed_bytes=$(stat -c '%s' "$runtime_squashfs")
  output_avail=$(df -B1 --output=avail "$(dirname "$output")" | tail -n 1 | tr -d '[:space:]')
  kernel_bytes=$(stat -c '%s' "$kernel")
  boot_bytes=$(stat -c '%s' "$boot_efi")
  output_needed=$((compressed_bytes + kernel_bytes * 9 + boot_bytes * 5 + 536870912))
  if ((output_avail < output_needed)); then
    echo "FUSION OS compact ISO output requires approximately $output_needed bytes, only $output_avail available" >&2
    exit 5
  fi
  scratch_avail=$(df -B1 --output=avail "$work" | tail -n 1 | tr -d '[:space:]')
  scratch_needed=$((kernel_bytes * 8 + boot_bytes * 5 + 134217728))
  if ((scratch_avail < scratch_needed)); then
    echo "FUSION OS compact ISO needs $scratch_needed bytes of WSL /tmp boot-overlay space, only $scratch_avail available" >&2
    exit 5
  fi
  echo "[ISO] Compact SquashFS: $compressed_bytes bytes; grafted directly (no WSL /tmp copy)."
fi
if ((stream_payload)); then
  # Real xorriso capability/safety preflight: confirm same-path directory
  # merging in graft-point mode before hashing a 72,000-file runtime. An
  # unsupported or misconfigured xorriso must fail in seconds, not after hours.
  mkdir -p "$work/graft-source/CONFIG" "$work/graft-overlay/INSTALL/CONFIG"
  printf 'verified-runtime-source\n' > "$work/graft-source/CONFIG/SOURCE.TXT"
  printf 'verified-install-overlay\n' > "$work/graft-overlay/INSTALL/CONFIG/OVERLAY.TXT"
  xorriso -as mkisofs -R -J -graft-points -o "$work/graft-probe.iso" \
    "INSTALL=$work/graft-source" "$work/graft-overlay" >/dev/null 2>&1 || {
    echo 'xorriso failed the FUSION OS zero-copy graft preflight' >&2; exit 5;
  }
  xorriso -indev "$work/graft-probe.iso" -osirrox on \
    -extract /INSTALL/CONFIG/SOURCE.TXT "$work/source-readback.txt" \
    -extract /INSTALL/CONFIG/OVERLAY.TXT "$work/overlay-readback.txt" >/dev/null 2>&1 || {
    echo 'xorriso cannot merge verified runtime and installer directories' >&2; exit 5;
  }
  cmp -s "$work/graft-source/CONFIG/SOURCE.TXT" "$work/source-readback.txt" && \
    cmp -s "$work/graft-overlay/INSTALL/CONFIG/OVERLAY.TXT" "$work/overlay-readback.txt" || {
    echo 'xorriso graft preflight readback differed from source files' >&2; exit 5;
  }
  echo '[ISO] Real xorriso graft/source+overlay merge preflight passed.'
fi
stage=$work/iso
esp=$stage/EFI/efiboot.img
mkdir -p "$stage/EFI/BOOT" "$stage/EFI/DEFENDER/SLOT-A" "$stage/EFI/DEFENDER/SLOT-B" \
  "$stage/EFI/DEFENDER/RECOVERY" "$stage/EFI/DEFENDER/FIRMWARE" "$stage/INSTALL/RECOVERY"
cp "$boot_efi" "$stage/EFI/BOOT/BOOTX64.EFI"
cp "$boot_efi" "$stage/EFI/DEFENDER/DefenderBoot.efi"
cp "$kernel" "$stage/EFI/DEFENDER/SLOT-A/DefenderKernel.dki"
cp "$kernel" "$stage/EFI/DEFENDER/SLOT-B/DefenderKernel.dki"
cp "$kernel" "$stage/INSTALL/DefenderKernel.dki"
cp "$boot_efi" "$stage/INSTALL/BOOTX64.EFI"
cp "$boot_efi" "$stage/INSTALL/DefenderBoot.efi"
cp "$recovery_kernel" "$stage/INSTALL/RECOVERY/DefenderKernel.dki"
cp "$recovery_kernel" "$stage/EFI/DEFENDER/RECOVERY/DefenderKernel.dki"

if [[ -n "$payload_dir" && "$stream_payload" -eq 0 ]]; then
  echo '[ISO] Full staging explicitly requested or using a pre-signed payload; checking temporary filesystem capacity...'
  # A diagnostic full-stage copy is deliberately opt-in and must fail before
  # partially copying tens of thousands of files into a too-small /tmp volume.
  payload_bytes=$(du -sb --apparent-size "$payload_dir" | awk '{print $1}')
  tmp_available=$(df -B1 --output=avail "$work" | tail -n 1 | tr -d '[:space:]')
  needed=$((payload_bytes + payload_bytes / 10 + 268435456))
  if ((tmp_available < needed)); then
    echo "FUSION OS ISO staging needs ~${needed} bytes but temporary filesystem has ${tmp_available}. Omit --keep-stage to stream the runtime without copying, or use a larger TMPDIR." >&2
    exit 5
  fi
  cp -a -- "$payload_dir"/. "$stage/INSTALL/"
fi
# The ISO payload may contain old installation material; the canonical boot resources
# must win, and the signed manifest covers the same image that EFI loads.
cp -- "$boot_efi" "$stage/INSTALL/BOOTX64.EFI"
cp -- "$kernel" "$stage/INSTALL/DefenderKernel.dki"
cp -- "$boot_efi" "$stage/INSTALL/DefenderBoot.efi"
cp -- "$recovery_kernel" "$stage/INSTALL/RECOVERY/DefenderKernel.dki"
cp -- "$splash" "$stage/EFI/DEFENDER/FusionSplash.dfs"
if [[ -n "$tls_provider" ]]; then
  mkdir -p "$stage/SYSTEM/CODECS" "$stage/CONFIG/CERTS" "$stage/INSTALL/SECURITY"
  cp -- "$tls_provider" "$stage/SYSTEM/CODECS/TLSFETCH.ELF"
  cp -- "$tls_roots" "$stage/CONFIG/CERTS/ROOTS.PEM"
  printf '%s  SYSTEM/CODECS/TLSFETCH.ELF\n%s  CONFIG/CERTS/ROOTS.PEM\n' \
    "$tls_provider_sha" "$tls_roots_sha" > "$stage/INSTALL/SECURITY/EFI-TLS-PAYLOAD.MANIFEST"
  cmp -s "$tls_provider" "$stage/SYSTEM/CODECS/TLSFETCH.ELF" &&
    cmp -s "$tls_roots" "$stage/CONFIG/CERTS/ROOTS.PEM" || {
    echo 'Sealed TLS staging mismatch' >&2; exit 5;
  }
fi
mkdir -p "$stage/INSTALL/EFI/DEFENDER"
cp -- "$splash" "$stage/INSTALL/EFI/DEFENDER/FusionSplash.dfs"
cp -- "$splash" "$stage/INSTALL/FusionSplash.dfs"
if ((compact_mode)); then
  mkdir -p "$stage/INSTALL/PACKAGES"
  cp -- "$runtime_catalog" "$stage/INSTALL/PACKAGES/COMPAT-RUNTIME.CATALOG.json"
  printf '%s\n' 'SQUASHFS_ZSTD_V1' > "$stage/INSTALL/RUNTIME-PAYLOAD.MODE"
  # The image itself is deliberately NOT copied into stage/INSTALL.
  [[ ! -e "$stage/INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS" ]] || {
    echo 'unexpected compact image already staged; refusing ambiguous xorriso graft' >&2; exit 5;
  }
fi
for staged_splash in "$stage/EFI/DEFENDER/FusionSplash.dfs" \
                     "$stage/INSTALL/EFI/DEFENDER/FusionSplash.dfs" \
                     "$stage/INSTALL/FusionSplash.dfs"; do
  cmp -s -- "$splash" "$staged_splash" || { echo "FUSION OS splash staging mismatch" >&2; exit 5; }
done
# The signed manifest also covers the public signing identity, which is not a
# replacement for an out-of-band trust anchor or firmware Secure Boot policy.
if [[ -n "$signing_cert" ]]; then
  mkdir -p "$stage/INSTALL/SECURITY"
  cp -- "$signing_cert" "$stage/INSTALL/SECURITY/ISO-SIGNER.CER"
  sha256sum "$stage/INSTALL/SECURITY/ISO-SIGNER.CER" | awk '{print $1}' > "$stage/INSTALL/SECURITY/ISO-SIGNER.SHA256"
fi

# Validate and stage the selected firmware profile. Runtime firmware and the
# profile catalog enter INSTALL/SYSTEM/FIRMWARE. Early microcode is mirrored
# into the bootable EFI tree and the INSTALL tree so the installer can write it
# to the target ESP without trusting unmanifested source paths.
if [[ -n "$firmware_dir" ]]; then
  python3 - "$firmware_dir" "$stage" <<'PYFIRMWARE'
from __future__ import annotations
from pathlib import Path, PurePosixPath
import hashlib, json, shutil, sys

source = Path(sys.argv[1]).resolve(strict=True)
stage = Path(sys.argv[2]).resolve(strict=True)
manifest_path = source / 'FIRMWARE-CATALOG.json'

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def safe_relative(value: object) -> str:
    text = str(value or '').replace('\\', '/')
    p = PurePosixPath(text)
    if not text or p.is_absolute() or any(part in ('', '.', '..') for part in p.parts):
        raise SystemExit(f'unsafe firmware path: {text!r}')
    return p.as_posix()

def copy_verified(relative: str, expected: str, destination: Path) -> None:
    candidate = (source / relative).resolve(strict=True)
    try:
        candidate.relative_to(source)
    except ValueError:
        raise SystemExit(f'firmware source escapes profile directory: {relative}')
    actual = sha256(candidate)
    if actual != expected.lower():
        raise SystemExit(f'firmware SHA-256 mismatch: {relative}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(candidate, destination)

if manifest_path.is_file():
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if manifest.get('schema') != 'defenderos-firmware-catalog-v2':
        raise SystemExit(f"unsupported firmware catalog schema: {manifest.get('schema')}")
    runtime_target = stage / 'INSTALL' / 'SYSTEM' / 'FIRMWARE'
    runtime_target.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(manifest_path, runtime_target / 'FIRMWARE-CATALOG.json')
    for record in manifest.get('files', []):
        name = safe_relative(record.get('path'))
        if '/' in name:
            raise SystemExit(f'runtime firmware filename must be flat: {name}')
        expected = str(record.get('sha256', '')).lower()
        if len(expected) != 64:
            raise SystemExit(f'invalid runtime firmware hash: {name}')
        copy_verified(name, expected, runtime_target / name)
        sidecar = source / f'{name}.SHA'
        if not sidecar.is_file() or sidecar.read_text(encoding='ascii').strip().lower() != expected:
            raise SystemExit(f'firmware sidecar mismatch: {name}')
        shutil.copyfile(sidecar, runtime_target / f'{name}.SHA')
    early = manifest.get('earlyMicrocode') or {}
    if bool(early.get('enabled', False)):
        artifacts = early.get('artifacts') or []
        if not artifacts:
            raise SystemExit('early microcode is enabled but artifacts are absent')
        for record in artifacts:
            relative = safe_relative(record.get('path'))
            destination = safe_relative(record.get('destination'))
            if not destination.startswith('EFI/DEFENDER/FIRMWARE/'):
                raise SystemExit(f'early firmware destination is outside the Fusion OS namespace: {destination}')
            expected = str(record.get('sha256', '')).lower()
            copy_verified(relative, expected, stage / destination)
            copy_verified(relative, expected, stage / 'INSTALL' / destination)
else:
    # Compatibility with the original three-file early-microcode layout.
    for name in ('CATALOG.BIN', 'CATALOG.P7S', 'ROOT.CER'):
        candidate = source / name
        if not candidate.is_file():
            raise SystemExit(f'missing firmware catalog and legacy artifact: {candidate}')
        target = stage / 'EFI' / 'DEFENDER' / 'FIRMWARE' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(candidate, target)
        install_target = stage / 'INSTALL' / 'EFI' / 'DEFENDER' / 'FIRMWARE' / name
        install_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(candidate, install_target)
PYFIRMWARE
fi

cat > "$stage/EFI/DEFENDER/BOOT.CFG" <<EOFCONFIG
DEFENDER_BOOT_CONFIG=3
MODE=INSTALL
ACTIVE_SLOT=A
FALLBACK_SLOT=B
INSTALL_SOURCE=\\INSTALL\\PAYLOAD.MANIFEST
RECOVERY=\\EFI\\DEFENDER\\RECOVERY\\DefenderKernel.dki
HEALTH_REQUIRED=1
MAX_SLOT_ATTEMPTS=3
RECOVERY_ON_BOTH_INVALID=1
RELEASE_MILESTONE=V062
SOURCE_DATE_EPOCH=$source_date_epoch
RUNTIME_PAYLOAD=$(if ((compact_mode)); then printf 'SQUASHFS_ZSTD_V1'; else printf 'DIRECTORY_V1'; fi)
EOFCONFIG
cp "$stage/EFI/DEFENDER/BOOT.CFG" "$stage/INSTALL/BOOT.CFG"
cat > "$stage/INSTALL/RECOVERY/RECOVERY.MANIFEST" <<EOFRECOVERY
DEFENDER_RECOVERY_MANIFEST=1
KERNEL_SHA256=$(sha256sum "$recovery_kernel" | awk '{print $1}')
MODE=READ_ONLY_REPAIR
EOFRECOVERY

# Deterministic payload manifest. A usable installer ISO must contain a detached
# CMS signature. Either sign it here or provide a pre-signed matching pair in
# --payload-dir. The private key is never copied into the stage or ISO.
generated_manifest="$work/PAYLOAD.MANIFEST.generated"
if ((stream_payload || compact_mode)); then
  # Only a small boot/firmware overlay occupies /tmp. The signed manifest is
  # composed from real source-file hashes plus staged override hashes, with
  # duplicates rejected instead of allowing ambiguous ISO content.
  manifest_args=(--overlay-dir "$stage/INSTALL" --output "$generated_manifest" --summary "$work/payload-stats.json")
  if ((stream_payload)); then manifest_args+=(--payload-dir "$payload_dir"); fi
  if ((compact_mode)); then
    manifest_args+=(--extra-file "PACKAGES/COMPAT-RUNTIME.SQFS=$runtime_squashfs")
  fi
  python3 "$(dirname "$0")/Compose-FusionIsoManifest.py" "${manifest_args[@]}"
else
  (
    cd "$stage"
    find INSTALL -type f ! -name 'PAYLOAD.MANIFEST' ! -name 'PAYLOAD.MANIFEST.p7s' -print0 |
      sort -z | xargs -0 sha256sum
  ) > "$generated_manifest"
fi
if [[ -n "$signing_cert" ]]; then
  cp "$generated_manifest" "$stage/INSTALL/PAYLOAD.MANIFEST"
  openssl cms -sign -binary -in "$stage/INSTALL/PAYLOAD.MANIFEST" \
    -signer "$signing_cert" -inkey "$signing_key" -outform DER \
    -noattr -nosmimecap -md sha256 -out "$stage/INSTALL/PAYLOAD.MANIFEST.p7s"
  openssl cms -verify -binary -inform DER -in "$stage/INSTALL/PAYLOAD.MANIFEST.p7s" \
    -content "$stage/INSTALL/PAYLOAD.MANIFEST" -certfile "$signing_cert" \
    -noverify -out /dev/null >/dev/null
elif [[ -f "$stage/INSTALL/PAYLOAD.MANIFEST" && -f "$stage/INSTALL/PAYLOAD.MANIFEST.p7s" ]]; then
  cmp -s "$generated_manifest" "$stage/INSTALL/PAYLOAD.MANIFEST" || {
    echo 'pre-signed PAYLOAD.MANIFEST does not match the staged INSTALL tree' >&2; exit 5;
  }
else
  echo 'a signed payload is required: provide signing certificate/key or a matching pre-signed manifest pair' >&2
  exit 5
fi

# Build a standalone FAT32 El Torito image containing the same removable-media EFI path.
find "$stage" -exec touch -h -d "@$source_date_epoch" {} +
fat_id=$(printf '%s:%s' "$label" "$source_date_epoch" | sha256sum | cut -c1-8)
# The kernel is present in three EFI locations (A, B, recovery), so a
# fixed 64 MiB image can overflow as NativeAOT grows. Size the FAT32 ESP
# from the staged payload with sufficient allocation-table headroom.
esp_payload_paths=("$stage/EFI/BOOT" "$stage/EFI/DEFENDER")
if [[ -n "$tls_provider" ]]; then esp_payload_paths+=("$stage/SYSTEM" "$stage/CONFIG"); fi
esp_payload_bytes=$(find "${esp_payload_paths[@]}" -type f -printf '%s\n' | awk '{total += $1} END {printf "%.0f", total}')
esp_mib=$(( (esp_payload_bytes * 5 / 4 + 24 * 1024 * 1024 + 1048575) / 1048576 ))
((esp_mib >= 64)) || esp_mib=64
esp_mib=$(( (esp_mib + 31) / 32 * 32 ))
((esp_mib <= 4096)) || { echo "EFI payload is too large for a safe FAT32 ISO boot image" >&2; exit 5; }
dd if=/dev/zero of="$esp" bs=1M count="$esp_mib" status=none
mkfs.fat -F 32 -i "$fat_id" -n "${label:0:11}" "$esp" >/dev/null
mmd -i "$esp" ::/EFI ::/EFI/BOOT ::/EFI/DEFENDER ::/EFI/DEFENDER/SLOT-A ::/EFI/DEFENDER/SLOT-B \
  ::/EFI/DEFENDER/RECOVERY ::/EFI/DEFENDER/FIRMWARE
mcopy -i "$esp" "$stage/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$esp" "$stage/EFI/DEFENDER/DefenderBoot.efi" ::/EFI/DEFENDER/DefenderBoot.efi
mcopy -i "$esp" "$stage/EFI/DEFENDER/FusionSplash.dfs" ::/EFI/DEFENDER/FusionSplash.dfs
if [[ -n "$tls_provider" ]]; then
  mmd -i "$esp" ::/SYSTEM ::/SYSTEM/CODECS ::/CONFIG ::/CONFIG/CERTS
  mcopy -i "$esp" "$stage/SYSTEM/CODECS/TLSFETCH.ELF" ::/SYSTEM/CODECS/TLSFETCH.ELF
  mcopy -i "$esp" "$stage/CONFIG/CERTS/ROOTS.PEM" ::/CONFIG/CERTS/ROOTS.PEM
  mcopy -i "$esp" ::/SYSTEM/CODECS/TLSFETCH.ELF "$work/TLSFETCH.efi-readback.elf"
  mcopy -i "$esp" ::/CONFIG/CERTS/ROOTS.PEM "$work/ROOTS.efi-readback.pem"
  cmp -s "$tls_provider" "$work/TLSFETCH.efi-readback.elf" &&
    cmp -s "$tls_roots" "$work/ROOTS.efi-readback.pem" || {
    echo 'EFI FAT32 TLS provider or root store failed exact byte readback' >&2; exit 5;
  }
fi
# Read back from the actual FAT32 EFI image; staging the source directory alone
# is not proof that the firmware-readable image contains the splash.
fat_splash_readback="$work/FusionSplash.efi-readback.dfs"
mcopy -i "$esp" ::/EFI/DEFENDER/FusionSplash.dfs "$fat_splash_readback"
cmp -s -- "$splash" "$fat_splash_readback" || {
  echo 'FUSION OS splash missing or altered inside FAT32 EFI boot image' >&2; exit 5;
}
mcopy -i "$esp" "$stage/EFI/DEFENDER/BOOT.CFG" ::/EFI/DEFENDER/BOOT.CFG
mcopy -i "$esp" "$stage/EFI/DEFENDER/SLOT-A/DefenderKernel.dki" ::/EFI/DEFENDER/SLOT-A/DefenderKernel.dki
mcopy -i "$esp" "$stage/EFI/DEFENDER/SLOT-B/DefenderKernel.dki" ::/EFI/DEFENDER/SLOT-B/DefenderKernel.dki
mcopy -i "$esp" "$stage/EFI/DEFENDER/RECOVERY/DefenderKernel.dki" ::/EFI/DEFENDER/RECOVERY/DefenderKernel.dki
if find "$stage/EFI/DEFENDER/FIRMWARE" -mindepth 1 -print -quit | grep -q .; then
  mcopy -s -i "$esp" "$stage/EFI/DEFENDER/FIRMWARE"/* ::/EFI/DEFENDER/FIRMWARE/
fi
mkdir -p "$(dirname "$output")"
# Publish ISO and checksum only after successful generation. Preserve any
# previously valid ISO if xorriso fails halfway through an incremental build.
output_tmp="${output}.new.$$"
checksum_tmp="${output}.sha256.new.$$"
trap 'rm -rf "$work"; rm -f "$output_tmp" "$checksum_tmp"' EXIT
iso_date=$(date -u -d "@$source_date_epoch" +%Y%m%d%H%M%S00)
# xorriso grafts the real, already-verified runtime directly into the ISO.
# Directory collisions merge; Compose-FusionIsoManifest.py rejects file-level
# collisions that could otherwise cause a signature/source mismatch.
if ((compact_mode)); then
  echo "[ISO] Grafting signed SquashFS archive directly from $runtime_squashfs."
  xorriso -as mkisofs -R -J -joliet-long -graft-points -V "$label" \
    -eltorito-alt-boot -e EFI/efiboot.img -no-emul-boot -isohybrid-gpt-basdat \
    --modification-date="$iso_date" -o "$output_tmp" \
    "INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS=$runtime_squashfs" "$stage"
elif ((stream_payload)); then
  echo "[ISO] Streaming verified runtime from $payload_dir into ISO; no copy to /tmp."
  xorriso -as mkisofs -R -J -joliet-long -graft-points -V "$label" \
    -eltorito-alt-boot -e EFI/efiboot.img -no-emul-boot -isohybrid-gpt-basdat \
    --modification-date="$iso_date" -o "$output_tmp" \
    "INSTALL=$payload_dir" "$stage"
else
  xorriso -as mkisofs -R -J -joliet-long -V "$label" \
    -eltorito-alt-boot -e EFI/efiboot.img -no-emul-boot -isohybrid-gpt-basdat \
    --modification-date="$iso_date" -o "$output_tmp" "$stage"
fi
# Read back critical installer files from the *produced ISO*, before any
# output is published. The signed source tree alone is not sufficient proof.
iso_probe="$work/iso-readback"
mkdir -p "$iso_probe"
xorriso -indev "$output_tmp" -osirrox on \
  -extract /INSTALL/PAYLOAD.MANIFEST "$iso_probe/PAYLOAD.MANIFEST" \
  -extract /INSTALL/PAYLOAD.MANIFEST.p7s "$iso_probe/PAYLOAD.MANIFEST.p7s" \
  -extract /INSTALL/FusionSplash.dfs "$iso_probe/FusionSplash.dfs" \
  -extract /INSTALL/DefenderKernel.dki "$iso_probe/DefenderKernel.dki" \
  >/dev/null 2>&1 || { echo 'ISO file verification failed: critical signed INSTALL files missing or unreadable' >&2; exit 5; }
for name in PAYLOAD.MANIFEST PAYLOAD.MANIFEST.p7s FusionSplash.dfs DefenderKernel.dki; do
  cmp -s "$stage/INSTALL/$name" "$iso_probe/$name" || { echo "ISO readback differs from signed payload: $name" >&2; exit 5; }
done
if ((compact_mode)); then
  # Streaming byte-for-byte SHA-256 verification of the large image *inside*
  # the produced ISO; does not duplicate it on the WSL temporary filesystem.
  python3 "$(dirname "$0")/Verify-FusionIsoCompact.py" \
    --iso "$output_tmp" --image "$runtime_squashfs" --catalog "$runtime_catalog" \
    --trusted-cert "$signing_cert" || exit 5
fi
if ((stream_payload)); then
  # Confirm a real runtime file survived grafting, not merely a signed manifest.
  probe_file="$payload_dir/SYSTEM/RUNTIME/runtime-manifest.json"
  if [[ -f "$probe_file" ]]; then
    xorriso -indev "$output_tmp" -osirrox on \
      -extract /INSTALL/SYSTEM/RUNTIME/runtime-manifest.json "$iso_probe/runtime-manifest.json" \
      >/dev/null 2>&1 || { echo 'ISO runtime graft failed: runtime manifest absent' >&2; exit 5; }
    cmp -s "$probe_file" "$iso_probe/runtime-manifest.json" || { echo 'ISO runtime graft modified the runtime manifest' >&2; exit 5; }
  fi
fi
if [[ -n "$tls_provider" ]]; then
  xorriso -indev "$output_tmp" -osirrox on \
    -extract /SYSTEM/CODECS/TLSFETCH.ELF "$iso_probe/TLSFETCH.ELF" \
    -extract /CONFIG/CERTS/ROOTS.PEM "$iso_probe/ROOTS.PEM" \
    -extract /INSTALL/SECURITY/EFI-TLS-PAYLOAD.MANIFEST "$iso_probe/EFI-TLS-PAYLOAD.MANIFEST" \
    >/dev/null 2>&1 || { echo 'ISO omitted mandatory EFI TLS resources' >&2; exit 5; }
  cmp -s "$tls_provider" "$iso_probe/TLSFETCH.ELF" &&
    cmp -s "$tls_roots" "$iso_probe/ROOTS.PEM" &&
    cmp -s "$stage/INSTALL/SECURITY/EFI-TLS-PAYLOAD.MANIFEST" "$iso_probe/EFI-TLS-PAYLOAD.MANIFEST" || {
    echo 'Signed TLS staging and ISO9660 provider/root readback mismatch' >&2; exit 5;
  }
fi
echo '[ISO] EFI + signed installer + runtime readback checks passed.'
iso_sha256=$(sha256sum "$output_tmp" | awk '{print $1}')
printf '%s  %s\n' "$iso_sha256" "$output" > "$checksum_tmp"
mv -f -- "$output_tmp" "$output"
mv -f -- "$checksum_tmp" "$output.sha256"
if [[ -n "$keep_stage" ]]; then rm -rf "$keep_stage"; mkdir -p "$keep_stage"; cp -a "$stage"/. "$keep_stage"/; fi
printf 'Created UEFI installer ISO: %s\n' "$output"
printf 'After installation, eject the ISO and boot the target disk; the installer writes EFI/BOOT/BOOTX64.EFI plus verified A/B slots.\n'
