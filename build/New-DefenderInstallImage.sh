#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: New-DefenderInstallImage.sh --image PATH --efi BOOTX64.EFI --kernel KERNEL.PKG [options]
  --size-gib N                 Image size, default 32
  --filesystem fat32|ext4|ntfs System volume format, default fat32
  --hybrid-bios                Reserve and deploy Limine BIOS support
  --limine-dir PATH            Built Limine directory for hybrid BIOS deployment
  --allow-staged-provider      Permit ext4/NTFS provider-development media
  --experimental-apfs-lab      Permit APFS only for disposable lab media
  --confirm-erase TEXT         Must equal ERASE DEFENDER IMAGE when image exists
USAGE
}

image=""; efi=""; kernel=""; size_gib=32; filesystem=fat32; hybrid=0; limine_dir=""; allow_staged=0; apfs_lab=0; confirm=""
while (($#)); do
  case "$1" in
    --image) image="$2"; shift 2 ;;
    --efi) efi="$2"; shift 2 ;;
    --kernel) kernel="$2"; shift 2 ;;
    --size-gib) size_gib="$2"; shift 2 ;;
    --filesystem) filesystem="$2"; shift 2 ;;
    --hybrid-bios) hybrid=1; shift ;;
    --limine-dir) limine_dir="$2"; shift 2 ;;
    --allow-staged-provider) allow_staged=1; shift ;;
    --experimental-apfs-lab) apfs_lab=1; shift ;;
    --confirm-erase) confirm="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -n "$image" && -f "$efi" && -f "$kernel" ]] || { usage >&2; exit 2; }
[[ "$size_gib" =~ ^[0-9]+$ ]] && ((size_gib >= 8)) || { echo 'size must be at least 8 GiB' >&2; exit 2; }
case "$filesystem" in fat32|ext4|ntfs|apfs) ;; *) echo 'unsupported filesystem' >&2; exit 2 ;; esac
if [[ ( "$filesystem" == ext4 || "$filesystem" == ntfs ) && "$allow_staged" != 1 ]]; then
  echo 'ext4 and NTFS are staged provider-development targets, not certified Fusion OS roots. Add --allow-staged-provider only for temporary development media.' >&2
  exit 3
fi
if [[ "$filesystem" == apfs && "$apfs_lab" != 1 ]]; then
  echo 'APFS write installation is laboratory-only and is not a production Fusion OS target.' >&2
  exit 3
fi
for tool in truncate sgdisk losetup mount umount mkfs.vfat; do command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 4; }; done
case "$filesystem" in
  ext4) command -v mkfs.ext4 >/dev/null || { echo 'mkfs.ext4 is required' >&2; exit 4; } ;;
  ntfs) command -v mkfs.ntfs >/dev/null || { echo 'mkfs.ntfs is required' >&2; exit 4; } ;;
  apfs)
    command -v mkfs.apfs >/dev/null || { echo 'mkfs.apfs is required for disposable lab media' >&2; exit 4; }
    grep -qw apfs /proc/filesystems || { echo 'a loaded experimental APFS read-write filesystem driver is required to stage APFS lab media' >&2; exit 4; }
    ;;
esac
if [[ -e "$image" && "$confirm" != 'ERASE DEFENDER IMAGE' ]]; then
  echo 'existing image requires --confirm-erase "ERASE DEFENDER IMAGE"' >&2; exit 5
fi
[[ $EUID -eq 0 ]] || { echo 'run as root; loop device and filesystem creation are required' >&2; exit 6; }

work=$(mktemp -d); loop=""
cleanup() {
  set +e
  mountpoint -q "$work/system" && umount "$work/system"
  mountpoint -q "$work/recovery" && umount "$work/recovery"
  mountpoint -q "$work/efi" && umount "$work/efi"
  [[ -n "$loop" ]] && losetup -d "$loop"
  rm -rf "$work"
}
trap cleanup EXIT
rm -f "$image"; mkdir -p "$(dirname "$image")"
truncate -s "${size_gib}G" "$image"
sgdisk --zap-all "$image"
part=1
if ((hybrid)); then sgdisk -n 1:2048:+8M -t 1:EF02 -c 1:DEFENDER-BIOS "$image"; part=2; fi
sgdisk -n ${part}:0:+512M -t ${part}:EF00 -c ${part}:DEFENDER-EFI "$image"
efi_part=$part; ((part+=1))
sgdisk -n ${part}:0:+1G -t ${part}:8300 -c ${part}:DEFENDER-RECOVERY "$image"
recovery_part=$part; ((part+=1))
sgdisk -n ${part}:0:0 -t ${part}:8300 -c ${part}:DEFENDER-SYSTEM "$image"
system_part=$part
loop=$(losetup --find --show --partscan "$image")
mkfs.vfat -F 32 -n DEFENDER_EFI "${loop}p${efi_part}"
mkfs.vfat -F 32 -n DEFENDER_RECOVERY "${loop}p${recovery_part}"
case "$filesystem" in
  fat32) mkfs.vfat -F 32 -n DEFENDER_SYSTEM "${loop}p${system_part}" ;;
  ext4) mkfs.ext4 -F -L DEFENDER_SYSTEM -O metadata_csum,64bit,extent,dir_index "${loop}p${system_part}" ;;
  ntfs) mkfs.ntfs -F -L DEFENDER_SYSTEM "${loop}p${system_part}" ;;
  apfs) mkfs.apfs -v DEFENDER_SYSTEM "${loop}p${system_part}" ;;
esac
mkdir -p "$work/efi" "$work/recovery" "$work/system"
mount "${loop}p${efi_part}" "$work/efi"
mount "${loop}p${recovery_part}" "$work/recovery"
case "$filesystem" in
  ntfs)
    if grep -qw ntfs3 /proc/filesystems; then mount -t ntfs3 "${loop}p${system_part}" "$work/system"
    elif command -v ntfs-3g >/dev/null; then ntfs-3g "${loop}p${system_part}" "$work/system"
    else echo 'ntfs3 or ntfs-3g is required to stage the NTFS provider-development volume' >&2; exit 4
    fi
    ;;
  apfs) mount -t apfs -o rw "${loop}p${system_part}" "$work/system" ;;
  *) mount "${loop}p${system_part}" "$work/system" ;;
esac
mkdir -p "$work/efi/EFI/BOOT" "$work/efi/EFI/DEFENDER/SLOT-A" "$work/efi/EFI/DEFENDER/SLOT-B"
cp "$efi" "$work/efi/EFI/BOOT/BOOTX64.EFI"
cp "$kernel" "$work/efi/EFI/DEFENDER/SLOT-A/KERNEL.PKG"
cp "$kernel" "$work/efi/EFI/DEFENDER/SLOT-B/KERNEL.PKG"
mkdir -p "$work/system/CONFIG" "$work/system/SYSTEM" "$work/system/USERS" "$work/system/RECOVERY"
cp "$kernel" "$work/system/SYSTEM/KERNEL.PKG"
sha256sum "$kernel" | awk '{print "KERNEL_SHA256=" $1}' > "$work/system/SYSTEM/BOOT.MAN"
printf 'DEFENDER-INSTALL-V1\nFILESYSTEM=%s\nBOOT=%s\n' "$filesystem" "$([[ $hybrid == 1 ]] && echo UEFI+BIOS || echo UEFI)" > "$work/system/CONFIG/INSTALL.CFG"
cp "$efi" "$work/recovery/BOOTX64.EFI"; cp "$kernel" "$work/recovery/KERNEL.PKG"
printf 'DEFENDER-RECOVERY-V1\nMODE=READONLY\n' > "$work/recovery/RECOVERY.CFG"
sync
if ((hybrid)); then
  [[ -n "$limine_dir" && -x "$limine_dir/limine" ]] || { echo 'hybrid BIOS requested but built Limine directory is unavailable' >&2; exit 7; }
  "$limine_dir/limine" bios-install "$image"
fi
echo "Created Fusion OS install image: $image"
echo "System filesystem: $filesystem"
if [[ "$filesystem" != fat32 ]]; then echo "WARNING: $filesystem is staged for provider development and is not a certified Fusion OS system root in v0.46."; fi
echo 'UEFI payload staged successfully.'
