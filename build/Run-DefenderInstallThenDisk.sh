#!/usr/bin/env bash
set -euo pipefail
usage(){ cat >&2 <<'USAGE'
Usage: Run-DefenderInstallThenDisk.sh --iso FILE --disk FILE [options]

Options:
  --memory MiB          Guest RAM, default 4096
  --firmware FILE       OVMF/UEFI firmware image passed with -bios
  --disk-size SIZE      New raw disk size, default 32G
  --install-only        Stop after the installer VM shuts down
USAGE
}
iso=''; disk=''; memory=4096; firmware=''; disk_size=32G; install_only=0
while (($#)); do
  case "$1" in
    --iso) iso=$2; shift 2;;
    --disk) disk=$2; shift 2;;
    --memory) memory=$2; shift 2;;
    --firmware) firmware=$2; shift 2;;
    --disk-size) disk_size=$2; shift 2;;
    --install-only) install_only=1; shift;;
    -h|--help) usage; exit 0;;
    *) usage; exit 2;;
  esac
done
[[ -f "$iso" && -n "$disk" ]] || { usage; exit 2; }
[[ -z "$firmware" || -f "$firmware" ]] || { echo "firmware not found: $firmware" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo 'qemu-system-x86_64 is required' >&2; exit 4; }
if [[ ! -e "$disk" ]]; then
  command -v qemu-img >/dev/null || { echo 'qemu-img is required to create a new disk image' >&2; exit 4; }
  qemu-img create -f raw "$disk" "$disk_size" >/dev/null
fi

common=(-machine q35,accel=kvm:tcg -cpu max -m "$memory" -device virtio-gpu-pci)
firmware_args=()
[[ -z "$firmware" ]] || firmware_args=(-bios "$firmware")
disk_args=(-drive "if=virtio,format=raw,file=$disk")

echo 'Phase 1/2: booting the signed installer ISO. Complete installation and shut the guest down.'
qemu-system-x86_64 "${firmware_args[@]}" "${common[@]}" "${disk_args[@]}" \
  -drive "media=cdrom,readonly=on,file=$iso" -boot order=d,menu=on

if ((install_only)); then
  echo 'Installer VM exited; disk-only boot was skipped by --install-only.'
  exit 0
fi

echo 'Phase 2/2: ISO detached; booting the installed Fusion OS disk through its UEFI loader.'
exec qemu-system-x86_64 "${firmware_args[@]}" "${common[@]}" "${disk_args[@]}" -boot order=c,menu=on
