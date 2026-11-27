#!/usr/bin/env bash
set -euo pipefail
usage(){ cat >&2 <<'USAGE'
Usage: Export-v050ProxmoxConfig.sh --vmid N --name NAME --iso-storage-volume VOL --disk-storage STORAGE --output DIR [--execute]

Example ISO volume: local:iso/DefenderOS-v050.iso
USAGE
}
vmid=''; name=''; iso=''; storage=''; out=''; execute=0
while (($#)); do case "$1" in --vmid) vmid=$2; shift 2;; --name) name=$2; shift 2;; --iso-storage-volume) iso=$2; shift 2;; --disk-storage) storage=$2; shift 2;; --output) out=$2; shift 2;; --execute) execute=1; shift;; *) usage; exit 2;; esac; done
[[ "$vmid" =~ ^[1-9][0-9]*$ && -n "$name" && -n "$iso" && -n "$storage" && -n "$out" ]] || { usage; exit 2; }
mkdir -p "$out"
commands=(
  "qm create $vmid --name $(printf %q "$name") --machine q35 --bios ovmf --ostype other --memory 4096 --cores 2 --cpu x86-64-v2-AES --balloon 0 --agent 0"
  "qm set $vmid --efidisk0 $storage:1,efitype=4m,pre-enrolled-keys=0"
  "qm set $vmid --scsihw virtio-scsi-single --scsi0 $storage:32,discard=on,iothread=1,ssd=1"
  "qm set $vmid --ide2 $iso,media=cdrom --boot order=ide2\;scsi0"
  "qm set $vmid --vga virtio --serial0 socket"
  "qm set $vmid --net0 virtio,bridge=vmbr0,firewall=1"
)
printf '%s\n' "${commands[@]}" > "$out/proxmox-create.sh"
chmod +x "$out/proxmox-create.sh"
python3 - "$out/profile.json" "$vmid" "$name" "$iso" "$storage" <<'PY'
import json,sys
json.dump({'schema':1,'milestone':'v0.50','hypervisor':'proxmox-ve','vmid':int(sys.argv[2]),'name':sys.argv[3],
           'iso':sys.argv[4],'storage':sys.argv[5],'machine':'q35','bios':'ovmf','cpu':'x86-64-v2-AES',
           'memoryMiB':4096,'cores':2,'graphics':'virtio-gpu','status':'configuration-generated'},open(sys.argv[1],'w'),indent=2,sort_keys=True)
open(sys.argv[1],'a').write('\n')
PY
if ((execute)); then
  command -v qm >/dev/null || { echo 'qm is required on a Proxmox node' >&2; exit 4; }
  while IFS= read -r command; do bash -lc "$command"; done < "$out/proxmox-create.sh"
fi
