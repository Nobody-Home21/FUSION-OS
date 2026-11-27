#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

OFFLINE=0
FORCE=0
LOCK_PATH=/opt/defender/toolchain/toolchain-lock.json

usage() {
  cat <<'USAGE'
Usage: Bootstrap-WSLBuildEnvironment.sh [options]

Options:
  --offline             Do not contact Ubuntu repositories. Validate only.
  --force               Reinstall the declared package set.
  --lock-path PATH      Toolchain lock output path.
  -h, --help            Show this help.
USAGE
}

fail() {
  printf 'WSL toolchain bootstrap: %s\n' "$*" >&2
  exit 2
}

while (($#)); do
  case "$1" in
    --offline) OFFLINE=1; shift ;;
    --force) FORCE=1; shift ;;
    --lock-path)
      (($# >= 2)) || fail '--lock-path requires a value'
      LOCK_PATH=$2
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || fail 'run this script as root inside the dedicated WSL distribution'
[[ -r /etc/os-release ]] || fail '/etc/os-release is missing'
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 26.04 ]] || \
  fail "Ubuntu 26.04 is required; found ${ID:-unknown} ${VERSION_ID:-unknown}"
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) fail "x86-64 WSL is required; found $(uname -m)" ;;
esac

PACKAGES=(
  build-essential clang lld cmake ninja-build meson git git-lfs
  python3 python3-pip curl ca-certificates unzip zip rsync jq zstd xz-utils openssl util-linux
  xorriso dosfstools mtools
  dpkg-dev e2fsprogs pkg-config autoconf automake libtool gettext
  bison flex gawk nasm yasm binutils file patchelf pax-utils musl-tools
  umoci
  wine64 mono-devel dotnet-sdk-10.0 qemu-user cabextract msitools p7zip-full
  libvulkan-dev vulkan-tools mesa-vulkan-drivers mesa-utils libgl1-mesa-dri
  libgl-dev libegl-dev libx11-dev libwayland-dev weston xwayland x11-utils fonts-dejavu-core
  libfuse-dev libfuse3-dev libudev-dev libicu-dev libxml2-dev libssl-dev
  zlib1g-dev libbz2-dev liblzma-dev libelf-dev libc6-dev-i386 gcc-multilib
  libgnutls28-dev libldap2-dev libpam0g-dev libjansson-dev liblmdb-dev
  libarchive-dev libacl1-dev libattr1-dev libcap-dev libdbus-1-dev
  libevent-dev libgcrypt20-dev libkrb5-dev libtdb-dev libdb-dev
  libavahi-client-dev libusb-1.0-0-dev libjpeg-dev libpng-dev libtiff-dev
  libcairo2-dev libglu1-mesa-dev libfreetype6-dev libfontconfig1-dev
  libbsd-dev libxrandr-dev libxcursor-dev libgif-dev libavutil-dev
  libpulse-dev libavformat-dev libavcodec-dev libswresample-dev
  pipewire pipewire-audio wireplumber libspa-0.2-modules pulseaudio-utils alsa-utils
  v4l-utils libcamera-tools gstreamer1.0-tools gstreamer1.0-plugins-base
  gstreamer1.0-plugins-good gstreamer1.0-libav
  libxkbfile-dev libstdc++-15-dev libedit-dev
  samba smbclient nfs-ganesha libnfs-utils netatalk atalkd vsftpd
  cups-daemon cups-client cups-ipp-utils cups-filters printer-driver-all
  ghostscript poppler-utils foomatic-db foomatic-db-engine
  usbutils usbguard linux-tools-common libusb-1.0-0 libccid pcscd smartmontools
  realmd sssd-ad sssd-tools adcli krb5-user ldap-utils samba-common-bin
  winbind libnss-winbind libpam-winbind libnss-sss libpam-sss
)

missing_packages=()
for package in "${PACKAGES[@]}"; do
  dpkg-query -W -f='${db:Status-Abbrev}\n' "$package" 2>/dev/null | grep -qx 'ii ' || \
    missing_packages+=("$package")
done

if ((OFFLINE)); then
  ((${#missing_packages[@]} == 0)) || \
    fail "offline mode cannot install missing packages: ${missing_packages[*]}"
else
  export DEBIAN_FRONTEND=noninteractive
  # The build depends on packages published in Ubuntu's universe component.
  # Canonical WSL images normally enable it; repair the source declaration
  # deterministically when a stripped corporate image omits it.
  ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
  if [[ -f $ubuntu_sources ]] && ! grep -Eq '^Components:.*[[:space:]]universe([[:space:]]|$)' "$ubuntu_sources"; then
    sed -i -E '/^Components:/ s/[[:space:]]*$/ universe/' "$ubuntu_sources"
  fi
  policy_path=/usr/sbin/policy-rc.d
  policy_backup=
  if [[ -e $policy_path ]]; then
    policy_backup=$(mktemp /tmp/defender-policy-rc.d.XXXXXX)
    cp -a -- "$policy_path" "$policy_backup"
  fi
  cleanup_policy() {
    if [[ -n $policy_backup && -e $policy_backup ]]; then
      cp -a -- "$policy_backup" "$policy_path"
      rm -f -- "$policy_backup"
    else
      rm -f -- "$policy_path"
    fi
  }
  trap cleanup_policy EXIT
  cat > "$policy_path" <<'POLICY'
#!/bin/sh
exit 101
POLICY
  chmod 0755 "$policy_path"

  apt-get -o Acquire::Retries=5 -o Dpkg::Use-Pty=0 update

  # Validate the declared package names before starting one large transaction.
  # Ubuntu 26.04 provides /usr/bin/usbip and /usr/bin/usbipd from
  # linux-tools-common; there is no standalone package named "usbip".
  unavailable_packages=()
  packages_to_validate=("${missing_packages[@]}")
  if ((FORCE)); then
    packages_to_validate=("${PACKAGES[@]}")
  fi
  for package in "${packages_to_validate[@]}"; do
    apt-cache show "$package" >/dev/null 2>&1 ||
      unavailable_packages+=("$package")
  done
  if ((${#unavailable_packages[@]})); then
    fail "Ubuntu ${VERSION_ID} repositories do not provide declared packages: ${unavailable_packages[*]}"
  fi

  if ((FORCE)); then
    apt-get -o Acquire::Retries=5 -o Dpkg::Use-Pty=0 install -y \
      --no-install-recommends --reinstall "${PACKAGES[@]}"
  elif ((${#missing_packages[@]})); then
    apt-get -o Acquire::Retries=5 -o Dpkg::Use-Pty=0 install -y \
      --no-install-recommends "${missing_packages[@]}"
  fi
  apt-get clean
  rm -rf /var/lib/apt/lists/*
  cleanup_policy
  trap - EXIT
fi

required_commands=(
  python3 cc ar readelf musl-gcc cmake ninja meson git curl rsync jq xz openssl
  umoci dpkg-deb debugfs file patchelf mono dotnet
)
for command_name in "${required_commands[@]}"; do
  command -v "$command_name" >/dev/null 2>&1 || \
    fail "required command is unavailable after package installation: $command_name"
done

required_runtime_files=(
  /usr/sbin/smbd
  /usr/bin/smbclient
  /usr/bin/ganesha.nfsd
  /usr/bin/nfs-ls
  /usr/bin/nfs-cat
  /usr/bin/nfs-cp
  /usr/sbin/atalkd
  /usr/sbin/afpd
  /usr/sbin/vsftpd
  /usr/sbin/cupsd
  /usr/sbin/ippeveprinter
  /usr/bin/lp
  /usr/bin/lpstat
  /usr/bin/weston
  /usr/bin/Xwayland
  /usr/bin/vulkaninfo
  /usr/bin/glxinfo
  /usr/bin/pipewire
  /usr/bin/wpctl
  /usr/bin/pw-cat
  /usr/bin/wireplumber
  /usr/bin/v4l2-ctl
  /usr/sbin/usbguard-daemon
  /usr/bin/lsusb
  /usr/bin/usbip
  /usr/bin/usbipd
  /usr/sbin/sssd
  /usr/sbin/realm
  /usr/bin/kinit
  /usr/sbin/adcli
  /usr/bin/wbinfo
  /usr/lib/x86_64-linux-gnu/wine/wine
  /usr/lib/x86_64-linux-gnu/wine/wineserver
)
for required_file in "${required_runtime_files[@]}"; do
  [[ -e $required_file ]] || fail "required runtime file is missing: $required_file"
done

mkdir -p -- "$(dirname -- "$LOCK_PATH")"
package_list=$(mktemp /tmp/defender-package-lock.XXXXXX)
trap 'rm -f -- "$package_list"' EXIT
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' "${PACKAGES[@]}" | \
  LC_ALL=C sort > "$package_list"

python3 - "$LOCK_PATH" "$package_list" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

lock_path = pathlib.Path(sys.argv[1])
package_path = pathlib.Path(sys.argv[2])
packages = []
for line in package_path.read_text(encoding="utf-8").splitlines():
    name, version, architecture = line.split("\t", 2)
    packages.append({"name": name, "version": version, "architecture": architecture})

def output(*command: str) -> str:
    return subprocess.check_output(command, text=True, encoding="utf-8", errors="replace").strip()

def executable_record(name: str) -> dict[str, str]:
    resolved = shutil.which(name)
    if not resolved:
        raise SystemExit(f"toolchain lock: executable disappeared: {name}")
    path = pathlib.Path(resolved).resolve()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    version_arguments = {"debugfs": ("-V",)}.get(name, ("--version",))
    try:
        completed = subprocess.run(
            (name, *version_arguments), check=False,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
        )
        version_output = (completed.stdout + "\n" + completed.stderr).strip().splitlines()
        version = version_output[0] if version_output else "version-query-unavailable"
    except Exception:
        version = "version-query-unavailable"
    return {"command": name, "path": str(path), "sha256": digest, "version": version}

records = [executable_record(name) for name in (
    "python3", "cc", "ar", "readelf", "musl-gcc", "cmake", "ninja", "xz", "openssl",
    "meson", "git", "curl", "rsync", "jq", "umoci",
    "dpkg-deb", "debugfs", "file", "patchelf", "dotnet",
)]
os_release = {}
for line in pathlib.Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
    if "=" in line:
        key, value = line.split("=", 1)
        os_release[key] = value.strip().strip('"')
lock = {
    "schema": "defenderos-wsl-toolchain-v1",
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "host": {
        "distribution": os_release.get("ID", ""),
        "version": os_release.get("VERSION_ID", ""),
        "architecture": platform.machine(),
        "kernel": platform.release(),
    },
    "packages": packages,
    "tools": records,
}
lock_path.parent.mkdir(parents=True, exist_ok=True)
fd, temporary_name = tempfile.mkstemp(prefix=lock_path.name + ".", dir=lock_path.parent)
os.close(fd)
temporary = pathlib.Path(temporary_name)
try:
    temporary.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, lock_path)
finally:
    temporary.unlink(missing_ok=True)
PY

chmod 0644 "$LOCK_PATH"
printf 'WSL build toolchain is ready. Lock: %s\n' "$LOCK_PATH"
