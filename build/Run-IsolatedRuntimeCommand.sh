#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

fail() {
  printf 'runtime smoke namespace: %s\n' "$*" >&2
  exit 125
}

(($# >= 2)) || fail 'usage: Run-IsolatedRuntimeCommand.sh ROOT EXECUTABLE [ARGUMENT ...]'
ROOT=$(readlink -f -- "$1") || fail "could not canonicalize staged runtime root: $1"
shift
[[ -d $ROOT ]] || fail "staged runtime root is missing: $ROOT"
[[ $ROOT != / ]] || fail 'refusing to use the host root as a staged runtime root'
[[ $1 == /* ]] || fail "runtime executable must be an absolute path: $1"

created_files=()
created_dirs=()
ephemeral_trees=()
mounted_paths=()

ensure_dir() {
  local path=$1
  local mode=$2
  if [[ ! -e $path ]]; then
    mkdir -p -- "$path"
    chmod "$mode" -- "$path"
    created_dirs+=("$path")
  elif [[ ! -d $path ]]; then
    fail "required runtime mount point is not a directory: $path"
  fi
}

ensure_file() {
  local path=$1
  [[ ! -e $path && ! -L $path ]] ||     fail "staged runtime contains an unexpected smoke device path: $path"
  : > "$path"
  chmod 0600 -- "$path"
  created_files+=("$path")
}

cleanup() {
  local status=$?
  set +e
  local index
  for ((index=${#mounted_paths[@]}-1; index>=0; index--)); do
    umount -l -- "${mounted_paths[$index]}" >/dev/null 2>&1 || true
  done
  for ((index=${#created_files[@]}-1; index>=0; index--)); do
    rm -f -- "${created_files[$index]}" >/dev/null 2>&1 || true
  done
  for ((index=${#ephemeral_trees[@]}-1; index>=0; index--)); do
    rm -rf -- "${ephemeral_trees[$index]}" >/dev/null 2>&1 || true
  done
  for ((index=${#created_dirs[@]}-1; index>=0; index--)); do
    rmdir --ignore-fail-on-non-empty -- "${created_dirs[$index]}" >/dev/null 2>&1 || true
  done
  exit "$status"
}
trap cleanup EXIT HUP INT TERM

mount --make-rprivate / || fail 'could not make the smoke-test mount namespace private'
ensure_dir "$ROOT/proc" 0555
ensure_dir "$ROOT/dev" 0755
ensure_dir "$ROOT/dev/shm" 1777
ensure_dir "$ROOT/tmp" 1777
for ephemeral in \
  "$ROOT/tmp/defender-smoke-home" \
  "$ROOT/tmp/defender-smoke-runtime" \
  "$ROOT/tmp/defender-wine-smoke-prefix" \
  "$ROOT/tmp/.wine-0"; do
  [[ ! -e $ephemeral ]] || fail "staged runtime contains stale smoke-test state: $ephemeral"
  ephemeral_trees+=("$ephemeral")
done
mkdir -p -- "$ROOT/tmp/defender-smoke-home" "$ROOT/tmp/defender-smoke-runtime"
chmod 0700 -- "$ROOT/tmp/defender-smoke-home" "$ROOT/tmp/defender-smoke-runtime"

mount -t proc -o nosuid,nodev,noexec proc "$ROOT/proc" || fail 'could not mount a private proc filesystem'
mounted_paths+=("$ROOT/proc")

for device in null zero random urandom; do
  [[ -e /dev/$device ]] || fail "host device is unavailable: /dev/$device"
  ensure_file "$ROOT/dev/$device"
  mount --bind "/dev/$device" "$ROOT/dev/$device" || fail "could not bind /dev/$device"
  mounted_paths+=("$ROOT/dev/$device")
done

mount -t tmpfs -o mode=1777,nosuid,nodev,noexec,size=16m tmpfs "$ROOT/dev/shm" || \
  fail 'could not mount isolated shared memory'
mounted_paths+=("$ROOT/dev/shm")

chroot "$ROOT" "$@"
