#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
root="$(cd "$(dirname "$0")/../.." && pwd)"
lock="$root/CONFIG/av-runtime.lock.json"
archive=""
cache="$root/.cache/sources/ffmpeg"
offline=0
force=0
force_download=0
download_only=0
archive_explicit=0
jobs="${JOBS:-2}"
usage(){ echo "usage: $0 [--lock FILE] [--archive FILE] [--cache DIR] [--offline] [--force] [--force-download] [--download-only] [--jobs N]" >&2; exit 64; }
while (($#)); do
  case "$1" in
    --lock) (($# >= 2)) || usage; lock=$2; shift 2 ;;
    --archive) (($# >= 2)) || usage; archive=$2; archive_explicit=1; shift 2 ;;
    --cache) (($# >= 2)) || usage; cache=$2; shift 2 ;;
    --offline) offline=1; shift ;;
    --force) force=1; shift ;;
    --force-download) force_download=1; shift ;;
    --download-only) download_only=1; shift ;;
    --jobs) (($# >= 2)) || usage; jobs=$2; shift 2 ;;
    *) usage ;;
  esac
done
[[ -f $lock ]] || { echo "A/V source lock not found: $lock" >&2; exit 66; }
[[ $jobs =~ ^[1-9][0-9]*$ ]] || { echo 'jobs must be a positive integer' >&2; exit 64; }
mapfile -t values < <(python3 - "$lock" <<'PY'
import json,sys
p=sys.argv[1]
d=json.load(open(p,encoding='utf-8'))
if d.get('schema') != 'defenderos-av-source-lock-v1':
    raise SystemExit('unsupported A/V source lock schema')
f=d.get('ffmpeg') or {}
for k in ('version','archive','url','sha256','expectedRoot'):
    if not f.get(k): raise SystemExit(f'missing ffmpeg.{k}')
print(f['version']); print(f['archive']); print(f['url']); print(f['sha256'].lower()); print(f['expectedRoot'])
PY
)
version=${values[0]}; archive_name=${values[1]}; url=${values[2]}; expected_sha=${values[3]}; expected_root=${values[4]}
[[ $expected_sha =~ ^[0-9a-f]{64}$ ]] || { echo 'locked FFmpeg SHA-256 is invalid' >&2; exit 65; }
[[ $expected_root =~ ^ffmpeg-[0-9][A-Za-z0-9._-]*$ ]] || { echo 'locked FFmpeg root directory is invalid' >&2; exit 65; }
lock_sha=$(sha256sum "$lock" | awk '{print $1}')
mkdir -p -- "$cache/$version"
if [[ -z $archive ]]; then archive="$cache/$version/$archive_name"; fi
archive="$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$archive")"
mkdir -p -- "$(dirname "$archive")"
if ((force_download)); then
  ((offline == 0)) || { echo 'offline mode cannot force an FFmpeg source download' >&2; exit 64; }
  ((archive_explicit == 0)) || { echo 'force-download cannot replace an explicitly supplied FFmpeg archive' >&2; exit 64; }
  rm -f -- "$archive" "${archive}.partial"
fi

if [[ ! -f $archive ]]; then
  ((offline == 0)) || { echo "offline mode: FFmpeg archive is not cached: $archive" >&2; exit 69; }
  partial="${archive}.partial"
  rm -f -- "$partial"
  echo "Downloading pinned FFmpeg $version source..."
  curl --proto '=https' --tlsv1.2 --location --fail --show-error --silent \
    --retry 5 --retry-delay 2 --connect-timeout 30 --output "$partial" "$url"
  actual=$(sha256sum "$partial" | awk '{print $1}')
  [[ $actual == "$expected_sha" ]] || { rm -f -- "$partial"; echo "FFmpeg archive SHA-256 mismatch" >&2; exit 65; }
  mv -- "$partial" "$archive"
fi
actual=$(sha256sum "$archive" | awk '{print $1}')
[[ $actual == "$expected_sha" ]] || { echo "FFmpeg archive SHA-256 mismatch: $archive" >&2; exit 65; }
if ((download_only)); then
  printf 'Cached pinned FFmpeg source: %s\n' "$archive"
  exit 0
fi

builder_input_hash=$(
  sha256sum \
    "$root/ports/scripts/Build-AvRuntime.sh" \
    "$root/ports/av-runtime/include/defender_av_provider.h" \
    "$root/ports/av-runtime/src/ffmpeg_avcodecd.c" |
    sha256sum | awk '{print $1}'
)
destination="$root/ports/prebuilt/av-runtime"
if ((force == 0)) && python3 - "$destination/av-runtime.json" "$destination/av_codecd.elf" \
  "$destination/av_codecd.elf.sha256" "$version" "$expected_sha" "$lock_sha" \
  "$builder_input_hash" "$root/src/Defender.Kernel/MediaProviderPins.Generated.cs" "$url" <<'PY'
import hashlib,json,pathlib,sys
m=pathlib.Path(sys.argv[1]); p=pathlib.Path(sys.argv[2]); s=pathlib.Path(sys.argv[3])
version=sys.argv[4]; archive_sha=sys.argv[5]; lock_sha=sys.argv[6]; builder_sha=sys.argv[7]
pins=pathlib.Path(sys.argv[8]); url=sys.argv[9]
try:
    d=json.loads(m.read_text(encoding='utf-8'))
    expected=s.read_text(encoding='ascii').strip().lower()
    actual=hashlib.sha256(p.read_bytes()).hexdigest()
    text=pins.read_text(encoding='utf-8')
    licensing=d.get('licensing',{})
    license_path=m.parent/licensing.get('licenseFile','')
    notice_path=m.parent/licensing.get('noticeFile','')
    license_ok=(license_path.is_file() and hashlib.sha256(license_path.read_bytes()).hexdigest()==licensing.get('licenseSha256'))
    notice_ok=(notice_path.is_file() and hashlib.sha256(notice_path.read_bytes()).hexdigest()==licensing.get('noticeSha256'))
    ok=(d.get('schema')=='defenderos-av-runtime-v2' and d.get('source',{}).get('version')==version and
        d.get('source',{}).get('url')==url and d.get('source',{}).get('archiveSha256')==archive_sha and d.get('source',{}).get('lockSha256')==lock_sha and
        d.get('build',{}).get('inputSha256')==builder_sha and
        d.get('provider',{}).get('sha256')==actual==expected and d.get('provider',{}).get('bytes')==p.stat().st_size and
        license_ok and notice_ok and 'AvProviderConfigured = true' in text and
        all(','.join('0x'+actual[i:i+2] for i in range(offset, offset+16, 2)) in text for offset in range(0,64,16)))
except Exception:
    ok=False
raise SystemExit(0 if ok else 1)
PY
then
  echo "Reusing validated Fusion OS A/V runtime for FFmpeg $version."
  exit 0
fi

work=$(mktemp -d "$root/ports/av-runtime/source.XXXXXX")
cleanup(){ rm -rf -- "$work"; }
trap cleanup EXIT
python3 - "$archive" "$work" "$expected_root" <<'PY'
import pathlib,posixpath,sys,tarfile
archive=pathlib.Path(sys.argv[1]); target=pathlib.Path(sys.argv[2]); expected=sys.argv[3]
with tarfile.open(archive,'r:*') as tf:
    members=tf.getmembers()
    if not members: raise SystemExit('empty FFmpeg source archive')
    for member in members:
        path=pathlib.PurePosixPath(member.name)
        if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != expected:
            raise SystemExit(f'unsafe or unexpected FFmpeg archive path: {member.name}')
        if member.isdev() or member.isfifo():
            raise SystemExit(f'device/FIFO FFmpeg archive entry rejected: {member.name}')
        if member.issym() or member.islnk():
            link=pathlib.PurePosixPath(member.linkname)
            if link.is_absolute(): raise SystemExit(f'absolute FFmpeg archive link rejected: {member.name}')
            base=path.parent if member.issym() else pathlib.PurePosixPath('.')
            resolved=pathlib.PurePosixPath(posixpath.normpath(str(base/link)))
            if not resolved.parts or resolved.parts[0] != expected or '..' in resolved.parts:
                raise SystemExit(f'escaping FFmpeg archive link rejected: {member.name} -> {member.linkname}')
    tf.extractall(target, filter='data')
PY
"$root/ports/scripts/Build-AvRuntime.sh" \
  --ffmpeg-source "$work/$expected_root" \
  --destination "$destination" \
  --source-version "$version" \
  --source-url "$url" \
  --archive-sha256 "$expected_sha" \
  --lock-sha256 "$lock_sha" \
  --jobs "$jobs"
