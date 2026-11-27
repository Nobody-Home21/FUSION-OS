#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

root="$(cd "$(dirname "$0")/../.." && pwd)"
usage() {
  cat >&2 <<'USAGE'
usage: Build-AvRuntime.sh --ffmpeg-source DIR --source-version VERSION \
  --source-url URL --archive-sha256 HASH --lock-sha256 HASH [options]

Options:
  --destination DIR          Transactional output directory.
  --jobs COUNT               Parallel build jobs.
USAGE
  exit 64
}

ffmpeg_source=""
destination="$root/ports/prebuilt/av-runtime"
source_version=""
source_url=""
archive_sha256=""
lock_sha256=""
jobs="${JOBS:-2}"
while (($#)); do
  case "$1" in
    --ffmpeg-source) (($# >= 2)) || usage; ffmpeg_source=$2; shift 2 ;;
    --destination) (($# >= 2)) || usage; destination=$2; shift 2 ;;
    --source-version) (($# >= 2)) || usage; source_version=$2; shift 2 ;;
    --source-url) (($# >= 2)) || usage; source_url=$2; shift 2 ;;
    --archive-sha256) (($# >= 2)) || usage; archive_sha256=${2,,}; shift 2 ;;
    --lock-sha256) (($# >= 2)) || usage; lock_sha256=${2,,}; shift 2 ;;
    --jobs) (($# >= 2)) || usage; jobs=$2; shift 2 ;;
    *) usage ;;
  esac
done

[[ -n $ffmpeg_source && -n $source_version && -n $source_url ]] || usage
[[ $jobs =~ ^[1-9][0-9]*$ ]] || { echo 'jobs must be a positive integer' >&2; exit 64; }
[[ $archive_sha256 =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid archive SHA-256' >&2; exit 64; }
[[ $lock_sha256 =~ ^[0-9a-f]{64}$ ]] || { echo 'invalid lock SHA-256' >&2; exit 64; }
ffmpeg_source="$(cd "$ffmpeg_source" && pwd)"
destination="$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$destination")"
[[ -x $ffmpeg_source/configure ]] || { echo 'FFmpeg configure script not found' >&2; exit 66; }

build="$root/ports/av-runtime/build"
prefix="$build/prefix"
out="$root/ports/av-runtime/out"
staging="$(mktemp -d "${destination}.new.XXXXXX")"
pin_target="$root/src/Defender.Kernel/MediaProviderPins.Generated.cs"
pin_temp="$(mktemp "$root/src/Defender.Kernel/.MediaProviderPins.Generated.cs.XXXXXX")"
cleanup() {
  [[ -z ${staging:-} ]] || rm -rf -- "$staging"
  [[ -z ${pin_temp:-} ]] || rm -f -- "$pin_temp"
}
trap cleanup EXIT
rm -rf -- "$build" "$out"
mkdir -p -- "$build" "$prefix" "$out"

configure_flags=(
  --prefix="$prefix"
  --disable-programs --disable-doc --disable-debug --disable-shared --enable-static
  --disable-network --disable-devices --disable-avdevice --disable-filters
  --disable-encoders --disable-muxers --disable-bsfs --disable-hwaccels
  --disable-vulkan --disable-vaapi --disable-vdpau --disable-cuda-llvm
  --disable-autodetect --disable-everything
  --enable-avcodec --enable-avformat --enable-avutil --enable-swresample --enable-swscale
  --enable-demuxer=wav,ogg,matroska,mov
  --enable-decoder=pcm_u8,pcm_s16le,pcm_s16be,vorbis,vp8,vp9,h264,aac
  --enable-parser=h264,aac,vp8,vp9,vorbis
  --enable-protocol=file --enable-pthreads
  --disable-iconv --disable-zlib --disable-bzlib --disable-lzma
  --disable-gpl --disable-nonfree --enable-pic --enable-small
  '--extra-cflags=-O2 -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong -D_FORTIFY_SOURCE=2'
  '--extra-ldflags=-Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none,--gc-sections'
)

cd "$build"
"$ffmpeg_source/configure" "${configure_flags[@]}"
make -j"$jobs"
make install

cc=${CC:-gcc}
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fPIE -static-pie \
  -ffunction-sections -fdata-sections -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -I"$root/ports/av-runtime/include" -I"$prefix/include" \
  "$root/ports/av-runtime/src/ffmpeg_avcodecd.c" \
  -L"$prefix/lib" -Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none,--gc-sections \
  -lavformat -lavcodec -lswresample -lswscale -lavutil -lm -pthread -ldl \
  -o "$out/av_codecd.elf"

python3 - "$out/av_codecd.elf" <<'PY'
from pathlib import Path
import struct, sys
p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
if len(b) < 64 or b[:4] != b'\x7fELF' or b[4:7] != bytes((2, 1, 1)):
    raise SystemExit('A/V provider is not ELF64 little-endian')
etype, machine = struct.unpack_from('<HH', b, 16)
if etype != 3 or machine != 62:
    raise SystemExit('A/V provider must be x86-64 ET_DYN static PIE')
b[7] = 0xDF
b[8] = 1
p.write_bytes(b)
PY

readelf -hW "$out/av_codecd.elf" | grep -q 'DYN (Position-Independent Executable file)'
readelf -lW "$out/av_codecd.elf" | grep -q DYNAMIC
if readelf -lW "$out/av_codecd.elf" | grep -q INTERP; then echo 'unexpected PT_INTERP' >&2; exit 1; fi
if readelf -dW "$out/av_codecd.elf" | grep -q NEEDED; then echo 'unexpected DT_NEEDED' >&2; exit 1; fi
if readelf -lW "$out/av_codecd.elf" | awk '/ LOAD / && $0 ~ /W/ && $0 ~ /E/ {found=1} END{exit found?0:1}'; then
  echo 'writable-executable A/V provider segment' >&2; exit 1
fi
if readelf -rW "$out/av_codecd.elf" | grep -Eq 'R_X86_64_(COPY|JUMP_SLOT)'; then
  echo 'unsupported dynamic A/V provider relocation' >&2; exit 1
fi

install -m 0755 -- "$out/av_codecd.elf" "$staging/av_codecd.elf"
provider_hash=$(sha256sum "$staging/av_codecd.elf" | awk '{print $1}')
provider_bytes=$(stat -c '%s' "$staging/av_codecd.elf")
printf '%s\n' "$provider_hash" > "$staging/av_codecd.elf.sha256"
license_source=''
for candidate in COPYING.LGPLv2.1 COPYING.LGPLv3; do
  if [[ -f "$ffmpeg_source/$candidate" ]]; then license_source="$ffmpeg_source/$candidate"; break; fi
done
[[ -n $license_source ]] || { echo 'FFmpeg LGPL license text is missing from the locked source tree' >&2; exit 65; }
install -m 0644 -- "$license_source" "$staging/FFMPEG-LICENSE.txt"
cat > "$staging/THIRD-PARTY-NOTICES.txt" <<NOTICE
DefenderOS optional A/V runtime
Component: FFmpeg $source_version
Source: $source_url
Source archive SHA-256: $archive_sha256
Configuration: decoder-only, demuxer-only, network-disabled, device-disabled, static PIE
License text: FFMPEG-LICENSE.txt

This package records the exact corresponding source archive and build configuration.
Review FFmpeg licensing and patent obligations before redistribution in a target jurisdiction.
NOTICE
license_hash=$(sha256sum "$staging/FFMPEG-LICENSE.txt" | awk '{print $1}')
notice_hash=$(sha256sum "$staging/THIRD-PARTY-NOTICES.txt" | awk '{print $1}')
builder_input_hash=$(
  sha256sum \
    "$root/ports/scripts/Build-AvRuntime.sh" \
    "$root/ports/av-runtime/include/defender_av_provider.h" \
    "$root/ports/av-runtime/src/ffmpeg_avcodecd.c" |
    sha256sum | awk '{print $1}'
)

python3 - "$staging" "$provider_hash" "$provider_bytes" "$source_version" "$source_url" \
  "$archive_sha256" "$lock_sha256" "$builder_input_hash" "$license_hash" "$notice_hash" "$pin_temp" <<'PY'
from pathlib import Path
import json, sys
staging = Path(sys.argv[1])
h = sys.argv[2]
provider_bytes = int(sys.argv[3])
version, url, archive_hash, lock_hash, input_hash, license_hash, notice_hash = sys.argv[4:11]
pin_path = Path(sys.argv[11])
data = bytes.fromhex(h)
lines = ['        ' + ','.join(f'0x{x:02x}' for x in data[i:i + 8]) for i in range(0, 32, 8)]
source = '''internal static unsafe class MediaProviderPinsGenerated
{
    internal static readonly bool AvProviderConfigured = true;
    internal const bool ProductionCdmConfigured = false;

    internal static void CopyAvProviderSha256(byte* destination)
    {
        byte* value = stackalloc byte[32]
        {
%s
        };
        for (int index = 0; index < 32; index++) destination[index] = value[index];
    }

    internal static void CopyProductionCdmSha256(byte* destination)
    {
        for (int index = 0; index < 32; index++) destination[index] = 0;
    }
}
''' % (',\n'.join(lines))
pin_path.write_text(source, encoding='utf-8', newline='\n')
manifest = {
  'schema': 'defenderos-av-runtime-v2',
  'abi': 1,
  'provider': {
    'name': 'av_codecd', 'file': 'av_codecd.elf', 'role': 'MediaCodecService', 'sha256': h, 'bytes': provider_bytes,
    'format': 'static-pie', 'network': False, 'threads': 1,
    'containers': ['WAV', 'Ogg', 'WebM/Matroska', 'MOV/MP4'],
    'decoders': ['PCM U8/S16', 'Vorbis', 'VP8', 'VP9', 'H.264', 'AAC'],
    'outputs': ['signed 16-bit interleaved PCM', 'BGRA8888 frame'],
    'limits': {'inputBytes': 8388608, 'outputBytes': 16777216, 'width': 4096, 'height': 4096, 'channels': 8, 'sampleRate': 192000}
  },
  'source': {
    'name': 'FFmpeg', 'version': version, 'url': url,
    'archiveSha256': archive_hash, 'lockSha256': lock_hash
  },
  'build': {
    'inputSha256': input_hash, 'configuration': 'allowlist-static-pie-v2', 'network': False,
    'programs': False, 'encoders': False, 'muxers': False, 'devices': False,
    'hardwareAcceleration': False
  },
  'licensing': {
    'configuration': 'LGPL-only decoder/demuxer allowlist',
    'licenseFile': 'FFMPEG-LICENSE.txt', 'licenseSha256': license_hash,
    'noticeFile': 'THIRD-PARTY-NOTICES.txt', 'noticeSha256': notice_hash
  }
}
(staging / 'av-runtime.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
PY

# Commit payload and generated kernel pin as one recoverable operation.
backup="${destination}.previous"
pin_backup="${pin_target}.previous"
rm -rf -- "$backup"
rm -f -- "$pin_backup"
had_destination=0
had_pin=0
if [[ -e $destination ]]; then mv -- "$destination" "$backup"; had_destination=1; fi
if [[ -e $pin_target ]]; then cp -p -- "$pin_target" "$pin_backup"; had_pin=1; fi
if ! mv -- "$staging" "$destination"; then
  ((had_destination == 0)) || mv -- "$backup" "$destination"
  exit 1
fi
staging=""
if ! mv -f -- "$pin_temp" "$pin_target"; then
  rm -rf -- "$destination"
  ((had_destination == 0)) || mv -- "$backup" "$destination"
  if ((had_pin)); then mv -f -- "$pin_backup" "$pin_target"; else rm -f -- "$pin_target"; fi
  exit 1
fi
pin_temp=""
rm -rf -- "$backup"
rm -f -- "$pin_backup"
trap - EXIT
printf 'Built Fusion OS A/V provider %s\n' "$provider_hash"
