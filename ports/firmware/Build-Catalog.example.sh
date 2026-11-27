#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

: "${DEFENDER_FIRMWARE_PROFILE:?set DEFENDER_FIRMWARE_PROFILE to a reviewed firmware profile JSON}"
: "${DEFENDER_FIRMWARE_SOURCE_ROOT:?set DEFENDER_FIRMWARE_SOURCE_ROOT to the approved firmware source tree}"
: "${DEFENDER_FIRMWARE_CERT:?set DEFENDER_FIRMWARE_CERT to the production signer certificate}"
: "${DEFENDER_FIRMWARE_KEY:?set DEFENDER_FIRMWARE_KEY to the offline private key path}"

python3 "$root/tools/build_firmware_profile.py" \
  --profile "$DEFENDER_FIRMWARE_PROFILE" \
  --source-root "$DEFENDER_FIRMWARE_SOURCE_ROOT" \
  --certificate "$DEFENDER_FIRMWARE_CERT" \
  --private-key "$DEFENDER_FIRMWARE_KEY" \
  --destination "$root/ports/prebuilt/firmware" \
  --boot-pin-source "$root/src/Defender.Boot/FirmwareTrustPins.Generated.cs" \
  --kernel-pin-source "$root/src/Defender.Kernel/FirmwarePayloadPins.Generated.cs"

printf 'Firmware profile, signed early catalog, boot trust root, and runtime kernel allowlist generated.\n'
