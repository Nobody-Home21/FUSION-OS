#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MODE=${DEFENDER_PROVIDER_PACKAGE_MODE:-universal}
case "$MODE" in
  universal|optional|required) ;;
  *) echo "invalid DEFENDER_PROVIDER_PACKAGE_MODE: $MODE" >&2; exit 2 ;;
esac
for tool in python3 cc ar readelf; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "missing required base runtime-build tool: $tool" >&2
    exit 2
  }
done

# The universal composition gate runs first. Provider-adapter compilation cannot
# hide or delay a broken runtime graph.
"$ROOT/build/Build-UniversalRuntimeBundle.sh"

export DEFENDER_PROVIDER_PACKAGE_MODE=$MODE
"$ROOT/build/Build-WindowsRuntimeProviders.sh"
"$ROOT/build/Build-MacRuntimeProviders.sh"

echo "Universal runtime composition and provider-adapter stages completed: $ROOT/artifacts"
