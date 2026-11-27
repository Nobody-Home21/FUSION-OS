#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
bash build/Verify-Phase7.sh
python3 build/Test-IncrementalIsoSource.py
python3 build/Test-FusionIsoStaging.py
python3 build/Test-Phase9FusionNative.py
