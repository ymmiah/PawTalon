#!/bin/sh
# PawTalon V2, macOS/Linux. Usage: ./run-v2.sh runs/v2-1
set -e
cd "$(dirname "$0")"
RUN_DIR="${1:-runs/v2-1}"
exec python3 -m pawtalon --v2 --authorised --progress --run-dir "$RUN_DIR" --config config.v2.example.json --export "$RUN_DIR-bundle.zip"
