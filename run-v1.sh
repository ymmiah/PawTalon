#!/bin/sh
# PawTalon V1, macOS/Linux. Usage: ./run-v1.sh runs/v1-1
set -e
cd "$(dirname "$0")"
RUN_DIR="${1:-runs/v1-1}"
exec python3 -m pawtalon --v1 --authorised --run-dir "$RUN_DIR" --config config.v1.example.json --export "$RUN_DIR-bundle.zip"
