#!/bin/sh
# usage: run-v3.sh RUN_DIR KEY_FILE AUTH_RECORD
exec python3 -m pawtalon --v3 --run-dir "$1" --key-file "$2" --auth-record "$3" --config config.v3.example.json --progress
