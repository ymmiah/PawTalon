#!/bin/sh
# usage: run-v8.sh RUN_DIR KEY_FILE AUTH_RECORD OWNER_KEY
exec python3 -m pawtalon --v8 --run-dir "$1" --key-file "$2" --auth-record "$3" --auth-key-file "$4" --config config.v8.example.json --progress
