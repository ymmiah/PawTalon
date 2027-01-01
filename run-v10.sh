#!/bin/sh
# usage: run-v10.sh RUN_DIR KEY_FILE AUTH_RECORD OWNER_KEY
exec python3 -m pawtalon --v10 --run-dir "$1" --key-file "$2" --auth-record "$3" --auth-key-file "$4" --config config.v10.example.json --progress
