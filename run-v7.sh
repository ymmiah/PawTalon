#!/bin/sh
# usage: run-v7.sh RUN_DIR KEY_FILE AUTH_RECORD OWNER_KEY
exec python3 -m pawtalon --v7 --run-dir "$1" --key-file "$2" --auth-record "$3" --auth-key-file "$4" --config config.v7.example.json --progress
