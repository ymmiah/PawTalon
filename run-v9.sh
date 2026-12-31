#!/bin/sh
# usage: run-v9.sh RUN_DIR KEY_FILE AUTH_RECORD OWNER_KEY [extra --v9 options]
RUN_DIR="$1"; KEY_FILE="$2"; AUTH_RECORD="$3"; OWNER_KEY="$4"; shift 4
exec python3 -m pawtalon --v9 --run-dir "$RUN_DIR" --key-file "$KEY_FILE" --auth-record "$AUTH_RECORD" --auth-key-file "$OWNER_KEY" --config config.v9.example.json --progress "$@"
