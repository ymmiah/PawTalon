#!/bin/sh
# macOS / Linux
exec python3 -m pawtalon --trial --authorised --config config.example.json --run-dir "${1:-runs/trial1}"
