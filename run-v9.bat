@echo off
py -m pawtalon --v9 --run-dir "%1" --key-file "%2" --auth-record "%3" --auth-key-file "%4" --config config.v9.example.json --progress
