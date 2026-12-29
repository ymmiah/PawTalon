@echo off
py -m pawtalon --v4 --run-dir "%1" --key-file "%2" --auth-record "%3" --auth-key-file "%4" --config config.v4.example.json --progress
