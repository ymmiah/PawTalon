@echo off
py -m pawtalon --v7 --run-dir "%1" --key-file "%2" --auth-record "%3" --auth-key-file "%4" --config config.v7.example.json --progress
