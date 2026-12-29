param($RunDir,$KeyFile,$AuthRecord)
py -m pawtalon --v3 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --config config.v3.example.json --progress
