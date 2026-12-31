param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v8 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v8.example.json --progress
