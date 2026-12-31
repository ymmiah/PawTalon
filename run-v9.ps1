param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v9 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v9.example.json --progress
