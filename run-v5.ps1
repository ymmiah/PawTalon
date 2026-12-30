param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v5 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v5.example.json --progress
