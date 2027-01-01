param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v10 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v10.example.json --progress
