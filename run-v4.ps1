param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v4 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v4.example.json --progress
