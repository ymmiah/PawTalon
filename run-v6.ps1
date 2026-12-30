param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v6 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v6.example.json --progress
