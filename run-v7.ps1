param($RunDir,$KeyFile,$AuthRecord,$OwnerKey)
py -m pawtalon --v7 --run-dir $RunDir --key-file $KeyFile --auth-record $AuthRecord --auth-key-file $OwnerKey --config config.v7.example.json --progress
