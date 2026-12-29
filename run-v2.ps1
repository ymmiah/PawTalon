# PawTalon V2, Windows PowerShell. Usage: .\run-v2.ps1 runs/v2-1
param([string]$RunDir = "runs/v2-1")
Set-Location $PSScriptRoot
py -m pawtalon --v2 --authorised --progress --run-dir $RunDir --config config.v2.example.json --export "$RunDir-bundle.zip"
