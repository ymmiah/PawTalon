# PawTalon V1, Windows PowerShell. Usage: .\run-v1.ps1 runs/v1-1
param([string]$RunDir = "runs/v1-1")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
py -3 -m pawtalon --v1 --authorised --run-dir $RunDir --config config.v1.example.json --export "$RunDir-bundle.zip"
exit $LASTEXITCODE
