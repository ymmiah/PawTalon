# Windows PowerShell
param([string]$RunDir = "runs/trial1")
py -m pawtalon --trial --authorised --config config.example.json --run-dir $RunDir
