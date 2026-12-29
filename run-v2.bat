@echo off
rem PawTalon V2, Windows. Usage: run-v2.bat runs\v2-1
cd /d %~dp0
set RUN_DIR=%1
if "%RUN_DIR%"=="" set RUN_DIR=runs\v2-1
py -m pawtalon --v2 --authorised --progress --run-dir "%RUN_DIR%" --config config.v2.example.json --export "%RUN_DIR%-bundle.zip"
