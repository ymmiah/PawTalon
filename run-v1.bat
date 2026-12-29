@echo off
rem PawTalon V1, Windows. Usage: run-v1.bat runs\v1-1
cd /d %~dp0
set RUN_DIR=%1
if "%RUN_DIR%"=="" set RUN_DIR=runs\v1-1
py -3 -m pawtalon --v1 --authorised --run-dir %RUN_DIR% --config config.v1.example.json --export %RUN_DIR%-bundle.zip
exit /b %ERRORLEVEL%
