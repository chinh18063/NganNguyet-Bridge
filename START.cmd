@echo off
cd /d "%~dp0"
set /p "NNPY=" < python-path.txt
"%NNPY%" -E -s "%~dp0manager.py" start
if errorlevel 1 pause
