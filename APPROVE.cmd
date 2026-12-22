@echo off
cd /d "%~dp0"
set /p "NNPY=" < python-path.txt
"%NNPY%" -E -s "%~dp0manager.py" bridge pending
echo To approve: python manager.py bridge approve JOB_ID
pause
