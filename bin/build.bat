@echo off
rem Builds the release ZIPs into dist\ (same as bin/build.sh, works without the zip command).
rem Needs Python and PHP in the PATH. Double-click it, or run "bin\build.bat /nopause" from scripts.
python -I "%~dp0build.py"
set "BUILD_RESULT=%ERRORLEVEL%"
if not "%BUILD_RESULT%"=="0" echo Build failed.
if /i not "%~1"=="/nopause" pause
exit /b %BUILD_RESULT%
