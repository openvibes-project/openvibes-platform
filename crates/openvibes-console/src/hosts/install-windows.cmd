@echo off
rem OpenVIBES agent install package (Windows).
rem The same folder installs and enrolls the agent on any number of hosts. It
rem holds the fleet enrollment token; keep it private and rotate the token in
rem the console if it leaks. Nothing comes from the internet.
rem install-windows.cmd /q neither asks nor waits, for deployment tools.
setlocal
set "MSI=%~dp0@MSI@"
if not exist "%MSI%" goto packed
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if not errorlevel 1 goto install
if /i "%~1"=="/q" goto refused
set "SELF=%~f0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process cmd.exe -Verb RunAs -ArgumentList ('/d /c \"\"' + $env:SELF + '\"\"')" 2>nul
if not errorlevel 1 exit /b 0
echo Not installed: it needs administrator rights.
pause
exit /b 1

:install
echo Installing the OpenVIBES agent...
start "" /wait "%SystemRoot%\System32\msiexec.exe" /i "%MSI%" /qn PLATFORM_URL=@URL@ PLATFORM_CA_SHA256=@FINGERPRINT@ ENROLLMENT_TOKEN=@TOKEN@
set "RESULT=%ERRORLEVEL%"
if "%RESULT%"=="3010" set "RESULT=0"
if "%RESULT%"=="0" echo Done. This host appears in the console under Hosts within a minute.
if not "%RESULT%"=="0" echo The install failed (msiexec %RESULT%). The reason is in Event Viewer, Windows Logs, Application.
if /i not "%~1"=="/q" pause
exit /b %RESULT%

:packed
echo Extract the whole zip first, then run this file from the extracted folder.
if /i not "%~1"=="/q" pause
exit /b 1

:refused
echo Run this as administrator.
exit /b 1
