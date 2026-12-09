@echo off
setlocal
rem Resolve built-in modules from Windows PowerShell, including when launched from pwsh.
set "PSModulePath="
powershell.exe -NoProfile -File "%~dp0Start-Azee-DLP.ps1"
if errorlevel 1 (
  echo Azee-DLP setup or startup failed. Read the message above. Monitoring did not automatically start.
  pause
  exit /b 1
)
