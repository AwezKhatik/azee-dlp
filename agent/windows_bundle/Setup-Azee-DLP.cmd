@echo off
setlocal
rem Resolve built-in modules from Windows PowerShell, including when launched from pwsh.
set "PSModulePath="
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -File "%~dp0Setup-Azee-DLP.ps1"
if errorlevel 1 pause
