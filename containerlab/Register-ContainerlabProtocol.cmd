@echo off
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Register-ContainerlabProtocol.ps1" %*
if errorlevel 1 pause
