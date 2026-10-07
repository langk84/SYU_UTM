@echo off
setlocal
chcp 65001 >nul

echo Checking connectivity to the SYU_UTM EDR server.
powershell.exe -NoLogo -ExecutionPolicy Bypass -File "%~dp001-install\01-check-edr-connectivity.ps1"
if errorlevel 1 (
  echo.
  echo EDR connectivity check failed. Review the message above.
  pause
  exit /b 1
)
pause

