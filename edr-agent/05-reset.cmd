@echo off
setlocal
chcp 65001 >nul

echo This removes the EDR credential for the current Windows user.
powershell.exe -NoLogo -ExecutionPolicy Bypass -File "%~dp001-install\04-reset-edr-enrollment.ps1" -Confirm
if errorlevel 1 (
  echo.
  echo EDR credential reset stopped with an error. Review the message above.
  pause
  exit /b 1
)
pause
