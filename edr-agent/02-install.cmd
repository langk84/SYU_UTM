@echo off
setlocal
chcp 65001 >nul

echo Starting SYU_UTM EDR installation and enrollment.
echo Keep this window open while the administrator approves this device.
powershell.exe -NoLogo -ExecutionPolicy Bypass -File "%~dp001-install\03-setup-edr-agent.ps1"
if errorlevel 1 (
  echo.
  echo EDR installation stopped with an error. Review the message above.
  pause
  exit /b 1
)
echo.
echo Installation and test completed successfully.
pause
