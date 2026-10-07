@echo off
setlocal
chcp 65001 >nul

echo Running one SYU_UTM EDR inspection cycle.
powershell.exe -NoLogo -ExecutionPolicy Bypass -File "%~dp002-run\02-test-edr-agent.ps1"
if errorlevel 1 (
  echo.
  echo EDR test stopped with an error. Review the message above.
  pause
  exit /b 1
)
echo.
echo EDR test completed successfully.
pause
