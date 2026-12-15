@echo off
setlocal
chcp 65001 >nul

rem Set these before running this file when the server differs.
if "%UTM_EDR_CONTROL_URL%"=="" set "UTM_EDR_CONTROL_URL=https://115.68.195.250:8443"
if "%UTM_EDR_POLL_SECONDS%"=="" set "UTM_EDR_POLL_SECONDS=10"

echo Starting SYU_UTM EDR agent for %UTM_EDR_CONTROL_URL% (every %UTM_EDR_POLL_SECONDS%s)
echo Close this window or press Ctrl+C to stop the agent.
powershell.exe -NoLogo -ExecutionPolicy Bypass -File "%~dp002-run\03-start-edr-agent.ps1"
if errorlevel 1 (
  echo.
  echo EDR agent stopped with an error. Review the message above.
  pause
)
