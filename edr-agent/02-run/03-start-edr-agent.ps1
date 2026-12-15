<# Starts continuous EDR monitoring. Press Ctrl+C to stop. #>
[CmdletBinding()]
param(
    [string]$ServerUrl = 'https://115.68.195.250:8443',
    [string]$AgentName = $env:COMPUTERNAME,
    [ValidateRange(5, 3600)][int]$PollSeconds = 10
)

$ErrorActionPreference = 'Stop'
$env:UTM_EDR_CONTROL_URL = $ServerUrl.TrimEnd('/')
$env:UTM_EDR_NAME = $AgentName
$env:UTM_EDR_POLL_SECONDS = [string]$PollSeconds
Write-Host ("Starting continuous EDR monitoring for {0}. Press Ctrl+C to stop." -f $AgentName)
& (Join-Path $PSScriptRoot '01-edr-agent.ps1')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
