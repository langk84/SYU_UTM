<# Runs one EDR inspection cycle and exits. #>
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
Write-Host ("Running one EDR inspection for {0}..." -f $AgentName)
& (Join-Path $PSScriptRoot '01-edr-agent.ps1') -Once -Verbose
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
