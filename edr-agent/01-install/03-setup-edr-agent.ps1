<# Checks connectivity, requests administrator approval, and runs one test cycle. #>
[CmdletBinding()]
param(
    [string]$ServerUrl = 'https://115.68.195.250:8443',
    [string]$AgentName = $env:COMPUTERNAME,
    [ValidateRange(1, 1440)][int]$TimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot '01-check-edr-connectivity.ps1') -ServerUrl $ServerUrl
& (Join-Path $PSScriptRoot '02-configure-edr-enrollment.ps1') `
    -ServerUrl $ServerUrl -AgentName $AgentName -TimeoutMinutes $TimeoutMinutes -Verbose
$runDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) '02-run'
& (Join-Path $runDirectory '02-test-edr-agent.ps1') `
    -ServerUrl $ServerUrl -AgentName $AgentName
Write-Host 'EDR setup and test completed. Run 04-start.cmd for continuous monitoring.' -ForegroundColor Green
