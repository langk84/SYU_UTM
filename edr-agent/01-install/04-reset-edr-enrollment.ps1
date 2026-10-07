<# Removes this Windows user's device credential so the endpoint can be re-enrolled. #>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param()

$ErrorActionPreference = 'Stop'
$localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrWhiteSpace($localAppData)) { $localAppData = $env:LOCALAPPDATA }
if ([string]::IsNullOrWhiteSpace($localAppData)) { throw 'Cannot resolve LocalAppData.' }
$credentialPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'data\edr-credential.dpapi'

if (-not (Test-Path -LiteralPath $credentialPath -PathType Leaf)) {
    Write-Host 'No device credential exists for the current Windows user.'
    exit 0
}
if ($PSCmdlet.ShouldProcess($credentialPath, 'Remove the local EDR device credential')) {
    Remove-Item -LiteralPath $credentialPath -Force
    Write-Host 'Local EDR credential removed. Ask the administrator to revoke it on the server, then run 02-install.cmd.' -ForegroundColor Yellow
}
