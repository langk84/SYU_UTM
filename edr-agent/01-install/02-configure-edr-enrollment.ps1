<#
Request administrator approval for this endpoint and wait for a device credential.
No enrollment code or secret is entered by the Windows user.
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [string]$AgentName = '',
    [int]$PollSeconds = 10,
    [int]$TimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
if ([string]::IsNullOrWhiteSpace($ServerUrl)) { $ServerUrl = [Environment]::GetEnvironmentVariable('UTM_EDR_CONTROL_URL') }
if ([string]::IsNullOrWhiteSpace($ServerUrl)) { $ServerUrl = 'http://127.0.0.1:8080' }
$ServerUrl = $ServerUrl.TrimEnd('/')
if ($ServerUrl -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)' -and $ServerUrl -notmatch '^https://') { throw 'Remote enrollment requires HTTPS.' }
if ([string]::IsNullOrWhiteSpace($AgentName)) { $AgentName = $env:COMPUTERNAME }
$PollSeconds = [Math]::Max(5, [Math]::Min($PollSeconds, 300))
$TimeoutMinutes = [Math]::Max(1, [Math]::Min($TimeoutMinutes, 1440))

function Test-UsableIpv4([string]$Address) {
    $parsed = $null
    return -not [string]::IsNullOrWhiteSpace($Address) -and
        [Net.IPAddress]::TryParse($Address, [ref]$parsed) -and
        $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
        -not [Net.IPAddress]::IsLoopback($parsed) -and $Address -notlike '169.254.*'
}
function Get-EndpointIp {
    $configured = [Environment]::GetEnvironmentVariable('UTM_EDR_IP')
    if (Test-UsableIpv4 $configured) { return $configured.Trim() }
    try {
        $uri = [Uri]$ServerUrl
        $target = [Net.Dns]::GetHostAddresses($uri.DnsSafeHost) |
            Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
        if ($null -ne $target) {
            $socket = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork,
                [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
            try { $socket.Connect($target, $uri.Port); $local = [string]$socket.LocalEndPoint.Address; if (Test-UsableIpv4 $local) { return $local } }
            finally { $socket.Dispose() }
        }
    } catch { Write-Verbose ("Endpoint IP detection failed: {0}" -f $_.Exception.Message) }
    return '0.0.0.0'
}
function Protect-Credential([string]$Credential, [string]$Path) {
    $plain = [Text.Encoding]::UTF8.GetBytes($Credential)
    try {
        $protected = [Security.Cryptography.ProtectedData]::Protect($plain, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        [IO.File]::WriteAllText($Path, [Convert]::ToBase64String($protected), [Text.Encoding]::ASCII)
    } finally { [Array]::Clear($plain, 0, $plain.Length) }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$body = @{ agentName = $AgentName.Trim(); endpointIp = (Get-EndpointIp) } | ConvertTo-Json -Compress
$request = Invoke-RestMethod -Method POST -Uri ($ServerUrl + '/api/edr/agent/enrollment-requests') `
    -ContentType 'application/json; charset=utf-8' -Body $body -TimeoutSec 20
Write-Host ("Registration request created for {0}. Waiting for administrator approval..." -f $AgentName)
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$credential = $null
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds $PollSeconds
    $status = Invoke-RestMethod -Method POST -Uri ($ServerUrl + '/api/edr/agent/enrollment-requests/status') `
        -ContentType 'application/json; charset=utf-8' `
        -Body (@{ requestId = $request.requestId; requestSecret = $request.requestSecret } | ConvertTo-Json -Compress) -TimeoutSec 20
    if ($status.status -eq 'REJECTED') { throw 'The administrator rejected this endpoint registration request.' }
    if ($status.status -eq 'EXPIRED') { throw 'The endpoint registration request expired.' }
    if (-not [string]::IsNullOrWhiteSpace([string]$status.credential)) { $credential = [string]$status.credential; break }
    Write-Verbose ("Registration status: {0}" -f $status.status)
}
if ([string]::IsNullOrWhiteSpace($credential)) { throw 'Timed out waiting for administrator approval.' }

$localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrWhiteSpace($localAppData)) { $localAppData = $env:LOCALAPPDATA }
$directory = Join-Path (Split-Path $PSScriptRoot -Parent) 'data'
[void](New-Item -ItemType Directory -Path $directory -Force)
Protect-Credential $credential (Join-Path $directory 'edr-credential.dpapi')
Write-Host 'EDR endpoint enrollment completed. The device credential was stored for the current Windows user.'
