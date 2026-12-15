<# Checks whether this PC can reach the EDR control endpoint. #>
[CmdletBinding()]
param([string]$ServerUrl = 'https://115.68.195.250:8443')

$ErrorActionPreference = 'Stop'
$ServerUrl = $ServerUrl.TrimEnd('/')
$uri = [Uri]$ServerUrl
if ($uri.Scheme -ne 'https' -and $uri.Host -notin @('localhost', '127.0.0.1')) {
    throw 'Remote EDR connections require HTTPS.'
}

Write-Host ("Checking TCP connection to {0}:{1}..." -f $uri.DnsSafeHost, $uri.Port)
$tcp = Test-NetConnection -ComputerName $uri.DnsSafeHost -Port $uri.Port -WarningAction SilentlyContinue
if (-not $tcp.TcpTestSucceeded) {
    throw ("Cannot connect to {0}:{1}. Check the firewall, VPN, and network policy." -f $uri.DnsSafeHost, $uri.Port)
}
Write-Host 'TCP connection succeeded.' -ForegroundColor Green

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    $response = Invoke-WebRequest -UseBasicParsing -Method GET `
        -Uri ($ServerUrl + '/api/edr/agent/policies') -TimeoutSec 20
    Write-Host ("HTTPS endpoint responded with HTTP {0}." -f [int]$response.StatusCode) -ForegroundColor Green
} catch {
    $statusCode = $null
    if ($null -ne $_.Exception.Response) {
        $statusCode = [int]$_.Exception.Response.StatusCode
    } elseif ($null -ne $_.Exception.StatusCode) {
        $statusCode = [int]$_.Exception.StatusCode
    }
    if ($statusCode -eq 401) {
        Write-Host 'HTTPS endpoint is reachable (HTTP 401 before enrollment is expected).' -ForegroundColor Green
    } else { throw }
}

Write-Host 'EDR connectivity check completed.' -ForegroundColor Green
