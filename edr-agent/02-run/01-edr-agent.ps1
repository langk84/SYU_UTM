<#
SYU_UTM EDR endpoint agent (Windows PowerShell 5.1+)

The agent polls active EDR policies, checks the local endpoint, sends a
heartbeat, and reports findings. It intentionally does not execute commands,
delete files, or quarantine anything received from the server.
#>
[CmdletBinding()]
param(
    [switch]$Once,
    [string]$PolicyFile,
    [switch]$InspectOnly
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = [Console]::OutputEncoding
} catch {
    # Redirected/non-console hosts may not expose a writable console encoding.
}

function Get-Setting {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Default
    )
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value.Trim()
}

$serverUrl = (Get-Setting 'UTM_EDR_CONTROL_URL' 'http://127.0.0.1:8080').TrimEnd('/')
$localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrWhiteSpace($localAppData)) { $localAppData = $env:LOCALAPPDATA }
if ([string]::IsNullOrWhiteSpace($localAppData) -and -not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $localAppData = Join-Path $env:USERPROFILE 'AppData\Local'
}
if ([string]::IsNullOrWhiteSpace($localAppData)) {
    throw 'Cannot resolve the current Windows user LocalAppData directory.'
}
$credentialDirectory = Join-Path (Split-Path $PSScriptRoot -Parent) 'data'
$credentialStorePath = Join-Path $credentialDirectory 'edr-credential.dpapi'
$healthPath = Join-Path $PSScriptRoot 'edr-health.json'
if (-not $InspectOnly) {
if (-not (Test-Path -LiteralPath $credentialStorePath -PathType Leaf)) {
    throw 'EDR credential is not configured. Run 02-install.cmd.'
}
try {
    $protectedCredential = [Convert]::FromBase64String(
        (Get-Content -LiteralPath $credentialStorePath -Raw -Encoding ASCII).Trim())
    $plainCredential = [Security.Cryptography.ProtectedData]::Unprotect(
        $protectedCredential, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $agentCredential = [Text.Encoding]::UTF8.GetString($plainCredential)
} catch {
    throw 'Cannot decrypt EDR credential for this Windows user. Run 02-install.cmd.'
} finally {
    if ($null -ne $plainCredential) { [Array]::Clear($plainCredential, 0, $plainCredential.Length) }
}
if ([string]::IsNullOrWhiteSpace($agentCredential)) {
    throw 'EDR credential is empty. Run 02-install.cmd.'
}
}
if ($serverUrl -notmatch '^https://' -and $serverUrl -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)') {
    throw 'Remote EDR requires HTTPS.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$agentName = Get-Setting 'UTM_EDR_NAME' $env:COMPUTERNAME
$pollSecondsText = Get-Setting 'UTM_EDR_POLL_SECONDS' '10'
$pollSeconds = 10
if (-not [int]::TryParse($pollSecondsText, [ref]$pollSeconds)) { $pollSeconds = 10 }
$pollSeconds = [Math]::Max(5, [Math]::Min($pollSeconds, 3600))

function Test-UsableIpv4 {
    param([string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address)) { return $false }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $false }
    return $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and
        -not [Net.IPAddress]::IsLoopback($parsed) -and
        $Address -notlike '169.254.*' -and $Address -ne '0.0.0.0'
}

function Get-EndpointIp {
    $configured = [Environment]::GetEnvironmentVariable('UTM_EDR_IP')
    if (-not [string]::IsNullOrWhiteSpace($configured)) {
        $configured = $configured.Trim()
        if (-not (Test-UsableIpv4 $configured)) {
            throw 'UTM_EDR_IP must be a usable IPv4 address.'
        }
        return $configured
    }

    # Ask Windows which local interface it would use to reach the UTM server.
    # This avoids selecting Hyper-V, VMware, Docker, or VPN adapters merely
    # because they have a lower interface index.
    try {
        $uri = [Uri]$serverUrl
        $targets = [Net.Dns]::GetHostAddresses($uri.DnsSafeHost) |
            Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork }
        foreach ($target in $targets) {
            $socket = New-Object Net.Sockets.Socket(
                [Net.Sockets.AddressFamily]::InterNetwork,
                [Net.Sockets.SocketType]::Dgram,
                [Net.Sockets.ProtocolType]::Udp)
            try {
                $socket.Connect($target, $uri.Port)
                $routedAddress = [string]$socket.LocalEndPoint.Address
                if (Test-UsableIpv4 $routedAddress) { return $routedAddress }
            } finally {
                $socket.Dispose()
            }
        }
    } catch {
        Write-Verbose ("Route-based IP detection failed: {0}" -f $_.Exception.Message)
    }

    # Fallback to an active adapter that owns a default IPv4 gateway.
    try {
        $addresses = Get-NetIPConfiguration -ErrorAction Stop |
            Where-Object { $null -ne $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
            ForEach-Object { $_.IPv4Address } |
            Where-Object { Test-UsableIpv4 ([string]$_.IPAddress) }
        if ($addresses) { return [string]$addresses[0].IPAddress }
    } catch {
        # Get-NetIPConfiguration is not available on some older Windows images.
    }
    throw 'Cannot determine the endpoint IPv4 address. Set UTM_EDR_IP explicitly.'
}

function Invoke-UtmApi {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('GET', 'POST')][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [object]$Body
    )
    $headers = @{ 'X-EDR-Agent-Credential' = $agentCredential }
    $uri = $serverUrl + $Path
    if ($null -eq $Body) {
        return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -TimeoutSec 20
    }
    $json = $Body | ConvertTo-Json -Depth 5 -Compress
    return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers `
        -ContentType 'application/json; charset=utf-8' -Body $json -TimeoutSec 20
}

function ConvertTo-RegistryProviderPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $trimmed = $Path.Trim()
    if ($trimmed -match '^(?i)(HKLM|HKEY_LOCAL_MACHINE):?\\') {
        return 'HKLM:\' + ($trimmed -replace '^(?i)(HKLM|HKEY_LOCAL_MACHINE):?\\', '')
    }
    if ($trimmed -match '^(?i)(HKCU|HKEY_CURRENT_USER):?\\') {
        return 'HKCU:\' + ($trimmed -replace '^(?i)(HKCU|HKEY_CURRENT_USER):?\\', '')
    }
    if ($trimmed -match '^(?i)(HKCR|HKEY_CLASSES_ROOT):?\\') {
        return 'HKCR:\' + ($trimmed -replace '^(?i)(HKCR|HKEY_CLASSES_ROOT):?\\', '')
    }
    if ($trimmed -match '^(?i)(HKU|HKEY_USERS):?\\') {
        return 'HKU:\' + ($trimmed -replace '^(?i)(HKU|HKEY_USERS):?\\', '')
    }
    return $trimmed
}

function New-Finding {
    param([string]$PolicyCode, [string]$Detail)
    return [PSCustomObject]@{ PolicyCode = $PolicyCode; Detail = $Detail }
}

function Test-InspectionValue {
    param(
        [string]$Actual,
        [string]$Expected,
        [string]$ComparisonMode
    )
    if ($ComparisonMode -ieq 'contains') {
        return $Actual.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    return [string]::Equals($Actual, $Expected, [StringComparison]::Ordinal)
}

function Test-FilePolicy {
    param([object]$Policy)
    $path = [string]$Policy.filePath
    if ([string]::IsNullOrWhiteSpace($path)) {
        return New-Finding $Policy.id 'File path is empty.'
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return New-Finding $Policy.id ("File not found: {0}" -f $path)
    }
    if ([bool]$Policy.existsOnly) { return $null }

    $expected = [string]$Policy.inspectionValue
    if ([string]::IsNullOrWhiteSpace($expected)) { return $null }
    try {
        if ($expected -match '^(?i)SHA256:(.+)$') {
            $actualHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if ($actualHash.ToUpperInvariant() -ne $Matches[1].Trim().ToUpperInvariant()) {
                return New-Finding $Policy.id ("SHA256 mismatch: {0}" -f $path)
            }
            return $null
        }
        # Windows PowerShell 5.1의 기본 인코딩은 UTF-8이 아니므로 명시한다.
        $actualText = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
        if (-not (Test-InspectionValue $actualText $expected ([string]$Policy.comparisonMode))) {
            return New-Finding $Policy.id ("File content mismatch: {0}" -f $path)
        }
        return $null
    } catch {
        return New-Finding $Policy.id ("File inspection failed: {0}" -f $_.Exception.Message)
    }
}

function Test-RegistryPolicy {
    param([object]$Policy)
    $path = ConvertTo-RegistryProviderPath ([string]$Policy.regPath)
    $valueName = [string]$Policy.valueName
    if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($valueName)) {
        return New-Finding $Policy.id 'Registry path or value name is empty.'
    }
    try {
        $item = Get-ItemProperty -LiteralPath $path -Name $valueName -ErrorAction Stop
        $actual = [string]$item.$valueName
        $expected = [string]$Policy.inspectionValue
        if (-not (Test-InspectionValue $actual $expected ([string]$Policy.comparisonMode))) {
            return New-Finding $Policy.id ("Registry value mismatch: {0}\{1}" -f $path, $valueName)
        }
        return $null
    } catch {
        return New-Finding $Policy.id ("Registry read failed: {0}\{1}" -f $path, $valueName)
    }
}

function Test-ProcessPolicy {
    param([object]$Policy)
    $processName = [string]$Policy.processName
    if ([string]::IsNullOrWhiteSpace($processName) -or $processName -notmatch '(?i)\.exe$') {
        return New-Finding $Policy.id 'Process policy has an invalid executable name.'
    }
    $protectedNames = @('system', 'idle', 'smss.exe', 'csrss.exe', 'wininit.exe',
        'services.exe', 'lsass.exe', 'winlogon.exe', 'svchost.exe')
    $terminate = [string]$Policy.responseAction -ieq 'terminate'
    if ($terminate -and $protectedNames -contains $processName.ToLowerInvariant()) {
        return New-Finding $Policy.id ("Refused to terminate protected process: {0}" -f $processName)
    }

    $expectedPath = [string]$Policy.processPath
    $expectedHash = ([string]$Policy.processSha256).Trim().ToUpperInvariant()
    try {
        $matches = @(Get-CimInstance Win32_Process -ErrorAction Stop |
            Where-Object { [string]$_.Name -ieq $processName } |
            Where-Object {
                [string]::IsNullOrWhiteSpace($expectedPath) -or
                [string]::Equals([string]$_.ExecutablePath, $expectedPath,
                    [StringComparison]::OrdinalIgnoreCase)
            })
        if (-not [string]::IsNullOrWhiteSpace($expectedHash)) {
            $matches = @($matches | Where-Object {
                $path = [string]$_.ExecutablePath
                if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
                    return $false
                }
                try { return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $expectedHash }
                catch { return $false }
            })
        }
        if ($matches.Count -eq 0) { return $null }

        $terminated = New-Object System.Collections.Generic.List[int]
        $failed = New-Object System.Collections.Generic.List[string]
        if ($terminate) {
            foreach ($process in $matches) {
                try {
                    Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction Stop
                    $terminated.Add([int]$process.ProcessId)
                } catch {
                    $failed.Add(("{0}: {1}" -f $process.ProcessId, $_.Exception.Message))
                }
            }
        }
        $action = if (-not $terminate) { 'reported' }
            elseif ($failed.Count -eq 0) { "terminated PID(s) $($terminated -join ',')" }
            else { "termination failed: $($failed -join '; ')" }
        return New-Finding $Policy.id ("Process detected: {0}; {1}" -f $processName, $action)
    } catch {
        return New-Finding $Policy.id ("Process inspection failed: {0}" -f $_.Exception.Message)
    }
}

function Test-StartupPolicy {
    param([object]$Policy)
    try {
        $expected = ([string]$Policy.inspectionValue).Trim()
        if ([string]::IsNullOrWhiteSpace($expected)) {
            return New-Finding $Policy.id 'Startup policy has no configured process file name.'
        }
        $items = @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop |
            Where-Object {
                $candidate = "{0} {1} {2}" -f $_.Name, $_.Command, $_.Location
                $fileNames = @([regex]::Matches($candidate, '(?i)([A-Za-z0-9._-]+\.exe)') |
                    ForEach-Object { $_.Groups[1].Value })
                $fileNames -contains $expected -or
                    @($fileNames | Where-Object { $_ -ieq $expected }).Count -gt 0
            })
        if ($items.Count -eq 0) { return $null }
        $names = @($items | Select-Object -First 5 | ForEach-Object { [string]$_.Name }) -join ', '
        return New-Finding $Policy.id ("Configured boot process file found ({0}): {1}" -f $items.Count, $names)
    } catch { return New-Finding $Policy.id ("Startup inspection failed: {0}" -f $_.Exception.Message) }
}

function Test-WindowsFirewallPolicy {
    param([object]$Policy)
    try {
        $disabled = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not [bool]$_.Enabled })
        if ($disabled.Count -eq 0) { return $null }
        return New-Finding $Policy.id ("Windows Firewall disabled profile(s): " + (($disabled.Name) -join ', '))
    } catch { return New-Finding $Policy.id ("Windows Firewall inspection failed: {0}" -f $_.Exception.Message) }
}

function Test-SharePolicy {
    param([object]$Policy)
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object {
            $_.Name -notin @('ADMIN$', 'IPC$') -and $_.Name -notmatch '^[A-Za-z]\$$'
        })
        if ($shares.Count -eq 0) { return $null }
        $names = @($shares | Select-Object -First 5 | ForEach-Object { [string]$_.Name }) -join ', '
        return New-Finding $Policy.id ("Non-administrative shared folder(s) found ({0}): {1}" -f $shares.Count, $names)
    } catch { return New-Finding $Policy.id ("Shared-folder inspection failed: {0}" -f $_.Exception.Message) }
}

function Test-ClipboardPolicy {
    param([object]$Policy)
    try {
        $content = Get-Clipboard -Raw -ErrorAction Stop
        if ([string]::IsNullOrEmpty([string]$content)) { return $null }
        Set-Clipboard -Value '' -ErrorAction Stop
        return New-Finding $Policy.id 'Clipboard content was detected and cleared by the clipboard prohibition policy.'
    } catch { return New-Finding $Policy.id ("Clipboard inspection failed: {0}" -f $_.Exception.Message) }
}

function Test-Policy {
    param([object]$Policy)
    switch ([string]$Policy.type) {
        'registry' { return Test-RegistryPolicy $Policy }
        'file' { return Test-FilePolicy $Policy }
        'process' { return Test-ProcessPolicy $Policy }
        'startup' { return Test-StartupPolicy $Policy }
        'firewall' { return Test-WindowsFirewallPolicy $Policy }
        'share' { return Test-SharePolicy $Policy }
        'clipboard' { return Test-ClipboardPolicy $Policy }
        default { throw ('Unsupported policy type: ' + $Policy.type) }
    }
}
if ($InspectOnly) {
    if ([string]::IsNullOrWhiteSpace($PolicyFile)) { throw 'InspectOnly requires PolicyFile.' }
    $policies = Get-Content -LiteralPath $PolicyFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $results = foreach ($policy in $policies) {
        if ($policy.type -eq 'clipboard' -or ($policy.type -eq 'process' -and $policy.responseAction -eq 'terminate')) { throw 'InspectOnly does not run destructive response actions.' }
        $finding = Test-Policy $policy
        [PSCustomObject]@{id=$policy.id;detected=($null -ne $finding);detail=$(if($finding){$finding.Detail}else{''})}
    }
    ConvertTo-Json -InputObject @($results) -Depth 5
    return
}
Write-Host ("SYU_UTM EDR agent started: {0} -> {1} (poll {2}s)" -f $agentName, $serverUrl, $pollSeconds)
$lastStates = @{}

function Write-AgentHealth {
    param([bool]$Connected, [int]$PolicyCount, [int]$FindingCount, [string]$ErrorMessage)
    [void](New-Item -ItemType Directory -Path $credentialDirectory -Force)
    [PSCustomObject]@{
        checkedAt = (Get-Date).ToString('o')
        connected = $Connected
        serverUrl = $serverUrl
        agentName = $agentName
        policyCount = $PolicyCount
        findingCount = $FindingCount
        error = $ErrorMessage
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath $healthPath -Encoding UTF8
}

while ($true) {
    try {
        $endpointIp = Get-EndpointIp
        $heartbeat = Invoke-UtmApi -Method POST -Path '/api/edr/agent/heartbeat' -Body @{
            agentName = $agentName
            endpointIp = $endpointIp
        }
        if ($null -ne $heartbeat -and (Test-UsableIpv4 ([string]$heartbeat.endpointIp))) {
            # The server sees the address after NAT/reverse proxy processing and
            # is authoritative for the IP recorded in detection events.
            $endpointIp = [string]$heartbeat.endpointIp
        }
        # Invoke-RestMethod가 빈 JSON 배열을 반환하는 경우, @()로 한 번 더 감싸면
        # 빈 배열 자체가 정책 한 건처럼 중첩될 수 있다.
        $policies = Invoke-UtmApi -Method GET -Path '/api/edr/agent/policies'
        $findingCount = 0
        foreach ($policy in $policies) {
            $finding = Test-Policy $policy
            $detected = $null -ne $finding
            $policyCode = [string]$policy.id
            $previouslyDetected = $lastStates.ContainsKey($policyCode) -and [bool]$lastStates[$policyCode]
            $detail = if ($detected) { [string]$finding.Detail } else { '' }
            if ($detected) {
                $findingCount++
                if (-not $previouslyDetected) {
                    $policyName = if ([string]::IsNullOrWhiteSpace([string]$policy.name)) { '-' } else { [string]$policy.name }
                    Write-Host ("[{0}] DETECTED policy={1} name={2}" -f (Get-Date -Format 'HH:mm:ss'),
                        $policyCode, $policyName) -ForegroundColor Red
                    Write-Host ("  detail: {0}" -f $detail) -ForegroundColor DarkRed
                }
            } elseif ($previouslyDetected) {
                Write-Host ("[{0}] RESOLVED policy={1}" -f (Get-Date -Format 'HH:mm:ss'),
                    $policyCode) -ForegroundColor Green
            }
            [void](Invoke-UtmApi -Method POST -Path '/api/edr/agent/states' -Body @{
                agentName = $agentName
                endpointIp = $endpointIp
                policyCode = $policyCode
                detected = $detected
                detail = $detail
            })
            $lastStates[$policyCode] = $detected
        }
        Write-AgentHealth $true @($policies).Count $findingCount ''
        Write-Verbose ("heartbeat {0}; active policies {1}" -f $endpointIp, $policies.Count)
    } catch {
        Write-AgentHealth $false 0 0 $_.Exception.Message
        Write-Warning ("EDR polling failed: {0}" -f $_.Exception.Message)
    }
    if ($Once) { break }
    Start-Sleep -Seconds $pollSeconds
}
