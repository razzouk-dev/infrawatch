<#
.SYNOPSIS
    infrawatch Windows health agent.

.DESCRIPTION
    Collects disk, memory, CPU, service, Windows Update, reboot and security
    event data and writes a JSON report that `infrawatch health` evaluates.
    Works with Windows PowerShell 5.1 and PowerShell 7, no modules required.
    Reading the Security log (failed logons, event 4625) requires admin rights
    or membership in "Event Log Readers"; the agent degrades gracefully without.

.PARAMETER OutputPath
    Directory (local or UNC share, e.g. \\srv-mgmt\infrawatch$\reports) for
    <COMPUTERNAME>.json. Without it the JSON is written to stdout.

.PARAMETER Services
    Service names that must be running, e.g. Spooler, MSSQLSERVER, W32Time.

.PARAMETER SkipUpdates
    Skip the Windows Update search (can take 30+ seconds).

.EXAMPLE
    .\Get-InfrawatchHealth.ps1 -Services Spooler,W32Time -OutputPath \\srv-mgmt\infrawatch$\reports
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string[]]$Services = @(),
    [switch]$SkipUpdates
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SafeValue {
    # Run a scriptblock and return $Default on any error (missing rights, WMI broken, ...)
    param([scriptblock]$Script, $Default = -1)
    try { & $Script } catch { Write-Verbose "check failed: $_"; $Default }
}

# powershell.exe -File passes "A,B" as one string (scheduled task) -> split it ourselves
$Services = @($Services | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } |
    Where-Object { $_ })

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$since = (Get-Date).AddHours(-24)

# ------------------------------------------------------------------ disks
$disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' |
    Where-Object { $_.Size -gt 0 } |
    ForEach-Object {
        [ordered]@{
            mount        = $_.DeviceID
            total_gb     = [math]::Round($_.Size / 1GB, 1)
            used_percent = [math]::Round(100 * ($_.Size - $_.FreeSpace) / $_.Size, 1)
        }
    })

# ------------------------------------------------------------------ memory / cpu
$memTotalKb = [double]$os.TotalVisibleMemorySize
$memUsedPct = [math]::Round(100 * ($memTotalKb - $os.FreePhysicalMemory) / $memTotalKb, 1)
$cpu = Get-SafeValue {
    [math]::Round((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average, 1)
}

# ------------------------------------------------------------------ services
$serviceStates = @(foreach ($name in $Services) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    [ordered]@{
        name  = $name
        state = if ($svc) { $svc.Status.ToString().ToLower() } else { 'not-installed' }
    }
})

# ------------------------------------------------------------------ updates
$pendingUpdates = -1
if (-not $SkipUpdates) {
    $pendingUpdates = Get-SafeValue {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false   # use the cached catalog, no network round-trip
        $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates.Count
    }
}

# ------------------------------------------------------------------ reboot pending
$rebootKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)
$rebootRequired = [bool]($rebootKeys | Where-Object { Test-Path $_ })
if (-not $rebootRequired) {
    $pfro = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
        -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    $rebootRequired = [bool]$pfro
}

# ------------------------------------------------------------------ event logs
function Get-EventCount {
    param([hashtable]$Filter)
    try {
        @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop).Count
    } catch [System.Exception] {
        # "No events were found" is an exception in Get-WinEvent -> 0
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { -1 }
    }
}
$failedLogins = Get-EventCount @{ LogName = 'Security'; Id = 4625; StartTime = $since }
$errors = Get-EventCount @{ LogName = 'System'; Level = 1, 2; StartTime = $since }

# ------------------------------------------------------------------ output
$report = [ordered]@{
    hostname          = $env:COMPUTERNAME
    domain            = (Get-CimInstance Win32_ComputerSystem).Domain
    os                = 'windows'
    os_version        = "$($os.Caption) $($os.Version)"
    collected_at      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    uptime_seconds    = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    cpu_load_percent  = $cpu
    memory            = [ordered]@{ total_mb = [int]($memTotalKb / 1024); used_percent = $memUsedPct }
    disks             = $disks
    services          = $serviceStates
    pending_updates   = $pendingUpdates
    reboot_required   = $rebootRequired
    failed_logins_24h = $failedLogins
    errors_24h        = $errors
    agent             = 'Get-InfrawatchHealth.ps1 0.1.0'
}
$json = $report | ConvertTo-Json -Depth 4

if ($OutputPath) {
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $target = Join-Path $OutputPath "$($env:COMPUTERNAME).json"
    $tmp = "$target.tmp"
    # UTF-8 without BOM, identical on PowerShell 5.1 and 7
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -Path $tmp -Destination $target -Force
    Write-Host "report written to $target"
} else {
    $json
}
