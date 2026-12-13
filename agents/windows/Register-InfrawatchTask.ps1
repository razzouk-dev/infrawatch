<#
.SYNOPSIS
    Registers the infrawatch agent as an hourly scheduled task running as SYSTEM.

.EXAMPLE
    # Run in an elevated PowerShell
    .\Register-InfrawatchTask.ps1 -OutputPath \\srv-mgmt\infrawatch$\reports -Services Spooler,W32Time

.NOTES
    When writing to a UNC share as SYSTEM, the share and NTFS permissions must
    allow the computer account (DOMAIN\COMPUTERNAME$), e.g. via the group
    "Domain Computers" with Modify rights on the reports folder only.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$OutputPath,
    [string[]]$Services = @(),
    [string]$InstallDir = "$env:ProgramFiles\infrawatch",
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$taskName = 'infrawatch agent'

if ($Unregister) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "task '$taskName' removed"
    return
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot 'Get-InfrawatchHealth.ps1') -Destination $InstallDir -Force
$script = Join-Path $InstallDir 'Get-InfrawatchHealth.ps1'

$argList = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -OutputPath `"$OutputPath`""
if ($Services.Count -gt 0) { $argList += " -Services $($Services -join ',')" }

$action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argList
$trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
                -RepetitionInterval (New-TimeSpan -Hours 1)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
                -StartWhenAvailable -RandomDelay (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Description 'infrawatch health agent' -Force | Out-Null

Start-ScheduledTask -TaskName $taskName
Write-Host "task '$taskName' registered - reports go to $OutputPath"
