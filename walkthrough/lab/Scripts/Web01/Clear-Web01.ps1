<#
.SYNOPSIS
Removes what the build left on WEB01, empties its logs and shuts it down.
Runs inside the VM, started over SSH by Phase09-CleanCheckpoint.ps1.

.DESCRIPTION
AutomatedLab's WinRM logons carry the Hyper-V host's computer name, and the
PowerShell modules it copies here carry the host's user name. Nothing may log on
to WEB01 from the host between this script and the checkpoint.
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $WhatIfPreference -and $env:COMPUTERNAME -ne 'WEB01') { throw 'This runs inside WEB01, never on the host.' }

function Get-LogProblem {
    # What is wrong with one event log after clearing it, or nothing.
    # Oldest is the time of its oldest event, $null if it has none.
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [bool] $Enabled,
        [Parameter(Mandatory)] [int] $ClearExitCode,
        [Parameter(Mandatory)] [bool] $Readable,
        [Nullable[datetime]] $Oldest,
        [Parameter(Mandatory)] [datetime] $StartTime
    )
    # Most debug and analytic logs are off, and some of those cannot be cleared.
    if (-not $Enabled) { return }
    if (-not $Readable) {
        if ($ClearExitCode -ne 0) { "$Name (cannot be cleared, exit code $ClearExitCode, or read)" }
        return
    }
    if ($Oldest -and $Oldest -lt $StartTime) { "$Name (still has older events; clearing it gave exit code $ClearExitCode)" }
}

function Get-ClearableLogAccess {
    # A log's permissions (SDDL), with read, write and clear for administrators added.
    param([Parameter(Mandatory)] [string] $Access)
    $Access -replace '(?<=D:[A-Z]*)(?=\()', '(A;;0x7;;;BA)'
}

function Clear-ProtectedLog {
    # Some logs, such as Microsoft-Windows-LiveId/Operational, let administrators
    # only read them. Allows clearing for a moment. Returns the exit code of clearing.
    param([Parameter(Mandatory)] [string] $Name)
    $access = (Get-WinEvent -ListLog $Name).SecurityDescriptor
    wevtutil.exe set-log $Name "/ca:$(Get-ClearableLogAccess -Access $access)" 2>$null
    if ($LASTEXITCODE -ne 0) { return $LASTEXITCODE }
    try {
        wevtutil.exe clear-log $Name 2>$null
        $exitCode = $LASTEXITCODE
    }
    finally {
        wevtutil.exe set-log $Name "/ca:$access" 2>$null
        if ($LASTEXITCODE -ne 0) { throw "The permissions of the log $Name were not put back." }
    }
    $exitCode
}

$modules = 'C:\Program Files\WindowsPowerShell\Modules'
$leftovers = @(
    'C:\LabSetup'
    # PSGetModuleInfo.xml in these names the folder they were installed to on the host.
    "$modules\AutomatedLab.Common"
    "$modules\PSFileTransfer"
    # Setup files, some with the build account's password.
    'C:\Unattend.xml'
    'C:\AdditionalDisksOnline.ps1'
    'C:\WinRmCustomization.ps1'
    'C:\WSManRegKey.reg'
    'C:\Users\*\AppData\Roaming\DeployDebug'
    'C:\Windows\Panther\unattend.xml'
    'C:\Windows\Panther\Unattend\unattend.xml'
    'C:\Windows\BGInfo.bgi'
    'C:\Windows\Bginfo.exe'
    'C:\Windows\nvspbind.exe'
)
if ($PSCmdlet.ShouldProcess($leftovers -join ', ', 'Remove')) {
    foreach ($path in $leftovers) {
        if (Test-Path -Path $path) { Remove-Item -Path $path -Recurse -Force }
    }
    if (Get-ChildItem -Path $modules -Recurse -Force -Filter PSGetModuleInfo.xml) {
        throw "A module under $modules still has a PSGetModuleInfo.xml, which names a folder of the host."
    }
}

if ($PSCmdlet.ShouldProcess('IIS logs', 'Remove the requests of the build')) {
    Stop-Service -Name W3SVC
    netsh.exe http flush logbuffer | Out-Null
    Get-ChildItem -Path 'C:\inetpub\logs\LogFiles' | Remove-Item -Recurse -Force
}

if ($PSCmdlet.ShouldProcess('every event log', 'Clear')) {
    $startTime = Get-Date
    $logs = @(wevtutil.exe enum-logs)
    if ($LASTEXITCODE -ne 0 -or -not $logs) { throw "wevtutil could not list the event logs (exit code $LASTEXITCODE)" }

    # Windows writes events a moment late, so one from before the start can
    # arrive in a log just cleared. Such logs get another try.
    for ($try = 1; $try -le 3; $try++) {
        $problems = @{}
        $unknown = @()
        foreach ($log in $logs) {
            wevtutil.exe clear-log $log 2>$null
            $exitCode = $LASTEXITCODE
            try { $enabled = (Get-WinEvent -ListLog $log).IsEnabled }
            catch {
                # Windows lists a log or two that do not exist.
                $unknown += $log
                continue
            }
            if (-not $enabled) { continue }
            # 5: access denied.
            if ($exitCode -eq 5) { $exitCode = Clear-ProtectedLog -Name $log }

            $oldest = $null
            $readable = $true
            try { $oldest = (Get-WinEvent -LogName $log -Oldest -MaxEvents 1).TimeCreated }
            catch { $readable = $_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' }
            $problem = Get-LogProblem -Name $log -Enabled $enabled -ClearExitCode $exitCode -Readable $readable `
                -Oldest $oldest -StartTime $startTime
            if ($problem) { $problems[$log] = $problem }
        }
        if ($unknown) { Write-Output "No settings to read, so not checked: $($unknown -join ', ')" }
        if (-not $problems.Count) { break }
        $logs = @($problems.Keys)
        Start-Sleep -Seconds 2
    }
    if ($problems.Count) { throw "Event logs not cleared: $($problems.Values -join '; ')" }

    # Logon events name the computer the logon came from.
    $names = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4776 } -ErrorAction SilentlyContinue |
        ForEach-Object { ([xml] $_.ToXml()).Event.EventData.Data } |
        Where-Object { $_.Name -in 'WorkstationName', 'Workstation' } |
        ForEach-Object { $_.InnerText }
    if ($names | Where-Object { $_ -and $_ -notin '-', $env:COMPUTERNAME }) {
        throw 'Another computer logged on after the event logs were cleared.'
    }
}

if ($PSCmdlet.ShouldProcess('WEB01', 'Shut down')) {
    # Late enough for the SSH session to end first.
    shutdown.exe /s /t 5
    if ($LASTEXITCODE -ne 0) { throw "shutdown failed with exit code $LASTEXITCODE" }
    Write-Output 'Removed the build''s traces and cleared the event logs; shutting down.'
}
