#Requires -Version 7.4
<#
.SYNOPSIS
Checks that the lab's SSH keys work, and that WEB01 refuses ATK01's.

.DESCRIPTION
Uses SSH only, so it may run after the Clean checkpoint, but its logons stay in
WEB01's event logs until the next reset. Exits with 1 if a check fails.

.PARAMETER Machine
Machines to check. All by default.
#>
[CmdletBinding()]
param(
    [string[]] $Machine = @('WEB01', 'ATK01'),
    [string] $KeyDirectory = (Join-Path $HOME '.ssh/triagelab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Config/TriageLab.psd1')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts/Shared/TriageLab.psm1') -Force

$config = Import-TriageLabConfig -Path $ConfigPath
$results = @(
    foreach ($name in $Machine -split ',') {
        $target = Get-TriageLabMachine -Config $config -Name $name
        $arguments = Get-TriageLabSshArgument -Config $config -Machine $target -KeyDirectory $KeyDirectory
        $answer = Invoke-TriageLabSsh -Argument $arguments -Command (Get-TriageLabProbeCommand -Machine $target)
        [pscustomobject]@{
            Check  = "$name accepts its key"
            Result = Resolve-TriageLabProbe -Machine $target -Account $config.SshAccount -Answer $answer
        }

        if ($name -eq 'WEB01') {
            $wrongKey = (Get-TriageLabMachine -Config $config -Name 'ATK01').Key
            $arguments = Get-TriageLabSshArgument -Config $config -Machine $target -KeyDirectory $KeyDirectory -KeyName $wrongKey
            $answer = Invoke-TriageLabSsh -Argument $arguments -Command 'exit'
            [pscustomobject]@{
                Check  = 'WEB01 refuses the key of ATK01'
                Result = if ($answer.StdErr -match 'Permission denied') { 'PASS' } else { "FAIL: ssh exit code $($answer.ExitCode): $($answer.StdErr)" }
            }
        }
    }
)
$results | Format-Table -AutoSize -Wrap | Out-Host
if ($results.Result -ne 'PASS') { exit 1 }
