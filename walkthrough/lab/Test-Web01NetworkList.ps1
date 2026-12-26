#Requires -Version 7.4
<#
.SYNOPSIS
Checks that WEB01 has not recorded one of the host's MAC addresses as a gateway.

.DESCRIPTION
Run on the host after Reset-TriageLab.ps1 and before staging. Windows keeps the
gateway MAC address of every network it has joined in its registry, which ends up
in the capture; WEB01's should be pfSense's. Reads those records over SSH, the
only way the host may reach WEB01 by then, and compares them here, so the host's
identifiers never enter the VM. Fails if one matches, without printing it.

.PARAMETER ForbidFile
The file Get-HostIdentifiers.ps1 wrote.

.EXAMPLE
./Test-Web01NetworkList.ps1 -ForbidFile $env:LOCALAPPDATA\TriageLab\before.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ForbidFile,
    [string] $KeyDirectory = (Join-Path $HOME '.ssh/triagelab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Config/TriageLab.psd1')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts/Shared/TriageLab.psm1') -Force

$hostMacs = @(Get-Content -LiteralPath $ForbidFile |
        ForEach-Object { $_.Trim() -replace '[-:]', '' } |
        Where-Object { $_ -match '^[0-9A-F]{12}$' })
if (-not $hostMacs) { throw 'The forbid file has no MAC address, so there is nothing to compare.' }

$config = Import-TriageLabConfig -Path $ConfigPath
$web01 = Get-TriageLabMachine -Config $config -Name 'WEB01'
$arguments = Get-TriageLabSshArgument -Config $config -Machine $web01 -KeyDirectory $KeyDirectory
# reg.exe, not a script: this command line stays in WEB01's logs.
$command = "reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures' /s /v DefaultGatewayMac"
$answer = Invoke-TriageLabSsh -Argument $arguments -Command $command
# reg.exe exits with 1 when it finds nothing, so its last line tells success from failure.
if ($answer.StdOut -notmatch 'End of search') {
    throw "Could not read WEB01's network list (exit code $($answer.ExitCode)): $($answer.StdErr)"
}

$gatewayMacs = @([regex]::Matches($answer.StdOut, 'DefaultGatewayMac\s+REG_BINARY\s+([0-9A-F]{12})') |
        ForEach-Object { $_.Groups[1].Value })
$matching = @($gatewayMacs | Where-Object { $_ -in $hostMacs })
if ($matching) {
    throw "WEB01 has recorded a MAC address of the host as a gateway ($($matching.Count) of $($gatewayMacs.Count) records). Build WEB01 again."
}
Write-Output "WEB01 has recorded $($gatewayMacs.Count) gateways, none of them the host."
