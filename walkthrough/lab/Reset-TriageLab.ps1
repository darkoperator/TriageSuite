#Requires -Version 7.4
<#
.SYNOPSIS
Reverts WEB01 to its Clean checkpoint, starts it and waits for port 22.

.DESCRIPTION
Uses Hyper-V alone. AutomatedLab's Start-LabVM and Stop-LabVM log on over WinRM,
which would write this computer's name into WEB01's event logs. ATK01 is built by
hand and is never touched.

Also blocks SMB, Remote Desktop and WinRM from this computer to WEB01 in Windows
Firewall, for the same reason, and cuts WEB01 off from the internet, because
Windows stores the public address. Install-TriageLab.ps1 lifts both.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Config/TriageLab.psd1'),
    [int] $TimeoutMinutes = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts/Shared/TriageLab.psm1') -Force

$config = Import-TriageLabConfig -Path $ConfigPath
$web01 = Get-TriageLabMachine -Config $config -Name 'WEB01'

if ($PSCmdlet.ShouldProcess('WEB01', "Revert to the checkpoint 'Clean', losing everything since, block SMB, RDP and WinRM to it from this computer, cut it off from the internet, and start")) {
    Assert-TriageLabAdministrator
    if (-not (Get-VMSnapshot -VMName 'WEB01' | Where-Object Name -EQ 'Clean')) {
        throw "WEB01 has no checkpoint 'Clean'. Run Install-TriageLab.ps1 first."
    }
    Stop-VM -Name 'WEB01' -TurnOff -Force
    Restore-VMSnapshot -VMName 'WEB01' -Name 'Clean' -Confirm:$false
    if ((Get-VMIntegrationService -VMName 'WEB01' -Name 'Key-Value Pair Exchange').Enabled) {
        throw "WEB01's Key-Value Pair Exchange is on, and would write this computer's name into it. Not starting it."
    }
    Disable-TriageLabHostAccess -Config $config
    # After the restore, which brings back the checkpoint's own rules.
    Disable-TriageLabInternet -Config $config
    Start-VM -Name 'WEB01'
    Wait-TriageLabCondition -Description 'port 22 on WEB01' -TimeoutSeconds ($TimeoutMinutes * 60) -Condition {
        Test-Connection -TargetName $web01.IpAddress -TcpPort 22 -TimeoutSeconds 3 -Quiet
    }
    Write-TriageLabLog 'WEB01 is clean and answers on port 22. Reach it over SSH only.'
}
