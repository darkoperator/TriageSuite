<#
.SYNOPSIS
Removes ATK01's "Default Switch" adapter.

.DESCRIPTION
Run on the host once both VMs are set up and before anything is staged. From
then on the VMs reach only each other, over TriageLab. Also checks that WEB01,
which never gets a setup adapter, has none.

.EXAMPLE
./Remove-SetupAdapters.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ShouldProcess('ATK01', "Remove the network adapters on 'Default Switch'")) {
    Get-VMNetworkAdapter -VMName 'ATK01' |
        Where-Object SwitchName -EQ 'Default Switch' |
        Remove-VMNetworkAdapter

    foreach ($name in 'WEB01', 'ATK01') {
        $left = @(Get-VMNetworkAdapter -VMName $name)
        if ($left.Count -ne 1 -or $left[0].SwitchName -ne 'TriageLab') {
            throw "$name should have only its TriageLab adapter, but has: $($left.SwitchName -join ', ')"
        }
    }
}
