<#
.SYNOPSIS
Creates the two-VM Hyper-V lab the walkthrough's capture is staged in.

.DESCRIPTION
Creates the internal switch TriageLab, unbinds IPv4 and IPv6 from the host's
adapter on it so the host cannot talk to the lab, and creates the generation 2
VMs WEB01 (Windows Server) and ATK01 (Debian). ATK01 gets a second adapter on
"Default Switch", for setup only; Remove-SetupAdapters.ps1 removes it before
staging. WEB01 never gets one: the host is the gateway there, and Windows would
record its MAC address in the registry. The VMs are left turned off.

.EXAMPLE
./New-Lab.ps1 -WhatIf -WindowsIso D:/iso/server.iso -DebianIso D:/iso/debian.iso -VmRoot D:/lab
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $WindowsIso,
    [Parameter(Mandatory)] [string] $DebianIso,
    [Parameter(Mandatory)] [string] $VmRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$LabSwitch = 'TriageLab'
$SetupSwitch = 'Default Switch'
$HostAdapter = "vEthernet ($LabSwitch)"
$IpBindings = 'ms_tcpip', 'ms_tcpip6'

$Machines = @(
    @{ Name = 'WEB01'; Memory = 4GB; Processors = 2; Disk = 60GB; Iso = $WindowsIso; SecureBoot = 'MicrosoftWindows'; NeedsInternet = $false }
    @{ Name = 'ATK01'; Memory = 2GB; Processors = 1; Disk = 20GB; Iso = $DebianIso; SecureBoot = 'MicrosoftUEFICertificateAuthority'; NeedsInternet = $true }
)

# A -WhatIf run only prints the plan, so it needs neither Hyper-V nor the ISOs.
if (-not $WhatIfPreference) {
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell.'
    }
    foreach ($iso in $WindowsIso, $DebianIso) {
        if (-not (Test-Path -LiteralPath $iso -PathType Leaf)) { throw "ISO not found: $iso" }
    }
    if (-not (Get-VMSwitch | Where-Object Name -EQ $SetupSwitch)) { throw "Hyper-V has no '$SetupSwitch'." }
    $taken = @(Get-VM | Where-Object Name -In $Machines.Name)
    if ($taken) { throw "These VMs already exist: $($taken.Name -join ', ')" }
    $existing = Get-VMSwitch | Where-Object Name -EQ $LabSwitch
    if ($existing) { throw "The switch '$LabSwitch' already exists; remove it first." }
}

if ($PSCmdlet.ShouldProcess($LabSwitch, 'Create internal switch')) {
    New-VMSwitch -Name $LabSwitch -SwitchType Internal | Out-Null
}

if ($PSCmdlet.ShouldProcess($HostAdapter, 'Unbind IPv4 and IPv6 on the host')) {
    foreach ($binding in $IpBindings) {
        Disable-NetAdapterBinding -Name $HostAdapter -ComponentID $binding
    }
    $bound = @(Get-NetAdapterBinding -Name $HostAdapter -ComponentID $IpBindings | Where-Object Enabled)
    if ($bound) { throw "Still bound on '$HostAdapter': $($bound.ComponentID -join ', ')" }
}

foreach ($machine in $Machines) {
    $name = $machine.Name
    $disk = Join-Path $VmRoot "$name/$name.vhdx"
    $plan = 'Create generation 2 VM ({0} GB memory, {1} vCPU, {2} GB disk {3}, ISO {4})' -f
        ($machine.Memory / 1GB), $machine.Processors, ($machine.Disk / 1GB), $disk, $machine.Iso
    if ($PSCmdlet.ShouldProcess($name, $plan)) {
        New-VM -Name $name -Generation 2 -MemoryStartupBytes $machine.Memory -Path $VmRoot `
            -NewVHDPath $disk -NewVHDSizeBytes $machine.Disk -SwitchName $LabSwitch | Out-Null
        Set-VM -Name $name -StaticMemory -ProcessorCount $machine.Processors -AutomaticCheckpointsEnabled $false
        $dvd = Add-VMDvdDrive -VMName $name -Path $machine.Iso -Passthru
        Set-VMFirmware -VMName $name -SecureBootTemplate $machine.SecureBoot -FirstBootDevice $dvd
    }

    # This service writes the host's computer name into the guest's registry.
    if ($PSCmdlet.ShouldProcess($name, "Disable the 'Key-Value Pair Exchange' integration service")) {
        Disable-VMIntegrationService -VMName $name -Name 'Key-Value Pair Exchange'
    }

    if ($PSCmdlet.ShouldProcess($name, "Name its network adapter '$LabSwitch'")) {
        Get-VMNetworkAdapter -VMName $name | Rename-VMNetworkAdapter -NewName $LabSwitch
    }

    if ($machine.NeedsInternet -and $PSCmdlet.ShouldProcess($name, "Add a 'Setup' adapter on '$SetupSwitch'")) {
        Add-VMNetworkAdapter -VMName $name -SwitchName $SetupSwitch -Name 'Setup'
    }
}
