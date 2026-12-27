#Requires -Version 7.4
<#
.SYNOPSIS
Builds WEB01 with AutomatedLab and runs the lab's setup phases.

.DESCRIPTION
Adapted from AgentLab's Install-AgentLab.ps1. Creates the VM, turns off its
Key-Value Pair Exchange before it first starts, then runs the scripts in
Scripts/Phases in order. The last phase takes the checkpoint 'Clean' and leaves
WEB01 off: start it with Reset-TriageLab.ps1.

The phases reach WEB01 over WinRM, which writes this computer's name into its
event logs. Only the last phase removes that, so end every run with it. It also puts back
the firewall rules that keep this computer out of WEB01, which this script lifts.

.PARAMETER PhaseOnly
Run only these phases, on a WEB01 that exists. Each is safe to run again.

.EXAMPLE
./Install-TriageLab.ps1 -WhatIf

.EXAMPLE
./Install-TriageLab.ps1 -PhaseOnly Phase05-Ssh, Phase07-Verify, Phase09-CleanCheckpoint
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]] $PhaseOnly = @(),
    [string[]] $SkipPhases = @(),
    [string] $KeyDirectory = (Join-Path $HOME '.ssh/triagelab'),
    # The passwords go to a file next to it, ending in .local.psd1.
    [ValidatePattern('\.psd1$', ErrorMessage = 'The config file must end in .psd1: {0}')]
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Config/TriageLab.psd1')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts/Shared/TriageLab.psm1') -Force

$config = Import-TriageLabConfig -Path $ConfigPath
$web01 = Get-TriageLabMachine -Config $config -Name 'WEB01'
$network = $config.Network
$phases = @(Select-TriageLabPhase -Available $config.PhaseScripts -Only $PhaseOnly -Skip $SkipPhases)
$deploy = -not $PhaseOnly

# A -WhatIf run only prints the plan, so it needs neither Hyper-V nor the files.
if ($WhatIfPreference) {
    $PSCmdlet.ShouldProcess('this computer', "Remove the firewall rules that block WinRM to WEB01, until the last phase") | Out-Null
    if ($deploy) {
        $plan = 'Create VM ({0} GB memory, {1} vCPU, {2}, {3}, switch {4}) in {5}, turn off Key-Value Pair Exchange, start it' -f
            $web01.MemoryGB, $web01.Processors, $web01.OperatingSystem, $web01.IpAddress, $network.SwitchName, $config.LabVmPath
        $PSCmdlet.ShouldProcess('WEB01', $plan) | Out-Null
    }
    $phases | ForEach-Object { $PSCmdlet.ShouldProcess('WEB01', "Run $_") | Out-Null }
    return
}

Assert-TriageLabAdministrator
$needed = @($config.Machines.Key | ForEach-Object { Join-Path $KeyDirectory $_; Join-Path $KeyDirectory "$_.pub" }) +
    (Join-Path $config.LabSources "SoftwarePackages/$($config.PwshMsi)")
$missing = @($needed | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
if ($missing) { throw "Missing (New-TriageLabKeys.ps1 makes the keys):`n  $($missing -join "`n  ")" }

$secretPath = $ConfigPath -replace '\.psd1$', '.local.psd1'
Initialize-TriageLabSecret -Path $secretPath
$secret = Import-TriageLabSecret -Path $secretPath

function Initialize-HostAdapter {
    # The switch exists already, with pfSense on it, so AutomatedLab does not set up the host's adapter.
    if (-not (Get-VMSwitch | Where-Object Name -EQ $network.SwitchName)) {
        throw "Hyper-V has no switch '$($network.SwitchName)'. It must exist, with pfSense at $($network.Gateway)."
    }
    $adapter = "vEthernet ($($network.SwitchName))"
    $prefix = $network.HostAdapterIP -replace '\d+$'
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress.StartsWith($prefix) })
    $elsewhere = @($addresses | Where-Object InterfaceAlias -NE $adapter)
    if ($elsewhere) {
        # Windows would send the lab's traffic to the wrong adapter.
        throw "Another adapter has an address in $($network.AddressSpace): $($elsewhere.InterfaceAlias -join ', '). Remove it first."
    }
    if (-not (Get-NetAdapter | Where-Object Name -EQ $adapter)) {
        Add-VMNetworkAdapter -ManagementOS -SwitchName $network.SwitchName -Name $network.SwitchName
        Wait-TriageLabCondition -Description "the adapter '$adapter'" -TimeoutSeconds 60 -IntervalSeconds 1 -Condition {
            Get-NetAdapter | Where-Object Name -EQ $adapter
        }
    }
    if (-not ($addresses | Where-Object IPAddress -EQ $network.HostAdapterIP)) {
        New-NetIPAddress -InterfaceAlias $adapter -IPAddress $network.HostAdapterIP -PrefixLength 24 | Out-Null
    }
}

function Install-Web01 {
    New-LabDefinition -Name $config.LabName -VmPath $config.LabVmPath -DefaultVirtualizationEngine HyperV
    Add-LabVirtualNetworkDefinition -Name $network.SwitchName -AddressSpace $network.AddressSpace
    Set-LabInstallationCredential -Username $config.BuildAccount -Password $secret.BuildAccount
    $definition = Get-TriageLabMachineDefinition -Config $config -Machine $web01
    Add-LabMachineDefinition @definition

    # AutomatedLab stops on a validation error with a bare 'break', which would
    # end this script with exit code 0. The one-pass loops catch it.
    do { Install-Lab -NetworkSwitches -BaseImages -VMs } while ($false)
    $vm = Get-VM | Where-Object Name -EQ 'WEB01'
    if (-not $vm) { throw 'AutomatedLab did not create WEB01.' }
    if ($vm.State -ne 'Off') { throw 'AutomatedLab started WEB01 before Key-Value Pair Exchange was off. Remove the lab and look into it.' }

    # Before the first start: this service writes the host's name into the guest's registry.
    Disable-VMIntegrationService -VMName 'WEB01' -Name 'Key-Value Pair Exchange'

    do { Install-Lab -StartRemainingMachines -NoValidation } while ($false)
    if ((Get-VM -Name 'WEB01').State -ne 'Running') { throw 'WEB01 is not running after the installation.' }

    # The new VM has new SSH host keys.
    $knownHosts = Join-Path $KeyDirectory 'known_hosts'
    if (Test-Path -LiteralPath $knownHosts) { & ssh-keygen -R $web01.IpAddress -f $knownHosts 2>&1 | Out-Null }
}

function Copy-LabSetup {
    # On every run, so the phases always use the current files.
    Invoke-LabCommand -ComputerName $web01.Name -ActivityName 'Prepare folders' -NoDisplay -ScriptBlock {
        if (Test-Path C:\LabSetup) { Remove-Item C:\LabSetup -Recurse -Force }
        New-Item -ItemType Directory -Path C:\LabSetup, C:\LabStage -Force | Out-Null
    }
    Copy-LabFileItem -ComputerName $web01.Name -DestinationFolderPath C:\LabSetup -Recurse -Path @(
        Join-Path $PSScriptRoot 'site'
        Join-Path $PSScriptRoot 'Scripts/Web01/Clear-Web01.ps1'
    )
    Copy-LabFileItem -ComputerName $web01.Name -DestinationFolderPath C:\LabStage -Path (Join-Path $PSScriptRoot 'Stage-Web01Local.ps1')
}

# Outside the repository: a transcript begins with this computer's and user's name.
$logDirectory = Join-Path $env:LOCALAPPDATA 'TriageLab/Logs'
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
Start-Transcript -Path (Join-Path $logDirectory ('Install-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))) | Out-Null
try {
    Import-Module AutomatedLab -RequiredVersion $config.AutomatedLabVersion
    $exists = [bool](Get-VM | Where-Object Name -EQ 'WEB01')
    if ($deploy) {
        if ($exists) { throw 'WEB01 exists already. Run phases on it with -PhaseOnly, or remove it with: Remove-Lab -Name TriageLab' }
        if ($PSCmdlet.ShouldProcess('WEB01', 'Create VM')) {
            Enable-TriageLabHostAccess
            Initialize-HostAdapter
            Install-Web01
        }
    }
    else {
        if (-not $exists) { throw 'There is no WEB01 yet. Run without -PhaseOnly.' }
        Enable-TriageLabHostAccess
        Enable-TriageLabInternet
        Import-Lab -Name $config.LabName -NoValidation | Out-Null
    }
    Copy-LabSetup

    $context = @{
        ComputerName = $web01.Name
        Config       = $config
        ConfigPath   = $ConfigPath
        Secret       = $secret
        LabRoot      = $PSScriptRoot
        KeyDirectory = $KeyDirectory
    }
    foreach ($phase in $phases) {
        Write-TriageLabLog "Running $phase"
        & (Join-Path $PSScriptRoot "Scripts/Phases/$phase") -Context $context
    }
    if ('Phase09-CleanCheckpoint.ps1' -notin $phases) {
        Write-Warning "WEB01's event logs now hold this computer's name, and it can still log on there. Run Phase09-CleanCheckpoint, or Reset-TriageLab.ps1 to drop the changes."
    }
}
finally {
    Stop-Transcript | Out-Null
}
