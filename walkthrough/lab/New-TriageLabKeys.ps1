#Requires -Version 7.4
<#
.SYNOPSIS
Creates the lab's SSH keys in ~/.ssh/triagelab.

.DESCRIPTION
One key per machine, without a passphrase, since scripts use them unattended.
Existing keys are kept. Nothing is written to the repository.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $KeyDirectory = (Join-Path $HOME '.ssh/triagelab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Config/TriageLab.psd1')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts/Shared/TriageLab.psm1') -Force

$config = Import-TriageLabConfig -Path $ConfigPath
foreach ($name in $config.Machines.Key) {
    $path = Join-Path $KeyDirectory $name
    if (Test-Path -LiteralPath $path) {
        Write-Output "Kept the key $name"
        continue
    }
    if ($PSCmdlet.ShouldProcess($name, 'Create SSH key')) {
        New-Item -ItemType Directory -Path $KeyDirectory -Force | Out-Null
        # -C: the default comment is user@host, and the public key goes to the VMs.
        & ssh-keygen -q -t ed25519 -N '' -C $name -f $path
        if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed for $name (exit code $LASTEXITCODE)" }
        & icacls $path /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed for $name (exit code $LASTEXITCODE)" }
        Write-Output "Created the key $name"
    }
}
