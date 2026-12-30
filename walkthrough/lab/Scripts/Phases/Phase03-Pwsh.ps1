[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# PowerShell 7 is the default shell of SSH sessions (Phase05).
$present = Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'Look for PowerShell 7' -PassThru -NoDisplay -ScriptBlock {
    Test-Path 'C:\Program Files\PowerShell\7\pwsh.exe'
}
if (-not $present) {
    $msi = Join-Path $Context.Config.LabSources "SoftwarePackages/$($Context.Config.PwshMsi)"
    Install-LabSoftwarePackage -ComputerName $Context.ComputerName -Path $msi -CommandLine '/quiet /norestart ADD_PATH=1 REGISTER_MANIFEST=1'
}
