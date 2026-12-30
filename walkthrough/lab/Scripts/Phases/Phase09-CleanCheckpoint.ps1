[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Empties WEB01's event logs, shuts it down and takes the checkpoint 'Clean'.
#
# Over SSH, not AutomatedLab: its Invoke-LabCommand, Stop-LabVM and Start-LabVM
# all log on over WinRM, so using one after the logs are cleared would write
# this computer's name into them again, and into the checkpoint. Once that is
# taken, Windows Firewall keeps this computer from logging on by accident.
$web01 = Get-TriageLabMachine -Config $Context.Config -Name 'WEB01'
if ((Get-VMIntegrationService -VMName 'WEB01' -Name 'Key-Value Pair Exchange').Enabled) {
    throw "WEB01's Key-Value Pair Exchange is on. Run Phase07-Verify."
}
Remove-LabPSSession -ComputerName $Context.ComputerName

$arguments = Get-TriageLabSshArgument -Config $Context.Config -Machine $web01 -KeyDirectory $Context.KeyDirectory
$answer = Invoke-TriageLabSsh -Argument $arguments -Command 'pwsh -NoProfile -ExecutionPolicy Bypass -File C:\LabSetup\Clear-Web01.ps1'
if ($answer.ExitCode -ne 0) { throw "Clear-Web01.ps1 failed: $($answer.StdErr) $($answer.StdOut)" }
Write-TriageLabLog $answer.StdOut
Wait-TriageLabCondition -Description 'WEB01 to shut down' -Condition { (Get-VM -Name 'WEB01').State -eq 'Off' }

# The old checkpoint goes only once the new one exists.
$old = Get-VMSnapshot -VMName 'WEB01' | Where-Object Name -EQ 'Clean'
if ($old) { $old | Rename-VMSnapshot -NewName 'Clean-previous' }
try {
    Checkpoint-VM -Name 'WEB01' -SnapshotName 'Clean'
}
catch {
    if ($old) { Get-VMSnapshot -VMName 'WEB01' -Name 'Clean-previous' | Rename-VMSnapshot -NewName 'Clean' }
    throw
}
Get-VMSnapshot -VMName 'WEB01' | Where-Object Name -EQ 'Clean-previous' | Remove-VMSnapshot
Disable-TriageLabHostAccess -Config $Context.Config
Write-TriageLabLog "Took the checkpoint 'Clean'. Start WEB01 with Reset-TriageLab.ps1, and from now on reach it over SSH only."
