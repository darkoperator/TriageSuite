<#
.SYNOPSIS
Checks that WEB01 has not recorded one of the host's MAC addresses as a gateway.

.DESCRIPTION
Run on the host, after setup and before staging. Windows keeps the gateway MAC
address of every network it has joined in its registry, which ends up in the
capture. Reads those records from WEB01 over PowerShell Direct and compares them
here, so the host's identifiers never enter the VM. Fails if one matches, and
does not print the address.

.PARAMETER ForbidFile
The file Get-HostIdentifiers.ps1 wrote.

.EXAMPLE
./Test-Web01NetworkList.ps1 -ForbidFile $env:LOCALAPPDATA\TriageLab\before.txt -Credential Administrator
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ForbidFile,
    [Parameter(Mandatory)] [pscredential] [System.Management.Automation.Credential()] $Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$hostMacs = @(Get-Content -LiteralPath $ForbidFile |
        ForEach-Object { $_.Trim() -replace '[-:]', '' } |
        Where-Object { $_ -match '^[0-9A-F]{12}$' })
if (-not $hostMacs) { throw 'The forbid file has no MAC address, so there is nothing to compare.' }

$gatewayMacs = @(Invoke-Command -VMName 'WEB01' -Credential $Credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures' -Recurse |
            ForEach-Object {
                $mac = $_.GetValue('DefaultGatewayMac')
                if ($mac) { [BitConverter]::ToString($mac) }
            }
    })

$matching = @($gatewayMacs | Where-Object { ($_ -replace '-', '') -in $hostMacs })
if ($matching) {
    throw "WEB01 has recorded a MAC address of the host as a gateway ($($matching.Count) of $($gatewayMacs.Count) records). Build WEB01 again."
}
Write-Output "WEB01 has recorded $($gatewayMacs.Count) gateways, none of them the host."
