<#
.SYNOPSIS
Writes this computer's identifiers to a forbid file for scan-identifiers.mjs.

.DESCRIPTION
Collects the computer name, the user name, the user's SID and profile path, and
the MAC address of every network adapter. The values go only to the file, never
to the screen, and the file must be outside any git repository.

.PARAMETER OutFile
Where to write. Defaults to %LOCALAPPDATA%\TriageLab\forbidden.txt.
#>
[CmdletBinding()]
param(
    [string] $OutFile = (Join-Path $env:LOCALAPPDATA 'TriageLab\forbidden.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
$folder = Split-Path -Parent $path
for ($parent = $folder; $parent; $parent = Split-Path -Parent $parent) {
    if (Test-Path -LiteralPath (Join-Path $parent '.git')) {
        throw 'The output file is inside a git repository. Choose a place outside it.'
    }
}

$adapters = Get-NetAdapter -IncludeHidden
$macs = @($adapters.MacAddress) + @($adapters.PermanentAddress) |
    Where-Object { $_ } |
    ForEach-Object { ($_ -replace '[-:]', '') -replace '(..)(?=.)', '$1-' } |
    Where-Object { $_ -match '^([0-9A-F]{2}-){5}[0-9A-F]{2}$' -and $_ -notin '00-00-00-00-00-00', 'FF-FF-FF-FF-FF-FF' }

$identifiers = @(
    $env:COMPUTERNAME
    [Net.Dns]::GetHostName()
    [Environment]::UserName
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $env:USERPROFILE
    $macs
) | Where-Object { $_ } | Sort-Object -Unique

New-Item -ItemType Directory -Path $folder -Force | Out-Null
# Not Set-Content -Encoding utf8, which adds a byte order mark in Windows PowerShell.
[IO.File]::WriteAllLines($path, [string[]] $identifiers)
Write-Output "Wrote $(@($identifiers).Count) identifiers. Keep the file out of the repository."
