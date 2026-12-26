<#
.SYNOPSIS
Ordinary activity on WEB01 around the staged attack. Runs inside the VM.

.DESCRIPTION
Run at WEB01's console as Administrator, just before atk01/stage.sh. Copies
WEB01's own whoami.exe to C:\LabStage, where ATK01 picks it up to use as its
harmless "tool", then browses the site from WEB01 itself, restarts a service and
logs on as webadmin, over and over, so the attack does not stand alone in the
logs.

.PARAMETER Minutes
How long to keep going. Must outlast stage.sh.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [securestring] $WebAdminPassword,
    [ValidateRange(1, 240)] [int] $Minutes = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$StageDir = 'C:\LabStage'
$Pages = '/', '/products.html', '/about.html', '/contact.html', '/css/site.css'
$Browser = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'

if (-not $WhatIfPreference -and $env:COMPUTERNAME -ne 'WEB01') {
    throw 'This runs inside WEB01, never on the host.'
}

# Restarted before the attack only: stage.sh needs the site up.
if ($PSCmdlet.ShouldProcess('W3SVC', 'Restart service')) {
    Restart-Service -Name W3SVC
}

if ($PSCmdlet.ShouldProcess("$StageDir\whoami.exe", "Copy WEB01's own whoami.exe")) {
    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
    Copy-Item -LiteralPath "$env:SystemRoot\System32\whoami.exe" -Destination $StageDir
    Write-Output 'The binary copy is ready: start stage.sh on ATK01 now.'
}

if ($PSCmdlet.ShouldProcess('WEB01', "Browse the site, restart the print spooler and log on as webadmin for $Minutes minutes")) {
    $webadmin = [pscredential]::new('WEB01\webadmin', $WebAdminPassword)
    $end = (Get-Date).AddMinutes($Minutes)
    for ($round = 0; (Get-Date) -lt $end; $round++) {
        foreach ($page in $Pages) {
            try {
                Invoke-WebRequest -Uri "http://acme.local$page" -UserAgent $Browser -UseBasicParsing -TimeoutSec 30 | Out-Null
            }
            catch {
                Write-Warning "GET $page failed, going on: $($_.Exception.Message)"
            }
            Start-Sleep -Seconds (Get-Random -Minimum 2 -Maximum 12)
        }
        if ($round % 4 -eq 1) {
            Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c', 'exit' `
                -Credential $webadmin -WorkingDirectory "$env:SystemRoot\System32"
        }
        if ($round % 8 -eq 2) { Restart-Service -Name Spooler }
    }
}
