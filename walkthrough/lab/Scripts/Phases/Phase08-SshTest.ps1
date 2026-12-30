[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$config = $Context.Config
$machines = @('WEB01')
# ATK01 is built by hand, perhaps later.
$atk01 = Get-TriageLabMachine -Config $config -Name 'ATK01'
if (Test-Connection -TargetName $atk01.IpAddress -TcpPort 22 -TimeoutSeconds 3 -Quiet) { $machines += 'ATK01' }
else { Write-Warning 'ATK01 does not answer on port 22, so it is not checked. Run Test-TriageLabSsh.ps1 once it is set up.' }

# In its own process, because it exits.
& pwsh -NoProfile -File (Join-Path $Context.LabRoot 'Test-TriageLabSsh.ps1') -Machine ($machines -join ',') `
    -KeyDirectory $Context.KeyDirectory -ConfigPath $Context.ConfigPath
if ($LASTEXITCODE -ne 0) { throw 'The SSH test failed; see the table above.' }
