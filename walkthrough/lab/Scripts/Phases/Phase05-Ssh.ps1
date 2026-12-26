[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$config = $Context.Config
$key = (Get-TriageLabMachine -Config $config -Name 'WEB01').Key
$publicKey = Get-TriageLabPublicKey -Path (Join-Path $Context.KeyDirectory "$key.pub") -Comment $key

Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'Key-only SSH' -NoDisplay `
    -ArgumentList $config.SshAccount, $publicKey, (Get-TriageLabSshdConfig) -ScriptBlock {
    param($Account, $PublicKey, $SshdConfig)
    $ErrorActionPreference = 'Stop'
    $root = 'C:\ProgramData\ssh'
    $pwsh = 'C:\Program Files\PowerShell\7\pwsh.exe'
    if (-not (Test-Path $pwsh)) { throw 'PowerShell 7 is missing: run Phase03-Pwsh first.' }

    # Windows Server 2025 has the service in the box. Its first start writes the host keys.
    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    for ($wait = 0; -not (Test-Path "$root\ssh_host_ed25519_key"); $wait++) {
        if ($wait -ge 30) { throw 'sshd wrote no host keys within a minute.' }
        Start-Sleep -Seconds 2
    }

    if (-not (Test-Path 'HKLM:\SOFTWARE\OpenSSH')) { New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' | Out-Null }
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $pwsh

    # sshd ignores a key file that anyone but administrators and SYSTEM can write.
    if (Test-Path "$root\users") { Remove-Item "$root\users" -Recurse -Force }
    New-Item -ItemType Directory -Path "$root\users\$Account" -Force | Out-Null
    [IO.File]::WriteAllText("$root\users\$Account\authorized_keys", "$PublicKey`n")
    icacls.exe "$root\users" /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
    icacls.exe "$root\users" /setowner '*S-1-5-32-544' /T | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" }
    if (Test-Path "$root\administrators_authorized_keys") { Remove-Item "$root\administrators_authorized_keys" -Force }

    [IO.File]::WriteAllText("$root\sshd_config", "$SshdConfig`r`n")
    Get-NetFirewallRule -Name 'Lab SSH' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name 'Lab SSH' -DisplayName 'Lab SSH' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 | Out-Null
    Restart-Service -Name sshd
}
