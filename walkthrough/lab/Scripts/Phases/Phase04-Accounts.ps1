[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$config = $Context.Config
$accounts = @(
    @{ Name = $config.SshAccount; Secret = $Context.Secret.SshAccount }
    @{ Name = $config.Story.WebAdminAccount; Secret = $Context.Secret.WebAdminAccount }
    @{ Name = $config.Story.SprayedAccount; Secret = $config.Story.SprayedPassword }
)
# Weak on purpose: the staged story needs it. Never use this on a real server.
Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'Accounts' -NoDisplay -ArgumentList (, $accounts) -ScriptBlock {
    param([object[]] $Accounts)
    $ErrorActionPreference = 'Stop'
    foreach ($account in $Accounts) {
        $password = [Net.NetworkCredential]::new('', $account.Secret).SecurePassword
        if (Get-LocalUser | Where-Object Name -EQ $account.Name) {
            Set-LocalUser -Name $account.Name -Password $password -PasswordNeverExpires $true
        }
        else {
            New-LocalUser -Name $account.Name -Password $password -PasswordNeverExpires | Out-Null
        }
        if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object Name -EQ "$env:COMPUTERNAME\$($account.Name)")) {
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $account.Name
        }
    }

    # No lockout, so 40 failed logons do not block the successful one.
    net.exe accounts /lockoutthreshold:0 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net accounts failed with exit code $LASTEXITCODE" }

    # Without this, a local administrator's network logon gets a filtered token.
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
        -Name 'LocalAccountTokenFilterPolicy' -Value 1 -Type DWord
}
