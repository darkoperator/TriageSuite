[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$config = $Context.Config
$settings = @{
    Address   = (Get-TriageLabMachine -Config $config -Name 'WEB01').IpAddress
    DnsServer = $config.Network.Gateway
    DnsSuffix = $config.Story.SiteHost
    Network   = $config.Network.AddressSpace
}
Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'System settings' -NoDisplay -ArgumentList $settings -ScriptBlock {
    param($Settings)
    $ErrorActionPreference = 'Stop'

    # --- Key-Value Pair Exchange: the service that writes the Hyper-V host's name here ---
    # Off on the host's side since before the first start; off here too.
    Stop-Service -Name vmickvpexchange -Force
    Set-Service -Name vmickvpexchange -StartupType Disabled
    $parameters = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
    if (Test-Path $parameters) { Remove-Item $parameters -Recurse -Force }

    # --- What AutomatedLab leaves on: automatic logon of its account, and BgInfo ---
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogon -Name AutoAdminLogon -Value '0'
    Remove-ItemProperty -Path $winlogon -Name DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name BgInfo -ErrorAction SilentlyContinue

    # --- Network ---
    $index = (Get-NetIPAddress -IPAddress $Settings.Address).InterfaceIndex
    Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $Settings.DnsServer
    $tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    Set-ItemProperty -Path $tcpip -Name 'Domain' -Value $Settings.DnsSuffix
    Set-ItemProperty -Path $tcpip -Name 'NV Domain' -Value $Settings.DnsSuffix

    # AutomatedLab turns the firewall off. The WinRM rule first, or the phases lose WEB01.
    Enable-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*'
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
    foreach ($rule in @{ Name = 'Lab RDP'; Port = 3389 }, @{ Name = 'Lab SMB'; Port = 445 }) {
        Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -Name $rule.Name -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol TCP `
            -LocalPort $rule.Port -RemoteAddress $Settings.Network | Out-Null
    }
    # SMB, RDP and WinRM from the lab network only, which is IPv4, so they are closed
    # over IPv6. By port, because Windows has rules of its own for them, and
    # AutomatedLab turns on the ones for Remote Desktop, open to any address.
    Get-NetFirewallPortFilter -Protocol TCP | Where-Object { $_.LocalPort -in '445', '3389', '5985', '5986' } |
        Get-NetFirewallRule | Where-Object Direction -EQ 'Inbound' | Set-NetFirewallRule -RemoteAddress $Settings.Network
    Set-NetFirewallProfile -All -Enabled True

    # --- Prefetch, which Windows Server leaves off; from the next start ---
    $prefetch = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    Set-ItemProperty -Path $prefetch -Name 'EnablePrefetcher' -Value 3 -Type DWord
    Set-Service -Name SysMain -StartupType Automatic
    Start-Service -Name SysMain
    Enable-MMAgent -ApplicationLaunchPrefetching

    # --- Defender stays, but leaves the story's harmless tool alone ---
    $defender = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if ($defender -and $defender.Status -eq 'Running') {
        Add-MpPreference -ExclusionPath 'C:\LabStage', 'C:\Users\Public'
    }
}
