[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Checks what the earlier phases set, and that WEB01 does not know its host. Changes nothing.
$config = $Context.Config
$address = (Get-TriageLabMachine -Config $config -Name 'WEB01').IpAddress
$key = (Get-TriageLabMachine -Config $config -Name 'WEB01').Key

$state = Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'Read the state' -PassThru -NoDisplay `
    -ArgumentList $config.Story.SiteHost, $config.SshAccount, $address -ScriptBlock {
    param($SiteHost, $SshAccount, $Address)
    function Get-Value($Path, $Name) { "$((Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name)" }
    $policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $control = 'HKLM:\SYSTEM\CurrentControlSet\Control'
    $kvp = Get-Service -Name vmickvpexchange
    $sshd = Get-Service -Name sshd
    $defender = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    $iis = [xml] (Get-Content "$env:SystemRoot\System32\inetsrv\config\applicationHost.config" -Raw)
    $index = (Get-NetIPAddress -IPAddress $Address).InterfaceIndex
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name })
    $audit = foreach ($guid in '0CCE9215', '0CCE922B', '0CCE9227') {
        (auditpol.exe /get "/subcategory:{$guid-69AE-11D9-BED3-505054503030}" /r | Where-Object { $_ } | ConvertFrom-Csv).'Inclusion Setting'
    }
    @{
        KvpKey        = "$(Test-Path 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters')"
        KvpService    = "$($kvp.Status)/$($kvp.StartType)"
        AutoLogon     = Get-Value 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
        TimeZone      = (Get-TimeZone).Id
        Firewall      = (@(Get-NetFirewallProfile | ForEach-Object { "$($_.Enabled)" } | Sort-Object -Unique) -join ',')
        Lockout       = "$(net.exe accounts | Select-String 'Lockout threshold')" -replace '^.*:\s*'
        LogFields     = $iis.configuration.'system.applicationHost'.sites.siteDefaults.logFile.logExtFileFlags
        DnsServer     = (@((Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4).ServerAddresses) -join ',')
        DnsSuffix     = Get-Value 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'NV Domain'
        RdpDenied     = Get-Value "$control\Terminal Server" 'fDenyTSConnections'
        Site          = "$((Invoke-WebRequest -Uri "http://$SiteHost/" -UseBasicParsing).StatusCode)"
        Webshell      = "$((Invoke-WebRequest -Uri "http://$SiteHost/uploads/help.aspx" -UseBasicParsing).StatusCode)"
        StageScript   = "$(Test-Path 'C:\LabStage\Stage-Web01Local.ps1')"
        Admins        = $admins
        TokenFilter   = Get-Value $policies 'LocalAccountTokenFilterPolicy'
        CommandLine   = Get-Value "$policies\Audit" 'ProcessCreationIncludeCmdLine_Enabled'
        Audit         = (@($audit | Sort-Object -Unique) -join ',')
        TaskLog       = "$((Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational').IsEnabled)"
        Prefetch      = Get-Value "$control\Session Manager\Memory Management\PrefetchParameters" 'EnablePrefetcher'
        SysMain       = "$((Get-Service -Name SysMain).Status)"
        Sshd          = "$($sshd.Status)/$($sshd.StartType)"
        SshdSettings  = (& "$env:SystemRoot\System32\OpenSSH\sshd.exe" -T 2>&1 | Out-String)
        KeyFiles      = (@(Get-ChildItem 'C:\ProgramData\ssh' -Recurse -Filter '*authorized_keys').FullName -join ',')
        AuthorizedKey = "$(Get-Content "C:\ProgramData\ssh\users\$SshAccount\authorized_keys" -Raw)".Trim()
        Defender      = "$($defender.Status)"
        Exclusions    = if ($defender -and $defender.Status -eq 'Running') { (@((Get-MpPreference).ExclusionPath | Sort-Object) -join ',') } else { 'Defender is off' }
    }
}

$hostKvp = (Get-VMIntegrationService -VMName 'WEB01' -Name 'Key-Value Pair Exchange').Enabled
function Test-Value($Check, $Expected, $Actual) {
    [pscustomobject]@{ Check = $Check; Expected = $Expected; Actual = $Actual; Pass = $Expected -eq $Actual }
}
$checks = @(
    Test-Value 'Key-Value Pair Exchange on the host' 'False' "$hostKvp"
    Test-Value 'Key-Value Pair Exchange in WEB01' 'Stopped/Disabled' $state.KvpService
    Test-Value 'Registry key with the host name exists' 'False' $state.KvpKey
    Test-Value 'Automatic logon' '0' $state.AutoLogon
    Test-Value 'Time zone' $config.TimeZone $state.TimeZone
    Test-Value 'Firewall' 'True' $state.Firewall
    Test-Value 'DNS server' $config.Network.Gateway $state.DnsServer
    Test-Value 'DNS suffix' $config.Story.SiteHost $state.DnsSuffix
    Test-Value 'Remote Desktop denied' '0' $state.RdpDenied
    Test-Value 'Lockout threshold' 'Never' $state.Lockout
    # Sorted, because IIS writes the names in its own order.
    Test-Value 'IIS log fields' (($config.IisLogFields -split ',' | Sort-Object) -join ',') (("$($state.LogFields)" -split ',\s*' | Sort-Object) -join ',')
    Test-Value 'Site' '200' $state.Site
    Test-Value 'help.aspx' '200' $state.Webshell
    Test-Value 'Stage-Web01Local.ps1 is there' 'True' $state.StageScript
    Test-Value 'LocalAccountTokenFilterPolicy' '1' $state.TokenFilter
    Test-Value 'Command line in event 4688' '1' $state.CommandLine
    Test-Value 'Audit policy' 'Success and Failure' $state.Audit
    Test-Value 'Task Scheduler event log' 'True' $state.TaskLog
    Test-Value 'Prefetch' '3' $state.Prefetch
    Test-Value 'SysMain' 'Running' $state.SysMain
    Test-Value 'sshd' 'Running/Automatic' $state.Sshd
    Test-Value 'sshd settings that differ' '' (@(Get-TriageLabSshdDrift -EffectiveConfig $state.SshdSettings) -join '; ')
    Test-Value 'Key files' "C:\ProgramData\ssh\users\$($config.SshAccount)\authorized_keys" $state.KeyFiles
    Test-Value 'Authorized key' (Get-TriageLabPublicKey -Path (Join-Path $Context.KeyDirectory "$key.pub") -Comment $key) $state.AuthorizedKey
    foreach ($account in $config.SshAccount, $config.Story.WebAdminAccount, $config.Story.SprayedAccount) {
        Test-Value "$account is an administrator" 'True' "$("WEB01\$account" -in $state.Admins)"
    }
    Test-Value 'Defender' 'Running' $state.Defender
    Test-Value 'Defender exclusions' 'C:\LabStage,C:\Users\Public' $state.Exclusions
)

$checks | Format-Table -AutoSize -Wrap | Out-Host
$failed = @($checks | Where-Object { -not $_.Pass })
if ($failed) {
    $details = $failed | ForEach-Object { "$($_.Check): expected '$($_.Expected)', got '$($_.Actual)'" }
    throw "$($failed.Count) of $($checks.Count) checks failed:`n  $($details -join "`n  ")"
}
Write-TriageLabLog "$($checks.Count) checks passed"
