<#
.SYNOPSIS
Turns a fresh Windows Server VM into WEB01. Runs inside the VM.

.DESCRIPTION
Run from the host over PowerShell Direct; README.md has the commands. Restart
the VM afterwards, for the computer name and Prefetch to take effect.

The account settings are deliberately weak (no lockout, remote administration
by local accounts): the staged story needs them. Never use this on a real server.

.PARAMETER LabMacAddress
MAC address of the VM's TriageLab adapter, which gets the static address.

.PARAMETER SiteSource
Folder in the VM holding a copy of walkthrough/lab/site.

.PARAMETER FeatureSource
Where to install IIS from if Windows's own component store lacks the files:
sources\sxs on the installer ISO, which stays in the VM's DVD drive.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $LabMacAddress,
    [Parameter(Mandatory)] [securestring] $SvcBackupPassword,
    [Parameter(Mandatory)] [securestring] $WebAdminPassword,
    [string] $SiteSource = 'C:\LabSetup\site',
    [string] $FeatureSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ComputerName = 'WEB01'
$DnsSuffix = 'acme.local'
$Address = '203.0.113.10'
$LabNetwork = '203.0.113.0/24'
$WebRoot = 'C:\inetpub\wwwroot'
$ToolFolders = 'C:\LabStage', 'C:\Users\Public'

function Assert-ExitCode([string] $Command) {
    if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE" }
}

if (-not $WhatIfPreference) {
    if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') {
        throw 'This is not a Hyper-V VM. Setup-Web01.ps1 runs inside WEB01, never on the host.'
    }
    if (-not (Test-Path -LiteralPath $SiteSource -PathType Container)) { throw "Site content not found: $SiteSource" }
}

# --- Name and network ---
if ($env:COMPUTERNAME -ne $ComputerName -and $PSCmdlet.ShouldProcess($ComputerName, 'Rename this computer')) {
    Rename-Computer -NewName $ComputerName -Force
}

if ($PSCmdlet.ShouldProcess($DnsSuffix, 'Set the primary DNS suffix')) {
    $tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    Set-ItemProperty -Path $tcpip -Name 'Domain' -Value $DnsSuffix
    Set-ItemProperty -Path $tcpip -Name 'NV Domain' -Value $DnsSuffix
}

if ($PSCmdlet.ShouldProcess("adapter $LabMacAddress", "Set the static address $Address/24, with no gateway")) {
    $mac = $LabMacAddress -replace '[-:]', ''
    $adapter = @(Get-NetAdapter | Where-Object { ($_.MacAddress -replace '-', '') -eq $mac })
    if ($adapter.Count -ne 1) { throw "No adapter has the MAC address $LabMacAddress" }
    $index = $adapter[0].ifIndex
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false
    New-NetIPAddress -InterfaceIndex $index -IPAddress $Address -PrefixLength 24 | Out-Null
}

# --- What the evidence must record ---
if ($PSCmdlet.ShouldProcess('Logon, Process Creation and Other Object Access Events', 'Audit success and failure')) {
    # GUIDs, because auditpol takes subcategory names only in the display language.
    $subcategories = @(
        '{0CCE9215-69AE-11D9-BED3-505054503030}' # Logon: 4624, 4625
        '{0CCE922B-69AE-11D9-BED3-505054503030}' # Process Creation: 4688
        '{0CCE9227-69AE-11D9-BED3-505054503030}' # Other Object Access Events: 4698, scheduled task created
    )
    foreach ($subcategory in $subcategories) {
        auditpol.exe /set "/subcategory:$subcategory" /success:enable /failure:enable | Out-Null
        Assert-ExitCode 'auditpol'
    }
}

if ($PSCmdlet.ShouldProcess('event 4688', 'Record the command line')) {
    $audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    if (-not (Test-Path $audit)) { New-Item -Path $audit -Force | Out-Null }
    Set-ItemProperty -Path $audit -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord
}

if ($PSCmdlet.ShouldProcess('Microsoft-Windows-TaskScheduler/Operational', 'Enable the event log')) {
    wevtutil.exe set-log 'Microsoft-Windows-TaskScheduler/Operational' /enabled:true
    Assert-ExitCode 'wevtutil'
}

if ($PSCmdlet.ShouldProcess('Prefetch', 'Enable application launch prefetching, which Windows Server leaves off')) {
    $prefetch = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    Set-ItemProperty -Path $prefetch -Name 'EnablePrefetcher' -Value 3 -Type DWord
    Set-Service -Name SysMain -StartupType Automatic
    Start-Service -Name SysMain
    Enable-MMAgent -ApplicationLaunchPrefetching
}

# --- Web server ---
# Before the accounts and firewall rules, which can be created only once: if this
# fails for lack of a source, the script can simply be run again.
if ($PSCmdlet.ShouldProcess('IIS', 'Install with ASP.NET')) {
    $source = if ($FeatureSource) { @{ Source = $FeatureSource } } else { @{} }
    Install-WindowsFeature -Name Web-Server, Web-Asp-Net45 @source | Out-Null
}

if ($PSCmdlet.ShouldProcess('IIS', 'Log every W3C field')) {
    Import-Module WebAdministration
    $logFile = @{
        PSPath = 'MACHINE/WEBROOT/APPHOST'
        Filter = 'system.applicationHost/sites/siteDefaults/logFile'
    }
    $fields = 'Date,Time,ClientIP,UserName,SiteName,ComputerName,ServerIP,Method,UriStem,UriQuery,HttpStatus,' +
        'Win32Status,BytesSent,BytesRecv,TimeTaken,ServerPort,UserAgent,Cookie,Referer,ProtocolVersion,Host,HttpSubStatus'
    Set-WebConfigurationProperty @logFile -Name 'logFormat' -Value 'W3C'
    Set-WebConfigurationProperty @logFile -Name 'logExtFileFlags' -Value $fields
}

if ($PSCmdlet.ShouldProcess($WebRoot, "Install the site from $SiteSource")) {
    Copy-Item -Path (Join-Path $SiteSource '*') -Destination $WebRoot -Recurse -Force
}

# --- Accounts ---
$accounts = @(
    @{ Name = 'svc_backup'; Password = $SvcBackupPassword }
    @{ Name = 'webadmin'; Password = $WebAdminPassword }
)
foreach ($account in $accounts) {
    if ($PSCmdlet.ShouldProcess($account.Name, 'Create local administrator')) {
        New-LocalUser -Name $account.Name -Password $account.Password -PasswordNeverExpires | Out-Null
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $account.Name
    }
}

if ($PSCmdlet.ShouldProcess('local accounts', 'Turn off lockout, so 40 failed logons do not block the successful one')) {
    net.exe accounts /lockoutthreshold:0 | Out-Null
    Assert-ExitCode 'net accounts'
}

if ($PSCmdlet.ShouldProcess('local accounts', 'Allow remote administration over SMB')) {
    # Without this, a local administrator's network logon gets a filtered token.
    $policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Set-ItemProperty -Path $policies -Name 'LocalAccountTokenFilterPolicy' -Value 1 -Type DWord
}

# --- The staged tool ---
if ($PSCmdlet.ShouldProcess($ToolFolders -join ', ', 'Exclude from Microsoft Defender, if it is installed')) {
    if (Get-Command -Name Add-MpPreference -ErrorAction SilentlyContinue) {
        Add-MpPreference -ExclusionPath $ToolFolders
    }
}

# --- Remote access from the lab network ---
if ($PSCmdlet.ShouldProcess($LabNetwork, 'Allow RDP and SMB')) {
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
    foreach ($rule in @{ Name = 'Lab RDP'; Port = 3389 }, @{ Name = 'Lab SMB'; Port = 445 }) {
        New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol TCP `
            -LocalPort $rule.Port -RemoteAddress $LabNetwork | Out-Null
    }
}

if (-not $WhatIfPreference) { Write-Output 'WEB01 is set up. Restart it before going on.' }
