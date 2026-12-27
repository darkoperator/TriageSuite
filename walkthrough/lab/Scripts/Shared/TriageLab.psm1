# Shared by the TriageLab scripts. Adapted from AgentLab's Scripts/Shared modules.
Set-StrictMode -Version Latest
# A module does not inherit this from the script that uses it.
$ErrorActionPreference = 'Stop'

$script:SecretNames = 'BuildAccount', 'SshAccount', 'WebAdminAccount'

# --- General ---

function Write-TriageLabLog {
    param([Parameter(Mandatory)] [string] $Message)
    Write-Information ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Message) -InformationAction Continue
}

function Assert-TriageLabAdministrator {
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell.'
    }
}

function Wait-TriageLabCondition {
    param(
        [Parameter(Mandatory)] [scriptblock] $Condition,
        [Parameter(Mandatory)] [string] $Description,
        [int] $TimeoutSeconds = 600,
        [int] $IntervalSeconds = 5
    )
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw "Timed out after $TimeoutSeconds s waiting for: $Description" }
        Start-Sleep -Seconds $IntervalSeconds
    }
}

function Select-TriageLabPhase {
    # pwsh -File passes 'a,b' as one string, so names are split on commas too.
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [string[]] $Available,
        [string[]] $Only = @(),
        [string[]] $Skip = @()
    )
    $split = { param($names) @($names -split ',' | ForEach-Object { $_.Trim() -replace '\.ps1$' } | Where-Object { $_ }) }
    $onlyNames = & $split $Only
    $skipNames = & $split $Skip
    $known = & $split $Available
    $unknown = @($onlyNames + $skipNames | Where-Object { $_ -notin $known })
    if ($unknown) { throw "Unknown phase: $($unknown -join ', '). There are: $($known -join ', ')" }
    @($Available | Where-Object {
            $name = $_ -replace '\.ps1$'
            (-not $onlyNames -or $name -in $onlyNames) -and $name -notin $skipNames
        })
}

# --- Config and passwords ---

function ConvertTo-AddressNumber([string] $Address) {
    $bytes = [Net.IPAddress]::Parse($Address).GetAddressBytes()
    [Array]::Reverse($bytes)
    [BitConverter]::ToUInt32($bytes, 0)
}

function Test-TriageLabConfig {
    # Returns one string per problem.
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [hashtable] $Config)

    $required = 'LabName', 'LabVmPath', 'LabSources', 'AutomatedLabVersion', 'PwshMsi', 'TimeZone', 'UserLocale',
        'Network', 'BuildAccount', 'SshAccount', 'Story', 'Machines',
        'IisLogFields', 'PhaseScripts'
    $missing = @($required | Where-Object { -not $Config[$_] })
    if ($missing) { return "missing: $($missing -join ', ')" }

    foreach ($group in $Config.Machines | Group-Object { $_.IpAddress } | Where-Object Count -GT 1) {
        "same address $($group.Name) on: $($group.Group.Name -join ', ')"
    }
    foreach ($group in $Config.Machines | Group-Object { $_.Key } | Where-Object Count -GT 1) {
        "same key $($group.Name) for: $($group.Group.Name -join ', ')"
    }
    $first = ConvertTo-AddressNumber $Config.Network.LabIpFirst
    $last = ConvertTo-AddressNumber $Config.Network.LabIpLast
    foreach ($machine in $Config.Machines) {
        $address = ConvertTo-AddressNumber $machine.IpAddress
        if ($address -lt $first -or $address -gt $last) {
            "$($machine.Name)'s address $($machine.IpAddress) is outside $($Config.Network.LabIpFirst)-$($Config.Network.LabIpLast)"
        }
    }
}

function Import-TriageLabConfig {
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Config file not found: $Path" }
    $config = Import-PowerShellDataFile -LiteralPath $Path
    $problems = @(Test-TriageLabConfig -Config $config)
    if ($problems) { throw "Invalid lab config: $($problems -join '; ')" }
    $config
}

function Get-RandomLabPassword {
    # Letters, digits and '-' only: safe in AutomatedLab's XML and easy to type at a console.
    # Without 0, O, 1, l and I, which look alike there.
    [OutputType([string])]
    param()
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'.ToCharArray()
    $lower = 'abcdefghijkmnopqrstuvwxyz'.ToCharArray()
    $digit = '23456789'.ToCharArray()
    # One of each kind, so the complexity rules always hold.
    $characters = @($upper | Get-SecureRandom) + @($lower | Get-SecureRandom) + @($digit | Get-SecureRandom) +
        @(1..12 | ForEach-Object { $upper + $lower + $digit | Get-SecureRandom }) | Get-SecureRandom -Shuffle
    $text = -join $characters
    $text.Substring(0, 7) + '-' + $text.Substring(7)
}

function Initialize-TriageLabSecret {
    param([Parameter(Mandatory)] [string] $Path)

    if (Test-Path -LiteralPath $Path) { return }
    $lines = $script:SecretNames | ForEach-Object { "    $_ = '$(Get-RandomLabPassword)'" }
    Set-Content -LiteralPath $Path -Value (@('# Generated; never commit this file.', '@{') + $lines + '}')
}

function Import-TriageLabSecret {
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Path)

    $secret = Import-PowerShellDataFile -LiteralPath $Path
    $missing = @($script:SecretNames | Where-Object { -not $secret[$_] })
    if ($missing) { throw "The local config has no password for: $($missing -join ', ')" }
    $secret
}

function Get-TriageLabMachine {
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [hashtable] $Config, [Parameter(Mandatory)] [string] $Name)
    $machine = $Config.Machines | Where-Object Name -EQ $Name
    if (-not $machine) { throw "The config has no machine named $Name" }
    $machine
}

function Get-TriageLabMachineDefinition {
    # Parameters for AutomatedLab's Add-LabMachineDefinition. No DNS server:
    # AutomatedLab refuses one outside the lab, so Phase02 sets pfSense.
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [hashtable] $Config, [Parameter(Mandatory)] [hashtable] $Machine)
    @{
        Name            = $Machine.Name
        Network         = $Config.Network.SwitchName
        IpAddress       = $Machine.IpAddress
        Gateway         = $Config.Network.Gateway
        OperatingSystem = $Machine.OperatingSystem
        Processors      = $Machine.Processors
        Memory          = $Machine.MemoryGB * 1GB
        TimeZone        = $Config.TimeZone
        UserLocale      = $Config.UserLocale
    }
}

# --- Host firewall ---

function Get-TriageLabBlockRule {
    # Parameters for New-NetFirewallRule, one rule per port: the usual ways a
    # Windows program on the host logs on to WEB01 and leaves the host's name there.
    # They cover IPv4 only. WEB01's own rules (Phase02) close these ports over IPv6.
    [OutputType([hashtable[]])]
    param([Parameter(Mandatory)] [hashtable] $Config)

    $address = (Get-TriageLabMachine -Config $Config -Name 'WEB01').IpAddress
    $ports = [ordered]@{ SMB = 445; RDP = 3389; WinRM = 5985; 'WinRM-HTTPS' = 5986 }
    foreach ($name in $ports.Keys) {
        @{
            Name          = "TriageLab-Block-$name"
            DisplayName   = "TriageLab: no $name to WEB01"
            Group         = 'TriageLab'
            Direction     = 'Outbound'
            Action        = 'Block'
            Protocol      = 'TCP'
            RemoteAddress = $address
            RemotePort    = $ports[$name]
            Profile       = 'Any'
        }
    }
}

function Disable-TriageLabHostAccess {
    # Blocks SMB, Remote Desktop and WinRM from this computer to WEB01's IPv4 address.
    param([Parameter(Mandatory)] [hashtable] $Config)

    Enable-TriageLabHostAccess
    foreach ($rule in Get-TriageLabBlockRule -Config $Config) { New-NetFirewallRule @rule | Out-Null }
    $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($off) {
        Write-Warning "Windows Firewall is off for: $($off.Name -join ', '). There, nothing stops this computer from logging on to WEB01."
    }
}

function Enable-TriageLabHostAccess {
    # Removes the rules, for the build, which needs WinRM.
    param()
    Get-NetFirewallRule -Group 'TriageLab' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

# --- SSH ---

function Get-TriageLabNetworkAcl {
    # Hyper-V's rules for WEB01's adapter: the lab's subnet only. The longest prefix wins.
    param([Parameter(Mandatory)] [hashtable] $Config)
    @{ RemoteIPAddress = $Config.Network.AddressSpace; Direction = 'Both'; Action = 'Allow' }
    @{ RemoteIPAddress = '0.0.0.0/0'; Direction = 'Both'; Action = 'Deny' }
    @{ RemoteIPAddress = '::/0'; Direction = 'Both'; Action = 'Deny' }
}

function Disable-TriageLabInternet {
    # Cuts WEB01 off from the internet, outside the VM, so nothing in it shows it.
    # Windows downloads advertising at every logon, and stores the public address it came to.
    param([Parameter(Mandatory)] [hashtable] $Config)

    Enable-TriageLabInternet
    foreach ($rule in Get-TriageLabNetworkAcl -Config $Config) { Add-VMNetworkAdapterAcl -VMName 'WEB01' @rule }
}

function Enable-TriageLabInternet {
    # Removes the rules, for the build.
    param()
    Get-VMNetworkAdapterAcl -VMName 'WEB01' | Remove-VMNetworkAdapterAcl
}

function Get-TriageLabPublicKey {
    # The key with its comment replaced: ssh-keygen's default comment is
    # user@host, and this line ends up on WEB01.
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Comment)

    $line = @(Get-Content -LiteralPath $Path | Where-Object { $_.Trim() })
    if ($line.Count -ne 1 -or $line[0] -notmatch '^(ssh-ed25519 [A-Za-z0-9+/=]+)(\s|$)') {
        throw "Not an ed25519 public key: $(Split-Path -Leaf $Path)"
    }
    "$($Matches[1]) $Comment"
}

function Get-TriageLabSshdConfig {
    # Every account reads only its own key file. Windows's default config sends
    # administrators to one shared file, whose keys open every admin account.
    [OutputType([string])]
    param()
    @(
        '# Written by TriageLab Phase05-Ssh.'
        'PubkeyAuthentication yes'
        'PasswordAuthentication no'
        'KbdInteractiveAuthentication no'
        'PermitEmptyPasswords no'
        'AllowGroups administrators'
        'AuthorizedKeysFile __PROGRAMDATA__/ssh/users/%u/authorized_keys'
        'Subsystem sftp sftp-server.exe'
    ) -join "`r`n"
}

function Get-TriageLabSshdDrift {
    # Compares `sshd -T` output with the settings that keep SSH key-only.
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $EffectiveConfig)

    $actual = @{}
    foreach ($line in $EffectiveConfig -split '\r?\n') {
        if ($line -match '^\s*(\S+)\s+(.*?)\s*$') { $actual[$Matches[1]] = $Matches[2] }
    }
    $expected = [ordered]@{
        pubkeyauthentication         = 'yes'
        passwordauthentication       = 'no'
        kbdinteractiveauthentication = 'no'
        permitemptypasswords         = 'no'
        allowgroups                  = 'administrators'
        authorizedkeysfile           = '__PROGRAMDATA__/ssh/users/%u/authorized_keys'
    }
    foreach ($name in $expected.Keys) {
        if ($actual[$name] -ne $expected[$name]) { "$name is '$($actual[$name])', not '$($expected[$name])'" }
    }
}

function Get-TriageLabSshArgument {
    # -F none and -l matter for WEB01's evidence: without them ssh reads the
    # user's own config and logs on with the host's user name.
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [hashtable] $Config,
        [Parameter(Mandatory)] [hashtable] $Machine,
        [Parameter(Mandatory)] [string] $KeyDirectory,
        [string] $KeyName = $Machine.Key
    )
    @(
        '-F', 'none'
        '-i', (Join-Path $KeyDirectory $KeyName)
        '-o', 'IdentitiesOnly=yes'
        '-o', 'BatchMode=yes'
        '-o', 'ConnectTimeout=10'
        '-o', 'StrictHostKeyChecking=accept-new'
        '-o', "UserKnownHostsFile=`"$((Join-Path $KeyDirectory 'known_hosts') -replace '\\', '/')`""
        '-l', $Config.SshAccount
        $Machine.IpAddress
    )
}

function Invoke-TriageLabSsh {
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string[]] $Argument, [Parameter(Mandatory)] [string] $Command)

    $errorFile = [IO.Path]::GetTempFileName()
    try {
        $output = & ssh @Argument $Command 2>$errorFile
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            StdOut   = (@($output) -join "`n").Trim()
            StdErr   = "$(Get-Content -LiteralPath $errorFile -Raw)".Trim()
        }
    }
    finally {
        Remove-Item -LiteralPath $errorFile
    }
}

function Get-TriageLabProbeCommand {
    # Runs in the server's default shell as it is, so its edition shows which
    # shell that is. No double quotes: ssh and the shell would each eat some.
    [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Machine)

    if ($Machine.Os -eq 'Linux') { return 'id -un' }
    '$id = [Security.Principal.WindowsIdentity]::GetCurrent(); ' +
    '@{ Identity = $id.Name; Edition = $PSVersionTable.PSEdition; ' +
    'Elevated = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } | ' +
    'ConvertTo-Json -Compress'
}

function Resolve-TriageLabProbe {
    # 'PASS', or 'FAIL: ' and the reason.
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [hashtable] $Machine,
        [Parameter(Mandatory)] [string] $Account,
        [Parameter(Mandatory)] [pscustomobject] $Answer
    )
    if ($Answer.ExitCode -ne 0) { return "FAIL: ssh exit code $($Answer.ExitCode): $($Answer.StdErr)" }
    if ($Machine.Os -eq 'Linux') {
        if ($Answer.StdOut -eq $Account) { return 'PASS' }
        return "FAIL: logged on as $($Answer.StdOut)"
    }
    try { $probe = $Answer.StdOut | ConvertFrom-Json }
    catch { return "FAIL: unexpected answer: $($Answer.StdOut)" }
    $problems = @(
        if ($probe.Identity -ne "$($Machine.Name)\$Account") { "logged on as $($probe.Identity)" }
        if (-not $probe.Elevated) { 'not elevated' }
        if ($probe.Edition -ne 'Core') { 'the default shell is not pwsh 7' }
    )
    if ($problems) { "FAIL: $($problems -join '; ')" } else { 'PASS' }
}

Export-ModuleMember -Function *-TriageLab*, Get-RandomLabPassword
