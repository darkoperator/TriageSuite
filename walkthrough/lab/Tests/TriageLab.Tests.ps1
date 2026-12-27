BeforeAll {
    $script:labRoot = Split-Path -Parent $PSScriptRoot
    $script:configPath = Join-Path $labRoot 'Config/TriageLab.psd1'
    Import-Module (Join-Path $labRoot 'Scripts/Shared/TriageLab.psm1') -Force

    # Read from disk each time: a copy that a test can change freely.
    function Get-FreshConfig { Import-PowerShellDataFile -Path $script:configPath }
}

Describe 'Import-TriageLabConfig' {
    It 'accepts the committed config' {
        (Import-TriageLabConfig -Path $configPath).LabName | Should -Be 'TriageLab'
    }

    It 'throws for a missing file' {
        { Import-TriageLabConfig -Path (Join-Path $TestDrive 'none.psd1') } | Should -Throw '*not found*'
    }

    It 'throws, naming the problem, for an invalid file' {
        $path = Join-Path $TestDrive 'bad.psd1'
        "@{ LabName = 'X' }" | Set-Content $path
        { Import-TriageLabConfig -Path $path } | Should -Throw '*Machines*'
    }
}

Describe 'Test-TriageLabConfig' {
    It 'rejects two machines on one address' {
        $config = Get-FreshConfig
        $config.Machines[1].IpAddress = $config.Machines[0].IpAddress
        (Test-TriageLabConfig -Config $config) -join "`n" | Should -Match 'same address'
    }

    It 'rejects <Address>, outside the lab range' -ForEach @(
        @{ Address = '10.200.200.69' }, @{ Address = '10.200.200.80' }, @{ Address = '203.0.113.70' }
    ) {
        $config = Get-FreshConfig
        $config.Machines[0].IpAddress = $Address
        (Test-TriageLabConfig -Config $config) -join "`n" | Should -Match 'outside'
    }

    It 'rejects one key for two machines' {
        $config = Get-FreshConfig
        $config.Machines[1].Key = $config.Machines[0].Key
        (Test-TriageLabConfig -Config $config) -join "`n" | Should -Match 'same key'
    }

    It 'rejects a config that takes <Setting> from the host' -ForEach @(@{ Setting = 'TimeZone' }, @{ Setting = 'UserLocale' }) {
        $config = Get-FreshConfig
        $config.Remove($Setting)
        (Test-TriageLabConfig -Config $config) -join "`n" | Should -Match $Setting
    }
}

Describe 'Get-RandomLabPassword' {
    It 'meets the Windows complexity rules and is safe in XML and a shell' {
        foreach ($password in 1..200 | ForEach-Object { Get-RandomLabPassword }) {
            $password | Should -MatchExactly '^[A-Za-z0-9-]{16}$'
            $password | Should -MatchExactly '[A-Z]'
            $password | Should -MatchExactly '[a-z]'
            $password | Should -MatchExactly '[0-9]'
        }
    }

    It 'does not repeat' {
        @(1..200 | ForEach-Object { Get-RandomLabPassword } | Sort-Object -Unique).Count | Should -Be 200
    }
}

Describe 'Initialize-TriageLabSecret and Import-TriageLabSecret' {
    BeforeEach { $script:secretPath = Join-Path $TestDrive "$([guid]::NewGuid()).local.psd1" }

    It 'creates one password per account' {
        Initialize-TriageLabSecret -Path $secretPath
        $secret = Import-TriageLabSecret -Path $secretPath
        ($secret.Keys | Sort-Object) -join ',' | Should -Be 'BuildAccount,SshAccount,WebAdminAccount'
        @($secret.Values | Sort-Object -Unique).Count | Should -Be 3
    }

    It 'keeps passwords that exist, since a built WEB01 uses them' {
        Initialize-TriageLabSecret -Path $secretPath
        $before = Get-Content $secretPath -Raw
        Initialize-TriageLabSecret -Path $secretPath
        Get-Content $secretPath -Raw | Should -Be $before
    }

    It 'rejects a file without every password' {
        "@{ BuildAccount = 'x' }" | Set-Content $secretPath
        { Import-TriageLabSecret -Path $secretPath } | Should -Throw '*SshAccount*'
    }

    It 'writes where git ignores the file' {
        git -C $labRoot check-ignore -q Config/TriageLab.local.psd1
        $LASTEXITCODE | Should -Be 0
    }
}

Describe 'Get-TriageLabMachineDefinition' {
    It 'sets what AutomatedLab would otherwise copy from the host' {
        $config = Get-FreshConfig
        $definition = Get-TriageLabMachineDefinition -Config $config -Machine $config.Machines[0]
        $definition.TimeZone | Should -Be 'UTC'
        $definition.UserLocale | Should -Be 'en-US'
        $definition.Gateway | Should -Be '10.200.200.1'
        $definition.IpAddress | Should -Be '10.200.200.70'
        $definition.Memory | Should -Be 4GB
        $definition.ContainsKey('DomainName') | Should -BeFalse
        # Would copy the host's whole tools folder into WEB01.
        $definition.ContainsKey('ToolsPath') | Should -BeFalse
    }
}

Describe 'Get-TriageLabPublicKey' {
    It 'replaces the comment, which ssh-keygen fills with user@host' {
        $path = Join-Path $TestDrive 'a.pub'
        "ssh-ed25519 AAAAC3fake someone@SOMEHOST`n" | Set-Content $path
        Get-TriageLabPublicKey -Path $path -Comment 'triagelab_web01' | Should -BeExactly 'ssh-ed25519 AAAAC3fake triagelab_web01'
    }

    It 'rejects anything but one ed25519 public key' {
        $path = Join-Path $TestDrive 'b.pub'
        '-----BEGIN OPENSSH PRIVATE KEY-----' | Set-Content $path
        { Get-TriageLabPublicKey -Path $path -Comment 'x' } | Should -Throw '*ed25519*'
    }
}

Describe 'Get-TriageLabSshdDrift' {
    BeforeAll {
        $script:effective = "pubkeyauthentication yes`npasswordauthentication no`nkbdinteractiveauthentication no`n" +
            "permitemptypasswords no`nauthorizedkeysfile __PROGRAMDATA__/ssh/users/%u/authorized_keys`nallowgroups administrators"
    }

    It 'finds nothing in the intended settings' {
        Get-TriageLabSshdDrift -EffectiveConfig $effective | Should -BeNullOrEmpty
    }

    It 'reports passwords turned on, and a missing setting' {
        $changed = $effective -replace 'passwordauthentication no', 'passwordauthentication yes' -replace 'allowgroups administrators'
        $drift = @(Get-TriageLabSshdDrift -EffectiveConfig $changed)
        $drift.Count | Should -Be 2
        $drift -join "`n" | Should -Match 'passwordauthentication'
        $drift -join "`n" | Should -Match 'allowgroups'
    }

    It 'covers what Get-TriageLabSshdConfig writes' {
        $written = (Get-TriageLabSshdConfig) -replace '(?m)^#.*$'
        Get-TriageLabSshdDrift -EffectiveConfig $written | Should -BeNullOrEmpty
    }
}

Describe 'Get-TriageLabSshArgument' {
    It 'names the account, or ssh would send the host user name' {
        $config = Get-FreshConfig
        $arguments = Get-TriageLabSshArgument -Config $config -Machine $config.Machines[0] -KeyDirectory $TestDrive
        $arguments -join ' ' | Should -Match '-l labops 10\.200\.200\.70$'
        # The user's own ssh config could send environment variables.
        $arguments -join ' ' | Should -Match '-F none'
    }
}

Describe 'Resolve-TriageLabProbe' {
    BeforeAll {
        $script:web01 = (Get-FreshConfig).Machines[0]
        $script:atk01 = (Get-FreshConfig).Machines[1]
        function Get-Answer($ExitCode, $StdOut, $StdErr) { [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr } }
    }

    It 'passes the expected account, elevated, in pwsh' {
        $answer = Get-Answer 0 '{"Identity":"WEB01\\labops","Edition":"Core","Elevated":true}' ''
        Resolve-TriageLabProbe -Machine $web01 -Account labops -Answer $answer | Should -Be 'PASS'
    }

    It 'fails for <Why>' -ForEach @(
        @{ Why = 'another account'; Json = '{"Identity":"WEB01\\builder","Edition":"Core","Elevated":true}'; Match = 'builder' }
        @{ Why = 'a filtered token'; Json = '{"Identity":"WEB01\\labops","Edition":"Core","Elevated":false}'; Match = 'elevated' }
        @{ Why = 'Windows PowerShell'; Json = '{"Identity":"WEB01\\labops","Edition":"Desktop","Elevated":true}'; Match = 'pwsh' }
        @{ Why = 'other output'; Json = 'hello'; Match = 'hello' }
    ) {
        Resolve-TriageLabProbe -Machine $web01 -Account labops -Answer (Get-Answer 0 $Json '') | Should -Match "^FAIL: .*$Match"
    }

    It 'passes the bare account name on Linux' {
        Resolve-TriageLabProbe -Machine $atk01 -Account labops -Answer (Get-Answer 0 'labops' '') | Should -Be 'PASS'
    }

    It 'reports an ssh failure' {
        Resolve-TriageLabProbe -Machine $web01 -Account labops -Answer (Get-Answer 255 '' 'Connection timed out') |
            Should -Match '^FAIL: .*timed out'
    }

    It 'probe reports pwsh when pwsh runs it' {
        $probe = pwsh -NoProfile -Command (Get-TriageLabProbeCommand -Machine $web01) | ConvertFrom-Json
        $probe.Edition | Should -Be 'Core'
    }
}

Describe 'Select-TriageLabPhase' {
    BeforeAll { $script:phases = (Get-FreshConfig).PhaseScripts }

    It 'returns every phase by default' {
        (Select-TriageLabPhase -Available $phases).Count | Should -Be 9
    }

    It 'takes names with or without .ps1, comma-joined as pwsh -File passes them, in build order' {
        Select-TriageLabPhase -Available $phases -Only 'phase07-verify.ps1,Phase01-Iis' | Should -Be 'Phase01-Iis.ps1', 'Phase07-Verify.ps1'
    }

    It 'leaves out skipped phases' {
        Select-TriageLabPhase -Available $phases -Skip 'Phase03-Pwsh' | Should -Not -Contain 'Phase03-Pwsh.ps1'
    }

    It 'throws for an unknown name' {
        { Select-TriageLabPhase -Available $phases -Only 'Phase10-Nope' } | Should -Throw '*Phase10-Nope*'
    }

    It 'has a script for every phase' {
        $phases | ForEach-Object { Join-Path $labRoot "Scripts/Phases/$_" | Should -Exist }
    }
}

Describe 'Wait-TriageLabCondition' {
    It 'returns once the condition holds' {
        $script:polls = 0
        Wait-TriageLabCondition -Condition { (++$script:polls) -ge 3 } -Description 'third poll' -IntervalSeconds 0
        $polls | Should -Be 3
    }

    It 'throws, naming the condition, on timeout' {
        { Wait-TriageLabCondition -Condition { $false } -Description 'port 22' -TimeoutSeconds 0 -IntervalSeconds 0 } | Should -Throw '*port 22*'
    }
}

Describe 'The story' {
    It 'atk01/<File> uses the values of the config' -ForEach @(@{ File = 'stage.sh' }, @{ File = 'setup.sh' }) {
        $text = Get-Content (Join-Path $labRoot "atk01/$File") -Raw
        $config = Get-FreshConfig
        $text | Should -Match "(?m)^readonly GATEWAY=$([regex]::Escape($config.Network.Gateway))$"
        if ($File -eq 'stage.sh') {
            $text | Should -Match "(?m)^readonly TARGET=$([regex]::Escape($config.Machines[0].IpAddress))$"
            $text | Should -Match "(?m)^readonly SITE_HOST=$([regex]::Escape($config.Story.SiteHost))$"
            $text | Should -Match "(?m)^readonly PASSWORD=$([regex]::Escape($config.Story.SprayedPassword))$"
        }
        else {
            $text | Should -Match "(?m)^readonly ADDRESS=$([regex]::Escape($config.Machines[1].IpAddress))$"
            $text | Should -Match "(?m)^readonly ACCOUNT=$($config.SshAccount)$"
        }
    }
}

Describe 'After the Clean checkpoint' {
    It '<File> uses no AutomatedLab, WinRM or PowerShell Direct command' -ForEach @(
        @{ File = 'Reset-TriageLab.ps1' }
        @{ File = 'Test-TriageLabSsh.ps1' }
        @{ File = 'Test-Web01NetworkList.ps1' }
        @{ File = 'Scripts/Phases/Phase09-CleanCheckpoint.ps1' }
    ) {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $labRoot $File), [ref]$null, [ref]$null)
        $commands = $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }
        # Remove-LabPSSession only closes sessions the build left open.
        $commands | Where-Object { $_ -match '-Lab(?!PSSession)|^(Invoke-Command|New-PSSession|Enter-PSSession|Copy-Item)$' } | Should -BeNullOrEmpty
    }
}

Describe 'Get-TriageLabBlockRule' {
    BeforeAll { $script:rules = Get-TriageLabBlockRule -Config (Get-FreshConfig) }

    It 'covers SMB, RDP and both WinRM ports' {
        $rules.RemotePort | Sort-Object | Should -Be 445, 3389, 5985, 5986
    }

    It 'blocks outbound TCP to WEB01 only' {
        foreach ($rule in $rules) {
            $rule.Direction, $rule.Action, $rule.Protocol, $rule.RemoteAddress | Should -Be 'Outbound', 'Block', 'TCP', '10.200.200.70'
        }
    }

    It 'names each rule after the lab, and puts it in the group that Install removes' {
        ($rules.Name | Select-Object -Unique).Count | Should -Be 4
        $rules.Name | Should -Match '^TriageLab-'
        $rules.Group | Should -Be (@('TriageLab') * 4)
    }

    It 'uses parameters New-NetFirewallRule has' {
        $known = (Get-Command New-NetFirewallRule).Parameters.Keys
        $rules.Keys | Where-Object { $_ -notin $known } | Should -BeNullOrEmpty
    }
}

Describe 'Get-TriageLabNetworkAcl' {
    It 'allows the lab and denies the rest, IPv6 too' {
        $rules = Get-TriageLabNetworkAcl -Config (Get-FreshConfig)
        $rules | ForEach-Object { '{0} {1} {2}' -f $_.Action, $_.RemoteIPAddress, $_.Direction } |
            Should -Be 'Allow 10.200.200.0/24 Both', 'Deny 0.0.0.0/0 Both', 'Deny ::/0 Both'
    }
}

Describe 'Get-LogProblem in Clear-Web01.ps1' {
    BeforeAll {
        # Only the function: the script itself clears the event logs of the computer it runs on.
        $file = Join-Path $labRoot 'Scripts/Web01/Clear-Web01.ps1'
        $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $function = $ast.Find({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-LogProblem' }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
        $script:start = [datetime] '2026-01-01 12:00'
    }

    It '<Case>' -ForEach @(
        @{ Case = 'reports an event from a second before the start'; Enabled = $true; Exit = 0; Readable = $true; Age = 1; Expected = 'older events' }
        @{ Case = 'reports a failed clear with older events'; Enabled = $true; Exit = 5; Readable = $true; Age = 540; Expected = 'exit code 5' }
        @{ Case = 'reports a log that can be neither cleared nor read'; Enabled = $true; Exit = 5; Readable = $false; Age = $null; Expected = 'cannot be cleared' }
        @{ Case = 'accepts events since the start'; Enabled = $true; Exit = 0; Readable = $true; Age = -1; Expected = $null }
        @{ Case = 'accepts an empty log that would not clear'; Enabled = $true; Exit = 5; Readable = $true; Age = $null; Expected = $null }
        @{ Case = 'accepts a cleared log that cannot be read'; Enabled = $true; Exit = 0; Readable = $false; Age = $null; Expected = $null }
        @{ Case = 'ignores a disabled log'; Enabled = $false; Exit = 5; Readable = $true; Age = 540; Expected = $null }
    ) {
        $oldest = if ($null -ne $Age) { $start.AddSeconds(-$Age) }
        $problem = Get-LogProblem -Name 'Some log' -Enabled $Enabled -ClearExitCode $Exit -Readable $Readable -Oldest $oldest -StartTime $start
        if ($Expected) { $problem | Should -Match $Expected } else { $problem | Should -BeNullOrEmpty }
    }
}

Describe 'Get-ClearableLogAccess in Clear-Web01.ps1' {
    BeforeAll {
        $file = Join-Path $labRoot 'Scripts/Web01/Clear-Web01.ps1'
        $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $function = $ast.Find({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-ClearableLogAccess' }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
    }

    It 'lets administrators clear the log and keeps the rest: <Access>' -ForEach @(
        # The first is Microsoft-Windows-LiveId/Operational on Windows Server 2025.
        @{ Access = 'O:BAG:SYD:(A;;0x1;;;SY)(A;;0x1;;;BA)(A;;0x1;;;LA)' }
        @{ Access = 'O:BAG:SYD:PAI(A;;0x1;;;BA)S:(AU;SA;0x1;;;WD)' }
    ) {
        $before = [Security.AccessControl.RawSecurityDescriptor]::new($Access)
        $after = [Security.AccessControl.RawSecurityDescriptor]::new((Get-ClearableLogAccess -Access $Access))
        $after.DiscretionaryAcl[0].AccessMask | Should -Be 7
        $after.DiscretionaryAcl[0].SecurityIdentifier.Value | Should -Be 'S-1-5-32-544'
        # Without the added entry, it is the original again: owner, group and every entry.
        $after.DiscretionaryAcl.RemoveAce(0)
        $after.GetSddlForm('All') | Should -Be $before.GetSddlForm('All')
    }
}

Describe 'Get-HostIdentifiers.ps1' {
    It 'lists adapter addresses, but not those VMware uses on every computer' {
        # Global: the script runs in its own scope and must find this instead of the cmdlet.
        function global:Get-NetAdapter {
            param([switch] $IncludeHidden)
            $null = $IncludeHidden
            '02-00-00-AA-BB-01', '00-50-56-C0-00-01', '00-50-56-C0-00-08', '00-50-56-C0-00-13', '00-50-56-C0-00-14' |
                ForEach-Object { [pscustomobject]@{ MacAddress = $_; PermanentAddress = $_ -replace '-' } }
        }
        try {
            $file = Join-Path $TestDrive 'ids.txt'
            & (Join-Path $labRoot 'Get-HostIdentifiers.ps1') -OutFile $file -Also '192.0.2.10' | Out-Null
            Get-Content $file | Should -Contain '192.0.2.10'
            Get-Content $file | Where-Object { $_ -match '^([0-9A-F]{2}-){5}' } | Should -Be '00-50-56-C0-00-14', '02-00-00-AA-BB-01'
        }
        finally { Remove-Item function:global:Get-NetAdapter }
    }
}

Describe 'Install-TriageLab.ps1' {
    It 'refuses a config whose name does not end in .psd1, which would double as the password file' {
        { & (Join-Path $labRoot 'Install-TriageLab.ps1') -WhatIf -ConfigPath (Join-Path $TestDrive 'lab.txt') } | Should -Throw '*must end in .psd1*'
    }
}
