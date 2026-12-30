# The walkthrough lab. Passwords other than the story's one below are generated
# into TriageLab.local.psd1, which git ignores.
@{
    LabName             = 'TriageLab'
    LabVmPath           = 'E:\TriageLab'
    LabSources          = 'E:\LabSources'
    AutomatedLabVersion = '5.61.0'
    PwshMsi             = 'PowerShell-7.6.9-win-x64.msi'

    # AutomatedLab copies these from the host if they are not set.
    TimeZone            = 'UTC'
    UserLocale          = 'en-US'

    Network             = @{
        SwitchName    = 'Internal'
        AddressSpace  = '10.200.200.0/24'
        Gateway       = '10.200.200.1'
        HostAdapterIP = '10.200.200.200'
        LabIpFirst    = '10.200.200.70'
        LabIpLast     = '10.200.200.79'
    }

    # AutomatedLab's own account on WEB01, used until the Clean checkpoint.
    BuildAccount        = 'builder'
    # The account SSH logs on with, on both machines.
    SshAccount          = 'labops'

    Story               = @{
        SiteHost        = 'acme.local'
        WebAdminAccount = 'webadmin'
        # The account whose password the attacker guesses. Public on purpose:
        # atk01/stage.sh uses it, and it opens nothing outside the lab.
        SprayedAccount  = 'svc_backup'
        SprayedPassword = 'Winter-2026'
    }

    Machines            = @(
        @{
            Name            = 'WEB01'
            Kind            = 'AutomatedLab'
            Os              = 'Windows'
            IpAddress       = '10.200.200.70'
            Key             = 'triagelab_web01'
            OperatingSystem = 'Windows Server 2025 Datacenter Evaluation (Desktop Experience)'
            MemoryGB        = 4
            Processors      = 2
        }
        # Built by hand once (see README.md); never reset.
        @{
            Name      = 'ATK01'
            Kind      = 'Manual'
            Os        = 'Linux'
            IpAddress = '10.200.200.71'
            Key       = 'triagelab_atk01'
        }
    )

    # In the order IIS lists them. All of them, for the IIS log parsers.
    IisLogFields = 'Date,Time,ClientIP,UserName,SiteName,ComputerName,ServerIP,Method,UriStem,UriQuery,HttpStatus,Win32Status,BytesSent,BytesRecv,TimeTaken,ServerPort,UserAgent,Cookie,Referer,ProtocolVersion,Host,HttpSubStatus'

    PhaseScripts        = @(
        'Phase01-Iis.ps1'
        'Phase02-System.ps1'
        'Phase03-Pwsh.ps1'
        'Phase04-Accounts.ps1'
        'Phase05-Ssh.ps1'
        'Phase06-AuditPolicy.ps1'
        'Phase07-Verify.ps1'
        'Phase08-SshTest.ps1'
        'Phase09-CleanCheckpoint.ps1'
    )
}
