[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# First, because it is the step most likely to fail.
Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'IIS and the site' -NoDisplay `
    -ArgumentList $Context.Config.Story.SiteHost, $Context.Config.IisLogFields -ScriptBlock {
    param($SiteHost, $LogFields)
    $ErrorActionPreference = 'Stop'

    # Web-Scripting-Tools holds the WebAdministration module.
    $result = Install-WindowsFeature -Name Web-Server, Web-Asp-Net45, Web-Scripting-Tools
    if (-not $result.Success) { throw 'IIS did not install.' }
    Import-Module WebAdministration

    $logFile = @{
        PSPath = 'MACHINE/WEBROOT/APPHOST'
        Filter = 'system.applicationHost/sites/siteDefaults/logFile'
    }
    Set-WebConfigurationProperty @logFile -Name 'logFormat' -Value 'W3C'
    Set-WebConfigurationProperty @logFile -Name 'logExtFileFlags' -Value $LogFields

    # The site answers to its name only.
    Get-WebBinding -Name 'Default Web Site' | Remove-WebBinding
    New-WebBinding -Name 'Default Web Site' -Protocol http -Port 80 -HostHeader $SiteHost
    Copy-Item -Path 'C:\LabSetup\site\*' -Destination 'C:\inetpub\wwwroot' -Recurse -Force

    # Lets Stage-Web01Local.ps1 browse the site from WEB01 itself.
    $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (-not (Select-String -LiteralPath $hosts -SimpleMatch $SiteHost -Quiet)) {
        Add-Content -LiteralPath $hosts -Value "`r`n127.0.0.1 $SiteHost"
    }
}
