[CmdletBinding()]
param([Parameter(Mandatory)] [hashtable] $Context)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Invoke-LabCommand -ComputerName $Context.ComputerName -ActivityName 'What the evidence must record' -NoDisplay -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    # GUIDs, because auditpol takes subcategory names only in the display language.
    $subcategories = @(
        '{0CCE9215-69AE-11D9-BED3-505054503030}' # Logon: 4624, 4625
        '{0CCE922B-69AE-11D9-BED3-505054503030}' # Process Creation: 4688
        '{0CCE9227-69AE-11D9-BED3-505054503030}' # Other Object Access Events: 4698, scheduled task created
    )
    foreach ($subcategory in $subcategories) {
        auditpol.exe /set "/subcategory:$subcategory" /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol failed with exit code $LASTEXITCODE" }
    }

    # The command line in event 4688.
    $audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    if (-not (Test-Path $audit)) { New-Item -Path $audit | Out-Null }
    Set-ItemProperty -Path $audit -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

    wevtutil.exe set-log 'Microsoft-Windows-TaskScheduler/Operational' /enabled:true
    if ($LASTEXITCODE -ne 0) { throw "wevtutil failed with exit code $LASTEXITCODE" }
}
