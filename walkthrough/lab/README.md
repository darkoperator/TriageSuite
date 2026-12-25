# The walkthrough's lab

Two Hyper-V VMs on a switch with no way out. ATK01 attacks WEB01, a collector runs on WEB01, and its output is
the capture the walkthrough uses.

| VM | System | Address on `TriageLab` |
|---|---|---|
| `WEB01` (`acme.local`) | Windows Server 2022 or later, Desktop Experience, English | `203.0.113.10` |
| `ATK01` | Debian 13 | `203.0.113.7` |

Nothing here is malware: the webshell is a page of fixed text, the dropped tool is a renamed copy of WEB01's own
`whoami.exe`, and the persistence is a scheduled task that runs it. ATK01 also gets FreeRDP, but the story uses SMB
logons only.

**Nothing about the host may end up in the capture**: not its computer name, its user name or a MAC address.
The steps below keep them out, and the scan in step 6 checks. If the scan finds one, stage the lab again;
never edit a capture.

You need Windows 11 with Hyper-V, about 80 GB free, PowerShell 7, Node 22, and the two installer ISOs. Run host
commands from `walkthrough/lab/` in an elevated PowerShell.

## 1. Create the VMs

First record the host's identifiers as they are now. Step 6 records them again, because some can change in
between.

```powershell
./Get-HostIdentifiers.ps1 -OutFile $env:LOCALAPPDATA\TriageLab\before.txt
./New-Lab.ps1 -WindowsIso <server.iso> -DebianIso <debian.iso> -VmRoot <folder>
```

Add `-WhatIf` to `New-Lab.ps1` to see what it would do. Only ATK01 gets a way out, for its setup. WEB01 never
does: the host would be its gateway, and Windows records a gateway's MAC address. Then start each VM and install
its system by hand:

- In the VM window, turn off **View > Enhanced Session**, now and every time you connect. An enhanced session
  is a remote desktop connection, and writes the host's name into the VM.
- On WEB01, set the Administrator password. It has no internet access, and needs none.
- On ATK01, a minimal install with the standard system utilities is enough. Let the installer use the adapter
  that gets an address: that is the setup one.

## 2. Set up WEB01

On the host. The two new passwords must meet Windows's complexity rules, and `svc_backup`'s may use only
letters, digits, `.`, `_` and `-`.

```powershell
$s = New-PSSession -VMName WEB01 -Credential Administrator
Invoke-Command -Session $s { New-Item -ItemType Directory C:\LabSetup, C:\LabStage | Out-Null }
Copy-Item ./site, ./Setup-Web01.ps1 -Destination C:\LabSetup -ToSession $s -Recurse
Copy-Item ./Stage-Web01Local.ps1 -Destination C:\LabStage -ToSession $s

$mac = (Get-VMNetworkAdapter -VMName WEB01 -Name TriageLab).MacAddress
$backup = Read-Host 'New password for svc_backup' -AsSecureString
$webadmin = Read-Host 'New password for webadmin' -AsSecureString
Invoke-Command -Session $s -ArgumentList $mac, $backup, $webadmin {
    C:\LabSetup\Setup-Web01.ps1 -LabMacAddress $args[0] -SvcBackupPassword $args[1] -WebAdminPassword $args[2]
}
```

If installing IIS fails because source files are missing, run `Setup-Web01.ps1` again with
`-FeatureSource D:\sources\sxs`; the installer ISO is still in WEB01's DVD drive.

Copy the collector to `C:\LabStage` too, the same way. Then clean up and restart:

```powershell
Invoke-Command -Session $s { Remove-Item C:\LabSetup -Recurse }
Remove-PSSession $s
Restart-VM WEB01
```

## 3. Set up ATK01

Get the lab adapter's MAC address on the host:

```powershell
(Get-VMNetworkAdapter -VMName ATK01 -Name TriageLab).MacAddress
```

Get `atk01/setup.sh` and `atk01/stage.sh` onto ATK01 without involving the host's network, for example on a
small ISO attached to its DVD drive. Then, on ATK01 as root:

```bash
bash setup.sh <MAC address>
reboot
```

## 4. Cut the lab off

Check that WEB01 has not recorded the host as a gateway, then remove ATK01's setup adapter:

```powershell
./Test-Web01NetworkList.ps1 -ForbidFile $env:LOCALAPPDATA\TriageLab\before.txt -Credential Administrator
./Remove-SetupAdapters.ps1
```

From here until the capture is made, the host must not touch WEB01: no PowerShell Direct, no browser, no file
share. Use only the VM windows, in basic sessions.

Check on ATK01 that `curl -I http://203.0.113.10/` answers.

## 5. Stage and collect

1. On WEB01, as Administrator, in PowerShell:

   ```powershell
   C:\LabStage\Stage-Web01Local.ps1 -WebAdminPassword (Read-Host 'webadmin password' -AsSecureString)
   ```

2. When it says the binary copy is ready, on ATK01: `bash stage.sh | tee stage.log`. Keep the log: it has the
   UTC time of every step. The script stops with an error if a step does not work. If the tool or the task is
   the one that fails, look in WEB01's Windows Security for a Defender block: setup excludes only the tool's
   folders.
3. Wait for the WEB01 script to finish, sign out, and sign in as `webadmin`, which runs the persistence task.
4. On WEB01, write out the IIS log lines still in memory with `netsh http flush logbuffer`, and check that
   `C:\Windows\Prefetch` has an entry for `SVCH0ST.EXE`.
5. Run the collector on WEB01 as Administrator.

Then copy the collector's output to the host, into `target/walkthrough/capture/` (never committed), with
`Copy-Item -FromSession` as in step 2.

## 6. Scan the capture

```powershell
./Get-HostIdentifiers.ps1 -OutFile $env:LOCALAPPDATA\TriageLab\after.txt
Expand-Archive <capture.zip> <empty folder>
foreach ($list in 'before', 'after') {
    node scan-identifiers.mjs <empty folder> --forbid "$env:LOCALAPPDATA\TriageLab\$list.txt"
    "$list`: exit code $LASTEXITCODE"
}
```

Both scans must exit with 0. `Get-HostIdentifiers.ps1` writes this computer's identifiers to the file and never to the
screen. It refuses to write inside a git repository. `forbidden.example.txt` shows the format, with made-up values.

The scanner checks file content and the names of files and folders. It finds a MAC address or a SID in its binary
form too, which is how the registry and event logs store them. It prints one line per hit; its output contains the
identifiers it found, so do not paste it anywhere public.

| Exit code | Meaning |
|---|---|
| 0 | no hits |
| 1 | hits |
| 2 | a usage error, or something was not searched: an unreadable file, an archive, a Parquet or DuckDB file, or a link |

It searches the bytes as they are. On exit code 2 for an archive, extract it inside the scratch folder, delete
the archive from that folder (never from the capture), and scan again. For a Parquet or DuckDB file, scan a CSV or
JSON export of it instead.

Prefetch files are compressed by Windows and need nothing done: the scanner only counts them in a warning. The
paths inside them are WEB01's own, and Task 3 of the walkthrough scans the tools' uncompressed output (CSV or
JSON), which holds their parsed content.

## Tests

```
node --test "walkthrough/lab/*.test.mjs"
```
