# The walkthrough's lab

Two Hyper-V VMs on the existing `Internal` switch, behind pfSense. ATK01 attacks WEB01, a collector runs on WEB01,
and its output is the capture the walkthrough uses. [AutomatedLab](https://automatedlab.org) builds WEB01; ATK01
is installed by hand once.

| Machine | System | Address |
|---|---|---|
| `WEB01` (`acme.local`) | Windows Server 2025 Datacenter Evaluation, Desktop Experience, workgroup | `10.200.200.70` |
| `ATK01` | Ubuntu Server 26.04 | `10.200.200.71` |
| pfSense | the gateway and DNS server; it must exist already | `10.200.200.1` |
| the host's adapter on `Internal` | | `10.200.200.200` |

Nothing here is malware: the webshell is a page of fixed text, the dropped tool is a renamed copy of WEB01's own
`whoami.exe`, and the persistence is a scheduled task that runs it. ATK01 also gets FreeRDP, but the story uses SMB
logons only.

## Keeping the host out of the capture

**Nothing about the host may end up in the capture**: not its computer name, its user name or a MAC address. If
the scan in step 6 finds one, stage the lab again; never edit a capture.

- **After the `Clean` checkpoint, the host reaches WEB01 over SSH with its key, and in no other way.** No WinRM,
  `Invoke-LabCommand` or other AutomatedLab command, PowerShell Direct, file share, Remote Desktop or browser. A
  Windows logon from the host writes the host's name into WEB01's Security log; an SSH logon with a key does not.
  `Start-LabVM` and `Stop-LabVM` log on over WinRM too, so use `Reset-TriageLab.ps1` instead.
  To catch a slip, such as an Explorer window on `\\10.200.200.70`, Windows Firewall on the host blocks SMB, Remote
  Desktop and WinRM to WEB01. `Phase09-CleanCheckpoint` and `Reset-TriageLab.ps1` add these rules, and
  `Install-TriageLab.ps1` lifts them, because the build needs WinRM. They do not stop a browser or PowerShell
  Direct. When you are done with the lab: `Get-NetFirewallRule -Group TriageLab | Remove-NetFirewallRule`.
- **Always name the account in SSH** (`-l labops`), and pass `-F none`. Otherwise `ssh` offers the host's user name.
- **Never use an enhanced session** in the VM window: turn off **View > Enhanced Session** every time you connect.
  It is a remote desktop connection, and writes the host's name into the VM.
- **Key-Value Pair Exchange stays off.** This Hyper-V service (Data Exchange) writes the host's name into the
  VM's registry. `Install-TriageLab.ps1` turns it off before WEB01 first starts, and `Phase07-Verify` fails if it
  is on or has left its registry key.

## Before the first build

You need Windows 11 with Hyper-V, about 80 GB free on `E:`, PowerShell 7.4 or later, AutomatedLab 5.61.0, Node 22, and:

- `E:\LabSources\ISOs`: the Windows Server 2025 evaluation ISO and `ubuntu-26.04.1-live-server-amd64.iso`
- `E:\LabSources\SoftwarePackages\PowerShell-7.6.9-win-x64.msi`
- the `Internal` switch with pfSense on it. Turn off other labs on that switch.

`Config/TriageLab.psd1` holds the names, addresses and paths. Run host commands from `walkthrough/lab/` in an
elevated PowerShell 7.

Create the SSH keys, one per machine. They stay in `~/.ssh/triagelab/`; never copy one, not even a `.pub`, into the
repository.

```powershell
./New-TriageLabKeys.ps1
```

## 1. Build WEB01

First record the host's identifiers as they are now. Step 6 records them again, because some can change in
between.

```powershell
$public = (Resolve-DnsName myip.opendns.com -Server 208.67.222.222 -Type A).IPAddress   # this network's public address
./Get-HostIdentifiers.ps1 -OutFile $env:LOCALAPPDATA\TriageLab\before.txt -Also $public
./Install-TriageLab.ps1 -WhatIf   # what it would do
./Install-TriageLab.ps1
```

The last phase empties WEB01's event logs, takes the checkpoint `Clean` and leaves WEB01 off. Logs go to
`%LOCALAPPDATA%\TriageLab\Logs`, outside the repository, because they contain the host's name.

| Phase | What it does |
|---|---|
| `Phase01-Iis` | IIS, its logging, and the site at `http://acme.local` |
| `Phase02-System` | Key-Value Pair Exchange and automatic logon off; DNS, firewall, Prefetch, Defender exclusions |
| `Phase03-Pwsh` | PowerShell 7 |
| `Phase04-Accounts` | the accounts below, no lockout, remote administration by local accounts |
| `Phase05-Ssh` | SSH with a key only |
| `Phase06-AuditPolicy` | logons, processes with command lines, scheduled tasks |
| `Phase07-Verify` | checks the settings above that the story and the rules on host names depend on |
| `Phase08-SshTest` | runs `Test-TriageLabSsh.ps1` |
| `Phase09-CleanCheckpoint` | removes the build's traces, clears the logs, takes `Clean`, blocks the host's logons |

Every phase is safe to run again. Reset first, so nothing staged gets into the new checkpoint, and always end with
the last phase:

```powershell
./Reset-TriageLab.ps1
./Install-TriageLab.ps1 -PhaseOnly Phase05-Ssh, Phase07-Verify, Phase09-CleanCheckpoint
```

To build WEB01 from nothing again, run `Remove-Lab -Name TriageLab` first.

### Accounts on WEB01

| Account | Used for | Password |
|---|---|---|
| `Administrator` and `builder` | the console; AutomatedLab | `BuildAccount` in `Config/TriageLab.local.psd1` |
| `labops` | SSH, with the key `triagelab_web01` | `SshAccount`, not needed |
| `webadmin` | the story's administrator | `WebAdminAccount` |
| `svc_backup` | the story's guessed account | `Winter-2026`, public on purpose |

`Install-TriageLab.ps1` generates `Config/TriageLab.local.psd1`. Git ignores it; never commit it. All of WEB01 is
weak on purpose: never use these settings on a real server.

## 2. Build ATK01, once

Create the VM on the host:

```powershell
New-VM -Name ATK01 -Generation 2 -MemoryStartupBytes 4GB -SwitchName Internal -Path E:\TriageLab `
    -NewVHDPath E:\TriageLab\ATK01\ATK01.vhdx -NewVHDSizeBytes 40GB
# Static memory: with dynamic memory, Ubuntu ran out and killed its own network service.
Set-VM -Name ATK01 -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false
$dvd = Add-VMDvdDrive -VMName ATK01 -Path E:\LabSources\ISOs\ubuntu-26.04.1-live-server-amd64.iso -Passthru
# The Windows template, the default, does not boot Ubuntu.
Set-VMFirmware -VMName ATK01 -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice $dvd
Disable-VMIntegrationService -VMName ATK01 -Name 'Key-Value Pair Exchange'
Start-VM -Name ATK01
```

In the Ubuntu installer:

- Network: manual IPv4, subnet `10.200.200.0/24`, address `10.200.200.71`, gateway and name server `10.200.200.1`.
- Server name `atk01`, user name `labops`, and a password of its own. You need it for `sudo`.
- Install the OpenSSH server, and allow password logons for now.
- No featured snaps.

Then copy the scripts and the public key over, and run the setup:

```powershell
# Password only: otherwise ssh offers your own keys first, and can run out of attempts.
$ssh = '-F', 'none', '-o', 'PubkeyAuthentication=no', '-o', "UserKnownHostsFile=`"$HOME/.ssh/triagelab/known_hosts`""
scp @ssh atk01/setup.sh atk01/stage.sh $HOME/.ssh/triagelab/triagelab_atk01.pub labops@10.200.200.71:
ssh @ssh -t -l labops 10.200.200.71 sudo bash setup.sh triagelab_atk01.pub
./Test-TriageLabSsh.ps1 -Machine ATK01
```

`setup.sh` installs impacket and leaves SSH with the key as the only way in. If `stage.sh` changes, copy it again
with the key, as in step 4.

## 3. Reset WEB01

Before every staging, also the first:

```powershell
./Reset-TriageLab.ps1
./Test-Web01NetworkList.ps1 -ForbidFile $env:LOCALAPPDATA\TriageLab\before.txt
```

The reset reverts WEB01 to `Clean`, cuts it off from the internet, and waits for port 22. At every logon Windows
downloads advertising and stores this network's public address with it. Hyper-V blocks that on WEB01's adapter,
outside the VM. The second script checks, over SSH, that WEB01 has not
recorded the host as a gateway: Windows keeps a gateway's MAC address in its registry, and WEB01's must be
pfSense's.

## 4. Stage

1. Copy the collector to WEB01 over SSH. Paste these lines first; the later steps use them too.

   ```powershell
   $keys = "$HOME/.ssh/triagelab"
   $ssh = '-F', 'none', '-o', 'IdentitiesOnly=yes', '-o', "UserKnownHostsFile=`"$keys/known_hosts`""
   scp @ssh -i $keys/triagelab_web01 <collector.exe> labops@10.200.200.70:C:/LabStage/
   ```

2. In WEB01's VM window (a basic session), sign in as `Administrator`. **Clipboard > Type clipboard text** types a
   long password for you. In PowerShell:

   ```powershell
   C:\LabStage\Stage-Web01Local.ps1 -WebAdminPassword (Read-Host 'webadmin password' -AsSecureString)
   ```

3. When it says the binary copy is ready, run the attack from ATK01 and keep the log, which has the UTC time of
   every step:

   ```powershell
   ssh @ssh -i $keys/triagelab_atk01 -l labops 10.200.200.71 "bash -o pipefail -c 'bash stage.sh | tee stage.log'"
   if ($LASTEXITCODE -ne 0) { throw "Staging failed: exit code $LASTEXITCODE. Do not collect; start again at '3. Reset WEB01'." }
   ```

   The script stops with an error if a step does not work, and the second line then says that staging failed. If the
   tool or the task is the one that fails, look in WEB01's Windows Security for a Defender block: setup excludes only
   the tool's folders.
4. Wait for the WEB01 script to finish, sign out, and sign in as `webadmin`, which runs the persistence task.

## 5. Collect

1. On WEB01, write out the IIS log lines still in memory with `netsh http flush logbuffer`, and check that
   `C:\Windows\Prefetch` has an entry for `SVCH0ST.EXE`.
2. Run the collector in `C:\LabStage` as Administrator, at the console or over SSH. In SSH commands to WEB01, never use
   `-EncodedCommand`: it stays in the logs and looks like part of the attack.
3. On the host, fetch its output into `target/walkthrough/capture/` (never committed):

   ```powershell
   New-Item -ItemType Directory -Path ../../target/walkthrough/capture -Force | Out-Null
   scp @ssh -i $keys/triagelab_web01 labops@10.200.200.70:C:/LabStage/<capture.zip> ../../target/walkthrough/capture/
   ```

## 6. Scan the capture

```powershell
$public = (Resolve-DnsName myip.opendns.com -Server 208.67.222.222 -Type A).IPAddress
./Get-HostIdentifiers.ps1 -OutFile $env:LOCALAPPDATA\TriageLab\after.txt -Also $public
Expand-Archive <capture.zip> <empty folder>
foreach ($list in 'before', 'after') {
    node scan-identifiers.mjs <empty folder> --forbid "$env:LOCALAPPDATA\TriageLab\$list.txt"
    "$list`: exit code $LASTEXITCODE"
}
```

`CAPTURE.md` describes the capture the walkthrough uses.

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
pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.7; Invoke-Pester walkthrough/lab/Tests"
```
