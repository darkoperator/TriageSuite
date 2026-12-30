# TriageSuite trace

**Run `trace` when you know one suspicious host and want to know who came in to it, what they ran
there, and where they went next.**

It reads the Windows event logs of one or more captures together, from the host itself, from domain
controllers and from other computers. It joins their records into one report on that host. You do not
need to do a `TriageSuite run` first.

`trace` gives leads, not verdicts. Every link between two records says what it rests on, and the
report has a section on what the logs cannot show.

## Quick start

Give it all captures of the case, not only the one of the suspicious host:

```bash
TriageSuite trace ./captures --host WS01 --out ./results
```

Narrow it to a time and an account:

```bash
TriageSuite trace ./captures --host WS01 --out ./results \
    --start 2026-03-11T14:00:00Z --end 2026-03-11T15:00:00Z --user 'CORP\svc_bkp'
```

Collect the hosts under NEXT, add their captures to the folder, and trace them in turn.

## Flags

```
TriageSuite trace <CAPTURE>... --host <NAME|IP> --out <DIR>
    [--start <ISO8601>] [--end <ISO8601>] [--user <NAME>] [--all] [--json]
```

| Flag | Meaning |
|---|---|
| `<CAPTURE>...` | One or more of: a Velociraptor collection, a folder of them, a `.zip` collection, a folder of `.zip` captures, or a folder with the raw files of one host. Give each raw folder as an argument of its own: see below |
| `--host` | The host to trace: short name, FQDN or IP address. It need not be collected: then you get what other hosts recorded of it |
| `--out` | Output root. Keep it outside the evidence. `trace` refuses a folder inside a capture that it recognizes |
| `--start`, `--end` | Report this time only, in ISO 8601 with the time of day and a time zone (`Z` for UTC), as in `2026-03-11T00:00:00Z`. Without them, all that the logs hold is reported. A session that began before `--start` and was still open is reported |
| `--user` | Report on one account only, with or without its domain |
| `--all` | Show routine activity on the page. The files always have it |
| `--json` | Print the content of `trace.json` instead of the page |

**Raw folders.** A folder that is no Velociraptor collection is read as one host.

- If you give the folder above the raw folders of several hosts, `trace` stops before it writes
  anything. It names each folder with its computer, and prints the arguments to give instead. The
  name comes from the event logs, or else from the SYSTEM hive. A folder whose files give no name
  counts as a host of its own if it holds a Windows folder, or logs beside those of another folder.
  If all it holds is logs without a record, it is read with the rest, with a warning.
- Shadow copies (`VSS1`, `HarddiskVolumeShadowCopy1`) belong to the drive that is beside them. If one
  gives no computer name, a warning lists it. If it gives an older name that the drive's logs or hive
  do not have, `trace` stops as for two hosts. If it is the same host, give both folders as arguments;
  the report then treats them as two hosts.
- One host's files can be sorted into folders, such as `Logs`, `Registry` and `Prefetch`. They are
  read as one host. If some of these folders give no computer name, a warning lists them. A `SYSTEM`
  hive outside of a folder `config`, such as `Registry/SYSTEM`, is read if the host's files have none
  in `config`. Copies in `RegBack` and `repair` never are. If two such hives give different names,
  neither is used, and `GAPS` says so.
- Raw folders beside collections or `.zip` captures in one folder are not read. Give each as an
  argument of its own.
- Within one raw folder, the logs can name several computers: a host that was renamed, or logs of
  another host that somebody copied there. That is reported as one host, with a warning. Names that
  are only in records from before the host's first one with its present name are in `GAPS` alone.

If the SYSTEM hive of a host names another computer than all of its logs, a warning says so. The host
was renamed, or the files are of two hosts.

**What is not read.** `trace` reads the collections and `.zip` captures directly in a folder, or else
the whole folder as one raw host. It names what else can hold event logs, on stderr and in `GAPS`, and
the exit code is `5`:

- captures and raw folders further down in the folder
- a `.zip` that is no collection, or holds more than its collection, if there are event logs or
  other archives in it. Only its list of files is read
- archives that `trace` cannot open, such as `.7z`, `.rar`, `.tar` and `.gz`

It does not look for archives in a collection's `uploads` folder, in a folder that holds a host's
Windows folder, or in the other drives (`D`, `VSS1`) beside that one: those are files of that host. So
a packed capture that somebody stored on such a drive is not named. Give it as an argument of its own.
`trace` follows links only directly in the folder given, and searches 64 folders deep. A `.zip` without
event logs or archives is ignored, with a message if it lies directly in the folder given.

If the report is on another name than the one you asked for, such as the new name of a renamed host,
the first warning on stderr and `GAPS` say why.

An address that belonged to one host for the whole time is traced as that host. If several hosts had
it in turn, the report is on the address, and says which host had it when: trace those by name. If
two hosts had it at once, `trace` stops and names both.

`.zip` captures are extracted to `<out>/_extracted/`, as `run` does, and each command uses what the
other extracted. `trace` never deletes or replaces an extracted folder. If one does not match its
archive, or was not finished, that archive is skipped and the message says what to do. It can also be
that another run is extracting it at that moment. If files could not be extracted, for example on a
full disk, remove `_extracted/<name>` and run again.

## Reading the page

This is a shortened example with invented names. WS01 and the domain controller DC01 were collected.
The details of each logon, `LOCAL` and `GAPS` are left out:

```
TRACE of WS01
2026-03-11T14:00:00Z to 2026-03-11T15:00:00Z; collected: WS01, DC01
first look (what is notable by its kind; no verdict):
  came in: 2 logons, 1 reconnection, from 10.0.4.9 (JUMP1), 10.0.4.20
  programs from elsewhere (not in \Program Files, and no part of Windows in its folder): by
      CORP\svc_bkp from 10.0.4.9 (JUMP1) by WinRM: C:\Users\Public\upd.exe 1x
  shells and tools: powershell.exe 1x
  other programs that a shell or a WinRM session started, which can have been typed: by CORP\adm_jo
      from 10.0.4.20 by RDP, taken up again from 10.0.4.9 (JUMP1) at 2026-03-11T14:20:00Z:
      whoami.exe 1x
  went to: FS02 (ticket requested)
  collect next: JUMP1, 10.0.4.20, FS02

IN 2 logons, 1 reconnection, 0 failed from other computers
  [1] 1 logon, 2026-03-11T14:02:07Z to 14:06:12Z, CORP\svc_bkp from 10.0.4.9 (JUMP1) by WinRM, logon
      0x5a1f2; 3 processes; ran C:\Users\Public\upd.exe, powershell.exe, wsmprovhost.exe; went on to
      FS02 (OUT)
  [2] 1 logon, 2026-03-11T14:10:00Z to 14:21:00Z, CORP\adm_jo from 10.0.4.20 by RDP, taken up again
      from 10.0.4.9 (JUMP1) at 2026-03-11T14:20:00Z, logon 0x71c04; 1 process; ran whoami.exe
  [3] 1 reconnection, 2026-03-11T14:20:00Z, CORP\adm_jo from 10.0.4.9 (JUMP1) by RDP
      back to Windows session 2 of the boot running on 2026-03-11, which was there before: what ran
          in it is on [2]

OUT 1 ticket request to other computers
  WS01 -> FS02, CORP.TEST\adm_jo (Kerberos): ticket requested, use not known, 1 ticket request,
      2026-03-11T14:06:10Z to 14:06:12Z
      the target can be the name of a managed service account, not of a host; from [1], logon
          0x5a1f2; time only: DC01 gave a ticket (4769) to the lead's address; FS02$ is a computer
          or managed service account; explicit credentials used on the lead (4648); credentials
          given by upd.exe as CORP\svc_bkp, logon 0x5a1f2; the lead's own record is from this
          session; 1 of 1 tickets are tied to it only by time

NEXT 3 hosts to collect, those most in contact first
  JUMP1: 1 logon in from it, 1 reconnection from it
  10.0.4.20: 1 logon in from it
  FS02: 1 connection or tickets to it; can be a managed service account, FS02$
```

Here, `svc_bkp` came from JUMP1 and ran `upd.exe`. The lines under OUT say that `upd.exe` gave
the credentials of `adm_jo` for FS02 (4648), and that the controller then gave a ticket for FS02.
Whether that ticket was used is not known until FS02 is collected.

Line [2] has two addresses. `adm_jo` logged on from 10.0.4.20, and ten minutes later somebody at JUMP1
took the same desktop up again. What ran before 14:20 is of 10.0.4.20, and what ran after it is of
JUMP1. The details of [2] say so beside each command. The first look says it of what it names.

Other words that you can meet there:

- **was connected from X until T**: only the record of the disconnection is there. Somebody at X used
  the desktop until T. Since when is not known.
- **last connected from X until T, before this window**: the same, and T is before `--start`. Who used
  the desktop after that is not known.
- **perhaps taken up again**: a record fits by the account name or the number of the desktop, but
  nothing proves that it is the desktop of this logon.
- **the address by time only**: no record of the desktop has an address. It is that of a connection
  (1149) of the same user within a minute.
- **[collector, by its name]**: a program with the name of an evidence collector. Anybody can give a
  program that name. What it did is put last only if it ran in a logon at the host itself, and from a
  folder that users cannot write to.
- **a client that calls itself X**: only an NTLM record (4776) near in time gives that name. The client
  chose it, and the record does not say which host the logon was on.
- **the other half of an elevated logon**: Windows gives one logon of an administrator two logon IDs.
  They count as one logon, and are on two lines if different things were done with them.
- **other programs that a shell or a WinRM session started**: what `cmd.exe`, PowerShell or a WinRM session
  started and that is no shell or tool itself, such as `whoami.exe`. Somebody can have typed it, and so
  can a script have run it. In each detail these come before what Windows starts by itself at a sign-in.
- **N services that Windows installs for each user who signs in**: one text for the dozen or more services that
  Windows installs at each sign-in, such as `cbdhsvc_1a2b3`. Name and command have to be those of Windows,
  the system has to have installed them, and at least 8 different ones with the same ending have to come
  within a minute. A service that breaks one of these rules is shown like any other. The record does not
  say which file `svchost.exe` loads for a service. `actions.csv` has them all.
- **disconnected at T**: somebody closed the window of the desktop, or lost the connection, without signing
  out. Programs in it went on running. If the records show it, the line says when and from where somebody was
  back.
- **signed out at T**: the user signed out of a Remote Desktop session, by the record of the user's own logoff
  (4647) or of the end of the desktop. A line that does not say it has no such record: the session may have
  been left open.
- **what ran in it is on [2]**: a reconnection starts no new session. The records tie it to the logon on
  line 2, and what ran before and after it is there. If they do not, the line says "can be on another line".
- **RDP by records near in time only**: Windows logs a wrong user or password for Remote Desktop as a failed
  network logon, with no word of Remote Desktop. `trace` calls it RDP if the server logged a connection from
  the same address (RdpCoreTS 131) in the 60 seconds before it. Each connection counts for one logon.
- **1 disconnection**, **1 RDP connection**: no logons. The first is the end of a session whose
  beginning is lost. The second is a client that connected, with no record of a desktop after it.

| Section | What it holds |
|---|---|
| First look | What to look at first, by its kind. It is no verdict, and an empty one does not clear the host |
| `IN` | Sessions that came from other computers, failed logons, and what ran in them |
| `LOCAL` | Sessions at the host itself, and services, tasks and programs that belong to no remote session |
| `OUT` | Connections and logons from the host to others, and what made them |
| `NEXT` | Computers that had contact with the host and are not collected |
| `GAPS` | What is missing, damaged, cleared or not recorded, and how many rows are hidden as routine |

The page is a summary. When it leaves something out, it says how many, and the files have the rest.
Logons in which something notable was done come first, and so do the computers they came from, also in
the first look and under `NEXT`. Notable is what the first look names, and any use of `ADMIN$` or of
the share of a drive, such as `C$`. If lines that used one are left out, their accounts and addresses
are named.

Routine activity is hidden from it: computer accounts, service logons, a computer's logons to itself,
and the like.

A computer account that is used from elsewhere than its computer is not routine: that is how a stolen
computer secret and a relayed logon look. Such a logon is shown in two cases:

- The computer was collected, and the address is none of those in its hive, whoever had it.
- The records give the address to another computer.

Both need proof that the account is a computer's, as managed service accounts and cluster names end in
`$` too, and are used from servers of other names. Proof is something else than the logons and tickets
of the account: the computer's own logs or hive, or the logon of another account from a client that
gave that name and an address. A DNS or share name is none, as clusters have those as well.

All other logons from an address that is not known to be the account's stay hidden, and `GAPS` names
account, address and number, high in its list:

- `computer_account_from`: the account is a computer's, and no single computer is known to have had
  the address.
- `account_like_computer`: nothing but logons and tickets shows a computer of the name. **This is the
  usual case for workstations that were not collected**: a domain controller knows most of them by
  their Kerberos tickets alone. Each entry says what the tickets show, such as `CORP\WS01$ from
  10.0.0.6, which tickets give to WS02; its own tickets came from 10.0.0.5`. Those come first. For a
  workstation, that is a stolen secret, a relayed logon or a changed address. A managed service
  account that is used on several servers can look the same, so find out which of the two it is.
  Computer accounts that somebody created are here, too.

What this cannot tell:

- A ticket for a computer's account makes the address that asked count as that computer's. So a stolen
  computer secret that is used with Kerberos from an unknown address is not told apart, unless the
  hive of that computer was collected.
- After a change of a static address, the hive has the new one alone, so logons of a collected
  computer's own account from the old one are shown as foreign.
- If a lease of the computer does not cover the time of a logon, an unknown address is not called
  foreign: an adapter can have had it before.

### `exact` and `time only`

- **`exact`**: the records share an ID that proves the link, such as the logon ID of a session in the
  record of a process.
- **`time only`**: the records fit by time, and by things such as the account or the process ID, but
  nothing proves that they belong together. The text after it says what the link rests on. **Treat it
  as a lead, not proof**, and check the records before you write it in a report.

A 7045 record of a service has a user and no logon ID. If several sessions of that user were open,
none is picked: the text says `one of`, and names up to three accounts with their addresses, the
latest first. A logon that was in use then counts as one of them, even if the log has lost its start.
Its address is then what its share records (5140, 5145) give.

### How sure an outbound connection is

| Label | What it means |
|---|---|
| logged on | The target, or a record on the host, shows the logon |
| ticket requested, use not known | A domain controller gave a ticket for the target. No logon was seen |
| attempted | The host tried to connect. Nothing shows that it worked |
| failed | All that was recorded failed |

Connections of one account to one computer by one method are one line when no more than five minutes lie
between them. By Remote Desktop each of them counts, by the records of the client or of the target. By
another method, a line counts as one connection. One sign-in by Remote Desktop often makes a network logon on
the target, too, so there can be more logons than connections.

## Files

Each report goes to a new folder, `<out>/trace/<HOST>-<STAMP>/`. A report never replaces another.
Characters of the host's name other than ASCII letters, digits, `-`, `_` and `.` become `_`.

| File | One row for each |
|---|---|
| `sessions.csv` | logon, failed logon, reconnection, or disconnection or connection that is all that is left of one: account, start and end, where from, by what method |
| `actions.csv` | process, service, task, script, share access or WMI record, with its session if known |
| `edges.csv` | connection from the host to another: account, state, connections, logons, reconnections (`reconnects`), failures, and the programs that made it (`made_by`) |
| `gaps.csv` | thing that the evidence cannot show |
| `trace.json` | all of the above in one document, with every source record |

The files also have what the page hides. The `routine` column says why it was hidden. `link` is
`exact` or `time_only`, and `basis` says what the link rests on. `sources` names the log records to
check: host, channel, event ID and record number. A CSV row names the first 20 of them, and
`trace.json` has them all.

An empty `link` is common (`null` in `trace.json`). It means that the row is tied to no logon: a failed
logon, a session whose records give no logon ID, an action with neither a known session nor a logon ID,
a connection whose logon on the traced host is not known, and every gap. It is no proof of a link, and
it does not say how sure the row itself is. `basis` says why there is none for a session or an action.
For a connection it can say only what the connection rests on, and for a gap read `summary`.

In `trace.json`, each source also has `time_utc`, the time of its record. Record numbers start again
when a log is cleared, so match the time as well as the number. It is `null` where the source is a
file or a whole log.

To check a report row by row, load it into an OxideLens case beside the runs of the same captures, with
*Load trace…* or `oxidelens load trace <out>`. Each row then links to its records. See
[Trace reports](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md#trace-reports).

In `actions.csv`, `from_ip` is the address that the record of a share gives. `account_sid` is filled
where the record gave no more than a SID, and `account` is the one name that other records of the
captures give for it.

These columns of `sessions.csv` tell who used a desktop, and from where:

| Column | What it holds |
|---|---|
| `returned_to` | On the row of a reconnection or disconnection: the ID of the logon whose desktop it was. Only 4778 and 4779 give it, so without them it is empty |
| `taken_up` | On the row of a logon: each time somebody took up its desktop again, or left it, with the address and how that is known. An entry with `until` is a disconnection. An entry with `perhaps` is not proven. It also has those from before `--start` |
| `disconnected` | On the row of a logon: each time that somebody was disconnected from its desktop, by the records that are tied to it. The end of a connection after a sign-out is none |
| `signed_out` | On the row of a logon: when its user signed out, by 4647 or by the end of the desktop (23) |
| `client_name` | What the client of a reconnection calls itself (4778, 4779). The client can send any name, so it is no proof of which computer it was |
| `known_by` | Empty for most rows. `its end`: only a disconnection shows this session. `a connection with no desktop`: only a connection (1149) does, and nothing shows that somebody logged on |

Two kinds in `gaps.csv` tell of people whose visit has no row in `sessions.csv`:

- `logoffs_without_start`: users who logged off from a desktop, with no record of their logon. Somebody
  was there, and from where is not known.
- `ssh_users_tried`: SSH connections that gave a user the host does not have, with no record of a
  password or key after it. They are not among the failed logons. The addresses are in `items`.

The page and the files hold command lines as they were recorded, so they can hold passwords and
hashes. Treat a report as you treat the evidence.

A command line can be longer than a spreadsheet cell can hold (32,767 characters in Excel). The files
have it in full, but a spreadsheet can cut it. Take long ones from `trace.json`.

The files have the text of the records as it is, so a cell of a CSV file can begin with `=`, `+`, `-`
or `@`, and a spreadsheet can run that as a formula. Whoever wrote the command line chose the text.
Import the columns as text. `trace.json` and `--json` write control characters, and those that change
the direction of text, as `\u` escapes.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Done, also when nothing was found |
| `2` | Wrong usage: a flag, a time, an `--out` inside a capture, two archives that would be extracted to one folder, a folder above the raw folders of several hosts, or a `--host` that can mean more than one host, or none (such as `127.0.0.1`) |
| `3` | A capture is missing or cannot be used, or no record names the host. The message lists the hosts seen |
| `4` | The output could not be written, an archive could not be extracted to it, or the report's folder exists |
| `5` | The report was written, but something that `trace` reads could not be read in full: an event log, a `SYSTEM` hive, a Prefetch file, an archive, or a file in one. Or something given that can hold event logs was not read (see **What is not read**). `GAPS` names it |

`0` does not mean that the evidence is complete. A log that was not collected, was cleared, or had
rolled over does not change the exit code. Neither does the hive of a running computer that had
changes not yet written to it. Read `GAPS`.

If the program that reads the output stops early, as with `| head`, the exit code is the same: all
files are written before anything is printed.

## What to collect

The report can only be as good as the logs. Before you trust "none found", check that the logs for
that question exist:

| To learn | Collect | It needs |
|---|---|---|
| Who came in, and from where | `Security.evtx` of the host | Logon auditing (4624, 4625, 4634) |
| Who came in by Remote Desktop, also long ago | The `TerminalServices-LocalSessionManager` log of the host (logons, reconnections, disconnections: 21 to 25), `TerminalServices-RemoteConnectionManager` (connections: 1149) and `RdpCoreTS` | On by default |
| Whose desktop somebody took up again | `Security.evtx` of the host with 4778 and 4779 | Auditing of "Other Logon/Logoff Events". These records name the logon. Without them it is known by the number of the desktop, or not at all |
| What ran in a session | `Security.evtx` with 4688, or the Sysmon log | Process creation auditing **and** the setting that includes command lines; or Sysmon event 1 |
| Where the host went | `Security.evtx` of **every domain controller** | Kerberos and credential validation auditing (4768, 4769, 4771, 4776) |
| Where it went by Remote Desktop | The `TerminalServices-RDPClient` log of the host | On by default. It names the target |
| Which program connected | The Sysmon log of the host | Sysmon event 3. Without it, 4648 names the program only when it gave other credentials |
| Whether a logon at the target worked | `Security.evtx` of the target | Logon auditing there |
| What a PowerShell script did | The PowerShell `Operational` logs | Script block logging (4104) |
| Services and restarts | `System.evtx` | On by default. Without restarts, links by logon ID and process ID are less sure |
| Shares and scheduled tasks | `Security.evtx` | File share auditing (5140, 5145); other object access auditing (4698, 4702) |
| WinRM, WMI, SSH and SMB | The `WinRM`, `WMI-Activity`, `OpenSSH`, `SmbClient` and `SMBServer` logs | On by default where the feature is |
| Program runs where nothing else was recorded | The `Prefetch` folder | Workstations mostly: servers have it off by default |
| Which address was whose | The `SYSTEM` hive of each host | |

Prefetch does not say who ran a program or with what arguments. It keeps the last eight run times at
most. A run is listed when no process record of the same program lies near its time.

Windows can take half a minute or more to write the newest records of a log to disk. A copy of the
file taken right after an event, from a shadow copy too, can lack it, and `trace` cannot tell. An SSH
login then has no address, for one.

## Limits

**What was tested, and how**

- WinRM, WMI, PsExec, a remote service, a remote scheduled task and SSH were run against one domain
  controller (Windows Server 2025) with notes of each command, once each. `trace` named the account,
  the address and the command of all six.
- WinRM, WMI, a remote service and a remote scheduled task were also run from a Windows 11 workstation
  against a member server (Windows Server 2022), with the logs of both and without Sysmon: as a domain
  administrator, and with the credentials of another account. NTLM with a local account, and accounts
  without the rights, were tried too. Everything else about them was tested on synthetic records.
- SSH with a password was run against that member server with a local account: the right password
  twice, a wrong one, a user that does not exist, a user that Windows could not look up, and a server
  that takes no passwords. SSH with a key was too, with the right key and a wrong one, with process
  creation auditing (4688) on and off.
- Remote Desktop was run against that member server from a second host: a visit by address and one by
  name, and a session that was left on one host and taken up again from another. So were sign-ins that
  failed, from two hosts, with a domain that does not exist.
- Other Remote Desktop reconnections have been seen on three real hosts, without notes of what was done
  there.
- No capture had a 4778 or 4779 record. What `trace` does with them was tested on synthetic records
  only.

**Names and addresses**

- Windows cuts computer names to 15 characters in some records. Two hosts that share the first 15 can
  be taken for one.
- A name that a computer had before its present one is taken for that computer's until the last record
  with it. After that another computer can have it, and it is shown as the records write it. If a
  clock that was set hides when the name changed, the old name is never taken for that computer's.
- An address behind a gateway, VPN or NAT can be many machines. What came from it is not the work of
  one computer for certain.
- Some tickets do not name the domain of the account. Accounts of the same name in two domains can
  then be confused.

**Sessions**

- WinRM records do not name the logon, so they are joined to it by time. A later shell can be joined
  to a logon for a share that was near in time. If the logs have no logoffs, one remoting session can
  show as several.
- A connection made from a shell that pass-the-hash or `runas` opened has the logon ID of that shell.
  `edges.csv` says in `basis` in whose session it was started.
- `--user` shows too much rather than too little.
- If the clock of the traced host was wrong, a link by time can name a session that had ended by then.
- When a service opens a share for a user, that user's own session can be named for it, by time.
- Two returns to desktops of one user from the same client, less than 5 seconds apart, can be told as
  one.
- If two logons of one user came from the same address, and each lacks a record that the other has,
  the two records left can be joined as one logon.
- If the clock was set back, as Windows setup can do, records can be in the wrong order: a logoff can
  stand before its logon, and a session can end too early.
- SSH logins are tied to what ran in them only with Sysmon event 1 or 4688 on the host.
- The SSH server of Windows logs a user on (4624, type 3) to look the user up, before it checks a
  password or key. If its own log says that the connection ended before the user was let in, `trace`
  shows a failed logon. If the user was let in, the look-up is part of that login where the records
  tell the two apart, and its logon ID is in `basis`. If nothing tells, `trace` shows the logon and
  says that it is no proof of a login.
- The same server makes failed logons (4625) of its own. If Windows cannot look the user up, it logs
  on as `FakeDomain\FakeUser` and asks again: up to three records of one connection, and no password
  was checked. For a user that the host does not have, it checks the password against `NOUSER`. `trace`
  counts each connection of the first kind, and each password of the second, as one failed logon. All
  the records are in `sources`. The server's log can lack a connection of the first kind, and then no
  address is known.
- A failed logon by Remote Desktop stays "network logon" if somebody took longer than 60 seconds to give
  the password, or if the RdpCoreTS log is not there.
- An administrator of a Hyper-V host can open a session in a guest with PowerShell Direct. It leaves no
  trace on the network, and the guest logs it as a logon at its console. `trace` shows it under `IN` as
  `PowerShell Direct` when the records show that the guest's service for it, `vmicvmsession`, asked for the
  logon: by the start of that service, by the shell that it starts (`-so` or `-V2SocketServerMode` in the
  command line, which needs Sysmon event 1 or 4688 with command lines), or by the failed logon of
  `<PSDirectVMLegacy>` that older guests log for each connection. That failed logon is no wrong password,
  and goes with the logon that follows it. The guest does not record which host it was or who used it there:
  `GAPS` says so (`hyper_v_host`). With no such record, `trace` says that from where the user came is not
  known.
- A log file with the name of a log that `trace` uses is read to its end. If it holds records of other
  channels too, as one does that somebody added a record to, `GAPS` says so and the exit code is 5.
  Any other `.evtx` file, such as an export, is read if its first 64 KB block holds a record of such
  a log. If only later blocks do, it is not used. `GAPS` names such a file as `not read to the end`
  (`log_left`) if its name does not say what its first records are, as with an export or a renamed
  copy. That alone does not change the exit code.
- `ForwardedEvents.evtx`, which holds the records of other computers, is not used. `GAPS` says so.

**Services, tasks and programs**

- A service that runs in a shared `svchost.exe`, starts late and has no command line on record can be
  taken for Windows' own, and what it does can be hidden as routine. The same goes for a scheduled
  task that loads a DLL. Its installation is shown, but what such a service installs can be hidden.
- A 7045 record has only the display name of a service. If that differs from the service's name, the
  two are not matched.
- If the whole path of a service or task is a variable, such as `%X%`, there is no program name to
  compare, and its process can stay hidden.
- A copy of a known tool with a new name inside `\Windows` or `\Program Files` is counted on the page,
  not shown by name. `actions.csv` has it.

**Damage and size**

- If somebody rewrote the header of a log to match what they left in it, the missing records cannot be
  noticed.
- Very large Security logs need much memory: about 3 GB for 1,000,000 process records, and up to
  6 KB for each record if most have a program name of their own.
