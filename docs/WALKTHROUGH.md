# From a capture to a timeline

This guide takes you from a Windows capture to a finished timeline: install, set up, process, and then work the
case in one of two ways.

- [What you need](#what-you-need)
- [1. Install](#1-install)
- [2. Set up](#2-set-up)
- [3. Process the capture](#3-process-the-capture)
- [Two ways to work the case](#two-ways-to-work-the-case)
- [Without an agent](#without-an-agent)
- [With an agent](#with-an-agent)
- [What happened on WEB01](#what-happened-on-web01)
- [Where to go next](#where-to-go-next)

The case: someone broke into a web server, `WEB01`. How did they get in, and what did they leave behind?

## What you need

- Windows x64, and administrator rights to install. For a Mac see [Installing TriageSuite](INSTALL.md#macos); the
  steps after the installation are the same.
- The **Microsoft Visual C++ runtime**. A new Windows does not have it. Without it Setup still finishes, but Takajo is
  not installed; [step 1](#1-install) says what you see and what to do.
- A capture made with Velociraptor, as a `.zip` or a folder.
  [Collecting a capture](tools/TriageSuite.md#collecting-a-capture-velociraptor-offline-collector) says how to make one.
- A folder for the case. The guide uses `C:\Cases\acme`. The case records paths, so choose one you do not mind others
  reading.

### The demo capture

<!-- If the capture is published, walkthrough/RELEASE.md has the section that replaces this one. -->

The capture used here, `WEB01-collection.zip`, comes from a lab machine built for this guide. It is not published. Follow the
steps with a capture of your own: put its name where the guide says `WEB01-collection.zip`, and read the addresses, names and
numbers as examples of what to look for.

## 1. Install

Run `TriageSuite-<version>-windows-x64-setup.exe` from the
[releases page](https://github.com/darkoperator/TriageSuite/releases) and keep the defaults.

- The installer is not signed, so SmartScreen may say "Windows protected your PC". First compare the file's SHA-256
  with the `.sha256` file on the releases page. Then choose **More info** and **Run anyway**.
- As its last step Setup downloads Hayabusa and Takajo, two tools for event logs, from GitHub. This may take a few
  minutes.

Open a **new** terminal, since one that was open before does not know the commands yet:

<!-- check-guide: skip, it asks about the reader's installation -->
```bash
TriageSuite --version
TriageSuite tools status
```

You should see a version and `(managed install)` for both Hayabusa and Takajo.

**If Takajo is missing,** the Visual C++ runtime probably is too. Setup's details then say
`the Microsoft Visual C++ runtime is missing`. Install the runtime and run `TriageSuite tools install`.
[Hayabusa and Takajo](INSTALL.md#hayabusa-and-takajo) has the download link and the other reasons.

## 2. Set up

1. Open **OxideLens** from the Start menu.
2. Click **New case…**, choose `C:\Cases\acme\acme.case.duckdb`, give the case a name and click **Create**.
3. Click the gear at the top right. Under *Processing* you should see the versions of TriageSuite, Hayabusa and Takajo.
4. Type your **Analyst name** and click **Save name**. OxideLens records it with every change. Without one it uses the name
   of your Windows account.

### Name the case for the commands

Most steps of this guide also have a command. To use them, open a terminal, go to your case folder, and name the case and
yourself. Do this whether you process the capture in OxideLens or in the terminal, and again in each new terminal:

```powershell
cd C:\Cases\acme
$env:OXIDELENS_CASE = "C:\Cases\acme\acme.case.duckdb"
$env:OXIDELENS_ACTOR = "analyst:yourname"
```

Commands do not use the analyst name from Settings, so the last line gives it to them.

## 3. Process the capture

Processing runs every parser that fits the capture. The capture itself is never changed. You can do it in OxideLens or in
a terminal; choose one.

### In OxideLens

1. Open the **Processing** tab.
2. Click **Choose output folder…** and choose a new folder, `C:\Cases\acme\runs`.
3. Click **Add .zip…**, or **Add folder…** if your capture is a folder, and choose the capture.
4. Click **Run queue**. When the run ends, OxideLens loads it into the case. Its results are in *Output folder of this run*, in
   the folder `out`.

### In a terminal

Put the capture in your case folder. In [the terminal from step 2](#name-the-case-for-the-commands), check it, then process it
into a new folder, `run`:

<!-- check-guide: skip, it needs the capture -->
```bash
TriageSuite validate WEB01-collection.zip
TriageSuite run WEB01-collection.zip --out run
```

If you made the case in step 2, click **Load run…** in OxideLens and choose the folder `run`. If you did not, make the case
and load the run here:

```bash
oxidelens case new acme.case.duckdb --name "ACME web server intrusion"
oxidelens load run run
```

### What you should see

**Two tools say "failed" on the demo capture:** AppCompatTriage (`acc`) with 1 artifact and RETriage (`re`) with 4. The
capture has four empty registry files from Windows's `RegBack` folder, and an empty file cannot be read. The rest of what
these two tools found is there. For the same reason the Processing tab ends on **Partial**, and `TriageSuite run` with exit
code 5. The Overview still says *run complete*, because both tools wrote their rows. **Retry failed tools** does not help
here: the files stay empty.

In your own captures, read which files failed before you go on. They are listed under `reason_samples` in
`run_manifest.json`, in the run's folder.

The **Overview** now shows one host, `WEB01`. On the left are the datasets, one for each kind of evidence. All times are
UTC.

## Two ways to work the case

| | Without an agent | With an agent |
|---|---|---|
| Who looks for evidence | you | an AI agent, through the `oxidelens` command |
| Who decides | you | you |
| Who sees the evidence | you | you and the agent's provider |

The rules of your case decide which one you may use.

**The first way needs no agent and no AI.** OxideLens itself makes no network request. While a case is open it listens on
`127.0.0.1`, which only programs on your own computer can reach. The buttons **Install**, **Update** and **Update rules** in
Settings are the exception to know: they start TriageSuite, which downloads from GitHub.

## Without an agent

Each step says what to do in OxideLens. Where there is a command for it too, it is below; use
[the terminal from step 2](#name-the-case-for-the-commands). Commands answer in JSON, and
`row_ids` in the answer are the numbers of the rows, which the next commands need. They work while the case is open in
OxideLens; the window then shows what they change.

**The row numbers in this guide are the demo's.** Yours can differ, because Hayabusa's rules change and other rules give
other rows. So find a row first and use the number you get.

### 1. Start at Needs attention

Open the **Overview** and scroll to **Needs attention**. Each line opens the rows behind it.

```bash
oxidelens attention
```

- **Two red lines about web requests**, *Windows Webshell Strings* and *Command Execution In Query String*. Open one:
  someone sent commands to `/uploads/help.aspx`. This is the first lead.
- **Five red lines "log cleared".** In a real case they would matter, because clearing logs hides traces. Here they come
  from preparing the lab machine, hours before the attack. The same goes for the account `labops` and the folders
  `C:\LabSetup` and `C:\LabStage`: they belong to the lab, not to the attacker.
- **Lines "ran and wrote no record"** are only information: those tools found nothing to report.

### 2. Look at Hayabusa's alerts

Needs attention does not read Hayabusa. Its alerts are in a dataset of their own:

1. Click `ext_hayabusa_csv_timeline` on the left.
2. Type `high` in the filter box of **Level**, and `2026-12-27`, the day of the attack, in that of **Timestamp**.

```bash
oxidelens rows ext_hayabusa_csv_timeline --search "+Level:high +Timestamp:2026-12-27" --columns Timestamp,RuleTitle --sort Timestamp
```

Look for alerts about scheduled tasks. How many alerts you get depends on the rules you have. An alert is a lead, not a
finding: open the row and read it.

### 3. Find one address everywhere

The requests to `help.aspx` came from `10.200.200.71`. Where else is it?

1. Click **Find…**, type `10.200.200.71` and choose **contains**.
2. Click **Find**. Each line is a column of a dataset that has the address; **rows →** opens its rows.

```bash
oxidelens find 10.200.200.71 --mode contains
```

**Choose contains, not exact.** The event log writes the address as `- (10.200.200.71)`, and exact only finds cells that
hold the address and nothing else. It would miss the logons.

You find it in the web log and in the event log. The web log shows it looking for hidden paths, then sending the
commands:

```bash
oxidelens rows iistriage_access --search "+ClientIp:10.200.200.71" --columns Timestamp,UriStem,UriQuery --sort Timestamp
oxidelens rows iistriage_access --search "+UriQuery:cmd=" --columns Timestamp,ClientIp,UriStem,UriQuery --sort Timestamp
```

The event log shows failed logons, event 4625, from the same address:

```bash
oxidelens rows evtxtriage_events --search "+EventId:4625 +RemoteHost:10.200.200.71" --columns TimeCreated,RemoteHost,PayloadData1 --sort TimeCreated
```

There are 40, in turns for `svc_backup` and `administrator`: someone guessed passwords.

### 4. Stack the logons, rarest first

Did a guess work? Stacking counts the values of a column, and rare values stand out.

1. Click `evtxtriage_events` and type `4624`, a successful logon, in the filter box of **EventId**.
2. Scroll right to **UserName**, click a cell of it and press **K**.
3. In the Stack tab add the column **RemoteHost**.

```bash
oxidelens stack evtxtriage_events --by UserName,RemoteHost --search "+EventId:4624"
```

Five logons came from `10.200.200.71`. Click that line to open them. The account is in **PayloadData1**:

```bash
oxidelens rows evtxtriage_events --search "+EventId:4624 +RemoteHost:10.200.200.71" --columns TimeCreated,RemoteHost,PayloadData1 --sort TimeCreated
```

The first is `svc_backup`, two seconds after the last failed logon. That is how they got in.

### 5. Mark rows and put them on the timeline

In any dataset, click a row and press a key:

| Key | What it does |
|---|---|
| **S** | marks the row suspicious |
| **X** | marks it malicious |
| **M** | puts it on the timeline, as an entry with the row as its evidence |
| **A** | attaches it to an entry that exists |
| **U** | clears the mark |

The bottom of the window lists the keys that work where you are.

Press **M** on the first request with `cmd=` and on the first logon of `svc_backup`. In the demo these are the rows 7112 and
6228:

```bash
oxidelens mark set --rows 7112,6228
oxidelens entry promote --rows 7112,6228
```

### 6. Say what each entry means

**M** opens the new entry on the right. Later, open the **Timeline** tab and click an entry. Give it a title that says
what happened, a description that says how you know, and an ATT&CK tactic and technique. Click **Save**.

```bash
oxidelens entry edit E-1 --title "Commands sent to webshell /uploads/help.aspx" --description "Six commands in 20 seconds. No sign that one ran." --tactic Persistence --technique T1505.003
oxidelens entry edit E-2 --title "svc_backup logs on from 10.200.200.71" --description "Two seconds after the last failed logon from this address." --tactic "Initial Access" --technique T1078.003
```

Attach the rows that support an entry with **A**. Here the other five requests with a command:

```bash
oxidelens entry attach E-1 --rows 7114,7115,7117,7118,7120
```

Write only what the rows show. The web server answered the commands with 200, but that does not prove that one ran. The
event log records new processes, and it has none of these commands.

### 7. Follow what they left behind

After the logon a file appears, `svch0st.exe`, with a zero in place of the "o". Find it, and the task that starts it, with
**Find…** and **contains**:

```bash
oxidelens find svch0st.exe --mode contains
oxidelens rows evtxtriage_events --search "+svch0st.exe" --columns TimeCreated,EventId,MapDescription,ExecutableInfo --sort TimeCreated
oxidelens find SvcHealth --mode contains
```

Add the rows that matter with **M**, and describe each. This is the timeline the film shows:

| Time (UTC) | What happened | Where to find the row | Tactic, technique |
|---|---|---|---|
| 01:22:46 | `10.200.200.71` looks for hidden web paths | `iistriage_access`, its first request with **Status** 404 | Reconnaissance, T1595.003 |
| 01:22:54 | It sends commands to `/uploads/help.aspx` | `iistriage_access`, `cmd=` in **UriQuery** | Persistence, T1505.003 |
| 01:23:18 | It guesses passwords | `evtxtriage_events`, the first 4625 | Credential Access, T1110.001 |
| 01:24:50 | `svc_backup` logs on from there | `evtxtriage_events`, the first 4624 from the address | Initial Access, T1078.003 |
| 01:24:51 | `svch0st.exe` appears in `C:\Users\Public` | `mftriage_mft`, **FileName**, the row in `.\Users\Public` | Defense Evasion, T1036.005 |
| 01:24:51 | A scheduled task runs it as SYSTEM | `evtxtriage_events`, the first 4688 with that path at the start of **ExecutableInfo** | Execution, T1053.005 |
| 01:24:55 | The task `SvcHealth` is made to run it at every logon | `evtxtriage_events`, the 4698 with `SvcHealth` in **PayloadData1** | Persistence, T1053.005 |
| 01:40:43 | `webadmin` logs on, and the task runs it | `evtxtriage_events`, the second 4688 of that kind | Persistence, T1053.005 |

### 8. Record hosts, accounts and IOCs

Record what you confirmed. OxideLens adds the host by itself when a row becomes evidence. To record the value of a cell
as an IOC, click the cell and press **I**: for example the address in **ClientIp** of the web log.

After **M**, the entry also lists *Candidates*, the accounts and IOCs that its rows name. Click one to record it and link it to
the entry. For the logon these are the account `WEB01\svc_backup` and the address. Read before you click: a candidate
from **SourceFile** is only the path of the log on your own disk, not a trace of the attacker.

```bash
oxidelens host add --name 10.200.200.71 --role "Attack source" --note "Known only by its address. Not collected."
oxidelens account add --name svc_backup --domain WEB01 --privilege local_admin --description "Password guessed. Reset it."
oxidelens ioc add --type ip --value 10.200.200.71
oxidelens ioc add --type file_path --value "C:\Users\Public\svch0st.exe"
oxidelens ioc add --type scheduled_task --value "\Microsoft\Windows\Maintenance\SvcHealth"
```

Link a record to an entry with **+ link a host, account or IOC** in the entry, or:

```bash
oxidelens link add --entry E-2 --kind account --id A-1
```

### 9. Export

Read the **Timeline** from top to bottom. Does it tell the whole story, and does each entry have its evidence? Then click
**Export ▾** and choose **timeline CSV**, **XLSX workbook** or **report**.

```bash
oxidelens export timeline timeline.csv
oxidelens export workbook case.xlsx
oxidelens export report report.md
```

You are done: from a capture to a timeline, without an agent.

## With an agent

An agent works the case through the same `oxidelens` command. It adds findings with a reason and evidence, and **they wait in
Review until you accept, edit or reject them**. It cannot change your own entries; for those it can only make a proposal.

**Before you start:** what the agent reads from the case goes to that agent's provider. Names, addresses, command lines
and file paths are among it. Use an agent only if the rules of your case allow that.

### 1. Make a case for it

Work in a case of its own, so that you can compare both ways. It uses the run you have:

```bash
oxidelens case new --case agent.case.duckdb --name "ACME, with an agent"
oxidelens load run run --case agent.case.duckdb
```

**If you processed the capture in OxideLens,** there is no folder `run`. In the second command give the folder `out` of your
run instead. The Processing tab shows where it is, under *Output folder of this run*. For example:

```powershell
oxidelens load run "C:\Cases\acme\runs\WEB01-collection-20261227T042103Z\out" --case agent.case.duckdb
```

### 2. Set up the agent

You need an agent that can run commands, such as Claude Code, installed and signed in.

**Give it the skill.** The skill teaches an agent how to investigate with OxideLens. Install it into your agent's skills
folder. For Claude Code, in your case folder:

```bash
oxidelens skill install --dir .claude/skills
```

**Open the case in OxideLens** with **Close case** and **Open case…**. While it is open, the agent's commands go to
the window. This is the *agent bridge*: you see its findings as they arrive. There is nothing to switch on.

**Tell the commands who is acting.** Open a new terminal for the agent, and set the case and the actor there. The name
after `agent:` is yours to choose:

```powershell
cd C:\Cases\acme
$env:OXIDELENS_CASE = "C:\Cases\acme\agent.case.duckdb"
$env:OXIDELENS_ACTOR = "agent:claude"
```

Do not forget the actor. Without it, OxideLens takes the agent's work for yours, and nothing waits for review. For the same
reason use this terminal for the agent only.

### 3. Give it the question

In that terminal:

<!-- check-guide: skip, it starts an agent -->
```bash
claude "Investigate the open OxideLens case with the investigating-with-oxidelens skill. Find how the attacker got in and what they left behind; write your findings as timeline entries with evidence, and records for the hosts, accounts and IOCs."
```

If the agent asks for permission, allow it the `oxidelens` command. It does not need to change files or use the network for
this.

At the top of the window a chip shows the agent at work and how many items wait for you, such as
`agent: claude · working · 9 to review`.

**Your session will not be the one in the film.** An agent finds other things each time and words them differently. The
recorded session left 23 items: 10 entries, 12 records and 1 proposal.

### 4. Review what it found

Open the **Review** tab. For each item, read the agent's reasoning and check the rows below it. Do they show what the
agent says? Then decide:

| Key | What it does |
|---|---|
| **A** | accepts the item |
| **E** | accepts it and opens it for you to edit; a proposal is accepted when you save |
| **R** | rejects it: a new entry or record is deleted, a proposal is not applied |
| **↑ ↓** | go to another item |

Accepted items stay labelled as added by the agent.

You can do the same with commands, in your own terminal and not in the agent's. First name the agent's case there:

```powershell
$env:OXIDELENS_CASE = "C:\Cases\acme\agent.case.duckdb"
$env:OXIDELENS_ACTOR = "analyst:yourname"
```

`review list` gives the names of the items. Those below are from the recorded session:

<!-- check-guide: case a67-mark-clear -->
```bash
oxidelens review counts
oxidelens review list
oxidelens review accept entry:E-5
oxidelens review reject record:I-7
```

Watch for the lab's own traces. The recorded agent also reported the cleared logs and the account `labops`. It is right that
they are there, but they come from preparing the machine. An agent cannot know that; you decide.

### 5. Export

When nothing waits in Review, read the **Timeline** and export it as [without an agent](#9-export), with **Export ▾** or:

```bash
oxidelens export timeline agent-timeline.csv
```

An entry the agent wrote is in the export even if you have not reviewed it. So finish the review first.

## What happened on WEB01

- **How they got in:** they guessed the password of `svc_backup`, an account with administrator rights, from
  `10.200.200.71`.
- **What they left:** `C:\Users\Public\svch0st.exe` and the scheduled task `\Microsoft\Windows\Maintenance\SvcHealth`, which
  starts it as SYSTEM at every logon.
- **What it was not:** the webshell. The requests to `/uploads/help.aspx` show no sign that a command ran.

Nothing in the capture is dangerous software. The webshell is a harmless page, and `svch0st.exe` is a harmless copy of a
Windows program with another name.

## Where to go next

- [Installing TriageSuite](INSTALL.md): updates, uninstalling, and machines without a network.
- [TriageSuite](tools/TriageSuite.md): every option of `run`, and what it writes.
- [Hayabusa](tools/Hayabusa.md), [Takajo](tools/Takajo.md), [EvtxTriage](tools/EvtxTriage.md),
  [IISTriage](tools/IISTriage.md) and [MFTriage](tools/MFTriage.md): the datasets used here.
- OxideLens:
  [a worked session](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md#a-worked-session) with commands,
  [the agent bridge](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md#the-agent-bridge),
  [reviewing what an agent did](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md#reviewing-what-an-agent-did)
  and [the skill](https://github.com/darkoperator/TriageSuite/blob/main/oxidelens/README.md#the-skill).
