# Coverage and gaps

A negative finding is only as good as the coverage behind it. Before writing "not found", name
the artifact's window on that host from `orient.md`, e.g. "No Prefetch entry (Prefetch disabled on
this Server host)" or "no 4624 before 2026-… (Security log starts then)".

| Artifact | Typical retention | Common reasons it is missing |
|---|---|---|
| Security.evtx | days to weeks on busy servers | rolled over; cleared (104/1102; a `$J` DataTruncation is a likely clear or tampering — corroborate) |
| Sysmon | depends on size | not installed |
| Prefetch | last ~1024 programs | disabled on Windows Server by default; launches can be missed; bulk deletion |
| Amcache | long | inventories files present, not executions; not refreshed for every file |
| ShimCache | last ~1024 entries across boots | entries since the last boot live in memory and are absent from a live collection; unclean shutdown loses them |
| SRUM | 30–60 days nominal, often less | hourly flush; dirty database |
| `$J` | often days on busy volumes | wraps; check `min_ts` |
| `$MFT` records | until reused | a deleted file's record reused — only `$J` remembers it |
| Recycle Bin | until emptied | Shift+Delete / `del` bypass it entirely |
| Windows Timeline | ~30 days | deprecated on Windows 11; empty on Server |
| PCA | Windows 11 22H2+ | absent on Windows 10 and older |
| UAL (SumETriage) | years, per day | servers only |
| Browser history | user-controlled | cleared; private browsing |
| WMI-Activity/Operational | small log, rolls quickly | a subscription bound long ago may have rolled out; an old 5861 absence is not proof |

## Before any "none" / "no evidence" claim

1. **Every source, not one.** Detections: all Hayabusa levels (`info` included), every per-channel
   EVTX view (`evtxtriage_individual_*`), and Sysmon — not just the Security log. Each channel has
   its own retention; Security rolling over says nothing about Sysmon.
2. **Every mechanism, not the name.** List the ways the behaviour could be implemented (for
   persistence: services, tasks, Run keys, WMI subscriptions, startup folders) and check each.
   A search for the word in the question finds only artifacts that happen to contain it.
3. **No gaps between windows.** If you queried hand-picked windows, the time between them is
   unchecked. Query the whole span, or state the unchecked span.
4. **The zero is real.** Re-run a 0-row result without its most doubtful filter (text timestamps,
   exact matches on formatted text) and confirm the view has rows for that host at all.
5. **Say the window.** Write the source and the time span checked on the same line as the claim.

## Collection gaps

- A tool with `status = not-collected` in `orient.md` means the artifact was not in the capture.
  That is a collection question, not a finding.
- A host seen as a source (IP or name in logons, UAL, SSH, RDP, `RemoteHost`) that has no
  `Processed-<host>` directory is uncollected. Name it under Gaps: everything known about it comes
  from the collected hosts' logs, none of its own artifacts were examined, and it should be collected.
- The collector's own activity (its executable, archive, and deletions) appears in the evidence.
  Identify it and exclude it.
