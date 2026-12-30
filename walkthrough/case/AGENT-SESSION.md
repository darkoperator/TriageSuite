# The recorded agent session

The agent part of the walkthrough is one real session, run once on the demo case and then replayed. The `agent:claude`
steps in `steps.json` are what the agent wrote, in order; nothing was added, left out or edited.

| | |
|---|---|
| Date | 2026-12-27, 02:31 to 02:36 UTC |
| Agent | Claude Code 2.1.358, model `claude-opus-5-6` |
| Skill | `investigating-with-oxidelens`, as `oxidelens skill install` writes it |
| Case | the demo case after the step `s03-promote`, open in OxideLens, reached through its agent bridge |
| Allowed | the `oxidelens` command, a few text filters, and reading files; no personal settings, no other tools |
| Commands | 142, all in `agent-terminal.json`; 67 of them wrote to the case |

## The prompt

> Investigate the open OxideLens case ACME web server intrusion with the investigating-with-oxidelens skill. Find how
> the attacker got in and what they left behind; write your findings as timeline entries with evidence, and records for
> the hosts, accounts and IOCs.

## What waits in Review

| Kind | Count | What |
|---|---:|---|
| Entries | 10 | E-3 to E-12, from the webshell's file to the persistence task running |
| Records | 12 | 1 host, 4 accounts, 7 IOCs |
| Proposals | 1 | a role and a note for the analyst's record of WEB01 |
| Mark batches | 0 | |

A case built again with `--until a67-mark-clear`, the agent's last step, has the same review list, entries, evidence,
records and marks as the live one, apart from the times they were written. The `r` steps after it are the analyst's:
they accept all 23 items.

## Good to know

- Another live session finds other words and maybe other entries. Expect findings like these, not the same ones.
- The agent says the webshell's commands show no sign of having run. That is right: the page is harmless.
- It also reports the lab's own traces: `labops` clearing the event logs before the attack, and looking for the task
  before the collection. They come from building the lab and making the capture.

`agent-terminal.json` has one object per command, in order: `at` (UTC), `argv`, and `answer`, the reply as JSON text, cut
at 600 characters. The film shows some of them as the agent's terminal.
