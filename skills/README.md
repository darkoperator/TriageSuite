# TriageSuite agent skills

Optional. Each directory here is an [Agent Skills](https://agentskills.io) skill that an AI agent
can load to work with TriageSuite output.

| Skill | Use it for |
|---|---|
| `investigating-triage-captures` | Investigating one or more host captures against a description of suspicious behaviour, through the DuckDB views |

## Install

Copy the skill directory into your agent's skills directory:

| Agent | Directory |
|---|---|
| Claude Code | `~/.claude/skills/` (personal) or `<project>/.claude/skills/` |
| Codex, Gemini CLI, Copilot CLI and other Agent Skills readers | `~/.agents/skills/` |

```bash
cp -r skills/investigating-triage-captures ~/.agents/skills/
```

Requirements: the `duckdb` CLI on `PATH`, and Python 3.9+. No Python packages.
