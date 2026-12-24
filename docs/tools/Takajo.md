# Takajo

Takajo (鷹匠, "falconer" in Japanese) is an open-source, Nim-based results analyzer built by
Yamato Security for [Hayabusa](./Hayabusa.md) output. It ships roughly 30 subcommands — the
`stack-*` aggregation family, `timeline-*` views, `ttp-*` MITRE ATT&CK mapping, `html-report`,
VirusTotal lookups, and more — that all operate on a Hayabusa JSONL/CSV timeline, never on raw
evidence directly. TriageSuite does not drive any of those individually; it only invokes
Takajo's `automagic` subcommand, Takajo's own catch-all that runs as many of the relevant
analyses as it can in one pass and writes everything to a single output folder.

TriageSuite integrates Takajo as an **optional external tool** that the orchestrator chains
after a successful Hayabusa run, not as a TriageSuite-authored parser. It is invoked as a
subprocess, and its output is captured into the run manifest — nothing more.

## Relationship to TriageSuite

Takajo is a third-party, independently-developed tool maintained by Yamato Security. It is not
a TriageSuite parser: there is no `Tool` implementation for it in `crates/triage-core`, and it
never touches the `triage-orchestrator` per-file discovery/validate/parse loop that drives
in-process tools (`crates/triage-orchestrator/src/execute.rs`). Instead, TriageSuite orchestrates
Takajo as an external binary — resolving it, building its argv, running it as a subprocess, and
recording what happened — the same treatment given to Hayabusa itself.

Unlike every other document under `docs/tools/`, **no Eric Zimmerman compatibility claim applies
here.** Takajo has no Eric Zimmerman tool equivalent; it is a Hayabusa-ecosystem tool from a
different author (Yamato Security), and this document does not attempt to frame it as one.

## Why only `automagic`

Takajo ships around 30 subcommands covering individual analyses (per-field stacking, timeline
views, TTP/MITRE mapping, an HTML report server, VirusTotal lookups, etc.). Modeling each of
those as its own configurable invocation would require a large per-subcommand schema. Instead,
TriageSuite drives only `automagic` — Takajo's own built-in catch-all, described in its own
`--help` as running "as many commands as possible" against a Hayabusa results file and writing
all of it to one output folder. Driving `automagic` gets the bulk of Takajo's analytical value
with a config surface of exactly 4 fields (see below), instead of a bespoke schema per
subcommand. The other ~29 subcommands are out of scope; supporting them would need a separate,
later design.

## Dependency on Hayabusa

Takajo does not read raw evidence. `automagic -t` requires Hayabusa's JSONL timeline as input,
so Takajo can only run after Hayabusa's `json`-triggered `dfir-timeline` invocation has
produced one for that host.

The orchestrator enforces this at two points:

- **Config-load time:** `takajo.enabled = true` requires `hayabusa.json = true`. Since both
  default to `true`, this holds with zero configuration. The only failure case is an *explicit*
  contradiction — `hayabusa.json = false` with `takajo.enabled = true` in the base table or an
  active profile — which is a hard config-load error (`ExternalConfig::resolve` returns
  `Err(ConfigError(...))` mentioning both `takajo` and `hayabusa.json`), not a silent skip.
- **Run time:** even with valid config, the orchestrator only chains Takajo if Hayabusa's
  `json`-triggered `dfir-timeline` invocation actually produced a `.jsonl` file on disk for that host — checked
  with `out_file.is_file()`, not merely "the Hayabusa subprocess exited zero with no error." A
  Hayabusa run that reports success but, for whatever reason, leaves no JSONL file behind still
  causes Takajo to be skipped for that host, with a reported reason (see Manifest reporting
  below).

## Installing it

```bash
TriageSuite tools install
```

This installs the latest Takajo together with [Hayabusa](Hayabusa.md), which it needs, for the
current user; a run then uses both without a config. Run it again to update. TriageSuite does not
include Takajo: the command downloads
[Yamato Security's release](https://github.com/Yamato-Security/takajo/releases), checked against the
SHA-256 GitHub publishes for it. Takajo is under the GNU AGPL-3.0.

- **Without a network:** `TriageSuite tools install --from <zip>`, with the release zip for the
  machine's platform.
- **Platforms:** there is no Takajo for Linux ARM64 or 32-bit Windows. There, `tools install` warns
  and installs Hayabusa alone. On Windows ARM64 the x64 build is installed.
- The DLLs and the `templates/` folder in the release have to stay beside the binary. `tools install`
  keeps them there; do the same if you unpack a release yourself.

[`TriageSuite tools`](TriageSuite.md#triagesuite-tools) has the rest: where the tools are kept,
which zip is for which platform, proxies, and the exit codes.

## Enabling it

Takajo needs no configuration to run: with no `[takajo]` table and no `--config` at all, the
orchestrator behaves as though `[takajo]` were present with every field at its default —
`enabled = true`. Concretely, per host, after Hayabusa's `json`-triggered `dfir-timeline`
invocation:

1. The orchestrator looks up the binary: a `bin` other than the default `"takajo"` is used as given;
   otherwise the version installed by `TriageSuite tools install`; otherwise `takajo` on `PATH`, on
   Windows with each extension in `PATHEXT` too (`resolve_tool_bin()` in
   `crates/triage-orchestrator/src/external/invoke.rs`). A release's binary is named after its
   version and platform, so it has to be renamed to be found on `PATH`.
2. If the binary resolves *and* Hayabusa produced a JSONL file for that host (see above), Takajo
   `automagic` runs automatically — no flag is needed to opt in.
3. Set `bin` in the `[takajo]` table (or a profile overlay) to use a Takajo of your own instead.
4. Pass `--config <path.toml>` on `TriageSuite run` to supply the config file, and
   `--profile <name>` to select a named `[profiles.<name>.takajo]` overlay from it (`--profile`
   requires `--config` to also be given).

To disable Takajo outright, set `takajo.enabled = false` in the base `[takajo]` table or in an
active profile's `[profiles.<name>.takajo]` overlay.

## Configuration fields

The `[takajo]` table has exactly 4 fields, verified against the actual
`TakajoConfig` struct in `crates/triage-orchestrator/src/external_config.rs`:

| Field | Type | Default | Maps to |
|---|---|---|---|
| `bin` | string | `"takajo"` | binary path or name. The default means the installed version, then `PATH`; any other bare name is looked up on `PATH`, and a path containing a separator is checked directly |
| `enabled` | bool | `true` | auto-run if the binary resolves **and** Hayabusa produced a JSONL timeline for the host; `false` disables even when both are true |
| `level` | string (optional) | unset | `--level` (omitted entirely from argv when unset) |
| `display_table` | bool | `false` | `--displayTable` (flag only appears in argv when `true`) |

An unset `level` means "don't pass `--level` at all," deferring to Takajo's own built-in
default rather than TriageSuite hard-coding a literal that could drift from Takajo's defaults
across versions. A `[profiles.<name>.takajo]` overlay (`TakajoOverlay`) may set any subset of
these 4 fields; unset overlay fields fall through to the base `[takajo]` table's values
(`TakajoConfig::merge_overlay`).

## Execution requirements discovered via live testing

Three real requirements were found by running the orchestrator against the actual `takajo`
binary (Takajo 2.16.1) — none is documented in Takajo's own `--help` text in an obvious way.
All are handled automatically by the orchestrator; they matter to you only if you plan to
invoke Takajo by hand outside of TriageSuite.

1. **Working directory must be Takajo's own install directory.** Takajo checks that its own
   executable exists relative to the process's current working directory and refuses to run
   otherwise — regardless of the absolute paths passed via `-t`/`-o`. The orchestrator handles
   this by setting the subprocess's `current_dir` to the resolved binary's parent directory for
   *every* external tool it runs, not just Takajo (`invoke()` in
   `crates/triage-orchestrator/src/external.rs`: `if let Some(parent) = bin.parent() { cmd.current_dir(parent); }`).
   If you run `takajo automagic` manually, you must `cd` into Takajo's install directory first,
   or it will fail even with fully qualified `-t`/`-o` paths.

2. **`automagic -o` refuses to write into a directory that already exists**, failing with
   "Please specify a new folder name." Takajo creates its own leaf output directory and expects
   only the *parent* to exist beforehand. The orchestrator never pre-creates Takajo's own output
   folder (`<out>/<output_id>/Takajo/`) — it only `create_dir_all`s the host directory
   (`<out>/<output_id>/`) that folder will live under, and lets Takajo create the `Takajo/` leaf
   itself. If you run `automagic -o` manually, make sure the target directory does not already
   exist.

3. **The progress bar needs a console on Windows.** While scanning the timeline Takajo draws a
   progress bar, whose cursor and erase calls fail with "The handle is invalid" (exit 1) when
   stdout is not a console. The orchestrator always pipes a tool's stdout into its process log,
   so it always passes `-s` (`--skipProgressBar`), and the run then completes. If you redirect
   Takajo's output by hand on Windows, pass `-s` too.

## Output layout

Under the default `--layout velo`, Takajo's own Velo category
(`VELO_CATEGORY = "ThreatHunting"` in `crates/triage-orchestrator/src/external/tools/takajo.rs`)
puts the automagic tree directly at:

```
<out>/Processed-<HOST>-<stamp>/ThreatHunting/
```

— a category no in-process TriageSuite tool otherwise writes to. Under `--layout native`:

```
<out>/<output_id>/Takajo/
```

Either way, this directory is created by Takajo itself (see above), not pre-created by the
orchestrator. Its exact contents depend on what `automagic` finds relevant in the Hayabusa
results for that host — confirmed on a real capture with the real 2.16.1 binary: `ListDomains.txt`,
`ListHashes-*.txt`, `Stack*.csv` aggregation files, `Timeline*.csv` views, `TTPSummary.csv`,
`MetricsUsers.csv`, `scriptblock-logs/`, and similar analysis outputs. The orchestrator does not
enumerate or validate individual files inside this directory; it treats the directory itself as
the output artifact and records it in the manifest only if it exists on disk after the
subprocess exits successfully.

`ctx.velo_dir` (the run's Velo collection directory) drives the velo-layout path; `ctx.host_dir`
(always `out_root.join(&host.output_id)`) drives the native-layout path — `Takajo::plan()`
picks between them the same way `Hayabusa::plan()` does (see `docs/tools/Hayabusa.md`).

## Manifest reporting

Each Takajo invocation attempt produces one `ExternalToolReport` entry
(`crates/triage-orchestrator/src/external/report.rs`). Real values from a run under the default
`--layout velo`:

```json
{
  "tool": "takajo-automagic",
  "found": true,
  "invoked": true,
  "exit_code": 0,
  "output_paths": ["<abs-out>/Processed-HOST-<stamp>/ThreatHunting"],
  "bin": "<tools>/takajo/2.17.0/takajo-2.17.0-win-x64.exe",
  "bin_source": "managed",
  "version": "2.17.0"
}
```

`error` is omitted from a successful entry rather than serialized as `null`, and the paths are
absolute whatever `--out` was given -- `<abs-out>` and `<tools>` above stand in for the absolute
output root and tools folder. Under `--layout native`, `output_paths` is `["<abs-out>/<output_id>/Takajo"]` instead --
`output_id`, the filesystem-safe per-collection directory name the manifest records, never the
raw hostname, so a machine collected twice keeps a stable directory per collection
(`external::driver`).

Field semantics:

- `tool` — always the literal `"takajo-automagic"`.
- `found` — whether a binary was found (see "Enabling it" above).
- `invoked` — whether the subprocess was actually spawned (`false` only if spawning itself
  failed, e.g. permission denied).
- `exit_code` — the process exit code, if the subprocess ran.
- `output_paths` — contains the automagic output directory only if the subprocess exited
  successfully *and* that path exists on disk afterward; a zero exit code alone is not
  sufficient to claim the output.
- `error` — populated on failure with the subprocess's trimmed stderr (or a fallback
  `"exited with status ..."` message if stderr was empty), or with a spawn error message.
- `bin`, `bin_source` — the binary's absolute path, and where it was found: `config`, `managed`
  (installed by `tools install`) or `path`. Omitted when no process was attempted.
- `version` — what the binary answers `--version` with, asked once per run. Omitted when it could not
  be read.

If `takajo.enabled = true` but Hayabusa did not produce a JSONL timeline for that host (binary
missing, `hayabusa.enabled = false`, `hayabusa.json = false` — which config validation normally
prevents when paired with `takajo.enabled = true` — or the JSONL file was simply absent after a
Hayabusa run), the reported entry looks like this instead:

```json
{
  "tool": "takajo-automagic",
  "found": true,
  "invoked": false,
  "exit_code": null,
  "output_paths": [],
  "error": "skipped: hayabusa did not produce a JSONL timeline for this host"
}
```

If the `takajo` binary itself cannot be resolved, the entry instead reports `"tool": "takajo"`, `"found": false`,
`"invoked": false`, with no error message — the same `not_found()` shape used for Hayabusa.

## Example configuration

```toml
# triage.toml

[hayabusa]
bin = "hayabusa"
enabled = true
csv = true
json = true          # required: takajo.enabled = true needs hayabusa.json = true
rules = "./rules"
min_level = "informational"

[takajo]
bin = "takajo"        # the default: the installed version, then PATH
enabled = true
level = ""            # unset — defer to Takajo's own default
display_table = false

[profiles.quick.hayabusa]
min_level = "high"
proven_rules = true

[profiles.quick.takajo]
enabled = false        # skip Takajo entirely for a fast pass
```

The `quick` profile only overrides `takajo.enabled`; every other `[takajo]` field (`bin`,
`level`, `display_table`) is inherited unchanged from the base table via the additive
per-field overlay merge.

## Examples

```sh
# Auto-run Hayabusa + Takajo automagic with no config file at all
# (install them once first)
TriageSuite tools install
TriageSuite run /path/to/capture --out ./triage-results

# Use a config file with explicit rule paths and Takajo settings
TriageSuite run /path/to/capture --out ./triage-results --config ./triage.toml

# Use the "quick" profile from that config, which disables Takajo
TriageSuite run /path/to/capture --out ./triage-results --config ./triage.toml --profile quick
```
