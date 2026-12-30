# The OxideLens app: developer notes

The desktop app is a Tauri v2 shell (`crates/oxl-app`) around a React and
TypeScript front end (`app/`). The engine (`crates/oxl-engine`) holds every
rule; the backend drives it from a window, and the front end renders what the
backend answers and keeps what it is showing. These notes cover how to run it,
the contract between the two halves, how queries are superseded and
cancelled, the conventions front-end code follows, the case record's screens
and keys, the Review tab, the agent chip and the activity panel, the agent
bridge the app serves the CLI through, the Processing tab that runs
TriageSuite on captures, where state is kept, and the
debug-only MCP bridge an agent can drive the window through. All names in the
examples are synthetic.

## Running it

You need the Rust toolchain, Node 22, and on Windows the WebView2 runtime
(part of current Windows). The first build compiles DuckDB from source and
takes several minutes; later builds are quick.

```
cd oxidelens
npm --prefix app ci                 # the front end's packages, the Tauri CLI among them
```

**The app, in development.** From `crates/oxl-app`, run the Tauri CLI:

```
cd crates/oxl-app
../../app/node_modules/.bin/tauri dev      # or `cargo tauri dev`, with tauri-cli 2 installed
```

(In PowerShell the same path with backslashes runs the CLI's `tauri.cmd`.)
The CLI starts the Vite dev server (`beforeDevCommand`, http://localhost:5173)
and builds and runs the debug binary, which loads the front end from it and
reloads it as you edit. A debug build carries the MCP bridge (below) and opens
a console window on Windows, where the backend's panics land.

**The mock dev page.** The front end alone, in a browser, on a fake backend:

```
npm --prefix app run dev:mock      # http://localhost:5173, with a MOCK banner
```

`app/src/mock/` answers every command of the contract from a seeded
5,000-row, 40-column `mock_events` relation (with hostile cell text: markup, a
bidi override, a zero-width joiner, BEL, a formula, a 5,000-character value)
and a Hayabusa-like `mock_hayabusa`, with the backend's supersede, cancel,
`busy` and `case-changed` behaviour. Its case record (`mock/records.ts`) holds
an analyst's reviewed entry, an agent's unreviewed one, two undated entries,
records of every kind, links, a tag, a note and history, with the engine
fixtures' hostile record values (`HOSTILE_RECORD`) among their text. The
Overview, Find, Stack, SQL and notebook commands answer from the recorded
fixtures (whose relations are the engine fixtures', `evtxtriage_events` and the
rest), `find_run` streaming its `find-progress` events a relation at a time
(`setMockFindDelay` sets the pause; tests set 0 unless they cancel mid-stream),
and the notebook's case queries, an analyst's and an agent's, change in memory;
an import replays the engine's recorded import of a file of the same name
(`notebook_import_answers.json`: Review Focus 5's hostile file and the files
refused for size, format, version and count), and under `dev:mock` *Import…*
picks `notebook.json`.
An entry's candidates are the engine's recorded pages as well
(`entry_candidates.json`: an entry whose rows name accounts and IOCs of six
types, some twice in another spelling, beside values no record takes, and an
entry with 120 accounts), looked up by the `limit` and `after` asked. The mock
reads no row for a candidate, and a page the recorder did not ask is refused.
The recorded relations' rows carry what the engine's merged list says of each
(`overview_relations.json`: its summary, and its primary time in UTC
microseconds), and the mock repeats that instead of working it out.
It is a compile-time switch
(`__OXL_MOCK__`, true only for that dev server), so no other build holds any of
it. The mock holds no rules and shows every time in UTC: use it for layout and
interaction, never to check what the engine answers.

**A test build.** A release binary that serves the built front end itself:

```
cd crates/oxl-app
../../app/node_modules/.bin/tauri build --no-bundle    # or `cargo tauri build --no-bundle`
```

The CLI builds the front end first (`beforeBuildCommand`) and then the
binary, which it names `target/release/OxideLens` (`.exe`) on Windows and
macOS, and `oxl-app` on Linux. Copy it from there. Windows, and macOS by
default, take `OxideLens` and `oxl-cli`'s `oxidelens` for the same name, so in
one target folder the later build replaces the other: give one of them another
`CARGO_TARGET_DIR`. `--no-bundle` leaves out the installer
part, which `tauri.windows.conf.json` and `tauri.macos.conf.json` configure
and `scripts/build-installer-windows.sh` and
`scripts/build-installer-macos.sh` run (see
[INSTALL.md](../../docs/INSTALL.md#building-the-installers)). A release build
has no MCP bridge and no console window. `cargo build --release -p oxl-app`
on its own is not a test build: without the CLI the binary is built in dev
mode and looks for the dev server.

**Tests and checks.** From `oxidelens/`: `cargo test`, `cargo clippy
--all-targets -- -D warnings` and `cargo fmt --check`. From `app/`: `npm run
lint`, `npm test` and `npm run build`. `scripts/check.sh` at the repository
root runs them all. Four ignored tests are run on purpose:

- `cargo test -p oxl-app --test record_fixtures -- --ignored` rewrites the
  recorded engine answers the front end's tests use
  (`app/src/test/fixtures/*.json`).
- `cargo test -p oxl-app --test walkthrough -- --ignored --nocapture
  real_case_walkthrough`, with `OXL_WALKTHROUGH_CASE` set to a case file, runs
  the end-to-end walkthrough (below) on that case and prints what each step
  saw and how long it took.
- The same with `real_case_performance` and `OXL_PERF_CASE` prints the grid's
  costs on that case, warm: the first page of the largest relation, a
  filter-row change, group headers, the histogram, value counts, and
  full-width blocks of the widest relations. The test's header lists the
  variables that choose the columns.
- The same with `real_case_bridge_timings` and `OXL_BRIDGE_CASE` times the
  agent's commands on that case, over the bridge and then direct, each a
  process of the `oxidelens` binary (`OXL_BRIDGE_EXE` chooses another, a
  release build say): `overview`, `find` of an address (`OXL_BRIDGE_FIND`,
  default `203.0.113.7`, the fixtures' address; set it to one the case
  holds), `stack` (`OXL_BRIDGE_STACK`, default `evtxtriage_events.EventId`) and `mark set` of 1,000 rows as an agent. The
  case is held by an app state in the test process that serves the bridge as
  the window's does, without a window. It writes marks and batches.

All of them open the case through the app, which upgrades a case below format
5 in place, and the walkthrough writes to it: the display zone, a saved view,
marks, entries, records, IOCs and notebook queries. Its exports go into a temporary
folder of its own, never beside the case.
`real_case_walkthrough` also times the case record there: M on 1,000 rows, a
re-check of 100 evidence rows, the four sheet lists, *Sweep all* over 20 IOCs
and the three exports; then the step 4 walk (below) and its costs: the
Overview's three reads, find of an address across every relation (first line
and all) and its /24, a stack over `evtxtriage_events.EventId`, each starter
query, and close and reopen taken apart. It finds the address and the anchor
in the case (`OXL_WALK_FIND` and `OXL_WALK_ANCHOR` choose them instead).
**Run them on a copy, never on an analyst's case.**

`tests/walkthrough.rs` is also an ordinary test on the two-host fixture: new
case, load the run, open `evtxtriage_events`, filter row `Security`, exclude
`4624` in the Values tab, group by `Channel` then `EventId`, brush the
histogram, switch the zone to `America/New_York` and check a time, save a
view, close and reopen the case, apply the view, export CSV, open a session.
Then the case record, on a case with WS01's logons (`two_hosts_logons`):
S on three rows, M on one, take the account and the IOC the candidates offer,
read the account's logons and the IOC's sightings, mark the entry reviewed,
export the timeline, workbook and report, and read the four sheets; and on
the first case, evidence through a later run (`rerun_ws01_events`): one
evidence row moves to its identical new row, the other stays "from a
superseded run", and removing the first run is refused until confirmed.
Then the step 4 walk, on `attention_run` and `hayabusa_stacks_run` in one
case: the Overview's cards, coverage and every Needs-attention finding; the
1102 finding opened (1 row); F on `203.0.113.7`, contains then /24, every
hit marked; K on Hayabusa's `RuleTitle`, rarest first, a value opened, the
stack saved to the notebook; "Timeline around an anchor" with `[time]` and
`[minutes]`, and its result exported; a notebook file exported from another
case imported; and the same runs in a format 3 case upgraded to 5 on open.
Then the step 5 walk (`the_agent_walkthrough_over_the_bridge`), on the
analyst's case `analyst_case`: the app opens it and serves the bridge; the
built `oxidelens` binary, as `agent:claude`, runs `overview`, `find
203.0.113.7`, a `rows` page, `entry promote` with a reason, `ioc add`, `mark
set` of three rows, `entry edit E-1` and `link add` to E-1 (both proposals),
each forwarded and logged; `review_counts` is 5; the analyst accepts the
entry, rejects the batch, accepts the title proposal with their own wording
and accepts the link proposal; the final state matches a pinned JSON; and the
same script run direct on a copy, with the app's case closed, gives the same
answers and the same review items.
It calls the same command functions the window's `invoke` reaches, with the
arguments the front end builds, so a change that breaks the window's main path
fails `cargo test`. What it cannot see is rendering: layout, focus and drawing
are checked by hand in the window.

## The contract

The window and the backend share one contract, generated from the Rust types
and checked in under `app/src/contract/generated/`. Never edit those files by
hand.

**One TypeScript type per Rust type.** Every type a command takes or answers
derives `ts_rs::TS` beside its serde derives (in the engine behind its `ts`
feature), and ts-rs reads the serde attributes, so a rename, a default or an
untagged variant is the same on both sides. Each type becomes one
`<Type>.ts`. An `Option` is `T | null`, and every field is required in
TypeScript: the front end always sends complete objects, and serde defaults
are tolerance for other callers, not something the front end relies on. A
64-bit integer (row ids, counts, offsets) is `number`, because what the
window receives is JSON that `JSON.parse` reads into a `number`; every such
value is far below 2^53.

**`commands.ts`** holds `COMMANDS` (every command name, in the contract's
order), `CommandArgs` (each command's arguments, named as `invoke` takes them:
the Rust parameter in camelCase, so `query_id` is `queryId`), `CommandResult`,
`EVENTS` with `EventPayload`, and `CommandError`. The order of `COMMANDS` is
the order of `contract::COMMANDS` in `crates/oxl-app/src/contract.rs`, of the
signature table beside it, and of the `handlers!` list in `src/lib.rs`; a test
holds all three to one list.

**Drift fails a test.** `cargo test -p oxl-app --test contract` compares the
checked-in files byte for byte with what the Rust types generate, and calls
every command through Tauri's own IPC to check it takes exactly the arguments
the contract names. To regenerate after a change:

```
OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract
```

On the front end, `app/src/api.ts` is the only caller of `invoke` and
`listen`: one typed wrapper per command, `isCmdError`, and the event
listeners. The engine's limits the window works within, `MAX_LIMIT` (a page
of any listing), `MAX_ACTION_ROWS` (an action on rows) and `MAX_HIGHLIGHTS`
(the values one grid highlights), and the names of the relations of traces and of
the event records, are generated
beside the types into `limits.ts` from the engine's own constants; the front
end imports them and holds no copy. The mock backend answers exactly the commands `api.ts` calls, and
`app/src/mock/backend.test.ts` fails otherwise.

**Adding a command:** write it as a plain function over `AppState` in
`src/cmd/`, with a `#[tauri::command(async)]` wrapper in that module's
`commands` (no command runs on the window's thread); add its name to
`COMMANDS`, its signature to the table (with `read!` if it reads the case,
which adds `queryId` and `slot`) and its wrapper to `handlers!`, all in the
same place in the order; regenerate the contract; add the wrapper to `api.ts`
and an answer to the mock.

**Errors.** A failed command rejects with `{ code, message }`. `code` is
what to branch on: the engine's `not_found`, `invalid`, `refused`,
`case_locked`, `needs_upgrade`, `engine`, `io` and `internal`, and the app's
own `no_case`, `busy` (another write is running), `superseded` and
`interrupted`. `message` is for a person and is shown through `displaySafe`.

## Query slots and cancellation

No query runs on the window's thread, and every read can be superseded or
cancelled.

**Every read takes `queryId` and `slot` first.** The window makes a fresh
query id for each call (`newQueryId()`); the slot names what the answer fills
on screen. The grid's slots are per tab: `tab:<id>:page:<offset>`,
`tab:<id>:counts`, `tab:<id>:hist`, `tab:<id>:hist-brush`, `tab:<id>:export`
and so on. A dataset tab's id holds its relation's name (`dataset:<relation>`).
The engine cuts a name it derives from a file to 128 characters
(`MAX_RELATION_NAME`) and refuses a longer typed one, but a case loaded
before that cap may hold a loose file's whole file name made safe, so a slot
may be up to 1,024 characters (`MAX_SLOT`), as may a dataset name keying a
layout or colour rules in the settings; a query id, which the window makes
itself, up to 64 (`MAX_ID`). Slots and ids are characters of
`A-Z a-z 0-9 _ - : .`, and the mock backend checks them as the app does.

**A newer query on a slot supersedes the one there.** The registry
(`src/queries.rs`) interrupts the older query, which answers `superseded`.
Typing ten characters into the filter row in a second leaves exactly the last
state's rows, counts and histogram on screen: the nine earlier queries end
`superseded`, and the front end never draws an answer for a state it is no
longer showing.

**`query_cancel` stops queries by id**, and they answer `interrupted`. An id
cancelled before its query starts is remembered (the newest 256), and that
query answers `interrupted` without running. DuckDB clears an interrupt when
the next statement starts, so a stopped query is interrupted again every
50 ms until its call returns.

**Reads run beside each other and beside a write.** The open case has one
writer connection, the only one that changes the case, and 8 readers cloned
from it. A read registers first, then waits for a reader (giving up as soon as
it is superseded or cancelled), so a slot's queries keep the order they
arrived in. A write that arrives while another write runs answers `busy`
rather than queueing; after every successful write the backend sends
`case-changed` with what it touched (`sources` for a load, `views`,
`display_zone`, `catalog` for a column's declared type and zone or a
relation's primary time (`column_declare`, `primary_time_set`); for the case record `marks`, `tags`, `notes`, `entries` and
`records`, as `src/cmd/record.rs` lists per command; `notebook` for every
notebook write; `review`, the review queue, for an accept or reject of a
review item, which names `entries`, `marks` and `records` too, since the
decided item can be any of them (`src/cmd/review.rs`)), and the front end
reads again what that affects. `views` and `notebook` move no row, so a grid keeps its rows and its
selection through them.

**A CSV export is a read and a job.** `grid_export` runs on a reader under its
query id, announces `job-started` and `job-finished`, and registers a cancel
flag with its query: `query_cancel` with the export's id (or a newer query on
its slot, or the case closing) stops it between statements, and its partial
file is removed. Stopped after its file was renamed into place, it answers
its report, because the file is there. **One export runs at a time** across
all tabs: the shell holds the one cancel slot, and a second export is refused
in the window until the first ends.

**The record exports** (`export_timeline`, `export_workbook`,
`export_report`) are reads and jobs in the same way. The record is the
analyst's notes, read whole and quickly, so each holds the write gate for all
its work: it waits for a running write first (giving up when stopped), and a
write that arrives while it runs answers `busy`. No load can then make the
target part of a source between the engine's checks and its rename.
`ioc_sightings` is a read that also carries a cancel flag, which the engine
looks at between relations; the window sweeps one IOC at a time on the
`sightings` slot.

**Reads that fan out** carry a cancel flag in the same way, because the
engine runs them on connections of their own that the reader's interrupt
does not reach: `coverage` and `attention` (between relations, and inside a
check's query), `find_row_ids` and `stack_open_chips` (their statements run
under the engine's own interrupt), and `sql_run`, whose one SELECT runs on a
connection made for it alone, so `query_cancel` stops it through the flag.
Each answers `superseded` or `interrupted` when stopped, as any read does.

**`find_run` streams** (ruling Q8). After each relation, in the order it
searches them, the window hears `find-progress` with the query's id, the
relation, that relation's hits (exactly the hits the answer holds for it),
`searched` and `total`: how many relations are done, and how many the find
set out to search, known before the first. The command's answer is the whole
`FindResult` after the last, with the same `total`. Each hit's `first` and
`last` come with `first_shown` and `last_shown` on the zone the window
sends, as a stack row's do; a `?tz` time is shown as written. Each hit also
carries `open`, the chips that select exactly its rows (ruling R-13b),
which the window applies as given. A Find's time range is typed on the
display zone's clock and converted by `zone_to_utc` (ruling R-13a), the
date-range chip's own conversion: a start as the instant typed, an end as
the last instant of its second, so a find keeps the rows a chip would.
It is the one event that carries case text, and the window draws it through
`displaySafe` and only while its `queryId` is the find the tab shows.
Stopped (`query_cancel`, a newer find on its slot, the case closing), it
stops after the relation it is on and still answers what it found, with
`cancelled: true` and the relations it searched, so the tab can say how far
it got.

What a Find tab's run is at any moment is one state machine,
`app/src/find/lifecycle.ts`: converting its time bounds, running, out of date
and waiting for the summary to be asked again, stopping, stopped, done or
refused. Every event goes through its `step` (the analyst's find and Cancel,
a converted bound, progress, the answer, a refusal, `case-changed`, the
shell's summary), which alone decides what the run becomes and which calls
follow; `find/runner.ts` makes the calls. Three of its rules: an engine event
is taken only for the run in the phase that waits for it, so a late one is
never drawn; Cancel is final, so nothing that arrives afterwards asks a
cancelled find again; and a refresh stopped mid-stream leaves the lines from
before the change drawn, which the footer says, unless the engine's whole
answer arrives after Cancel after all (the stop reached a find that had
already finished): that answer is what the refresh was asked for, so it
replaces the held lines. Change a rule there, not in the tab.

The SQL and Stack tabs' runs are machines of the same kind
(`sql/lifecycle.ts`, `stack/lifecycle.ts`), and all three share one rule:
while what a tab draws is from before a change of the case (lines held
through a refresh, a run out of date, a stopped run the case changed under),
`drawnIsCurrent` is false and every action that acts on the case as it is now
is off until an answer of the current case is drawn: Find's *Mark all*, *Open
all hits*, *Add as IOC…* and *Highlight*; the SQL result's S, U and M (refused
in the status bar) and its *Export CSV*; the Stack's value clicks and its
*Export CSV*.

**`schema_describe`** is bounded as the Overview is (ruling R-11e): the
views of the first `MAX_LIMIT` relations by name and the case's own tables,
with `total` and `truncated`. A view's row count is the stored count of its
active datasets, the Datasets list's, so no view is scanned; its columns are
the ones DuckDB says it has.

**`sql_export` and `stack_export`** are reads and jobs as `grid_export` is:
the rows are written beside any write, and the target's second check and the
rename wait for the write gate (the guard the engine's guarded exports take).
**`notebook_export`** is a read too (ruling R-11a), on a reader under its
query id, with the write gate as its guard across the target's second check
and the rename, as `sql_export` takes it. It sends no `case-changed`, and it
is no job: the file is at most 1 MiB.

**Closing the case** stops every registered query, lets none register until
it is done (`no_case`), waits for the readers to come back, and drops them
before the writer, so the file can be opened again as soon as `case_close`
returns. Quitting the app closes the case off the event loop's thread and
waits for that a bounded time.

## Writing front-end code

**Where things are.** `app/src/api.ts` is the only caller of the backend
(`call()`, one typed wrapper per command, `newQueryId`, `isCmdError`, the
event listeners) and the only importer of `@tauri-apps/api`. The contract
types in `app/src/contract/generated/` are written by `cargo test -p oxl-app
--test contract`; regenerate them, never edit them. `app/src/text.ts` has
`displaySafe` and `displaySafeMultiline`. `app/src/shell/slots.tsx` names the
mount points a screen fills, and `useShell()` (`shell/context.ts`) is how a
screen reaches the shell: status bar, errors, settings writes.
`grid/dialogFocus.ts` has `useDialogFocus` and `trapTab`, `shell/keys.ts`
has `isTypingTarget`, and `shell/useCaseChanged.ts` subscribes to
`case-changed`.

**Answers that arrive late.** A read can come back after the screen has moved
on: the state, zone, rules, tab or case changed while it ran. The front end
draws only answers that belong to what it shows now, and every async path
follows the same four rules. `grid/useGridData.ts` is the reference:

- Key the request by what it reads: `stableKey([state, zone, rules])`, not
  object identity, so an equal state does not refetch and a changed one does.
- Take a version (or key) before the call, and compare it after *every*
  `await` and in the rejection path too. A mismatch drops the answer, whatever
  it holds.
- Record the query ids in flight. When the version moves on, cancel them with
  `query_cancel` and forget the settled ones. A copy or export run gets its own
  session (`GridStore.beginCopy()`) that a newer run or a state change ends.
- Treat `superseded`, `interrupted` and `no_case` as "not drawn", never as
  errors.

When one step reads state that another step writes, swap them together in
one record (`grid/useMatches.ts` keeps `{key, state, running}` and swaps it
in one layout effect), so a render between the two never pairs a new key
with an old state.

**Settings writes** go through the shell's one queue (`shell/Shell.tsx`;
screens reach it through `useShell()`'s `saveLayout`, `saveColourRules` and
`setHistogram`): plain changes coalesce, an awaited save (`saveSettings`, the
settings dialog's) is its own entry, and each
write is the last confirmed reply plus the queued changes. A second write
path can persist an older object last, so there is none.

**Keyboard and focus.** Every action has a keyboard path. Use a `<button>`
for anything clickable. A dialog focuses its first control when it opens and
gives focus back to the control that opened it when it closes
(`useDialogFocus(box, returnTo)`; pass `returnTo` when a menu opened it,
because the menu is gone by then). A modal keeps Tab inside it (`trapTab`).
Shortcuts do nothing while `isTypingTarget` is true. ESLint
(`jsx-a11y`) fails a mouse-only handler on an element that cannot take focus.
Where pointer-only is deliberate, the disable comment says what the keyboard
path is instead.

**Tests.** Screen tests call the real `api.ts` against the mock backend
(`src/test/backend.ts`: `callLog`, `callsOf`, `overrideCommand`,
`emitEvent`). Shapes the engine really answers come from the recorded
fixtures (`src/test/fixtures.ts`). Every component that renders case data
also renders the mock's hostile rows. For each async path, a test holds the
first answer back, changes the state, then releases the answer and asserts
it is not drawn.

## The case record in the window

The case record's screens are four sheets pinned after the Overview tab,
**Timeline**, **Hosts**, **Accounts** and **IOCs**, each tab with a count (one
page, up to 1,000, then `1000+`), and the editors they open in the right pane.
Every rule is the engine's: the screens send what the analyst asked for and
show the engine's answer, or its refusal in place (the status bar for a row
key, the editor for an edit), never in a dialog.

**Marks.** Suspicious amber ● `#f5a524`, Malicious red ■ `#f0565b`,
Malicious: not on Timeline a hollow red □ in the same red, Agent: malicious
purple ◆ `#a78bfa` (the light theme uses contrast-adjusted shades of the same
three colours); nothing else uses these colours or glyphs, and a colour rule
never hides a mark. Malicious (■) is derived: the row is evidence on a live
entry an analyst made or reviewed. Malicious: not on Timeline (□) is the
stored Malicious flag X sets: the analyst has called the row Malicious and it
is on no such entry yet. An analyst's flag outranks an agent's entry, and a
flag stays under evidence, so detaching the row or deleting its entry leaves
it □. The Mark filter offers the two as separate ticks, **Malicious: on
Timeline** and **Malicious: not on Timeline**. The left pane counts each
state and opens the worklist of its rows across every dataset; the Malicious
count includes the flagged rows, with a sub-line "n not on Timeline" that
opens theirs alone. A dataset with marked rows shows its name in the colour
of its most severe mark, with the count beside it.

**The row keys** on a dataset grid (`records/useRowActions.tsx`), inactive
while a text field has focus or with Ctrl, Alt or Meta held:

| Key | What it does |
|---|---|
| X | Mark the selection Malicious (the stored flag, □ until the row is on an analyst's entry); no dialog, no confirmation |
| S | Mark the selection Suspicious; no dialog, no confirmation |
| U | Clear its stored marks, Suspicious or Malicious; no dialog. A row with nothing stored is left as it is, without a word, unless it is evidence on an analyst's entry: that row is refused, naming the entry to detach it from |
| M | Make a timeline entry per row, with the row as evidence, and show it in the entry editor; no dialog |
| T | Tag or untag the selection (a small dialog) |
| N | A note on the focused row (a small dialog) |
| A | Attach the selection to an entry picked from the most recent, typing to narrow |
| I | The focused cell's value as a new IOC, its type the engine's guess, confirmed before it is added |

Each acts on the row ids the grid resolved the selection to before it writes,
at most 10,000 (more is refused in the status bar with the count); after the
re-read that follows, the selection is rebuilt from those ids. On a grouped
grid the keys act on the focused data row, and I is the only cell key; a
merged tab has the row keys but no I. The key strip lists only the keys live
on the tab shown. The row detail lists the entries holding the row, each
labelled "added by agent: <name>" when an agent made it, and says when a
Malicious flag sits under the row's evidence. Each change to a mark is in the
history: `mark_set`, `mark_clear`, `mark_take_over` (an analyst taking over an
agent's mark) and `mark_change` (X over Suspicious, or S downgrading one's own
flag).

**Checkboxes and the selection bar.** Dataset grids and merged tabs have a
fixed checkbox column before the Mark column; it cannot be hidden, sorted or
filtered. A row's box toggles that row, like Ctrl+click; Shift+click on a box
adds the range from the anchor and keeps earlier checks (Shift+click on a
cell still replaces the selection). The boxes read and write the grid's one
selection. The header box is checked when every matching row is selected,
indeterminate when some are; a click selects every row the filter matches,
or, when all are selected, clears the selection. It never selects a partial
set: past 10,000 matching rows it is disabled, with the tooltip "Filter to
10,000 rows or fewer to select all (n match)", and it waits, disabled, while
the counts are being re-read. In a merged tab it is also disabled while the
list is truncated ("Load every row to select all"), so it never acts on rows
not yet loaded. With 2 or more rows selected, the selection bar shows the
count and buttons for Malicious (X), Suspicious (S), Clear (U), Tag… (T),
Attach… (A) and Clear selection; each runs the same action as its key. The
bar lies over the chip bar (in a merged tab, over the header row right of
the checkbox column, so select-all stays in reach), so no row moves when it
comes or goes. After a mark button, focus goes back to the grid. Esc, in the
grid or on the bar, clears the selection. On a dataset grid (a merged tab
has no cell menu), the cell menu ends with a mark group, **Mark Malicious (X)**, **Mark Suspicious (S)** and
**Clear mark (U)**: on a row in the selection it acts on the selection,
otherwise the clicked row becomes the selection first.

**Timeline** (`records/TimelineSheet.tsx`): the entries by time, the undated
("needs a time") last, as a table or as Host lanes on one time axis;
filtered by text, status, host and tactic, and grouped by host, tactic or
status; past 1,000 entries it pages. Keys on the table: ↑ ↓ select, N new
entry, Enter edit, R mark reviewed, Del remove (it asks once, because the
entry's rows lose the Malicious mark it gave them; the rows stay in their
datasets).

**The entry editor** (`records/EntryEditor.tsx`): the time in UTC with where
it came from (the row or typed), title, description, ATT&CK tactic and
technique ids, status with *Mark reviewed* (refused for an undated entry),
the records it links (each opens its sheet with the record selected; more
are linked from a picker that filters through the engine and pages), its
evidence rows, each re-checked on every read (unchanged, changed, from a
superseded run, source removed) and opening its dataset at the row, its
history, and after M the **candidates**: the accounts and IOCs its rows name,
each added and linked with one click. Each `entry_candidates` call reads
every evidence row the entry has and answers a page of 100 in the order of
their record keys; *Show more* asks for the page after the last candidate
shown, sending its `kind`, `ioc_type`, `value` and `domain` back as `after`
(a `CandidateKey`).

**Hosts, Accounts and IOCs** (`records/RecordSheet.tsx`): a grid of the
records with the engine's computed columns (entries, first and last seen,
hosts seen), a filter row and header sorts that go to the engine, grouping,
and the record editor in the right pane. Keys: ↑ ↓ select, Enter edit. An
account's editor shows its **logon summary**: successes and failures by host
and logon type, each count opening its rows in a dataset tab with a chip that
reads as the account (`Logons: ACME\jdoe · type 10 · WS01 · success`), and
the rows that do not parse counted. The IOCs sheet has *Find sightings* per
IOC and *Sweep all*, one IOC at a time on the `sightings` slot with its
progress and *Cancel*; what they find is kept in the window until a
`case-changed` that can move a sighting (any kind but `marks`, `tags`,
`notes`, `entries`, `views` and `notebook`, so a load, a record write or a
zone change),
which also stops a running sweep, and *Show hits* opens the find as a merged
tab. The type strip's counts are one `ioc_type_counts` read. A grid cell
whose value is a live IOC is underlined.

**Export** in the top bar writes the timeline CSV, the XLSX workbook or the
Markdown report through a save dialog, as the status-bar export job with its
cancel; a cancel is the neutral line "Export cancelled.", and a refusal (the
case file, a path inside a loaded run) is shown as the engine words it.

## The Overview, Find, Stack and SQL tabs

Four more screens, each a tab, with the same rule as the case record's: the
engine decides every number, label and refusal, and the tab draws it. Every
time a tab shows is the engine's `_shown` text in the case's display zone; a
`?tz` time is shown as written and says so. The one exception is a SQL
result's values, which are the query's own and shown as typed (below).

**Overview** (`overview/`), the tab a case opens on, pinned first. Three
reads, each re-read on the `case-changed` kinds that can move it, the last
answer staying drawn meanwhile:

- **Host cards** (`host_cards`): per host its OS and collection from the run
  manifest, its role from the Hosts sheet, when it was collected, its zone,
  datasets and rows, and its run state: complete, partial (naming each tool
  that failed), loose, or unchecked (its run has no `run_manifest.json`
  listing it, so whether a tool failed is not known). Its mark counts follow
  every mark. *open datasets →* narrows the left pane to the host.
- **Needs attention** (`attention`): every check of the starter notebook's
  `-- check:` queries, in order, run through the same SQL path as the
  analyst's. Each finding has its severity glyph (■ red, ▲ amber, ● info; the
  ■ here is a severity, drawn in the danger colour, not a row mark), its text
  and a link: a dataset scoped to the host with the engine's chips (the 1102
  opens exactly its event), the tool log, the inventory note, the zone
  declaration (`column_declare`) or the conversion-failure filter. A check
  that could not run says why under "n checks not run"; none is ever left
  out. The checks and their thresholds are the plan's Q3: `log_cleared`,
  `channel_window`, `blackout_gap` (aligned and single-channel),
  `record_gap`, `conversion_failures`, `tool_failed`, `tool_damaged`
  (event logs that lost data, which the suite read in part), `tool_empty`,
  `undeclared_zone` and `inventory_notes`; `trace_gaps`, what a trace could
  not see: one line per trace and host that counts its gaps and names
  five of their kinds in words, those that make it amber first, opening the
  host's `trace_gaps` rows of that trace, amber
  unless every kind is on the query's list of those that only tell how to read
  the trace (a log that was missing, short or not read in full is amber,
  forwarded events too, and so is a kind not known), the amber ones first, and
  not run when no trace is loaded;
  a trace silences no other check; and `web_detections`, the Sigma
  rules IISTriage matched in a host's web logs: a finding per rule, red for
  critical and high, amber for medium, opening the host's rows of
  `iistriage_detections` for that rule, and one info line per host counting
  its low and informational rules. The suite writes no detection file when no
  rule matched, so without the relation the check has run, and found nothing,
  when a run manifest says the rules read a log. The rules are on by default,
  so a host without IIS logs has them in its manifest too: a run that read no
  log on a host is no detection run of it, and where no host has one the
  check is not run ("no IIS log was read"). A host's newest detection run is
  the one that counts, whatever it found: it replaces the host's earlier
  detections and their summary, and the load report names the relations and
  the source it replaced. So a re-scan with fewer rules
  (`--no-builtin-rules`) hides what only the earlier rules matched, and one
  that matches nothing leaves the host with none; removing the re-scan brings
  the earlier ones back. Such a re-scan may have written no CSV at all, and is
  the one kind of empty run that loads; any other is refused. A run in which
  IISTriage failed and wrote nothing replaces nothing, and is never a clean result: the check names each host
  whose last IISTriage run failed as not covered, and is not run when that is
  every host and there is nothing to show.
- **Coverage** (`coverage`): a row per relation, a cell per host (rows, none,
  failed, not run) plus the loose-file column, the earliest and latest time
  on the relation's primary time with a span bar on one shared axis, and the
  typed columns with their conversion failures; then the manifest's tools
  that wrote no relation. An IISTriage `--detections-only` run answers for
  the detection relations alone: a host with no other IIS run is not run in
  `iistriage_access` and `iistriage_httperr`, and a full run's rows and
  outcome there stand after a re-scan. The detection relations are answered by
  a host's last detection run, as the check is: a host run with `--no-detect`,
  or without IIS logs, is not run there. A relation's primary time is set from
  its row (`primary_time_set`).
- **Loaded sources** (from the case summary's `sources`): each run, file and
  trace (`trace <name>`) loaded and not removed, with its hosts and who loaded it when, and
  *Remove…*. Coverage is per dataset; this list is per load, where an analyst
  looks for "what did I load". *Remove…* reads `source_removal_preview` (the
  path, the datasets the source feeds, and the marks, tags, notes and
  Timeline evidence on its rows) and asks through the shared confirm dialog
  (`processing/ConfirmDialog`), naming the path and the dataset count; when
  any annotation is counted it says how many will be orphaned (kept, shown as
  "source removed") and confirming passes `confirmOrphans`. `source_remove`
  is a job (kind `source_remove`, the status bar says "Removing…") on the
  app's writer as the analyst, and the window hears `case-changed` with
  `sources`, the kinds the CLI names for `source remove`. Without
  `confirmOrphans` the engine refuses a source whose rows carry annotations
  (`refused`, nothing changes); a refusal for annotations added after the
  preview reads it again and asks again. The preview's `in_view` says whether
  any of the source's rows is in a view; a run a later run superseded
  everywhere is named so in the dialog. When the removal orphans more than the
  dialog counted (an agent annotated a row meanwhile), the status note says how
  many came after the confirmation. *Remove…*, and the dialog's confirm, are
  off while a job holds the writer, and a removed source's row is not offered
  again while the summary after it is read. When the summary after the change arrives, the shell closes
  every tab of a dataset no longer in the case (a dataset tab, a tab opened
  from it, a Stack tab over it); the removal starts from the Overview, so
  those tabs are hidden and read nothing meanwhile. The file or run folder on
  disk is never changed. The bridge still refuses `source remove`: only the analyst
  removes a source, from the window.

What a load has to say is shown in a bar below the top bar (`shell/LoadNotices.tsx`):
the warnings of *Load run…*, *Load trace…* and *Open CSV…*, the traces that were
not loaded and why, and those that were in the case already. It stays until it is
dismissed, the next load starts or the case closes. A run that the Processing tab
loads has its warnings on its item instead.

**Find** (`find/`): one value in every dataset and host. It opens from the
top bar's *Find…* or from **F** on a grid cell (that cell's value, exact,
searched at once). Inputs: the value; exact, contains or /24 (an IPv4
address's /24, not inside a longer run of digits and dots); hosts; a time
range typed in the display zone and sent as UTC through `zone_to_utc`.
`find_run` streams a line per dataset × column × host as each relation is
searched (hits, first and last seen, *rows →*, which opens exactly that
line's rows with the engine's chips); the footer says "N hits in D datasets",
the datasets searched with no hit, and the hosts not seen, and while it runs
"searching n of N · Cancel". The actions: *Open all hits* as one
time-ordered merged tab, *Add as IOC…* with the type preselected, *Mark all n
suspicious* (`find_row_ids`, then one `mark_set`, no dialog; over 10,000
rows it is refused with the count), and *Highlight in every grid* (at most
20 values, cleared from the status-bar chip).

What a find matches: exact is the whole cell,
case-blind; contains is a part of the cell, case-blind; a `%`, `_` or `\` in
the value is matched as itself. The find only skips work that cannot hit: a
typed column (a time, number or flag) whose text cannot hold a character of
the value, unless loading it failed to convert some of its cells, and a
column every row group records as all NULL.

A dataset the value is found in more than 1,000,000 rows of (`FIND_BREAKDOWN_CAP`)
is not broken down into lines. It gets one note in their place, "Found in
more than 1,000,000 rows of <dataset> — narrow the search, open the rows, or
break it down", and is counted in the footer as found in too many rows, not
as a dataset with no hit. *Open rows* opens exactly the rows the note is
about (the find's value, hosts and time range as chips). *Break down* runs
the same find on that dataset alone with no cap and puts its lines in place
of the note; it can take as long as a find did before the cap. *Open all
hits* and *Mark all* leave a dataset with a note out and say so, one line
each: "<dataset> not included: found in more than 1,000,000 rows. Break it
down to include it." A *Mark all* refused for having more than 10,000 rows
says the same of each dataset its count left out. A dataset broken down is
included in both from then on.

A host that a dataset with a note holds is never listed among the hosts not
seen, whatever other datasets hold it: the find did not look at all of that
dataset's rows, so the value may be there on any of its hosts. After a
*Break down* the list can only get shorter (the hosts the new lines come
from are taken off); the app never adds a host back to it. Run the find again
for the engine's own list.

**Stack** (`stack/`): the values of one to four columns of a dataset,
counted. It opens from **K** on a grid cell, on that cell's column, over the
grid as it was when K was pressed ("over: current filter", its chips shown
read-only) or over the whole dataset; rarest or commonest first, a page of
1,000 at a time with *Show more*. Each value shows its most severe mark, its count,
hosts `n of N` (amber when one of many), first and last seen and a count
bar; NULL and the empty string are drawn as "(null)" and "(empty)", never
confused with text that reads so. A click opens that value's rows
(`stack_open_chips`). *Save stack* keeps `stack_sql`'s SELECT in the case's
notebook as "Stack: <relation>.<columns>", *Open as SQL* opens it in a SQL
tab, *Export CSV* writes every value as the export job. The ready-made
stacks are the starter notebook's Takajo queries, each opening in a SQL tab.

| Key | Where | What it does |
|---|---|---|
| F | a grid cell | A Find tab for the cell's value, exact, searched at once |
| K | a grid cell | A Stack tab on the cell's column, over the grid's current filter |

Both are inactive while a text field has focus or with Ctrl, Alt or Meta
held, as the row keys are.

**SQL** (`sql/`), a chunk of its own: `shell/slots.tsx` loads `SqlTab`
with `React.lazy`, so CodeMirror is read when a SQL tab first opens, and
`src/build.test.ts` holds every emitted JS chunk under Vite's 500 kB
warning (React is a chunk beside the window's, `vite.config.ts`). The
schema on the left (`schema_describe`: relations with
their stored row counts, columns with types, `utc` where the catalog says
so, comments; then the case's own `ox` tables, read-only here; a click
inserts the quoted name), the editor (CodeMirror, completing relations and
the columns of relations named in the text; `sql_check` 400 ms after the
last keystroke, its refusal under the editor with the position underlined),
a fill-in box per `[placeholder]` in order of first use (the names are
`sql_check`'s `params`), and the run bar: *Run* (Ctrl+Enter), the limit
(100, 1,000 or 10,000, paged at 1,000), "n rows · t s · read-only
connection" or the refusal, *Save to notebook*, *Open result as tab* and
*Export CSV* (`sql_export`, the export job, with cancel). The result is
read-only (no sort or filter, which the footer says). When it keeps a
relation's row id (`_ox_row` of type BIGINT), S, U and M act on the selected
rows; otherwise the footer says marking needs `_ox_row`. Its values are shown
as the query types them, never converted to the display zone (ruling R-15a):
the analyst wrote the query, and converting its output would rewrite it. Its
times follow ruling R-F1, from the engine's `time_semantics` per column: a
`TIMESTAMP WITH TIME ZONE` is an instant, drawn as the engine's UTC text with
`Z`; a `TIMESTAMP` (of any precision) holds no zone, so it is drawn as typed,
without `Z`, with "?tz" after each value and on its column's header. A
catalogued column the catalog types as UTC is a `TIMESTAMP` to SQL, and so
zone-unknown here. The footer says times are shown as typed, UTC or
zone-unknown. *Export CSV* writes DuckDB's own text of each value, not the
grid's: a `TIMESTAMP` as `2026-01-05 02:15:44.5` (as typed, no zone), a
`TIMESTAMP WITH TIME ZONE` as UTC with its offset, `2026-01-05 02:15:44.5+00`.

**DuckDB 2.0.** The SQL tab runs DuckDB 2.0.1. Three changes meet an analyst
who wrote SQL for 1.x. The lambda arrow is gone: write `lambda x: x + 1`, not
`x -> x + 1`. `~` now matches anywhere in the string (it was a full match in
1.x); use `regexp_full_match(col, pattern)` for the old full match. Integer
division by zero is an error (`1 // 0`, `1 % 0`), where 1.x gave NULL. Each
failure comes back as an Invalid query carrying DuckDB's own message. The
engine sets DuckDB's `TimeZone` to UTC on every connection, so a
`TIMESTAMPTZ` cast to text reads as UTC on any machine; the app applies the
display zone itself. A case made by an earlier build opens unchanged and stays
in its old storage format; a new case uses 2.0 storage.

**Q1, SQL in the app, and its limits.** The CLI's `query` runs on a separate,
locked DuckDB instance that attaches the case read-only. The app holds the
case open read-write, so its SQL runs on the case's own instance instead
(`query_sql_on`): a connection made for that one query, inside `BEGIN …
ROLLBACK`, with the same gate: exactly one SELECT, the parse-tree walk
(allowed table functions only, no file readers, refused functions and
qualifiers), at most `SQL_TEXT_MAX` (100,000) characters, a time limit (30 s
by default, at most 600 s), a row limit with paging, cells cut at 2,000
characters. Placeholders are filled by the engine first (`fill`): inside a
quoted literal any text with `'` doubled, in code a decimal number only.
What that path does not have, the analyst approved (2026-11-28):

- External access is on and the configuration unlocked on the case's
  instance, because loading reads the run's files; the parse-tree walk is
  all that stands between an app query and the file system, and the hostile
  suite (`oxl-engine/tests/sql_app.rs`) pins the routes known.
- DuckDB's settings, secrets, extensions and log are refused by name
  (`current_setting`, `duckdb_settings`, `pg_settings`, `duckdb_secrets`,
  `duckdb_extensions`, `duckdb_logs`); its other system views (`duckdb_databases`, which
  shows the case file's path) stay readable.
- A view stored in the case runs as stored: the case files are the
  analyst's own.
- `sql_check` cannot see the case: a text naming `main.csv` passes the check
  and is refused when it runs, and a relation the case lacks is reported
  when it runs: by DuckDB's catalog error ("Table with name … does not
  exist") for a query without a `-- needs:` line, and, for one with it (a
  starter query, or a copy of one), by the engine naming the needed
  relations the case has no view of ("the case has no mftriage_usn, which
  this query needs").

The Needs-attention checks run engine-authored SQL through this same path.

**The notebook** (`sql/Notebook.tsx`), the SQL tab's right pane: "Triage
starter · shipped with the app" and "This case", each query with its
placeholders. A click loads a query into the tab, or into a new SQL tab when
the tab holds unsaved text; nothing is run. Ownership (ruling Q5):

- The starter set is read-only for everyone; *Copy to this case* makes an
  editable case query.
- An analyst may add, rename, edit, move (also Alt+↑ / Alt+↓) and remove
  any case query, an agent's included. Edit and remove ask once.
- An agent (through the CLI, directly or over the agent bridge) may list,
  show, run and add; what it adds is labelled "agent" in the agent colour. Its rename,
  reorder, edit or remove is refused by the engine, naming the rule.
- *Export…* writes the case's queries to a notebook file through the save
  dialog; *Import…* adds a file's queries after the case's own, refused whole
  past 1 MiB, 500 queries or an unknown format, and otherwise reporting each
  query it skipped with the engine's reason. Imported text is stored, never
  run.

## Trace reports in the window

*Load trace…* in the top bar loads the reports of `TriageSuite trace`: one
trace's folder, or a folder that holds traces (README, *Trace reports*, has the
rules). They feed five datasets: `trace_sessions`, `trace_actions`,
`trace_edges`, `trace_gaps` and `trace_sources`, the records the others cite.

A trace's row is read from event records and is none itself. The window says so
wherever one can be taken for a record:

- **"from a trace"** (`records/TraceMarks.tsx`) stands beside such a row in a
  merged tab, in the Find tab's list of all hits, in the row detail, among an
  entry's evidence and in the Review tab.
  The engine decides it (`derived`). The row detail calls the text of the row
  *Row as the trace wrote it*, not *Raw record*.
- **"time only"**, with a clock, stands for the stored `time_only` in the `link`
  column: only the time and the like tie the records together. The row detail and a
  merged tab have it beside "from a trace". A summary that is cut, and the title M
  gives an entry, keep the `link` they end with. A merged tab reads the mark from the end of the summary, so a row
  without a link whose text ends in the same words gets it too; the row detail reads the column.
- **A trace covers no log.** Its datasets have no span bar in Coverage, and a
  host that only a trace names has the badge *trace* on its card, which says that no
  run of it is loaded.

**One host, two names.** A trace that was loaded before the run of a host can keep
another spelling of it, so that `WS01.corp.local` and `WS01` show as two hosts. Remove
the trace, and load it again after the run.

**Routine hidden.** A trace's dataset opened from the left pane starts with this
chip, which leaves out the rows that have a reason in `routine`. Switch it off or
remove it as any chip. `trace_sources` has no such column, so it opens without the
chip. A tab that is open already keeps its filters. A tab opened for certain rows,
from a finding say, never has the chip, and a tab restored with the case comes back
without it.

**What a trace could not see.** *Needs attention* has the check `trace_gaps`: one
line for each trace and host, with the number of its gaps and five of their
kinds, those that make it amber first. It opens the host's rows of `trace_gaps` of that trace. It is amber, or info
when every kind only tells how to read the trace, and it does not run when no trace
is loaded.

**Source records** (`detail/SourceRecords.tsx`), in the row detail of a trace's
row between its title and its fields, lists the event records the row was read from, 50 at a time. The command is
`source_records`, on the slot `detail:sources`. Each one found is a link that
opens `evtxtriage_events` at its row. A record that only an earlier run has, which a
newer run of the host replaced, says so, and its link shows that row in the pane: the
grid does not hold it. Otherwise the line says why there is none: "not
found", "not in this case", the events that match when there are several, or the
hosts it could be when the names do not tell. "time not checked" means that the
trace gives no time for the record, so the event can be another one with the same
number. A log or file that is cited as a whole has no link.

After M on a trace's row, the candidates are the accounts, addresses and files
that it names in columns of their own. The path of a service without quotes in
its command can be wrong: check `command_line` before you add it.

## The Review tab, the agent chip and the activity panel

What an agent adds or proposes waits for the analyst (README, *Reviewing what
an agent did*). The window shows it in three places, with the same rule as
everywhere: the engine decides the queue, every count and every refusal, and
the window draws them. Everything an agent wrote (titles, reasons, a
proposal's values, its name, the arguments it ran) is untrusted text, drawn
through `displaySafe` as text, never markup, cut at 300 characters with an
ellipsis and the whole as a tooltip. The agent colour (`--agent`, the
Agent: malicious mark's purple) marks only what an agent wrote or did: its
items and words, the chip, and its rows in the activity panel.

**The Review tab** (`review/ReviewTab.tsx`), pinned after the four sheets and
titled `Review · n`: the queue, oldest first, filtered by kind (each button
with the engine's count) and by agent. The selected item
(`review/ReviewItem.tsx`) shows what it is and who made it, the agent's
reason labelled as its own words ("No reason given" without one), what the
case says of it now (an entry's evidence rows re-read and re-checked, a
proposal's fields before and after in two columns, `review/ProposalDiff.tsx`),
what accepting it would link, and *Open rows as a tab* for an entry or a
batch. Keys, inactive while a text field has focus or with Ctrl, Alt or Meta
held:

| Key | What it does |
|---|---|
| ↑ ↓ | Select |
| A | Accept; the next item is selected |
| E | Accept and edit: an entry or record is accepted and its editor opens in the right pane, focused; a proposal's editor opens pre-filled with the agent's values, and saving accepts it with the analyst's (`review_accept` with `editedAfter`, JSON text of at most 128 KiB). A mark batch has no editor, so it offers no Accept and edit |
| R | Reject |

No dialog. A refusal is shown under its item in the engine's words; a stale
proposal ("E-1 changed since this was proposed") offers only *Reject*, and
one already stale when the queue is read shows that reason, the queue item's
`stale_reason`. The refused accept of a proposal it finds stale keeps the
stale state it wrote, so the window hears `case-changed`. The
tab's whole run is the machine in `review/lifecycle.ts`. The queue is read
while the tab is shown, again each time it is shown, and on every
`case-changed` naming `review`, `entries`, `records` or `marks` (ruling
R10-1), so an agent's write over the bridge and an analyst's decision both
move it.

**The agent chip** (`shell/AgentChip.tsx`) in the top bar reads `agent:
<name> · working` while an agent's request runs or within 10 s of one,
`agent: <name> · idle` after that, and `· n to review` whenever the queue
holds items. It is hidden while no agent has made a request this session and
nothing waits; a click shows the Review tab. The name is cut at 16
characters. The app decides `working` and `idle` (`bridge_status`); the chip
asks on open, on each `agent-activity` and every 2 s, so `working` can lag a
request by up to 2 s.

**The activity panel** (`review/ActivityPanel.tsx`), in the Review tab's side
panel under the editor: every request the bridge answered this window
session, newest at the bottom, live from `agent-activity`. Each row: the time
on the display zone's clock (`at_shown`, re-read when the zone changes), who
ran it (an analyst's request labelled as the analyst's), the command, the
exit code, the milliseconds, and the arguments. The app keeps the last 500
in memory (`src/activity.rs`); nothing goes in the case, and a command run
with the app closed is not seen.

## The agent bridge in the app

`src/bridge.rs` serves the CLI for the open case (README, *The agent
bridge*, has the protocol and its rules). Opening a case starts it after the
case is open; closing or switching stops it before the case closes: the
running read is interrupted, waiting requests are answered "the analyst
closed the case while this waited; nothing was written", the discovery file
is deleted and the listener closes. A request runs through
`oxl_cli::run_with` with `CaseAccess::Held`, the binary's own dispatch:

- **A read** runs on a connection cloned for the bridge when the case
  opened, never on the window's 8 readers, so an agent's long query does not
  take the window's; it is interrupted after `OXIDELENS_BRIDGE_TIMEOUT`
  seconds from the request's environment (default 120). `query` and
  `notebook run` take the in-app SQL path.
- **A write** takes the app's write gate, waiting at most 30 s (the window's
  own writes still answer `busy` at once), runs on the app's writer, and
  emits `case-changed` with the kinds the CLI's table names for the command
  (`oxl-cli/src/cmd/kinds.rs`), exactly as the window's own write does. An
  export takes the gate and emits nothing.
- **Each answered request** is logged (`agent-activity`) with its actor, so
  the chip and the panel follow it. It is logged before its exit code is
  sent, so a client that has its answer finds it in the log. A request
  refused before it ran (a wrong token, a malformed request) is not.

`bridge_status` answers whether the bridge serves, its port, the last agent
and whether one works now; `activity_list` the log. A second app instance
that finds a live bridge serves none, and its status says so. The tests are
`tests/bridge.rs` (the in-process client and the built binary) and the step 5
walk in `tests/walkthrough.rs`.

## Processing: running TriageSuite from the window

The Processing tab runs the suite's `TriageSuite run` on captures and loads
what it wrote into the open case. The app asks the binary only through the
contract in `docs/tools/TriageSuite.md` at the repository root: `capabilities
--json`, `validate --json`, `config check --json`, `tools install --json`, and
`run` with `--progress-json` and `--cancel-on-stdin-eof`. A binary that does not
list those commands and flags (protocol 1 or later) is refused with
`TriageSuite at <path> is too old for this OxideLens; rebuild it`; only `tools
install` may be missing (see "Hayabusa and Takajo" below). The backend is
`src/processing/` (`suite`, `tools`, `events`, `runner`, `queue`, `manager`),
`src/cmd/processing.rs` and `src/cmd/tools.rs`; the screen is `app/src/processing/` and
`app/src/settings/ProcessingSettings.tsx`.

**Window only.** Every processing command is a Tauri command. The agent
bridge serves the `oxidelens` CLI's commands, and none of them reaches
processing, so an agent cannot start, cancel or configure a run, change
the processing settings, or install a tool.

### The settings

The settings dialog's *Processing* section holds three values, kept in the
settings file (`processing`, additive to settings version 1):

- **TriageSuite binary.** Checked by running its `capabilities` (10 s): the
  dialog shows `TriageSuite <version>` or why not (too old, could not run).
  With no path saved, the installed TriageSuite (beside the app, in the
  install folder or on `PATH`) is used by the dialog, the tools rows and the
  Processing tab, and the dialog shows `found: <path> (installed)` with its
  version. A saved path is never switched by itself, even when it is gone:
  when the installed one is at another path, the dialog says so and offers
  **Use installed**, which clears the saved path. A lookup that fails is not
  taken for finding nothing: the dialog and the tab say why and offer **Look
  again**.
- **Config (TOML).** Optional; a run without one gets no `--config`. Checked
  by the binary's `config check` under the default profile (60 s, since it
  asks each external tool for its version): the dialog counts errors and
  warnings and lists each finding with its tool and key.
- **Default profile.** One of the `[profiles.<name>]` the config check
  reported, or none. An item takes the default profile when it is added; its
  own options can change it.

A typed path is saved, and so checked, once it has not changed for 500 ms, or
on Enter, on leaving the field, or when the dialog closes; *Check* re-runs a
check by hand (after rebuilding the binary or editing the TOML). The TOML is
never edited in the app. *Open in editor* asks the backend to open the
configured file (`processing_open("config")`): the window names what to open,
never a path, the path is resolved in Rust, and the configured file must be a
`.toml` (anything else is refused), since it is opened with the operating
system's default for that type. The window holds no
`opener:*` permission of its own. *Create from example* writes the public
`triage.example.toml` (embedded in the build) to a new `.toml` path from the
save dialog, refuses to overwrite a file, and makes it the configured TOML.

### Hayabusa and Takajo

Under the config, the *Processing* section has a row for each external tool: its
version, where a run would find it (*managed install*, *from your config*,
*found on PATH*, or, when there is none, *not installed*, and with a config *not
found*, since the config may name it) and the age of Hayabusa's rules. The rows
come from `config check`: the configured TOML's, or without one the check of the
suite's defaults. That check uses no network, so the latest version upstream is
not shown (`tools_status`, which asks GitHub for it, exists in the backend but
the window does not call it).

- **Install**, which reads **Update** once a tool is a managed install, runs
  `tools install`: the latest releases from GitHub. Hayabusa's rules are updated
  only when it was installed or updated; if it was the latest version already,
  the result says that its rules were not updated.
- **Update rules** runs `tools update-rules`: the latest rules from GitHub. It is
  there when a run would use a managed install of Hayabusa.
- **Import zips…** picks release zips, and a `hayabusa-rules` archive, and runs
  `tools install --from=<zip>` for them, without the network. The result gives
  the SHA-256 of each zip, refused ones included, to compare with the published
  one.

The buttons are disabled while the open case's processing queue runs, and the
section says so: a run starts Hayabusa up to three times per host, and a change
in between could give it different rules.

They are also disabled while an install or a rules update runs, and the suite's
latest progress line is shown. It belongs to the shell (`settings/toolsInstall.ts`), so it goes on
when the dialog closes and is shown again when it opens; a failure while the
dialog is closed goes to the shell's error report. It cannot be cancelled: it
ends by itself, or at the backend's limit of 60 minutes. A second install is
refused with `busy` while one runs. Afterwards there is a line for each tool,
the rules and each zip that was refused, with the suite's own message, and the
rows are checked again.

The suite exits 2 or 3 when something was refused or failed, and still prints
its report: the backend reads the JSON on exit 0, 2 or 3 (`processing/tools.rs`).

An install changes no TOML. If the config names its own `bin`, a run goes on
using that one, and the row says *from your config*.

The buttons, and the rows without a config, need a suite whose `capabilities`
list `tools install`. An older one is still accepted, and shows only the rows of
a configured TOML.

Each case has its own **output folder** (`output_by_case`, keyed by the
case's `case_id`), chosen in the tab with *Choose output folder…*. Each run
goes into a new folder under it.

### The tab

Pinned after Review, shown only while a case is open. *Add folder…* and
*Add .zip…* add captures (a collection folder, a `.zip`, or a folder of
either); captures dropped on the window while the tab is shown are added too
(Tauri's `tauri://drag-drop`, whose payload is `{ paths, position }`). Each
added capture is **validating** while `validate --json` looks at it (120 s at
most): one with nothing `run` would process is **invalid**, with the reason;
otherwise it is **queued**, with a warning for each collection of a folder
that `run` will skip. A host the case already holds gets the note `already in
this case; processing again creates a new generation` (matched on the host
names `validate` reports against the hosts of the case's sources).

Adding does not start anything. **Run queue** (enabled once a binary and an
output folder are chosen and an item waits) takes the queued items one at a
time, in the order they were added, until none is left; items added while it
works join it, and an item still validating is waited for. Each item goes
through:

1. **Preflight** (*Checking…*): the binary's `capabilities` again (so a
   binary replaced since is caught), the config's `config check` as the run
   will see it (with the item's profile, only and skip), the time range, that
   the output folder is not inside the capture, the free space (less than 3×
   the capture's size on disk is a warning), and the item folder with a
   probe file written in it. A config error, or anything else wrong, leaves
   the item **blocked** with the findings listed, and nothing is spawned; a
   config warning is shown under the item.
2. **Running**: the run, with its progress and its log.
3. **Importing**: on exit 0 or 5, the run's `out/` is loaded into the case
   exactly as *Load run…* loads it.

The selected item shows its capture, its run's folder, its state, its notes
and warnings, and its run options: the time range (typed on the case's
display-zone clock, converted to UTC for `--start`/`--end`; it filters
event logs, IIS logs and the USN journal only and overrides the TOML's timeline bounds), the
profile, *Only tools* and *Skip tools* (tool keys), jobs, heavy jobs and
*Skip hashes*. The options are fixed while the item is in preflight, running
or importing. A run uses the saved options only: while the form holds typed
options that are not saved, it says so and offers *Discard changes*, and
*Run queue* and *Retry* wait until they are saved or discarded.

Below the options (above them while the item is in preflight, running or
importing, so what it is doing comes first): a table per collected host
(keyed by the run's `output_id`, so one machine collected twice is two
tables) with each tool's status, duration, rows and message (on one line),
from the run's progress stream (announced to the window at most four times a
second); Hayabusa's several invocations fold into one row, which keeps the
worst status and the message of the first invocation that reached it. Then
the log: the last 256 KiB of `run.log`, re-read every second while the item
runs and the tab is shown.

*Open process logs* opens the run's `out/process_logs` in the file manager
(through the same Rust-side opener). *Remove* takes an item off the queue
(not while it is being processed); its folder stays on disk.

### The item folder

Every run, and every retry, goes into a fresh folder under the case's output
folder:

```
<output folder>/<capture name>-<yyyyMMddTHHmmssZ>[-n]/
    run.log          the suite's stdout and stderr, capped at 50 MiB
    progress.jsonl   the suite's --progress-json stream
    out/             the suite's --out: what is loaded into the case
```

The capture name drops a `.zip` and is cut at 64 characters; the stamp is
the UTC time the folder was made, and `-1`, `-2`, … is added when the name is
taken. A log past the cap ends with `[log truncated at 50 MiB]`. The run is
`TriageSuite run --out <item>/out --csv --layout velo --no-progress
--progress-json <item>/progress.jsonl --cancel-on-stdin-eof`, then the
item's options, then `--` and the capture; never `--overwrite`, through an
argument vector and never a shell, with no console window.

### What loads on which exit code

| Exit | The item | The case |
|---|---|---|
| 0 | **Done**, or **Done · `<tools>` failed** when Hayabusa or Takajo failed | The run is loaded |
| 5 (some artifacts failed) | **Partial · `<tools>` failed** | The run is loaded; the Overview marks it partial. *Retry failed tools* is offered |
| 5 (no tool failed, but event logs lost data) | **Partial · damaged files** | The run is loaded, with the rows that could be read. Needs attention names the files (`tool_damaged`) |
| 7, or cancelled from the tab | **Cancelled** | Nothing is loaded |
| any other (2, 3, 4, 6, or the process was killed) | **Failed**, with the exit code and its meaning | Nothing is loaded |

Whatever loads or not, the item folder stays on disk. A run that loaded but
whose import failed (the case was closed, or another write held it for 10
minutes) is **Failed** with the import's reason. Hayabusa's and Takajo's
failures never change the suite's exit code: a run in which only they failed
exits 0 and its item reads **Done · `<tools>` failed**, with a warning that
names them, the failed tool's row in the progress table marked failed and the
failure recorded in the manifest. The
Overview lists a failed external tool only in a run that is partial already
(exit 5 for an in-process failure), beside the in-process tools that
failed.

**Retry** (offered on blocked, failed, partial and cancelled items) queues the
item again for a run into a new folder, and starts the queue. *Retry failed
tools*, on a partial item, passes `--only` with the tool keys that failed,
when every one of them is in-process; if Hayabusa or Takajo failed it reruns
the whole item, since `--only` refuses their keys. A host processed again is
a new generation of that host in the case, as any later run is.

### Cancelling

*Cancel* on a queued item marks it **Cancelled** at once; it stays in the
list, where it can be retried or removed. On an item in preflight, the checks
run to their end and then the item is **Cancelled** instead of starting;
nothing is spawned, though the item folder preflight made may be left empty on
disk. On a running item it is graceful, then forced:

1. The app closes the suite's stdin. With `--cancel-on-stdin-eof` that is the
   suite's cancel: no further host, archive or in-process tool starts, a
   running Hayabusa or Takajo is killed, the manifest is written with
   `final_exit_status` 7, no DuckDB views are written, and the suite exits 7.
   An in-process parser already running is not interrupted: it finishes
   first.
2. If the suite has not exited 10 s later, the app kills it with everything
   it started: the run is the first process of its own job object (Windows,
   kill-on-close) or process group (unix).

Either way the item reads **Cancelled**, nothing is loaded, and its folder
stays on disk with what the run wrote. If the app itself ends during a run,
dropping the run's handle kills the job or group at once.

**Closing the case or quitting** while the queue works asks first (*Close
the case?* / *Quit OxideLens?*). Confirmed, the running item is cancelled as
above and the queued items are discarded: the queue belongs to the open case.
A confirmed quit waits for the cancelled run to end (its grace and a few
seconds), or for an import under way (up to a minute), and then exits; the
dialog says *Quitting…* meanwhile.

## What is kept where

| Where | What |
|---|---|
| **The case data folder** `<case>.data/` (travels with the case file) | The rows of each run loaded at format 7, and of each trace, as Parquet files: `src_<id>/<n>.parquet` per source; `tmp/` for DuckDB's spill files |
| **The case file** (travels with the case) | Sources, relations and the rows of loose files and of runs loaded before format 7; marks, tags and notes; timeline entries and their evidence (with each row's snapshot), host, account and IOC records and their links; agents' proposals, mark batches and reasons; the history; saved views and filter presets; the display zone (`ox.setting`, default `UTC`); the run sessions each load read |
| **The app's memory** (this window session only) | The bridge's activity log, the last 500 requests; the open case's processing queue, discarded when the case closes |
| **The per-user data directory** (while a case is open) | The bridge's discovery file, `bridge.json` (README, *The agent bridge*) |
| **The settings file** (per machine): `settings.json` in the app's config directory | Theme (dark or light), the grid's font size (10 to 16 px), the side panes (open or folded), the histogram strip on or off, column layouts per dataset, colour rules per dataset, recent cases (the newest 10), the analyst name, and for processing the TriageSuite binary, the config (TOML), the default profile and each case's output folder |
| **The output folder** (per case, on disk) | Each processing run's item folder: `run.log`, `progress.jsonl` and the run's `out/`, kept whether it loaded or not |
| **The webview's localStorage** (per machine, per case) | The open tabs and each tab's scroll position, under `oxl.tabs.v1.<case_id>` |

The **analyst name** is what the app's changes are recorded under
(`analyst:<name>`); unset, it is the operating system's user. Layouts and
colour rules are keyed by dataset (relation) name, so they follow a dataset
from case to case on one machine. Applying a saved view that carries a layout
or colour rules writes them into the settings for that dataset: applying a
view is the analyst choosing them. A colour rule of the view that names a
column the dataset lacks is kept, switched off, with a warning (switched back
on, the engine skips it and says why). Every open tab of a dataset follows
its layout in the settings: when it changes to one a tab is not showing (a
view applied, or a column edited, in another tab), the tab takes it, and its
next edit builds on it. A tab's own edit is saved 250 ms after the last one;
until then it keeps what it shows, and that save is the latest write.

The **recent cases** are the backend's alone. Opening or making a case puts
it first; `recent_remove` forgets one (the *×* beside it on the welcome
screen) and `recent_clear` forgets them all (*Forget recent cases* in the
settings dialog). The window's other settings changes go through one queue
that sends the whole settings object with `settings_update`, and that command
keeps the stored `recent` whatever list it is sent, so a save that was on its
way when a case opened cannot put back an older list. The queue's patch type
(`SettingsPatch`) has no `recent` field.

The settings file is written whole: a save writes a `.partial` file beside it
and renames it over the old one. The 1 MiB cap a start reads is checked on
exactly the bytes a save writes (the file is pretty-printed JSON), so a save
the app accepted is never one the next start refuses as too large. A file that cannot be read is moved aside to
`settings.json.damaged-<yyyyMMddHHmmss>` and the defaults are used; the
window hears `settings-damaged`, and every settings reply names the damaged
file until a save succeeds.

**The case data folder.** A case file `X.duckdb` has its data folder
`X.data/` beside it (a file named without `.duckdb` gets `.data` appended to
its whole name). From format 7 a run's rows are not copied into the case
file: the load writes each relation of the run as Parquet files under
`src_<id>/` (zstd, in the run's own row order, one file per host for a
relation with a host column; host names never appear in file names), and
`src_<id>.<relation>` is a view over them. Loose files (`load file`) are
still tables in the case file, and so are the runs of a case upgraded from
format 6, until they are removed. The case file records each file's path
relative to the data folder; `ox.source_table.storage` says `parquet` or
`table` per source and relation, and `ox.source_file` lists the files.

- **A new case never takes over a data folder.** Creating a case (and
  compacting one to a new file) is refused when the new file's data folder
  already exists: "<folder> already exists; a new case's data folder never
  overwrites one". Such a folder belongs to another case whose file was
  moved or deleted without it; its files are left as they are.
- **Moving or copying a case.** Move or copy the case file and its data
  folder together, keeping them side by side under the same name. The views
  name absolute paths, so the first read-write open after a move re-points
  them at the folder's new place, in one transaction. Until then a read-only
  open (every CLI read) and `query` refuse the case: "this case was moved;
  open it once read-write to re-point its data folder". A read-write open
  that finds no data folder beside the case refuses it: "this case's data
  folder is not at <path>; a case is moved or copied together with its data
  folder, which holds its runs' rows". Moved means another directory, not
  another spelling of the same one: a case reached through `..`, a symbolic
  link, another drive-letter case, an 8.3 name or a mapped drive for its UNC
  path is where its views were made, and its views keep the spelling they
  were made with.
- **The run's files are read-only on disk.** Once written, a source's
  Parquet files are never written again, and the engine marks them
  read-only (on Unix also their `src_<id>/` folder, since there a file is
  deleted through its folder). Each read-write open marks them again, so a
  copy or restore that dropped the mark is sealed the next time the case
  opens read-write. Removing a source and every engine path that deletes a
  folder clear the mark first. Deleting a case by hand: Windows asks to
  confirm the read-only files; on Unix run `chmod -R u+w <case>.data` before
  `rm -rf`. A filesystem that refuses mode changes (exFAT, some CIFS mounts)
  still loads: the mark is best effort, and `query` then refuses the case
  (below).
- **What a row carries.** A Parquet source's rows carry `_ox_row` (the row
  id, numbered by the view from the file's first id and the row's place in
  the file) and `_ox_hash`, and no duplicate number `_ox_occ`: supersede
  numbers a row's occurrences of its hash only for the rows it matches.
  The `raw_<relation>` views carry `_ox_row` and `_ox_hash`, not
  `_ox_occ`. A relation fed by both a table
  source and a Parquet source shows `_ox_occ` as NULL for the Parquet rows
  in its main view.
- **`query` and the data folder.** The locked instance `query` runs on
  (README, *What `query` refuses*) may read exactly the files of the case's
  live Parquet sources (`allowed_paths`), and nothing else in the data
  folder: not `tmp/`, not a removed source's files, nothing outside. DuckDB
  allows a listed path for writing as much as for reading, so the instance
  first proves the files are sealed: each must refuse to open for writing
  and, on Unix, its folder must refuse a new file. If not, `query` is
  `refused`: "the case's Parquet files are not read-only (…); open the case
  once read-write to re-seal them". A process running as root on Unix writes
  past the seal, so it cannot use `query` on a case with Parquet sources. The
  app's SQL tab runs on the case's own instance (Q1 above) and reaches the
  files only through the case's views, since its gate refuses file readers.
- **Removing a source** deletes its `src_<id>/` folder after the removal
  commits. A folder that cannot be deleted (a file held open by another
  program) is left, and `source remove` replies with it in `warnings`
  (empty when nothing went wrong); the next read-write open deletes any
  `src_<n>/` folder no live source owns.

**Opening a case from step 1 to 4, or of format 5 or 6** (format 1 to 6)
upgrades it in place to format 7, `1 → 2 → 3 → 4 → 5 → 6 → 7` in one
transaction, with a `case_upgrade` history row per step; every source,
relation, mark, tag, note, saved view and record is unchanged (a source
already in the case keeps its tables), a run whose sessions were lost by an
earlier upgrade has them read again, and every source's conversion failures are counted. The app
opens as the analyst, so a case it holds is always current when the bridge
serves it; an agent's own write to an older case is refused until an analyst
opens it. A command that opens a case read-only (every CLI read) reads an
older case as it is.

## The debug-only MCP bridge

Not the agent bridge above: that one serves the CLI for the open case, in
every build. Debug builds register `tauri-plugin-mcp-bridge` (`src/main.rs`, under
`cfg(debug_assertions)`), bound to `127.0.0.1`. It lets an agent with the
Tauri MCP server drive and screenshot the window: the server connects to the
plugin's WebSocket, on port 9223 or the next free one up to 9322. Release
builds do not register it, and the `mcp-bridge:default` permission in
`capabilities/default.json` then grants nothing. Treat a debug build as a
development tool: anything on the machine can reach that port while it runs.

The bridge drives the window as a user would. To check the backend's answers
without a window, call the command functions directly, as
`tests/walkthrough.rs` and `tests/commands.rs` do.
