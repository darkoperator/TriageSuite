# BrowserTriage

**Use BrowserTriage to reconstruct everything a user did in a browser — pages visited, files
downloaded, searches typed, sites logged into, extensions installed — across every browser and
every profile on the machine, in one set of files per user.**

It covers the Chromium family (Chrome, Edge, Brave, Opera, Vivaldi, Arc and other forks) and the
Firefox family (Firefox, LibreWolf, Waterfox, SeaMonkey, Pale Moon), producing eight typed datasets
plus a derived cross-artifact timeline. Every row carries the browser, channel and profile it came
from, so one file per user is unambiguous.

## What it's for

- **Proving how something arrived.** The Downloads dataset carries the **full redirect chain**, not
  just the final URL — so you can show that a user clicked a link in a phishing email, was
  redirected twice, and landed on the dropper. This is the single strongest artifact for initial
  access.
- **Reconstructing intent from searches.** Keyword Searches captures what the user typed into the
  omnibox and search engines, in their own words. "how to delete event logs" is not an ambiguous
  finding.
- **Finding webmail and cloud exfiltration.** History and Cookies show visits to personal webmail,
  file-sharing, and paste sites, with timestamps.
- **Detecting history deletion.** A URL row with a visit count and no visit rows is emitted and
  marked `Record Type = URL Only`. **That is a deletion indicator**, and it is often the most
  interesting row in the file.
- **Attributing accounts.** Chromium usernames are stored in plaintext and are emitted — which
  accounts were used on which sites. Cookies name the sites where sessions existed.
- **Finding malicious extensions.** The Extensions dataset reads the JSON preference files, not
  just databases, and includes never-fully-installed "stub" entries.
- **Autofill and form history.** Names, addresses, and search-box entries a user typed.
- **Bookmarks with folder paths.** Reconstructed by walking the parent tree — a bookmarked admin
  panel or an internal tool tells you what the user worked with.
- **One timeline over all of it.** The derived Timeline dataset flattens every timestamp in every
  dataset into one row per instant, ready to sort or merge into a master timeline.

## Quick start

Through the orchestrator, which runs BrowserTriage by default:

```bash
TriageSuite run /mnt/triage --out ./results --csv
```

Browser artifacts only:

```bash
TriageSuite run /mnt/triage --out ./results --csv --only browser
```

Skip it:

```bash
TriageSuite run /mnt/triage --out ./results --csv --skip browser
```

Standalone over a mounted profile tree, without the (large) timeline:

```bash
BrowserTriage -d /mnt/triage --csv ./out --no-timeline
```

A single artifact:

```bash
BrowserTriage -f "/mnt/triage/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History" --csv ./out
```

## What to feed it

Point `-d` at the capture root. BrowserTriage identifies browsers and profiles from the install
layout, so it works against a Windows capture, a macOS one, or a Linux one without being told
which.

| Dataset | Chromium source | Firefox source |
|---|---|---|
| History | `History` → `urls`, `visits` | `places.sqlite` → `moz_places`, `moz_historyvisits` |
| Downloads | `History` → `downloads`, `downloads_url_chains` | `places.sqlite` → `moz_annos` |
| Cookies | `Cookies` (or `Network/Cookies`) → `cookies` | `cookies.sqlite` → `moz_cookies` |
| Autofill | `Web Data` → `autofill` | `formhistory.sqlite` → `moz_formhistory` |
| Bookmarks | `Bookmarks` (JSON tree) | `places.sqlite` → `moz_bookmarks` |
| Logins | `Login Data`, `Login Data For Account` → `logins` | `logins.json` |
| Keyword Searches | `History` → `keyword_search_terms` | `places.sqlite` → `moz_places_metadata`, `moz_inputhistory` |
| Extensions | `Preferences`, `Secure Preferences` → `extensions.settings` | `extensions.json` → `addons[]` |

Typical locations:

```
C:\Users\<u>\AppData\Local\Google\Chrome\User Data\<profile>\
C:\Users\<u>\AppData\Local\Microsoft\Edge\User Data\<profile>\
C:\Users\<u>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\
```

**Collect the `-wal` and `-journal` siblings.** These are live SQLite databases and the most recent
browsing may sit in the write-ahead log. Missing the WAL means missing the last session — usually
the one you care about.

**Collect every profile, and collect `Snapshots/` directories too.** Browser updates leave stale
`Snapshots/<version>/` copies; those hold pre-update state, which is evidence.

## Reading the output

Nine datasets. Every artifact record opens with `Browser`, `Browser Channel`, `Profile` and closes
with `Notes`, `Source File` — the discriminators come first because one file holds every browser
and profile for that user, and it is unreadable without them on the left.

### Read `Notes` on every row that looks odd

`Notes` is where BrowserTriage records anything that would otherwise have vanished: a dangling
foreign key, undecodable bytes, an unrecognized encryption prefix, an epoch fallback, a sparse
record, a degraded browser attribution, an extension stub. **A row of blanks with a `Notes` value
explains itself** — read it before concluding the data is missing.

### History

Where to start. `Record Type = URL Only` is the deletion indicator described above — filter for it
first. `Typed Count` means different things per family: a **count** in Chromium, a **0/1 flag** in
Firefox, so do not compare the two numerically.

### Downloads

The redirect chain is the value here. Chromium downloads are assembled from `downloads` plus
`downloads_url_chains`; Firefox downloads from two separate annotation rows. Look at where the
chain *started*, not only where it ended, and at the target path on disk — which you can then take
to MFTriage and PETriage.

### Cookies

Site presence and session evidence, with timestamps. **Firefox cookie values are plaintext and are
emitted in full**; Chromium's are not, because they are encrypted (see below). A cookie for a
webmail or file-sharing domain is evidence a session existed, even when history was cleared.

### Logins

Which sites had saved credentials, and for Chromium **the usernames in plaintext** — account
attribution. No passwords, ever (see below). A blank `Username` with `Username Encrypted` set means
"there is one, we chose not to decrypt it" — not "there is no username".

### Keyword Searches, Autofill, Bookmarks, Extensions

Search terms; typed form values; bookmarks with reconstructed folder paths; and installed
extensions including stubs — entries the profile knew about but never fully installed, emitted with
a `Notes` label.

### The Timeline

A cross-artifact index over every non-null instant: `Timestamp`, `Timestamp Type`, `Browser`,
`Profile`, `Artifact`, `Value`, `Source File`. Multi-timestamp records fan out — a completed
download contributes both a `Download Started` and a `Download Completed` row — across 21
`Timestamp Type` values covering visits, downloads, cookies, autofill, bookmarks, logins, searches
and extensions.

Two practical notes: rows are written in artifact-discovery order and are **not sorted** (sort in
Timeline Explorer or Excel, matching the suite's other `_Timeline` outputs), and the timeline is
typically **two to three times larger than all eight typed datasets combined**, because cookies
alone fan out four ways. `--no-timeline` suppresses it. A record with no instant contributes no
timeline row but is still fully present in its typed dataset.

### Pivots that pay off

- **Download target path → MFTriage, PETriage, AmcacheTriage.** Downloaded → written to disk →
  executed, with a hash. That is a complete initial-access chain.
- **Download chain start → EvtxTriage, email.** Find the click and the delivery.
- **History/search timestamps → the whole suite.** Bracket the window everywhere else.
- **Cookie domains → SrumETriage `BytesSent`.** A session to a file-sharing site plus a volume
  spike for the browser is an exfiltration finding.
- **`Profile` → user attribution.** Group by `Profile`, not just by user (see Gotchas).
- **Bookmarks and extensions → persistence and tooling.** A malicious extension is persistence.

## Gotchas you will hit

- **No decryption is attempted, ever.** Chromium cookie values (`v10`/`v11`/`v20`/DPAPI) report
  `Value Encrypted`, `Encryption Scheme` and `Value Length` — never the ciphertext. Chrome 127+
  App-Bound encryption (`v20`) is machine- and SYSTEM-bound and is **not decryptable from a dead
  capture by any tool**. Chromium passwords report `Password Present`, `Password Encryption` and
  `Password Length` only. Firefox usernames and passwords are both NSS-encrypted and not decrypted.
  Emitting credential material would make a triage CSV more sensitive than the evidence it came
  from; a test greps every produced file for the password bytes and their hex and base64 encodings.
- **Group by `Profile`, not by user.** Chromium `Snapshots/<version>` profiles are stale copies left
  by a browser update, so their rows duplicate the live profile's older state. They are deliberately
  not filtered — pre-rollback state is evidence — but grouping only by user will double-count.
- **`Source File` embeds your mount path.** It holds the absolute path of the source database.
  Consider that before sharing the output.
- **Firefox cookie values are plaintext in the output.** Handle the Cookies CSV accordingly.
- **Both `<profile>/Cookies` and `<profile>/Network/Cookies` produce rows** when a capture holds
  both, distinguishable only by `Source File`. They are not deduplicated, because deduplication
  drops rows.
- **A degraded attribution is flagged, not guessed.** A path with no recognizable product directory
  and no container — an artifact handed over with `-f`, or an Electron application that shares
  Chromium's filenames — is reported as `Chromium (Unknown)` or `Firefox (Unknown)`, with the
  profile taken from the containing directory and a note on every row.
- **An all-zero run produces no output directory at all.** Under Velo layout,
  `BrowserActivity/` is created only if at least one supported artifact was found — as on a
  workstation with no populated browser profiles.
- **Out of scope in this version:** Safari and IE/Edge Legacy (`WebCacheV01.dat`); browser cache;
  session and tab recovery; LocalStorage and IndexedDB; favicons, Top Sites and Shortcuts; deleted
  record carving from SQLite free pages and WAL; and the `credit_cards`, `local_addresses` and
  `keywords` tables in `Web Data` — so **the Autofill dataset is not the whole of that file**.
- **`SQLETriage` overlaps, deliberately.** It is opt-in so the default run does not double-parse.
  Use `--only sqle` when you want a raw table dump rather than a normalized one; see the comparison
  below.

## Reference

### Flags

Standard shared arguments (`-d`/`--directory`, `-f`/`--file`, `--csv`, `--json`, `--csvf`,
`--jsonf`, `--pretty`, `--overwrite`, `--nested-output`, `--debug`, `--trace`, `-q`/`--quiet`),
plus:

```
--no-timeline    Skip the derived _Timeline dataset
```

`TriageSuite run` accepts `--no-timeline` too, and it reaches this tool the same way `--hunt`
reaches SQLETriage. The timeline is emitted by default in both.

### Supported browsers

| Family | Browsers | Container |
|---|---|---|
| Chromium | Chrome, Edge, Brave, Opera / Opera GX / Opera Crypto / Opera Neon, Vivaldi, Arc, Chromium, unrecognized forks | `User Data` on Windows; none on macOS or Linux, and none for Opera |
| Firefox | Firefox, LibreWolf, Waterfox, SeaMonkey, Pale Moon | `Profiles` on Windows and macOS; none under `~/.mozilla/firefox` |

Identification is driven by a table of install layouts, each naming a product directory and the
container that platform interposes between it and the profile. The container is consumed only when
actually present, so one entry covers a browser on every platform: `Google/Chrome/User Data/Default`,
`Library/Application Support/Google/Chrome/Default` and `.config/google-chrome/Default` all resolve
to Chrome, profile `Default`. The deepest matching product directory wins, so a capture staged
beneath a directory that happens to share a browser's name cannot shadow the real install.

Channels (`Stable`, `Beta`, `Dev`, `Canary`, `Nightly`, `ESR`, `Snapshot`, `Testing`) come from the
product directory. Firefox refines them from the profile-name suffix (`.default-esr`,
`.dev-edition-default`, `.default-nightly`, `.default-beta`), because on Windows and macOS every
channel shares one `Profiles` directory.

**Profile identification is the full relative path below the product directory**, not the containing
directory. `Snapshots/116.0.5845.97/Default` and `Default` are therefore distinct with no special
case. Exactly one segment is ever stripped: a trailing `Network` (`<profile>/Network/Cookies`,
Chrome 96+), and never the last remaining segment, so a profile literally named `Network` survives
instead of collapsing onto the directory above it.

Velociraptor's URL-encoded paths (`C%3A`) are normalized the same way user attribution normalizes
them.

### Output layout

Under the default `--layout velo`, output lands in `Processed-<HOST>-<stamp>/BrowserActivity/`
(created only if at least one supported artifact was found):

| File | Contents |
|---|---|
| `<stamp>_BrowserTriage_results.csv` | History (primary), every user merged, plus a trailing `TriageUser` column |
| `<stamp>_BrowserTriage_results_Downloads.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Cookies.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Autofill.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Bookmarks.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Logins.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_KeywordSearches.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Extensions.csv` | merged, plus `TriageUser` |
| `<stamp>_BrowserTriage_results_Timeline.csv` | merged, plus `TriageUser` (unless `--no-timeline`) |
| `PerUser/[<Dataset>/]<stamp>_BrowserTriage_results[_<Dataset>]_<user>.csv` | one user, columns exactly as documented above |

BrowserTriage is `UserSpecific`-scoped: every row starts in `PerUser/`, so the category-root file is
always the merge — no competing system-scope write can exist for this tool.

Under the orchestrator's nested layout:

```
<out>/<HOST>/BrowserTriage/users/<user>/
  BrowserTriage_Output.csv                  History (primary)
  BrowserTriage_Output_Downloads.csv
  BrowserTriage_Output_Cookies.csv
  BrowserTriage_Output_Autofill.csv
  BrowserTriage_Output_Bookmarks.csv
  BrowserTriage_Output_Logins.csv
  BrowserTriage_Output_KeywordSearches.csv
  BrowserTriage_Output_Extensions.csv
  BrowserTriage_Output_Timeline.csv         CSV only
```

History is the primary dataset, so `--csvf case.csv` produces `case.csv`, `case_Downloads.csv`,
`case_Cookies.csv`, and so on.

### Why this exists alongside SQLETriage

SQLETriage already ships around two dozen browser `.smap` maps and can dump the same tables.
BrowserTriage earns its place on five things a generic SQL-map engine cannot do:

1. **Typed timestamps.** The maps emit `datetime(t/1000000 + …, 'unixepoch')`, a string at
   whole-second precision. BrowserTriage emits a typed timestamp with sub-second precision, and an
   unset value renders as an empty cell rather than an epoch.
2. **Browser and profile attribution.** Every row carries `Browser`, `Browser Channel` and
   `Profile`, so one file per user holds every browser and profile without ambiguity.
3. **The JSON artifacts.** `Bookmarks`, `Preferences`, `logins.json` and `extensions.json` are not
   databases, and the map engine cannot read them at all. A leading UTF-8 byte-order mark is
   accepted: Edge writes one on the `Preferences` copies under `User Data/Snapshots/`.
4. **Cross-artifact joins.** Downloads are assembled from `downloads` plus `downloads_url_chains`;
   Firefox downloads from two separate annotation rows; bookmark folder paths from a parent walk.
5. **A derived timeline** over every instant the typed datasets carry.

The two tools coexist deliberately. SQLETriage is opt-in, so the default orchestrator run does not
double-parse.

### The completeness contract

This tool exists because its predecessor discarded 41% of what it extracted, in a single run, while
exiting 0. The parsing rules are therefore explicit:

- **No timestamp filter, anywhere.** A row with a zero or null timestamp is emitted with an empty
  cell. It is never dropped and never given an epoch.
- **`LEFT JOIN`, never `INNER JOIN`,** plus an orphan pass for the other side. A visit whose URL row
  is gone, and a URL whose visit rows are gone, are both emitted — the latter marked
  `Record Type = URL Only`, because a URL with a visit count and no visits is a history-deletion
  indicator.
- **Total cell accessors.** A cell of an unexpected storage class is converted, never skipped.
- **Nothing is silently discarded.** Anything that would otherwise vanish is recorded in that row's
  `Notes` column.

Because the output router writes one file per `(user, dataset)` and appends for the life of the run,
no output filename is ever derived from a source artifact, and two browser profiles cannot collide.

### Exempt from content dedupe

BrowserTriage opts out of the orchestrator's content dedupe. `TriageSuite run` normally hashes every
discovered file and parses identical content once, first discovered wins — right for a tool whose
rows do not depend on where the file was, wrong here. A browser update leaves `Snapshots/<version>`
copies byte-identical to the live profile, and every row carries a `Profile` derived from the path,
so collapsing them would keep the content and silently drop the second profile's attribution,
making "which profiles held this extension" unanswerable. Duplicate content is legible in the output
(`Profile` and `Source File` say which copy a row came from); missing attribution is not
recoverable. On the reference capture the exemption is worth 38 files and 218 rows, and it makes the
orchestrated run row-for-row identical to the standalone one across all nine datasets. Other tools
are unaffected: `evtx`, `le` and `jle` still deduplicate.

### Schema drift

Columns are projected against the live schema, so one added in a recent Chromium reads as null on an
older profile instead of failing the table. Renamed columns (`lower_term`/`normalized_term`,
`secure`/`is_secure`) are resolved from the schema rather than guessed.

### Implementation note

BrowserTriage is a TriageSuite parser, not a wrapper around anything: the SQLite and JSON parsing is
the suite's own, using the same evidence-safe database layer as the rest of the tools. There is no
Zimmerman equivalent to compare against.
