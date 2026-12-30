# Taking the screens

For an agent with the Tauri MCP server, on Windows. `shots.json` lists the shots: the state of the case (`step`), what
to do in the app (`actions`), the file, and the part of the picture that matters (`focus`, in pixels). The film and the
guide use them. The PNGs are build output under `target/walkthrough/shots` and are never committed.

Rules for every shot:

- It shows the real app. Do not change the page's text or styles, and do not edit a PNG. Take a bad shot again.
- It is 1920x1080 real pixels.
- It names nobody: no user or computer name, no path in a user's folder, no file dialog, no start screen.

Keep everything on screen under `C:/Walkthrough`, since paths are visible.

## 1. Prepare

The capture is `target/walkthrough/capture/WEB01-collection.zip`. `C:/Walkthrough/tools` holds the managed Hayabusa and
Takajo that `walkthrough/case/build-case.sh` names; do not update it.

```bash
mkdir -p C:/Walkthrough/{captures,installer/runtime,installer-shots,shots-out,shots-app,TriageSuite} target/walkthrough/shots
cp target/walkthrough/capture/WEB01-collection.zip C:/Walkthrough/captures/
cp target/release/TriageSuite.exe C:/Walkthrough/TriageSuite/
```

Build one case per state, each in a folder of its own that does not exist yet: `build-case.sh` stops at a case or a run
that is there already. The first build runs TriageSuite on the capture, in about a minute. The others load that run and
take seconds; they can be built at the same time.

```bash
export TRIAGE_TOOLS_DIR=C:/Walkthrough/tools
zip=target/walkthrough/capture/WEB01-collection.zip
build=walkthrough/case/build-case.sh
run=C:/Walkthrough/shots-standalone/run
bash $build $zip C:/Walkthrough/shots-standalone --steps walkthrough/case/standalone.json
bash $build $zip C:/Walkthrough/shots-s01 --from-run $run --until s01-find
bash $build $zip C:/Walkthrough/shots-s02 --from-run $run --until s02-stack
bash $build $zip C:/Walkthrough/shots-agent --from-run $run --until s03-promote
bash $build $zip C:/Walkthrough/shots-review --from-run $run --until a67-mark-clear
bash $build $zip C:/Walkthrough/shots-final --from-run $run
mkdir C:/Walkthrough/shots-new
oxidelens/target/release/oxidelens.exe case new C:/Walkthrough/shots-new/acme.case.duckdb \
  --name "ACME web server intrusion" --as analyst:analyst
```

If you have a finished run of this capture, set `run` to it, and give the first build `--from-run $run` as well.

| Folder | State (`step`) | Shots |
|---|---|---|
| `shots-new` | `new`: no evidence yet | `settings-found`, then `processing-tab`, whose run is loaded into the case |
| `shots-s01` | `s01-find` | `overview`, `attention`, `hayabusa`, `find-ip` |
| `shots-s02` | `s02-stack` | `stack-rare`, `rows-marked` |
| `shots-standalone` | the last step of `standalone.json` | `timeline-entry`, `records`, `timeline-standalone` |
| `shots-agent` | `s03-promote` | `agent-chip-working` |
| `shots-review` | `a67-mark-clear` | `review-queue`, then `review-accept` |
| `shots-final` | the last step of `steps.json` | `timeline-final`, `records-final`, `export` |

`steps.json` is the path with the agent. `standalone.json` starts with the same three steps and then has only the
analyst's. A shot of it says `"steps": "standalone.json"` in `shots.json`.

Do not copy a case to another folder: it must then be opened once for writing before `apply-steps.mjs` can read it.

## 2. The app

Use a debug build with an identifier of its own. Its settings, recent cases and analyst name are then separate from
yours. `C:/Walkthrough/shots-app.json`:

```json
{"identifier":"dev.triagesuite.oxidelens.walkthrough","app":{"withGlobalTauri":true,"security":{"csp":null}}}
```

In `oxidelens/crates/oxl-app`:

```bash
../../app/node_modules/.bin/tauri build --debug --no-bundle --config C:/Walkthrough/shots-app.json
```

Copy `oxidelens/target/debug/OxideLens.exe` to `C:/Walkthrough/shots-app/`. Never change the committed config.

1. Start it with `TRIAGE_TOOLS_DIR=C:\Walkthrough\tools` in its environment, or Settings shows your own tools. Note its
   process id. It listens on 127.0.0.1:9223: `driver_session` start.
2. **The start screen must list no recent case that you did not open with this build.** If it does, close the app and stop.
3. Set the window with `manage_window` resize, `width` 1920, `height` 1080, `logical` false. The display's scaling
   does not matter then, but the display must be larger than 1920x1080.
4. In Settings, or with `settings_get` and `settings_update`: analyst name `analyst`, TriageSuite binary
   `C:\Walkthrough\TriageSuite\TriageSuite.exe`.

To open a case without a file dialog, run this with `webview_execute_js`, then click the case in the recent list:

```js
(async () => {
  const { invoke } = window.__TAURI_INTERNALS__;
  await invoke("case_open", { path: "C:\\Walkthrough\\shots-s01\\acme.case.duckdb" });
  await invoke("case_close");
  setTimeout(() => location.reload(), 200);
})()
```

Take each shot with `webview_screenshot`, `format` png, `filePath` the shot's file. Look at every one at full size.

- A script may run for about 5 seconds. Split longer waits.
- Set a text box through the `value` setter of `HTMLInputElement.prototype`, then dispatch `input`; React ignores a plain
  assignment. The same goes for `HTMLSelectElement` and `change`.
- Tabs that are not shown stay in the page: act on the elements that have an `offsetParent`.
- Before a key such as K, click the cell and focus `.grid-inner`.
- Dataset tabs come back when a case is opened again. Close them before `overview`.
- **Take the shots before the agent first.** The agent chip stays until the app is closed, also in other cases.

## 3. The agent's shot

With `shots-agent` open in the app, replay the agent's steps from a terminal. They go through the app's bridge, as a live
agent's do. The analyst's steps are in the case already, so leave them out:

```bash
node -e '
const fs = require("fs");
const session = JSON.parse(fs.readFileSync("walkthrough/case/steps.json", "utf8"));
session.steps = session.steps.filter((step) => step.as !== "analyst");
fs.writeFileSync("C:/Walkthrough/shots-agent-steps.json", JSON.stringify(session));'
node walkthrough/case/apply-steps.mjs C:/Walkthrough/shots-agent-steps.json \
  C:/Walkthrough/shots-agent/acme.case.duckdb --until a10-entry-add
```

## 4. The installer's shots

Only in Windows Sandbox, never on your computer. If a Sandbox is already running, leave it alone and stop.

```bash
cp ../installers/dist/TriageSuite-*-windows-x64-setup.exe C:/Walkthrough/installer/   # or a release's
cp walkthrough/screens/installer-shots.{ps1,wsb} C:/Walkthrough/installer/
cp /c/Windows/System32/{msvcp140,vcruntime140,vcruntime140_1}.dll C:/Walkthrough/installer/runtime/
```

Open `C:\Walkthrough\installer\installer-shots.wsb`. Inside, `installer-shots.ps1` walks through Setup and writes the three
PNGs, `log.txt` and `done.txt` to `C:\Walkthrough\installer-shots`; `done.txt` says `ok` after about a minute. If it reports
that the desktop is too small, maximize the Sandbox's window. Do not resize it between shots: the wallpaper moves.
Copy the PNGs to `target/walkthrough/shots`, and close the Sandbox with `wsb stop --id <id>` (`wsb list` shows it).

- The three DLLs are Microsoft's Visual C++ runtime. The Sandbox's Windows lacks it, and Takajo does not install without it
  (`docs/INSTALL.md`). The shots so show a Windows that has the runtime.
- Setup downloads Hayabusa and Takajo from GitHub.
- The licence is scrolled down one page, because its first page names the copyright holder.

## 5. Sidecars and the check

Beside each PNG goes `<id>.json`. Run this for each shot, with the case that was on screen; leave the
case out for an installer shot and for a shot of the new case, which has no evidence: `case_fingerprint` is then null.

```bash
node --input-type=module -e '
import { writeFileSync } from "node:fs";
import { fingerprint } from "./walkthrough/case/fingerprint.mjs";
const [id, step, casePath] = process.argv.slice(1);
const sidecar = { step, case_fingerprint: casePath ? fingerprint(casePath) : null, taken_at: new Date().toISOString() };
writeFileSync(`target/walkthrough/shots/${id}.json`, JSON.stringify(sidecar) + "\n");' \
  overview s01-find C:/Walkthrough/shots-s01/acme.case.duckdb
```

`step` is what you did, not what the manifest says: that is what the check compares. `installer` and `new` are the two steps
that are in no steps file.

```bash
node walkthrough/screens/check-shots.mjs
node walkthrough/lab/scan-identifiers.mjs target/walkthrough/shots --forbid <file>
node walkthrough/lab/scan-identifiers.mjs walkthrough/screens --forbid <file>
```

All must exit 0, the scans with each forbid file (`walkthrough/lab/README.md`). The scanner cannot read text in a picture:
looking at every PNG is the check for that.

Close the app you started, by its window or process id.
