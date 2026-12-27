import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { before, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = (name) => fileURLToPath(new URL(name, import.meta.url));
const OXIDELENS_WORKSPACE = here("../../oxidelens");
const EXE = process.platform === "win32" ? ".exe" : "";
const OXIDELENS = join(OXIDELENS_WORKSPACE, "target", "release", `oxidelens${EXE}`);
const WRONG_FINGERPRINT = "0".repeat(64);

/** Git's bash: on Windows a bare "bash" can be WSL's. */
const BASH =
  process.platform === "win32"
    ? join(execFileSync("git", ["--exec-path"], { encoding: "utf8" }).trim(), "../../../bin/bash.exe")
    : "bash";

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "walkthrough-case-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function run(command, args, env = {}) {
  const child = spawnSync(command, args, {
    encoding: "utf8",
    env: { ...process.env, OXIDELENS_BIN: OXIDELENS, ...env },
  });
  if (child.error) throw child.error;
  return child;
}

const node = (script, args, env) => run(process.execPath, [here(script), ...args], env);

function cargo(...args) {
  return execFileSync("cargo", args, { cwd: OXIDELENS_WORKSPACE, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
}

/** One command on a case: its `data`, with `untrusted` parsed. */
function oxidelens(casePath, ...args) {
  const child = run(OXIDELENS, ["--case", casePath, "--as", "analyst:analyst", "--json", ...args]);
  assert.equal(child.status, 0, child.stdout + child.stderr);
  const { data } = JSON.parse(child.stdout);
  if (data.untrusted) data.untrusted = JSON.parse(data.untrusted.split("\n").slice(1, -1).join("\n"));
  return data;
}

/** Everything but when it was written, which is the clock's. */
function withoutClock(value) {
  if (Array.isArray(value)) return value.map(withoutClock);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([key]) => !["created_at", "modified_at"].includes(key))
        .map(([key, inner]) => [key, withoutClock(inner)]),
    );
  }
  return value;
}

const casePath = (work) => join(work, "acme.case.duckdb");

function buildCase(runRoot, work, steps, ...more) {
  return run(BASH, [here("build-case.sh"), "unused.zip", work, "--from-run", runRoot, "--steps", steps, ...more]);
}

function writeSteps(dir, fingerprint, steps) {
  const path = join(dir, "steps.json");
  writeFileSync(path, JSON.stringify({ fingerprint, steps }));
  return path;
}

/** Two analyst steps and three agent steps on two logon rows. */
function session([first, second]) {
  return [
    { id: "s01-mark", as: "analyst", why: "test", argv: ["mark", "set", "--rows", `${first}`] },
    { id: "s02-promote", as: "analyst", why: "test", argv: ["entry", "promote", "--rows", `${first}`] },
    { id: "a01-mark", as: "agent:claude", why: "test", argv: ["mark", "set", "--rows", `${second}`, "--reason", "a failed logon"] },
    { id: "a02-entry", as: "agent:claude", why: "test", argv: ["entry", "add", "--title", 'Logon "guessing"', "--description", "/uploads/help.aspx", "--reason", "it failed"] },
    { id: "a03-proposal", as: "agent:claude", why: "test", argv: ["entry", "edit", "1", "--title", "Remote logon", "--reason", "clearer"] },
  ];
}

let runRoot;
let fingerprint;
let logonRows;
let firstCase;

before(() => {
  cargo("build", "--quiet", "--release", "-p", "oxl-cli");
  const dir = mkdtempSync(join(tmpdir(), "walkthrough-run-"));
  process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
  runRoot = cargo("run", "--quiet", "--release", "-p", "oxl-fixtures", "--example", "write_run", "--", join(dir, "run")).trim();

  // As an author starts: a build that stops at the fingerprint leaves the
  // loaded case, which has the row ids.
  const work = join(dir, "first");
  const built = buildCase(runRoot, work, writeSteps(dir, WRONG_FINGERPRINT, []));
  assert.equal(built.status, 4, built.stdout + built.stderr);
  const printed = node("fingerprint.mjs", [casePath(work)]);
  assert.equal(printed.status, 0, printed.stderr);
  fingerprint = printed.stdout.trim();
  assert.match(fingerprint, /^[0-9a-f]{64}$/);
  firstCase = casePath(work);
  logonRows = oxidelens(firstCase, "query", "SELECT _ox_row FROM evtxtriage_events WHERE Channel = 'Security' ORDER BY 1")
    .untrusted.rows.flat().map(Number);
  assert.ok(logonRows.length >= 2);
});

test("building twice gives the same entry list and review counts", (t) => {
  const dir = tempDir(t);
  const steps = writeSteps(dir, fingerprint, session(logonRows));
  const results = ["one", "two"].map((name) => {
    const work = join(dir, name);
    const built = buildCase(runRoot, work, steps);
    assert.equal(built.status, 0, built.stdout + built.stderr);
    return {
      entries: withoutClock(oxidelens(casePath(work), "entry", "list")),
      counts: oxidelens(casePath(work), "review", "counts"),
    };
  });
  assert.deepEqual(results[0], results[1]);
  const text = JSON.stringify(results[0].entries);
  assert.match(text, /Logon \\"guessing\\"/);
  assert.match(text, /"\/uploads\/help\.aspx"/, "an argument starting with a slash is passed as written");
  assert.equal(results[0].counts.total, 3, JSON.stringify(results[0].counts));
});

test("replay refuses a session whose row fingerprint differs", (t) => {
  const dir = tempDir(t);
  const work = join(dir, "work");
  const built = buildCase(runRoot, work, writeSteps(dir, WRONG_FINGERPRINT, session(logonRows)));
  assert.equal(built.status, 4, built.stdout + built.stderr);
  assert.ok(built.stderr.includes(WRONG_FINGERPRINT) && built.stderr.includes(fingerprint), built.stderr);
  assert.equal(oxidelens(casePath(work), "review", "counts").total, 0);
  assert.equal(oxidelens(casePath(work), "mark", "list").marks, 0);
});

test("replay refuses rows with swapped content and the same counts and ids", (t) => {
  const dir = tempDir(t);
  const swappedRun = join(dir, "run");
  cpSync(runRoot, swappedRun, { recursive: true });
  const csv = join(swappedRun, "Processed-WS01-20260101000000", "EventLogs", "evtx.csv");
  const lines = readFileSync(csv, "utf8").split("\n");
  const [a, b] = [lines.findIndex((line) => line.includes(",4624,")), lines.findIndex((line) => line.includes(",4625,"))];
  assert.ok(a > 0 && b > 0, "the fixture has a 4624 and a 4625");
  [lines[a], lines[b]] = [lines[b], lines[a]];
  writeFileSync(csv, lines.join("\n"));

  const work = join(dir, "work");
  const built = buildCase(swappedRun, work, writeSteps(dir, fingerprint, session(logonRows)));
  const ids = (path) => oxidelens(path, "query", "SELECT count(*), min(_ox_row), max(_ox_row) FROM evtxtriage_events").untrusted.rows;
  assert.deepEqual(ids(casePath(work)), ids(firstCase));
  assert.equal(built.status, 4, built.stdout + built.stderr);
  assert.equal(oxidelens(casePath(work), "mark", "list").marks, 0);
});

test("the fingerprint does not change with the run's folder or the steps applied", (t) => {
  const dir = tempDir(t);
  const movedRun = join(dir, "moved");
  cpSync(runRoot, movedRun, { recursive: true });
  const work = join(dir, "work");
  const built = buildCase(movedRun, work, writeSteps(dir, fingerprint, session(logonRows)));
  assert.equal(built.status, 0, built.stdout + built.stderr);
  assert.equal(node("fingerprint.mjs", [casePath(work)]).stdout.trim(), fingerprint);
});

test("a bad steps file is refused before the run", async (t) => {
  const step = { id: "s01", as: "analyst", why: "test", argv: ["overview"] };
  const good = { fingerprint: WRONG_FINGERPRINT, steps: [step] };
  const cases = [
    ["null", null, /object/],
    ["no steps", { fingerprint: WRONG_FINGERPRINT }, /steps/],
    ["steps not an array", { ...good, steps: { 0: step } }, /steps/],
    ["no fingerprint", { steps: [step] }, /fingerprint/],
    ["fingerprint not a SHA-256", { ...good, fingerprint: "pending" }, /fingerprint/],
    ["fingerprint in an array", { ...good, fingerprint: [WRONG_FINGERPRINT] }, /fingerprint/],
    ["a null step", { ...good, steps: [null] }, /step 1/],
    ["no id", { ...good, steps: [{ ...step, id: undefined }] }, /step 1.*id/],
    ["an id twice", { ...good, steps: [step, step] }, /s01.*twice/],
    ["no actor", { ...good, steps: [{ ...step, as: undefined }] }, /s01.*as/],
    ["an agent without a name", { ...good, steps: [{ ...step, as: "agent:" }] }, /s01.*as/],
    ["an agent name with a space", { ...good, steps: [{ ...step, as: "agent:a b" }] }, /s01.*as/],
    ["argv a string", { ...good, steps: [{ ...step, argv: "overview" }] }, /s01.*argv/],
    ["argv empty", { ...good, steps: [{ ...step, argv: [] }] }, /s01.*argv/],
    ["argv with a number", { ...good, steps: [{ ...step, argv: ["row", 1] }] }, /s01.*argv/],
    ["argv with an empty string", { ...good, steps: [{ ...step, argv: ["row", ""] }] }, /s01.*argv/],
  ];
  const dir = tempDir(t);
  const path = join(dir, "steps.json");
  const check = (session) => {
    writeFileSync(path, JSON.stringify(session));
    return node("apply-steps.mjs", [path, "--check"]);
  };
  assert.equal(check(good).status, 0);
  for (const [name, session, message] of cases) {
    await t.test(name, () => {
      const { status, stderr } = check(session);
      assert.equal(status, 2, stderr);
      assert.match(stderr, /^apply-steps: /);
      assert.match(stderr, message);
    });
  }
  await t.test("build-case.sh makes no work folder", () => {
    check({ ...good, fingerprint: "pending" });
    assert.equal(buildCase(runRoot, join(dir, "work"), path).status, 2);
    assert.equal(existsSync(join(dir, "work")), false);
  });
});

test("--until stops after the named step", (t) => {
  const dir = tempDir(t);
  const steps = writeSteps(dir, fingerprint, session(logonRows));
  const work = join(dir, "work");
  const built = buildCase(runRoot, work, steps, "--until", "a01-mark");
  assert.equal(built.status, 0, built.stdout + built.stderr);
  assert.equal(oxidelens(casePath(work), "review", "counts").total, 1, "the agent's batch and nothing after it");

  const none = join(dir, "none");
  const unknown = buildCase(runRoot, none, steps, "--until", "s99");
  assert.equal(unknown.status, 2, unknown.stdout + unknown.stderr);
  assert.match(unknown.stderr, /s99/);
});

test("a step that leaves a row undone fails the build", (t) => {
  const dir = tempDir(t);
  const steps = writeSteps(dir, fingerprint, [
    { id: "s01-mark", as: "analyst", why: "test", argv: ["mark", "set", "--rows", "999999999"] },
  ]);
  const built = buildCase(runRoot, join(dir, "work"), steps);
  assert.equal(built.status, 1, built.stdout + built.stderr);
  assert.match(built.stderr, /s01-mark/);
});

test("a build does not reuse an existing case", (t) => {
  const dir = tempDir(t);
  const steps = writeSteps(dir, fingerprint, []);
  assert.equal(buildCase(runRoot, join(dir, "work"), steps).status, 0);
  const again = buildCase(runRoot, join(dir, "work"), steps);
  assert.equal(again.status, 2);
  assert.match(again.stderr, /exists/);
});

test("a build without managed Hayabusa and Takajo exits 3", (t) => {
  const dir = tempDir(t);
  const suite = join(dir, "suite.sh");
  const work = join(dir, "work");
  writeFileSync(suite, `#!/usr/bin/env bash\necho '{"tools":[{"tool":"hayabusa","bin_source":"managed"},{"tool":"takajo","bin_source":"path"}]}'\n`, { mode: 0o755 });
  writeFileSync(join(dir, "capture.zip"), "");
  const built = run(BASH, [here("build-case.sh"), join(dir, "capture.zip"), work, "--steps", writeSteps(dir, fingerprint, [])], {
    TRIAGESUITE_BIN: suite,
  });
  assert.equal(built.status, 3, built.stdout + built.stderr);
  assert.match(built.stderr, /takajo/);
  assert.doesNotMatch(built.stderr, /hayabusa is/);
});

test("the recorder logs argv and actor and passes the exit code through", (t) => {
  const log = join(tempDir(t), "record.jsonl");
  const env = { OXL_RECORD_FILE: log, OXIDELENS_ACTOR: "agent:claude" };
  const filter = '{"column":"EventId","op":"eq","value":"4624"}';

  const good = node("oxidelens-recorder.mjs", ["capabilities", "--json"], env);
  assert.equal(good.status, 0, good.stderr);
  assert.equal(JSON.parse(good.stdout).ok, true);
  const missing = ["--case", join(tmpdir(), "no-such.case.duckdb"), "count", "evtxtriage_events", "--filter", filter];
  const bad = node("oxidelens-recorder.mjs", missing, env);
  assert.equal(bad.status, run(OXIDELENS, missing).status);
  assert.notEqual(bad.status, 0);

  const lines = readFileSync(log, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(lines.map(({ argv }) => argv), [["capabilities", "--json"], missing]);
  for (const line of lines) {
    assert.deepEqual(Object.keys(line), ["argv", "actor", "at"]);
    assert.equal(line.actor, "agent:claude");
    assert.match(line.at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/);
  }
});

test("the recorder passes quoted JSON from Git Bash and from cmd", { skip: process.platform !== "win32" }, (t) => {
  const log = join(tempDir(t), "record.jsonl");
  const env = { OXL_RECORD_FILE: log, OXIDELENS_ACTOR: "agent:claude" };
  const argv = ["count", "nothing", "--filter", '{"column":"EventId","op":"eq","value":"4624"}'];
  const expected = run(OXIDELENS, argv).status;
  assert.notEqual(expected, 0);

  const bash = run(BASH, ["-c", '"$0" "$@"', here("oxidelens-recorder.mjs"), ...argv], env);
  assert.equal(bash.status, expected, bash.stderr);
  const quoted = argv.map((arg) => `"${arg.replaceAll('"', '\\"')}"`).join(" ");
  const cmd = spawnSync("cmd.exe", ["/d", "/s", "/c", `""${here("oxidelens-recorder.cmd")}" ${quoted}"`], {
    encoding: "utf8",
    env: { ...process.env, OXIDELENS_BIN: OXIDELENS, ...env },
    windowsVerbatimArguments: true,
  });
  assert.equal(cmd.status, expected, cmd.stderr);

  const lines = readFileSync(log, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(lines.map((line) => line.argv), [argv, argv]);
});

test("record.mjs writes asciicast v2 with a header and increasing times", (t) => {
  const cast = join(tempDir(t), "run.cast");
  const script = `
    process.stdout.write("one \\u2714\\n");
    setTimeout(() => process.stderr.write("two " + process.env.FORCE_COLOR + process.env.CLICOLOR_FORCE + "\\n"), 60);
    setTimeout(() => process.exit(7), 120);`;
  const child = node("record.mjs", [cast, "--", process.execPath, "-e", script]);
  assert.equal(child.status, 7, child.stderr);

  const [header, ...events] = readFileSync(cast, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));
  assert.equal(header.version, 2);
  assert.ok(header.width > 0 && header.height > 0);
  assert.ok(events.length >= 2);
  assert.equal(events.map(([, , text]) => text).join(""), "one \u2714\r\ntwo 11\r\n");
  let last = -1;
  for (const [time, kind] of events) {
    assert.equal(kind, "o");
    assert.ok(time > last, `${time} is not after ${last}`);
    last = time;
  }
});

test("the standalone path starts as steps.json does and has only the analyst's steps", () => {
  const read = (name) => JSON.parse(readFileSync(here(name), "utf8"));
  const [session, standalone] = [read("steps.json"), read("standalone.json")];
  assert.equal(standalone.fingerprint, session.fingerprint);
  assert.deepEqual(standalone.steps.slice(0, 3), session.steps.slice(0, 3));
  assert.deepEqual(standalone.steps.slice(0, 3).map((step) => step.id), ["s01-find", "s02-stack", "s03-promote"]);
  assert.ok(standalone.steps.length > 3);
  assert.deepEqual(standalone.steps.filter((step) => step.as !== "analyst"), []);
  const checked = node("apply-steps.mjs", [here("standalone.json"), "--check"]);
  assert.equal(checked.status, 0, checked.stderr);
});
