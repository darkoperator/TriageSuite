import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const CHECK = fileURLToPath(new URL("check-shots.mjs", import.meta.url));
const FINGERPRINT = "a".repeat(64);
const STEPS = { fingerprint: FINGERPRINT, steps: [{ id: "s01-find" }, { id: "s02-stack" }] };
/** A second steps file beside steps.json. In the repository both have one fingerprint; here they differ, to tell them apart. */
const STANDALONE_FINGERPRINT = "c".repeat(64);
const STANDALONE = { fingerprint: STANDALONE_FINGERPRINT, steps: [{ id: "s01-find" }, { id: "p01-scan" }] };

/** The first 33 bytes of a PNG: the signature and a whole IHDR chunk. The check reads no further. */
function png(width, height) {
  const bytes = Buffer.alloc(33);
  Buffer.from("89504e470d0a1a0a", "hex").copy(bytes);
  bytes.writeUInt32BE(13, 8);
  bytes.write("IHDR", 12, "latin1");
  bytes.writeUInt32BE(width, 16);
  bytes.writeUInt32BE(height, 20);
  return bytes;
}

const shot = (id, step) => ({
  id, step, tab: "Find", actions: ["Do it."], file: `shots/${id}.png`, focus: { x: 0, y: 0, w: 1920, h: 1080 },
});
const sidecar = (step, fingerprint = FINGERPRINT) => ({ step, case_fingerprint: fingerprint, taken_at: "2026-12-27T03:00:00.000Z" });

/** A complete set of two shots, one of the case and one of the installer, changed by `change` before it is written. */
function check(t, change = () => {}) {
  const root = mkdtempSync(join(tmpdir(), "walkthrough-shots-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const set = {
    manifest: [shot("find-ip", "s01-find"), shot("install-welcome", "installer")],
    files: {
      "find-ip.png": png(1920, 1080),
      "find-ip.json": sidecar("s01-find"),
      "install-welcome.png": png(1920, 1080),
      "install-welcome.json": sidecar("installer", null),
    },
  };
  change(set);
  mkdirSync(join(root, "shots"));
  writeFileSync(join(root, "shots.json"), JSON.stringify(set.manifest));
  writeFileSync(join(root, "steps.json"), JSON.stringify(STEPS));
  writeFileSync(join(root, "standalone.json"), JSON.stringify(STANDALONE));
  for (const [name, content] of Object.entries(set.files)) {
    writeFileSync(join(root, "shots", name), Buffer.isBuffer(content) ? content : JSON.stringify(content));
  }
  const args = [CHECK, join(root, "shots.json"), join(root, "steps.json"), root];
  const child = spawnSync(process.execPath, args, { encoding: "utf8" });
  if (child.error) throw child.error;
  return child;
}

function assertRejected(child, pattern) {
  assert.equal(child.status, 1, child.stdout + child.stderr);
  assert.match(child.stderr, pattern);
}

test("accepts a complete set", (t) => {
  const child = check(t);
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stdout, /2 shots/);
});

test("check-shots rejects a shot whose state step is not the manifest's", (t) => {
  const child = check(t, ({ files }) => (files["find-ip.json"] = sidecar("s02-stack")));
  assertRejected(child, /find-ip: .*s02-stack.*s01-find/);
});

test("rejects a shot of a case with another fingerprint", (t) => {
  const child = check(t, ({ files }) => (files["find-ip.json"] = sidecar("s01-find", "b".repeat(64))));
  assertRejected(child, /find-ip: .*fingerprint/);
});

test("rejects a PNG that is not 1920x1080", (t) => {
  const child = check(t, ({ files }) => (files["find-ip.png"] = png(2880, 1620)));
  assertRejected(child, /find-ip: .*2880x1620/);
});

test("rejects a file that is not a PNG", (t) => {
  const child = check(t, ({ files }) => (files["find-ip.png"] = Buffer.from("GIF89a, and long enough to hold a header")));
  assertRejected(child, /find-ip: .*not a PNG/);
});

test("rejects a missing shot", (t) => {
  const child = check(t, ({ files }) => delete files["find-ip.png"]);
  assertRejected(child, /find-ip: .*find-ip\.png/);
});

test("rejects a shot without its sidecar", (t) => {
  const child = check(t, ({ files }) => delete files["find-ip.json"]);
  assertRejected(child, /find-ip: .*find-ip\.json/);
});

test("rejects a manifest with a step that steps.json does not have, a repeated id or a focus outside the picture", (t) => {
  assertRejected(check(t, ({ manifest }) => (manifest[0].step = "s99-gone")), /find-ip: .*s99-gone/);
  assertRejected(check(t, ({ manifest }) => manifest.push(manifest[0])), /find-ip: .*twice/);
  assertRejected(check(t, ({ manifest }) => (manifest[0].focus = { x: 1000, y: 0, w: 1000, h: 10 })), /find-ip: .*focus/);
});

test("names every bad shot, not only the first", (t) => {
  const child = check(t, ({ files }) => {
    delete files["find-ip.png"];
    files["install-welcome.png"] = png(800, 600);
  });
  assertRejected(child, /find-ip: [^]*install-welcome: /);
});

/** Makes find-ip a shot of the standalone case. */
function standalone({ manifest, files }, fingerprint = STANDALONE_FINGERPRINT) {
  manifest[0].steps = "standalone.json";
  manifest[0].step = "p01-scan";
  files["find-ip.json"] = sidecar("p01-scan", fingerprint);
}

test("checks a shot against the steps file it names", (t) => {
  assert.equal(check(t, (set) => standalone(set)).status, 0);
});

test("rejects a step that is only in another steps file than the one named", (t) => {
  const only = check(t, (set) => {
    standalone(set);
    delete set.manifest[0].steps;
    set.files["find-ip.json"] = sidecar("p01-scan");
  });
  assertRejected(only, /find-ip: no step p01-scan in steps\.json/);
  const other = check(t, (set) => {
    standalone(set);
    set.manifest[0].step = "s02-stack";
    set.files["find-ip.json"] = sidecar("s02-stack", STANDALONE_FINGERPRINT);
  });
  assertRejected(other, /find-ip: no step s02-stack in standalone\.json/);
});

test("rejects a shot with the fingerprint of another steps file than the one named", (t) => {
  assertRejected(check(t, (set) => standalone(set, FINGERPRINT)), /find-ip: .*fingerprint/);
});

test("rejects a steps file that is not there", (t) => {
  assertRejected(check(t, ({ manifest }) => (manifest[0].steps = "gone.json")), /find-ip: .*gone\.json/);
});

test("accepts a shot of a new case without a fingerprint, and rejects one with it", (t) => {
  const taken = (fingerprint) => (set) => {
    set.manifest[0].step = "new";
    set.files["find-ip.json"] = sidecar("new", fingerprint);
  };
  assert.equal(check(t, taken(null)).status, 0);
  assertRejected(check(t, taken(FINGERPRINT)), /find-ip: .*fingerprint/);
});
