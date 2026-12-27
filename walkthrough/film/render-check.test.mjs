// render.sh refuses a film of the wrong length and a loop that is too big. Needs `npm ci` for the bundled ffmpeg.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const ffmpeg = createRequire(import.meta.url)("@ffmpeg-installer/ffmpeg").path;
const script = fileURLToPath(new URL("render.sh", import.meta.url)).replaceAll("\\", "/");
const dir = mkdtempSync(join(tmpdir(), "film-check-")).replaceAll("\\", "/");
after(() => rmSync(dir, { recursive: true, force: true }));

const MIB = 1024 * 1024;

function film(seconds) {
  const path = `${dir}/${seconds}.mp4`;
  execFileSync(ffmpeg, ["-v", "error", "-y", "-f", "lavfi", "-i", `color=s=64x36:r=30:d=${seconds}`, path]);
  return path;
}

function loop(bytes) {
  const path = `${dir}/${bytes}.gif`;
  writeFileSync(path, Buffer.alloc(bytes));
  return path;
}

function check(mp4, gif) {
  const { status, stderr } = spawnSync("bash", [script, "--check", mp4, gif], { encoding: "utf8" });
  return { status, stderr };
}

test("a film of 120 s with a loop of exactly 8 MB passes", () => {
  assert.deepEqual(check(film(120), loop(8 * MIB)), { status: 0, stderr: "" });
});

test("a film under 115 s or over 125 s fails", () => {
  for (const seconds of [114, 126]) {
    const { status, stderr } = check(film(seconds), loop(1000));
    assert.equal(status, 1);
    assert.match(stderr, new RegExp(`the film is ${seconds}\\.0+ s long`));
  }
});

test("a loop over 8 MB fails", () => {
  const { status, stderr } = check(film(120), loop(8 * MIB + 1));
  assert.equal(status, 1);
  assert.match(stderr, /the loop is 8388609 bytes/);
});

test("a missing film or loop fails", () => {
  assert.equal(check(`${dir}/none.mp4`, loop(1000)).status, 1);
  assert.equal(check(film(120), `${dir}/none.gif`).status, 1);
});
