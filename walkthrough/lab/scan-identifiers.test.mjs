import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCANNER = fileURLToPath(new URL("scan-identifiers.mjs", import.meta.url));

/** A temp dir holding `evidence/` with the given files, and a forbid file. */
function lab(t, files, forbid) {
  const root = mkdtempSync(join(tmpdir(), "scan-identifiers-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const evidence = join(root, "evidence");
  mkdirSync(evidence);
  for (const [name, content] of Object.entries(files)) {
    const path = join(evidence, name);
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, content);
  }
  const forbidFile = join(root, "forbid.txt");
  if (forbid !== undefined) writeFileSync(forbidFile, forbid);
  return { evidence, forbidFile };
}

function scan(...args) {
  const run = spawnSync(process.execPath, [SCANNER, ...args], { encoding: "utf8" });
  return { status: run.status, lines: run.stdout.split(/\r?\n/).filter(Boolean), stderr: run.stderr };
}

test("scan finds a UTF-16LE host name inside an evtx-like file", (t) => {
  const evtx = Buffer.concat([
    Buffer.from("ElfFile\0"),
    Buffer.from([0x01, 0xff, 0x00, 0x80, 0x07]), // an odd offset, as in BinXML
    Buffer.from("HOSTPC", "utf16le"),
    Buffer.from([0x00, 0x00, 0xfe]),
  ]);
  const { evidence, forbidFile } = lab(t, { "logs/Security.evtx": evtx }, "HOSTPC\n");
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [`${join(evidence, "logs", "Security.evtx")}: HOSTPC (utf16le) at 13`]);
});

test("scan finds a MAC in dash, colon and bare forms", (t) => {
  const { evidence, forbidFile } = lab(
    t,
    { "dash.txt": "x 00-00-5E-00-53-AF", "colon.txt": "00:00:5e:00:53:af", "bare.txt": "id=00005e0053af;" },
    "00-00-5E-00-53-AF\n",
  );
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.equal(lines.length, 3);
  for (const name of ["dash.txt", "colon.txt", "bare.txt"]) {
    assert.ok(lines.some((line) => line.includes(name)), `no hit in ${name}: ${lines}`);
  }
});

test("scan is clean on files without forbidden strings", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.log": "WEB01 10.200.200.70", "empty.bin": "" }, "HOSTPC\n");
  assert.deepEqual(scan(evidence, "--forbid", forbidFile), { status: 0, lines: [], stderr: "" });
});

test("scan matches case-insensitively in ASCII", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.log": "host=HostPc" }, "HOSTPC\n");
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [`${join(evidence, "a.log")}: HOSTPC (ascii-nocase) at 5`]);
});

test("scan matches UTF-16LE case-insensitively and non-ASCII names as UTF-8", (t) => {
  const { evidence, forbidFile } = lab(
    t,
    { "a.evtx": Buffer.from("hostpc", "utf16le"), "b.log": "user=José" },
    "HOSTPC\nJosé\n",
  );
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [
    `${join(evidence, "a.evtx")}: HOSTPC (utf16le) at 0`,
    `${join(evidence, "b.log")}: José (utf8) at 5`,
  ]);
});

test("scan reports a hit across a read boundary once, at its true offset", (t) => {
  const chunk = 4 * 1024 * 1024;
  const big = Buffer.alloc(chunk + 100);
  big.write("HOSTPC", chunk - 3);
  big.write("PC-2", chunk - 20); // short, wholly inside the carried-over tail
  const { evidence, forbidFile } = lab(t, { "big.bin": big }, "HOSTPC\nPC-2\nA-MUCH-LONGER-FORBIDDEN-NAME\n");
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [
    `${join(evidence, "big.bin")}: PC-2 (utf8) at ${chunk - 20}`,
    `${join(evidence, "big.bin")}: HOSTPC (utf8) at ${chunk - 3}`,
  ]);
});

test("scan does not call an archive, Parquet or DuckDB file clean: its content was not searched", (t) => {
  const archives = {
    "capture.zip": Buffer.from("PK\x03\x04rest"),
    "logs.gz": Buffer.from([0x1f, 0x8b, 0x08]),
    "logs.7z": Buffer.from("7z\xbc\xaf\x27\x1c", "latin1"),
    "rows.parquet": Buffer.from("PAR1rest"),
    "case.duckdb": Buffer.from("\x01\x02\x03\x04\x05\x06\x07\x08DUCKrest", "latin1"), // after a checksum
  };
  for (const [name, content] of Object.entries(archives)) {
    const { evidence, forbidFile } = lab(t, { [name]: content }, "HOSTPC\n");
    const { status, stderr } = scan(evidence, "--forbid", forbidFile);
    assert.equal(status, 2, name);
    assert.ok(stderr.includes(`${join(evidence, name)}: `), stderr);
  }
});

test("scan reports hits even when it also skipped an archive", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.zip": Buffer.from("PK\x03\x04"), "b.log": "HOSTPC" }, "HOSTPC\n");
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.equal(lines.length, 1);
});

test("scan counts compressed prefetch files in one warning", (t) => {
  const prefetch = Buffer.from("MAM\x04rest");
  const { evidence, forbidFile } = lab(t, { "A.pf": prefetch, "B.pf": prefetch, "c.log": "clean" }, "HOSTPC\n");
  const { status, stderr } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 0);
  assert.match(stderr, /^warning: 2 [^\n]*MAM[^\n]*\r?\n$/);
});

test("scan does not call a folder clean when it skipped a link", (t) => {
  const { evidence, forbidFile } = lab(t, { "real/a.log": "clean" }, "HOSTPC\n");
  symlinkSync(join(evidence, "real"), join(evidence, "link"), "junction");
  const { status, stderr } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 2);
  assert.ok(stderr.includes(`${join(evidence, "link")}: `), stderr);
});

test("scan finds a percent-encoded name", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.log": "file:///C:/Users/example%20user/x" }, "Example User\n");
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [`${join(evidence, "a.log")}: Example%20User (ascii-nocase) at 17`]);
});

test("scan finds a MAC as its six raw bytes, without folding case", (t) => {
  const { evidence, forbidFile } = lab(
    t,
    {
      "SOFTWARE": Buffer.from([0xff, 0x02, 0x00, 0x5e, 0x41, 0x53, 0xaf, 0xff]),
      // 0x61 is "a" where the MAC has 0x41, "A"
      "other.bin": Buffer.from([0xff, 0x02, 0x00, 0x5e, 0x61, 0x53, 0xaf, 0xff]),
    },
    "02-00-5E-41-53-AF\n",
  );
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [`${join(evidence, "SOFTWARE")}: 02-00-5E-41-53-AF (mac-bytes) at 1`]);
});

test("scan finds a SID in its binary form", (t) => {
  // S-1-5-21-1-2-258-1001: revision, count, big-endian authority, little-endian subauthorities
  const sid = Buffer.from("010500000000000515000000010000000200000002010000e9030000", "hex");
  const { evidence, forbidFile } = lab(
    t,
    { "Security.evtx": Buffer.concat([Buffer.from("abc"), sid]), "a.log": "user S-1-5-21-1-2-258-1001" },
    "S-1-5-21-1-2-258-1001\n",
  );
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [
    `${join(evidence, "Security.evtx")}: S-1-5-21-1-2-258-1001 (sid-bytes) at 3`,
    `${join(evidence, "a.log")}: S-1-5-21-1-2-258-1001 (utf8) at 5`,
  ]);
});

test("a SID that cannot be encoded is a usage error", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.log": "x" }, "S-1-5-21-4294967296\n");
  assert.equal(scan(evidence, "--forbid", forbidFile).status, 2);
});

test("scan finds a directory and a file named after the host", (t) => {
  const { evidence, forbidFile } = lab(
    t,
    { "Collection-HostPc/a.log": "clean", "logs/hostpc.zip.txt": "clean" },
    "HOSTPC\n",
  );
  const { status, lines } = scan(evidence, "--forbid", forbidFile);
  assert.equal(status, 1);
  assert.deepEqual(lines, [
    `${join(evidence, "Collection-HostPc")}: HOSTPC (name)`,
    `${join(evidence, "logs", "hostpc.zip.txt")}: HOSTPC (name)`,
  ]);
});

test("a missing forbid file is a usage error", (t) => {
  const { evidence, forbidFile } = lab(t, { "a.log": "x" });
  assert.equal(scan(evidence, "--forbid", forbidFile).status, 2);
  assert.equal(scan(evidence).status, 2);
  assert.equal(scan(evidence, "--forbid").status, 2);
});

test("a forbid file that names nothing usable is a usage error, not a clean scan", (t) => {
  const comments = lab(t, { "a.log": "x" }, "# only a comment\n\n");
  assert.equal(scan(comments.evidence, "--forbid", comments.forbidFile).status, 2);
  const utf16 = lab(t, { "a.log": "x" }, Buffer.from("\ufeffHOSTPC\r\n", "utf16le"));
  assert.equal(scan(utf16.evidence, "--forbid", utf16.forbidFile).status, 2);
});

test("a missing directory is a usage error", (t) => {
  const { evidence, forbidFile } = lab(t, {}, "HOSTPC\n");
  assert.equal(scan(join(evidence, "nope"), "--forbid", forbidFile).status, 2);
});
