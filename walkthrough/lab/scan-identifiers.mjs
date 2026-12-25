#!/usr/bin/env node
// Look for strings that must not appear in the lab's evidence: the host's
// computer name, user name, SID, MAC addresses and profile path.
//
//   node scan-identifiers.mjs <dir> --forbid <file>
//
// The forbid file has one string per line; blank lines and lines starting with
// "#" are ignored. Every file under <dir> is searched for each string as UTF-8,
// as ASCII in any case, and as UTF-16LE in any case. A MAC address is searched
// for with dashes, with colons, bare and as its six raw bytes, however the
// forbid file writes it. A line in SID syntax (S-1-...) is also searched for in
// the SID's binary form, and a string with characters that URLs escape also in
// its percent-encoded form. File and directory names under <dir> are checked too.
//
// Not found: 8.3 short names (EXAMPL~1), a non-ASCII letter in the other case
// inside a file, and anything in compressed content.
//
// Prints one line per hit: "path: string (encoding) at offset" for content,
// "path: string (name)" for a name.
// Exit codes: 0 no hits; 1 hits; 2 usage error, or no hits but something was not
// searched: an unreadable file, an archive (zip, gzip, 7z), a Parquet or DuckDB
// file (both compress their columns) or a link. Windows's own compressed files
// (MAM), such as prefetch, are only counted in a warning.
import { closeSync, openSync, readdirSync, readFileSync, readSync, statSync } from "node:fs";
import { basename, join } from "node:path";

const CHUNK_BYTES = 4 * 1024 * 1024;
const MAC = /^(?:[0-9a-f]{2}([-:]?))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}$/i;
const SID = /^S-1-(\d+)((?:-\d+){1,15})$/i;

// Files whose compressed content makes a clean search meaningless: kind, magic
// bytes, and the offset of those bytes.
const UNSEARCHABLE = [
  ["zip archive", Buffer.from("PK\x03\x04", "latin1"), 0],
  ["gzip archive", Buffer.from([0x1f, 0x8b]), 0],
  ["7z archive", Buffer.from("7z\xbc\xaf\x27\x1c", "latin1"), 0],
  ["Parquet file", Buffer.from("PAR1", "latin1"), 0],
  ["DuckDB file", Buffer.from("DUCK", "latin1"), 8],
];
const MAM = Buffer.from("MAM", "latin1");

class UsageError extends Error {}

function parseArgs(args) {
  if (args.length !== 3 || args[1] !== "--forbid") {
    throw new UsageError("usage: node scan-identifiers.mjs <dir> --forbid <file>");
  }
  const [dir, , forbidFile] = args;
  if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new UsageError(`not a directory: ${dir}`);
  }
  return { dir, forbidFile };
}

function readForbidden(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new UsageError(`cannot read the forbid file: ${error.message}`);
  }
  if (text.includes("\0")) throw new UsageError(`the forbid file is not UTF-8 text: ${path}`);
  const strings = text
    .replace(/^\ufeff/, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
  if (strings.length === 0) throw new UsageError(`the forbid file names no strings: ${path}`);
  return [...new Set(strings)];
}

/** Lower-case the ASCII letters of a buffer, byte by byte. */
function foldCase(bytes) {
  const folded = Buffer.from(bytes);
  for (let i = 0; i < folded.length; i++) {
    if (folded[i] >= 0x41 && folded[i] <= 0x5a) folded[i] |= 0x20;
  }
  return folded;
}

function spellings(string) {
  if (!MAC.test(string)) return [...new Set([string, encodeURIComponent(string)])];
  const pairs = string.replace(/[-:]/g, "").match(/../g);
  return ["-", ":", ""].map((separator) => pairs.join(separator));
}

/** A SID as Windows stores it: revision, count, authority, subauthorities. */
function sidBytes(string) {
  const [, authority, rest] = SID.exec(string);
  const subauthorities = rest.slice(1).split("-").map(Number);
  if (Number(authority) >= 2 ** 48 || subauthorities.some((value) => value >= 2 ** 32)) {
    throw new UsageError(`not a valid SID: ${string}`);
  }
  const bytes = Buffer.alloc(8 + 4 * subauthorities.length);
  bytes[0] = 1;
  bytes[1] = subauthorities.length;
  bytes.writeUIntBE(Number(authority), 2, 6);
  subauthorities.forEach((value, i) => bytes.writeUInt32LE(value, 8 + 4 * i));
  return bytes;
}

/** Text needles match in any case; `inexact` labels a match in another case. */
function textNeedles(string) {
  const utf8 = Buffer.from(string, "utf8");
  const utf16 = Buffer.from(string, "utf16le");
  return [
    { string, exact: utf8, folded: foldCase(utf8), encoding: "utf8", inexact: "ascii-nocase" },
    { string, exact: utf16, folded: foldCase(utf16), encoding: "utf16le", inexact: "utf16le" },
  ];
}

/** Binary needles have no `folded` form: they match byte for byte. */
function binaryNeedles(string) {
  if (MAC.test(string)) {
    return [{ string, exact: Buffer.from(string.replace(/[-:]/g, ""), "hex"), encoding: "mac-bytes" }];
  }
  if (SID.test(string)) return [{ string, exact: sidBytes(string), encoding: "sid-bytes" }];
  return [];
}

function buildNeedles(strings) {
  return strings.flatMap((string) => [...spellings(string).flatMap(textNeedles), ...binaryNeedles(string)]);
}

/** Hits in `window` that end after its first `seen` bytes, in offset order. */
function searchWindow(window, seen, needles) {
  const foldedWindow = foldCase(window);
  const hits = [];
  for (const { string, exact, folded, encoding, inexact } of needles) {
    const [haystack, needle] = folded ? [foldedWindow, folded] : [window, exact];
    for (let at = haystack.indexOf(needle); at !== -1; at = haystack.indexOf(needle, at + 1)) {
      const end = at + needle.length;
      if (end <= seen) continue; // reported with the previous window
      const isExact = window.subarray(at, end).equals(exact);
      hits.push({ at, string, encoding: isExact ? encoding : inexact });
    }
  }
  return hits.sort((a, b) => a.at - b.at);
}

/**
 * Search one file in chunks, each window starting with the previous one's tail.
 * Counts what it cannot search in `skipped`.
 */
function scanFile(path, needles, skipped) {
  const overlap = Math.max(...needles.map((needle) => needle.exact.length)) - 1;
  const buffer = Buffer.allocUnsafe(overlap + CHUNK_BYTES);
  const fd = openSync(path, "r");
  let hits = 0;
  try {
    let seen = 0;
    let windowStart = 0;
    for (;;) {
      const read = readSync(fd, buffer, seen, CHUNK_BYTES, null);
      if (read === 0) return hits;
      const window = buffer.subarray(0, seen + read);
      if (windowStart === 0 && seen === 0) noteCompressed(path, window, skipped);
      for (const { at, string, encoding } of searchWindow(window, seen, needles)) {
        console.log(`${path}: ${string} (${encoding}) at ${windowStart + at}`);
        hits++;
      }
      const tail = Math.min(overlap, window.length);
      windowStart += window.length - tail;
      buffer.copy(buffer, 0, window.length - tail, window.length);
      seen = tail;
    }
  } finally {
    closeSync(fd);
  }
}

function noteCompressed(path, head, skipped) {
  const has = (magic, at) => head.subarray(at, at + magic.length).equals(magic);
  if (has(MAM, 0)) skipped.mam++;
  const found = UNSEARCHABLE.find(([, magic, at]) => has(magic, at));
  if (found) {
    console.error(`${path}: the content of this ${found[0]} is compressed and was not searched`);
    skipped.blocking++;
  }
}

/** Report each forbidden string in the last component of `path`. */
function checkName(path, names) {
  const name = basename(path).toLowerCase();
  const found = names.filter((string) => name.includes(string.toLowerCase()));
  for (const string of found) console.log(`${path}: ${string} (name)`);
  return found.length;
}

/** Every entry under `dir`, each directory before its content. */
function* walk(dir) {
  const entries = readdirSync(dir, { withFileTypes: true });
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const path = join(dir, entry.name);
    yield { path, entry };
    if (entry.isDirectory()) yield* walk(path);
  }
}

try {
  const { dir, forbidFile } = parseArgs(process.argv.slice(2));
  const forbidden = readForbidden(forbidFile);
  const needles = buildNeedles(forbidden);
  const names = forbidden.flatMap(spellings);
  const skipped = { blocking: 0, mam: 0 };
  let hits = 0;
  for (const { path, entry } of walk(dir)) {
    hits += checkName(path, names);
    if (entry.isFile()) {
      hits += scanFile(path, needles, skipped);
    } else if (!entry.isDirectory()) {
      console.error(`${path}: a link or special file, not searched`);
      skipped.blocking++;
    }
  }
  if (skipped.mam > 0) {
    console.error(`warning: ${skipped.mam} Windows-compressed files (MAM), such as prefetch, were not searched`);
  }
  process.exitCode = hits > 0 ? 1 : skipped.blocking > 0 ? 2 : 0;
} catch (error) {
  console.error(error instanceof UsageError ? error.message : `scan failed: ${error.message}`);
  process.exitCode = 2;
}
