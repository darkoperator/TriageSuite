#!/usr/bin/env node
// Print a SHA-256 over the evidence of a case and its row ids: for every
// relation its name, row count, lowest and highest row id, and a digest of its
// rows, ids included, in the order of their ids. Recorded steps name rows by id,
// so they fit only a case whose ids stand for the same evidence. Marks, entries
// and other work on the case do not change it.
//
//   node fingerprint.mjs <case>
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { oxidelens, unwrap } from "./oxidelens.mjs";

/** Columns that differ between two builds of the same capture, in any relation. */
const LEFT_OUT = [
  // New in every run, and OxideLens's own hash of the row, which may cover it.
  "_triage_run_id",
  "_ox_hash",
  // Paths under the work folder.
  "_triage_output_file",
  "SourceFile",
  "SourceFilename",
  "HivePath",
  // The times of the extracted copy, not of the file on the host.
  "SourceCreated",
  "SourceModified",
  "SourceAccessed",
  "SourceCreated__text",
  "SourceModified__text",
  "SourceAccessed__text",
];

function query(casePath, sql) {
  const reply = oxidelens(casePath, "analyst:analyst", ["query", sql, "--limit", "1000", "--timeout", "120"]);
  if (reply.truncated) throw new Error("the case has more than 1,000 relations");
  return unwrap(reply.data.untrusted).rows;
}

const literal = (text) => `'${text.replaceAll("'", "''")}'`;

export function fingerprint(casePath) {
  const relations = query(casePath, "SELECT name FROM ox.relation ORDER BY name").flat();
  if (relations.length === 0) throw new Error(`no relations in ${casePath}`);
  const kept = `COLUMNS(lambda c: c NOT IN (${LEFT_OUT.map(literal).join(", ")}))`;
  const digests = relations.map(
    (name) =>
      `SELECT ${literal(name)} AS name, count(*) AS n, min(_ox_row) AS low, max(_ox_row) AS high, ` +
      `md5(string_agg(md5(to_json(r)::VARCHAR), '' ORDER BY _ox_row)) AS content ` +
      `FROM (SELECT ${kept} FROM "${name.replaceAll('"', '""')}") r`,
  );
  const rows = query(casePath, `${digests.join(" UNION ALL ")} ORDER BY name`);
  // Whether a count comes back as a number or a string must not matter.
  const text = rows.map((row) => JSON.stringify(row.map(String))).join("\n");
  return createHash("sha256").update(text).digest("hex");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) {
    console.error("usage: node fingerprint.mjs <case>");
    process.exit(2);
  }
  console.log(fingerprint(process.argv[2]));
}
