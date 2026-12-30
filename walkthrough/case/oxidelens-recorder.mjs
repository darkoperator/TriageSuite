#!/usr/bin/env node
// Stands in for `oxidelens` while an agent works: logs each call to
// $OXL_RECORD_FILE as one JSON line, {"argv":[...],"actor":"agent:claude",
// "at":"<UTC>"}, then runs the real oxidelens and exits with its code. `actor`
// is OXIDELENS_ACTOR, or null when it is not set.
//
// From Git Bash start this file itself. The .cmd beside it is for cmd.exe: Git
// Bash cannot start a .cmd whose path has a space with an argument that has
// quotes, and PowerShell drops the quotes inside an argument to a .cmd.
import { spawnSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { OXIDELENS_BIN } from "./oxidelens.mjs";

const log = process.env.OXL_RECORD_FILE;
if (!log) {
  console.error("oxidelens-recorder: OXL_RECORD_FILE is not set");
  process.exit(2);
}
const argv = process.argv.slice(2);
const record = { argv, actor: process.env.OXIDELENS_ACTOR ?? null, at: new Date().toISOString() };
appendFileSync(log, `${JSON.stringify(record)}\n`);

const child = spawnSync(OXIDELENS_BIN, argv, { stdio: "inherit" });
if (child.error) {
  console.error(`oxidelens-recorder: ${child.error.message}`);
  process.exit(127);
}
process.exit(child.status ?? 1);
