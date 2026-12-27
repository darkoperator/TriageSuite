#!/usr/bin/env node
// Run a command and record what it prints as an asciicast v2 file.
//
//   node record.mjs <out.cast> -- <cmd...>
//
// The command's output goes through a pipe and is shown as it comes. FORCE_COLOR
// and CLICOLOR_FORCE ask it for colours; a program that looks only at whether it
// writes to a terminal prints none. Exits with the command's exit code.
import { spawn } from "node:child_process";
import { closeSync, openSync, writeSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";

const [castPath, separator, command, ...args] = process.argv.slice(2);
if (!castPath || separator !== "--" || !command) {
  console.error("usage: node record.mjs <out.cast> -- <cmd...>");
  process.exit(2);
}

const cast = openSync(castPath, "w");
const line = (value) => writeSync(cast, `${JSON.stringify(value)}\n`);
line({ version: 2, width: 120, height: 30 });

const start = process.hrtime.bigint();
let last = 0;
function output(text) {
  if (!text) return;
  // Microseconds, and always later than the event before.
  last = Math.max(last + 1, Number((process.hrtime.bigint() - start) / 1000n));
  // A terminal gets a carriage return with each line feed; a pipe does not.
  line([last / 1e6, "o", text.replace(/\r?\n/g, "\r\n")]);
}

const child = spawn(command, args, {
  env: { ...process.env, FORCE_COLOR: "1", CLICOLOR_FORCE: "1" },
  stdio: ["inherit", "pipe", "pipe"],
});
for (const name of ["stdout", "stderr"]) {
  // A chunk can end inside a character.
  const decoder = new StringDecoder("utf8");
  child[name].on("data", (chunk) => {
    process[name].write(chunk);
    output(decoder.write(chunk));
  });
  child[name].on("end", () => output(decoder.end()));
}
child.on("error", (error) => {
  console.error(`record: ${error.message}`);
  process.exit(127);
});
child.on("close", (code) => {
  closeSync(cast);
  process.exitCode = code ?? 1;
});
