#!/usr/bin/env node
// Apply the steps of a steps file to a freshly loaded case, in order.
//
//   node apply-steps.mjs <steps.json> --check [--until <step id>]
//   node apply-steps.mjs <steps.json> <case> [--until <step id>]
//
// --check only reads the steps file. --until stops after the named step.
// Exit codes: 0 done; 1 a step failed or left a row undone; 2 usage error or a
// bad steps file; 4 the case's row ids do not stand for the evidence
// the steps were written for.
//
// It starts oxidelens itself, not through a shell: Git Bash would rewrite an
// argument such as /uploads/help.aspx into a Windows path.
import { readFileSync } from "node:fs";
import { fingerprint } from "./fingerprint.mjs";
import { oxidelens } from "./oxidelens.mjs";

function fail(code, message) {
  console.error(`apply-steps: ${message}`);
  process.exit(code);
}

function parseArgs(args) {
  const [stepsPath, target, ...rest] = args;
  const until = rest[1];
  const bad = !stepsPath || !target || (rest.length !== 0 && (rest.length !== 2 || rest[0] !== "--until"));
  if (bad) fail(2, "usage: node apply-steps.mjs <steps.json> (--check | <case>) [--until <step id>]");
  return { stepsPath, casePath: target === "--check" ? undefined : target, until };
}

/** What is wrong with a session, or undefined. */
function problem(session) {
  if (session === null || typeof session !== "object") return "not a JSON object";
  if (typeof session.fingerprint !== "string" || !/^[0-9a-f]{64}$/.test(session.fingerprint)) {
    return '"fingerprint" is not a SHA-256 in lower-case hex';
  }
  if (!Array.isArray(session.steps)) return '"steps" is not an array';
  const ids = new Set();
  for (const [index, step] of session.steps.entries()) {
    const id = step?.id;
    if (typeof id !== "string" || id === "") return `step ${index + 1} has no "id"`;
    if (ids.has(id)) return `step id ${id} is used twice`;
    ids.add(id);
    // As OxideLens takes an agent's name.
    if (typeof step.as !== "string" || !/^(analyst|agent:[A-Za-z0-9._-]{1,64})$/.test(step.as)) {
      return `step ${id}: "as" is not "analyst" or "agent:<name>"`;
    }
    const { argv } = step;
    if (!Array.isArray(argv) || argv.length === 0 || !argv.every((arg) => typeof arg === "string" && arg !== "")) {
      return `step ${id}: "argv" is not an array of one or more non-empty strings`;
    }
  }
}

function readSession(stepsPath, until) {
  let session;
  try {
    session = JSON.parse(readFileSync(stepsPath, "utf8"));
  } catch (error) {
    fail(2, `cannot read ${stepsPath}: ${error.message}`);
  }
  const wrong = problem(session);
  if (wrong) fail(2, `${stepsPath}: ${wrong}`);
  if (until !== undefined && !session.steps.some((step) => step.id === until)) fail(2, `no step ${until} in ${stepsPath}`);
  return session;
}

const { stepsPath, casePath, until } = parseArgs(process.argv.slice(2));
const session = readSession(stepsPath, until);
if (casePath) {
  const actual = fingerprint(casePath);
  if (actual !== session.fingerprint) {
    fail(4, `the rows of ${casePath} are not those the steps were written for: ` +
      `the case's fingerprint is ${actual}, the steps' is ${session.fingerprint}`);
  }
  for (const step of session.steps) {
    const actor = step.as === "analyst" ? "analyst:analyst" : step.as;
    let reply;
    try {
      reply = oxidelens(casePath, actor, step.argv);
    } catch (error) {
      fail(1, `step ${step.id}: ${error.message}`);
    }
    // A command on several rows exits 0 even when some were not done.
    if (reply.data.not_done) fail(1, `step ${step.id}: ${JSON.stringify(reply.data)}`);
    console.log(`applied ${step.id}`);
    if (step.id === until) break;
  }
}
