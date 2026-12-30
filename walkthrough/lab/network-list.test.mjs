import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("Test-Web01NetworkList.ps1", import.meta.url));
const NO_PWSH = spawnSync("pwsh", ["-v"]).error ? "pwsh is not installed" : false;

/** What `reg.exe query ... /s /v DefaultGatewayMac` prints for these MACs. */
function regOutput(macs) {
  const values = macs.map((mac) => `    DefaultGatewayMac    REG_BINARY    ${mac.replaceAll("-", "")}`);
  return [...values, `End of search: ${macs.length} match(es) found.`];
}

/** Run the check with ssh replaced by a function that prints the given lines. */
function check(t, forbid, sshOutput) {
  const root = mkdtempSync(join(tmpdir(), "network-list-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const forbidFile = join(root, "forbid.txt");
  const harness = join(root, "harness.ps1");
  writeFileSync(forbidFile, forbid);
  writeFileSync(
    harness,
    `param($Script, $ForbidFile)
$ErrorActionPreference = 'Stop'
function global:ssh { ${sshOutput.map((line) => `'${line}'`).join("; ")}; $global:LASTEXITCODE = 1 }
& $Script -ForbidFile $ForbidFile
`,
  );
  const run = spawnSync("pwsh", ["-NoProfile", "-File", harness, SCRIPT, forbidFile], { encoding: "utf8" });
  return { status: run.status, output: run.stdout + run.stderr };
}

test("network list check fails on a host MAC, without printing it", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "HOSTPC\n00:00:5e:00:53:af\n", regOutput(["00-00-5E-00-53-01", "00-00-5E-00-53-AF"]));
  assert.equal(status, 1);
  assert.match(output, /host/);
  assert.doesNotMatch(output, /53.?AF/i);
});

test("network list check passes when no gateway is the host", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "00-00-5E-00-53-AF\n", regOutput(["00-00-5E-00-53-01"]));
  assert.equal(status, 0, output);
  assert.equal(check(t, "00-00-5E-00-53-AF\n", regOutput([])).status, 0);
});

test("network list check refuses a forbid file without MAC addresses", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "HOSTPC\n", regOutput([]));
  assert.equal(status, 1);
  assert.match(output, /no MAC address/);
});

test("network list check fails when WEB01 did not answer", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "00-00-5E-00-53-AF\n", []);
  assert.equal(status, 1);
  assert.match(output, /Could not read/);
});
