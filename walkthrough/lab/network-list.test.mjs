import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("Test-Web01NetworkList.ps1", import.meta.url));
const NO_PWSH = spawnSync("pwsh", ["-v"]).error ? "pwsh is not installed" : false;

/** Run the check with PowerShell Direct replaced by the given gateway MACs. */
function check(t, forbid, gatewayMacs) {
  const root = mkdtempSync(join(tmpdir(), "network-list-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const forbidFile = join(root, "forbid.txt");
  const harness = join(root, "harness.ps1");
  writeFileSync(forbidFile, forbid);
  writeFileSync(
    harness,
    `param($Script, $ForbidFile)
$ErrorActionPreference = 'Stop'
function Invoke-Command { ${gatewayMacs.map((mac) => `'${mac}'`).join("; ")} }
$credential = [pscredential]::new('Administrator', [securestring]::new())
& $Script -ForbidFile $ForbidFile -Credential $credential
`,
  );
  const run = spawnSync("pwsh", ["-NoProfile", "-File", harness, SCRIPT, forbidFile], { encoding: "utf8" });
  return { status: run.status, output: run.stdout + run.stderr };
}

test("network list check fails on a host MAC, without printing it", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "HOSTPC\n00:00:5e:00:53:af\n", ["00-00-5E-00-53-01", "00-00-5E-00-53-AF"]);
  assert.equal(status, 1);
  assert.match(output, /host/);
  assert.doesNotMatch(output, /53.?AF/i);
});

test("network list check passes when no gateway is the host", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "00-00-5E-00-53-AF\n", ["00-00-5E-00-53-01"]);
  assert.equal(status, 0, output);
  assert.equal(check(t, "00-00-5E-00-53-AF\n", []).status, 0);
});

test("network list check refuses a forbid file without MAC addresses", { skip: NO_PWSH }, (t) => {
  const { status, output } = check(t, "HOSTPC\n", []);
  assert.equal(status, 1);
  assert.match(output, /no MAC address/);
});
