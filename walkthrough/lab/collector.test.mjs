import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const read = (name) => readFileSync(new URL(`collector/${name}`, import.meta.url), "utf8");
const config = JSON.parse(read("collector.json"));
const definitions = config.autoexec.artifact_definitions;
const defaults = Object.fromEntries(
  definitions.find(({ name }) => name === "Collector").parameters.map((p) => [p.name, p.default]),
);
const artifacts = JSON.parse(defaults.Artifacts);

test("artifacts.txt lists what the collector collects", () => {
  assert.deepEqual(read("artifacts.txt").split(/\r?\n/).filter(Boolean), artifacts);
});

test("collector lists the artifacts the story needs", () => {
  // KapeTriage takes every event log, Prefetch and Amcache; ServerTriage takes the IIS logs.
  assert.ok(artifacts.includes("Windows.KapeFiles.Targets"));
  const targets = JSON.parse(defaults.Parameters)["Windows.KapeFiles.Targets"];
  assert.equal(targets.KapeTriage, "Y");
  assert.equal(targets.ServerTriage, "Y");
});

test("collector takes nothing that holds the host's MAC address", () => {
  // The host reaches WEB01 over SSH, so WEB01's neighbour table names the host's adapter.
  // A memory image has that table in it.
  const unsafe = artifacts.filter((name) => /arp|neighbou?r|memory/i.test(name));
  assert.deepEqual(unsafe, []);
});

test("collector sends its output nowhere and encrypts nothing", () => {
  const settings = [...Object.values(JSON.parse(defaults.target_args)), ...Object.values(JSON.parse(defaults.encryption_args))];
  assert.deepEqual(settings.filter(Boolean), []);
  assert.equal(defaults.encryption_scheme, "None");
});
