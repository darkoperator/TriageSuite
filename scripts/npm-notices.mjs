// Prints the licence of every npm package bundled into a front end: the
// production packages of its package-lock.json, as installed by `npm ci`.
// Exits non-zero, naming each package and its licence, when one is not in
// ACCEPTED.
//
// Usage:
//   node scripts/npm-notices.mjs <app-dir>
//   node scripts/npm-notices.mjs --self-test   # the expression check
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

// The `accepted` list of about.toml.
const ACCEPTED = new Set([
  "MIT",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Zlib",
  "Unicode-3.0",
  "Unicode-DFS-2016",
  "MPL-2.0",
  "CC0-1.0",
  "BSL-1.0",
  "0BSD",
  "Unlicense",
  "CDLA-Permissive-2.0",
]);

// The bundled fonts. The SIL Open Font License allows shipping a font inside
// software with its notice, which is printed here. Accepted for these two only.
const OFL_FONTS = new Set([
  "@fontsource-variable/inter",
  "@fontsource-variable/jetbrains-mono",
]);

// SPDX idstrings: a licence may end in "+" or be a LicenseRef; an exception
// is a plain idstring.
const LICENCE_ID = /^([A-Za-z0-9.-]+\+?|(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+)$/;
const EXCEPTION_ID = /^[A-Za-z0-9.-]+$/;

// Whether an SPDX expression can be satisfied from ACCEPTED: one side of an
// OR, both sides of an AND. An expression that does not parse is rejected, also
// when one side of it would be accepted.
function accepted(expression) {
  const tokens = expression.match(/\(|\)|[^\s()]+/g) ?? [];
  let at = 0;
  let valid = true;
  // A licence or exception name: an idstring, not missing or an operator.
  function name(syntax) {
    const token = tokens[at++] ?? "";
    if (["AND", "OR", "WITH"].includes(token) || !syntax.test(token)) valid = false;
    return token;
  }
  function either() {
    let ok = both();
    while (tokens[at] === "OR") {
      at++;
      ok = both() || ok;
    }
    return ok;
  }
  function both() {
    let ok = one();
    while (tokens[at] === "AND") {
      at++;
      ok = one() && ok;
    }
    return ok;
  }
  function one() {
    if (tokens[at] === "(") {
      at++;
      const ok = either();
      if (tokens[at++] !== ")") valid = false;
      return ok;
    }
    let id = name(LICENCE_ID);
    if (tokens[at] === "WITH") {
      at++;
      id += ` WITH ${name(EXCEPTION_ID)}`;
    }
    return ACCEPTED.has(id);
  }
  const ok = either();
  return valid && at === tokens.length && ok;
}

function selfTest() {
  const cases = [
    ["MIT OR GPL-3.0", true],
    ["(MIT AND ISC) OR Apache-2.0", true],
    ["Apache-2.0 WITH LLVM-exception", true],
    ["MIT AND GPL-3.0", false],
    ["MIT OR )", false],
    ["MIT AND", false],
    ["(MIT", false],
    ["MIT OR OR ISC", false],
    ["MIT OR GPL-3.0 WITH", false],
    ["", false],
    ["MIT OR @", false],
    ["MIT OR []", false],
    ["MIT OR GPL-3.0 WITH @", false],
    ["MIT OR GPL-2.0+", true],
    ["MIT OR DocumentRef-a:LicenseRef-b", true],
  ];
  const wrong = cases.filter(([expression, want]) => accepted(expression) !== want);
  for (const [expression, want] of wrong) {
    console.error(`npm-notices: self-test: "${expression}" should be ${want ? "accepted" : "rejected"}`);
  }
  if (wrong.length) process.exit(1);
  console.log("npm-notices: self-test passed");
}

if (process.argv[2] === "--self-test") {
  selfTest();
  process.exit(0);
}

const appDir = process.argv[2];
if (!appDir) {
  console.error("usage: node npm-notices.mjs <app-dir> | --self-test");
  process.exit(2);
}

const lock = JSON.parse(readFileSync(join(appDir, "package-lock.json"), "utf8"));
const sections = [];
const problems = [];

for (const [path, entry] of Object.entries(lock.packages).sort()) {
  // "" is the app itself.
  if (path === "" || entry.dev) continue;
  const dir = join(appDir, path);
  if (!existsSync(join(dir, "package.json"))) {
    // An optional package for another platform is not installed or bundled.
    if (entry.optional) continue;
    problems.push(`${path}: not installed (run npm ci in ${appDir})`);
    continue;
  }
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const id = `${pkg.name} ${pkg.version}`;
  const licence = typeof pkg.license === "string" ? pkg.license : undefined;
  const font = licence === "OFL-1.1" && OFL_FONTS.has(pkg.name);
  if (!licence || !(font || accepted(licence))) {
    problems.push(`${id}: licence ${licence ?? "not declared"} is not accepted`);
    continue;
  }
  const texts = readdirSync(dir)
    .filter((name) => /^(licen[cs]e|copying|notice)/i.test(name))
    .sort()
    .map((name) => readFileSync(join(dir, name), "utf8").trim());
  sections.push([
    "-".repeat(80),
    `${id} (${licence})`,
    "",
    ...(texts.length ? texts : ["The package ships no licence file."]),
    "",
  ].join("\n"));
}

if (problems.length) {
  for (const problem of problems) console.error(`npm-notices: ${problem}`);
  process.exit(1);
}
process.stdout.write(`${sections.join("\n")}\n`);
