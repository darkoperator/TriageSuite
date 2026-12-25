#!/usr/bin/env bash
# Write the third-party notices the installers ship: the Rust crates of both
# workspaces, the npm packages bundled into OxideLens's front end, the Sigma
# rules' notice and the vendored code's licences.
#
# Usage:
#   scripts/third-party-notices.sh <OUT_FILE>
#   scripts/third-party-notices.sh --self-test   # rejected licences must fail
#
# Fails on any dependency whose licence is not accepted (about.toml,
# scripts/npm-notices.mjs). ABOUT_CONFIG overrides the path of about.toml.
#
# Requires: cargo-about, node, and `npm ci` done in oxidelens/app.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 1 ]] || die "usage: third-party-notices.sh <OUT_FILE> | --self-test"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

if [[ "$1" == "--self-test" ]]; then
  node "$REPO_ROOT/scripts/npm-notices.mjs" --self-test
  grep -v '^ *"MIT",' "$REPO_ROOT/about.toml" > "$work/about.toml"
  if ABOUT_CONFIG="$work/about.toml" bash "${BASH_SOURCE[0]}" "$work/out.txt" \
      > "$work/log" 2>&1; then
    die "self-test: MIT was dropped from the accepted list and the script passed"
  fi
  # It has to fail for that reason, not for any other.
  grep -q 'failed to satisfy license requirements' "$work/log" \
    || { cat "$work/log" >&2; die "self-test: failed, but not on the dropped licence"; }
  echo "self-test passed"
  exit 0
fi

case "$1" in
  /* | [A-Za-z]:*) out="$1" ;;
  *) out="$PWD/$1" ;;
esac
config="${ABOUT_CONFIG:-$REPO_ROOT/about.toml}"
[[ -f "$config" ]] || die "no such config: $config"
config="$(cd "$(dirname "$config")" && pwd)/$(basename "$config")"
cd "$REPO_ROOT"

cargo about --version >/dev/null 2>&1 \
  || die "cargo about is missing: cargo install cargo-about --locked --features cli"
command -v node >/dev/null 2>&1 || die "node not found"

heading() {
  printf '\n%s\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1" "$(printf '=%.0s' {1..80})"
}

# Writes the config for one workspace to $work/config.toml.
#
# ese_parser_lib's clarification is dropped for a workspace without that crate,
# where cargo about would warn about it. Where the crate is present: cargo about
# checksums a clarified file byte for byte, and cargo checks a git dependency
# out with CRLF line endings where Git is set to convert them. about.toml pins
# the licence as LF text, so when the checkout is that same text with CRLF, the
# checkout's checksum goes in. Any other difference leaves the clarification to
# fail.
workspace_config() {
  cargo metadata --format-version 1 --locked --manifest-path "$1" > "$work/metadata.json"
  node -e '
    const fs = require("fs");
    const path = require("path");
    const [metadata, config, out] = process.argv.slice(1);
    const sha = (text) => require("crypto").createHash("sha256").update(text).digest("hex");
    const { packages } = JSON.parse(fs.readFileSync(metadata, "utf8"));
    const crate = packages.find((p) => p.name === "ese_parser_lib");
    let text = fs.readFileSync(config, "utf8");
    if (crate) {
      const licence = path.join(path.dirname(crate.manifest_path), "..", "LICENSE.txt");
      const raw = fs.readFileSync(licence, "utf8");
      text = text.replace(sha(raw.replace(/\r\n/g, "\n")), sha(raw));
    } else {
      const tables = text.split(/^(?=\[)/m);
      text = tables.filter((t) => !/^\[+ese_parser_lib\./.test(t)).join("");
    }
    fs.writeFileSync(out, text);
  ' "$work/metadata.json" "$config" "$work/config.toml"
}

# cargo about exits 0 for a crate that declares no licence: it warns, and files
# the crate under whatever licence text it happens to find inside it. So the
# JSON report is checked for those.
rust_section() {
  local manifest="$1"
  workspace_config "$manifest"
  local args=(generate --workspace --locked --fail -c "$work/config.toml" -m "$manifest")
  cargo about "${args[@]}" --format json -o "$work/about.json"
  node -e '
    const { crates } = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const unknown = crates.filter((c) => c.license === "Unknown");
    for (const { package: p } of unknown)
      console.error(`error: ${p.name} ${p.version}: licence unknown, none declared`);
    process.exit(unknown.length ? 1 : 0);
  ' "$work/about.json"
  cargo about "${args[@]}" -o "$work/about.txt" about.hbs
  cat "$work/about.txt"
}

{
  echo "TriageSuite third-party notices"
  heading "Rust crates: TriageSuite"
  rust_section Cargo.toml
  heading "Rust crates: OxideLens"
  rust_section oxidelens/Cargo.toml
  heading "npm packages: OxideLens front end"
  node scripts/npm-notices.mjs oxidelens/app
  heading "Sigma rules: crates/triage-sigma/NOTICE"
  cat crates/triage-sigma/NOTICE
  heading "Vendored code: vendor/"
  while IFS= read -r file; do
    printf '%s\n%s\n\n' "$(printf -- '-%.0s' {1..80})" "$file"
    cat "$file"
    echo
  done < <(find vendor -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) | LC_ALL=C sort)
} > "$work/notices.txt"

mkdir -p "$(dirname "$out")"
cp "$work/notices.txt" "$out"
echo "wrote $out"
