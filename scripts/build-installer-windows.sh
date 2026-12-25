#!/usr/bin/env bash
# Build the Windows installer: OxideLens, the command-line tools, their docs
# and the licences in one setup.exe. Run from anywhere; resolves the repo root
# itself.
#
# Usage:
#   scripts/build-installer-windows.sh
#
# Writes dist/TriageSuite-<version>-windows-x64-setup.exe and its .sha256.
#
# Requires: Windows with Git Bash, Rust's MSVC toolchain, node with npm, and
# cargo-about (cargo install cargo-about --locked --features cli). The first
# build downloads NSIS, through Tauri.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/release-binaries.sh
source "$REPO_ROOT/scripts/release-binaries.sh"

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 0 ]] || die "usage: build-installer-windows.sh"

# --- Preflight. ---
case "$(uname -s)" in
  MINGW* | MSYS*) ;;
  *) die "the Windows installer is built on Windows, in Git Bash" ;;
esac
command -v cargo >/dev/null 2>&1 || die "cargo not found"
command -v npm >/dev/null 2>&1 || die "npm not found"
[[ "$(rustc -vV)" == *"host: x86_64-pc-windows-msvc"* ]] \
  || die "the active Rust toolchain is not x86_64-pc-windows-msvc"
cargo about --version >/dev/null 2>&1 \
  || die "cargo about is missing: cargo install cargo-about --locked --features cli"

# --- One version. ---
workspace_version() {
  awk '/^\[workspace.package\]/{f=1} f&&/^version[[:space:]]*=/{gsub(/[" ]/,"",$3); print $3; exit}' "$1"
}
VERSION="$(workspace_version Cargo.toml)"
[[ -n "$VERSION" ]] || die "could not read workspace version from Cargo.toml"
OXL_VERSION="$(workspace_version oxidelens/Cargo.toml)"
[[ "$OXL_VERSION" == "$VERSION" ]] \
  || die "Cargo.toml has version $VERSION, oxidelens/Cargo.toml has $OXL_VERSION"
echo "==> TriageSuite v$VERSION"

WORK="$REPO_ROOT/target/installer/windows"
STAGE="$WORK/stage"
DIST="$REPO_ROOT/dist"

# The C runtime is linked in, so that the binaries run on a machine without the
# Visual C++ redistributable.
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"

echo "==> building the command-line binaries"
PKG_ARGS=(); for p in "${SUITE_PACKAGES[@]}"; do PKG_ARGS+=(-p "$p"); done
cargo build --release --locked --target-dir target "${PKG_ARGS[@]}"
cargo build --release --locked --manifest-path oxidelens/Cargo.toml \
  --target-dir oxidelens/target -p "$OXL_PACKAGE"

# The notices read the installed npm packages.
echo "==> installing the front end's packages"
npm --prefix oxidelens/app ci

echo "==> writing the third-party notices"
rm -rf "$REPO_ROOT/target/installer/windows/stage"
mkdir -p "$STAGE/bin"
bash scripts/third-party-notices.sh "$STAGE/THIRD-PARTY-NOTICES.txt"
{ cat LICENSE; echo; cat "$STAGE/THIRD-PARTY-NOTICES.txt"; } > "$WORK/licence-page.txt"

echo "==> staging"
for bin in "${SUITE_BINARIES[@]}"; do
  cp "target/release/$bin.exe" "$STAGE/bin/"
done
cp "oxidelens/target/release/$OXL_BINARY.exe" "$STAGE/bin/"
for doc in "${RELEASE_DOCS[@]}"; do
  if [[ -d "$doc" ]]; then
    mkdir -p "$STAGE/$(dirname "$doc")"
    cp -r "$doc" "$STAGE/$doc"
  else
    cp "$doc" "$STAGE/"
  fi
done

# The staging folder is given here and not in tauri.windows.conf.json, which
# every build of oxl-app on Windows reads: without the folder they would fail.
#
# The app has a target folder of its own: Tauri renames it to OxideLens.exe,
# which in oxidelens/target/release is the name of the command line too.
echo "==> building OxideLens and the installer"
TAURI_TARGET="$WORK/tauri-target"
BUNDLE="$TAURI_TARGET/release/bundle/nsis"
rm -rf "$REPO_ROOT/target/installer/windows/tauri-target/release/bundle/nsis"
(
  cd oxidelens/crates/oxl-app
  CARGO_TARGET_DIR="$(cygpath -m "$TAURI_TARGET")" \
    npm --prefix "$REPO_ROOT/oxidelens/app" exec -- tauri build \
    --config '{"bundle":{"resources":{"../../../target/installer/windows/stage/":""}}}' \
    -- --locked
)

BUILT="$BUNDLE/TriageSuite_${VERSION}_x64-setup.exe"
[[ -f "$BUILT" ]] || die "Tauri did not write $BUILT"
NAME="TriageSuite-$VERSION-windows-x64-setup.exe"
mkdir -p "$DIST"
cp "$BUILT" "$DIST/$NAME"
# Not sha256sum's own line: on Windows it has a * before the name.
printf '%s  %s\n' "$(sha256sum < "$DIST/$NAME" | cut -d' ' -f1)" "$NAME" > "$DIST/$NAME.sha256"

echo "==> done: dist/$NAME ($(du -h "$DIST/$NAME" | cut -f1)) and its .sha256"
