#!/usr/bin/env bash
# Build the macOS installer: OxideLens, the command-line tools, their docs and
# the licences in one package, signed, notarized and stapled. Run from
# anywhere; resolves the repo root itself.
#
# Usage:
#   scripts/build-installer-macos.sh             # signed and notarized
#   scripts/build-installer-macos.sh --unsigned  # to try it out, on this Mac
#
# Writes dist/TriageSuite-<version>-macos-arm64.pkg (with -unsigned before .pkg
# when it is not signed) and its .sha256.
#
# A signed build reads, and never writes down:
#   TRIAGE_SIGN_APP_IDENTITY        "Developer ID Application: ..."
#   TRIAGE_SIGN_INSTALLER_IDENTITY  "Developer ID Installer: ..."
#   TRIAGE_NOTARY_PROFILE           a profile that notarytool store-credentials
#                                   saved in the keychain
#
# Requires: macOS with Xcode's command line tools, rustup, node with npm, and
# cargo-about (cargo install cargo-about --locked --features cli).
#
# macOS runs this with bash 3.2.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# A Homebrew Rust earlier on PATH does not see rustup's targets.
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
[[ -d "$CARGO_BIN" ]] && PATH="$CARGO_BIN:$PATH"

# shellcheck source=scripts/release-binaries.sh
source "$REPO_ROOT/scripts/release-binaries.sh"

die() { echo "error: $*" >&2; exit 1; }

SIGNED=1
if [[ $# -eq 1 && "$1" == "--unsigned" ]]; then
  SIGNED=0
elif [[ $# -ne 0 ]]; then
  die "usage: build-installer-macos.sh [--unsigned]"
fi

# --- Preflight. ---
[[ "$(uname -s)" == Darwin ]] || die "the macOS installer is built on macOS"
if [[ $SIGNED -eq 1 ]]; then
  missing=""
  for name in TRIAGE_SIGN_APP_IDENTITY TRIAGE_SIGN_INSTALLER_IDENTITY TRIAGE_NOTARY_PROFILE; do
    [[ -n "${!name:-}" ]] || missing="$missing $name"
  done
  [[ -z "$missing" ]] || die "not set:$missing (or build with --unsigned)"
  xcrun --find notarytool >/dev/null 2>&1 || die "notarytool not found: install Xcode 13 or later"
fi
command -v rustup >/dev/null 2>&1 || die "rustup not found"
command -v npm >/dev/null 2>&1 || die "npm not found"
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
grep -qF "<title>TriageSuite $VERSION</title>" installer/macos/distribution.xml \
  || die "the title in installer/macos/distribution.xml is not TriageSuite $VERSION"
echo "==> TriageSuite v$VERSION"

TARGET=aarch64-apple-darwin
WORK="$REPO_ROOT/target/installer/macos"
APP_ROOT="$WORK/stage/app"
CLI_ROOT="$WORK/stage/cli"
SUITE="$CLI_ROOT/usr/local/triagesuite"
SCRIPTS="$WORK/stage/scripts"
RESOURCES="$WORK/stage/resources"
PACKAGES="$WORK/stage/packages"
DIST="$REPO_ROOT/dist"

# The files are installed with the permissions they have here.
umask 022

# The first macOS for Apple silicon. Without this, C and C++ code is built for
# the macOS of the machine that builds it. tauri.macos.conf.json and
# distribution.xml say the same.
export MACOSX_DEPLOYMENT_TARGET=11.0

echo "==> building the command-line binaries"
rustup target add "$TARGET"
PKG_ARGS=(); for p in "${SUITE_PACKAGES[@]}"; do PKG_ARGS+=(-p "$p"); done
cargo build --release --locked --target "$TARGET" --target-dir target "${PKG_ARGS[@]}"
cargo build --release --locked --target "$TARGET" --manifest-path oxidelens/Cargo.toml \
  --target-dir oxidelens/target -p "$OXL_PACKAGE"

# The notices read the installed npm packages.
echo "==> installing the front end's packages"
npm --prefix oxidelens/app ci

echo "==> writing the third-party notices"
rm -rf "$REPO_ROOT/target/installer/macos/stage"
mkdir -p "$APP_ROOT" "$SUITE/bin" "$SCRIPTS" "$RESOURCES" "$PACKAGES"
bash scripts/third-party-notices.sh "$SUITE/THIRD-PARTY-NOTICES.txt"
{ cat LICENSE; echo; cat "$SUITE/THIRD-PARTY-NOTICES.txt"; } > "$RESOURCES/licence.txt"

# The app has a target folder of its own: Tauri renames it to OxideLens, which
# in oxidelens/target is the name of the command line too, since macOS ignores
# case in file names.
#
# Tauri signs with APPLE_SIGNING_IDENTITY. Its other variables would bring in
# another certificate, or notarize the app by itself, so they are left out.
echo "==> building OxideLens"
TAURI_TARGET="$WORK/tauri-target"
(
  unset APPLE_SIGNING_IDENTITY APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD \
    APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID \
    APPLE_API_KEY APPLE_API_ISSUER APPLE_API_KEY_PATH
  if [[ $SIGNED -eq 1 ]]; then
    export APPLE_SIGNING_IDENTITY="$TRIAGE_SIGN_APP_IDENTITY"
  fi
  cd oxidelens/crates/oxl-app
  CARGO_TARGET_DIR="$TAURI_TARGET" \
    npm --prefix "$REPO_ROOT/oxidelens/app" exec -- tauri build --target "$TARGET" -- --locked
)
APP="$TAURI_TARGET/$TARGET/release/bundle/macos/OxideLens.app"
[[ -d "$APP" ]] || die "Tauri did not write $APP"

# Signed as copies, so that cargo's own output stays as cargo wrote it.
for bin in "${SUITE_BINARIES[@]}"; do
  cp "target/$TARGET/release/$bin" "$SUITE/bin/"
done
cp "oxidelens/target/$TARGET/release/$OXL_BINARY" "$SUITE/bin/"
if [[ $SIGNED -eq 1 ]]; then
  echo "==> signing the command-line binaries"
  for bin in "${SUITE_BINARIES[@]}" "$OXL_BINARY"; do
    codesign --force --options runtime --timestamp --sign "$TRIAGE_SIGN_APP_IDENTITY" \
      "$SUITE/bin/$bin"
  done
fi

echo "==> staging"
ditto "$APP" "$APP_ROOT/OxideLens.app"
for doc in "${RELEASE_DOCS[@]}"; do
  if [[ -d "$doc" ]]; then
    mkdir -p "$SUITE/$(dirname "$doc")"
    cp -R "$doc" "$SUITE/$doc"
  else
    cp "$doc" "$SUITE/"
  fi
done
install -m 755 installer/macos/uninstall.sh "$SUITE/uninstall.sh"
# /etc is a link to private/etc, and a package is to install into the folder.
mkdir -p "$CLI_ROOT/private/etc/paths.d"
install -m 644 installer/macos/triagesuite.paths "$CLI_ROOT/private/etc/paths.d/triagesuite"
install -m 755 installer/macos/postinstall "$SCRIPTS/postinstall"
cp installer/macos/welcome.html "$RESOURCES/"

echo "==> packaging"
# By default the Installer puts an app where it finds another copy of it, such
# as the one in this build's target folder, instead of in /Applications. It
# also leaves a newer app in place, which would then not match the tools.
pkgbuild --analyze --root "$APP_ROOT" "$WORK/stage/components.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$WORK/stage/components.plist"
plutil -replace 0.BundleIsVersionChecked -bool false "$WORK/stage/components.plist"
pkgbuild --root "$APP_ROOT" --component-plist "$WORK/stage/components.plist" \
  --install-location /Applications \
  --identifier dev.triagesuite.oxidelens --version "$VERSION" "$PACKAGES/oxidelens.pkg"
pkgbuild --root "$CLI_ROOT" --scripts "$SCRIPTS" --install-location / \
  --identifier dev.triagesuite.cli --version "$VERSION" "$PACKAGES/cli.pkg"

PRODUCT_ARGS=(--distribution installer/macos/distribution.xml --resources "$RESOURCES"
  --package-path "$PACKAGES")
if [[ $SIGNED -eq 1 ]]; then
  NAME="TriageSuite-$VERSION-macos-arm64.pkg"
  PRODUCT_ARGS+=(--sign "$TRIAGE_SIGN_INSTALLER_IDENTITY")
else
  NAME="TriageSuite-$VERSION-macos-arm64-unsigned.pkg"
fi
BUILT="$WORK/stage/$NAME"
productbuild "${PRODUCT_ARGS[@]}" "$BUILT"

if [[ $SIGNED -eq 1 ]]; then
  echo "==> notarizing"
  xcrun notarytool submit "$BUILT" --keychain-profile "$TRIAGE_NOTARY_PROFILE" --wait \
    || die "notarizing failed. For Apple's reasons: xcrun notarytool log <id> --keychain-profile <profile>"
  # Fails for a package that Apple did not accept.
  xcrun stapler staple "$BUILT" \
    || die "no ticket to staple. For Apple's reasons: xcrun notarytool log <id> --keychain-profile <profile>"
fi

mkdir -p "$DIST"
cp "$BUILT" "$DIST/$NAME"
( cd "$DIST" && shasum -a 256 "$NAME" > "$NAME.sha256" )

echo "==> done: dist/$NAME ($(du -h "$DIST/$NAME" | cut -f1)) and its .sha256"
