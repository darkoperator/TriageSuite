#!/bin/bash
# Remove what the TriageSuite package installed. The analyst's own data stays.
#
# Usage:
#   sudo /usr/local/triagesuite/uninstall.sh
set -u

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run this as root: sudo /usr/local/triagesuite/uninstall.sh" >&2
  exit 1
fi

failed=0

remove() {
  if [[ ! -e "$1" && ! -L "$1" ]]; then
    echo "not there: $1"
  elif rm -rf -- "$1"; then
    echo "removed: $1"
  else
    echo "error: not removed: $1" >&2
    failed=1
  fi
}

forget() {
  if ! pkgutil --pkg-info "$1" >/dev/null 2>&1; then
    echo "no receipt: $1"
  elif pkgutil --forget "$1" >/dev/null; then
    echo "removed the receipt: $1"
  else
    echo "error: receipt not removed: $1" >&2
    failed=1
  fi
}

remove /Applications/OxideLens.app
remove /etc/paths.d/triagesuite
remove /usr/local/triagesuite
forget dev.triagesuite.oxidelens
forget dev.triagesuite.cli

cat <<'KEPT'

Kept, for each user:
  ~/Library/Application Support/TriageSuite                (Hayabusa and Takajo)
  ~/Library/Application Support/dev.triagesuite.oxidelens  (OxideLens settings)
  ~/Library/Application Support/OxideLens                  (OxideLens's link to its command line)
Cases and outputs stay where you put them.
KEPT

exit "$failed"
