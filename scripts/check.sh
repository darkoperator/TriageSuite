#!/usr/bin/env bash
# The full local gate: everything CI used to be asked to do, run where the
# evidence actually is.
#
# The compatibility fixtures under `test captures/` are the oracle for most of
# this suite -- they are what proves a decode table matches the tool it was
# ported from -- and they are far too large to check in or ship to a runner.
# A green GitHub job could therefore only ever mean "the tests that do not
# need evidence passed", which is the weaker half. So the gate is local, and
# it runs the capture-gated tests by default.
#
# Usage:
#   scripts/check.sh            # everything, including capture-gated tests
#   scripts/check.sh --no-captures   # skip those (a checkout without evidence)
#   scripts/check.sh --no-duckdb     # skip the DuckDB view assertions
#   scripts/check.sh --no-oxidelens  # skip the oxidelens/ workspace
#   scripts/check.sh --no-app        # skip the OxideLens front end (lint, test, build)
#   scripts/check.sh --fast     # fmt, clippy, allow and installer checks, no tests
set -uo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

captures=1
tests=1
duckdb=1
oxidelens=1
app=1
notices=1
for arg in "$@"; do
  case "$arg" in
    --no-captures) captures=0 ;;
    --no-duckdb) duckdb=0 ;;
    --no-oxidelens) oxidelens=0 ;;
    --no-app) app=0 ;;
    --fast) tests=0 ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$captures" -eq 1 ] && [ ! -d "test captures" ]; then
  echo "note: 'test captures/' is absent -- running as --no-captures."
  echo "      The capture-gated assertions will SKIP, so a green run here is"
  echo "      weaker than a green run in the development copy."
  captures=0
fi

if [ "$duckdb" -eq 1 ] && ! command -v duckdb >/dev/null 2>&1; then
  echo "note: duckdb is not on PATH -- running as --no-duckdb."
  echo "      The generated DuckDB views will NOT be proven to load."
  duckdb=0
fi

failed=()
step() {
  local name="$1"; shift
  echo
  echo "=== $name"
  if "$@"; then
    echo "--- $name: ok"
  else
    echo "--- $name: FAILED"
    failed+=("$name")
  fi
}

step "cargo fmt" cargo fmt --all -- --check
step "cargo clippy" cargo clippy --workspace --all-targets -- -D warnings
step "allow justifications" scripts/check-allow-justifications.sh
step "macOS postinstall" bash installer/macos/test-postinstall.sh

# What the installers may ship. It reads the packages of OxideLens's front end.
if ! cargo about --version >/dev/null 2>&1; then
  echo "note: cargo-about is not installed -- the third-party notices are NOT checked."
  echo "      cargo install cargo-about --locked --features cli"
  notices=0
elif ! command -v node >/dev/null 2>&1 || [ ! -d oxidelens/app/node_modules ]; then
  echo "note: node or oxidelens/app/node_modules is missing -- the third-party"
  echo "      notices are NOT checked."
  notices=0
else
  step "third-party notices" bash scripts/third-party-notices.sh --self-test
fi

if [ "$tests" -eq 1 ]; then
  test_env=()
  test_label="cargo test --workspace"
  if [ "$captures" -eq 1 ]; then
    test_label="$test_label (with captures)"
  else
    test_env+=(TRIAGE_ALLOW_COMPAT_SKIP=1)
    test_label="$test_label (captures skipped)"
  fi
  if [ "$duckdb" -eq 1 ]; then
    test_env+=(TRIAGE_REQUIRE_DUCKDB=1)
  fi
  # Tests must not find the tools installed for this user. They see to that
  # themselves (triage_testkit::suite); this is for one that forgets.
  mkdir -p target/no-tools
  test_env+=(TRIAGE_TOOLS_DIR="$PWD/target/no-tools")
  # `${test_env[@]+"${test_env[@]}"}` and not the obvious `"${test_env[@]}"`:
  # bash 3.2 -- which is macOS's /bin/bash, and what this script runs under on
  # a stock Mac -- treats an EMPTY array's `"${arr[@]}"` as an unset variable
  # and aborts under `set -u`. The array always has TRIAGE_TOOLS_DIR now, but
  # this must not break when that changes. The `+` form expands to nothing at
  # all when the array is unset or empty, and expands each element quoted
  # otherwise.
  step "$test_label" env ${test_env[@]+"${test_env[@]}"} cargo test --workspace
fi

# OxideLens is a cargo workspace of its own (it bundles DuckDB, which the
# suite's workspace must never build), so its steps run inside oxidelens/.
# The subshell keeps the cd from leaking into the steps after it.
in_oxidelens() { (cd oxidelens && "$@"); }
if [ "$oxidelens" -eq 1 ]; then
  step "oxidelens fmt" in_oxidelens cargo fmt --all -- --check
  step "oxidelens clippy" in_oxidelens cargo clippy --all-targets -- -D warnings
  if [ "$tests" -eq 1 ]; then
    # The same environment as the suite's tests. The real-run OxideLens test
    # is opt-in (OXIDELENS_REAL_RUN) and returns early when it is unset.
    step "oxidelens test" in_oxidelens env ${test_env[@]+"${test_env[@]}"} cargo test
  fi
fi

# OxideLens's front end (oxidelens/app) is a Node project of its own: lint,
# test, build. Like the DuckDB assertions it is skipped, with a note, where
# its tool is missing; where node is present but the packages are not, that is
# a failure to act on (`npm --prefix oxidelens/app ci`), not a quiet skip.
in_app() { (cd oxidelens/app && "$@"); }
if [ "$app" -eq 1 ] && ! command -v node >/dev/null 2>&1; then
  echo "note: node is not on PATH -- running as --no-app."
  echo "      The OxideLens front end will NOT be linted, tested or built."
  app=0
fi
if [ "$app" -eq 1 ]; then
  if [ ! -d oxidelens/app/node_modules ]; then
    echo "note: oxidelens/app/node_modules is missing: run npm --prefix oxidelens/app ci"
    failed+=("app packages (npm --prefix oxidelens/app ci)")
  else
    step "app lint" in_app npm run lint
    if [ "$tests" -eq 1 ]; then
      step "app test" in_app npm test
    fi
    step "app build" in_app npm run build
  fi
fi

echo
if [ ${#failed[@]} -eq 0 ]; then
  if [ "$tests" -eq 1 ] && [ "$captures" -eq 1 ] && [ "$duckdb" -eq 1 ] \
     && [ "$oxidelens" -eq 1 ] && [ "$app" -eq 1 ] && [ "$notices" -eq 1 ]; then
    echo "All checks passed, capture-gated and DuckDB view assertions included."
  elif [ "$tests" -eq 0 ]; then
    echo "All checks passed (reduced run: no tests)."
  else
    reasons=()
    [ "$captures" -eq 0 ] && reasons+=("captures skipped")
    [ "$duckdb" -eq 0 ] && reasons+=("DuckDB skipped")
    [ "$oxidelens" -eq 0 ] && reasons+=("OxideLens skipped")
    [ "$app" -eq 0 ] && reasons+=("OxideLens app skipped")
    [ "$notices" -eq 0 ] && reasons+=("third-party notices skipped")
    reasons_joined="$(printf '%s, ' "${reasons[@]}")"
    reasons_joined="${reasons_joined%, }"
    echo "All checks passed (reduced run: ${reasons_joined})."
  fi
  exit 0
fi

echo "FAILED: ${failed[*]}"
echo "Read the output above before drawing any conclusion about the cause;"
echo "do not gate anything on a pipeline whose exit status comes from grep."
exit 1
