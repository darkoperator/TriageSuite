#!/usr/bin/env bash
# Test installer/macos/postinstall with a stub sudo and a stub TriageSuite.
# Installs nothing. Runs on macOS, on Linux and in Git Bash.
#
# Usage:
#   installer/macos/test-postinstall.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# The space is there to be quoted.
bin="$work/install dir/bin"
stubs="$work/stubs"
mkdir -p "$bin" "$stubs"
export CALLS="$work/calls"

# Logs its arguments, then runs the command as sudo would.
cat > "$stubs/sudo" <<'STUB'
#!/usr/bin/env bash
printf 'sudo' >> "$CALLS"; printf ' [%s]' "$@" >> "$CALLS"; echo >> "$CALLS"
shift 3
exec "$@"
STUB

cat > "$bin/TriageSuite" <<'STUB'
#!/usr/bin/env bash
printf 'TriageSuite' >> "$CALLS"; printf ' [%s]' "$@" >> "$CALLS"; echo >> "$CALLS"
exit "${SUITE_EXIT:-0}"
STUB

# The owner of /dev/console, where TS_CONSOLE_OWNER does not give one.
cat > "$stubs/stat" <<'STUB'
#!/usr/bin/env bash
echo "${STAT_OWNER:-}"
STUB
chmod +x "$stubs/sudo" "$stubs/stat" "$bin/TriageSuite"

failures=0
fail() { echo "FAIL: $name: $*" >&2; failures=$((failures + 1)); }

# run <name> [VARIABLE=value]...: leaves the output in $log, the calls in $calls.
run() {
  name="$1"; shift
  : > "$CALLS"
  local status=0
  log="$(env PATH="$stubs:$PATH" SUDO="$stubs/sudo" TS_BIN="$bin" "$@" \
    bash "$HERE/postinstall" 2>&1)" || status=$?
  calls="$(cat "$CALLS")"
  [[ $status -eq 0 ]] || fail "exit $status, expected 0: $log"
}

expect_run_as_alice() {
  local expected="sudo [-u] [alice] [-H] [$bin/TriageSuite] [setup] [post-install] [--install-dir] [$bin]
TriageSuite [setup] [post-install] [--install-dir] [$bin]"
  [[ "$calls" == "$expected" ]] || fail "expected calls:
$expected
got:
$calls"
}

expect_skipped() {
  [[ -z "$calls" ]] || fail "expected no call, got: $calls"
  [[ "$log" == *skipped* ]] || fail "the log does not say skipped: $log"
}

run "alice" TS_CONSOLE_OWNER=alice
expect_run_as_alice

run "alice, from stat" STAT_OWNER=alice
expect_run_as_alice

for owner in root _mbsetupuser loginwindow; do
  run "$owner" "TS_CONSOLE_OWNER=$owner"
  expect_skipped
done

run "no owner" TS_CONSOLE_OWNER= STAT_OWNER=
expect_skipped

run "TriageSuite fails" TS_CONSOLE_OWNER=alice SUITE_EXIT=1
expect_run_as_alice

if [[ $failures -ne 0 ]]; then
  echo "$failures failed" >&2
  exit 1
fi
echo "postinstall: all passed"
