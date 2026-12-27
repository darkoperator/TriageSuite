#!/usr/bin/env bash
# Build the demo case from the capture.
#
#   build-case.sh <capture.zip> <work> [--until <step id>]
#
# Runs TriageSuite with Hayabusa and Takajo into <work>/run, recording the
# terminal as <work>/run.cast, loads the run into <work>/acme.case.duckdb, and
# applies steps.json in order, up to and including --until.
#
# Paths under <work> and the tools folder end up in the run's output, and so in
# the case and on screen. Use folders whose paths do not name you:
#
#   TRIAGE_TOOLS_DIR=C:/Walkthrough/tools build-case.sh <capture.zip> C:/Walkthrough/work
#
# The fingerprint in steps.json belongs to Hayabusa 4.6.0 with
# hayabusa-rules commit 259081afba55 of 2026-12-24
# (`tools status` says newest rule 2026-12-27T02:08:50Z), and to Takajo 2.17.0.
# Other rules give other findings, and then this script exits 4. Keep that tools
# folder, and do not run `tools install` or `tools update-rules` on it.
#
# TRIAGESUITE_BIN and OXIDELENS_BIN name other binaries than this repository's
# release builds.
#
# --from-run <dir> loads a finished run instead of starting TriageSuite.
# --steps <file> replaces steps.json: standalone.json is the same case worked by
# the analyst alone.
#
# Exit codes: 1 a step or an external tool failed; 2 usage error; 3 Hayabusa or
# Takajo is not installed by `TriageSuite tools install`; 4 the case's rows are
# not those the steps were written for; otherwise the failing command's own.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
exe=""
[[ ${OS:-} == Windows_NT ]] && exe=.exe
suite=${TRIAGESUITE_BIN:-$root/target/release/TriageSuite$exe}
oxidelens=${OXIDELENS_BIN:-$root/oxidelens/target/release/oxidelens$exe}

fail() {
  echo "build-case: $2" >&2
  exit "$1"
}
usage="usage: build-case.sh <capture.zip> <work> [--until <step id>]"

[[ $# -ge 2 ]] || fail 2 "$usage"
capture=$1
work=$2
shift 2
until=()
from_run=""
steps=$here/steps.json
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || fail 2 "$usage"
  case $1 in
    --until) until=(--until "$2") ;;
    --from-run) from_run=$2 ;;
    --steps) steps=$2 ;;
    *) fail 2 "$usage" ;;
  esac
  shift 2
done

case_file=$work/acme.case.duckdb
# Before the run, which takes minutes.
node "$here/apply-steps.mjs" "$steps" --check ${until[@]+"${until[@]}"}
[[ ! -e $case_file ]] || fail 2 "$case_file exists; delete it or choose another folder"
mkdir -p "$work"

run=$from_run
if [[ -z $from_run ]]; then
  run=$work/run
  [[ -f $capture ]] || fail 2 "no such capture: $capture"
  [[ ! -e $run ]] || fail 2 "$run exists; delete it or choose another folder"
  [[ $(cd "$work" && pwd -P)/ != "$HOME"/* ]] ||
    echo "build-case: warning: $work is in your profile, so your user name will be in the case" >&2

  # It exits 3 when there is no Hayabusa; the reply says so too.
  status=$("$suite" tools status --json) || true
  node -e '
    const missing = JSON.parse(process.argv[1]).tools.filter((tool) => tool.bin_source !== "managed");
    for (const { tool, bin_source: source } of missing) {
      console.error(`build-case: ${tool} is ${source ? `from the ${source}` : "not installed"}, not managed; run TriageSuite tools install`);
    }
    process.exit(missing.length ? 3 : 0);' "$status"

  code=0
  TRIAGE_RUN_STAMP=20261227030000 node "$here/record.mjs" "$work/run.cast" -- \
    "$suite" run "$capture" --out "$run" || code=$?
  # 5: some artifact could not be parsed. Windows keeps empty registry hives in
  # config/RegBack, so a complete run of the demo capture ends that way.
  [[ $code -eq 0 || $code -eq 5 ]] || fail "$code" "TriageSuite run failed"
  node -e '
    const { hosts } = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const failed = hosts.flatMap((host) => host.external_tools).filter((tool) => !tool.invoked || tool.error);
    for (const { tool, error } of failed) console.error(`build-case: ${tool} failed: ${error ?? "not started"}`);
    process.exit(failed.length ? 1 : 0);' "$run/run_manifest.json"
fi

# As the analyst: without --as, OxideLens records the name of the computer's user.
as_analyst=("$oxidelens" --case "$case_file" --as analyst:analyst --json)
"${as_analyst[@]}" case new "$case_file" --name "ACME web server intrusion"
"${as_analyst[@]}" load run "$run"
node "$here/apply-steps.mjs" "$steps" "$case_file" ${until[@]+"${until[@]}"}
