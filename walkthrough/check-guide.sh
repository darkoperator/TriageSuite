#!/usr/bin/env bash
# Run the commands of the walkthrough guide against the demo case.
#
#   check-guide.sh <work> [<guide>]
#
# <work> is a folder build-case.sh finished; its run is read and never changed.
# <guide> is docs/WALKTHROUGH.md unless given.
#
# Every ```bash block that starts with `oxidelens` runs, in order, in a new
# folder that holds a copy of the run as run/. OXIDELENS_CASE names
# acme.case.duckdb there, which the guide's own commands create. An HTML comment
# before a block changes that:
#
#   <!-- check-guide: skip, <reason> -->   the block is not run, and the reason is printed
#   <!-- check-guide: case <step id> -->   from this block on, the case is the demo
#                                          case after that step of steps.json
#
# This script sets the case, the actor and the folder itself. So that the guide
# cannot lose them, a ```powershell block must go to the case folder, set
# OXIDELENS_CASE to its acme.case.duckdb and OXIDELENS_ACTOR to an analyst,
# before the first command that needs it, in a skipped block too.
#
# A bash block that neither starts with `oxidelens` nor is skipped is an error,
# so that no command goes unchecked without a word.
#
# OXIDELENS_BIN names another binary than this repository's release build.
#
# Exit codes: 0 every block ran and exited 0; 1 a block failed, left a row
# undone, needs what the guide has not set, or there was none to run; 2 usage
# error.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
exe=""
[[ ${OS:-} == Windows_NT ]] && exe=.exe
export OXIDELENS_BIN=${OXIDELENS_BIN:-$root/oxidelens/target/release/oxidelens$exe}

fail() {
  echo "check-guide: $2" >&2
  exit "$1"
}

[[ $# -eq 1 || $# -eq 2 ]] || fail 2 "usage: check-guide.sh <work> [<guide>]"
run=$1/run
guide=${2:-$root/docs/WALKTHROUGH.md}
[[ -f $run/run_manifest.json ]] || fail 2 "no finished run in $run; build one with walkthrough/case/build-case.sh"
[[ -f $guide ]] || fail 2 "no such guide: $guide"
[[ -x $OXIDELENS_BIN ]] || fail 2 "no oxidelens at $OXIDELENS_BIN; build it, or set OXIDELENS_BIN"
run=$(cd "$run" && pwd)

tmp=$(mktemp -d)
# A failed check may leave a case still being built.
clean_up() {
  local jobs
  jobs=$(jobs -p)
  # shellcheck disable=SC2086 # one process id per word
  [[ -z $jobs ]] || kill $jobs 2>/dev/null || true
  wait
  rm -rf "$tmp"
}
trap clean_up EXIT
mkdir "$tmp/blocks" "$tmp/work" "$tmp/work/run"

# blocks/<n>.sh is a block, <n>.line its line in the guide, <n>.note the comment before it.
awk -v dir="$tmp/blocks" '
  function need(isset, what) {
    if (isset) return
    print "check-guide: line " NR ": the guide does not " what " before this: " $0 > "/dev/stderr"
    unset = 1
    exit 1
  }
  { sub(/\r$/, "") }
  setup && /^[ \t]*cd [A-Z]:\\/ { folder = 1 }
  setup && /^[ \t]*\$env:OXIDELENS_CASE = ".*\\acme\.case\.duckdb"/ { casefile = 1 }
  setup && /^[ \t]*\$env:OXIDELENS_ACTOR = "analyst:[^"]/ { actor = 1 }
  (open || setup) && /^[ \t]*(TriageSuite (validate|run)|oxidelens) / { need(folder, "go to the case folder") }
  (open || setup) && /^[ \t]*oxidelens / {
    need(casefile, "set OXIDELENS_CASE")
    need(actor, "set OXIDELENS_ACTOR")
  }
  open && /^[ \t]*```[ \t]*$/ { open = 0; close(file ".sh"); note = ""; next }
  open { print > (file ".sh"); next }
  other && /^[ \t]*```[ \t]*$/ { other = setup = 0; note = ""; next }
  other { next }
  /^[ \t]*```bash[ \t]*$/ {
    open = 1
    file = sprintf("%s/%03d", dir, ++n)
    printf "" > (file ".sh")
    print NR > (file ".line"); close(file ".line")
    print note > (file ".note"); close(file ".note")
    next
  }
  /^[ \t]*```/ { other = 1; setup = /^[ \t]*```powershell[ \t]*$/; next }
  /^[ \t]*<!-- check-guide: .* -->[ \t]*$/ {
    note = $0
    sub(/^[ \t]*<!-- check-guide: /, "", note)
    sub(/ -->[ \t]*$/, "", note)
  }
  END { if (!unset && (open || other)) { print "check-guide: the last code block is not closed" > "/dev/stderr"; exit 1 } }
' "$guide"

# The guide names `oxidelens`, as an installation puts it on PATH.
mkdir "$tmp/bin"
cp "$OXIDELENS_BIN" "$tmp/bin/oxidelens$exe"
export PATH="$tmp/bin:$PATH"
# Without an actor OxideLens records the name of the computer's user.
export OXIDELENS_ACTOR=analyst:analyst
export OXIDELENS_CASE=$tmp/work/acme.case.duckdb
# All but the unpacked capture, which loading does not read.
for item in "$run"/*; do
  [[ ${item##*/} == _extracted ]] || cp -R "$item" "$tmp/work/run/"
done

# The cases the guide asks for take the longest, so they are built while its other blocks run.
declare -A builds=()
shopt -s nullglob
for file in "$tmp"/blocks/*.note; do
  note=$(<"$file")
  [[ $note == "case "?* ]] || continue
  step=${note#case }
  [[ -z ${builds[$step]:-} ]] || continue
  bash "$here/case/build-case.sh" - "$tmp/$step" --from-run "$run" --until "$step" >"$tmp/$step.log" 2>&1 &
  builds[$step]=$!
done

ran=0
skipped=0
for block in "$tmp"/blocks/*.sh; do
  line=$(<"${block%.sh}.line")
  note=$(<"${block%.sh}.note")
  first=$(head -n 1 "$block")
  case $note in
    "") ;;
    "skip, "?*)
      echo "line $line: skipped, ${note#skip, }: $first"
      skipped=$((skipped + 1))
      continue
      ;;
    "case "?*)
      step=${note#case }
      wait "${builds[$step]}" ||
        { cat "$tmp/$step.log" >&2; fail 1 "line $line: cannot build the case of step $step"; }
      export OXIDELENS_CASE=$tmp/$step/acme.case.duckdb
      ;;
    *) fail 1 "line $line: unknown comment: check-guide: $note" ;;
  esac
  [[ $first == oxidelens || $first == "oxidelens "* ]] ||
    fail 1 "line $line: this bash block does not start with oxidelens; mark it as skipped, with the reason: $first"
  code=0
  (cd "$tmp/work" && bash -euo pipefail "$block") >"$tmp/out" 2>&1 || code=$?
  # A command on several rows exits 0 even when some were not done.
  if [[ $code -ne 0 ]] || grep -q '"not_done": *[1-9]' "$tmp/out"; then
    cat "$block" "$tmp/out" >&2
    fail 1 "line $line: the block failed (exit $code)"
  fi
  echo "line $line: ok: $first"
  ran=$((ran + 1))
done

[[ $ran -gt 0 ]] || fail 1 "no block of $guide was run"
echo "check-guide: $ran blocks ran, $skipped skipped"
