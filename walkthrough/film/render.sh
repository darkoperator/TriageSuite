#!/usr/bin/env bash
# Render the walkthrough film and the README loop.
#
#   render.sh [run.cast]          render both; the recording is copied to target/walkthrough/film-input
#   render.sh --check <mp4> <gif> only check two files
#
# Needs `npm ci` in this folder, the screenshots in target/walkthrough/shots and Microsoft Edge; see README.md.
# Exit codes: 0 both are good; 1 something failed, or the film is not 115 to 125 s long, or the loop is over 8 MB.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
build=$root/target/walkthrough
max_gif_bytes=$((8 * 1024 * 1024))

fail() { echo "render: $*" >&2; exit 1; }

[[ -d $here/node_modules ]] || fail "run npm ci in walkthrough/film first"
# Windows paths with forward slashes work for both Bash and the programs.
tool() { (cd "$here" && node -p "require('@$1-installer/$1').path.replaceAll('\\\\', '/')"); }
ffmpeg=$(tool ffmpeg)
ffprobe=$(tool ffprobe)

check() {
  local mp4=$1 gif=$2 seconds bytes
  seconds=$("$ffprobe" -v error -show_entries format=duration -of csv=p=0 "$mp4" | tr -d '\r') || fail "cannot read $mp4"
  awk -v s="$seconds" 'BEGIN { exit !(s >= 115 && s <= 125) }' || fail "the film is $seconds s long, not 115 to 125 s"
  [[ -s $gif ]] || fail "no loop: $gif"
  bytes=$(wc -c <"$gif" | tr -d ' ')
  ((bytes <= max_gif_bytes)) || fail "the loop is $bytes bytes, more than $max_gif_bytes"
  echo "film: $seconds s, $(wc -c <"$mp4" | tr -d ' ') bytes; loop: $bytes bytes"
}

if [[ ${1:-} == --check ]]; then
  [[ $# -eq 3 ]] || fail "usage: render.sh --check <mp4> <gif>"
  check "$2" "$3"
  exit
fi

cast=$build/film-input/run.cast
if [[ $# -gt 0 ]]; then
  [[ -f $1 ]] || fail "no recording: $1"
  mkdir -p "$build/film-input"
  [[ $1 -ef $cast ]] || cp "$1" "$cast"
fi
[[ -f $cast ]] || fail "give the path of the demo run's run.cast"

work=$build/film-work
mkdir -p "$work" "$root/docs/media"
rm -f "$work"/part-*.mp4 "$work/parts.txt" "$work/loop.txt"
(cd "$here" && node render.mjs)

# The parts are joined as they are. Motion Canvas's exporter leaves the colour matrix ffmpeg used unnamed, and players
# take an unnamed one of this size for BT.709: name it. No metadata, and no encoder version, goes into the file.
cd "$work"
"$ffmpeg" -v error -y -f concat -safe 0 -i parts.txt -map 0:v -c copy \
  -bsf:v h264_metadata=colour_primaries=1:transfer_characteristics=1:matrix_coefficients=6:video_full_range_flag=0 \
  -map_metadata -1 -fflags +bitexact -movflags +faststart "$build/walkthrough.mp4"

# The loop's pieces fade through the film's ground colour, the last into the first as well.
ground=$(sed -n '/data-theme="dark"/,/^}/s/^ *--bg: *#\([0-9a-f]*\);.*/0x\1/p' "$root/oxidelens/app/src/theme/tokens.css")
filter="" joined="" count=0 total=0 pieces=()
while read -r start seconds; do
  out=$(awk -v s="$seconds" 'BEGIN { print s - 0.25 }')
  # Each piece is an input of its own: after a trim filter, fps repeats the last frame until the film's end.
  pieces+=(-ss "$start" -t "$seconds" -i "$build/walkthrough.mp4")
  filter+="[$count:v]fps=12,scale=960:-1:flags=lanczos,"
  filter+="fade=t=in:d=0.25:color=$ground,fade=t=out:st=$out:d=0.25:color=$ground[p$count];"
  joined+="[p$count]"
  total=$(awk -v a="$total" -v b="$seconds" 'BEGIN { print a + b }')
  count=$((count + 1))
done < <(tr -d '\r' <loop.txt)
filter+="${joined}concat=n=$count,split[a][b];[a]palettegen=stats_mode=diff[palette];"
filter+="[b][palette]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle"
"$ffmpeg" -v error -y "${pieces[@]}" -filter_complex "$filter" \
  -map_metadata -1 -fflags +bitexact -loop 0 "$root/docs/media/walkthrough-loop.gif"

seconds=$("$ffprobe" -v error -show_entries format=duration -of csv=p=0 "$root/docs/media/walkthrough-loop.gif" | tr -d '\r')
awk -v s="$seconds" -v t="$total" 'BEGIN { exit !(s > t - 0.5 && s < t + 0.5) }' || fail "the loop is $seconds s long, not $total s"

check "$build/walkthrough.mp4" "$root/docs/media/walkthrough-loop.gif"
