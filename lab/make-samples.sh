#!/bin/bash
# make-samples.sh: rebuilds the captures bundled with the page (src/samples/data/*.jsonl.gz) from lab runs.
#
#   lab/make-samples.sh [--list] [--out DIR]
#
# For each sample it takes the capture of one lab run, trims it to the sample's own processes with lab/trim-capture.py, and
# writes <id>.jsonl.gz into DIR (default src/samples/data). The run folders are pinned below (they are the first runs of each
# sample, which the lab reports describe); set FICUS_LAB_DATA if the lab data is not in its default place. A run folder that is
# missing is reported and skipped, and the file already in DIR is kept.
#
#   --list   print what it would use and exit
#
# Nothing here extracts or runs a sample: a capture is a log of what one did. The result is the same bytes every time (gzip -n).
# Exit 0 done, 1 something failed, 2 usage.

export LC_ALL=C
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib.sh"

OUT="$HERE/../src/samples/data"
LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --list) LIST=1 ;;
    --out) [ $# -ge 2 ] || { echo "error: --out needs a folder" >&2; exit 2; }; OUT=$2; shift ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

# id | lab run folder (under runs/) | marker: a part of the path of the sample's program
SAMPLES=(
  "heartbreaker|heartbreaker/heartbreaker-20261119T221354Z-43444|HeartBreaker"
  "amos|bazaar-amos-fdcd5d21/bazaar-amos-fdcd5d21-20261119T225524Z-55001|fdcd5d218a0c"
  "rustdoor|bazaar-rustdoor-baa676b6/bazaar-rustdoor-baa676b6-20261120T030900Z-77380|baa676b6"
  "koistealer|koistealer/koistealer-20261119T215601Z-39414|KoiStealer"
  "banshee|bazaar-banshee-dea72cdd/bazaar-banshee-dea72cdd-20261120T031442Z-86784|dea72cdd"
)

DATA=$(lab_data_dir)
mkdir -p "$OUT" || lab_die "cannot make $OUT"
failed=0
for row in "${SAMPLES[@]}"; do
  IFS='|' read -r id run marker <<EOF
$row
EOF
  capture="$DATA/runs/$run/capture.jsonl"
  if [ "$LIST" = 1 ]; then printf '%-13s %s  (marker %s)\n' "$id" "$capture" "$marker"; continue; fi
  if [ ! -f "$capture" ]; then echo "skipped $id: no $capture" >&2; failed=1; continue; fi
  tmp=$(mktemp "${TMPDIR:-/tmp}/ficus-sample.XXXXXX") || lab_die "cannot make a temporary file"
  if python3 -I "$HERE/trim-capture.py" "$capture" "$marker" "$tmp" && gzip -9 -n -c "$tmp" > "$OUT/$id.jsonl.gz.new"; then
    mv "$OUT/$id.jsonl.gz.new" "$OUT/$id.jsonl.gz"
    printf '%-13s %s bytes\n' "$id" "$(wc -c < "$OUT/$id.jsonl.gz" | tr -d ' ')"
  else
    echo "failed $id" >&2; rm -f "$OUT/$id.jsonl.gz.new"; failed=1
  fi
  rm -f "$tmp"
done
exit $failed
