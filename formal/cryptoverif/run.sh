#!/bin/sh
set -eu
cd "$(dirname "$0")"
OUT=${OUT:-out}
mkdir -p "$OUT"
cryptoverif pact_cascade.cv > "$OUT/cascade.out"
grep -E "^RESULT (Proved|Could not)|^All queries" "$OUT/cascade.out"
