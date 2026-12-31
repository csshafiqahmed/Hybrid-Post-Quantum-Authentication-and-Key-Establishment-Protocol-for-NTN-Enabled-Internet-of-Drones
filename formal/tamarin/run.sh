#!/bin/sh
set -eu
cd "$(dirname "$0")"
OUT=${OUT:-out}
JOBS=${JOBS:-1}
export LANG=C.UTF-8 LC_ALL=C.UTF-8 OUT
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- $(sed -n 's/^lemma \([a-zA-Z_]*\).*/\1/p' pact_full.spthy)
printf '%s\n' "$@" | xargs -P "$JOBS" -I{} sh -c '
  tamarin-prover --derivcheck-timeout=0 --prove={} pact_full.spthy +RTS -N2 -RTS > "$OUT/out_{}.txt" 2> "$OUT/log_{}.txt"
  grep -E "^  {} .*(verified|falsified|incomplete)" "$OUT/out_{}.txt"'
