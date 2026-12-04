#!/usr/bin/env bash
# Benchmark raw post-quantum primitives with liboqs.
# Output: results/primitives.csv  (algorithm,operation,mean_us,iterations)
source "$(dirname "$0")/common.sh"

DURATION="${DURATION:-2}"   # seconds per algorithm
KEMS=(ML-KEM-512 ML-KEM-768 ML-KEM-1024 HQC-1 FrodoKEM-640-SHAKE)
SIGS=(ML-DSA-44 ML-DSA-65 ML-DSA-87 Falcon-512 SLH_DSA_PURE_SHA2_128F)

mkdir -p "$RESULTS"
out="$RESULTS/primitives.csv"
echo "algorithm,operation,mean_us,iterations" > "$out"

parse() { # turn liboqs speed tables into CSV rows
  awk -F'|' '
    /^-+/ {next}
    NF > 3 {
      name=$1; gsub(/ /,"",name)
      it=$2;   gsub(/ /,"",it)
      us=$4;   gsub(/ /,"",us)
      if (it == "" ) { alg=name; next }
      if (it ~ /^[0-9]+$/) print alg "," name "," us "," it
    }'
}

say "Benchmarking KEMs (${DURATION}s each)"
for a in "${KEMS[@]}"; do "$DEPS/liboqs/bin/speed_kem" "$a" --duration "$DURATION" | parse >> "$out"; done
say "Benchmarking signatures (${DURATION}s each)"
for a in "${SIGS[@]}"; do "$DEPS/liboqs/bin/speed_sig" "$a" --duration "$DURATION" | parse >> "$out"; done
say "Wrote $out"
