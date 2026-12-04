#!/usr/bin/env bash
# One command: build everything, run all benchmarks, print and save the report.
#   ./demo.sh                  use the system OpenSSL (3.x)
#   ./demo.sh --build-openssl  build OpenSSL 3.5 first (needed for post-quantum certificates)
#   ./demo.sh --quick          fewer iterations, for a fast first run
set -euo pipefail
cd "$(dirname "$0")"

BUILD_ARGS=()
for a in "$@"; do
  case "$a" in
    --build-openssl) BUILD_ARGS+=(--build-openssl) ;;
    --quick) export N=50 DURATION=1 ;;
    -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

bash scripts/build.sh "${BUILD_ARGS[@]}"
source scripts/common.sh

mkdir -p results
{
  echo "date:     $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "openssl:  $("$OPENSSL" version)"
  echo "liboqs:   $LIBOQS_REF   oqs-provider: $OQSPROVIDER_REF"
  echo "cpu:      $( (grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') 2>/dev/null || sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)"
  echo "os:       $(uname -sr)"
} > results/env.txt

bash scripts/bench_primitives.sh
bash scripts/handshake.sh
python3 scripts/report.py
