# Shared settings for all scripts. Source it; do not run it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS="$ROOT/deps"          # everything we build gets installed here
SRC="$ROOT/.build"         # source checkouts and build trees
RESULTS="$ROOT/results"
PKI="$ROOT/.pki"

LIBOQS_REF="${LIBOQS_REF:-0.16.0}"
OQSPROVIDER_REF="${OQSPROVIDER_REF:-0.12.0}"
OPENSSL_REF="${OPENSSL_REF:-openssl-3.5.10}"

JOBS="${JOBS:-$( (nproc || sysctl -n hw.ncpu) 2>/dev/null || echo 2)}"

# Use the OpenSSL built by `build.sh --build-openssl` if present, else the system one.
if [[ -x "$DEPS/openssl/bin/openssl" ]]; then
  OPENSSL_PREFIX="$DEPS/openssl"
  OPENSSL="$OPENSSL_PREFIX/bin/openssl"
else
  OPENSSL_PREFIX=""
  OPENSSL="$(command -v openssl || true)"
fi

LIBPATH="$DEPS/liboqs/lib${OPENSSL_PREFIX:+:$OPENSSL_PREFIX/lib}"
export LD_LIBRARY_PATH="$LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$LIBPATH${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"

PROV_DIR="$DEPS/oqs-provider/lib"
PROV=(-provider-path "$PROV_DIR" -provider oqsprovider -provider default)

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }

# Prints e.g. 3.0.13 for the selected OpenSSL.
openssl_version() { "$OPENSSL" version | awk '{print $2}' | sed 's/[^0-9.].*//'; }

# openssl_at_least 3.2  -> true if the selected OpenSSL is >= 3.2
openssl_at_least() {
  local have want
  have="$(openssl_version)"; want="$1"
  [[ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -1)" == "$want" ]]
}

require_openssl3() {
  [[ -n "$OPENSSL" ]] || { warn "openssl not found"; exit 1; }
  if ! "$OPENSSL" version | grep -q '^OpenSSL 3'; then
    warn "Need OpenSSL 3.x; found: $("$OPENSSL" version). Run ./demo.sh --build-openssl"
    exit 1
  fi
}
