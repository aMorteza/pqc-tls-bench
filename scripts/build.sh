#!/usr/bin/env bash
# Build liboqs, oqs-provider and the hsbench client into ./deps.
#   ./scripts/build.sh                  use the system OpenSSL 3.x
#   ./scripts/build.sh --build-openssl  first build OpenSSL 3.5 into ./deps/openssl
source "$(dirname "$0")/common.sh"

BUILD_OPENSSL=0
for a in "$@"; do
  case "$a" in
    --build-openssl) BUILD_OPENSSL=1 ;;
    *) warn "unknown option: $a"; exit 2 ;;
  esac
done

for tool in git cmake ninja cc; do
  command -v "$tool" >/dev/null || { warn "missing '$tool' (see README: Requirements)"; exit 1; }
done
mkdir -p "$DEPS" "$SRC"

clone() { # clone <url> <ref> <dir>
  [[ -d "$3" ]] || git clone --quiet -c advice.detachedHead=false --depth 1 -b "$2" "$1" "$3"
}

# 1. OpenSSL 3.5 (optional)
if [[ $BUILD_OPENSSL == 1 && ! -x "$DEPS/openssl/bin/openssl" ]]; then
  say "Building OpenSSL ($OPENSSL_REF), takes a few minutes"
  clone https://github.com/openssl/openssl.git "$OPENSSL_REF" "$SRC/openssl"
  (cd "$SRC/openssl" &&
     ./Configure --prefix="$DEPS/openssl" --libdir=lib no-docs no-tests >/dev/null &&
     make -j"$JOBS" >/dev/null && make install_sw >/dev/null 2>&1)
  source "$(dirname "$0")/common.sh"   # re-detect: now points at deps/openssl
fi
require_openssl3
say "Using $("$OPENSSL" version)"

OSSL_CMAKE=()
OSSL_CFLAGS=() OSSL_LDFLAGS=()
if [[ -n "$OPENSSL_PREFIX" ]]; then
  OSSL_CMAKE=(-DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX")
  OSSL_CFLAGS=(-I"$OPENSSL_PREFIX/include")
  OSSL_LDFLAGS=(-L"$OPENSSL_PREFIX/lib" -Wl,-rpath,"$OPENSSL_PREFIX/lib")
elif [[ ! -f /usr/include/openssl/ssl.h && ! -f /usr/local/include/openssl/ssl.h ]]; then
  warn "OpenSSL headers not found. Install libssl-dev (Debian/Ubuntu) or run with --build-openssl"
  exit 1
fi

# 2. liboqs
if [[ ! -f "$DEPS/liboqs/bin/speed_kem" ]]; then
  say "Building liboqs $LIBOQS_REF"
  clone https://github.com/open-quantum-safe/liboqs.git "$LIBOQS_REF" "$SRC/liboqs"
  cmake -S "$SRC/liboqs" -B "$SRC/liboqs/build" -GNinja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DCMAKE_INSTALL_PREFIX="$DEPS/liboqs" -DCMAKE_INSTALL_LIBDIR=lib \
    -DOQS_USE_OPENSSL=OFF >/dev/null
  ninja -C "$SRC/liboqs/build" -j"$JOBS" >/dev/null
  ninja -C "$SRC/liboqs/build" install >/dev/null
  mkdir -p "$DEPS/liboqs/bin"
  cp "$SRC/liboqs/build/tests/speed_kem" "$SRC/liboqs/build/tests/speed_sig" "$DEPS/liboqs/bin/"
fi

# 3. oqs-provider
if ! ls "$PROV_DIR"/oqsprovider.* >/dev/null 2>&1; then
  say "Building oqs-provider $OQSPROVIDER_REF"
  clone https://github.com/open-quantum-safe/oqs-provider.git "$OQSPROVIDER_REF" "$SRC/oqs-provider"
  cmake -S "$SRC/oqs-provider" -B "$SRC/oqs-provider/_build" -GNinja \
    -DCMAKE_BUILD_TYPE=Release -Dliboqs_DIR="$DEPS/liboqs/lib/cmake/liboqs" \
    "${OSSL_CMAKE[@]}" >/dev/null
  ninja -C "$SRC/oqs-provider/_build" -j"$JOBS" >/dev/null
  mkdir -p "$PROV_DIR"
  cp "$SRC/oqs-provider/_build/lib"/oqsprovider.* "$PROV_DIR/"
fi

# 4. hsbench (our handshake client)
say "Building hsbench"
mkdir -p "$DEPS/bin"
cc -O2 -Wall -Wextra -o "$DEPS/bin/hsbench" "$ROOT/src/hsbench.c" \
  "${OSSL_CFLAGS[@]}" "${OSSL_LDFLAGS[@]}" -lssl -lcrypto

"$OPENSSL" list -kem-algorithms "${PROV[@]}" | grep -qi mlkem768 \
  || { warn "oqs-provider did not load"; exit 1; }
say "Build OK"
