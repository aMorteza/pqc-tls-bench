#!/usr/bin/env bash
# Measure TLS 1.3 handshakes for every (signature, key-exchange group) pair.
# Each signature algorithm gets its own root -> intermediate -> leaf PKI; the
# server sends leaf + intermediate, as real deployments do.
# Output: results/certs.csv, results/handshakes.csv
source "$(dirname "$0")/common.sh"
require_openssl3

N="${N:-200}"            # handshakes per configuration
PORT="${PORT:-4433}"
# classical | lattice hybrid (ML-KEM) | code-based hybrid (HQC) | unstructured-lattice hybrid (FrodoKEM)
GROUPS_TO_TEST=(${GROUPS_TO_TEST:-X25519 X25519MLKEM768 x25519_hqc1 x25519_frodo640shake})

SIGS=(ecdsa_p256)
if openssl_at_least 3.2; then
  SIGS+=(mldsa44 mldsa65 mldsa87 falcon512)
else
  warn "OpenSSL $(openssl_version) cannot use post-quantum certificates in TLS (needs >= 3.2)."
  warn "Testing post-quantum key exchange with ECDSA certificates only."
  warn "For the full matrix run: ./demo.sh --build-openssl"
fi

mkdir -p "$RESULTS" "$PKI"
EXT="$PKI/ext.cnf"
cat > "$EXT" <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
EOF

keyspec() { # keyspec <sig> -> args for `openssl req -newkey`
  case "$1" in
    ecdsa_p256) echo "ec -pkeyopt ec_paramgen_curve:P-256" ;;
    *)          echo "$1" ;;
  esac
}

make_pki() { # make_pki <sig> ; creates $PKI/<sig>/{root.crt,chain.crt,leaf.crt,leaf.key}
  local s="$1" d="$PKI/$1" ks
  ks="$(keyspec "$s")"
  mkdir -p "$d"
  # shellcheck disable=SC2086
  {
    "$OPENSSL" req -x509 -new -newkey $ks -nodes -keyout "$d/root.key" -out "$d/root.crt" \
      -subj "/CN=Bench Root CA ($s)" -days 30 -extensions ca -config "$EXT" "${PROV[@]}"
    "$OPENSSL" req -new -newkey $ks -nodes -keyout "$d/int.key" -out "$d/int.csr" \
      -subj "/CN=Bench Intermediate CA ($s)" -config "$EXT" "${PROV[@]}"
    "$OPENSSL" x509 -req -in "$d/int.csr" -CA "$d/root.crt" -CAkey "$d/root.key" -CAcreateserial \
      -out "$d/int.crt" -days 30 -extfile "$EXT" -extensions ca "${PROV[@]}"
    "$OPENSSL" req -new -newkey $ks -nodes -keyout "$d/leaf.key" -out "$d/leaf.csr" \
      -subj "/CN=localhost" -config "$EXT" "${PROV[@]}"
    "$OPENSSL" x509 -req -in "$d/leaf.csr" -CA "$d/int.crt" -CAkey "$d/int.key" -CAcreateserial \
      -out "$d/leaf.crt" -days 30 -extfile "$EXT" -extensions leaf "${PROV[@]}"
  } >/dev/null 2>"$d/pki.log" || { warn "certificate generation failed for $s (see $d/pki.log)"; return 1; }
}

der_size() { "$OPENSSL" x509 -in "$1" -outform DER "${PROV[@]}" | wc -c | tr -d ' '; }

wait_port() { # wait until something listens on $PORT
  for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && return 0; sleep 0.1; done
  return 1
}

SERVER_PID=""
stop_server() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  SERVER_PID=""
}
trap stop_server EXIT

echo "signature,leaf_cert_B,intermediate_cert_B,chain_sent_B" > "$RESULTS/certs.csv"
echo "signature,group,mode,n,median_ms,p95_ms,mean_ms,client_sent_B,client_recv_B" > "$RESULTS/handshakes.csv"

for s in "${SIGS[@]}"; do
  make_pki "$s" || continue
  d="$PKI/$s"
  leaf=$(der_size "$d/leaf.crt"); int=$(der_size "$d/int.crt")
  echo "$s,$leaf,$int,$((leaf + int))" >> "$RESULTS/certs.csv"

  "$OPENSSL" s_server -accept "$PORT" -tls1_3 -quiet -naccept 1000000 \
    -cert "$d/leaf.crt" -key "$d/leaf.key" -cert_chain "$d/int.crt" \
    -groups "$(IFS=:; echo "${GROUPS_TO_TEST[*]}")" -num_tickets 1 \
    "${PROV[@]}" >"$d/server.log" 2>&1 </dev/null &
  SERVER_PID=$!
  wait_port || { warn "server failed for $s (see $d/server.log)"; stop_server; continue; }

  for g in "${GROUPS_TO_TEST[@]}"; do
    for mode in full resumed; do
      say "Handshakes: cert=$s  group=$g  $mode  (n=$N)"
      flag=(); [[ $mode == resumed ]] && flag=(-r)
      if ! "$DEPS/bin/hsbench" -H 127.0.0.1 -p "$PORT" -g "$g" -C "$d/root.crt" -n "$N" \
           "${flag[@]}" -P "$PROV_DIR" -l "$s" >> "$RESULTS/handshakes.csv" 2>"$d/client_${g}_$mode.log"; then
        warn "handshake failed for $s / $g / $mode (see $d/client_${g}_$mode.log)"
      fi
    done
  done
  stop_server
done
say "Wrote $RESULTS/certs.csv and $RESULTS/handshakes.csv"
