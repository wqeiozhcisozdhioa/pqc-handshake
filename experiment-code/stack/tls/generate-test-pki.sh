#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 4 ]]; then
  echo "usage: $0 OUTPUT_DIR [SIGNATURE=mldsa65] [DNS_NAME=server.example.test] [IP_ADDRESS]" >&2
  exit 2
fi

OUT=$1
SIGNATURE=${2:-mldsa65}
DNS_NAME=${3:-server.example.test}
IP_ADDRESS=${4:-}
OPENSSL_BIN=${OPENSSL_BIN:-openssl}

mkdir -p "$OUT"
umask 077

if [[ "${SIGNATURE,,}" == ecdsa ]]; then
  key_args=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256)
else
  key_args=(-algorithm "$SIGNATURE")
fi

san="DNS:$DNS_NAME"
if [[ -n "$IP_ADDRESS" ]]; then
  san+=",IP:$IP_ADDRESS"
fi

"$OPENSSL_BIN" genpkey "${key_args[@]}" -out "$OUT/ca.key"
"$OPENSSL_BIN" req -new -x509 -key "$OUT/ca.key" -out "$OUT/ca.crt" \
  -days 365 -subj "/CN=TLS artifact test CA"
"$OPENSSL_BIN" genpkey "${key_args[@]}" -out "$OUT/server.key"
"$OPENSSL_BIN" req -new -key "$OUT/server.key" -out "$OUT/server.csr" \
  -subj "/CN=$DNS_NAME" -addext "subjectAltName=$san"
"$OPENSSL_BIN" x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" \
  -CAkey "$OUT/ca.key" -CAcreateserial -out "$OUT/server.crt" \
  -days 365 -copy_extensions copy
chmod 600 "$OUT/ca.key" "$OUT/server.key"
printf 'Created disposable test PKI in %s\n' "$OUT"
