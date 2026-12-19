#!/usr/bin/env bash
set -euo pipefail

PORT=8443
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR="$(mktemp -d "$LAB_DIR/.weak-tls.XXXXXX")"
SERVER_PID=""

cleanup() {
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

if ! command -v openssl >/dev/null 2>&1; then
    echo "OpenSSL is required."
    exit 1
fi

echo "[1/3] Generating temporary RSA certificate..."
openssl req -x509 -newkey rsa:2048 \
    -keyout "$TEMP_DIR/server.key" \
    -out "$TEMP_DIR/server.crt" \
    -sha256 -days 1 -nodes \
    -subj "/CN=localhost" >/dev/null 2>&1

echo "[2/3] Starting local weak TLS server..."
openssl s_server \
    -accept "127.0.0.1:$PORT" \
    -cert "$TEMP_DIR/server.crt" \
    -key "$TEMP_DIR/server.key" \
    -tls1_2 \
    -cipher 'AES128-SHA:@SECLEVEL=0' \
    -www >"$TEMP_DIR/server.log" 2>&1 &

SERVER_PID=$!

for i in {1..10}; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "Server failed to start:"
        cat "$TEMP_DIR/server.log"
        exit 1
    fi

    if timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$PORT" 2>/dev/null; then
        break
    fi
    sleep 1
done

echo "[3/3] Connecting with the weak TLS cipher..."
openssl s_client \
    -connect "127.0.0.1:$PORT" \
    -tls1_2 \
    -cipher 'AES128-SHA:@SECLEVEL=0' \
    -brief </dev/null 2>&1 || true

echo
echo "Weak TLS test completed."
