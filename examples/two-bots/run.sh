#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Two bots, two key directories: Casa (home) and Loja (shop).
# Each side keeps only its own private key. The receipt is the proof.
# Uses the installed `botvow` CLI only (pip install botvow / uvx botvow).
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PAYLOAD_SRC="$HERE/encomenda.txt"

if ! command -v botvow >/dev/null 2>&1; then
  echo "botvow CLI not found. Install it with: pip install botvow" >&2
  exit 1
fi
if [ ! -f "$PAYLOAD_SRC" ]; then
  echo "missing payload file: $PAYLOAD_SRC" >&2
  exit 1
fi

WORKDIR="${TMPDIR:-/tmp}/botvow-two-bots-$$"
CASA="$WORKDIR/casa"
LOJA="$WORKDIR/loja"
PAYLOAD="$WORKDIR/encomenda.txt"
RECEIPT_CASA="$CASA/receipt.json"
RECEIPT_LOJA="$LOJA/receipt.json"
TAMPERED="$WORKDIR/receipt-tampered.json"

cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

mkdir -p "$CASA" "$LOJA"
cp "$PAYLOAD_SRC" "$PAYLOAD"

# create/sign exit 2 while the other party still has to sign.
expect_exit() {
  want=$1
  shift
  status=0
  "$@" || status=$?
  if [ "$status" -ne "$want" ]; then
    echo "ERROR: expected exit $want from: $*" >&2
    echo "got exit $status" >&2
    exit 1
  fi
}

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    echo "need sha256sum or shasum to hash the payload file" >&2
    exit 1
  fi
}

receipt_payload_sha256() {
  botvow inspect "$1" | awk '/^payload_sha256 / { print $2; exit }'
}

echo "=== 1. keygen: Casa and Loja (hybrid botvow/0.3) ==="
botvow keygen --pq --name "Casa Demo Bot (fictional)" --out "$CASA/casa.key.json"
botvow keygen --pq --name "Loja Demo Bot (fictional)" --out "$LOJA/loja.key.json"

echo "=== 2. export pubkey ==="
botvow pubkey --key "$CASA/casa.key.json" --out "$CASA/casa.pub.json"
botvow pubkey --key "$LOJA/loja.key.json" --out "$LOJA/loja.pub.json"

echo "=== 3. create genesis: Casa with Loja as peer ==="
expect_exit 2 botvow create \
  --key "$CASA/casa.key.json" \
  --peer "$LOJA/loja.pub.json" \
  --spec botvow/0.3 \
  --purpose delivery \
  --summary "Casa Demo Bot opens a delivery vow with Loja Demo Bot." \
  --out "$RECEIPT_CASA"
cp "$RECEIPT_CASA" "$RECEIPT_LOJA"

echo "=== 4. sign genesis: Loja ==="
expect_exit 2 botvow sign --key "$LOJA/loja.key.json" --in "$RECEIPT_LOJA" --out "$RECEIPT_LOJA"
cp "$RECEIPT_LOJA" "$RECEIPT_CASA"

echo "=== 5. proposal: Casa records encomenda.txt ==="
expect_exit 2 botvow create \
  --key "$CASA/casa.key.json" \
  --in "$RECEIPT_CASA" \
  --payload "$PAYLOAD" \
  --summary "Casa Demo Bot ordered the fictional encomenda from Loja Demo Bot." \
  --out "$RECEIPT_CASA"
cp "$RECEIPT_CASA" "$RECEIPT_LOJA"

echo "=== 6. sign proposal: Loja ==="
expect_exit 2 botvow sign --key "$LOJA/loja.key.json" --in "$RECEIPT_LOJA" --out "$RECEIPT_LOJA"
cp "$RECEIPT_LOJA" "$RECEIPT_CASA"

echo "=== 7. seal: Loja ==="
expect_exit 2 botvow create \
  --key "$LOJA/loja.key.json" \
  --in "$RECEIPT_LOJA" \
  --out "$RECEIPT_LOJA"
cp "$RECEIPT_LOJA" "$RECEIPT_CASA"

echo "=== 8. sign seal: Casa ==="
expect_exit 0 botvow sign --key "$CASA/casa.key.json" --in "$RECEIPT_CASA" --out "$RECEIPT_CASA"
cp "$RECEIPT_CASA" "$RECEIPT_LOJA"

echo "=== 9. verify ==="
botvow verify "$RECEIPT_CASA"
botvow verify "$RECEIPT_LOJA"

RECORDED=$(receipt_payload_sha256 "$RECEIPT_CASA")
CURRENT=$(file_sha256 "$PAYLOAD")
if [ -z "$RECORDED" ] || [ "$CURRENT" != "$RECORDED" ]; then
  echo "ERROR: encomenda.txt SHA-256 does not match the receipt payload_sha256" >&2
  echo "file    $CURRENT" >&2
  echo "receipt $RECORDED" >&2
  exit 1
fi
echo "payload_sha256 matches encomenda.txt: $RECORDED"

if grep -q "ceramic mugs" "$RECEIPT_CASA"; then
  echo "ERROR: raw encomenda text leaked into the receipt" >&2
  exit 1
fi

echo "=== 10. tamper detection: modify encomenda.txt ==="
printf 'tampered encomenda (fictional)\n' >> "$PAYLOAD"
CHANGED=$(file_sha256 "$PAYLOAD")
if [ "$CHANGED" = "$RECORDED" ]; then
  echo "ERROR: modified encomenda.txt still matches payload_sha256" >&2
  exit 1
fi
echo "encomenda.txt SHA-256 no longer matches payload_sha256"
echo "receipt $RECORDED"
echo "file    $CHANGED"

echo "=== 11. tamper detection: modify a receipt file ==="
cp "$RECEIPT_CASA" "$TAMPERED"
sed 's/fictional encomenda/fictional encomendaX/' "$TAMPERED" > "$TAMPERED.tmp"
mv "$TAMPERED.tmp" "$TAMPERED"
if cmp -s "$RECEIPT_CASA" "$TAMPERED"; then
  echo "ERROR: receipt tamper did not change the file" >&2
  exit 1
fi
status=0
verify_out=$(botvow verify "$TAMPERED" 2>&1) || status=$?
printf '%s\n' "$verify_out"
if [ "$status" -eq 0 ]; then
  echo "ERROR: tampered receipt verified" >&2
  exit 1
fi
case "$verify_out" in
  *REJECTED*) ;;
  *)
    echo "ERROR: verify of the tampered receipt did not print REJECTED" >&2
    exit 1
    ;;
esac
echo "tampered receipt REJECTED (exit $status)"

echo "Two-bots example: VERIFY OK, payload mismatch, receipt REJECTED"
