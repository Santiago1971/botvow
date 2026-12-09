#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Two agents, two key directories: a fictional inspector delivers a report to a client.
# Each side keeps only its own private key. The receipt is the proof.
set -e
cd "$(dirname "$0")/../.."
WORKDIR="${TMPDIR:-/tmp}/botvow-two-agents-$$"
INS="$WORKDIR/inspector"
CLI="$WORKDIR/client"
mkdir -p "$INS" "$CLI"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

python3 tools/botvow.py keygen --name "Inspector Demo Bot (fictional)" --out "$INS/inspector.key.json"
python3 tools/botvow.py keygen --name "Client Demo Bot (fictional)" --out "$CLI/client.key.json"

# The inspector starts the vow with its key and the client's public file only.
python3 tools/botvow.py create \
  --key "$INS/inspector.key.json" \
  --peer "$CLI/client.pub.json" \
  --payload examples/two-agents/inspection-report.txt \
  --summary "Inspector Demo Bot delivered the 12 November 2026 fictional inspection report to Client Demo Bot." \
  --out "$INS/receipt.json" || true

# The receipt travels to the client (here, a copy). The client's private key never leaves $CLI.
cp "$INS/receipt.json" "$CLI/receipt.json"
python3 tools/botvow.py sign --key "$CLI/client.key.json" --in "$CLI/receipt.json" --out "$CLI/receipt.json" || true
cp "$CLI/receipt.json" "$INS/receipt.json"

# The inspector advances (proposal, agreement, seal) as far as its own key allows.
python3 tools/botvow.py create \
  --key "$INS/inspector.key.json" \
  --in "$INS/receipt.json" \
  --payload examples/two-agents/inspection-report.txt \
  --summary "Inspector Demo Bot delivered the 12 November 2026 fictional inspection report to Client Demo Bot." \
  --out "$INS/receipt.json" || true
cp "$INS/receipt.json" "$CLI/receipt.json"
python3 tools/botvow.py sign --key "$CLI/client.key.json" --in "$CLI/receipt.json" --out "$CLI/receipt.json" || true
cp "$CLI/receipt.json" "$INS/receipt.json"

# One more round if the seal still needs the client's signature.
python3 tools/botvow.py create \
  --key "$INS/inspector.key.json" \
  --in "$INS/receipt.json" \
  --payload examples/two-agents/inspection-report.txt \
  --summary "Inspector Demo Bot delivered the 12 November 2026 fictional inspection report to Client Demo Bot." \
  --out "$INS/receipt.json" || true
cp "$INS/receipt.json" "$CLI/receipt.json"
python3 tools/botvow.py sign --key "$CLI/client.key.json" --in "$CLI/receipt.json" --out "$CLI/receipt.json" || true
cp "$CLI/receipt.json" "$INS/receipt.json"

echo
echo "--- Inspector verifies its copy ---"
python3 tools/botvow.py verify "$INS/receipt.json"
echo "--- Client verifies its copy ---"
python3 tools/botvow.py verify "$CLI/receipt.json"
# Confirm the report itself is not inside the receipt
if grep -q "the sample doorway closes correctly" "$INS/receipt.json"; then
  echo "ERROR: raw report leaked into the receipt" >&2
  exit 1
fi
echo "Two-agent delivery example: both copies VERIFY OK, raw report not stored."
