#!/usr/bin/env bash
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Reproducible WebAssembly build of the pure-Rust BotVow verifier.
# Writes GitHub Pages artifacts under docs/verify/wasm/.
#
#   bash scripts/build_wasm.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/rust/botvow-wasm"
OUT="$ROOT/docs/verify/wasm"
WASM_BINDGEN_VERSION="0.2.131"
TARGET="wasm32-unknown-unknown"
PROFILE_DIR="$CRATE/target/$TARGET/release"

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup is required to add the $TARGET target" >&2
  exit 1
fi
rustup target add "$TARGET" >/dev/null

need_bindgen=1
if command -v wasm-bindgen >/dev/null 2>&1; then
  if wasm-bindgen --version 2>/dev/null | grep -q "$WASM_BINDGEN_VERSION"; then
    need_bindgen=0
  fi
fi
if [ "$need_bindgen" -eq 1 ]; then
  echo "installing wasm-bindgen-cli $WASM_BINDGEN_VERSION"
  cargo install wasm-bindgen-cli --version "$WASM_BINDGEN_VERSION" --locked
fi

export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"
# Deterministic rustc output: no incremental cache, locked deps, stripped names.
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
RUSTFLAGS="${RUSTFLAGS:-} -C debuginfo=0 --remap-path-prefix ${ROOT}=/botvow --remap-path-prefix ${HOME:-/home}=/home"

echo "building botvow-wasm for $TARGET"
(
  cd "$CRATE"
  RUSTFLAGS="$RUSTFLAGS" cargo build --release --locked --target "$TARGET"
)

mkdir -p "$OUT"
wasm-bindgen \
  --target web \
  --out-dir "$OUT" \
  --out-name botvow \
  --no-typescript \
  "$PROFILE_DIR/botvow_wasm.wasm"

# GitHub Pages serves the docs/ tree as-is. Keep the JS glue and .wasm; drop
# wasm-bindgen extras that the site does not load.
rm -f "$OUT/botvow.d.ts" "$OUT/botvow_bg.wasm.d.ts" "$OUT/package.json" "$OUT/.gitignore"

test -f "$OUT/botvow.js"
test -f "$OUT/botvow_bg.wasm"
echo "wrote $OUT/botvow.js"
echo "wrote $OUT/botvow_bg.wasm"
sha256sum "$OUT/botvow.js" "$OUT/botvow_bg.wasm"
