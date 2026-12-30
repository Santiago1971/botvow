// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Load the local Rust WebAssembly verifier. Same-origin only. No CDN.

let cached = null;

function parseResult(text) {
  return JSON.parse(text);
}

async function instantiate(glue, wasmUrl, wasmBytes) {
  if (wasmBytes) {
    await glue.default({ module_or_path: wasmBytes });
    return;
  }
  const href = wasmUrl instanceof URL ? wasmUrl.href : String(wasmUrl);
  const res = await fetch(href);
  if (!res.ok) {
    throw new Error(`failed to fetch Wasm: ${res.status} ${res.statusText}`);
  }
  if (typeof WebAssembly.instantiateStreaming === "function") {
    try {
      await glue.default({ module_or_path: res.clone() });
      return;
    } catch {
      // GitHub Pages or another host may reject instantiateStreaming (MIME).
      // Fall through to ArrayBuffer instantiation.
    }
  }
  const bytes = await res.arrayBuffer();
  await glue.default({ module_or_path: bytes });
}

export async function loadWasmEngine(options = {}) {
  if (cached) return cached;
  if (typeof WebAssembly === "undefined") {
    throw new Error("WebAssembly is not available");
  }
  const glueUrl = options.glueUrl || new URL("./wasm/botvow.js", import.meta.url);
  const wasmUrl = options.wasmUrl || new URL("./wasm/botvow_bg.wasm", import.meta.url);
  const glue = await import(glueUrl);
  await instantiate(glue, wasmUrl, options.wasmBytes);
  cached = {
    engine: "wasm",
    verify(receiptJson, trustedKeysJson, expectedHead) {
      const trust = trustedKeysJson == null || trustedKeysJson === "" ? undefined : trustedKeysJson;
      const head = expectedHead == null || expectedHead === "" ? undefined : expectedHead;
      return parseResult(glue.verify(String(receiptJson), trust, head));
    },
    checkMandate(mandateJson, resultJson) {
      const result = resultJson == null || resultJson === "" ? undefined : resultJson;
      return parseResult(glue.check_mandate(String(mandateJson), result));
    },
    jcs(json) {
      return glue.jcs(String(json));
    },
    jcsSha256(json) {
      return glue.jcs_sha256(String(json));
    },
  };
  return cached;
}

export function resetWasmEngineForTests() {
  cached = null;
}
