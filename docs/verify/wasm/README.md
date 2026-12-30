# Local WebAssembly verifier

These files are built from [`rust/botvow-wasm`](../../../rust/botvow-wasm/) with:

```bash
bash scripts/build_wasm.sh
```

`botvow.org/verify/` loads `/verify/wasm/botvow.js` and `/verify/wasm/botvow_bg.wasm` from this origin. There is no CDN.
