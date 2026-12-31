# Node TypeScript verify

From the repository root (Node 20+): `node --experimental-strip-types examples/node-verify/verify.ts examples/action/valid.json` prints `OK`.
The same command on [`examples/action/tampered.json`](../action/tampered.json) prints `REJECTED`.
Types for `js/botvow.mjs` are in [`js/botvow.d.mts`](../../js/botvow.d.mts). Sample keys are fictional.
