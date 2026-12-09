#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Makes the Node-side cross vectors ONCE: js-v02-valid.json and js-v02-pq-sig-tampered.json.
// Existing files are kept unless --force. Run: node tests/vectors/make_js_vectors.mjs [--force]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canon, kidV2, verifyReceipt } from '../../docs/js/verify.js';
import { ml_dsa87 } from '../../docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js';
import { buildV02 } from './build_v02.mjs';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const force = process.argv.includes('--force');
const out = (name, log) => {
  const p = path.join(DIR, name);
  if (fs.existsSync(p) && !force) return console.log('kept   ', name);
  fs.writeFileSync(p, JSON.stringify(log, null, 2) + '\n'); console.log('written', name);
};
const log = await buildV02({ subtle: globalThis.crypto.subtle, ml: ml_dsa87, canon, kidV2 }, 'botvow/0.2 vector made in Node (fictional)');
const r = await verifyReceipt(log, globalThis.crypto.subtle, { pq: 'noble' });
if (!r.ok) throw new Error('self-check failed: ' + JSON.stringify(r));
out('js-v02-valid.json', log);
const valid = JSON.parse(fs.readFileSync(path.join(DIR, 'js-v02-valid.json'), 'utf8'));
const t = JSON.parse(JSON.stringify(valid));
const s = t[2].signatures.find((x) => x.alg === 'ML-DSA-87');
const raw = Buffer.from(s.sig, 'base64url'); raw[0] ^= 1; s.sig = raw.toString('base64url');
for (let i = 2; i < t.length; i++) {
  if (i > 2) t[i].prev_hash = t[i - 1].entry_hash;
  const { entry_hash, ...noHash } = t[i];
  t[i].entry_hash = Buffer.from(await globalThis.crypto.subtle.digest('SHA-256', canon(noHash))).toString('hex');
}
out('js-v02-pq-sig-tampered.json', t);
