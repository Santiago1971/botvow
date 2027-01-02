# Security

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

BotVow receipts are verified offline. A malformed or hostile document must be rejected with a structured error. The verifier must not panic, crash, or raise an unhandled exception.

## Reporting

Report a suspected vulnerability privately to `hmv@mail.grokbot.com`. Do not open a public issue for an unfixed security problem.

## Go fuzz targets

The independent Go verifier in [`go/botvow`](go/botvow/) ships native fuzz targets:

- `FuzzVerify` feeds arbitrary bytes to `VerifyChain`.
- `FuzzParseReceipt` feeds arbitrary bytes to the receipt JSON parser.
- `FuzzCanonicalJSON` feeds arbitrary bytes to `CanonicalizeJSON` (parse + RFC 8785 canonical form).
- `FuzzCanonicalize` runs the same canonical JSON target, kept so older commands still work.

The seed corpus is read from [`conformance/vectors`](conformance/vectors/) and also covers truncated JSON, trailing garbage, deep nesting, corrupt signatures and keys, algorithm and format confusion, broken `prev_hash` links, missing fields, invalid UTF-8, floats, and duplicate keys. A valid conformance vector that is passed unchanged must stay valid.

```bash
cd go/botvow
go test ./...
go test -fuzz=FuzzVerify -fuzztime=5s
go test -fuzz=FuzzParseReceipt -fuzztime=5s
go test -fuzz=FuzzCanonicalJSON -fuzztime=5s
go test -fuzz=FuzzCanonicalize -fuzztime=5s
```

`go test ./...` runs the seed corpus. A crash is a test failure. The **Fuzz** workflow runs each Go target for about 30 seconds on push to `main` and on a weekly schedule.

## Cross-runtime adversarial suites

Python and Node run the same classes of hostile input. Python also runs a stdlib mutation harness over the conformance vectors with a fixed seed:

```bash
python3 -m pytest tests/test_adversarial.py
python3 -m unittest tests.test_fuzz_harness
node --test tests/test_adversarial.mjs
```

Each case must produce a structured rejection. The playground signer interoperability check is:

```bash
node tests/test_playground_interop.mjs
```

That test signs a `botvow/0.1` receipt with [`js/botvow-sign-browser.mjs`](js/botvow-sign-browser.mjs) and verifies it in Python, Node, Go and the browser verifier, then confirms that a 1-character tamper is rejected by all four.

## Key pinning (`--trusted-keys`)

`--trusted-keys PATH` is an additive verification policy. It does not change botvow/0.1 or botvow/0.3 receipts. The verifier first checks signatures, hashes and chain rules. If that succeeds, every genesis signer must match a pinned public key or `sha256:<hex>` fingerprint. A missing signer fails with `untrusted_key` and a non-zero exit. The same policy is available on the Python CLI, the Go CLI, the Node CLI (`node js/cli.mjs verify`) and the GitHub Action input `trusted-keys`.

The canonical fingerprint is SHA-256 of the normalised public key material: the 32-byte Ed25519 key, or Ed25519 concatenated with ML-DSA-87 for a hybrid party. Python, Go and Node print and accept the same `sha256:<hex>` value.

`botvow keygen --profile auto|ed25519|pq` writes the private key with mode 600 and prints only paths, the profile and the fingerprint.

## Key rotation and revocation

A trust-store entry may be a Sprint 12 fingerprint string or public-key object, or an object with optional lifecycle fields: `label`, `not_before`, `not_after`, `revoked_at` and `revoked`. Timestamps are ISO-8601 UTC. An unparseable `not_before`, `not_after` or `revoked_at` fails when the store is loaded.

Cryptographic verification still runs first. If a genesis signer is missing from the store, verification fails with `untrusted_key`. Each receipt entry timestamp is then compared with the matching store entry:

- `revoked: true` with no `revoked_at` rejects every timestamp with `key_revoked`.
- `revoked_at` rejects a receipt whose timestamp is equal to or later than that instant with `key_revoked`. A receipt strictly earlier than `revoked_at` stays auditable, then `not_before` and `not_after` still apply.
- `not_before` rejects an earlier timestamp with `key_not_yet_valid`.
- `not_after` rejects a later timestamp with `key_expired`. The window `[not_before, not_after]` is inclusive.

To rotate a key, pin the old key and the new key together and overlap their `not_before` / `not_after` windows so receipts signed during the handover still verify. To revoke a compromised key and keep historical receipts auditable, set `revoked_at` to the compromise time. Use `revoked: true` with no `revoked_at` when every receipt from that key must fail. `--json` reports the exact error code. Python `verify`, `chain`, `inspect` and `export`, the Go CLI, and the Node CLI (`node js/cli.mjs`) apply the same rules. Shared cases live in [`tests/trust_store_vectors.json`](tests/trust_store_vectors.json).

## Release artifacts, provenance, signatures and SBOM

GitHub Release v0.6.1 and later `v*` releases attest the five static Go CLI binaries and the Python wheel and sdist. Earlier releases have checksums only.

The next `v*` release, built by [`release-go.yml`](.github/workflows/release-go.yml) and [`publish.yml`](.github/workflows/publish.yml), also keyless-signs each uploaded asset with cosign. Each signature is a `.sigstore.json` bundle next to the file. Those workflows do not create a tag or a release. Existing releases are not rewritten here. The **Provenance backfill** workflow stays manual.

Verify a downloaded file with the GitHub CLI:

```bash
gh attestation verify botvow-linux-amd64 --repo Santiago1971/botvow
gh attestation verify botvow-0.6.1-py3-none-any.whl --repo Santiago1971/botvow
gh attestation verify botvow-0.6.1.tar.gz --repo Santiago1971/botvow
```

Replace the versioned wheel and sdist names with the files from that release. A successful check prints the workflow identity and the commit that built the file. `sha256sum -c SHA256SUMS.txt` still checks the Go binaries. The Python release also attaches `SHA256SUMS-python.txt`.

After the next signed `v*` release, verify a cosign bundle with the workflow identity that produced it:

```bash
cosign verify-blob \
  --bundle botvow-linux-amd64.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/Santiago1971/botvow/\.github/workflows/release-go\.yml@' \
  botvow-linux-amd64
```

Use `publish.yml` in the identity regexp for the Python wheel, sdist, SBOM and checksums.

Each of those releases also attaches a CycloneDX JSON SBOM: `botvow-go.cdx.json` for the Go module and `botvow-python.cdx.json` for the Python distributions. Open the file and read `bomFormat` (`CycloneDX`), `specVersion`, and the `components` list (`name`, `version`, `purl`). The SBOM is an inventory of the build inputs. It is not a receipt and it does not replace `botvow verify`.

The same `v*` release workflows also attach the Sigstore provenance bundles as GitHub Release assets: `botvow-go.intoto.jsonl` for the five static Go binaries and `botvow-python.intoto.jsonl` for the wheel and sdist. OpenSSF Scorecard looks for those `*.intoto.jsonl` files on the release. `gh attestation verify` remains the check that binds a downloaded file to the workflow identity.

To attach those bundles to an existing release that already has attestations, run the **Provenance backfill** workflow (`workflow_dispatch`, input `tag`, default `v0.6.1`). It downloads the current release binaries and the matching PyPI wheel and sdist, runs `gh attestation download` for each file, concatenates the bundles into the two `.intoto.jsonl` assets, and uploads them with `gh release upload --clobber`. It does not create a release, create a tag, or rebuild any artifact.

A receipt is technical evidence, with no guaranteed legal value. Demo keys are fictional.
