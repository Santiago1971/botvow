# BotVow roadmap

No dates are promised. Each phase is done when its checks pass.

## Milestone v0.6.1

Package release v0.6.1 consolidates Sprints 17–19. Receipt wire formats remain botvow/0.3 and botvow/0.1.

- [x] WebAssembly verifier from `rust/botvow` via `rust/botvow-wasm`, preferred engine on `botvow.org/verify/` with JS fallback
- [x] ML-DSA-87 verification in the browser through the WASM engine
- [x] WASM CI parity: 38/38 conformance, 25+7 JCS and 9/9 Trust Store
- [x] Typed Python package `tools/botvow/` with `py.typed` and `mypy --strict` on the public API
- [x] Async `averify` / `asign` and async `BotVowMCP`
- [x] Build provenance attestations and CycloneDX SBOM on GitHub Releases

## Milestone v0.6.0

Package release v0.6.0 consolidates Sprints 14–16. Receipt wire formats remain botvow/0.3 and botvow/0.1.

- [x] Pure-Rust signer, verifier, `audit_chain`, RFC 8785 JCS and Trust Store lifecycle in `rust/botvow`
- [x] Four-language bidirectional CI interoperability: Python, Go, Rust and Node/Browser
- [x] Idiomatic Go `net/http` middleware in `go/botvow` with optional Trust Store enforcement
- [x] IETF Internet-Draft RFC 7942 implementation status, RFC 8785 notes and Security Considerations (prepared, not submitted)
- [x] Multi-language Dev-first quickstart tabs and CI-verified interoperability matrix on `botvow.org/dev/` (PT/EN/FR)

## Milestone v0.5.1

Package release v0.5.1 prepares the Sprint 12–15 trust-store, Rust and Internet-Draft work. Receipt wire formats remain botvow/0.3 and botvow/0.1.

- [x] Additive `--trusted-keys` key pinning on Python, Go, Node and the GitHub Action
- [x] Trust-store `not_before` / `not_after` / `revoked_at` / `revoked` lifecycle rotation and revocation
- [x] Shared cross-language vectors in `tests/trust_store_vectors.json`
- [x] `botvow keygen --profile auto|ed25519|pq`
- [x] Node CLI (`js/cli.mjs`)
- [x] Pure-Rust verifier in `rust/botvow` (38/38 conformance, JCS and trust-store vectors)
- [x] Pure-Rust native signer for botvow/0.1 and botvow/0.3, plus `audit_chain`
- [x] 4-way bidirectional interop: Rust-signed receipts verify in Python, Go, Node and Rust
- [x] IETF Internet-Draft RFC 7942 implementation status (prepared, not submitted)

## Milestone v0.5.0

Package release v0.5.0 consolidates the v0.4.x work and the distribution pieces below. Receipt wire formats remain botvow/0.3 and botvow/0.1.

- [x] Go SDK native signer for botvow/0.1 and botvow/0.3, plus chain auditor
- [x] Static multi-platform CLI binaries on GitHub Releases, with `SHA256SUMS.txt`
- [x] Minimal multi-stage `Dockerfile` (`golang` → `scratch`) for CI/CD and Kubernetes
- [x] A2A/HTTP receipts example (`examples/a2a-receipts/`)
- [x] `/verify/` interactive playground and 4-way interop
- [x] Reusable GitHub Action `@v0.5.0`
- [x] Strict TypeScript `.d.ts` declarations
- [x] CLI `demo`, `inspect`, `chain` and `export`
- [x] Go native fuzz (`FuzzVerify`, `FuzzCanonicalize`) and Python/Node adversarial suites

## Phase 1 — Prototype (this repository, v0.1)
- [x] Format botvow/0.1, JSON Schema, reference verifier in Python
- [x] Bot 2 Bot sample and open-door sample (Bot + agent of another AI, same rules)
- [x] Tamper tests and same-rules tests (own rules / exceptions rejected, even co-signed)
- [x] JavaScript verifier (browser and Node)
- [x] Local MCP server with `create_vow`, `verify_vow` and `check_mandate` (stdio; the receipt is the source of truth)
- [x] CLI `demo`, `inspect`, `chain` and `export` (JSONL, CSV, OpenTelemetry)
- [x] A2A binding (chain as task metadata)

## Phase 2 — Test
- [x] RFC 8785 conformance tests for the canonical form (CI-tested across Python, Node.js and Go, including UTF-16 key order, escaping, integers, and float/NaN handling; see `tests/jcs_vectors.json`)
- [x] Optional trusted timestamp (RFC 3161) for a published head hash (see `anchors/`)
- [ ] Optional head-hash anchoring in a transparency log
- [x] botvow/0.2: double signature Ed25519 + ML-DSA-87 (SPEC.md section 11), Python and browser verifiers, cross-language vectors; 0.1 receipts stay verifiable
- [x] Strict TypeScript declarations, reusable GitHub Action verify, `/verify/` playground with 4-way interop, Go `FuzzVerify` / `FuzzCanonicalize`, Python and Node adversarial suites, and `SECURITY.md`
- [ ] botvow/0.2 creation in the browser (/criar/ still creates 0.1)
- [ ] Independent review of the ML-DSA fallback used in browsers without native ML-DSA (@noble/post-quantum is not audited)
- [ ] Key binding to a domain or signed A2A Agent Card
- [ ] External review by independent developers

## Phase 3 — Open launch
- [ ] Project page and documentation in English and Portuguese
- [ ] Trademark check (EUIPO, INPI, USPTO) and legal opinion before any wider launch
- [ ] Invite Bot builders and agent platforms to implement the same rules
- [ ] No fees: the goal is adoption
