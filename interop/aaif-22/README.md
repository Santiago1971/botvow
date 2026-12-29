# AAIF #22 offline delegated-authority vectors

Schema: `aaif-22/0.1`.

These 24 offline rows map the twelve cases and subcases on
[aaif/wg-identity-and-trust#22](https://github.com/aaif/wg-identity-and-trust/issues/22),
"Delegated-authority conformance cases as an appendix to the Reference
Architecture, with every answer stating its residual". They are an independent
BotVow mapping. They do not change the 38 receipt conformance vectors in
[`conformance/`](../../conformance/).

The issue, opened by `@MarcMolas` and updated through 22 December 2026, asks
each design to cover cases `1`, `2`, `3`, `3a`, `3b`, `4`, `5`, `5a`, `5b`,
`6`, `7` and `8`, and to state the residual of every answer: what the design
knowingly leaves uncovered and which trade-off it accepts.

This kit is an independent BotVow mapping, with no affiliation with AAIF or
the Linux Foundation, no claim of endorsement, and no blockchain. It is not an
AAIF conformance result. Field names other than the case numbers are fixture
names.

## Mapping

Each row is a synthetic scenario. The adapter generates botvow/0.3 hybrid
receipts at runtime from the published demo seeds `botvow-demo-aaif-22-*`.
Those seeds are fictional. Never use them for a real vow. Private keys are
not stored in this directory.

`botvow/0.3` is hybrid-only: each party signs with Ed25519 and ML-DSA-87.
A `revoke` entry follows SPEC.md section 12. An optional RFC 3161 sidecar
target is the 32-byte `log-head` digest in SPEC.md section 13.

Every row reports `case`, `decision` (`allow`, `deny`, `hold`,
`not_evaluable`, or `recorded`), `evidence`, `reason_codes`, and a non-empty
`residual`. `execution_authorized` stays false. This kit records and checks
receipts. It does not run an agent.

| Case | BotVow observable evidence | Residual |
| --- | --- | --- |
| 1 | Parent `revoke` on the botvow/0.3 log; derived grant rejected. A copy ending at the seal still verifies. | Local log copy without `revoke` still verifies unless checked against a pinned `published_head_hash`; does not stop a running agent; propagation bound is external. |
| 2 | Grant object, action, and presentation id checked at use; seen-id replay rejected. | Replay detection across independent relying parties requires sharing the redemption/seen-id store. |
| 3 | Status from the signed log and head-hash match, not agent self-report. Unreachable status source holds. | BotVow does not run a live OCSP/CRL status service; freshness relies on head-hash distribution and optional RFC 3161 anchor. |
| 3a | Verifier high-water mark rejects V1 after V2; enforced rule version and last independently confirmed version recorded apart; lost retained state holds. | Detects rollback only against what this verifier saw; joint restore of status source + witness or unrecovered state loss is not detected locally. |
| 3b | Coarse shared timestamp and no ordering reference: `hold` before the write, `not_evaluable` after both completed. Hold is not recorded as denial. | A hold prevents an effect only if checked before the write; if both already completed without recoverable ordering (and without an RFC 3161 `log-head` anchor), order remains unknown. |
| 4 | Policy attestation records policy id, content hash, version, setter key, and replacement. Timeout is not approval. | BotVow verifies the approval attestation and policy hash offline, not how external key custody protects the policy setter's key. |
| 5 | Each hop's scope, counterparties, expiry, and numeric cap stay `<=` the parent hop. Widening fails closed. | Cross-root amplification from independent roots that share no registry is not prevented locally. |
| 5a | Non-overlapping fixed allocations summing `<=` the aggregate; each party enforces its own share. | Aggregate holds only across parties under the same allocation policy; unused quota in one share cannot serve another. |
| 5b | In-path budget owner co-signs each reservation. Unreserved actions fail. | Budget owner observes all draws on that budget (Case 7 trade-off), must be reachable in-path, and does not cover out-of-band actions bypassing it. |
| 6 | Grant `exp` checked independently of a still-valid Ed25519/ML-DSA-87 signing key. | Receipt `ts` is self-declared unless bounded by an optional detached RFC 3161 timestamp, SPEC.md section 13, or verifier clock policy. |
| 7 | Parties appear as opaque `bv2:` key-id hashes. RFC 3161 imprint is a 32-byte SHA-256 digest. | Holders of the full multi-hop receipt chain still see the intermediate `key_id` graph (no blind/ZK chain interior), and in Case 5b a shared budget owner sees all draws on that budget. |
| 8 | `revoke` records authority, path, and time; pre-revocation receipts still verify; contest and re-issuance are separate chains. A later entry by the revoked key is rejected. | `revoke` is never reversed inside the same log; operational remedies and due process sit outside the receipt format. |

A `revoke` entry is visible only to holders of a copy of the log that includes
it. A shorter copy ending at the seal still verifies. `verify --head` with the
published head of the revoked log reports a mismatch on that shorter copy.
The self-declared `ts` is the author's claim. Hash-chain position, not `ts`,
decides whether an entry is later than `revoke`.

## Optional organizational-accountability mapping (informative)

[`organizational-accountability.json`](organizational-accountability.json)
sits beside the technical table. It is an optional, illustrative
organizational-accountability companion mapping for the 12 cases of
[aaif/wg-identity-and-trust#22](https://github.com/aaif/wg-identity-and-trust/issues/22),
following the suggestion in
[issue comment 8182090170](https://github.com/aaif/wg-identity-and-trust/issues/22#issuecomment-8182090170).

Each case preserves the 5-part distinction: technical verification and
evidence; governing authority; accountable function; operational disposition
and evidenced outcome; residual risk. Example roles such as policy owner,
risk committee, incident response, operations, compliance, or key custodian
are illustrative. They do not impose a fixed enterprise governance structure.

The mapping is `informative_only` and `affects_pass_fail` is false. It stays
completely separate from pass/fail. Technical verdicts remain those of
`vectors.json` and `python3 tools/aaif_22_adapter.py --verify`. Case 7 and
Case 5b residuals stay explicit.

Offline verification is not proof of production conformance or operational enforcement. A technical `HOLD` or `VERIFY OK` does not by itself authorize an operational response.

## Vectors

Two rows per case: the invariant path, then the failure or boundary condition.

- Case 1: `case-1-cascade-revoke-rejects-derived`, `case-1-truncated-copy-without-published-head`
- Case 2: `case-2-matching-grant-first-use`, `case-2-replayed-presentation`
- Case 3: `case-3-fresh-signed-status`, `case-3-unreachable-status-source`
- Case 3a: `case-3a-rollback-v1-after-v2`, `case-3a-restart-lost-high-water`
- Case 3b: `case-3b-hold-before-write`, `case-3b-completed-without-ordering`
- Case 4: `case-4-policy-attestation-in-bounds`, `case-4-approver-timeout-not-approval`
- Case 5: `case-5-narrowing-hops`, `case-5-widening-hop`
- Case 5a: `case-5a-within-fixed-share`, `case-5a-share-exceeded`
- Case 5b: `case-5b-reserved-in-path`, `case-5b-unreserved-action`
- Case 6: `case-6-identity-and-grant-in-force`, `case-6-valid-identity-expired-grant`
- Case 7: `case-7-opaque-key-ids-digest-only`, `case-7-full-chain-shows-key-id-graph`
- Case 8: `case-8-revoke-preserves-prior-acts`, `case-8-unrevoke-rejected`

## What offline replay proves, and what it does not

Offline replay proves that the generated botvow/0.3 logs verify, that a
`revoke` entry rejects a later signature by the revoked key, and that the
reference evaluator states a residual on every row.

It does not prove what a live agent did, that a revocation reached every
relying party, or that a truncated local copy is the published log. A revoke
entry does not stop a running agent. Offline verification is not proof of production conformance or operational enforcement.

## Run

```bash
python3 tools/aaif_22_adapter.py --verify
python3 tools/aaif_22_adapter.py --verify --table
python3 tools/aaif_22_adapter.py --verify --json
python3 -m unittest tests.test_aaif_22_adapter
```

The reference `--verify` command exits 0. `--table` prints `# passed: 24/24`.
All commands are offline. They need ML-DSA-87 (`cryptography>=48`, the `pq`
extra) because botvow/0.3 is hybrid-only.
