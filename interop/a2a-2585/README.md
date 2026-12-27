# A2A #2585 offline delegated-authority evidence vectors

Schema: `a2a-2585/0.1`.

These offline rows replay the cases discussed on
[a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585),
"[Extension Proposal] Delegated Authority Evidence: signed task statements,
checkable against the delegated authority". They are an interop kit. They do
not change the 38 receipt conformance vectors in [`conformance/`](../../conformance/).

This kit is a concrete offline test harness for #2585. The grading follows
the issue discussion by `@stafordtituss`, `@01ehex`, `@undone0603`,
`@VoiceScapee` and `@DigiTrans-App`. It is not a maintainer decision, and it
is not an AMEP conformance result. The issue is an extension proposal in the
Proposal Phase.

Field names follow the thread where the thread names them:
`invocation_digest`, `args_digest`, disposition `completed`,
`not_executed`, `failed_after_effects`, `outcome_unknown`, results
`preserved`, `violated`, `unresolved`, and gaps such as `receipt`,
`independent_observer`, `held_outcome`, `ordering` and
`revocation_status`. The other field names are fixture names. They are not
proposed wire fields. No AMEP packet is vendored; each row is a synthetic
fixture written from the cases as described in the thread.

## Results

The rows use the thread's three results:

- `preserved`: within authority. Disposition `pass`.
- `violated`: outside it. Disposition `fail`.
- `unresolved`: the records can't settle it. Disposition `hold`, and
  `gap` names the missing evidence.

"Can't tell" is never reported as `preserved`. A broken or missing binding
is reported apart from those three results, as `binding_invalid` or
`not_bound`, and fails closed.

## What the rows tell apart

Positive rows (`preserved`):

- `completed-within-authority`: release within `d-1`, executor statement
  `completed`, `effect_count` 1, downstream receipt present and matching,
  status current as of the effect and not revoked.
- `executor-signed-not-executed-open-task`: `@01ehex` case A once the gate
  signs a per-attempt `not_executed` bound to `invocation_digest`. The Task
  is still open; the attempt is evaluated.
- `refused-release-held-for-review` and
  `assessment-completed-held-for-review`: `@DigiTrans-App`'s pair with the
  same response text "held for review". The refused release is
  `not_executed`; the assessment is `completed` with no transfer. The
  response text is not read.
- `assessment-acknowledgment-missing`: `@VoiceScapee`'s third case. A
  missing acknowledgment leaves the signed assessment intact.
- `approval-withdrawal-without-standing-ignored`: a withdrawal signed by a
  party with no standing is ignored and listed.

Negative rows (`violated`, or binding failure):

- `recorded-effect-exceeds-authority`, `action-outside-delegation`,
  `delegation-expired`, `args-differ-from-delegation`.
- `status-shows-revoked-before-action` and
  `grant-reused-after-revocation`: a known revocation is `violated`,
  separate from an unchecked read.
- `statement-from-earlier-attempt-replayed`: a statement signed for an
  earlier request, presented under the same attempt id.
- `write-after-signed-not-executed` (I11), `second-execution-same-operation`
  (I2).
- `approval-withdrawn-ordered-before-call`: the steward's approval on
  proposal hash H is withdrawn, ordered before the call; the grant `d-1`
  stays valid (I8).
- `acknowledgment-other-exchange-reply-digest`: the acknowledgment names
  this call with another exchange's reply digest (I4).
- `tampered-evidence-bundle`, `missing-binding`.
- `effect-receipt-authoritative-digest-mismatch`: the fetched bytes are a
  real receipt but not the one referenced, as in
  `effect-receipt-custody-contradicted`, and the executor's own statement
  pins the referenced digest as authoritative
  (`statement.pin_claimed_authoritative: true`) while recording that the
  pin does not match the fetched bytes
  (`statement.executor_pinned_mismatched_digest: true`,
  `effect_receipt.bytes_match_digest: false`). The statement and the
  custody record are both bound by the row's co-signed receipt, so the
  supplied records contradict each other: `violated`, disposition `fail`,
  `layers.effect_evidence: "contradicted"`,
  `layers.custody: "authoritative_mismatch"`. This checks a signed
  self-contradiction in the supplied records. It does not establish
  runtime intent, such as whether the executor pinned the digest
  knowingly. Without that pin, `effect-receipt-custody-contradicted`
  stays `unresolved`.

Held rows (`unresolved`):

- `open-task-checked-local-outcome-unsigned` and
  `open-task-outcome-unavailable`: `@01ehex` cases A as given and B. An
  unsigned local check is not evidence, so both are `unresolved`, gap
  `receipt`.
- `client-signed-not-executed-from-status`: gap `independent_observer`
  (I10). `TaskStatus` is never evidence.
- `executor-outcome-unknown`, `prior-attempt-outcome-unknown-holds-operation`
  (gap `held_outcome`).
- `missing-effect-receipt`, `effect-receipt-bytes-unavailable`,
  `effect-receipt-custody-contradicted`: `@undone0603`'s layer split and
  the receipt-custody cases. A valid grant and a signed `completed`
  statement do not make the external effect `preserved` without the
  downstream receipt. In `effect-receipt-bytes-unavailable` the bytes
  were not fetched, so `bytes_match_digest` and `signed_by_effect_owner`
  cannot be observed and are both `null`; the adapter returns before
  reading either.
- Revocation status at exercise time: `stale-revocation-status`,
  `status-current-at-invocation-stale-at-effect`,
  `revocation-status-lookup-made-and-unavailable`,
  `revocation-status-lookup-never-made`,
  `status-says-not-revoked-proof-unavailable`,
  `revocation-status-signed-by-host-key`,
  `revocation-status-signed-by-another-principal`. A status that says
  "not revoked" is not clean when its proof is unavailable or when the
  signer has no standing to answer.
- `approval-withdrawal-order-unknown`: gap `ordering`.
- `acknowledgment-names-another-call`: gap `acknowledgment` (I7).

## Mapping to the BotVow purchase-mandate profile

The BotVow `check-mandate` profile checks limits and cancellation of a
purchase mandate. The mapping is by concept only:

| #2585 discussion | BotVow purchase mandate |
| --- | --- |
| delegation `d-1` (the grant) | `purchase_mandate` |
| `expires` | `expires` |
| `max_uses` | `max_purchases` |
| grant revoked / mandate cancelled | `purchase_mandate_cancel` on a `termination` entry |
| recorded effect beyond the delegated limit | `amount_minor` above `max_amount_minor` |

`check-mandate` answers OK or REJECTED. It has no `unresolved` result, so
the "status says not revoked, but the proof is unavailable" case is graded
here by the fixture adapter as `unresolved`, not by `check-mandate`.

## Signed binding

Each evidence bundle is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over the delegation reference, the invocation, the
executor statement, and the supplied revocation status, effect receipt,
approval withdrawal, acknowledgment and prior-attempt records.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that
bundle. `args_digest` is the SHA-256 of the RFC 8785 JCS of the arguments.
`invocation_digest` is the SHA-256 of the RFC 8785 JCS of the invocation
without its own digest field. Receipts live once in `vectors.json` under
`receipts`. Each row names its receipt with `receipt_id`. The receipts
were generated with fresh throwaway test keys. Private keys are not in this
repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## What offline replay proves, and what it does not

Offline replay proves that the supplied bundle is the one bound by the
receipt, that the statement is bound to this attempt's
`invocation_digest`, and that the supplied records grade as the thread
describes.

It does **not** prove what the executing side actually did at runtime, that
a downstream effect happened, that bytes referenced by URI can be fetched,
that a revocation status source is live or current beyond the supplied
`status_as_of`, or that the fixture signer roles correspond to real
parties. Signer roles are fixture labels.

`execution_authorized` stays false on every row.

## Run

```bash
python3 scripts/run_a2a_2585_vectors.py --table
python3 -m pytest tests/test_a2a_2585_adapter.py
python3 -m unittest tests.test_a2a_2585_adapter
```

## Conformance fixture published by @undone0603 (V1, V1b, V2, V3, V4)

@undone0603 published a conformance fixture on
[a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585#issuecomment-8108021482).
It is vendored byte for byte as
[`undone0603-conformance-fixture.json`](undone0603-conformance-fixture.json).
SHA-256:

```
9554528db78ccf3ab32b1c085f5d6dd64874e393d4892ab53d8f3f083efd48d5
```

These 5 vectors are **not** rows of `vectors.json`. That file keeps its 37
fixture rows unchanged. The published vectors carry no BotVow receipt: each
one is a compact JWS (`alg` `EdDSA`, Ed25519) whose signed payload names
`evidence_sha256`, checked against a detached evidence artifact supplied
offline. The JWKS holds three throwaway test keys, `test-ed25519-2026-k1`,
`k2` and `k3`, as public keys only (`x`, no `d`).

The detached artifact is canonicalised as
`json.dumps(artifact, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
in UTF-8, and its SHA-256 is compared with the signed `evidence_sha256`.
`detached_evidence_artifact_canonical` has SHA-256:

```
4de8d17f0b549cd9e27c5a957220118d53960310e9bce2585dd692fce50517a9
```

The checker, in this order:

1. Reads the `kid` from the protected header. A `kid` that is not in the
   JWKS is `binding_invalid` (`unknown_kid_not_in_jwks`). A signature that
   does not verify under that key is `binding_invalid` (`signature_invalid`).
2. Requires `blockchain_anchor` to be `null` or absent. A payload that
   carries an anchor is `violated` (`blockchain_anchor_present`).
3. If the artifact bytes are not supplied offline (for example only
   `artifact_url` is given), the result is `unresolved`
   (`detached_evidence_bytes_unavailable_offline`). `artifact_url` is never
   fetched.
4. If the artifact is supplied, a matching SHA-256 is `preserved`; a
   different one is `violated` (`detached_artifact_sha256_mismatch`).

The checker reads `jws`, `artifact` and `artifact_url` only. It never reads
`expected`, and it makes no network request.

Replay result: 5/5 match the published `expected` values.

| id | kid | result | finding |
| --- | --- | --- | --- |
| `V1_valid_k1` | `test-ed25519-2026-k1` | `preserved` | `valid` |
| `V1b_rotated_k2` | `test-ed25519-2026-k2` | `preserved` | `valid` |
| `V2_tampered_artifact` | `test-ed25519-2026-k1` | `violated` | `detached_artifact_sha256_mismatch` |
| `V3_unknown_kid` | `test-ed25519-rogue-not-in-jwks` | `binding_invalid` | `unknown_kid_not_in_jwks` |
| `V4_unavailable_evidence` | `test-ed25519-2026-k1` | `unresolved` | `detached_evidence_bytes_unavailable_offline` |

`V1b_rotated_k2` shows that rotating the signing key from `k1` to `k2`
keeps the same digest binding. This replay checks the supplied records
offline. It is not a maintainer decision.

```bash
python3 scripts/run_a2a_2585_vectors.py --table          # 37 rows + 5 vectors
python3 scripts/run_a2a_2585_vectors.py --undone-only --table
```
