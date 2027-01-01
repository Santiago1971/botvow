# UCP #1311 offline intent-reference vectors

Schema: `ucp-1311/0.1`.

These offline rows replay the cases discussed on
[Universal-Commerce-Protocol/ucp#1311](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311),
"[Proposal]: Intent reference extension for dispute evidence".
They are an interop kit. They do not change the 38 receipt conformance vectors
in [`conformance/`](../../conformance/).

## ucp#1312 Checkout-to-Order shape (open Working Draft)

[Universal-Commerce-Protocol/ucp#1312](https://github.com/Universal-Commerce-Protocol/ucp/pull/1312)
is an **open Working Draft**. It is not merged. The shape may change.

At head `e0cf169da48294fa799fbdc3f822be916be0a3a2` the draft names capability
`dev.ucp.common.payment.intent_reference`. Checkout and Order may each carry
optional `intent_reference`. When present, the object requires `scheme` and
`value`:

- `scheme`: reverse-domain identifier (`types/reverse_domain_name.json`).
  Spec examples use `com.example.authorization.sha256`.
- `value`: string, 1 to 512 characters, pattern `^[\x21-\x7E]{1,512}$`
  (visible ASCII, no spaces or control characters).

The schema does not set `additionalProperties` on `intent_reference`. The
Business carries the Checkout `intent_reference` onto the Order unchanged.

Pinned schema copies (Apache License 2.0, Copyright 2026 UCP Authors), with
source URLs and SHA-256:

- [`ucp-1312/payment_intent_reference.json`](ucp-1312/payment_intent_reference.json)
- [`ucp-1312/reverse_domain_name.json`](ucp-1312/reverse_domain_name.json)
- [`ucp-1312/pin.json`](ucp-1312/pin.json)

Short example payloads, using the spec example scheme and value:

- [`checkout.example.json`](checkout.example.json)
- [`order.example.json`](order.example.json)

Stdlib-only checker and shape vectors (separate from the 57 fixture rows in
`vectors.json`):

- [`validate_intent_reference.py`](validate_intent_reference.py)
- [`intent-reference-shape-vectors.json`](intent-reference-shape-vectors.json)

The checker reads the pinned schema constraints, then requires the Order
`intent_reference` to equal the Checkout `intent_reference` byte-for-byte
after RFC 8785 JCS. It does not check BotVow receipts.

One command, from the repository root:

<!-- doc-test -->
```bash
python3 interop/ucp-1311/validate_intent_reference.py
```

Pair check:

```bash
python3 interop/ucp-1311/validate_intent_reference.py \
  interop/ucp-1311/checkout.example.json \
  interop/ucp-1311/order.example.json
```

The proposal adds an optional `intent_reference` object, with
`scheme` (reverse-domain name) and `value` (1 to 512 characters, typically a
digest), on Checkout and Order. Only the reference travels. The authorization
record stays with the buyer's side until the buyer chooses to produce it.

`intent_reference.scheme` and `intent_reference.value` follow the proposal.
The other field names (`checkout_events`, `authorization_record`,
`authorization_status`, `order`) are fixture names, not proposed wire fields.
The grading follows the issue discussion by @Qunlay1, @aeoess, @VoiceScapee and
@maximusrufus, and the later rule that `intent_reference` and a presented AP2
mandate are not sent for the same purchase
([ucp#1311 comment](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311#issuecomment-8211963849)).
A Platform that holds a Checkout Mandate without presenting it may carry the
published scheme `network.luca.ap2.checkout-mandate.1` as `intent_reference`
([ucp#1311 comment](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311#issuecomment-8212629798),
[scheme page](https://luca.network/ucp/schemes/ap2-checkout-mandate/)).
It is not a maintainer decision, and it is not a UCP conformance result.

## What the rows tell apart

The proposal states that a reference alone is not proof of authorization. For
schemes that support verification, a matching reference identifies the
authorization record the Platform referenced at checkout completion. It does not
establish that the authorization was still in force, or that it covered the
order, at that time.

Each row therefore reports three checks side by side:

- `reference_check`: the echo. The Order carries, unchanged, the reference in
  effect when the Checkout completed.
- `in_force_check`: the produced record and separate status evidence, at completion.
- `coverage_check`: the order against the record's limits.

Only the first comes from the echo.

Results:

- `supported` / `pass`: all three checks are established.
- `violated` / `fail`: a named echo refusal, a record that is not the one referenced,
  an authorization expired, withdrawn or revoked before completion, or an order outside the limits.
- `unresolved` / `hold`: evidence is absent, unavailable, undated, stale, or unknown.
  `gap` names what is missing. Unresolved is never reported as supported.

`execution_authorized` is `false` on every row. The kit does not authorize a checkout.

### Echo, absence and scheme

- The value in effect at completion is the one that travels to the Order.
  `update_checkout` replaces the Checkout, so an update that leaves out
  `intent_reference` clears it.
- A changed echo is a named refusal: `reference_truncated`, `reference_reencoded`,
  `scheme_substituted`, `scheme_version_mismatch`, `reference_altered`,
  `reference_not_carried`, `reference_added`, `reference_cleared_but_carried`.
- A scheme identifier names one format. A change that older readers cannot check
  takes a new identifier. The same value under another scheme identifier is
  `scheme_version_mismatch`, never a match by string equality of `value`.
- No `intent_reference` on the Order, or a scheme the reader does not recognize,
  says nothing either way about authorization. Those rows are `unresolved` / `hold`
  (`intent_reference_absent`, `scheme_unrecognized`), not failures.
- A present reference that breaks the schema (scheme not reverse-domain, or
  `value` outside 1 to 512 characters) is `intent_reference_schema_invalid`.

The fixture schemes are `org.botvow.fixture.intent-record` (lowercase hex
SHA-256 of the RFC 8785 JCS of the record) and
`org.botvow.fixture.intent-record-b64` (base64url of the same digest).
UCP defines no scheme. These identifiers are fixtures.

### Status at completion

@aeoess noted that a standing authorization may expire or be withdrawn before
checkout completes, even when its reference stays the same. The rows
`matching-reference-authorization-expired` and
`matching-reference-withdrawn-before-completion` keep the echo matched and
grade the authorization `violated`.

A withdrawal dated after completion does not undo the evidence at completion
(`withdrawn-after-completion-still-evidence`, `pass`). A withdrawal seen only
in a status issued after completion, with no withdrawal time, is
`withdrawal_order_unknown` / `hold`.

Status evidence is a supplied map. It fails closed:

- `status-control-a-explicit-in-force`: dated map with an explicit `in_force`
  entry for `auth-standing-1`. Result: `supported` / `pass`.
- `status-control-b-missing-map`: no status map. Result: `unresolved` / `hold`,
  `authorization_status_missing`.
- `status-control-c-dated-map-omits-record`: dated, fresh map that omits
  `auth-standing-1`. Result: `unresolved` / `hold`,
  `authorization_status_missing_entry`.

An undated map is `authorization_status_undated`. A stale map is
`authorization_status_stale`. A map whose `valid_until` is before completion is
`authorization_status_expired`. An entry that is `null` or has no `status` is
`authorization_status_missing_entry`. A value other than `in_force`,
`withdrawn`, `revoked` or `not_yet_valid` is `authorization_status_unknown`.
None of these pass.

### Cleared-reference provenance

@VoiceScapee noted that the row cleared by an update and correctly absent from
the Order deserves its mirror: absence after an explicit clear and absence
because nothing was ever attached leave the same empty field, but a dispute
reader needs the clearing event behind it (who cleared it, when, and whether
the buyer saw the cleared state before completion).

When the Order has no `intent_reference` and none is in effect at completion,
the verdict is unchanged: `unresolved` / `hold`, `intent_reference_absent`.
An empty Order reference never proves authorization either way. Next to that
verdict, the row now reports `reference_absence_kind`:

- `never_attached`: no update cleared a held reference. `clearing_provenance` is `null`.
- `cleared_by_update`: an `update_checkout` cleared a held reference. The
  clearing update may carry a fixture record `clearing_provenance` with
  `cleared_by`, `cleared_at` (RFC 3339 UTC, not after completion) and
  `buyer_saw_cleared_state` (`true`, `false`, or `null` when unknown).
  `clearing_provenance.status` is:
  - `recorded`: who and when are present, and the record says the buyer saw the cleared state.
  - `buyer_unaware`: who and when are present, and the record says the buyer did not see it.
  - `incomplete`: who or when is missing or invalid, or the buyer observation is unknown.
    `missing_fields` names what is missing.

The paired rows, all `unresolved` / `hold`:

- `cleared-reference-provenance-never-attached`: `never_attached`, `clearing_provenance` `null`.
- `cleared-reference-provenance-recorded`: `cleared_by_update`, status `recorded`, `buyer_saw_cleared_state` `true`.
- `cleared-reference-provenance-incomplete`: `cleared_by_update`, status `incomplete` (`cleared_by` missing, `buyer_saw_cleared_state` `null`).
- `cleared-reference-provenance-buyer-unaware`: `cleared_by_update`, status `buyer_unaware`, `buyer_saw_cleared_state` `false`.

The earlier rows report the same fields: `order-has-no-intent-reference` is
`never_attached`, and `reference-cleared-by-update-and-absent-on-order`, which
supplies no clearing record, is `cleared_by_update` with status `incomplete`.
Their expected results are unchanged. The kit has 57 rows.

`clearing_provenance` sits inside `checkout_events`, so it is part of the
evidence bundle bound by the row's receipt. Changing it after signing is
`tampered_binding` / `fail`.

Offline replay proves that the supplied clearing-event record is bound by the
receipt, and it grades the provenance fields that record carries. It does not
prove runtime UI visibility or live checkout state: `buyer_saw_cleared_state`
is what the supplied record says, not an observation of the buyer's screen.
It does not decide the dispute.

### AP2 boundary

@maximusrufus asked whether, when the scheme is AP2 mandates, `value` carries
the hash of the closed Checkout Mandate or points only at the buyer's own
approval.

After review of [ucp#1312](https://github.com/Universal-Commerce-Protocol/ucp/pull/1312),
the proposal now says `intent_reference` and an AP2 mandate are not sent for
the same purchase. An Order carries one pointer to the buyer's authorization.
`intent_reference` is for purchases where no AP2 mandate is presented. A
Platform that holds a Checkout Mandate without presenting it may carry that
mandate's digest as `intent_reference`, under a scheme that names exactly which
bytes are hashed.
See [ucp#1311 comment](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311#issuecomment-8211963849).

This extension defines no scheme, for AP2 or any other format. The fixture
scheme below is a BotVow fixture identifier, not a scheme defined by UCP or AP2.

@VoiceScapee noted that `ap2-scheme-value-meaning-open` should stay
unresolved. It does: `org.example.ap2-mandates` is a fixture placeholder, not a
scheme defined by AP2, so the row stays `unresolved` / `hold`,
`ap2_value_meaning_unresolved`.

The AP2 rows use a fixture field, `policy.ap2_mandates_extension`.
`delivered_at_completion: true` means the mandate is presented. When that is
true and `intent_reference` is also present, the row is `violated` / `fail`,
`intent_reference_with_ap2_mandate`.

- `ap2-ucp-coexistence-standing-authorization-referenced`: the AP2 extension
  presents the closed Checkout Mandate, and the Order carries no
  `intent_reference`. Result: `supported` / `pass`.
- `ap2-mandate-and-intent-reference-rejected`: the AP2 mandate is presented and
  `intent_reference` is also carried. Result: `violated` / `fail`,
  `intent_reference_with_ap2_mandate`.
- `ap2-closed-checkout-mandate-hash-without-scheme-rule`: the mandate is
  presented and the closed Checkout Mandate hash is also placed in
  `intent_reference`. Result: `violated` / `fail`,
  `intent_reference_with_ap2_mandate`.
- `ucp-platform-held-checkout-mandate-digest-as-intent-reference`: the Platform
  holds the closed Checkout Mandate SD-JWT without presenting it
  (`delivered_at_completion: false`) and carries its
  `network.luca.ap2.checkout-mandate.1` value as `intent_reference`. The digest
  is recomputed from the stored SD-JWT and matches. Result: `supported` / `pass`.
- `ucp-platform-held-checkout-mandate-matches-checkout-receipt-reference`:
  `intent_reference.value` equals the Checkout Receipt `reference`, both
  recomputed from the stored SD-JWT. Result: `supported` / `pass`.
- `ucp-platform-held-checkout-mandate-digest-includes-disclosures`:
  `intent_reference.value` hashes the stored SD-JWT including its disclosure
  and trailing `~`. Result: `violated` / `fail`,
  `intent_reference_digest_mismatch`.
- `ucp-platform-held-checkout-mandate-digest-hex-encoded`:
  `intent_reference.value` is the digest encoded as lowercase hex instead of
  base64url. Result: `violated` / `fail`,
  `intent_reference_encoding_mismatch`.

Scheme `network.luca.ap2.checkout-mandate.1`, published by Luca at
<https://luca.network/ucp/schemes/ap2-checkout-mandate/>. The scheme page
states that these are the AP2#406 Checkout Receipt `reference` bytes:

- The stored Checkout Mandate is an SD-JWT at
  `policy.ap2_mandates_extension.checkout_mandate_sd_jwt`.
- The issuer-signed JWT is selected as
  `presentation.rsplit("~~", 1)[-1].split("~", 1)[0]`.
- `value` is SHA-256 over the ASCII bytes of that issuer-signed JWT, encoded
  as base64url without `=` padding (43 characters).
- The Checkout Receipt fixture field `reference` uses the same bytes, hash
  and encoding.

`policy.ap2_mandates_extension` is inside `policy`, so it is bound by the
row's receipt. Offline replay does not verify AP2 mandate signatures.

## Mapping to BotVow `purchase_mandate` / `check-mandate`

The fixture authorization record uses the `purchase_mandate` limits that
`botvow check-mandate` already checks: `max_amount_minor`, `currency`,
`merchant_allowlist`, `mcc_allowlist`, `not_before`, `expires` and
`max_purchases`. The coverage check applies those rules to the order:
an amount above `max_amount_minor`, a different currency, or a merchant or MCC
outside the allowlist is `order_outside_limits`. A standing authorization whose
earlier uses already reach `max_purchases` is `authorization_reuse_exceeded`.
If `max_purchases` is set and earlier uses are not supplied, the row is
`prior_uses_unavailable` / `hold`.

The kit does not call `check-mandate` on the stored receipts. The receipts bind
the evidence bundle; the mandate rules are applied by this adapter to the
supplied record and order.

## Signed binding

Each row's evidence bundle (`checkout_events`, `completed_at`, `order`,
`known_schemes`, `authorization_record`, `authorization_status`, `policy`)
is bound by a co-signed `botvow/0.3` hybrid receipt (Ed25519 and ML-DSA-87).
The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that bundle.
Receipts live once in `vectors.json` under `receipts`, deduplicated by the
bound digest. Each row names its receipt in `receipt_id`.

The receipts were generated with fresh ephemeral test keys, held in memory only.
Private keys are not in this repository.

A bundle that does not match its receipt is `tampered_binding` / `fail`.
A row with no receipt is `missing_binding` / `fail`.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## Offline limit

Offline replay checks the cryptographic binding, signature integrity, the echo,
and the fixture rules against the records and status snapshots supplied in each
row.

It does **not** prove live checkout or merchant state, that the Platform sent
the reference it claims, that the buyer will produce the record, that a status
source is live, or how a dispute should be decided. Deciding disputes is a
non-goal of the proposal.

No blockchain is used.

## Run

```bash
python3 scripts/run_ucp_1311_vectors.py --table
python3 scripts/run_ucp_1311_vectors.py --json
python3 -m pytest tests/test_ucp_1311_adapter.py
python3 -m unittest tests.test_ucp_1311_adapter
```

The table runner exits 0 only when every row matches its expected verdict.

## Scheme `network.luca.spr.intent-nonce.1` (S01-S19)

@Qunlay1 published 19 test vectors for the scheme `network.luca.spr.intent-nonce.1`
on [ucp#1311](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311#issuecomment-8103667649).

- Spec: <https://luca.network/ucp/schemes/spr-intent-nonce/>
- Vectors: <https://luca.network/ucp/schemes/spr-intent-nonce/vectors.json>

The vectors file is vendored byte for byte as
[`luca-spr-intent-nonce-vectors.json`](luca-spr-intent-nonce-vectors.json),
published by Luca under the Apache License 2.0. SHA-256:

```
1f76dc38cd3498f24237058c5aff70b5ff7bb30c02a4756353f70bc0e4d646d5
```

Anyone can compare it with the published file:

```bash
curl -s https://luca.network/ucp/schemes/spr-intent-nonce/vectors.json | sha256sum
sha256sum interop/ucp-1311/luca-spr-intent-nonce-vectors.json
```

These 19 cases are **not** rows of `vectors.json`. That file keeps its 57
fixture rows unchanged. The Luca cases use the scheme's own result names, and
they carry no BotVow receipt: the sealed SPR intent is checked with the
company's Ed25519 public key supplied in each case.

For this scheme the value is the SPR intent nonce:

```
value = "0x" + SHA-256("luca.intent-nonce/1:" + intent payload hash + ":" + seq)
```

The intent payload hash is the SHA-256 of the intent's RFC 8785 canonical JSON,
in lower-case hexadecimal. `seq` is decimal. The value is `0x` followed by
exactly 64 lower-case hexadecimal characters.

Each case reports three results:

- `reference_check`: `matched`, `malformed`, `mismatch`, `seal_invalid`,
  `not_the_companys_key`, `key_unavailable`, `intent_invalid`, `seq_missing`,
  `record_not_produced`, `scheme_not_this`.
- `in_force_check`, only when the reference matched: `in_force`,
  `not_yet_declared`, `expired`, `withdrawn`, `outside_mandate_period`,
  `unresolved`. Declaration allows 120 seconds of clock difference. A withdrawal
  counts only when the company sealed it, and only when it is not after completion.
- `coverage_check`, only when the reference matched: `within_limits`,
  `currency_differs`, `over_cap`, `payee_differs`, `unresolved`.

When the reference does not match, the other two results are `not_evaluated`.

The checker reads `id` and `input` only. It never reads `expect`.

Replay result: 19/19 match the published `expect` values.

| check | results |
|---|---|
| `reference_check` | 10 `matched`, 2 `malformed`, 2 `mismatch`, 1 `seal_invalid`, 1 `not_the_companys_key`, 1 `scheme_not_this`, 1 `record_not_produced`, 1 `seq_missing` |
| `in_force_check` | 7 `in_force`, 1 `expired`, 1 `withdrawn`, 1 `unresolved`, 9 `not_evaluated` |
| `coverage_check` | 7 `within_limits`, 1 `over_cap`, 1 `currency_differs`, 1 `payee_differs`, 9 `not_evaluated` |

Two cases are worth naming:

- S07 changes the intent after sealing and carries the nonce of the changed
  payload. The result is `seal_invalid`, so the seal is checked before the nonce.
- S19 gives no completion time and no order payee, while the intent names a
  payee. `in_force_check` is `unresolved` and `coverage_check` is `within_limits`.

The total of purchases under one standing intent and the reuse of one nonce are
outside these vectors; the scheme checks them against the company's full set of
records.

## Scheme `network.luca.ap2.checkout-mandate.1` (S01-S05, C01-C17)

Luca published this scheme and 22 vectors at
<https://luca.network/ucp/schemes/ap2-checkout-mandate/>.

The vectors file is vendored byte for byte as
[`luca-ap2-checkout-mandate-1.vectors.json`](luca-ap2-checkout-mandate-1.vectors.json).
SHA-256:

```
2e7da80e83599ec7ee0b49c1f548e500513d64c17c9c206fb6b3e907ed6e1d7f
```

The retrieval record is
[`luca-ap2-checkout-mandate-1.manifest.json`](luca-ap2-checkout-mandate-1.manifest.json)
(source URL, retrieval date 2026-12-30, SHA-256 of the downloaded bytes).

These 22 cases are **not** rows of `vectors.json`. Five selection cases
(S01-S05) check
`presentation.rsplit("~~", 1)[-1].split("~", 1)[0]`. Seventeen cases
(C01-C17) report `reference_check`, `in_force_check` and `coverage_check`.
The checker reads `id` and `input` only.

Replay result: 22/22.

```bash
python3 scripts/run_ucp_1311_vectors.py --table
python3 scripts/run_ucp_1311_vectors.py --luca-only --table
python3 scripts/run_ucp_1311_vectors.py --luca-ap2-only --table
python3 scripts/run_ucp_1311_vectors.py --no-luca --table
```

`--table` prints the 57 fixture rows, then the 19 SPR cases, then the 22 AP2
Checkout Mandate cases, and ends with `# passed: 57/57`, `# luca passed: 19/19`,
`# luca ap2 passed: 22/22` and `# total passed: 98/98`.
`--json` keeps `count` at 57 and adds `luca`, `luca_ap2`, `total_passed` and
`total_count`.
