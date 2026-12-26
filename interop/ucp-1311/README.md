# UCP #1311 offline intent-reference vectors

Schema: `ucp-1311/0.1`.

These offline rows replay the cases discussed on
[Universal-Commerce-Protocol/ucp#1311](https://github.com/Universal-Commerce-Protocol/ucp/issues/1311),
"[Proposal]: Intent reference extension for dispute evidence".
They are an interop kit. They do not change the 38 receipt conformance vectors
in [`conformance/`](../../conformance/).

The proposal adds an optional `intent_reference` object, with
`scheme` (reverse-domain name) and `value` (1 to 512 characters, typically a
digest), on Checkout and Order. Only the reference travels. The authorization
record stays with the buyer's side until the buyer chooses to produce it.

`intent_reference.scheme` and `intent_reference.value` follow the proposal.
The other field names (`checkout_events`, `authorization_record`,
`authorization_status`, `order`) are fixture names, not proposed wire fields.
The grading follows the issue discussion by @Qunlay1, @aeoess, @VoiceScapee and
@maximusrufus. It is not a maintainer decision, and it is not a UCP conformance
result.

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

### Open question

@maximusrufus asked whether, when the scheme is AP2 mandates, `value` carries
the hash of the closed Checkout Mandate or points only at the buyer's own
approval. The row `ap2-scheme-value-meaning-open` leaves that open:
`unresolved` / `hold`, `ap2_value_meaning_unresolved`.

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
