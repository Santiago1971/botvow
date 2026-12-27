# AP2 #346 offline consume-once and lookup vectors

Schema: `ap2-346/0.1`.

These offline rows replay the cases discussed on
[google-agentic-commerce/AP2#346](https://github.com/google-agentic-commerce/AP2/issues/346),
"[Bug]: Verifiers never consume an accepted closed Payment Mandate; one user
consent can be redeemed for multiple payments". They are an interop kit. They
do not change the 38 receipt conformance vectors in [`conformance/`](../../conformance/).

The grading follows the issue discussion by `@FutureEnterprises`,
`@AAkhtanin`, `@VoiceScapee` and `@taheri-h`. It is not a maintainer decision,
and it is not an AP2 conformance result. The issue is open.

Field names follow the thread where the thread names them: `transaction_id`
(the checkout JWT hash), `mandate_already_used`, the occurrence key
`K = (authenticated merchant account, Checkout.id, "payment")`, and the
next-check time. The other field names are fixture names. They are not
proposed wire fields. Each row is a synthetic scenario written from the cases
as described in the thread.

## The rule the rows apply

A closed Payment Mandate that verifies is not, by itself, the first
presentation of that consent. `aud` and `nonce` show that a presentation was
made for this verifier; they do not show that it is the first one. The rows
therefore keep a verifier-side occurrence ledger, keyed on the durable,
merchant-scoped occurrence `K`, and apply these rules:

- `K` is derived from the verified checkout context. The checkout JWT hash
  stays document evidence: re-signing the same checkout changes
  `transaction_id` but not `K`. A caller-supplied occurrence label is ignored.
  The merchant account survives signing-key rotation.
- The reservation is unique on `K`, not on `(K, terms)`. The first redeem of
  an unused `K` reserves it and creates one receipt. A later redeem of the
  same `K` with the same terms is `mandate_already_used`. The same reserved
  `K` with a changed amount, currency or payee is a conflict
  (`occurrence_terms_conflict`). Both refusals are recorded as signed refusal
  records (`refusal_recorded: true`).
- For recurring payments, `K = (merchant_account, subscription_id,
  installment_id)`. The next agreed installment is separately payable even
  with the same amount, currency and payee; a retry of that installment,
  including a re-signed one, is refused.
- The ledger survives a restart. Unreadable history is not an unused
  occurrence: the redeem is held (`occurrence_history_unreadable`).
- A presentation that fails an earlier check (checkout signature, mandate
  signature, `transaction_id` mismatch, `aud`/`nonce`, mandate terms) is
  `refused_before_boundary` and does not exercise the consume-once boundary.

Lookups are read-only. No lookup initiates a payment or creates a receipt.
For the same occurrence and payload, the rows separate:

| Lookup result | `native_verdict` | still open |
| --- | --- | --- |
| original receipt recovered | `original_receipt_recovered` | nothing |
| consumption confirmed, debit unknown | `consumption_confirmed_debit_unknown` | `debit`, `receipt` |
| debit recorded, original receipt unavailable | `debit_recorded_receipt_pending` | `receipt` |
| lookup unavailable, no prior evidence | `consumption_unknown` | `consumption`, `debit`, `receipt` |
| lookup unavailable after verified consumption and debit | `prior_evidence_retained` | `receipt` |

Evidence is monotonic: a lookup outage changes what the caller can learn
next, not what the caller already verified. A lookup for the same occurrence
with a different payload is a replay (`replay_refused`) and its refusal is
recorded.

## Open-ended mandates with variable amounts

Follow-up by `@taheri-h`: for an open mandate the verifier also keeps a running
total checked against the signed cumulative cap, reserved atomically with the
occurrence. A redeem whose signed mandate carries an open mandate (fixture
field `open_mandate`: `id`, `cumulative_cap_minor`, `currency`) is checked
against the committed total of that open mandate. The open mandate is scoped to
the authenticated merchant account, `M = (merchant_account, open_mandate_id)`.
The committed total is the sum of the amounts of the occurrences reserved under
`M`. Each charge is still its own occurrence `K`.

- The cap check and the reservation of `K` are one atomic commit. The amount is
  added to the committed total only when `K` is reserved and the receipt is
  created. A charge that brings the total exactly to the cap is accepted.
- Two charges on distinct occurrences that each fit the remaining cap, but
  together exceed it, cannot both commit: one is accepted, the other is
  `cap_exceeded` (`cumulative_cap_exceeded`), with a signed refusal record.
- A charge that is refused (earlier check, `mandate_already_used`,
  `occurrence_terms_conflict`, `cap_exceeded`, or a currency different from the
  signed cap currency, `open_mandate_currency_mismatch`) or that fails before
  commit (`failed_before_commit`) adds nothing to the committed total and does
  not reserve `K`.
- The committed total is derived from the occurrence ledger, so it survives a
  restart with it. When the history is unreadable the committed total is
  unknown, not zero: the redeem is held (`occurrence_history_unreadable`).

Each open-mandate step reports `committed_total_minor` and
`remaining_cap_minor` after that step (`null` when the history is unreadable).

## Post-commit settlement failure and cap release

Follow-up agreed with `@Santiago1971` on
[comment 8119849157](https://github.com/google-agentic-commerce/AP2/issues/346#issuecomment-8119849157):
releasing a previously committed amount (for example 6000 against a 10000 cap)
back to the remaining cap requires its own explicit signed release record.
That record is tied to `M = (merchant_account, open_mandate_id)` and the
original occurrence `K`. The running total remains auditable offline as
`sum(committed) - sum(released)`.

- A signed release restores the released amount to the remaining cap. A later
  charge that fits the restored remainder can succeed on a new occurrence.
- `K` stays permanently consumed. Replaying `K` after a release still returns
  `mandate_already_used`.
- A second release for the same `K` is refused (`release_already_recorded`) so
  it cannot inflate the remaining cap.
- An unsigned or missing release record does not restore the cap.
- Ambiguous timeout: without an explicit signed settlement-failure or release
  record, the verifier keeps the amount committed. A timeout step
  (`timeout_no_release`) does not release. A later charge is still checked
  against the unrestored committed total.

## Mandate expiry

Compare `mandate.open_mandate.expires_at` (RFC 3339 UTC) against an explicit
step timestamp (`presented_at`) so offline replay stays deterministic. Wall
clock time is not used.

- A charge arriving after `expires_at`, even if it fits under the cap, is
  refused as `open_mandate_expired`, with a signed refusal record, no receipt,
  and the committed total unchanged.
- A charge presented at `expires_at` itself is not after expiry and can still
  be accepted if the other checks pass.
- Existing rows that omit `expires_at` keep the previous cap rules.

## Rows

45 rows: 5 positive, 7 replay, 3 terms conflicts, 3 identity boundary,
2 earlier refusals, 6 lookups, 2 binding failures, 11 open-mandate
cumulative cap, 4 release, 2 expiry.

- Positive: `first-presentation-accepted`, `new-checkout-succeeds`,
  `next-installment-same-amount-accepted`,
  `lookup-original-receipt-recovered`,
  `lookup-unused-occurrence-not-consumed`.
- Replay: `byte-identical-replay-refused`,
  `aud-nonce-valid-second-presentation-refused`,
  `lost-receipt-delivery-fresh-authorization-refused`,
  `resigned-checkout-same-occurrence-refused`,
  `race-two-signed-checkouts-one-occurrence`,
  `restart-retains-reservation`, `installment-retry-resigned-refused`.
- Conflicts: `same-occurrence-changed-amount-conflict`,
  `same-occurrence-changed-currency-conflict`,
  `same-occurrence-changed-payee-conflict`.
- Identity: `caller-supplied-occurrence-label-ignored`,
  `merchant-key-rotation-same-account-refused`,
  `unreadable-history-not-unused`.
- Verification: `transaction-id-mismatch-refused-before-boundary`,
  `checkout-signature-invalid-refused-before-boundary`.
- Lookups: `lookup-consumption-confirmed-debit-unknown`,
  `lookup-debit-recorded-receipt-pending`,
  `lookup-same-occurrence-different-payload-refused`,
  `lookup-unavailable-no-prior-evidence`,
  `lookup-unavailable-after-verified-debit`,
  `lookup-unavailable-after-verified-consumption-only`.
- Binding: `tampered-ledger-binding`, `missing-binding`.

- Cumulative cap: `open-mandate-concurrent-cap-race`,
  `open-mandate-refused-before-boundary-does-not-consume-cap`,
  `open-mandate-failed-before-commit-does-not-consume-cap`,
  `open-mandate-oversized-refusal-does-not-consume-cap`,
  `open-mandate-terms-conflict-does-not-consume-cap`,
  `open-mandate-replay-does-not-count-twice`,
  `open-mandate-cumulative-progression-exact-cap`,
  `open-mandate-charge-over-remaining-cap-refused`,
  `open-mandate-restart-retains-cumulative-total`,
  `open-mandate-unreadable-history-holds-cumulative-total`,
  `open-mandate-currency-mismatch-does-not-consume-cap`.

- Release: `open-mandate-signed-release-restores-remaining-cap`,
  `open-mandate-replay-after-release-still-consumed`,
  `open-mandate-second-release-does-not-inflate-cap`,
  `open-mandate-timeout-without-release-keeps-committed`.
- Expiry: `open-mandate-expired-charge-refused`,
  `open-mandate-charge-before-expiry-accepted`.

The race rows (`race-two-signed-checkouts-one-occurrence` and
`open-mandate-concurrent-cap-race`) serialize the two presentations in the
order listed; the atomic reservation lets one win. They do not run concurrent
processes. The JSON fixture stays deterministic.

A separate unit test in `tests/test_ap2_346_adapter.py` runs two Python
subprocesses against one temporary SQLite ledger. Both present 6000 against a
10000 cap. The test asserts 1 receipt, 1 `cap_exceeded`, and committed total
6000. That race is not a `vectors.json` row.

## Signed binding

Each scenario (ledger readability, ledger, ordered steps) is bound by a
co-signed `botvow/0.3` hybrid receipt (Ed25519 and ML-DSA-87). The receipt
`payload_sha256` is the SHA-256 of the RFC 8785 JCS of those inputs. Receipts
live once in `vectors.json` under `receipts`. Each row names its receipt with
`receipt_id`. The receipts were generated with fresh throwaway test keys.
Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## What offline replay proves, and what it does not

Offline replay proves that the supplied scenario is the one bound by the
receipt, and that the consume-once, conflict, identity, lookup, cumulative cap,
release and expiry rules above grade the supplied steps as the thread
describes.

It does **not** prove settlement, that a payment was made, that a real AP2
verifier keeps such a ledger, or that the fixture signatures correspond to
real parties. The checkout and mandate signature flags, the signed cap, the
`commit: "failed"` marker, the signed release flag, `expires_at` and
`presented_at` are fixture inputs. A created receipt is not settlement
evidence. An offline receipt does not replace the verifier-side consumption
record. A signed release record in these rows is a fixture assertion that the
release was signed; it is not a live settlement reversal.

`execution_authorized` and `settlement_proven` stay false on every row.

## Run

```bash
python3 scripts/run_ap2_346_vectors.py --table
python3 scripts/run_ap2_346_vectors.py --json
python3 -m unittest tests.test_ap2_346_adapter
```

The runner exits 0 when all 45 rows match their frozen expectations, and 1
otherwise. The adapter never reads `expected`.
