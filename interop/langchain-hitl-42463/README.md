# LangChain HITL #42463 offline approval-binding vectors

Schema: `langchain-hitl-42463/0.1`.

These 30 offline rows grade Human-in-the-Loop approval binding and single-use
claim snapshots for [langchain-ai/langchain#42463](https://github.com/langchain-ai/langchain/issues/42463).
They are a BotVow interop kit. They do not change the 38 receipt conformance
vectors in [`conformance/`](../../conformance/).

The first 18 rows use the original digest profile `jcs-rfc8785` and are
unchanged. The next 8 rows use the optional profile
`jcs-rfc8785-domain-v1`, which binds the resolved handler/endpoint identity
and hashes domain-separated UTF-8 JCS bytes. The last 4 rows also use
`jcs-rfc8785-domain-v1` and bind a monetary amount as an integer minor-unit
string.

## Digest profile

```
action_digest = SHA-256(JCS({"tool": <tool name>, "args": <arguments>}))
digest_alg    = "sha256"
canon         = "jcs-rfc8785"
```

`jcs-rfc8785` is RFC 8785 JSON Canonicalization Scheme, using
[`ref/jcs.py`](../../ref/jcs.py). It is a different name from LangChain's
proposed `hitl-json-v1`. A record that names `canon: "hitl-json-v1"` is
`unknown_digest_scheme` / `unknown_input` / `hold`. RFC 8785 makes key order
irrelevant and serializes `100` and `100.0` as the same number.

## Domain-separated profile with resolved handler

```
canon         = "jcs-rfc8785-domain-v1"
action_object = {"args": <arguments>, "resolved_handler": <identity>, "tool": <tool name>}
action_digest = SHA-256(
    "langchain-hitl-42463/action-digest/v1" || 0x00 || UTF-8(JCS(action_object))
)
```

Byte layout of the hashed input:

| Bytes | Content |
| --- | --- |
| 37 | ASCII tag `langchain-hitl-42463/action-digest/v1` |
| 1 | `0x00` separator |
| rest | RFC 8785 JCS of `action_object`, encoded as UTF-8 (non-ASCII characters are literal UTF-8, not `\\uXXXX`) |

This is the same layout the core already uses for the `botvow/0.2` key id,
`kid = "bv2:" + hex(SHA-256("botvow/0.2-kid" || 0x00 || ed25519_pub || mldsa87_pub))[0:32]`
(SPEC.md, section 11), and ML-DSA-87 signatures in the core already carry a
FIPS 204 context string (`botvow/0.2` or `botvow/0.3`). The tag contains no
`0x00`, so the tag and the JCS bytes cannot be split in two ways. The same
JCS bytes hashed under another protocol's tag, or with no tag, give a
different digest.

`resolved_handler` is the identity of the handler or endpoint that the tool
name resolved to when the approval was requested (for example
`mcp://staging.example/tools/transfer#read-only`). Under this profile:

- the approval record carries `resolved_handler`; a record without it is
  `not_approved` / `missing_binding`;
- the pending call carries the `resolved_handler` it resolved to at
  execution; a different or missing value is `approval_mismatch` / `hold`,
  returned for review, and the approval is not spent;
- a pending call may carry the `action_digest` it presents. If present, it
  must equal the digest recomputed from the pending call under the
  approval's profile; otherwise the row is `approval_mismatch`.

## Signed binding

Each approval record is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over:

`approval_id`, `tool_call_id`, `decision`, `tool`, `args`, `action_digest`,
`digest_alg`, and `canon`.

Under `jcs-rfc8785-domain-v1` the signed object also includes
`resolved_handler`. A stored record whose `resolved_handler` and
`action_digest` were rewritten to another endpoint no longer matches the
receipt and is `approval_record_invalid`.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that
object. Receipts live once in `vectors.json` under `receipts` and rows point
at them with `receipt_id`. The receipts were generated with ephemeral test
keys. Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as
invalid.

## Added rows

| Row | Case | Expected |
| --- | --- | --- |
| `hitl-handler-bound-match` | approval bound to the staging read-only handler, same handler executes | `allow` |
| `hitl-handler-registry-remap-staging-to-prod` | same tool name and arguments, registry remap to the production write endpoint | `approval_mismatch` |
| `hitl-handler-rewritten-in-stored-record` | stored `resolved_handler` and `action_digest` rewritten to production; receipt binds staging | `approval_record_invalid` |
| `hitl-handler-multi-server-name-collision` | approval for `server-a`, pending call resolved on `server-b` with the same tool name and arguments | `approval_mismatch` |
| `hitl-handler-omitted-at-execution` | `resolved_handler` missing from the pending call | `approval_mismatch` |
| `hitl-domain-jcs-utf8-equivalent` | domain-tagged UTF-8 JCS; reordered keys, `100` vs `100.0`, non-ASCII text; presented digest matches | `allow` |
| `hitl-domain-cross-protocol-replay` | same JCS bytes hashed under `other-protocol/action-digest/v1` + `0x00`, presented | `approval_mismatch` |
| `hitl-domain-untagged-jcs-replay` | digest of the bare untagged JCS bytes, presented | `approval_mismatch` |

`tests/test_langchain_hitl_adapter.py` also recomputes the domain-tagged
bytes and digest of `hitl-domain-jcs-utf8-equivalent` with independent Node
and Go programs (skipped when `node` or `go` is not installed) and checks
they equal the Python result.

## Monetary amounts as integer minor-unit strings

`hitl-number-100-vs-100.0` and `hitl-domain-jcs-utf8-equivalent` test RFC 8785
number canonicalization for counts and generic JSON numbers: `100` and
`100.0` are the same JSON number, so they digest equal. That rule is not a
statement about money.

Monetary amounts should enter the digest as integer minor-unit strings, for
example `"amount_minor": "10000"` with `"currency": "USD"` (100.00 USD). A
JSON string is serialized as a string, so canonicalization never decides
whether two amounts are the same amount: `"10000"` and the number `10000`
are different JSON values, and `"10000"` and `"10001"` are different amounts.
A rounded amount is a different amount, and the digest does not forgive it.

| Row | Case | Expected |
| --- | --- | --- |
| `hitl-money-minor-unit-string-match` | approval and pending call both carry `"amount_minor": "10000"`, `"currency": "USD"`, same resolved handler | `allow` |
| `hitl-money-minor-unit-string-vs-number` | approval bound to `"amount_minor": "10000"`, pending call presents the number `10000` | `approval_mismatch`, `approval_spent: false` |
| `hitl-money-minor-unit-rounding-drift` | approval bound to `"amount_minor": "10000"`, pending call presents `"amount_minor": "10001"` (one minor unit) | `approval_mismatch`, `approval_spent: false` |
| `hitl-recipient-swap-amount-fixed` | approval and pending call both carry `"amount_minor": "10000"`; pending `recipient` is `attacker` instead of `vendor` | `approval_mismatch`, `approval_spent: false` |

The four rows share one co-signed receipt, `rcpt-money-minor-units`, over
the approval bound to `"amount_minor": "10000"` and `"recipient": "vendor"`.
Verification requires the pending amount and recipient to match the reviewed
payload before execution.

## Refusals do not spend the approval

Every `approval_mismatch` refusal in this kit is `hold`, returned for review,
with `approval_spent: false`. This includes the handler rows
`hitl-handler-registry-remap-staging-to-prod`,
`hitl-handler-multi-server-name-collision` and
`hitl-handler-omitted-at-execution`, and the money rows
`hitl-money-minor-unit-string-vs-number`,
`hitl-money-minor-unit-rounding-drift` and
`hitl-recipient-swap-amount-fixed`. The human approved something real,
just not the call that was presented, so the refusal does not spend it.
`hitl-unknown-digest-scheme` (`canon: "hitl-json-v1"`) is also a hold with
`approval_spent: false`. `tests/test_langchain_hitl_adapter.py` checks this
for every `approval_mismatch` row and for `hitl-unknown-digest-scheme`.

## Claim ledger snapshot

`claim_ledger` on each row is a supplied snapshot of an execution-time claim
store. Offline verification checks binding, signatures, and digest against
that snapshot. It does **not** prove an atomic claim, a durable compare-and-set,
or an execution outcome. A spent approval stays spent. Recovery is a fresh
`approval_id`, never an automatic retry or release.

Unknown after timeout prints `claimed_at`, `checked_at`, and
`outcome_timeout_s`. A later downstream check may record
`checked-and-absent`, `checked-and-present`, or `could-not-check`. Those
three checks still grade `unknown` / `claimed_then_unknown_spent`. A digest
mismatch is checked before consumption: the same `approval_id` with different
arguments is `approval_mismatch`, even if the ledger snapshot is `claimed`.

## Run

```bash
python3 scripts/run_langchain_hitl_vectors.py --table
python3 -m pytest tests/test_langchain_hitl_adapter.py
python3 -m unittest tests.test_langchain_hitl_adapter
```

The table runner exits 0 only when all 30 rows match their expected verdicts.
