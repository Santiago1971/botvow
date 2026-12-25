# LangChain HITL #42463 offline approval-binding vectors

Schema: `langchain-hitl-42463/0.1`.

These 18 offline rows grade Human-in-the-Loop approval binding and single-use
claim snapshots for [langchain-ai/langchain#42463](https://github.com/langchain-ai/langchain/issues/42463).
They are a BotVow interop kit. They do not change the 38 receipt conformance
vectors in [`conformance/`](../../conformance/).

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

## Signed binding

Each approval record is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over:

`approval_id`, `tool_call_id`, `decision`, `tool`, `args`, `action_digest`,
`digest_alg`, and `canon`.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that
object. Receipts live once in `vectors.json` under `receipts` and rows point
at them with `receipt_id`. The receipts were generated with ephemeral test
keys. Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as
invalid.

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

The table runner exits 0 only when all 18 rows match their expected verdicts.
