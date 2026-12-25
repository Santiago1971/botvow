# BotVow and the January-2027 AP2 corpus

This folder vendors the frozen `january-2027-lifecycle` / `1.3.0` corpus published by Paymnts (nmatt1) for the AP2 #386 exchange. Content files (`README.md`, `fixtures.json`, `pin.json`) are CC-BY-4.0. `verify_corpus.py` is Apache-2.0. Attribution: Paymnts (nmatt1), source `https://github.com/nmatt1/paymnts-trail-head-conformance`. The vendored bytes are unchanged; `pin.json` lists their SHA-256 hashes.

The row schema is [`../crosswalk-rows-1.md`](../crosswalk-rows-1.md) (`crosswalk-rows/1.4`). `verify_corpus.py` also loads the published JCS helper from [`../../ref/jcs.py`](../../ref/jcs.py) (Apache-2.0, same attribution).

## What BotVow's core verifier checks

[`tools/botvow.py verify`](../../tools/botvow.py) checks a BotVow receipt: entry shape, canonical JSON, Ed25519 (and in botvow/0.2 and botvow/0.3, ML-DSA-87) signatures, `prev_hash` linkage, seal rules, forbidden content, and botvow/0.3 revoke. `--head` compares the copy's last `entry_hash` with a published head. A valid result reports the coverage bound of *this copy*: last `seq`, last `ts`, and last `entry_hash`. A truncated copy can still verify internally. Freshness past that copy is the external head, not a fact inside the truncated log.

The 38 conformance vectors in [`conformance/`](../../conformance/) stay the receipt kit. This adapter does not change them.

## What the AP2 lifecycle adapter evaluates

[`tools/ap2_adapter.py`](../../tools/ap2_adapter.py) reads only each row's `inputs` and emits `crosswalk-rows/1.4` fields. It does not read `expected`. Every evaluated row carries `"schema": "crosswalk-rows/1.4"`. JSON output also prints a top-level `provenance` object (`schema`, `corpus_hash`, `adapter_commit`, `expected_read_policy: inputs_only`); `--table` repeats those four fields as `# ...` header lines.

- **Coverage rows.** The corpus chain is not a BotVow receipt (`seq` starts at 1; entries carry `seq`, `type`, `ts`, `prev_hash`, `entry_hash`). The adapter applies the same coverage-bound idea: recompute `entry_hash = SHA-256(JCS{seq,type,ts,prev_hash})`, check `prev_hash` links, then bind `head.hash` and `head.source` (`independent_out_of_band`, `supplied_with_copy`, `none`). Independent heads also print `head_read_at` and `source_as_of`. A passing independent head is `coverage_scope=bounded_independent_head`; a matching supplied head is `copy_only_supplied_head`; no head is `copy_only_unbounded`. Those three `pass` rows keep `finding=valid` and still print `valid_through_seq`, `as_of_ts`, `head_hash`, and `head_source`. Native verdicts name the head form so `independent_out_of_band` does not print the same `VERIFY OK` as a copy-only pass. An independent head mismatch stays `chain_verification_failed` / `presenter` / `fail` with `coverage_scope=independent_head_mismatch`. An independent head whose `read_at` is older than the row's `head_freshness_bound_s` holds as `stale_head` / `issuer` / `hold` with `coverage_scope=stale_independent_head`. The adapter does not consult `provenance.full_chain`.
- **Lifecycle rows.** BotVow receipts do not carry AP2 `published_log`, `read_history`, approval `epoch`, or `freshness_bound_s`. The adapter evaluates those inputs: stale status (`hold`, last-known status kept), absent epoch (`unknown_input` / `signer` / `hold`), `approval.epoch < current_epoch` (`stale_epoch` / `fail`), and a `revoked` record in the log (`revoked_terminal` / `fail`) even if a later status prints `active`.
- **Execution-boundary rows.** The adapter reads only `authorization`, `receipt`, `observed_effect`, `effect_grace_s`, and `mandate_id`. A signed refusal is `performer_refused` / `executor` / `pass`. A claimed execution whose observation finds zero writes past the grace window, or a write on the wrong subject, is `effect_unobserved` / `executor` / `fail`. No receipt, or a zero-write observation inside the grace window, holds as `unknown_input` / `unknown`. A signed claim plus a write on the authorized target is `valid` / `pass`.

```bash
python3 interop/january-2027-corpus/verify_corpus.py
python3 scripts/run_ap2_corpus.py --table
python3 -m pytest tests/test_ap2_adapter.py
python3 -m unittest tests.test_ap2_adapter
```
