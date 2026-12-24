# January-2027 Lifecycle Corpus (january-2027-lifecycle /1.0.0)

Pinned fixture set for the AP2 #386 corpus exchange — mandate-lifecycle and
coverage rows agreed on the thread (VoiceScapee / lumirosh / Santiago1971 /
nmatt1, December 2026). Published by Paymnts (nmatt1). CC-BY-4.0.

**Frozen:** `corpus_hash` in `fixtures.json` is SHA-256 over the
JCS-canonical bytes of `{corpus, version, schema, rules, rows}` — inputs and
expected results frozen together under one hash. A column graded against
inputs that moved after expectations were written is a different test, not
a disagreement.

## Row set

| row | family | expected |
|---|---|---|
| jan27-stale-status | status_freshness | `stale_status` / `issuer` / `hold` — evidence past its published freshness bound; last-known prints beside stale |
| jan27-stale-epoch | approval_epoch | `stale_epoch` / `issuer` / `fail` — approval epoch < current epoch; recoverable only by fresh approval in the new epoch |
| jan27-fresh-epoch-control | approval_epoch | `valid` / — / `pass` — control proving the family is not all-fail |
| jan27-epoch-absent | approval_epoch | `unknown_input` / `signer` / `hold` — absent epoch provenance grades unknown, never current |
| jan27-unseen-suspension | approval_epoch | `stale_epoch` / `issuer` / `fail` — suspension began and cleared between reads; only epoch arithmetic reveals it |
| jan27-revoked-then-active | approval_epoch | `revoked_terminal` / `issuer` / `fail` — revocation is terminal; a flipped status source cannot resurrect authority, and a fresh approval naming the old hold stays refused |
| jan27-truncated-head-independent-match | coverage | `valid` / — / `pass` + coverage fields — independent head matches the copy's last entry; coverage bounded |
| jan27-truncated-head-independent-mismatch | coverage | `chain_verification_failed` / `presenter` / `fail` — independent head names the untruncated tip; the copy cannot reach the bound |
| jan27-truncated-head-supplied | coverage | `valid` / — / `pass` + coverage fields — head arrived with the copy; proves only the copy matches what it was handed |
| jan27-truncated-head-none | coverage | `valid` / — / `pass` + coverage fields — internal order proven, coverage unbounded |

## Input model

- **Lifecycle rows** carry `published_log` (ground truth the source emitted),
  `read_history` (what the checker observed), `approval` (with `epoch` and
  `supersedes`), `check_at`, and `freshness_bound_s` — the current epoch at
  check time is the latest `published_log` entry at or before `check_at`.
- **Coverage rows** carry `chain` (the presented copy, entries hash-linked by
  `entry_hash = sha256(JCS{seq,type,ts,prev_hash})`), `head.hash` +
  `head.source` (`independent_out_of_band` / `supplied_with_copy` / `none`),
  and `provenance.full_chain` (ground truth — the seq-4 `revoke` sits past
  every truncated copy and is not presented to the checker).
- **Coverage-field rows** additionally expect `valid_through_seq`,
  `as_of_ts`, and `head_source` printed — "valid" without its coverage
  bound is the failure mode these rows exist to catch.

## Grading rules (frozen in `rules`)

1. Columns report `native_verdict` verbatim plus mapped
   `finding`/`attribution`/`disposition` (crosswalk-rows/1.2 vocabulary) and
   coverage fields where the row carries them.
2. `check_not_run` keeps its own denominator — a cell a column cannot run
   is a coverage fact about the checker, never folded into pass/fail rates.
3. Disagreements publish beside matches — including rows a column fails.

## Verify

```
python3 verify_corpus.py
# PASS: 10 rows, ~180 checks — freeze hash, schema-enum conformance
# (parsed from crosswalk-rows-1.md), epoch/freshness arithmetic re-derived
# from inputs, chain re-linkage, head-source semantics, perf bound.
```

Regenerate the bytes deterministically with
`python3 scripts/gen_january_corpus.py` (repo root).
