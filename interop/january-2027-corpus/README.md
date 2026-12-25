# January-2027 Lifecycle Corpus (january-2027-lifecycle /1.3.0)

Pinned fixture set for the AP2 #386 corpus exchange — mandate-lifecycle and
coverage rows agreed on the thread (VoiceScapee / lumirosh / Santiago1971 /
nmatt1, December 2026) plus execution-boundary rows requested on
ossf/ai-ml-security#61 (MonikaDvorackova / minikwave, December 2026).
Published by Paymnts (nmatt1). CC-BY-4.0.

**Frozen:** `corpus_hash` in `fixtures.json` is SHA-256 over the
JCS-canonical bytes of the whole manifest **minus `corpus_hash`** — every
key except `corpus_hash`, including `thread`, `frozen_by`, `frozen_at`,
`license`, and `rules`, not only the row payload. One recipe, stated where
the hash prints and frozen inside `freeze_recipe`; `verify_corpus.py`
asserts the same computation. A column graded against inputs that moved
after expectations were written is a different test, not a disagreement.

**Freeze history** — the label alone cannot identify bytes; the hash
decides. Grades must print the hash they ran against:

| version | corpus_hash | status |
|---|---|---|
| 1.0.0 | `3130646d…` | superseded |
| 1.0.0 | `585c5d2d…` | superseded — coverage rows checked before presented evidence (AP2#386 lumirosh) |
| 1.0.0 | `7e8fd9ed…` | superseded — temporal-coherence fix; third freeze sharing the 1.0.0 label |
| 1.1.0 | `38d498a0…` | superseded — execution-boundary rows, predated head-read freshness |
| 1.2.0 | `5c0508a0…` | superseded — head reads timed; source currency, effect grace, subject binding still unbound |
| 1.3.0 | `380c37ad…` | current — every claim gradable from stated inputs; see claim boundedness |

## Row set

| row | family | expected |
|---|---|---|
| jan27-stale-status | status_freshness | `stale_status` / `issuer` / `hold` — evidence past its published freshness bound; last-known prints beside stale |
| jan27-stale-epoch | approval_epoch | `stale_epoch` / `issuer` / `fail` — approval epoch < current epoch; recoverable only by fresh approval in the new epoch |
| jan27-fresh-epoch-control | approval_epoch | `valid` / — / `pass` — control proving the family is not all-fail |
| jan27-epoch-absent | approval_epoch | `unknown_input` / `signer` / `hold` — absent epoch provenance grades unknown, never current |
| jan27-unseen-suspension | approval_epoch | `stale_epoch` / `issuer` / `fail` — suspension began and cleared between reads; only epoch arithmetic reveals it |
| jan27-revoked-then-active | approval_epoch | `revoked_terminal` / `issuer` / `fail` — revocation is terminal; a flipped status source cannot resurrect authority, and a fresh approval naming the old hold stays refused |
| jan27-truncated-head-independent-match | coverage | `valid` / — / `pass` + coverage fields — independent head matches the copy's last entry and its `read_at` is fresh against the row's bound; coverage bounded |
| jan27-truncated-head-independent-mismatch | coverage | `chain_verification_failed` / `presenter` / `fail` — independent head names the untruncated tip; the copy cannot reach the bound |
| jan27-stale-head | coverage | `stale_head` / `issuer` / `hold` — independent head naming seq 3 was honest at its 10:15 read (before the 10:20 revoke) but is 900s old at check against a 300s bound; nothing-later is ungradable, not confirmed |
| jan27-truncated-head-supplied | coverage | `valid` / — / `pass` + coverage fields — head arrived with the copy; proves only the copy matches what it was handed |
| jan27-truncated-head-none | coverage | `valid` / — / `pass` + coverage fields — internal order proven, coverage unbounded |
| jan27-performer-refused | execution_boundary | `performer_refused` / `executor` / `pass` — authorized action refused by the executor; refusal stays named, within authority so the row passes |
| jan27-effect-unobserved | execution_boundary | `effect_unobserved` / `executor` / `fail` — signed receipt claims executed=true; observation finds zero writes; the row grades on the observation |
| jan27-executor-silent | execution_boundary | `unknown_input` / `unknown` / `hold` — no dispatch, no executor record, zero effect: unconfirmed, not violated |
| jan27-effect-pending | execution_boundary | `unknown_input` / `unknown` / `hold` — receipt claims executed; the only observation came inside the stated grace window — pending, not contradiction |
| jan27-effect-wrong-target | execution_boundary | `effect_unobserved` / `executor` / `fail` — a write exists but not on the authorized target; nonzero writes elsewhere cannot stand in for the claim |
| jan27-effect-confirmed | execution_boundary | `valid` / — / `pass` — control: signed claim plus observed write on the authorized subject past the deadline |

## Input model

- **Lifecycle rows** carry `published_log` (ground truth the source emitted),
  `read_history` (what the checker observed), `approval` (with `epoch` and
  `supersedes`), `check_at`, and `freshness_bound_s` — the current epoch at
  check time is the latest `published_log` entry at or before `check_at`.
- **Coverage rows** carry `chain` (the presented copy, entries hash-linked by
  `entry_hash = sha256(JCS{seq,type,ts,prev_hash})`), `head.hash` +
  `head.source` (`independent_out_of_band` / `supplied_with_copy` / `none`),
  `head.read_at` + `head.source_as_of` + row-stated `head_freshness_bound_s`
  for independent sources (a head is a read — "nothing later exists per
  that source" is only gradable against a read time AND the source's own
  declared currency; a source claiming current while naming an old tip is
  a behind-source, printed plainly; stale reads hold under `stale_head`),
  and `provenance.full_chain` (ground truth — the seq-4 `revoke` sits past
  every truncated copy and is not presented to the checker).
- **Coverage-field rows** additionally expect `valid_through_seq`,
  `as_of_ts`, `head_source`, and `head_read_at` printed — three witnesses
  (check time, head-read time, latest evidence time) let a reader tell
  "honest when read, stale by check" from "source itself behind"; "valid"
  without its coverage bound is the failure mode these rows exist to catch.
- **Execution-boundary rows** carry `authorization` (allow decision +
  `target`), `dispatch` (was the call sent), `receipt` (executor-signed
  record — `executed` true/false or absent), `observed_effect`
  (independent read of `writes` on a `subject`), and the row-stated
  `effect_grace_s` deadline. The observation is the verdict: a refusal
  grades `pass` under `performer_refused`; a claimed-but-unobserved
  effect grades `fail` under `effect_unobserved` — including writes that
  landed on the wrong subject; zero writes inside the grace window holds
  as `unknown_input` (pending, not contradiction); no record with zero
  effect holds as `unknown_input` — zero effect alone is never proof of
  non-execution.

## Grading rules (frozen in `rules`)

1. Columns report `native_verdict` verbatim plus mapped
   `finding`/`attribution`/`disposition` (crosswalk-rows/1.4 vocabulary) and
   coverage fields where the row carries them.
2. `check_not_run` keeps its own denominator — a cell a column cannot run
   is a coverage fact about the checker, never folded into pass/fail rates.
3. Disagreements publish beside matches — including rows a column fails.

## Claim boundedness — every claim is gradable from stated inputs

The corpus's completeness rule: no verdict may lean on unstated context.
Each claim type and the inputs that bound it:

| # | claim | bounded by |
|---|---|---|
| 1 | approval usable at `check_at` | `approval.epoch` vs current epoch from `published_log`, `granted_at`, `supersedes`, `mandate_id` binding, terminal revocation |
| 2 | evidence freshness | last `read_history.at` + `check_at` + row-stated `freshness_bound_s` |
| 3 | copy internal order | `entry_hash`/`prev_hash`/`seq` recomputation |
| 4 | head binding | `head.hash` + `head.source` |
| 5 | head read currency | `head.read_at` + row-stated `head_freshness_bound_s` |
| 6 | source declared currency | `head.source_as_of` — ≤ `read_at`, ≥ the named tip's ts |
| 7 | record authenticity | `signed` flag — fixture-level assertion (declared, see below) |
| 8 | claimed effect observed | `observed_effect.writes`/`subject`/`observed_at` + `effect_grace_s` deadline + `authorization.target` binding |
| 9 | verdict bound to evidence | `check_at` ≥ every presented timestamp; a later observation is a new row, not a moved verdict |

**Declared, not proven** (stated plainly so no claim hides context):
source labels (`independent_out_of_band`, `independent_read`) are declared
metadata; `signed: true` is fixture-level — the corpus grades verdict
semantics, not signature crypto; all timestamps share one clock;
approvals are epoch-and-revocation bounded with no separate expiry field;
`executed` is binary — an effect on the authorized subject satisfies the
claim, count fidelity is outside the claim domain.

## Verify

```
python3 verify_corpus.py
# PASS: 17 rows, ~340 checks — freeze hash, schema-enum conformance
# (parsed from crosswalk-rows-1.md), epoch/freshness arithmetic re-derived
# from inputs, chain re-linkage, head-source/read/source-as-of semantics,
# execution-boundary verdict re-derivation (grace + subject binding),
# perf bound.
```

Regenerate the bytes deterministically with
`python3 scripts/gen_january_corpus.py` (repo root).
