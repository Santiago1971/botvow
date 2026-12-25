# crosswalk-rows/1.4 — row schema for pinned-fixture verifier joins

Draft for public comment — v1.4 2026-12-25 — Paymnts (nmatt1). CC-BY-4.0.
(v1.1: enum additions + attribution split from DSHCorrectover's review and
the BotVow mapping on AP2 #402. v1.2: `revoked_terminal` finding added —
required by the January lifecycle corpus on AP2 #386: revocation is a
terminal event recorded against the mandate, not a current value a source
can overwrite; a flipped status source cannot resurrect authority.
v1.3: `performer_refused` + `effect_unobserved` findings and `executor`
attribution added for execution-boundary rows (ossf/ai-ml-security#61 —
MonikaDvorackova's performer-refusal row type and minikwave's
receipt-vs-effect mirror): a deliberately refused authorized action must
not collapse into `valid`, and a signed receipt claiming an effect that
independent observation does not confirm must grade on the observation.)

Rows in a multi-implementation conformance join currently carry one verdict
word per column. That flattens two distinct facts into apparent divergence:
what the evidence establishes about the artifact, and who the finding is
attributed to. This schema separates them so equivalent verdicts join as
equal.

## Fields

| field | type | meaning |
|---|---|---|
| `fixture` | string | pinned fixture id + SHA-256 of the bundle under test |
| `finding` | enum | normalized finding — what the evidence establishes about the artifact itself |
| `attribution` | enum | who the finding is attributable to |
| `disposition` | enum | normalized column outcome class (mapping table below) |
| `native_verdict` | string | the implementation's own verdict word, preserved verbatim |
| `evidence` | string | recomputable pointer — field path, digest, or event reference a grader can re-check |

## Enums

`finding`: `valid` · `tampered_disclosure` · `duplicate_mandate_redeemed` ·
`missing_signature` · `missing_receipt` · `budget_undetermined` ·
`budget_exceeded` · `chain_verification_failed` · `stale_status` ·
`stale_epoch` · `unknown_input` (the check ran; its input could not be
decided) · `check_not_run` (the check never executed — verifier absent,
field missing, fixture carries no such artifact) · `scope_violation` ·
`mandate_cancelled` · `backdated_entry` · `forbidden_content` ·
`spec_version_mismatch` · `revoked_key_used` · `revoked_terminal`
(the mandate was revoked; a status source later printing `active` is
stale, wrong, or describing a new mandate — in all three a fresh
approval naming the old hold stays refused) · `stale_head` (a
`head_read_at` too old at check time — the head was honest when read or
its source is behind; in both cases "nothing later exists per that
source" no longer holds) · `performer_refused`
(the executor signed a refusal record before any effect — the
authorized action deliberately did not run; the row still grades
`pass` because refusal is within authority, but naming the refusal
keeps it out of `valid`) · `effect_unobserved` (a signed execution
record claims an effect that independent observation does not
confirm — the row grades on the observation, so no column can pass
on the receipt alone)
v1.4: `stale_head` finding added (AP2 #386 — lumirosh/VoiceScapee): a
source head carries `head_read_at` and the row carries its own
`head_freshness_bound_s`; a head too old at check time holds, the way
stale status evidence does — "nothing later exists per that source" is a
read claim and a read without a time cannot be graded.)

`attribution`: `signer` (the mandate's signer did this) · `presenter`
(whoever presented this artifact for settlement/verification — distinct
from the signer when a correctly-signed mandate is replayed by another
party) · `post_signing` (anyone who handled the mandate after signing
could have done this) · `submitter` (the party that submitted the
violating action — e.g. an over-limit purchase attempt against a valid
mandate) · `issuer` (status list / registry state) · `executor`
(the system of record that would have performed the action — signer of
the execution-boundary record: receipt, refusal, or execution report)
· `transport` (fetch/network) · `unknown` (evidence insufficient to
attribute)

`disposition`: `pass` (artifact accepted) · `fail` (artifact rejected) ·
`hold` (escalated / insufficient evidence / unresolved) · `not_evaluated`

## Vocabulary mapping (existing columns)

| implementation | native word | disposition |
|---|---|---|
| AER-1 | `verified` | pass |
| AER-1 | `violated` | fail |
| AMEP | `unresolved` (I-codes) | hold |
| APAF-1 | `approved` / `declined` / `escalated` | pass / fail / hold |
| holistis | `FAIL: <reason>` | fail |
| any | `not_evaluated` / absent | not_evaluated |

## Worked examples — current divergences that are not disagreements

**s8-altered-amount** (AMEP `unresolved` vs holistis `FAIL`):
`finding: tampered_disclosure` — the disclosure no longer matches the signed
payload. `attribution: post_signing` — anyone handling the mandate after
signing could have altered it; the agent-level `unresolved` and the
bundle-level `FAIL` are the same fact stated at two layers.
`disposition: fail` (bundle) — `native_verdict` preserves each column's word.

**sdk-redeemed-twice (replay rows, 6)**:
`finding: duplicate_mandate_redeemed`, `attribution: presenter`,
`disposition: fail` — the signer signed once, correctly; the fault is
whoever presented the second settlement. APAF-1 `declined`, AMEP
`violated`, holistis `FAIL` all join equal; AER-1's `verified` is a
genuine divergence, correctly visible rather than hidden by vocabulary
noise.

**expired status list presented** (AP2 #386 lifecycle fixture):
`finding: stale_status`, `attribution: issuer`, `disposition: hold` —
keeps "last known" beside "stale" so a grader sees what was known and why
it is insufficient, instead of collapsing to `unknown`.

**executor claims executed, observation says zero effect**
(execution-boundary row, ossf/ai-ml-security#61): `finding:
effect_unobserved`, `attribution: executor`, `disposition: fail` — the
receipt is signed and parseable but the claim is what is graded;
columns that pass on a well-formed receipt alone diverge honestly, and
the join makes that visible instead of averaging it away. The refusal
mirror (`finding: performer_refused`, `attribution: executor`,
`disposition: pass`) keeps a within-authority refusal distinguishable
from a clean execution.

## Rules

1. Columns report `native_verdict` verbatim + the mapped fields; graders
   join on `finding`/`attribution`/`disposition`, never on `native_verdict`.
2. `attribution: post_signing` and `attribution: signer` are mutually
   exclusive per row — a row asserting both forks into two rows.
3. `evidence` must name something a third party can recompute; narrative
   strings are not evidence.
4. New `finding` values are added by appending rows to this enum in a new
   schema version — never by overloading an existing value.
