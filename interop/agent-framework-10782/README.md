# Microsoft Agent Framework #10782 offline tool-approval decision vectors

Schema: `agent-framework-10782/0.1`.

These offline rows replay the cases discussed on
[microsoft/agent-framework#10782](https://github.com/microsoft/agent-framework/issues/10782),
"[Feature]: Record tool-approval decisions in telemetry, and mark reuse of an
\"always approve\" answer". They are an interop kit. They do not change the 38
receipt conformance vectors in [`conformance/`](../../conformance/).

The grading follows the issue discussion by `@arjun2075`, `@VoiceScapee`,
`@gioherazo`, `@BrandonDucar` and `@dipankar`. It is not a maintainer decision,
and it is not a Microsoft Agent Framework conformance result. The issue is open.

Field names follow the thread where the thread names them: request id, call id,
`grant_id`, source `user_response` / `standing_rule` / `unknown`, proof id, and
applied time. The other field names are fixture names. They are not proposed
wire fields. Each row is a synthetic set of decision records written from the
cases as described in the thread. Records carry argument digests, never raw
arguments.

## The rules the rows apply

- **Provenance.** A fresh answer for this call (`user_response`) and a reuse of
  an earlier "always approve" answer (`standing_rule`) are different results.
  A missing or unrecognised source is `unknown`, never a person's answer. A
  `standing_rule` reuse without a `grant_id` is held (`grant_id_not_recorded`).
- **Denials and abandonment are rows.** A denied call starts no `execute_tool`
  span, and an abandoned request has no timer; both are still decision rows
  (`denial_recorded`, `abandonment_recorded`).
- **Decision identity versus record identity.** The decision is identified by
  scope (run or session) + request id + call id. The proof id identifies one
  emission. A re-emission, in the same process or after a restart, mints a new
  proof id and stays one decision (`duplicate_same_decision`). Identical
  arguments under independent approvals stay separate decisions.
- **Join.** Without the call id, or without the scope, the decision is
  `not_joinable`. A decision joins the `execute_tool` row only within the same
  scope; the same call id in another run is `join_refused_cross_scope`.
- **Coverage at exercise time.** An exact-payload grant is covered only when
  the canonical argument digest and key set match. A policy-range grant is
  covered when the exercised call is inside the range, even if the hash or key
  set changed (an inside-range amount, an inert new optional field). A
  standing-rule record that does not say which kind of grant it is has
  coverage `unknown`. Identical arguments under a revised schema are not
  covered. A grant revoked before exercise is not covered, even with a
  matching hash. A check not performed is coverage `unknown`.
- **Evaluated versus dispatched.** If the request revision evaluated differs
  from the revision dispatched, continuity is broken (`continuity_broken`).
- **Canonical form.** An argument digest must name its canonical form. A form
  this verifier does not know, or no form, is `unknown_canonical_form` /
  `hold`; the digest is not re-derived under today's rules. Known forms:
  `sorted-key-compact-utf8-json-sha256/1`, `jcs-rfc8785-sha256/1`.
- **Applied time.** An absent `applied_at` is `unknown`. `evaluated_at`
  (record creation) is not substituted for it.

## Rows

31 rows: 5 provenance, 2 denominator, 3 identity, 4 join, 11 coverage,
3 canonical form, 1 time, 2 binding failures.

- Provenance: `fresh-user-approval-recorded`, `standing-rule-reuse-recorded`,
  `standing-rule-without-grant-id`, `source-missing-is-unknown-not-fresh`,
  `synthetic-approval-source-unknown`.
- Denominator: `denial-recorded-without-execute-tool`,
  `abandonment-host-emitted`.
- Identity: `same-process-replay-same-decision`,
  `restart-replay-new-proof-id-same-decision`,
  `identical-arguments-independent-approvals`.
- Join: `missing-call-id-not-joinable`, `missing-scope-not-joinable`,
  `scoped-join-matches-execute-tool`, `cross-run-call-id-reuse-refused-join`.
- Coverage: `standing-exact-payload-match-covered`,
  `standing-exact-payload-amount-changed-drift`,
  `standing-policy-range-inside-range-covered`,
  `standing-policy-range-inert-optional-field-covered`,
  `standing-policy-range-outside-range-not-covered`,
  `standing-grant-kind-not-recorded`,
  `identical-arguments-revised-schema-not-covered`,
  `revoked-grant-hash-match-not-covered`, `coverage-not-checked-is-unknown`,
  `fresh-approval-edited-before-execution-drift`,
  `evaluated-dispatched-revision-mismatch`.
- Canonical form: `known-canonical-form-recorded`,
  `unknown-canonical-form-held`, `digest-without-canonical-form-held`.
- Time: `applied-at-absent-is-unknown`.
- Binding: `tampered-source-binding`, `missing-binding`.

## Signed binding

Each row's decision records and `execute_tool` rows are bound by a co-signed
`botvow/0.3` hybrid receipt (Ed25519 and ML-DSA-87). The receipt
`payload_sha256` is the SHA-256 of the RFC 8785 JCS of those inputs. Receipts
live once in `vectors.json` under `receipts`. Each row names its receipt with
`receipt_id`. The receipts were generated with fresh throwaway test keys.
Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## What offline replay proves, and what it does not

Offline replay proves that the supplied records are the ones bound by the
receipt, and that the provenance, identity, join, coverage, canonical-form and
time rules above grade them as the thread describes.

It does **not** prove what the framework emitted at runtime, that a tool ran,
that a person answered, or where a decision event should be placed in the
trace. The records are fixture inputs. Downstream records can only carry
provenance, call id and applied time if the runtime exposes them.

`execution_authorized` stays false on every row.

## Run

```bash
python3 scripts/run_agent_framework_10782_vectors.py --table
python3 scripts/run_agent_framework_10782_vectors.py --json
python3 -m unittest tests.test_agent_framework_10782_adapter
```

The runner exits 0 when all 31 rows match their frozen expectations, and 1
otherwise. The adapter never reads `expected`.
